// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// bgpSessionsModel — the pure rules behind the BGP tab's session table
// (Protocol Monitoring PR 2, owner 2026-12-09).
//
// What the owner found on the old card, and the rule that replaces each:
//   * Idle, Active and Connect all read "Down"      → the FSM state, by name.
//   * the reason was only a tooltip                → the reason on the row.
//   * no "down for N min"                          → how long, and since when.
//   * no case link                                 → the session's own case.
//   * iBGP neighbours showed as loopback IPs       → the router's name.
// The verdict itself is the server's (the correlation engine's rule, mirrored in
// internal/igpmon/bgp.go): this file only words and orders it.

import type { BgpSession, BgpSessionsResponse } from "../../services/api";
import { caseFor, fmtSpan, type AdjacencyCases, type CaseRef } from "../igp/igpModel";
import type { DeviceIndex } from "../protocols/protocolsModel";

/** The FSM state's own name (RFC 4271 §8.2.2), as an operator reads it on
 *  the router's CLI. Never "Down". */
const STATE_WORD: Record<string, string> = {
  idle: "Idle",
  connect: "Connect",
  active: "Active",
  opensent: "OpenSent",
  openconfirm: "OpenConfirm",
  established: "Established",
};

export function bgpStateLabel(s: Pick<BgpSession, "state">): string {
  return STATE_WORD[(s.state || "").toLowerCase()] ?? "Unknown state";
}

/** A session changing this often in the window is flapping, whatever its
 *  state right now: two full down/up cycles, or more. */
export const UNSTABLE_CHANGES = 3;

export const isUnstable = (s: Pick<BgpSession, "changes">): boolean => (s.changes ?? 0) >= UNSTABLE_CHANGES;

export type BgpTone = "good" | "bad" | "warn" | "";

/** bgpTone — red only for what the engine calls a fault; amber for starting
 *  and for flapping; grey for a peer an operator shut down. */
export function bgpTone(s: Pick<BgpSession, "health" | "changes">): BgpTone {
  switch (s.health) {
    case "down":
      return "bad";
    case "starting":
      return "warn";
    case "admin_down":
      return "";
    default:
      return isUnstable(s) ? "warn" : "good";
  }
}

/** bgpVerdict — what the state means, in a few plain words. The FSM state
 *  itself is printed above it, so this line never repeats it. */
export function bgpVerdict(s: Pick<BgpSession, "health" | "state" | "changes">): string {
  switch (s.health) {
    case "down":
      return "Not established";
    case "starting":
      return "Coming up — not a fault yet";
    case "admin_down":
      return "Shut down — not a fault";
    default:
      return isUnstable(s) ? "Flapping" : "Up";
  }
}

/** bgpStateHint — the usual causes for the state a session is parked in.
 *  It names where to look; it never claims to be the reason. */
export function bgpStateHint(s: Pick<BgpSession, "health" | "state">): string {
  if (s.health !== "down" && s.health !== "starting") return "";
  switch ((s.state || "").toLowerCase()) {
    case "idle":
      return "Usually: the neighbour address is unreachable, the session is waiting to retry after an error, or a prefix limit shut it.";
    case "connect":
      return "Usually: the TCP connection to port 179 is not completing — check reachability and ACLs or firewalls on the path.";
    case "active":
      return "Usually: the neighbour refuses or ignores the TCP connection — it may not have this router configured, or the source address does not match.";
    case "opensent":
    case "openconfirm":
      return "Usually: the two routers disagree on the OPEN — check the AS numbers, hold time and authentication on both ends.";
    default:
      return "Check reachability of the neighbour address and the BGP configuration on both ends.";
  }
}

const ms = (v: string | undefined): number | null => {
  if (!v) return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
};

/** howLong — "down for 3d 4h" / "up for 2h" and the instant it started.
 *  A session that has been so for the whole 7-day lookback says so. */
export interface HowLong {
  text: string;
  at: string | null;
  lead: string;
}
export function howLong(s: Pick<BgpSession, "health" | "state_since" | "state_since_at_least">, nowMs: number): HowLong {
  const up = s.health === "established";
  if (s.state_since_at_least) {
    return { text: `${up ? "up" : "down"} more than 7 days`, at: s.state_since ?? null, lead: "before " };
  }
  const t = ms(s.state_since);
  if (t === null) return { text: "", at: null, lead: "" };
  return { text: `${up ? "up" : "down"} for ${fmtSpan((nowMs - t) / 1000)}`, at: s.state_since!, lead: "since " };
}

/** reasonView — the device's own words on the last failure, with its code. */
export interface ReasonView {
  text: string;
  at: string | null;
  source: string;
}
export function reasonView(s: Pick<BgpSession, "last_reason" | "last_reason_code" | "last_reason_at" | "last_reason_source">): ReasonView | null {
  const r = (s.last_reason ?? "").trim();
  const c = (s.last_reason_code ?? "").trim();
  if (!r && !c) return null;
  const text = r ? `${r.charAt(0).toUpperCase()}${r.slice(1)}${c ? ` (${c})` : ""}` : `Error code ${c}`;
  const src = (s.last_reason_source ?? "").trim();
  return { text, at: s.last_reason_at ?? null, source: src === "trap" ? "SNMP trap" : src === "syslog" ? "device log" : src };
}

/** changesView — how unsettled the session was in the window. `changes` is
 *  what the poller saw; the established counter also catches a flap faster
 *  than the poll. */
export interface ChangesView {
  text: string;
  detail: string;
}
export function changesView(s: Pick<BgpSession, "changes" | "established_transitions">, windowSeconds: number): ChangesView {
  const n = s.changes ?? 0;
  const hours = windowSeconds / 3600;
  const rate = n > 0 && hours > 1 ? ` (${(n / hours).toFixed(n / hours >= 10 ? 0 : 1)}/h)` : "";
  const text = n === 0 ? "None" : `${n}${rate}`;
  const t = s.established_transitions;
  const detail = typeof t === "number" && t > 0 ? `came up ${t === 1 ? "once" : `${t}×`}` : "";
  return { text, detail };
}

export function prefixesCell(n: number | null | undefined): string {
  return typeof n === "number" ? n.toLocaleString() : "not collected";
}

export function adminLabel(s: Pick<BgpSession, "admin">): string {
  if (s.admin === "stop") return "Shut down";
  if (s.admin === "start") return "Enabled";
  return "not collected";
}

/** peerView — the far router's name where the caller's own inventory names
 *  it (the server's interface-address match first, then the device's polled
 *  address), the raw address secondary. */
export interface PeerView {
  name: string;
  raw: string;
  named: boolean;
}
export function peerView(s: Pick<BgpSession, "peer" | "peer_device" | "peer_name" | "device_id" | "device">, idx: DeviceIndex): PeerView {
  const own = idx.idOf(s.device_id) ?? idx.idOf(s.device);
  let id = s.peer_device ? (idx.idOf(s.peer_device) ?? undefined) : undefined;
  if (!id && !s.peer_device) id = idx.idOf(s.peer);
  if (id && id === own) id = undefined;
  const name = id ? idx.nameOf(id) : (s.peer_name || "").trim();
  if (name && name !== s.peer) return { name, raw: s.peer, named: true };
  return { name: s.peer || "—", raw: "", named: false };
}

/** sessionCase — the open case on THIS session (the engine names it
 *  `<device>:<peer>`), or a device-level case whose own evidence is one of this
 *  session's change events. The IGP rule, verbatim (igpModel.caseFor). */
export function sessionCase(s: BgpSession, idx: DeviceIndex, cases: AdjacencyCases | undefined): CaseRef | undefined {
  const deviceId = idx.idOf(s.device_id) ?? idx.idOf(s.device);
  return caseFor({ peer: s.peer, timeline: s.events ?? [] }, deviceId, cases);
}

/** True when a row belongs above the steady ones. */
export const needsAttention = (s: Pick<BgpSession, "health" | "changes">): boolean =>
  s.health === "down" || s.health === "starting" || (s.changes ?? 0) > 0;

/** The coverage sentence for a source nobody collects — the page states it
 *  once, under the table, instead of a column of dashes that read as zero. */
export function coverageGaps(r: Pick<BgpSessionsResponse, "coverage"> | undefined): string[] {
  const c = r?.coverage;
  if (!c?.live_series) return [];
  const out: string[] = [];
  if (!c.prefixes) out.push("Received prefixes are collected over gNMI only; these routers report none. Accepted prefixes are not collected.");
  if (!c.admin_status) out.push("Admin status is not collected here, so every peer is treated as enabled — as the correlation engine does.");
  if (!c.remote_as) out.push("Peer AS numbers are not collected here.");
  return out;
}

/** Y-axis labels for the peer-state chart: the state's NAME on whole values
 *  and nothing between them, so the axis never reads "6, 6, 5, 5". */
export function BGP_STATE_TICK(n: number): string {
  if (!Number.isInteger(n)) return "";
  return ["", "Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established"][n] ?? String(n);
}
