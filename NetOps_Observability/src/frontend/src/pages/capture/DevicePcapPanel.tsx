// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DevicePcapPanel — the "Packet capture" tab of the device detail page.
//
// What it gives an operator, in one place: a bounded on-demand packet capture
// against ONE interface of ONE device, the live status of the capture while it
// runs, and the history of previous captures with their packet/byte counts,
// a download and a confirmed delete.
//
// SAFETY (§3 zero trust / §9 reliability). This is the surface that points a
// packet engine at production traffic, so nothing about it is open-ended:
//  · Duration is a slider hard-capped at 60 s; packets are hard-capped at
//    10 000. Both are re-checked by validateCapture() before the POST, and the
//    SERVER re-checks them again — its 400 is rendered inline, verbatim.
//  · The BPF filter is pre-validated against the same closed host/net/port/
//    proto grammar the backend enforces; shell metacharacters are refused with
//    the offending character named. An invalid filter is never "cleaned".
//  · Polling is BOUNDED: one poll every 2 s, at most MAX_POLLS of them, and it
//    stops the moment the capture reaches done/failed/expired.
//
// SECURITY. Capture metadata (interface, filter, server error text) is device-
// and operator-authored. Every field is rendered as an escaped React text node.
// There is no innerHTML, no dangerouslySetInnerHTML and no markup parsing here.
//
// FEATURE FLAG. The backend family is dormant unless FEATURE_PACKET_CAPTURE is
// set. A 404/501 is therefore a PRODUCT state — "not enabled on this
// deployment" — rendered as a calm card, never as an error.
//
// PERMISSIONS. Reads need infrastructure:read. Start, download and delete need
// infrastructure:write; the client gate is a courtesy only — a server 403 is
// caught and shown inline, because the client is never the authority.
//
// CAPABILITY. Capture commands differ from platform to platform and only some
// platforms have them. The list response carries the SERVER's answer for this
// device (`capability`); a platform without a capture command set gets a calm
// "not available for <platform> yet" card in place of the form — never a Start
// button that can only fail — and a platform that cannot filter gets the filter
// step disabled with the reason, because the server refuses a filtered capture
// there rather than silently widening it.
//
// LAYOUT (owner, 2026-12-12). The tab uses the device page's card system — the
// same .cc-panel sections the Neighbors and By VRF tabs use — with a numbered
// start form (1 interface · 2 filter · 3 limits · 4 start), a live status card
// while a capture runs, and the history table. Styles come from the shared form
// scaffold (.form-*) and theme tokens only, so light and dark both follow.
//
// ENTRY POINT. The Interfaces tab lists the device's interfaces with a
// "Capture packets" action per row; it opens this tab with `initialInterface`
// chosen. Pre-filling chooses the interface only — the request still passes
// validateCapture() and the server's own checks.

import FeatureOffNotice from "../../components/FeatureOffNotice";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, type Device, type PcapCapability, type PcapCapture, type PcapStatus } from "../../services/api";
import Icon from "../../components/Icon";
import { StatusChip, type StatusKind } from "../../components/kit";
import { useDeviceInterfaces } from "../device/deviceInterfaces";
import { fmtDateTime } from "../../lib/time";
import { interfaceExample, interfaceHint } from "../../lib/vendorTerms";
import { classifyError } from "../config/configModel";
import {
  DEFAULT_DURATION_S,
  DEFAULT_PACKETS,
  DOWNLOAD_BLOCKED_HINT,
  EMPTY_LOGIN,
  FEATURE_LABEL,
  FEATURE_OFF_HINT,
  FILTER_GRAMMAR_HINT,
  LOGIN_HINT,
  LOGIN_KEPT_HINT,
  MAX_DURATION_S,
  MAX_FILTER_LEN,
  MAX_INTERFACE_LEN,
  MAX_PACKETS,
  MAX_POLLS,
  MIN_DURATION_S,
  MIN_PACKETS,
  NO_PERMISSION_MESSAGE,
  POLL_GAVE_UP_MESSAGE,
  POLL_INTERVAL_MS,
  STATUS_HELP,
  STATUS_LABEL,
  FILTER_UNSUPPORTED_MESSAGE,
  TEXT_ONLY_MESSAGE,
  WIRESHARK_HINT,
  availabilityOf,
  canDownload,
  fmtBytes,
  fmtElapsed,
  fmtFilter,
  fmtPackets,
  isTerminal,
  pcapErrorMessage,
  pcapFileName,
  pcapStatusOf,
  shortFileName,
  unsupportedMessage,
  validateCapture,
  validateFilter,
  type CaptureField,
  type FieldErrors,
  type LoginForm,
} from "./pcapModel";

type Notice = { tone: "good" | "bad"; text: string };

/** Interface options discovered from the device's own interface inventory. */
type IfaceOption = { value: string; label: string };

/** Each lifecycle state as a kit status chip (icon + word + semantic colour). */
const STATUS_KIND: Record<PcapStatus, StatusKind> = {
  running: "info",
  done: "ok",
  failed: "failed",
  expired: "neutral",
};

/** The limits of a capture started from THIS page — the list does not carry them. */
type StartedLimits = { id: string; duration_s: number; max_packets: number };

/** One numbered step of the start form. */
function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <li className="pcap-step">
      <span className="pcap-step-n" aria-hidden="true">{n}</span>
      <div className="pcap-step-body">
        <h4 className="pcap-step-t"><span className="sr-only">Step {n}: </span>{title}</h4>
        {children}
      </div>
    </li>
  );
}

/** One card of the tab, in the device page's section style. */
function Section({ title, meta, id, children, testId }: {
  title: string; meta?: ReactNode; id: string; children: ReactNode; testId?: string;
}) {
  return (
    <section className="cc-panel ddp-section" aria-labelledby={id} data-testid={testId}>
      <div className="cc-panel-h">
        <h3 className="cc-panel-t" id={id}>{title}</h3>
        {meta !== undefined && <span className="cc-panel-meta">{meta}</span>}
      </div>
      {children}
    </section>
  );
}

export default function DevicePcapPanel({ device, initialInterface = "" }: {
  device: Device;
  /** Chosen from the Interfaces tab's per-interface "Capture packets" action. */
  initialInterface?: string;
}) {
  const [items, setItems] = useState<PcapCapture[]>([]);
  const [off, setOff] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [canWrite, setCanWrite] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [confirmId, setConfirmId] = useState<string | null>(null);

  const [capability, setCapability] = useState<PcapCapability | null>(null);
  const [started, setStarted] = useState<StartedLimits | null>(null);
  const [now, setNow] = useState(() => Date.now());

  // The form. A pre-filled interface is only a choice: it is validated like a
  // typed one when Start is pressed.
  const [iface, setIface] = useState(initialInterface);
  const [duration, setDuration] = useState<number>(DEFAULT_DURATION_S);
  const [packets, setPackets] = useState<string>(String(DEFAULT_PACKETS));
  const [filter, setFilter] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  // The user's own login on the device. It stays in this component's memory and
  // the secret is dropped as soon as the server has taken the capture.
  const [login, setLogin] = useState<LoginForm>(EMPTY_LOGIN);
  const editLogin = (part: Partial<LoginForm>, field: CaptureField) => {
    setLogin((prev) => ({ ...prev, ...part }));
    clearError(field);
  };
  // The workspace may have saved an account for captures; the user may still
  // choose their own login.
  const [ownLogin, setOwnLogin] = useState(false);
  const savedLogin = capability?.saved_login ?? "";
  const typedEarlier = capability?.login_source === "session";
  const correlix = capability?.login_source === "correlix";
  const useSaved = savedLogin !== "" && !ownLogin;
  useEffect(() => { setLogin(EMPTY_LOGIN); setOwnLogin(false); }, [device.id]);

  // Interface inventory. `null` = not looked up yet / unavailable, which is the
  // honest trigger for the free-text fallback — never an empty picker that
  // silently offers nothing.
  const [ifaces, setIfaces] = useState<IfaceOption[] | null>(null);

  const alive = useRef(true);
  const timer = useRef<number | undefined>(undefined);
  const polls = useRef(0);

  const deviceLabel = device.name || device.id;

  const load = useCallback(async () => {
    try {
      const page = await api.pcapList(device.id);
      if (!alive.current) return;
      setItems(Array.isArray(page?.items) ? page.items : []);
      setCapability(page?.capability ?? null);
      setOff(false);
      setErr(null);
    } catch (e) {
      if (!alive.current) return;
      if (classifyError(e) === "off") {
        setOff(true);
        setErr(null);
      } else {
        setErr(pcapErrorMessage(e));
      }
    } finally {
      if (alive.current) setLoaded(true);
    }
  }, [device.id]);

  useEffect(() => {
    alive.current = true;
    void load();
    api.permissions()
      .then((p) => { if (alive.current) setCanWrite((p.permissions?.infrastructure ?? 0) >= 2); })
      .catch(() => { if (alive.current) setCanWrite(false); });
    return () => {
      alive.current = false;
      if (timer.current !== undefined) window.clearTimeout(timer.current);
    };
  }, [load]);

  // A new pick from the Interfaces tab while this tab is open.
  useEffect(() => {
    if (initialInterface) setIface(initialInterface);
  }, [initialInterface]);

  // Interface picker sources: the device's IF-MIB interfaces (keyed by device
  // ID — the same list the Interfaces tab shows) and its port inventory. When
  // both are empty or unreadable we fall back to a text field carrying the
  // VENDOR's own interface-naming hint — never an empty picker.
  const { rows: ifRows } = useDeviceInterfaces(device.id);
  const [ports, setPorts] = useState<IfaceOption[] | null>(null);
  useEffect(() => {
    let on = true;
    const qs = new URLSearchParams({ device: deviceLabel, limit: "500" });
    api.portInterfaces(qs.toString())
      .then((r) => {
        if (!on) return;
        const out: IfaceOption[] = [];
        const seen = new Set<string>();
        for (const p of r.interfaces ?? []) {
          const name = String(p.port_name ?? "").trim();
          if (name === "" || seen.has(name)) continue;
          seen.add(name);
          const alias = String(p.if_alias ?? "").trim();
          out.push({ value: name, label: alias ? `${name} — ${alias}` : name });
        }
        setPorts(out);
      })
      .catch(() => { if (on) setPorts(null); });
    return () => { on = false; };
  }, [deviceLabel]);

  useEffect(() => {
    const byName = new Map<string, string>();
    for (const r of ifRows ?? []) byName.set(r.name, r.alias ? `${r.name} — ${r.alias}` : r.name);
    for (const p of ports ?? []) if (!byName.has(p.value)) byName.set(p.value, p.label);
    // The pre-filled interface is always choosable, even before (or without)
    // an inventory answer that names it.
    if (initialInterface && !byName.has(initialInterface)) byName.set(initialInterface, initialInterface);
    const options = Array.from(byName.entries())
      .sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true }))
      .map(([value, label]) => ({ value, label }));
    setIfaces(options.length === 0 ? null : options);
  }, [ifRows, ports, initialInterface]);

  const running = useMemo(() => items.find((c) => pcapStatusOf(c.status) === "running") ?? null, [items]);

  // ── bounded polling ───────────────────────────────────────────────────────
  // One timeout at a time, at most MAX_POLLS of them, torn down the instant the
  // capture reaches a terminal state or the panel unmounts. Never an interval:
  // a slow response must not stack requests (§9 backpressure).
  useEffect(() => {
    if (timer.current !== undefined) {
      window.clearTimeout(timer.current);
      timer.current = undefined;
    }
    if (!running) {
      polls.current = 0;
      return;
    }
    if (polls.current >= MAX_POLLS) {
      setNotice({ tone: "bad", text: POLL_GAVE_UP_MESSAGE });
      return;
    }
    const id = running.capture_id;
    timer.current = window.setTimeout(() => {
      polls.current += 1;
      api.pcapCapture(device.id, id)
        .then((c) => {
          if (!alive.current) return;
          setItems((prev) => prev.map((r) => (r.capture_id === id ? { ...r, ...c } : r)));
          if (isTerminal(pcapStatusOf(c.status))) void load();
        })
        .catch((e) => {
          if (!alive.current) return;
          // A poll failure is not a reason to hammer, and it is NOT a fact about
          // the capture. Rewriting the row to `failed` to stop the effect
          // re-arming made one 502 show a running capture as Failed for good and
          // hid the download for the file that did complete. Polling stops on
          // its own here: this effect only re-arms when `running` changes, and
          // leaving the rows alone is exactly what keeps it from changing.
          setNotice({ tone: "bad", text: pcapErrorMessage(e) });
        });
    }, POLL_INTERVAL_MS);
    return () => {
      if (timer.current !== undefined) {
        window.clearTimeout(timer.current);
        timer.current = undefined;
      }
    };
  }, [running, device.id, load]);

  // A one-second clock for the live card's elapsed time — local rendering only
  // (no request), and only while a capture runs.
  useEffect(() => {
    if (!running) return;
    setNow(Date.now());
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [running]);

  // ── actions ───────────────────────────────────────────────────────────────

  // An edited field's old refusal no longer describes it; the live filter
  // check (and the next Start) judge the new value.
  const clearError = (f: CaptureField) => {
    setErrors((prev) => {
      if (!(f in prev)) return prev;
      const next = { ...prev };
      delete next[f];
      return next;
    });
  };

  const start = async () => {
    setNotice(null);
    const check = validateCapture({ interface: iface, duration_s: duration, max_packets: packets, filter, login: useSaved ? null : login });
    if (!check.ok) {
      setErrors(check.errors);
      return;
    }
    setErrors({});
    setBusy(true);
    try {
      const accepted = await api.pcapStart(device.id, check.request);
      if (!alive.current) return;
      polls.current = 0;
      setLogin((prev) => ({ ...EMPTY_LOGIN, username: prev.username, useKey: prev.useKey }));
      setStarted({ id: accepted.capture_id, duration_s: check.request.duration_s, max_packets: check.request.max_packets });
      setNotice({
        tone: "good",
        text:
          `Capture ${accepted.capture_id} started on ${check.request.interface} — ` +
          `up to ${check.request.duration_s} s or ${fmtPackets(check.request.max_packets)} packets. ` +
          `It expires at ${fmtDateTime(accepted.expires_at)}.`,
      });
      await load();
    } catch (e) {
      if (!alive.current) return;
      setNotice({ tone: "bad", text: pcapErrorMessage(e) });
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  const download = async (c: PcapCapture) => {
    setNotice(null);
    try {
      const file = pcapFileName(deviceLabel, c.interface, c.started_at, c.format);
      await api.pcapDownload(device.id, c.capture_id, file);
      if (!alive.current) return;
      setNotice({
        tone: "good",
        text: `Downloading ${file} (${fmtBytes(c.bytes)}). ` +
          `${c.format === "text" ? "" : `${WIRESHARK_HINT} `}${DOWNLOAD_BLOCKED_HINT}`,
      });
    } catch (e) {
      if (alive.current) setNotice({ tone: "bad", text: pcapErrorMessage(e) });
    }
  };

  const remove = async (c: PcapCapture) => {
    setBusy(true);
    setNotice(null);
    try {
      await api.pcapDelete(device.id, c.capture_id);
      if (!alive.current) return;
      setConfirmId(null);
      setNotice({ tone: "good", text: `Capture ${c.capture_id} deleted.` });
      await load();
    } catch (e) {
      if (!alive.current) return;
      setNotice({ tone: "bad", text: pcapErrorMessage(e) });
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  // ── product states ────────────────────────────────────────────────────────

  if (off) {
    return (
      <div className="ddp-stack" aria-label="Packet capture">
        <Section title="Packet capture" id="pcap-off-h" testId="pcap-off">
          <div className="ddp-section-body">
            <FeatureOffNotice feature={FEATURE_LABEL} purpose={FEATURE_OFF_HINT} />
          </div>
        </Section>
      </div>
    );
  }

  if (err) {
    return (
      <div className="ddp-stack" aria-label="Packet capture">
        <Section title="Packet capture" id="pcap-err-h">
          <p className="ddp-note ddp-bad ddp-section-body" role="alert">{err}</p>
        </Section>
      </div>
    );
  }

  if (!loaded) {
    return (
      <div className="ddp-stack" aria-label="Packet capture">
        <Section title="Packet capture" id="pcap-load-h">
          <p className="cc-empty" role="status">Loading captures…</p>
        </Section>
      </div>
    );
  }

  const availability = availabilityOf(capability);
  const filterOk = capability?.filter_supported !== false;
  const liveFilter = validateFilter(filter);
  const filterError = errors.filter ?? (filter.trim() !== "" && !liveFilter.ok ? liveFilter.reason : undefined);
  const blocked = canWrite === false || busy || !!running;
  const pkts = Number(packets);
  const summary = iface.trim()
    ? `Captures on ${iface.trim()} for up to ${duration} s or ${Number.isFinite(pkts) && pkts > 0 ? fmtPackets(pkts) : "—"} packets, whichever comes first` +
      (filter.trim() ? `, matching “${filter.trim()}”.` : ", all traffic.")
    : "Choose an interface in step 1.";

  // The live card: what is running, for how long, and how far it is.
  const limits = running && started && started.id === running.capture_id ? started : null;
  const elapsedS = running ? Math.max(0, Math.round((now - Date.parse(running.started_at)) / 1000)) : 0;
  const pct = limits ? Math.min(100, Math.round((Math.min(elapsedS, limits.duration_s) / limits.duration_s) * 100)) : null;

  return (
    <div className="ddp-stack pcap-tab" aria-label="Packet capture">
      {/* ── 1. start a capture ─────────────────────────────────────────── */}
      <Section
        title="New capture"
        id="pcap-new-h"
        testId="pcap-new"
        meta={`On the device · up to ${MAX_DURATION_S} s or ${fmtPackets(MAX_PACKETS)} packets · one at a time`}
      >
        {availability === "unsupported" ? (
          <p className="ddp-note ddp-section-body" role="status" data-testid="pcap-unsupported">
            {unsupportedMessage(capability, device.vendor, device.model)}
          </p>
        ) : (
          <form className="ddp-section-body" onSubmit={(e) => { e.preventDefault(); void start(); }} noValidate>
            <ol className="pcap-steps">
              <Step n={1} title="Interface">
                <div className="form-field">
                  <label className="form-label" htmlFor="pcap-iface">Interface to capture on</label>
                  {ifaces && ifaces.length > 0 ? (
                    <select
                      id="pcap-iface"
                      className="form-select"
                      value={iface}
                      onChange={(e) => { setIface(e.target.value); clearError("interface"); }}
                      disabled={blocked}
                      aria-invalid={errors.interface ? true : undefined}
                      aria-describedby={errors.interface ? "pcap-iface-err" : undefined}
                    >
                      <option value="">Choose an interface…</option>
                      {ifaces.map((o) => (
                        <option key={o.value} value={o.value}>{o.label}</option>
                      ))}
                    </select>
                  ) : (
                    <input
                      id="pcap-iface"
                      type="text"
                      className="form-input mono"
                      value={iface}
                      maxLength={MAX_INTERFACE_LEN}
                      placeholder={interfaceExample(device.vendor)}
                      onChange={(e) => { setIface(e.target.value); clearError("interface"); }}
                      disabled={blocked}
                      aria-invalid={errors.interface ? true : undefined}
                      aria-describedby={errors.interface ? "pcap-iface-err" : "pcap-iface-hint"}
                    />
                  )}
                  {(!ifaces || ifaces.length === 0) && (
                    <span className="form-hint" id="pcap-iface-hint">{interfaceHint(device.vendor)}</span>
                  )}
                  {initialInterface && iface === initialInterface && (
                    <span className="form-hint" data-testid="pcap-prefilled">Chosen from the Interfaces tab.</span>
                  )}
                  {errors.interface && <span className="form-hint ddp-bad" id="pcap-iface-err">{errors.interface}</span>}
                </div>
              </Step>

              <Step n={2} title="Filter (optional)">
                <div className="form-field">
                  <label className="form-label" htmlFor="pcap-filter">Only packets matching</label>
                  <input
                    id="pcap-filter"
                    type="text"
                    className="form-input mono"
                    value={filter}
                    maxLength={MAX_FILTER_LEN}
                    placeholder="host 10.0.0.1 and port 179"
                    onChange={(e) => { setFilter(e.target.value); clearError("filter"); }}
                    disabled={blocked || !filterOk}
                    aria-invalid={filterError ? true : undefined}
                    aria-describedby={filterError ? "pcap-filter-err" : "pcap-filter-hint"}
                  />
                  <span className="form-hint" id="pcap-filter-hint">
                    {filterOk ? FILTER_GRAMMAR_HINT : FILTER_UNSUPPORTED_MESSAGE}
                  </span>
                  {filterError && <span className="form-hint ddp-bad" id="pcap-filter-err">{filterError}</span>}
                </div>
              </Step>

              <Step n={3} title="Limits">
                <div className="pcap-limits">
                  <div className="form-field">
                    <label className="form-label" htmlFor="pcap-duration">
                      Duration <span className="pcap-readout">{duration} s</span>
                    </label>
                    <input
                      id="pcap-duration"
                      type="range"
                      className="pcap-range"
                      min={MIN_DURATION_S}
                      max={MAX_DURATION_S}
                      step={1}
                      value={duration}
                      onChange={(e) => { setDuration(Number(e.target.value)); clearError("duration_s"); }}
                      disabled={blocked}
                      aria-label={`Capture duration in seconds, ${MIN_DURATION_S} to ${MAX_DURATION_S}`}
                      aria-valuetext={`${duration} seconds`}
                      aria-describedby={errors.duration_s ? "pcap-dur-err" : "pcap-dur-hint"}
                    />
                    <span className="form-hint" id="pcap-dur-hint">{MIN_DURATION_S}–{MAX_DURATION_S} seconds. The server refuses anything longer.</span>
                    {errors.duration_s && <span className="form-hint ddp-bad" id="pcap-dur-err">{errors.duration_s}</span>}
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="pcap-packets">Max packets</label>
                    <input
                      id="pcap-packets"
                      type="number"
                      className="form-input"
                      min={MIN_PACKETS}
                      max={MAX_PACKETS}
                      step={1}
                      value={packets}
                      onChange={(e) => { setPackets(e.target.value); clearError("max_packets"); }}
                      disabled={blocked}
                      aria-invalid={errors.max_packets ? true : undefined}
                      aria-describedby={errors.max_packets ? "pcap-pkt-err" : "pcap-pkt-hint"}
                    />
                    <span className="form-hint" id="pcap-pkt-hint">Up to {fmtPackets(MAX_PACKETS)}.</span>
                    {errors.max_packets && <span className="form-hint ddp-bad" id="pcap-pkt-err">{errors.max_packets}</span>}
                  </div>
                </div>
              </Step>

              <Step n={4} title={useSaved ? "Device login" : "Your device login"}>
                {savedLogin !== "" && (
                  <p className="ddp-note pcap-start-row" data-testid="pcap-saved-login">
                    <span>
                      {useSaved
                        ? <>Signs in as <span className="mono">{savedLogin}</span>, {typedEarlier ? "the login you typed earlier." : correlix ? "your Correlix sign-in." : "the account saved for captures. The audit log names you."}</>
                        : "Signs in as you."}
                    </span>
                    <button type="button" className="btn" disabled={blocked} onClick={() => setOwnLogin(useSaved)}>
                      {!useSaved ? (typedEarlier ? "Use the earlier login" : correlix ? "Use my Correlix sign-in" : "Use the saved account") : typedEarlier || correlix ? "Use another login" : "Use my own login"}
                    </button>
                  </p>
                )}
                {!useSaved && (<>
                <div className="seg-mini pcap-seg" role="radiogroup" aria-label="Sign in to the device with">
                  {[false, true].map((k) => (
                    <button key={String(k)} type="button" role="radio" aria-checked={login.useKey === k} disabled={blocked}
                      className={login.useKey === k ? "on" : ""} onClick={() => editLogin({ useKey: k }, "secret")}>
                      {k ? "Private key" : "Password"}
                    </button>
                  ))}
                </div>
                <div className="pcap-limits">
                  <div className="form-field">
                    <label className="form-label" htmlFor="pcap-user">Device username</label>
                    <input
                      id="pcap-user"
                      type="text"
                      className="form-input"
                      value={login.username}
                      autoComplete="off"
                      spellCheck={false}
                      onChange={(e) => editLogin({ username: e.target.value }, "username")}
                      disabled={blocked}
                      aria-invalid={errors.username ? true : undefined}
                      aria-describedby={errors.username ? "pcap-user-err" : undefined}
                    />
                    {errors.username && <span className="form-hint ddp-bad" id="pcap-user-err">{errors.username}</span>}
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="pcap-secret">{login.useKey ? "Passphrase (optional)" : "Device password"}</label>
                    <input
                      id="pcap-secret"
                      type="password"
                      className="form-input"
                      value={login.useKey ? login.passphrase : login.password}
                      autoComplete="off"
                      onChange={(e) => editLogin(login.useKey ? { passphrase: e.target.value } : { password: e.target.value }, "secret")}
                      disabled={blocked}
                      aria-invalid={errors.secret && !login.useKey ? true : undefined}
                      aria-describedby={errors.secret && !login.useKey ? "pcap-secret-err" : "pcap-login-hint"}
                    />
                    {errors.secret && !login.useKey && <span className="form-hint ddp-bad" id="pcap-secret-err">{errors.secret}</span>}
                  </div>
                </div>
                {login.useKey && (
                  <div className="form-field">
                    <label className="form-label" htmlFor="pcap-key">Private key</label>
                    <textarea
                      id="pcap-key"
                      rows={4}
                      className="form-input mono"
                      value={login.key}
                      placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                      autoComplete="off"
                      spellCheck={false}
                      onChange={(e) => editLogin({ key: e.target.value }, "secret")}
                      disabled={blocked}
                      aria-invalid={errors.secret ? true : undefined}
                      aria-describedby={errors.secret ? "pcap-key-err" : "pcap-login-hint"}
                    />
                    {errors.secret && <span className="form-hint ddp-bad" id="pcap-key-err">{errors.secret}</span>}
                  </div>
                )}
                <span className="form-hint" id="pcap-login-hint">{capability?.login_kept ? LOGIN_KEPT_HINT : LOGIN_HINT}</span>
                </>)}
              </Step>

              <Step n={5} title="Start">
                <p className="ddp-note" data-testid="pcap-summary">
                  {summary}
                  {capability?.format === "text" && <span data-testid="pcap-text-only"> {TEXT_ONLY_MESSAGE}</span>}
                </p>
                <div className="pcap-start-row">
                  <button
                    type="submit"
                    className="btn accent"
                    disabled={blocked}
                    aria-label={`Start a packet capture on ${deviceLabel}`}
                  >
                    {busy ? "Starting…" : "Start capture"}
                  </button>
                </div>
                {canWrite === false && <p className="ddp-note" role="status">{NO_PERMISSION_MESSAGE}</p>}
              </Step>
            </ol>
          </form>
        )}
      </Section>

      {/* ── 2. the live status while a capture runs ────────────────────── */}
      {running && (
        <Section
          title="Capture running"
          id="pcap-live-h"
          testId="pcap-live"
          meta={<StatusChip kind="info" label="Running" title={STATUS_HELP.running} />}
        >
          <div className="ddp-section-body pcap-live">
            <p className="ddp-note">
              Capturing on <span className="mono">{running.interface}</span> · {elapsedS} s so far · {fmtPackets(running.packets)} packets
              {limits ? ` · stops at ${limits.duration_s} s or ${fmtPackets(limits.max_packets)} packets` : ""}.
            </p>
            {pct !== null && (
              <div
                className="pcap-progress"
                role="progressbar"
                aria-label="Capture time used"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={pct}
              >
                <span style={{ width: `${pct}%` }} />
              </div>
            )}
            <p className="ddp-note ddp-muted">The form is paused until it finishes. This page checks every {POLL_INTERVAL_MS / 1000} s.</p>
          </div>
        </Section>
      )}

      {/* Live region: every status change an operator needs is announced here. */}
      <p
        className={`ddp-note pcap-notice${notice ? " on" : ""}${notice?.tone === "bad" ? " ddp-bad" : ""}`}
        role="status"
        aria-live="polite"
      >
        {notice?.text ?? ""}
      </p>

      {/* ── 3. history ─────────────────────────────────────────────────── */}
      <Section
        title="Capture history"
        id="pcap-hist-h"
        testId="pcap-history"
        meta={`${items.length} capture${items.length === 1 ? "" : "s"}`}
      >
        {items.length === 0 ? (
          <p className="cc-empty">No capture has run on this device.</p>
        ) : (
          <div className="ddp-table-scroll">
            <table className="ddp-table" aria-label={`Packet captures for ${deviceLabel}`}>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Interface</th>
                  <th scope="col">Filter</th>
                  <th scope="col" className="num">Packets / size</th>
                  <th scope="col" className="num">Duration</th>
                  <th scope="col">Status</th>
                  <th scope="col"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {items.map((c) => {
                  const st = pcapStatusOf(c.status);
                  return (
                    <tr key={c.capture_id}>
                      {/* Untrusted ids/names — escaped React text nodes. */}
                      <th scope="row">
                        <div>{c.started_at ? fmtDateTime(c.started_at) : "—"}</div>
                        <div className="mono ddp-muted pcap-id" title={`Capture ${c.capture_id}`}>{c.capture_id}</div>
                      </th>
                      <td className="mono">{c.interface}</td>
                      <td className="mono pcap-filter-cell">{fmtFilter(c.filter)}</td>
                      <td className="num">
                        <div>{fmtPackets(c.packets)}</div>
                        <div className="ddp-muted">{fmtBytes(c.bytes)}</div>
                      </td>
                      <td className="num">{st === "running" ? `${elapsedS} s…` : fmtElapsed(c.started_at, c.ended_at)}</td>
                      <td>
                        <StatusChip kind={STATUS_KIND[st]} label={STATUS_LABEL[st]} title={c.error || STATUS_HELP[st]} />
                        {c.error && <p className="ddp-note ddp-bad pcap-row-error">{c.error}</p>}
                      </td>
                      <td className="ddp-cell-action">
                        <div className="pcap-actions">
                          {canDownload(c) ? (
                            <button
                              type="button"
                              className="btn pcap-file"
                              onClick={() => { void download(c); }}
                              disabled={canWrite === false}
                              title={c.format === "text" ? "Download this text file" : "Download this Wireshark capture file"}
                              aria-label={`Download ${shortFileName(c)}, ${fmtBytes(c.bytes)}, capture ${c.capture_id}`}
                            >
                              <Icon name={c.format === "text" ? "file" : "packets"} size={22} /><span>{shortFileName(c)}</span>
                            </button>
                          ) : (
                            <span className="ddp-muted">
                              {st === "running" ? "Still capturing" : st === "expired" ? "File expired" : "Nothing to download"}
                            </span>
                          )}
                          {canWrite !== false && (
                            confirmId === c.capture_id ? (
                              <>
                                <button
                                  type="button" className="btn danger" disabled={busy}
                                  aria-label={`Confirm deleting capture ${c.capture_id}`}
                                  onClick={() => { void remove(c); }}
                                >
                                  Confirm delete
                                </button>
                                <button
                                  type="button" className="btn"
                                  aria-label={`Cancel deleting capture ${c.capture_id}`}
                                  onClick={() => setConfirmId(null)}
                                >
                                  Cancel
                                </button>
                              </>
                            ) : (
                              <button
                                type="button" className="btn"
                                aria-label={`Delete capture ${c.capture_id}`}
                                onClick={() => setConfirmId(c.capture_id)}
                              >
                                Delete
                              </button>
                            )
                          )}
                        </div>
                        {confirmId === c.capture_id && (
                          <p className="ddp-note" role="status">
                            Deleting {c.capture_id} removes the capture file for everyone. This cannot be undone.
                          </p>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </div>
  );
}
