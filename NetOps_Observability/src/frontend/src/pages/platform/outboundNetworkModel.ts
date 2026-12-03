// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// outboundNetworkModel — pure helpers for Platform → Configuration → Outbound
// network (internal/egress). The server is the authority on every rule; these
// mirror the common mistakes so the page can name them before a round trip.

import type { EgressCertInfo, EgressProbeResult, EgressStatus, OutboundNetworkView } from "../../services/api";

export const OUTBOUND_DOC = "/docs/administration/outbound-network";

/** "Connect directly to" entries: commas, spaces or new lines between them. */
export function parseNoProxy(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of text.split(/[\s,]+/)) {
    let e = raw.trim().toLowerCase();
    if (e.startsWith("*.")) e = e.slice(1);
    if (e && !seen.has(e)) {
      seen.add(e);
      out.push(e);
    }
  }
  return out;
}

const HOST_RE = /^\.?[a-z0-9_-]+(\.[a-z0-9_-]+)*(:\d{1,5})?$/;
const IP_OR_CIDR_RE = /^[0-9a-f:.]+(\/\d{1,3})?$/;

/** The mistake in one "connect directly" entry, or "". */
export function noProxyProblem(e: string): string {
  if (e === "*") return "";
  if (e.length > 253) return "too long";
  if (HOST_RE.test(e) || IP_OR_CIDR_RE.test(e)) return "";
  return "not a host name, .domain, IP address or CIDR range";
}

/** The mistake in a proxy address, or "". Mirrors egress.ParseProxyURL. */
export function proxyProblem(raw: string): string {
  const v = raw.trim();
  if (!v) return "Enter the proxy address, or choose to connect directly.";
  const withScheme = v.includes("://") ? v : `http://${v}`;
  let u: URL;
  try {
    u = new URL(withScheme);
  } catch {
    return "Write it like http://proxy.example.com:3128.";
  }
  if (u.username || u.password) return "Put the user name and password in their own fields, not in the address.";
  if (u.protocol !== "http:" && u.protocol !== "https:") return "Use http:// or https:// (SOCKS proxies are not supported).";
  if ((u.pathname && u.pathname !== "/") || u.search || u.hash) return "Only a scheme, a host and a port — no path.";
  return "";
}

/** Where the proxy in force comes from, in one sentence. */
export function sourceLine(s: EgressStatus): string {
  switch (s.proxy_source) {
    case "settings":
      return `In use now: the proxy saved here (${s.proxy_in_use}).`;
    case "install":
      return `In use now: the installation's proxy (${s.proxy_in_use || s.http_proxy_in_use}).`;
    default:
      return "In use now: no proxy — Correlix connects directly.";
  }
}

/** One line per destination test outcome, for the result panel heading. */
export function probeHeadline(r: EgressProbeResult): string {
  if (r.ok) return r.inspection_detected ? "Connected — TLS inspection detected (trusted)" : "Connected";
  switch (r.kind) {
    case "tls_untrusted":
      return r.inspection_detected ? "TLS inspection detected — certificate not trusted" : "Certificate not trusted";
    case "proxy":
      return "Proxy error";
    case "dns":
      return "Name not resolved (DNS)";
    case "tcp":
      return "Could not connect (TCP)";
    case "timeout":
      return "Timed out";
    case "blocked":
      return "Refused: private address";
    case "tls_hostname":
      return "Certificate is for another name";
    case "tls_expired":
      return "Certificate expired";
    default:
      return "TLS handshake failed";
  }
}

/** Hex digits only, upper case. */
function hexOnly(s: string): string {
  return s.replace(/[^0-9a-f]/gi, "").toUpperCase();
}

/**
 * The administrator confirms "Trust this CA" by typing the LAST 8 hex digits
 * (4 bytes) of the fingerprint shown — enough to make them read it against
 * what their security team gave them, short enough to type.
 */
export function confirmMatches(typed: string, fingerprint: string): boolean {
  const t = hexOnly(typed);
  const fp = hexOnly(fingerprint);
  return t.length >= 8 && fp.endsWith(t);
}

/** The last 4 bytes of a fingerprint, as shown in the confirm prompt. */
export function fingerprintTail(fp: string): string {
  return fp.split(":").slice(-4).join(":");
}

/** "Versa Intermediate CA (Versa Networks Inc)". */
export function certName(c: Pick<EgressCertInfo, "subject_cn" | "subject_org">): string {
  return c.subject_org ? `${c.subject_cn} (${c.subject_org})` : c.subject_cn;
}

/** A private key pasted into the CA box — refused before it is sent. */
export function pemHasPrivateKey(text: string): boolean {
  return /PRIVATE KEY-----/.test(text);
}

/** Destinations grouped by feature, in catalogue order. */
export function groupDestinations(v: Pick<OutboundNetworkView, "destinations">): Array<[string, OutboundNetworkView["destinations"]]> {
  const groups = new Map<string, OutboundNetworkView["destinations"]>();
  for (const d of v.destinations) {
    const g = groups.get(d.feature) ?? [];
    g.push(d);
    groups.set(d.feature, g);
  }
  return [...groups.entries()];
}
