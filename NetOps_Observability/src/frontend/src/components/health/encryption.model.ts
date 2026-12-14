// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// encryption.model — what the "Encryption and certificates" card on Stack Health
// says. Each row is a certificate the server read off the wire. A service that
// did not answer and a service that answered without a certificate are different
// problems and never share a word.

import type { CertificateState, CertificateStatus, EncryptionHealth, SecurityCheck } from "../../services/api";
import type { StatusKind } from "../kit";

export const ENCRYPTION_DOC = "/docs/deploy/enable-tls";

const STATE: Record<CertificateState, { kind: StatusKind; text: string }> = {
  valid: { kind: "ok", text: "Valid" },
  expiring: { kind: "warn", text: "Expires soon" },
  expired: { kind: "bad", text: "Expired" },
  no_certificate: { kind: "bad", text: "No certificate" },
  unreachable: { kind: "neutral", text: "No answer" },
  not_checked: { kind: "neutral", text: "Not checked yet" },
};

/** The checked shape of the answer, or null when it cannot be read. An unknown
 *  state reads as "Not checked yet", never as valid. */
export function readEncryption(raw: unknown): EncryptionHealth | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.enabled !== "boolean" || !Array.isArray(r.endpoints)) return null;
  const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
  const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);
  return {
    enabled: r.enabled,
    endpoints: r.endpoints.filter(obj).map((e): CertificateStatus => ({
      name: str(e.name) ?? "",
      label: str(e.label) ?? str(e.name) ?? "Unnamed service",
      dashboard: e.dashboard === true,
      state: typeof e.state === "string" && e.state in STATE ? (e.state as CertificateState) : "not_checked",
      not_after: str(e.not_after),
      checked_at: str(e.checked_at),
    })),
    findings: Array.isArray(r.findings)
      ? r.findings.filter(obj).map((f): SecurityCheck => ({
        rule: str(f.rule) ?? "", control: str(f.control) ?? "", severity: str(f.severity) ?? "",
      }))
      : undefined,
  };
}

export const certificateState = (s: CertificateState): { kind: StatusKind; text: string } => STATE[s];

/** "Jan 3, 2027", or null when there is no readable date. */
export function expiryDay(iso: string | undefined): string | null {
  const t = iso ? new Date(iso) : null;
  if (!t || Number.isNaN(t.getTime())) return null;
  return t.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
}

/** The oldest check on the list: the one that says how current the list is. */
export function oldestCheck(rows: CertificateStatus[]): string | null {
  const seen = rows.map((r) => r.checked_at).filter((x): x is string => !!x).sort();
  return seen[0] ?? null;
}

const RANK: CertificateState[] = ["expired", "no_certificate", "expiring", "unreachable", "not_checked", "valid"];

/** Problems first; the server's order within the same state. */
export function sortCertificates(rows: CertificateStatus[]): CertificateStatus[] {
  return [...rows].sort((a, b) => RANK.indexOf(a.state) - RANK.indexOf(b.state));
}

// What each server check means to the person reading, and what they do about it.
// The server's own text names settings and files, which is for support.
type Fix = "encrypt" | "installer" | "gnmi";
const FIX_TEXT: Record<Fix, string> = {
  encrypt: "Turn on encryption with the installer.",
  installer: "Run the installer again. It creates the missing setting.",
  gnmi: "Add the certificate authority to each gNMI target.",
};
const CHECKS: Record<string, { text: string; fix: Fix }> = {
  "TLS-001": { text: "The Correlix server accepts unencrypted connections.", fix: "encrypt" },
  "TLS-002": { text: "The Correlix server does not ask other services for a certificate.", fix: "encrypt" },
  "TLS-003": { text: "Any internal certificate is accepted, not only the expected one.", fix: "encrypt" },
  "SEC-001": { text: "Stored passwords and keys are not sealed.", fix: "encrypt" },
  "SEC-002": { text: "The internal certificate authority's key is not sealed.", fix: "encrypt" },
  "SEC-003": { text: "Development passwords are allowed.", fix: "installer" },
  "SEC-004": { text: "Sign-in sessions use a development key.", fix: "installer" },
  "CRED-001": { text: "A service password is carried in a web address.", fix: "installer" },
  "STORE-001": { text: "Search traffic is not encrypted.", fix: "encrypt" },
  "STORE-002": { text: "Flow store traffic is not encrypted.", fix: "encrypt" },
  "STORE-003": { text: "Metrics traffic is not encrypted.", fix: "encrypt" },
  "STORE-004": { text: "Database traffic is not encrypted, or its certificate is not checked.", fix: "encrypt" },
  "STORE-005": { text: "The cache accepts connections without a password.", fix: "installer" },
  "APP-001": { text: "Correlation engine traffic is not encrypted.", fix: "encrypt" },
  "APP-002": { text: "Reports reach the PDF service unencrypted.", fix: "encrypt" },
  "DEV-001": { text: "gNMI accepts devices without a valid certificate.", fix: "gnmi" },
};

export interface CheckRow { rule: string; text: string; fix: string }

/** The failed checks to show. With encryption off, everything that turning it
 *  on fixes is one sentence at the top of the card, not a dozen rows. A check
 *  this page has no words for keeps the server's. */
export function checkRows(h: EncryptionHealth): CheckRow[] {
  return (h.findings ?? [])
    .filter((f) => h.enabled || CHECKS[f.rule]?.fix !== "encrypt")
    .map((f) => {
      const known = CHECKS[f.rule];
      return {
        rule: f.rule,
        text: known?.text ?? `Check failed: ${f.control || f.rule}.`,
        fix: known ? FIX_TEXT[known.fix] : "Contact support and quote the code.",
      };
    });
}
