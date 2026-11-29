// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// App Observability — shared UI primitives (#81 P3F).
//
// Every component here is built on the EXISTING design system — the `Chip` from
// noc.tsx, the `var(--*)` semantic tokens, and the `ds-*`/`cc-*` classes — so it
// inherits the app's fonts (Inter / Space Grotesk / IBM Plex Mono), theme colors,
// and light/dark switching for free. No new fonts, hex, or spacing are introduced.

import { ReactNode, useEffect } from "react";
import { Chip } from "../../components/noc";
import { PillSelect, StatusChip } from "../../components/kit";
import type { StatusKind } from "../../components/kit";
import { providerDescriptor, providerConsoleName } from "./providers";
import CloudGlyph from "../../components/CloudGlyph";
import type { Confidence, Health, RootDomain, AttrSource, UnderlayState, RcaDrawerModel, EvidenceCategory } from "./types";

// ── Origin (which cloud an investigation comes from) ─────────────────────────
// Registry-driven (providers.tsx): the SAME descriptor serves the connector
// gallery, the wizard and every origin cell, so a provider looks identical
// everywhere in the product — and a newly registered provider renders here
// with zero edits. The mark is decorative; the adjacent text carries the
// meaning, so a screen reader hears the provider name once rather than twice.
// originName keeps the pre-registry origin vocabulary: AWS, Azure, Google Cloud
// (short form for the compact clouds, full name for Google Cloud — the exact
// labels these cells always used).
function originName(p: string): string {
  const d = providerDescriptor(p);
  return p === "gcp" ? d.label : d.short;
}

const originShort = (p: string): string => (p === "—" ? "—" : providerDescriptor(p).short);

// The mark is the ORIGINAL Correlix cloud glyph (components/CloudGlyph.tsx).
// The providers' trademark logos this used to draw were removed by licence
// audit D5 (2026-09-04) — no brand colour, no brand asset, no implication of
// endorsement.
//
// It renders the UNTAGGED variant on purpose. The glyph family distinguishes
// providers by a small letter tag (AWS / AZ / GCP), but here the provider NAME
// is already printed immediately beside the mark at 14px: a tag would repeat
// that name, be illegible at this size, and break this module's rule that the
// mark stays decorative so a screen reader hears the provider once rather than
// twice. The tagged variants are for the topology/RCA canvases, where the glyph
// stands alone.
export function ProviderMark({ provider, size = 14 }: { provider: string; size?: number }) {
  if (provider === "—") return null;
  return <CloudGlyph size={size} />;
}

export function ProviderBadge({ provider, compact = false }: { provider: string; compact?: boolean }) {
  if (provider === "—") return null;
  return (
    <span className="ao-prov" title={originName(provider)}>
      <span className="ao-prov-mark" aria-hidden="true"><ProviderMark provider={provider} /></span>
      <span className="ao-prov-l">{compact ? originShort(provider) : originName(provider)}</span>
    </span>
  );
}

// Origin cells sit inside FIXED-HEIGHT virtualized table rows, so the cell can
// never wrap to a second line (wrapped badges paint over the row below — user
// report 2026-07-16). At most this many badges render; the rest collapse into
// a "+N" chip whose tooltip (like the cell's) lists every cloud in full.
const ORIGIN_MAX_BADGES = 2;

// The Origin cell for an investigation. Shows EVERY cloud actually present in the
// object's evidence (a genuinely multi-cloud incident lists them all — we never
// collapse it to a single "primary" cloud we did not measure). No cloud in the
// evidence is NOT an unknown: it is an on-prem / network investigation, and it
// says so, with a tooltip explaining that the evidence carried no cloud signal.
// Multi-cloud cells use the short provider names (AWS · Azure · GCP — the same
// vocabulary as the Accounts table) so two clouds fit on ONE line.
export function OriginCell({ providers }: { providers: string[] }) {
  if (!providers.length) {
    return (
      <span className="ao-muted" title="No cloud signal is attached to this investigation — its evidence is network / on-premises telemetry.">
        On-prem
      </span>
    );
  }
  const full = providers.map((p) => originName(p)).join(" + ");
  const compact = providers.length > 1;
  const shown = providers.slice(0, ORIGIN_MAX_BADGES);
  const extra = providers.length - shown.length;
  return (
    <span className="ao-provs" title={full}>
      {shown.map((p) => <ProviderBadge key={p} provider={p} compact={compact} />)}
      {extra > 0 && <span className="ao-prov ao-prov--more" title={full}>+{extra}</span>}
    </span>
  );
}

// ── States are kit StatusChips (visual language rules 2–4) ──────────────────
// Every state below is an icon + a word + one semantic colour; the accent is
// never a state colour (it marks only the selected item, the primary action,
// links and focus), and a descriptive value (which domain, which provider)
// stays neutral.

/** The cloud surface's older tone tokens, read as a kit status kind — so a
 *  table that still carries a token (readiness STATUS_META, data mode) renders
 *  the same StatusChip as everything else. */
export function toneKind(tone: string | undefined): StatusKind {
  switch (tone) {
    case "var(--ok)": case "var(--good)": return "ok";
    case "var(--warn)": return "warn";
    case "var(--crit)": case "var(--bad)": return "bad";
    case "var(--info)": case "var(--accent)": return "info";
    default: return "neutral";
  }
}

const cap = (s: string): string => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);

// Finding-category badge — the anti-black-box ledger. Contradicting is the
// alarm; discriminating (the differentiator) is information; missing stays
// neutral (an honest gap, not an alarm); recovery and grounded read positive.
const EV_CAT_META: Record<EvidenceCategory, { label: string; kind: StatusKind }> = {
  grounded: { label: "Grounded", kind: "confirmed" },
  contradicting: { label: "Contradicting", kind: "bad" },
  discriminating: { label: "Discriminating", kind: "info" },
  missing: { label: "Missing", kind: "unknown" },
  recovery: { label: "Recovery", kind: "resolved" },
};

export function EvidenceCategoryBadge({ category }: { category: EvidenceCategory }) {
  const m = EV_CAT_META[category];
  return <StatusChip kind={m.kind} label={m.label} title={`evidence: ${m.label.toLowerCase()}`} />;
}

// Confidence ladder. Confirmed is the positive state, suspected the amber one;
// "strong" is information (stronger than suspected, not yet confirmed); weak and
// unknown are neutral — visible, not alarming.
const CONF_KIND: Record<Confidence, StatusKind> = {
  confirmed: "confirmed", strong: "info", suspected: "suspected", weak: "neutral", unknown: "unknown",
};

export function ConfidenceBadge({ level, title }: { level: Confidence; title?: string }) {
  return <StatusChip kind={CONF_KIND[level] ?? "unknown"} label={cap(level)} title={title ?? `confidence: ${level}`} />;
}

const HEALTH_KIND: Record<Health, StatusKind> = {
  healthy: "healthy", degraded: "degraded", down: "down", unknown: "unknown",
};

export function HealthBadge({ status }: { status: Health }) {
  return <StatusChip kind={HEALTH_KIND[status] ?? "unknown"} label={cap(status)} />;
}

// Short, OFFICIAL labels — never truncate "DATABASE DEPENDE…". (Chip never clips; the
// .ao-root class keeps it on one line at a readable width.)
const ROOT_LABEL: Record<RootDomain, string> = {
  application: "Application", deployment: "Deployment", cloud_resource: "Cloud Resource",
  cloud_security_policy: "Cloud Policy", cloud_network: "Cloud Network",
  cloud_provider: "Cloud Provider", hybrid_underlay: "Hybrid Underlay",
  external_saas: "External SaaS", dns: "DNS", certificate_tls: "Certificate/TLS",
  identity_auth: "Identity/Auth", database_dependency: "Database", unknown: "Unknown",
};

// Which domain owns the incident is a DESCRIPTION, so it is a neutral chip
// (rule 4). The old per-domain hues read as states that were never measured.
export function RootDomainBadge({ domain }: { domain: RootDomain }) {
  return <span className="ao-root"><Chip label={ROOT_LABEL[domain]} /></span>;
}

// Underlay involvement → explicit text + tone (never a bare "—").
export function underlayDisplay(u: UnderlayState): { text: string; tone: string } {
  switch (u.kind) {
    case "none": return { text: "No impact", tone: "var(--ok)" };
    case "suspected": return { text: `Suspected: ${u.seam}`, tone: "var(--warn)" };
    case "confirmed": return { text: `Confirmed: ${u.seam}`, tone: "var(--crit)" };
    case "not_checked": return { text: "Not checked", tone: "var(--fg-subtle)" };
    default: return { text: "Unknown", tone: "var(--fg-subtle)" };
  }
}

export function UnderlayCell({ u }: { u: UnderlayState }) {
  const d = underlayDisplay(u);
  return <span className="ao-underlay"><StatusChip kind={toneKind(d.tone)} label={d.text} /></span>;
}

// Console pivot — the deep-link from a Correlix row into the provider's own
// console. The URL is server-built and re-validated at the mapping layer
// (safeConsoleUrl); an empty href renders nothing rather than a dead link.
// stopPropagation keeps the row's drawer from opening under the click.
export function consoleName(provider: string): string {
  return providerConsoleName(provider);
}

export function ConsoleLink({ href, label, compact }: { href: string; label: string; compact?: boolean }) {
  if (!href) return null;
  return (
    <a className={`ao-console-link${compact ? " is-compact" : ""}`} href={href}
      target="_blank" rel="noopener noreferrer" title={compact ? label : undefined}
      onClick={(e) => e.stopPropagation()}>
      {compact ? "↗" : <>{label} <span aria-hidden="true">↗</span></>}
    </a>
  );
}

// Identity pill — app name + the source that attributed it, so identity is never a
// bare label without its provenance.
const SRC_LABEL: Record<AttrSource, string> = {
  cloud_tag: "tag", cloud_graph: "graph", operator_catalog: "operator",
  firewall_appid: "firewall", domain: "domain", ip_catalog: "ip", unknown: "—",
};

export function AppIdentityPill({ app, source, confidence }: { app: string; source: AttrSource; confidence: Confidence }) {
  if (!app || confidence === "unknown") {
    return <span className="ao-unknown" title="no confident attribution">unknown</span>;
  }
  return (
    <span className="ao-pill" title={`attributed by ${SRC_LABEL[source]} · ${confidence}`}>
      <strong>{app}</strong>
      <span className="ao-pill-src">{SRC_LABEL[source]}</span>
    </span>
  );
}

// MetricCard — a NOC KPI tile: prominent number, small UPPERCASE label, optional
// trend subtext, and a subtle left severity accent (only when useful). All tokens.
export function MetricCard({ label, value, trend, sub, tone }: {
  label: string; value: ReactNode; trend?: ReactNode; sub?: ReactNode;
  tone?: "accent" | "good" | "warn" | "bad";
}) {
  const foot = trend ?? sub;
  return (
    <div className={`ao-card${tone ? " ao-card--" + tone : ""}`}>
      <div className="ao-card-l">{label}</div>
      <div className="ao-card-v">{value}</div>
      {foot != null && <div className="ao-card-s">{foot}</div>}
    </div>
  );
}

// CardGroup — a labelled operational group (Impact / Coverage / Change).
export function CardGroup({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="ao-group">
      <div className="ao-group-h">{title}</div>
      <div className="ao-group-cards">{children}</div>
    </section>
  );
}

export function EmptyState({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="ao-empty">
      <div className="ao-empty-t">{title}</div>
      {hint && <div className="ao-empty-h">{hint}</div>}
      {action}
    </div>
  );
}

// FilterBar — a thin row of labelled <select> chips, styled like the existing search.
export interface FilterDef {
  key: string;
  label: string;
  options: { value: string; label: string }[];
}

export function FilterBar({ filters, value, onChange, children }: {
  filters: FilterDef[];
  value: Record<string, string>;
  onChange: (key: string, v: string) => void;
  children?: ReactNode;
}) {
  return (
    <div className="ao-filterbar kit-toolbar">
      {filters.map((f) => (
        <PillSelect key={f.key} label={f.label} lead={f.label} value={value[f.key] ?? ""}
          onChange={(v) => onChange(f.key, v)}
          options={[{ value: "", label: "All" }, ...f.options]} />
      ))}
      {children}
    </div>
  );
}

// EvidenceDrawer — right-side panel (the shared ev-detail-scrim drawer), so an
// RCA/identity claim always shows its evidence + confidence + reason.
export function EvidenceDrawer({ title, subtitle, onClose, children }: { title: string; subtitle?: ReactNode; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="ev-detail-scrim" onClick={onClose}>
      <aside className="ev-detail ao-drawer" onClick={(e) => e.stopPropagation()}>
        <header className="ev-detail-h">
          <div>
            <div className="ao-drawer-t">{title}</div>
            {subtitle && <div className="ao-drawer-s">{subtitle}</div>}
          </div>
          <button className="ao-x" onClick={onClose} aria-label="Close">×</button>
        </header>
        <div className="ao-drawer-body">{children}</div>
      </aside>
    </div>
  );
}

// RcaDrawer — the right-side RCA/evidence panel opened from an impacted-app row.
// Always shows root domain + confidence + supporting AND contradicting evidence +
// the recommended next action, so a verdict is never a bare label.
export function RcaDrawer({ rca, onClose, onViewDetail, onOpenEvidence, onViewUnderlay }: {
  rca: RcaDrawerModel; onClose: () => void;
  onViewDetail: () => void; onOpenEvidence: () => void; onViewUnderlay: () => void;
}) {
  const supporting = rca.evidence.filter((e) => e.kind === "supporting");
  const contradicting = rca.evidence.filter((e) => e.kind === "contradicting");
  return (
    <EvidenceDrawer
      title={rca.app}
      subtitle={<span className="ao-drawer-badges"><HealthBadge status={rca.health} /><RootDomainBadge domain={rca.rootDomain} /><ConfidenceBadge level={rca.confidence} /></span>}
      onClose={onClose}
    >
      <div className="ao-rca-drawer">
        <div className="ao-rca-row"><span className="ao-rca-k">Likely root domain</span><span><RootDomainBadge domain={rca.rootDomain} /></span></div>
        <div className="ao-rca-row"><span className="ao-rca-k">Confidence</span><span><ConfidenceBadge level={rca.confidence} /></span></div>
        <div className="ao-rca-row"><span className="ao-rca-k">Recommended owner</span><span className="ao-rca-owner">{rca.recommendedOwner}</span></div>

        <div className="ao-ev-h">Supporting evidence</div>
        <ul className="ao-ev-list">
          {supporting.map((e, i) => <li key={i} className="ao-ev ao-ev--ok"><span className="ao-ev-i">✓</span>{e.text}</li>)}
        </ul>

        <div className="ao-ev-h">Contradicting evidence</div>
        <ul className="ao-ev-list">
          {contradicting.length
            ? contradicting.map((e, i) => <li key={i} className="ao-ev ao-ev--no"><span className="ao-ev-i">✕</span>{e.text}</li>)
            : <li className="ao-ev ao-muted"><span className="ao-ev-i">–</span>none above floor</li>}
        </ul>

        <div className="ao-next">
          <div className="ao-next-h">Recommended next action</div>
          <div className="ao-next-v">{rca.nextAction}</div>
        </div>

        <div className="ao-drawer-actions">
          <button className="ao-btn ao-btn--primary" onClick={onViewDetail}>View App Detail</button>
          <button className="ao-btn" onClick={onOpenEvidence}>Open Evidence</button>
          <button className="ao-btn" onClick={onViewUnderlay}>View Underlay Path</button>
        </div>
      </div>
    </EvidenceDrawer>
  );
}

// fmt helpers (shared by the tabs)
export const fmtBps = (n: number): string => {
  if (!n) return "—";
  const u = ["bps", "Kbps", "Mbps", "Gbps"]; let i = 0; let v = n;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
};
export const fmtBytes = (n: number): string => {
  if (!n) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
};
export const ago = (iso?: string): string => {
  if (!iso) return "—";
  const ms = Date.now() - new Date(iso).getTime();
  const m = Math.round(ms / 60000);
  if (m < 1) return "now"; if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60); if (h < 24) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
};
