// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// OverviewPanels — the six sections of the Security Overview (owner design,
// approved 2026-12-03), each rendering one part of GET /api/security/overview.
//
// The honesty rules are structural here:
//  · a section whose source could not be read renders the REASON in words and
//    no number at all — there is no code path that turns it into a zero;
//  · an item whose producer does not exist yet renders as a quiet "Coming
//    with <feature>" line, never as a count;
//  · counts only — nothing on this page says "compliant", "secure" or a %;
//  · vendor and device text (advisory titles, fixes, reasons) is DATA and is
//    rendered as escaped React text, never as HTML.
//
// What a panel MEANS lives behind its (i) — ai/skills/explain/sec.overview-*.md.

import type { ReactNode } from "react";
import type {
  SecOverview, SecOverviewAdvisories, SecOverviewCoverageRow, SecOverviewDrift,
  SecOverviewFix, SecOverviewHardening, SecOverviewNotification,
} from "../../services/api";
import { StatusChip } from "../../components/kit";
import AskIris from "../../components/AskIris";
import { fmtDateTime } from "../../lib/time";
import {
  LINKS, NOTIFICATIONS_ANCHOR, ageOf, attentionCopy, attentionSub, coverageUnit, coverageWords,
  deliveredWords, fixHref, fixLine, missingWords, severityKind, sevLabel, sourceWords,
} from "./overviewModel";

const num = (n: number) => n.toLocaleString();

/** One labelled number in a panel's headline row. */
function Figure({ value, label, tone }: { value: number; label: string; tone?: "bad" }) {
  return (
    <div className="sec-ov-fig" data-tone={tone && value > 0 ? tone : undefined}>
      <span className="sec-ov-fig-n">{num(value)}</span>
      <span className="sec-ov-fig-l">{label}</span>
    </div>
  );
}

function Unread({ what, state }: { what: string; state: string }) {
  return <p className="sec-line sec-ov-unread" role="status">{what}: {sourceWords(state)}</p>;
}

// ── 1. Needs attention now ───────────────────────────────────────────────────

export function AttentionStrip({ items }: { items: SecOverview["attention"] }) {
  const live = items.filter((i) => i.state !== "coming");
  const coming = items.filter((i) => i.state === "coming");
  const scrollTo = (id: string) => document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
  return (
    <section className="sec-ov" aria-labelledby="sec-ov-attn-h">
      <div className="sec-ov-h">
        <h2 id="sec-ov-attn-h">Needs attention now</h2>
        <AskIris topic="sec.overview-attention" label="Needs attention now" />
      </div>
      <ul className="sec-ov-attn">
        {live.map((it) => {
          const c = attentionCopy(it.key);
          const ok = it.state === "ok" && typeof it.count === "number";
          const body = (
            <>
              <span className="sec-ov-attn-n" data-tone={ok && (it.count ?? 0) > 0 ? "bad" : undefined}>
                {ok ? num(it.count ?? 0) : "—"}
              </span>
              <span className="sec-ov-attn-l">{c.label}</span>
              <span className="sec-line">{attentionSub(it) || " "}</span>
            </>
          );
          return (
            <li key={it.key} data-key={it.key} data-state={it.state}>
              {ok && c.href ? (
                <a className="sec-ov-attn-item" href={c.href}>{body}</a>
              ) : ok && c.anchor ? (
                <button type="button" className="sec-ov-attn-item" onClick={() => scrollTo(c.anchor!)}>{body}</button>
              ) : (
                <div className="sec-ov-attn-item">{body}</div>
              )}
            </li>
          );
        })}
      </ul>
      {coming.length > 0 && (
        <ul className="sec-ov-coming" aria-label="Not tracked yet">
          {coming.map((it) => (
            <li key={it.key} data-key={it.key}>
              {attentionCopy(it.key).label} · {attentionSub(it)}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

// ── 2. Advisories ────────────────────────────────────────────────────────────

function feedLine(p: SecOverviewAdvisories): string {
  const f = p.feed;
  if (f.state === "disabled") return "Advisory sync is turned off";
  if (f.state === "never_synced" || !f.last_success) return `Advisory feeds: ${f.sources} sources, not synced yet`;
  return `Advisory feeds: ${f.sources} sources, last sync ${ageOf(f.last_success)}`;
}

export function AdvisoriesPanel({ p }: { p: SecOverviewAdvisories }) {
  return (
    <section className="sec-ov" aria-labelledby="sec-ov-adv-h">
      <div className="sec-ov-h">
        <h2 id="sec-ov-adv-h">Advisories</h2>
        <AskIris topic="sec.overview-advisories" label="Advisories" />
        <a className="sec-ov-link" href={LINKS.advisories}>Advisories &amp; Exposures ›</a>
      </div>
      {p.state !== "ok" ? <Unread what="Advisories" state={p.state} /> : (
        <>
          <div className="sec-ov-figs">
            <Figure value={p.critical} label="Critical" tone="bad" />
            <Figure value={p.kev} label="Known exploited" tone="bad" />
            <Figure value={p.affected_devices} label="Affected devices" />
            <Figure value={p.exposed_devices} label="Exposed devices" />
          </div>
          <p className="sec-line" data-testid="sec-ov-exposure">
            Matches: {num(p.exposure.exposed)} exposed · {num(p.exposure.not_configured)} feature not configured · {num(p.exposure.not_checked)} not checked
          </p>
          {p.top.length === 0 ? (
            <div className="empty">No open advisories on your devices.</div>
          ) : (
            <div className="sec-ov-tablewrap">
              <table className="ds-table sec-ov-table" aria-label="Top advisories">
                <thead>
                  <tr><th scope="col">Advisory</th><th scope="col">CVSS</th><th scope="col">Severity</th><th scope="col">Devices</th></tr>
                </thead>
                <tbody>
                  {p.top.map((a) => (
                    <tr key={`${a.source}/${a.advisory_id}`}>
                      <td>
                        <span className="sec-ov-title">{a.title || a.advisory_id}</span>
                        <span className="sec-line sec-ov-id">{a.advisory_id}</span>
                      </td>
                      <td className="sec-ov-numcell">{a.cvss > 0 ? a.cvss.toFixed(1) : "—"}</td>
                      <td>
                        <span className="sec-ov-chips">
                          <StatusChip kind={severityKind(a.critical ? "critical" : a.severity)} label={a.critical ? "Critical" : sevLabel(a.severity)} />
                          {a.kev && <StatusChip kind="bad" label="KEV" title="Listed in the CISA Known Exploited Vulnerabilities catalog" />}
                        </span>
                      </td>
                      <td className="sec-ov-numcell">{num(a.devices)}{a.exposed > 0 ? ` (${num(a.exposed)} exposed)` : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="sec-line" data-testid="sec-ov-feed">
            {feedLine(p)}
            {p.feed.unreachable.length > 0 && <> · unreachable: {p.feed.unreachable.join(", ")}</>}
          </p>
          {p.partial && <p className="sec-line">Top list from the first 1,000 devices.</p>}
        </>
      )}
    </section>
  );
}

// ── 3. Configuration ─────────────────────────────────────────────────────────

function DriftBlock({ d }: { d: SecOverviewDrift }) {
  if (d.state !== "ok") return <Unread what="Configuration drift" state={d.state} />;
  return (
    <>
      <div className="sec-ov-figs">
        <Figure value={d.drifted} label="Drifted from golden" tone="bad" />
        <Figure value={d.in_sync} label="In sync" />
        <Figure value={d.unknown} label="Not checked" />
        <Figure value={d.no_baseline} label="No golden yet" />
      </div>
      <p className="sec-line" data-testid="sec-ov-drift-line">
        {d.drifted > 0 && d.oldest_drift_since ? <>Drifted since {fmtDateTime(d.oldest_drift_since)} · </> : null}
        Last sync check {ageOf(d.last_checked)}
        {d.partial && <> · first 5,000 devices</>}
      </p>
      {d.unknown_reasons.length > 0 && (
        <ul className="sec-ov-reasons" aria-label="Why sync was not checked">
          {d.unknown_reasons.map((r) => (
            <li key={r.reason}><span className="sec-ov-reason-n">{num(r.devices)}</span> {r.reason}</li>
          ))}
        </ul>
      )}
    </>
  );
}

function HardeningBlock({ h }: { h: SecOverviewHardening }) {
  if (h.state !== "ok") return <Unread what="Hardening controls" state={h.state} />;
  return (
    <>
      <div className="sec-ov-figs">
        <Figure value={h.failing_controls} label="Failing controls" tone="bad" />
        <Figure value={h.devices_affected} label="Devices affected" />
        <Figure value={h.critical_controls} label="Critical controls" tone="bad" />
      </div>
      <p className="sec-line" data-testid="sec-ov-hardening-line">
        {typeof h.assessed === "number" && typeof h.total === "number"
          ? <>Assessed {num(h.assessed)} of {num(h.total)} devices · </>
          : null}
        Last assessment {h.last_assessed ? ageOf(h.last_assessed) : "not run yet"}
        {h.partial && <> · first 2,000 failing findings</>}
      </p>
    </>
  );
}

export function ConfigurationPanel({ drift, hardening }: { drift: SecOverviewDrift; hardening: SecOverviewHardening }) {
  return (
    <section className="sec-ov" aria-labelledby="sec-ov-cfg-h">
      <div className="sec-ov-h">
        <h2 id="sec-ov-cfg-h">Configuration</h2>
        <AskIris topic="sec.overview-configuration" label="Configuration" />
      </div>
      <div className="sec-ov-sub-h">
        <h3>Golden configuration</h3>
        <a className="sec-ov-link" href={LINKS.drift}>Config Drift ›</a>
      </div>
      <DriftBlock d={drift} />
      <div className="sec-ov-sub-h">
        <h3>Hardening controls</h3>
        <a className="sec-ov-link" href={LINKS.compliance}>Compliance ›</a>
      </div>
      <HardeningBlock h={hardening} />
    </section>
  );
}

// ── 4. Top fixes ─────────────────────────────────────────────────────────────

function FixWhat({ f }: { f: SecOverviewFix }) {
  return (
    <>
      <span className="sec-ov-title">{f.title}</span>
      <span className="sec-ov-chips">
        <StatusChip kind={severityKind(f.severity)} label={sevLabel(f.severity)} />
        {f.kev && <StatusChip kind="bad" label="KEV" title="Listed in the CISA Known Exploited Vulnerabilities catalog" />}
        {f.kind === "advisory" && !f.exposed && <StatusChip kind="neutral" label="Exposure not checked" />}
      </span>
    </>
  );
}

export function TopFixes({ fixes }: { fixes: SecOverview["fixes"] }) {
  return (
    <section className="sec-ov" aria-labelledby="sec-ov-fix-h">
      <div className="sec-ov-h">
        <h2 id="sec-ov-fix-h">Top fixes</h2>
        <AskIris topic="sec.overview-fixes" label="Top fixes" />
      </div>
      {fixes.items.length === 0 ? (
        <div className="empty">{fixes.missing.length > 0 ? "Nothing ranked from the sources read." : "Nothing to fix from the checks that ran."}</div>
      ) : (
        <div className="sec-ov-tablewrap">
          <table className="ds-table sec-ov-table" aria-label="Top fixes">
            <thead>
              <tr><th scope="col">#</th><th scope="col">What</th><th scope="col">Devices</th><th scope="col">Fix</th><th scope="col"><span className="sr-only">Open</span></th></tr>
            </thead>
            <tbody>
              {fixes.items.map((f, i) => (
                <tr key={`${f.kind}/${f.source ?? ""}/${f.id ?? f.title}`}>
                  <td className="sec-ov-numcell">{i + 1}</td>
                  <td><FixWhat f={f} /></td>
                  <td className="sec-ov-numcell">{num(f.devices)}</td>
                  <td className={f.fix_kind === "configure" ? "sec-ov-fix sec-mono" : "sec-ov-fix"}>{fixLine(f)}</td>
                  <td><a className="sec-ov-link" href={fixHref(f)} aria-label={`Open ${f.title}`}>Open ›</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {fixes.missing.length > 0 && (
        <p className="sec-line" role="status">Not included, could not be read: {missingWords(fixes.missing)}</p>
      )}
    </section>
  );
}

// ── 5. Recent security notifications ─────────────────────────────────────────

function Acked({ n }: { n: SecOverviewNotification }) {
  if (!n.acked_at) return <span className="sec-line">Not acknowledged</span>;
  return <>{n.acked_by || "a user"} · {fmtDateTime(n.acked_at)}</>;
}

export function RecentNotifications({ n }: { n: SecOverview["notifications"] }) {
  return (
    <section className="sec-ov" id={NOTIFICATIONS_ANCHOR} aria-labelledby="sec-ov-ntf-h">
      <div className="sec-ov-h">
        <h2 id="sec-ov-ntf-h">Recent security notifications</h2>
        <AskIris topic="sec.overview-notifications" label="Recent security notifications" />
      </div>
      {n.state !== "ok" ? <Unread what="Security notifications" state={n.state} /> : n.items.length === 0 ? (
        <div className="empty">No security notifications yet.</div>
      ) : (
        <div className="sec-ov-tablewrap">
          <table className="ds-table sec-ov-table" aria-label="Recent security notifications">
            <thead>
              <tr><th scope="col">When</th><th scope="col">What</th><th scope="col">Severity</th><th scope="col">Delivery</th><th scope="col">Acknowledged</th></tr>
            </thead>
            <tbody>
              {n.items.map((e) => (
                <tr key={e.id}>
                  <td className="sec-ov-nowrap">{fmtDateTime(e.when)}</td>
                  <td>
                    <span className="sec-ov-title">{e.what}</span>
                    {e.device && <span className="sec-line sec-ov-id">{e.device}</span>}
                  </td>
                  <td>
                    <span className="sec-ov-chips">
                      <StatusChip kind={severityKind(e.severity)} label={sevLabel(e.severity)} />
                      {e.state === "resolved" && <StatusChip kind="resolved" label="Resolved" />}
                    </span>
                  </td>
                  <td>{deliveredWords(e.delivered)}</td>
                  <td><Acked n={e} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// ── 6. Coverage ──────────────────────────────────────────────────────────────

export function CoveragePanel({ rows, children }: { rows: SecOverviewCoverageRow[]; children?: ReactNode }) {
  return (
    <section className="sec-ov" aria-labelledby="sec-ov-cov-h">
      <div className="sec-ov-h">
        <h2 id="sec-ov-cov-h">What was not checked</h2>
        <AskIris topic="sec.overview-coverage" label="What was not checked" />
      </div>
      {rows.length === 0 ? (
        <div className="empty">No gaps reported by the checks.</div>
      ) : (
        <ul className="sec-ov-cov" aria-label="Coverage gaps">
          {rows.map((r, i) => {
            const w = coverageWords(r);
            return (
              <li key={`${r.key}-${i}`} data-key={r.key}>
                <span className="sec-ov-reason-n">{w.count}</span>
                <span className="sec-ov-cov-unit">{coverageUnit(r)}</span>
                <span className="sec-ov-cov-why">{w.reason}</span>
              </li>
            );
          })}
        </ul>
      )}
      {children}
    </section>
  );
}
