// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RcaTickets — Administration → Incident response → RCA Tickets.
//
// Redesigned 2026-11-30 (owner: modern, less verbose, more intuitive; Fable
// real-world review). The page separates the two jobs it serves:
//
//   STATUS       — always on top: for each destination, is it connected, which
//                  rule governs it, and will a root cause open a ticket there
//                  (or, if not, why). A failure strip leads when any delivery
//                  failed. (rcaTickets/readiness.ts mirrors the server's rule
//                  resolution and the sweeper's no-connection skip.)
//   SETUP        — numbered: 1 Connect destinations → 2 Ticket rules (guided
//                  pop-ups for new/edit, a separate "Test a rule" pop-up).
//   DELIVERIES   — operational and never gated: failed first, tickets filed,
//                  history. Moves ABOVE setup while anything has failed.
//   VENDOR CASES — unnumbered: TAC escalation's connectors and routing, which
//                  serve escalation whether or not auto-ticketing runs.
//
// Removed on purpose (each verified against the server): "Sync now" (it swept
// the alert-incident integrations, not RCA tickets), "Sync this case" on every
// row (it acts on ServiceNow only and needs an open ticket — Deliveries now
// offers the retry that works for each row), the stat strips, and the ✓ on
// Deliveries (rows existing is not success).
//
// Gates are the sections' own (tenant-scoped: requirePerm + the caller's
// tenant); nothing here sends a tenant.
//
// Deep links: #/admin/ticketing/<status|destinations|rules|deliveries|cases>.
// The old #/admin/ticket-delivery lands on deliveries (nav alias).

import { useCallback, useEffect, useState } from "react";
import { api, type IncidentPolicy, type ItsmConfig } from "../../services/api";
import { operatorError } from "../../lib/errors";
import AdminPageHeader from "../../components/admin/AdminPageHeader";
import StepFlow, { type FlowStep } from "../../components/admin/StepFlow";
import { OutlinedButton, StatusChip } from "../../components/kit";
import ConnectorGlyph from "../../components/ConnectorGlyph";
import TicketRules from "./rcaTickets/TicketRules";
import Deliveries from "./rcaTickets/Deliveries";
import VendorCases from "./rcaTickets/VendorCases";
import { DESTINATIONS, connected, heldDestinations, readiness } from "./rcaTickets/readiness";
import { Note, Section } from "./rcaTickets/parts";

export const RCA_TICKET_SECTIONS = ["status", "destinations", "rules", "deliveries", "cases"] as const;
export type RcaTicketSection = (typeof RCA_TICKET_SECTIONS)[number];

/** The section a route names: #/admin/ticketing/<id>; anything else is "". */
export function sectionOf(hash: string): RcaTicketSection | "" {
  const seg = hash.replace(/^#\/?/, "").split("?")[0].split("/")[2] ?? "";
  return (RCA_TICKET_SECTIONS as readonly string[]).includes(seg) ? (seg as RcaTicketSection) : "";
}

export default function RcaTickets() {
  const [cfg, setCfg] = useState<ItsmConfig | undefined>(undefined);
  const [cfgErr, setCfgErr] = useState<string | null>(null);
  const [policies, setPolicies] = useState<IncidentPolicy[] | null>(null);
  const [running, setRunning] = useState<boolean | undefined>(undefined);
  const [rulesErr, setRulesErr] = useState<string | null>(null);
  const [deliveries, setDeliveries] = useState<{ failed: number; total: number } | null>(null);
  const [focus, setFocus] = useState<{ id: RcaTicketSection | ""; n: number }>({ id: "", n: 0 });

  const loadRules = useCallback(() => {
    api.incidentPolicies()
      .then((r) => { setPolicies(r.policies ?? []); setRunning(r.ticketing_running); setRulesErr(null); })
      .catch((e: unknown) => { setPolicies(null); setRulesErr(operatorError(e, "The ticket rules could not be read.")); });
  }, []);
  useEffect(() => {
    api.itsmConfig().then(setCfg).catch((e: unknown) => setCfgErr(operatorError(e, "The destinations could not be read.")));
    loadRules();
  }, [loadRules]);

  // Deep link: open the section and bring it into view.
  const goTo = useCallback((id: RcaTicketSection | "") => {
    if (!id) return;
    setFocus((f) => ({ id, n: f.n + 1 }));
    setTimeout(() => {
      const el = document.querySelector(id === "destinations" || id === "rules" ? `[data-step="${id}"]` : `[data-section="${id}"]`);
      el?.scrollIntoView?.({ block: "start", behavior: "smooth" });
    }, 0);
  }, []);
  useEffect(() => {
    const read = () => goTo(sectionOf(window.location.hash));
    read();
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, [goTo]);
  const focusN = (ids: RcaTicketSection[]) => (focus.id && ids.includes(focus.id) ? focus.n : 0);

  const rows = readiness(cfg, policies ?? [], running);
  const opening = rows.filter((r) => r.opens).length;
  const connectedCount = DESTINATIONS.filter((d) => connected(cfg, d.id)).length;
  const held = heldDestinations(policies ?? []);
  const failed = deliveries?.failed ?? 0;
  const statusReady = (cfg !== undefined || !!cfgErr) && policies !== null;

  const steps: FlowStep[] = [
    {
      id: "destinations",
      title: "Connect destinations",
      done: connectedCount > 0,
      status: cfg === undefined && !cfgErr ? undefined : `${connectedCount} of ${DESTINATIONS.length} connected`,
      render: () => (
        <div>
          {cfgErr && <Note tone="bad" role="alert">{cfgErr}</Note>}
          <ul className="rct-chips" aria-label="Destinations">
            {DESTINATIONS.map((d) => {
              const on = connected(cfg, d.id);
              return (
                <li key={d.id} className="rct-chip-row" data-testid={`dest-${d.id}`}>
                  <ConnectorGlyph connector={d.id} size={16} />
                  <span>{d.name}</span>
                  <StatusChip kind={on ? "ok" : "off"} label={on ? "Connected" : "Not connected"} />
                </li>
              );
            })}
          </ul>
          <a className="kit-obtn rct-link-btn" href="#/admin/integrations">Set up in Integrations</a>
        </div>
      ),
    },
    {
      id: "rules",
      title: "Ticket rules",
      done: policies !== null && running !== false && held.length === 0 && opening > 0,
      hasData: (policies?.length ?? 0) > 0,
      status: policies === null ? undefined : running === false ? "Ticketing is off" : held.length > 0 ? "Held" : `${opening} opening tickets`,
      render: () => <TicketRules onChanged={loadRules} />,
    },
  ];

  return (
    <div className="adm rca-tickets rct-page">
      <AdminPageHeader icon="ticket" title="RCA Tickets" sub="One ticket per root cause." topic="admin.rca-ticketing" />

      <div className="rct-stack">
        <Section id="status" icon="activity" title="Status" order={0} focus={focusN(["status"])}
          meta={!statusReady ? undefined : opening > 0 ? `${opening} of ${DESTINATIONS.length} opening tickets` : "No destination opens tickets"}>
          {failed > 0 && (
            <div className="rct-banner" role="alert" data-testid="rct-failed-banner">
              <StatusChip kind="bad" label={`${failed.toLocaleString()} failed`} />
              <span>{failed === 1 ? "A ticket could not be delivered." : "Tickets could not be delivered."}</span>
              <OutlinedButton onClick={() => goTo("deliveries")} chevron>Review</OutlinedButton>
            </div>
          )}
          {running === false && (
            <div className="rct-banner" role="status" data-testid="ticketing-off">
              <StatusChip kind="warn" label="Ticketing off" />
              <span>A platform administrator has turned ticketing off. No rule opens a ticket.</span>
            </div>
          )}
          {held.length > 0 && (
            <div className="rct-banner" role="alert" data-testid="rct-held-banner">
              <StatusChip kind="bad" label="Held" />
              <span>Two rules are on for {held.map((h) => DESTINATIONS.find((d) => d.id === h)?.name).join(" and ")}, so neither opens tickets. Turn one off.</span>
            </div>
          )}
          {rulesErr && <Note tone="bad" role="alert">{rulesErr}</Note>}
          {statusReady ? (
            <table className="rct-table rct-status" aria-label="Where tickets go">
              <thead>
                <tr><th scope="col">Destination</th><th scope="col">Connection</th><th scope="col">Rule</th><th scope="col">Result</th></tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id} data-testid={`status-${r.id}`}>
                    <th scope="row"><span className="rct-dest"><ConnectorGlyph connector={r.id} size={16} />{r.name}</span></th>
                    <td><StatusChip kind={r.connected ? "ok" : "off"} label={r.connected ? "Connected" : "Not connected"} /></td>
                    <td className={r.rule.kind === "active" ? "" : "rct-quiet"}>{r.ruleLabel}</td>
                    <td>
                      {r.opens
                        ? <StatusChip kind="ok" label="Opens tickets" />
                        : <span className="rct-why"><StatusChip kind={r.rule.kind === "held" ? "bad" : "off"} label="Won't open" /><span className="rct-quiet">{r.reason}</span></span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : !rulesErr && <p className="rct-empty" role="status">Reading…</p>}
        </Section>

        <Section id="setup" icon="settings" title="Setup" order={failed > 0 ? 2 : 1} focus={focusN(["destinations", "rules"])}>
          <StepFlow steps={steps} label="Set up RCA tickets" />
        </Section>

        <Section id="deliveries" icon="list" title="Deliveries" order={failed > 0 ? 1 : 2} keepMounted
          focus={focusN(["deliveries"])}
          meta={deliveries === null ? undefined : failed > 0 ? <StatusChip kind="bad" label={`${failed.toLocaleString()} failed`} /> : `${deliveries.total.toLocaleString()} sent`}>
          <Deliveries onCounts={setDeliveries} />
        </Section>

        <Section id="cases" icon="support" title="Vendor cases" order={3} defaultOpen={false} focus={focusN(["cases"])}>
          <VendorCases />
        </Section>
      </div>
    </div>
  );
}
