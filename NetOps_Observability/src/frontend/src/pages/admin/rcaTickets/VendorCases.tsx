// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// VendorCases — the vendor and ITSM paths a TAC escalation opens cases
// through, and the tenant's routing choices (Administration → RCA Tickets →
// Vendor cases). Not part of the ticket-rule setup: escalation from
// Troubleshooting uses these whether or not auto-ticketing runs.
//
//   · One row per connector: name, state chip, what it can do. "Set up" opens
//     its settings in a pop-up (ConnectorSettings — write-only secrets, never
//     echoed back), one at a time.
//   · The vendor's standing research stays behind its own disclosure inside
//     the pop-up: remote-authored text, rendered as escaped React text.
//   · TAC routing (contact, routes, contracts) follows as its own block.
//
// §3a: the reads are the caller's own (server-stamped tenant); nothing here
// sends a tenant.

import { useCallback, useEffect, useState } from "react";
import { api, type TacConnectorInfo } from "../../../services/api";
import { operatorError } from "../../../lib/errors";
import { Modal } from "../../../components/ui";
import { OutlinedButton, StatusChip, type StatusKind } from "../../../components/kit";
import ConnectorGlyph from "../../../components/ConnectorGlyph";
import AskIris from "../../../components/AskIris";
import ConnectorSettings from "../ConnectorSettings";
import TacRoutingSection from "../TacRoutingSection";
import {
  CONNECTOR_CHIP,
  connectorCapabilityLine,
  connectorState,
  connectorStatusNote,
  connectorTopic,
  humanBytes,
  type ConnectorState,
} from "../../troubleshoot/tacModel";
import { Note } from "./parts";

const STATE_KIND: Record<ConnectorState, StatusKind> = {
  ready: "ok",
  "attach-only": "ok",
  "manual-configured": "ok",
  manual: "neutral",
  "not-configured": "off",
  unavailable: "bad",
};

export default function VendorCases() {
  const [connectors, setConnectors] = useState<TacConnectorInfo[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<TacConnectorInfo | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await api.tacConnectors();
      setConnectors(r.connectors ?? []); setErr(null);
    } catch (e) {
      setConnectors(null); setErr(operatorError(e, "The case connectors could not be read."));
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  return (
    <div className="rct-cases">
      {open && (
        <Modal title={open.display} subtitle={connectorCapabilityLine(open)} onClose={() => setOpen(null)}
          logo={<ConnectorGlyph connector={open.vendor || open.id} size={22} />}>
          <div className="rct-form" data-testid={`ticket-conn-settings-${open.id}`}>
            {open.config_section && <ConnectorSettings id={open.id} onChanged={() => void load()} />}
            {open.note && (
              <details className="rct-details tdc-fold">
                <summary>What this vendor path needs</summary>
                <p className="tdc-fold-text">{open.note}</p>
              </details>
            )}
          </div>
        </Modal>
      )}

      <div className="rct-toolbar">
        <span className="rct-sub">Paths an escalation from Troubleshooting can open a case through.</span>
        <AskIris topic="tac.case-connector" label="case connectors" />
      </div>
      {err && <Note tone="bad" role="alert">{err}</Note>}
      {connectors === null && !err ? (
        <p className="rct-empty" role="status">Reading case connectors…</p>
      ) : connectors !== null && connectors.length === 0 ? (
        <p className="rct-empty">No case connector on this deployment.</p>
      ) : connectors !== null && (
        <ul className="rct-list" data-testid="ticket-connectors" aria-label="Case connectors">
          {connectors.map((c) => {
            const state = connectorState(c);
            const note = connectorStatusNote(c);
            return (
              <li key={c.id} className="rct-row" data-testid={`ticket-conn-${c.id}`}>
                <ConnectorGlyph connector={c.vendor || c.id} size={18} className="rct-row-glyph" />
                <div className="rct-row-main">
                  <span className="rct-row-title">{c.display}<AskIris topic={connectorTopic(c.id)} label={c.display} /></span>
                  <span className={`rct-row-detail${state === "unavailable" ? " bad" : ""}`} role={state === "unavailable" ? "alert" : undefined}>
                    {[connectorCapabilityLine(c), c.max_attachment_bytes > 0 ? `attaches up to ${humanBytes(c.max_attachment_bytes)}` : "", note].filter(Boolean).join(" · ")}
                  </span>
                </div>
                <StatusChip kind={STATE_KIND[state]} label={CONNECTOR_CHIP[state]} />
                <div className="rct-row-actions">
                  {(c.config_section || c.note) && (
                    <OutlinedButton onClick={() => setOpen(c)} testId={`ticket-conn-configure-${c.id}`}>
                      {c.config_section ? (c.configured ? "Settings" : "Set up") : "Details"}
                    </OutlinedButton>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      <TacRoutingSection />
    </div>
  );
}
