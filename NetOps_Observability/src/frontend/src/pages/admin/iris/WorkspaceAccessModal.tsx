// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// WorkspaceAccessModal — one workspace's Iris access, edited in one dialog with
// ONE Save (the platform owner). It replaces the row of checkboxes and number
// boxes that wrote on every click and every keystroke (D3).
//
// The call is the one the row made, setAITenantAccess, under the same server
// gate (requirePlatformAdmin). MCP and active probes are sent only when this
// edit changed them, so a row from an older server never switches either off by
// omission. Turning active probes on states the risk and needs the
// acknowledgement box ticked — the box replaces window.confirm, and the server
// still refuses an opt-in without probes_acknowledged.

import { useState } from "react";
import { api, type AIModelsState, type AITenantRow } from "../../../services/api";
import { Modal } from "../../../components/ui";
import { operatorError } from "../../../lib/errors";
import { investigationsHint } from "../../../iris/aiModelsBanner";
import { HelpLink } from "./parts";

// The plain risk statement for Iris's active probes (N-I3), shown wherever the
// opt-in can be turned on.
export const PROBE_RISK =
  "Iris's troubleshooting methods may send a short test from this Correlix server — 3 pings, one traceroute, one DNS lookup or one web request — to this workspace's own devices and declared probes. Nothing is sent from a customer device, and never to an address the workspace does not own.";

export default function WorkspaceAccessModal({ row, mcpFeature, probesFeature, aiModels, defaults, onClose, onSaved }: {
  row: AITenantRow;
  mcpFeature: boolean;
  probesFeature: boolean;
  aiModels: AIModelsState | undefined;
  defaults?: { max_calls: number; daily_tokens: number };
  onClose: () => void;
  onSaved: (next: AITenantRow) => void;
}) {
  const [assistant, setAssistant] = useState(row.assistant_enabled);
  const [inv, setInv] = useState(row.investigations_enabled);
  const [mcp, setMcp] = useState(!!row.mcp_enabled);
  const [probes, setProbes] = useState(!!row.probes_enabled);
  const [ack, setAck] = useState(false);
  const [calls, setCalls] = useState(row.max_calls > 0 ? String(row.max_calls) : "");
  const [tokens, setTokens] = useState(row.daily_tokens > 0 ? String(row.daily_tokens) : "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const callsN = calls.trim() === "" ? 0 : Number(calls);
  const tokensN = tokens.trim() === "" ? 0 : Number(tokens);
  const callsBad = !Number.isInteger(callsN) || callsN < 0 || callsN > 8;
  const tokensBad = !Number.isInteger(tokensN) || tokensN < 0;
  const turningProbesOn = probes && !row.probes_enabled;
  // A switch that depends on another is off whenever that one is.
  const invOn = assistant && inv;
  const probesOn = invOn && probes;
  const hint = investigationsHint(aiModels);

  const save = async () => {
    setBusy(true);
    setErr("");
    try {
      const out = await api.setAITenantAccess(row.tenant_id, {
        assistant_enabled: assistant,
        investigations_enabled: invOn,
        ...(mcp !== !!row.mcp_enabled ? { mcp_enabled: mcp } : {}),
        max_calls: callsN,
        daily_tokens: tokensN,
        ...(probesOn !== !!row.probes_enabled ? { probes_enabled: probesOn, probes_acknowledged: probesOn } : {}),
      });
      const o = (out ?? {}) as Partial<AITenantRow>;
      onSaved({
        ...row,
        assistant_enabled: o.assistant_enabled ?? assistant,
        investigations_enabled: o.investigations_enabled ?? invOn,
        mcp_enabled: o.mcp_enabled ?? mcp,
        probes_enabled: o.probes_enabled ?? probesOn,
        max_calls: o.max_calls ?? callsN,
        daily_tokens: o.daily_tokens ?? tokensN,
      });
    } catch (e) {
      setErr(operatorError(e, "That workspace's access could not be changed."));
    } finally {
      setBusy(false);
    }
  };

  const sw = (label: string, sub: string, checked: boolean, onChange: (v: boolean) => void, disabled = false, testId?: string) => (
    <label className="ia-check">
      <input type="checkbox" checked={checked} disabled={disabled || busy} onChange={(e) => onChange(e.target.checked)} data-testid={testId} />
      <span>{label}<span className="ia-check-sub">{sub}</span></span>
    </label>
  );

  return (
    <Modal title={row.name || row.tenant_id} subtitle="Iris access for this workspace" onClose={onClose}>
      <div className="ia-modal" data-testid="workspace-access-modal">
        <HelpLink question="How do I set a workspace's Iris access and daily token limit?" />
        <div className="ia-switches">
          {sw("Assistant", "Iris answers questions in this workspace.", assistant, setAssistant, false, "iris-assistant-toggle")}
          {sw("AI investigations", "Iris runs read-only lookups before answering.", invOn, setInv, !assistant, "iris-investigations-toggle")}
          {sw("MCP", mcpFeature ? "An outside AI assistant may use Iris's read-only lookups." : "Turn on Iris over MCP under Features first.", mcp, setMcp, !mcpFeature, "iris-mcp-toggle")}
          {sw("Active probes", probesFeature ? "Iris may send short tests to this workspace's own devices." : "Turn on Iris active probes under Features first.", probesOn, setProbes, !probesFeature || !invOn, "iris-probes-toggle")}
        </div>
        {hint && <p className="ia-warn-note" data-testid="iris-investigations-hint">{hint}</p>}
        {turningProbesOn && probesOn && (
          <div className="ia-modal" style={{ gap: 10 }} data-testid="iris-probes-risk">
            <p className="ia-risk">{PROBE_RISK}</p>
            <label className="ia-check">
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} data-testid="iris-probes-ack" />
              <span>I understand Correlix will send these tests</span>
            </label>
          </div>
        )}
        <hr className="ia-divider" />
        <h3 className="ia-section-h">Limits</h3>
        <div className="ia-field-row">
          <label className="ia-field">
            <span>Lookups per question</span>
            <input type="number" min={0} max={8} inputMode="numeric" value={calls} disabled={!invOn || busy}
              placeholder={`Default ${defaults?.max_calls ?? 4}`} onChange={(e) => setCalls(e.target.value)} />
            {callsBad && <span className="ia-field-error">0 to 8.</span>}
          </label>
          <label className="ia-field">
            <span>AI tokens per day</span>
            <input type="number" min={0} step={50000} inputMode="numeric" value={tokens} disabled={!assistant || busy}
              placeholder={`Default ${defaults?.daily_tokens ?? 250000}`} onChange={(e) => setTokens(e.target.value)} />
            {tokensBad && <span className="ia-field-error">A whole number, 0 or more.</span>}
          </label>
        </div>
        {err && <p className="ia-alert" role="alert">{err}</p>}
        <div className="ia-actions">
          <span className="ia-spacer" />
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="button" className="btn accent" onClick={() => void save()}
            disabled={busy || callsBad || tokensBad || (turningProbesOn && probesOn && !ack)}>
            {busy ? "Saving…" : "Save"}
          </button>
        </div>
      </div>
    </Modal>
  );
}
