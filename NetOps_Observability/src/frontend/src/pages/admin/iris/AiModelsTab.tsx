// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// AiModelsTab — Administration → Iris → AI models as a checklist: one row per
// thing to set up, each with a state chip, one line of fact and one action that
// opens a dialog (owner 2026-11-30). Rows:
//
//   Licence and switch   — the iris_model add-on and the console switch (read only here)
//   Platform model       — the platform owner's connection (Connect / Change wizard)
//   This workspace's model — a workspace's own key (Connect / Change wizard, Remove key)
//   Active probes        — a workspace's own opt-in (dialog with the risk + acknowledgement)
//   Workspaces           — the platform owner's per-workspace access (Edit dialog per row)
//   Slack and Teams      — chat connections (dialog hosting the existing panel)
//
// A platform owner acting inside a workspace sees BOTH model rows, titled
// "Platform model" and "This workspace's model" — before, the platform form
// showed unlabelled and the workspace key could not be set at all.
//
// Every call is the one the old form made, under the same server gates; a call
// the caller may not make stays null and its row is simply not shown.

import { useEffect, useState, type Dispatch, type SetStateAction } from "react";
import {
  api,
  type AIModelsState,
  type AITenantConfig,
  type AITenantRow,
  type CopilotConfig,
} from "../../../services/api";
import { Modal } from "../../../components/ui";
import { OutlinedButton } from "../../../components/kit";
import { operatorError } from "../../../lib/errors";
import { announceModelsChanged } from "../../../iris/connectModel";
import IrisVocabulary from "../../../components/IrisVocabulary";
import ConnectModelWizard from "./ConnectModelWizard";
import WorkspaceAccessModal, { PROBE_RISK } from "./WorkspaceAccessModal";
import { Chips, HelpLink, Row, RowButton } from "./parts";
import {
  FEATURES_HREF,
  LICENCE_HREF,
  licenceRow,
  limitsText,
  onOff,
  platformModelRow,
  probesRow,
  workspaceModelRow,
  type Chip,
} from "./irisAdminModel";

export type AiModelsTabProps = {
  cfg: CopilotConfig | null;
  tcfg: AITenantConfig | null;
  setTcfg: Dispatch<SetStateAction<AITenantConfig | null>>;
  tenantRows: AITenantRow[] | null;
  setTenantRows: Dispatch<SetStateAction<AITenantRow[] | null>>;
  mcpFeature: boolean;
  probesFeature: boolean;
  aiModels: AIModelsState | undefined;
  defaults?: { max_calls: number; daily_tokens: number };
  /** Workspace-scoped Iris tools (Slack and Teams) are usable here. */
  workspaceTools: boolean;
  workspaceNote: string;
  onReload: () => void;
};

type Dialog =
  | { kind: "connect"; scope: "platform" | "workspace" }
  | { kind: "probes" }
  | { kind: "workspace"; row: AITenantRow }
  | { kind: "chat" }
  | { kind: "remove-key" }
  | null;

export default function AiModelsTab(p: AiModelsTabProps) {
  const { cfg, tcfg, tenantRows, aiModels } = p;
  const [dialog, setDialog] = useState<Dialog>(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  if (!cfg && !tcfg) {
    return (
      <p className="ia-empty" data-testid="iris-models-none">
        Only an administrator changes AI models.
      </p>
    );
  }

  const isPlatform = !!cfg;
  const lic = licenceRow(aiModels, isPlatform);
  const done = (sentence: string) => {
    setDialog(null);
    setError("");
    setNotice(sentence);
    p.onReload();
  };

  return (
    <div className="ia" data-testid="iris-model-settings">
      {notice && <p className="ia-status" role="status">{notice}</p>}
      {error && <p className="ia-alert" role="alert">{error}</p>}
      <ul className="ia-list">
        <Row icon="badge-check" title="Licence and switch" topic="iris.ai-licence" chips={[lic.chip]} fact={lic.fact} testId="iris-row-licence"
          actions={isPlatform ? (
            <OutlinedButton chevron onClick={() => { window.location.hash = aiModels?.state === "unlicensed" ? LICENCE_HREF : FEATURES_HREF; }}>
              {aiModels?.state === "unlicensed" ? "Licence" : "Features"}
            </OutlinedButton>
          ) : undefined} />

        {cfg && (() => {
          const r = platformModelRow(cfg);
          return (
            <Row icon="model" title={tcfg ? "Platform model" : "Model connection"} topic="iris.model-connection" chips={[r.chip]} fact={r.fact} testId="iris-row-platform-model"
              actions={<ConnectButton label={r.action} primary={!cfg.key_present} onClick={() => setDialog({ kind: "connect", scope: "platform" })} />} />
          );
        })()}

        {tcfg && (() => {
          const r = workspaceModelRow(tcfg);
          return (
            <Row icon="key" title="This workspace's model" topic="iris.model-connection" chips={[r.chip]} fact={r.fact} testId="iris-row-workspace-model"
              actions={<>
                {tcfg.key_present && <OutlinedButton onClick={() => setDialog({ kind: "remove-key" })}>Remove key</OutlinedButton>}
                <ConnectButton label={r.action} primary={!tcfg.key_present && !(tcfg.platform_key_available && !tcfg.no_platform_key)}
                  onClick={() => setDialog({ kind: "connect", scope: "workspace" })} />
              </>} />
          );
        })()}

        {tcfg && tcfg.investigations_enabled && (() => {
          const r = probesRow(tcfg);
          return (
            <Row icon="activity" title="Active probes" topic="iris.active-probes" chips={[r.chip]} fact={r.fact} testId="iris-tenant-probes"
              actions={r.action ? <OutlinedButton onClick={() => setDialog({ kind: "probes" })}>{r.action}</OutlinedButton> : undefined} />
          );
        })()}

        {cfg && tenantRows && tenantRows.length > 0 && (
          <Row icon="users" title="Workspaces" topic="iris.workspace-access" testId="iris-row-workspaces"
            fact={`${tenantRows.length} ${tenantRows.length === 1 ? "workspace" : "workspaces"} · ${tenantRows.filter((r) => r.assistant_enabled).length} with Iris on`}>
            <WorkspaceTable rows={tenantRows} defaults={p.defaults} onEdit={(row) => setDialog({ kind: "workspace", row })} />
          </Row>
        )}

        <ChatRow enabled={p.workspaceTools} note={p.workspaceNote} onOpen={() => setDialog({ kind: "chat" })} />
      </ul>

      {dialog?.kind === "connect" && (
        <ConnectModelWizard
          scope={dialog.scope}
          start={dialog.scope === "platform" && cfg ? cfg : (tcfg as AITenantConfig)}
          aiModels={aiModels}
          assistantOn={dialog.scope === "workspace" ? !!tcfg?.assistant_enabled : true}
          onClose={() => setDialog(null)}
          onSaved={done} />
      )}
      {dialog?.kind === "workspace" && (
        <WorkspaceAccessModal row={dialog.row} mcpFeature={p.mcpFeature} probesFeature={p.probesFeature} aiModels={aiModels} defaults={p.defaults}
          onClose={() => setDialog(null)}
          onSaved={(next) => {
            p.setTenantRows((rows) => (rows ?? []).map((r) => (r.tenant_id === next.tenant_id ? next : r)));
            setDialog(null);
            setNotice(`Saved ${next.name || next.tenant_id}.`);
          }} />
      )}
      {dialog?.kind === "probes" && tcfg && (
        <ProbesModal tcfg={tcfg} onClose={() => setDialog(null)}
          onSaved={(next) => { p.setTcfg(next); setDialog(null); setNotice(next.probes_enabled ? "Active probes are on." : "Active probes are off."); }} />
      )}
      {dialog?.kind === "remove-key" && tcfg && (
        <RemoveKeyModal tcfg={tcfg} onClose={() => setDialog(null)}
          onDone={(next) => { p.setTcfg(next); setDialog(null); setNotice("Key removed."); announceModelsChanged(); }}
          onError={(e) => { setDialog(null); setError(e); }} />
      )}
      {dialog?.kind === "chat" && (
        <div className="ia-wide">
          <Modal title="Slack and Teams" subtitle="Ask Iris from chat" onClose={() => setDialog(null)}>
            <div className="ia-modal">
              <HelpLink question="How do I connect Iris to Slack or Microsoft Teams?" />
              <IrisVocabulary part="chat" />
            </div>
          </Modal>
        </div>
      )}
    </div>
  );
}

function ConnectButton({ label, primary, onClick }: { label: string; primary: boolean; onClick: () => void }) {
  return primary
    ? <button type="button" className="btn accent ia-cta" onClick={onClick}>{label}</button>
    : <OutlinedButton onClick={onClick}>{label}</OutlinedButton>;
}

function WorkspaceTable({ rows, defaults, onEdit }: {
  rows: AITenantRow[];
  defaults?: { max_calls: number; daily_tokens: number };
  onEdit: (row: AITenantRow) => void;
}) {
  const key = (r: AITenantRow): Chip =>
    r.key_present ? { kind: "ok", label: "Own key" } : r.no_platform_key ? { kind: "warn", label: "Own key required" } : { kind: "neutral", label: "Platform" };
  return (
    <table className="ia-table" data-testid="iris-workspace-table">
      <thead>
        <tr><th>Workspace</th><th>Assistant</th><th>Investigations</th><th>MCP</th><th>Probes</th><th>Model</th><th>Limits</th><th /></tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.tenant_id}>
            <td><span className="ia-cell-main" title={r.tenant_id}>{r.name || r.tenant_id}</span></td>
            <td><Chips chips={[onOff(r.assistant_enabled)]} /></td>
            <td><Chips chips={[onOff(r.investigations_enabled)]} /></td>
            <td><Chips chips={[onOff(r.mcp_enabled)]} /></td>
            <td><Chips chips={[onOff(r.probes_enabled)]} /></td>
            <td><Chips chips={[key(r)]} /></td>
            <td>{limitsText(r, defaults)}</td>
            <td className="ia-act"><RowButton onClick={() => onEdit(r)} label={`Edit ${r.name || r.tenant_id}`} testId={`iris-edit-${r.tenant_id}`}>Edit</RowButton></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ChatRow({ enabled, note, onOpen }: { enabled: boolean; note: string; onOpen: () => void }) {
  const [chip, setChip] = useState<Chip | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    api.chatConnections()
      .then((r) => {
        if (!live) return;
        const on = (r.connections ?? []).filter((c) => c.enabled);
        setChip(on.length > 0 ? { kind: "ok", label: on.length === 1 ? "1 connected" : `${on.length} connected` } : { kind: "off", label: "Not connected" });
      })
      .catch(() => { if (live) setChip({ kind: "unknown", label: "Unknown" }); });
    return () => { live = false; };
  }, [enabled]);
  return (
    <Row icon="chat" title="Slack and Teams" topic="iris.chat" testId="iris-row-chat"
      chips={chip ? [chip] : []}
      fact={enabled ? "Ask Iris from chat with your own permissions." : note}
      actions={enabled ? <OutlinedButton onClick={onOpen}>{chip?.label === "Not connected" ? "Connect" : "Manage"}</OutlinedButton> : undefined} />
  );
}

/** The workspace's own active-probe switch. Sends ONLY that change (D2). */
function ProbesModal({ tcfg, onClose, onSaved }: { tcfg: AITenantConfig; onClose: () => void; onSaved: (t: AITenantConfig) => void }) {
  const on = !tcfg.probes_enabled;
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const go = async () => {
    setBusy(true);
    setErr("");
    try {
      onSaved(await api.setAITenantConfig({ probes_enabled: on, probes_acknowledged: on }));
    } catch (e) {
      setErr(operatorError(e, "The active-probe setting could not be changed."));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title={on ? "Turn active probes on" : "Turn active probes off"} onClose={onClose}>
      <div className="ia-modal" data-testid="iris-probes-modal">
        {on ? (
          <>
            <p className="ia-risk">{PROBE_RISK}</p>
            <label className="ia-check">
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} data-testid="iris-probes-ack" />
              <span>I understand Correlix will send these tests</span>
            </label>
          </>
        ) : <p className="ia-text">Iris stops sending tests from Correlix.</p>}
        {err && <p className="ia-alert" role="alert">{err}</p>}
        <div className="ia-actions">
          <span className="ia-spacer" />
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="button" className="btn accent" onClick={() => void go()} disabled={busy || (on && !ack)}>{on ? "Turn on" : "Turn off"}</button>
        </div>
      </div>
    </Modal>
  );
}

/**
 * Remove the workspace's own key (D1). The request carries the SAVED provider
 * and models so nothing else changes — and the server keeps any field a request
 * leaves out, so even an older page could no longer clear the quick and deep
 * models with the key.
 */
function RemoveKeyModal({ tcfg, onClose, onDone, onError }: {
  tcfg: AITenantConfig;
  onClose: () => void;
  onDone: (t: AITenantConfig) => void;
  onError: (msg: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try {
      onDone(await api.setAITenantConfig({
        provider: tcfg.provider, model: tcfg.model, model_fast: tcfg.model_fast ?? "", model_strong: tcfg.model_strong ?? "",
        no_platform_key: tcfg.no_platform_key, clear_key: true,
      }));
    } catch (e) {
      onError(operatorError(e, "The key could not be removed."));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="Remove this workspace's key?" onClose={onClose}>
      <div className="ia-modal">
        <p className="ia-text">
          {tcfg.platform_key_available && !tcfg.no_platform_key
            ? "Iris goes back to the platform model. The model names stay."
            : "Iris answers from your data until a key is added. The model names stay."}
        </p>
        <div className="ia-actions">
          <span className="ia-spacer" />
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="button" className="btn accent" onClick={() => void go()} disabled={busy}>Remove key</button>
        </div>
      </div>
    </Modal>
  );
}
