// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// ConnectModelWizard — "Connect a model" / "Change the model" as one guided
// dialog: Provider → Key → Test → Save. It replaces both the old guided step
// and the long settings form (owner 2026-11-30: "make it like popup and run it
// intuitively rather than a whole list").
//
// The same calls as before, under the same gates: the platform owner's model is
// copilotConfig / testCopilotConfig / setCopilotConfig; a workspace's own model
// is aiTenantConfig / testAITenantConfig / setAITenantConfig. The key is
// write-only: it is sent once, never shown again, and a blank key keeps the
// saved one. Every model is tested, each with its own verdict, and a model that
// failed is saved only after the administrator ticks "Save anyway" (warn, never
// block — owner 2026-11-12). The closing sentence says what Iris will really do
// (D4): a saved key is not "in use" while the add-on is unlicensed or the switch
// is off.

import EgressHint from "../../../components/EgressHint";
import { useState } from "react";
import { api, type AIModelsState, type ProviderTestResult, type RecommendedModels } from "../../../services/api";
import { Modal, InfoTip } from "../../../components/ui";
import Wizard from "../../../components/Wizard";
import { StatusChip } from "../../../components/kit";
import {
  PROVIDER_ORDER,
  GEMINI_FREE_TIER_WARNING,
  announceModelsChanged,
  applyRecommended,
  providerLabel,
  saveWarnings,
  testResultText,
  tierTestLines,
  writeDismissed,
  type ModelFields,
} from "../../../iris/connectModel";
import { operatorError } from "../../../lib/errors";
import Icon from "../../../components/Icon";
import AskIris from "../../../components/AskIris";
import { HelpLink, Tiles } from "./parts";
import { savedSentence } from "./irisAdminModel";

const VENDOR: Record<string, string> = { gemini: "Google", anthropic: "Anthropic", openai: "OpenAI" };

/** What the wizard starts from: the stored settings of the platform or the workspace. */
export type ModelStart = {
  provider: string;
  model: string;
  model_fast?: string;
  model_strong?: string;
  key_present?: boolean;
  key_source?: "env" | "stored" | "none";
  providers?: string[];
  recommended?: Record<string, RecommendedModels>;
  /** Workspace only. */
  platform_key_available?: boolean;
  no_platform_key?: boolean;
};

export default function ConnectModelWizard({ scope, start, aiModels, assistantOn = true, onClose, onSaved }: {
  scope: "platform" | "workspace";
  start: ModelStart;
  aiModels: AIModelsState | undefined;
  assistantOn?: boolean;
  onClose: () => void;
  onSaved: (sentence: string) => void;
}) {
  const connected = !!start.key_present;
  const storedProvider = start.provider || "gemini";
  const [fields, setFields] = useState<ModelFields>(() =>
    connected && start.model
      ? { provider: storedProvider, model: start.model, model_fast: start.model_fast ?? "", model_strong: start.model_strong ?? "" }
      : applyRecommended(storedProvider, start.recommended),
  );
  const [key, setKey] = useState("");
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<ProviderTestResult | null>(null);
  const [testErr, setTestErr] = useState("");
  const [anyway, setAnyway] = useState(false);
  const [usePlatform, setUsePlatform] = useState(!start.no_platform_key);

  // A key in use that was not saved here (a support break-glass key). It never
  // locks the field: a key saved in this dialog wins over it (owner rule
  // 2026-12-07), so a blank field just leaves that key in use.
  const envKey = scope === "platform" && start.key_source === "env";
  // A blank key keeps the saved one — but only for the provider it belongs to.
  const keepsKey = connected && fields.provider === storedProvider;
  const keyOK = envKey || key.trim() !== "" || keepsKey;
  const warnings = saveWarnings(result, fields, start.recommended);

  const pick = (p: string) => {
    setFields(applyRecommended(p, start.recommended, fields));
    setResult(null);
    setAnyway(false);
  };
  const setModel = (k: "model" | "model_fast" | "model_strong", v: string) => {
    setFields({ ...fields, [k]: v });
    setResult(null);
    setAnyway(false);
  };

  // Every tier model is tested (a blank one as its recommended model), each with its own verdict.
  const test = async () => {
    setTesting(true);
    setTestErr("");
    try {
      const body = {
        provider: fields.provider, key: key.trim() || undefined,
        model: fields.model.trim(), model_fast: fields.model_fast.trim(), model_strong: fields.model_strong.trim(),
      };
      setResult(scope === "platform" ? await api.testCopilotConfig(body) : await api.testAITenantConfig(body));
      setAnyway(false);
    } catch (e) {
      setResult(null);
      setTestErr(operatorError(e, "The test could not run."));
    } finally {
      setTesting(false);
    }
  };

  const save = async () => {
    const k = key.trim() ? { key: key.trim() } : {};
    if (scope === "platform") {
      await api.setCopilotConfig({ ...fields, ...k });
    } else {
      await api.setAITenantConfig({ ...fields, no_platform_key: start.platform_key_available ? !usePlatform : !!start.no_platform_key, ...k });
    }
    setKey("");
    announceModelsChanged();
    onSaved(savedSentence(aiModels, scope, assistantOn));
  };

  const close = () => {
    // Closing without saving is the old "Not now": the first-login landing stops.
    if (scope === "platform" && !connected) writeDismissed();
    onClose();
  };

  const providers = (start.providers?.length ? PROVIDER_ORDER.filter((p) => start.providers?.includes(p)) : [...PROVIDER_ORDER]) as string[];

  return (
    <div className="ia-wide">
      <Modal title={connected ? "Change the model" : "Connect a model"} subtitle={scope === "platform" ? "Platform model" : "This workspace's model"} onClose={close}>
        <div className="ia-modal" data-testid="connect-model-wizard">
          <HelpLink question="How do I connect an AI model to Iris?" />
          <Wizard
            finishLabel="Save"
            errorFallback="The model settings could not be saved."
            onCancel={close}
            onFinish={save}
            steps={[
              {
                id: "provider",
                title: "Provider",
                isValid: () => !!fields.provider,
                render: () => (
                  <div className="ia-modal">
                    <Tiles label="Provider" value={fields.provider} onPick={pick}
                      options={providers.map((p) => ({ id: p, name: VENDOR[p] ?? p, example: providerLabel(p) }))} />
                    {fields.provider === "gemini" && <p className="ia-warn-note" role="note">{GEMINI_FREE_TIER_WARNING}</p>}
                  </div>
                ),
              },
              {
                id: "key",
                title: "Key",
                isValid: () => keyOK,
                render: () => (
                  <div className="ia-modal">
                    <label className="ia-field">
                      <span>
                        {providerLabel(fields.provider)} API key
                        <InfoTip label="Where the key comes from">
                          Create it in the provider&apos;s console (Google AI Studio, Anthropic Console or the OpenAI dashboard). It is encrypted at rest and never shown again.
                        </InfoTip>
                      </span>
                      <input type="password" autoComplete="off" aria-label="API key" value={key}
                        onChange={(e) => { setKey(e.target.value); setResult(null); }}
                        placeholder={envKey ? "A key is in use — paste one to replace it" : keepsKey ? "Saved — leave blank to keep" : connected ? "Paste this provider's key" : "Paste the API key"} />
                    </label>
                  </div>
                ),
              },
              {
                id: "test",
                title: "Test",
                isValid: () => result !== null,
                render: () => (
                  <div className="ia-modal">
                    <div className="ia-actions">
                      <button type="button" className="btn" onClick={() => void test()} disabled={testing}>
                        {testing ? "Testing…" : result ? "Test again" : "Test all three models"}
                      </button>
                    </div>
                    {testErr && <p className="ia-alert" role="alert">{testErr}</p>}
                    {result && <ModelTestResults result={result} />}
                    <details className="ia-details" style={{ marginTop: 0 }}>
                      <summary><Icon name="chevron-right" size={16} />Advanced: model names<AskIris topic="iris.model-tiers" label="model names" /></summary>
                      <div className="ia-field-row" style={{ paddingTop: 12 }}>
                        {([
                          ["model", "Default model", "Most answers."],
                          ["model_fast", "Quick answers", "Short look-ups. Blank = recommended."],
                          ["model_strong", "Deep investigations", "Multi-step investigations. Blank = recommended."],
                        ] as const).map(([k, label, tip]) => (
                          <label key={k} className="ia-field">
                            <span>{label}<InfoTip label={`About ${label.toLowerCase()}`}>{tip} Recommended: {start.recommended?.[fields.provider]?.[k === "model" ? "default" : k === "model_fast" ? "fast" : "strong"] ?? "—"}.</InfoTip></span>
                            <input value={fields[k]} aria-label={`${label} model`} onChange={(e) => setModel(k, e.target.value)}
                              placeholder={start.recommended?.[fields.provider]?.[k === "model" ? "default" : k === "model_fast" ? "fast" : "strong"] ?? ""} />
                          </label>
                        ))}
                      </div>
                    </details>
                  </div>
                ),
              },
              {
                id: "save",
                title: "Save",
                isValid: () => warnings.length === 0 || anyway,
                render: () => (
                  <div className="ia-modal">
                    <dl className="ia-kv">
                      <dt>Provider</dt><dd>{VENDOR[fields.provider] ?? fields.provider} · {providerLabel(fields.provider)}</dd>
                      <dt>Key</dt><dd>{key.trim() ? "New key" : envKey ? "Key already in use" : "Saved key"}</dd>
                      <dt>Models</dt>
                      <dd className="ia-mono">{[fields.model, fields.model_fast, fields.model_strong].map((m) => m.trim() || "recommended").join(" · ")}</dd>
                    </dl>
                    {scope === "workspace" && start.platform_key_available && (
                      <label className="ia-check">
                        <input type="checkbox" checked={usePlatform} onChange={(e) => setUsePlatform(e.target.checked)} />
                        <span>Use the platform model when this workspace has no key</span>
                      </label>
                    )}
                    {warnings.length > 0 && (
                      <div data-testid="iris-save-warn" role="alert" className="ia-modal" style={{ gap: 8 }}>
                        {warnings.map((w) => <p key={w} className="ia-alert" style={{ margin: 0 }}>{w}</p>)}
                        <label className="ia-check">
                          <input type="checkbox" checked={anyway} onChange={(e) => setAnyway(e.target.checked)} />
                          <span>Save anyway — Iris answers from your data when a model fails</span>
                        </label>
                      </div>
                    )}
                  </div>
                ),
              },
            ]}
          />
        </div>
      </Modal>
    </div>
  );
}

/**
 * One line per model of a connection test, each with its verdict and latency
 * (2026-11-12: the default model timed out while the quick one answered in
 * 0.7 s, and a single verdict could not show it). An older server's single
 * verdict is one line.
 */
export function ModelTestResults({ result }: { result: ProviderTestResult }) {
  const lines = tierTestLines(result);
  return (
    <ul className="ia-results" data-testid="connection-test" role="status">
      {lines.length > 0
        ? lines.map((l) => (
          <li key={l.tier}><StatusChip kind={l.ok ? "ok" : "failed"} label={l.ok ? "Answered" : "Failed"} /><span>{l.text}</span></li>
        ))
        : <li><StatusChip kind={result.ok ? "ok" : "failed"} label={result.ok ? "Answered" : "Failed"} /><span>{testResultText(result)}</span></li>}
      {!result.ok && result.hint && <li><EgressHint hint={result.hint} doc={result.hint_doc} /></li>}
    </ul>
  );
}
