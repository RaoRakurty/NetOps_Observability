// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useEffect, useRef, useState, type ReactNode } from "react";
import { ConnectModelBanner } from "../components/ConnectModelBanner";
import { answerFootnote, IRIS_MODELS_CHANGED, IRIS_MODELS_ROUTE } from "../iris/connectModel";
import { AI_NAME } from "../brand";
import {
  api,
  CopilotMessage,
  CopilotChatResponse,
  CopilotDocRef,
  ChatLookup,
  ChatCitation,
  AiStatement,
  NormalizedChatResponse,
  AnthropicChatResponse,
  OpenAIChatResponse,
  CopilotConfig,
  AITenantConfig,
  AIModelsState,
  AiAnswer,
  AiCitation,
  AiCommand,
} from "../services/api";
import Icon from "../components/Icon";
import PresentationPlanRenderer from "../iris/PresentationPlanRenderer";
import { hintFromAst } from "../iris/presentation";
import HypothesisTrace from "../iris/HypothesisTrace";
import InvestigationTrace from "../iris/InvestigationTrace";
import IrisProgress, { type ProgressStep } from "../iris/IrisProgress";
import { applyEvent } from "../iris/progressStream";
import StatementText from "../iris/StatementText";
import { answerCiteHref } from "../iris/links";
import { withPageContext } from "../iris/pageRoute";
import { boxIrisView, noteAskedView, setCarriedIrisView, viewContextKeys, withViewContext } from "../iris/viewContext";
import { askBound } from "../iris/askBound";
import RecommendationCards, { NO_ACTION_NOTICE } from "../iris/RecommendationCards";
import ActionProposalCards from "../iris/ActionProposalCards";
import QueryCorrection from "../iris/QueryCorrection";
import { hasAIEntitlement } from "../lib/aiEntitlements";
import { modelsBanner } from "../iris/aiModelsBanner";
import QuestionCatalogue from "../iris/QuestionCatalogue";
import { placeholderRange, startersFor } from "../iris/questionCatalogue";
import { operatorError } from "../lib/errors";

// The Iris box's server conversation (tracker 337 N-C7/N-E4): only its id
// lives in the browser, in sessionStorage so it survives the panel closing and
// every mode change (components/IrisPanel.tsx).
// Storage can be unavailable (private window, blocked site data); then
// follow-ups still work until the page reloads.
const CONV_KEY = "iris.conversation";
function loadConversation(): string | null {
  try { return sessionStorage.getItem(CONV_KEY); } catch { return null; }
}
function saveConversation(id: string | null): void {
  try {
    if (id) sessionStorage.setItem(CONV_KEY, id);
    else sessionStorage.removeItem(CONV_KEY);
  } catch { /* storage unavailable: the in-memory id still carries this session */ }
}
import { friendlyProblemId } from "../components/rca/labels";
import { useShell } from "../context/shell";

// Iris AI — the in-app assistant chat, rendered inside the Iris panel
// (components/IrisPanel.tsx: floating, docked or expanded).
// Assistant output is rendered as ESCAPED React text only (OWASP LLM02 — never
// dangerouslySetInnerHTML).
//
// ROUTING (tracker 330 — the product's central claim).
// EVERY freely typed question goes to the grounded engine, POST /api/ai/ask,
// whether or not a provider key is configured. That is the only route that runs
// classification → the policy engine → the skill chain → tenant-scoped evidence
// → TAC/product knowledge → the quality layer → Redact → grounding verification
// → citations. The orchestrator calls the SAME provider the plain proxy would
// have called, so this is not a downgrade in answer quality: it is the same
// model with the evidence attached and the claims checked.
//
// Until this change the branch was inverted — `key_present` sent free text to
// the plain chat proxy — so configuring a key, the normal production state,
// silently un-grounded the assistant while the panel went on advertising
// "grounded, tenant-scoped and cited".
//
// WHAT IS LEFT ON THE PLAIN PROXY, and why.
// Exactly one case: a question the engine could not place at all (it answers
// with the capability clarification, mode "unavailable" / intent "capability"),
// when a provider key IS configured. Those are the conversational turns the
// single-shot grounded engine has no schema for — "shorter", "what about the
// second one", "thanks" — and the 2026-07-02 brevity incident is precisely an
// operator issuing one of them. Rather than dead-end a paid provider on
// "I didn't quite catch that", the turn is retried on /api/copilot/chat WITH
// the conversation, and the resulting bubble is labelled from the server's own
// `is_grounded` flag. It costs one extra provider call at most, only on a
// question the engine already declined, and it never carries the grounded claim.
//
// Since the 2026-11-12 routing policy (ai/route_policy.go) the engine itself
// hands a question it cannot cover to the model, grounded in the caller's data,
// so a capability miss now reaches this retry only from an older server: an
// answer whose routing says the model was already asked (model_unavailable)
// is never retried.
//
// The model-driven agent loop (FEATURE_AI_TOOLS) is deliberately NOT the default
// route for free text: it is off by default, entitled per tenant, and its tool
// replies are not yet fenced as data (tracker 333), so it cannot carry the
// grounded claim on its own. The server-planned skill chain inside the
// orchestrator is the supported investigator.

// Slash commands — guided shortcuts into the SAME grounded AI flow as free text
// (Claude-Code style). Each carries a module badge + availability so the menu is
// discoverable; `kind` routes to the right action. Commands not yet wired route
// to the honest "available soon" disclosure via a natural-language send.
type SlashCmd = {
  cmd: string;
  title: string;
  desc: string;
  module: string; // short module badge
  kind: "grounded" | "topIncident" | "send";
  text?: string; // the NL question this expands to (kind:"send")
  soon?: boolean; // answering tools land later — still routes (honest disclosure)
  ctx?: boolean; // needs an incident — auto-resolve the top one if none is open
};
const SLASH_COMMANDS: SlashCmd[] = [
  // Live operations
  { cmd: "/status", title: "Current NOC status", desc: "Active incidents, priority focus, impact, next actions", module: "Command Center", kind: "grounded" },
  { cmd: "/top", title: "Explain the top incident", desc: "RCA on the highest-priority correlation", module: "RCA", kind: "topIncident" },
  { cmd: "/critical", title: "Critical incidents", desc: "Confirmed and suspected faults that need action", module: "Events", kind: "send", text: "Show me the recent critical incidents" },
  // RCA
  { cmd: "/explain", title: "Explain a problem", desc: "RCA, evidence, owner, next actions — open a problem first", module: "RCA", kind: "send", text: "Explain this incident" },
  // Modules
  { cmd: "/talkers", title: "Top talkers", desc: "Heaviest conversations (flow analytics)", module: "Flows", kind: "send", text: "Show me the top talkers" },
  { cmd: "/anomalies", title: "Metric anomalies", desc: "Detected device anomalies right now", module: "Telemetry", kind: "send", text: "Any metric anomalies right now?" },
  { cmd: "/flows", title: "Flow summary", desc: "Traffic volume over the recent window", module: "Flows", kind: "send", text: "Give me a flow summary" },
  // Output generation (draft-only; honest disclosure until built)
  { cmd: "/handoff", title: "Shift handoff", desc: "Draft a NOC shift pass-down summary", module: "Reports", kind: "send", text: "Generate a shift handoff summary", soon: true },
  { cmd: "/itsm", title: "ITSM update", desc: "Draft a ticket-ready update for the top incident", module: "ITSM", kind: "send", text: "Generate an ITSM-ready update", soon: true },
  // Help / navigation
  { cmd: "/where", title: "Where do I…", desc: "Find a feature and its page in Correlix", module: "Navigation", kind: "send", text: "Where do I configure ServiceNow?" },
  { cmd: "/help", title: "Help", desc: "What Iris AI can do", module: "Help", kind: "send", text: "What can you do?" },
];

// A short module badge per backend intent, for the "/" menu rows.
const INTENT_BADGE: Record<string, string> = {
  current_state: "Live", incident_list: "Incidents", problem_explanation: "RCA",
  flow_analytics_summary: "Flows", telemetry_summary: "Telemetry",
  app_identification_summary: "Apps", integration_health_summary: "Integrations",
  cloud_app_summary: "Cloud", network_kb: "Playbook", shift_handoff: "Reports",
  time_range_summary: "History", similar_incidents: "History", product_navigation: "Navigation", help: "Help",
  change_review: "Change", upgrade_procedure: "Procedure",
};

// isCapabilityMiss reports the grounded engine's honest "I could not place that
// question" answer (orchestrator answerCapability): mode "unavailable" with
// intent "capability". It is the ONLY engine outcome that may be retried on the
// plain chat proxy — an access refusal, a not-built answer mode or any real
// answer stays exactly as the engine wrote it.
//
// Since the 2026-11-12 routing policy the server itself hands an uncovered
// question to the model; when it answers "unavailable" with routing
// model_unavailable, the model was already asked in that request and did not
// answer, so a second try on the proxy would only wait on it again.
export function isCapabilityMiss(ans: AiAnswer): boolean {
  return ans.mode === "unavailable" && ans.intent === "capability" && ans.routing?.path !== "model_unavailable";
}

// groundedChipLabel is the per-answer provenance claim. "cited" is asserted only
// when the answer actually carries citations — a grounded answer with nothing to
// link to is still grounded, and saying "cited" beside no citation would be the
// same class of untruth this whole change removes.
export function groundedChipLabel(ans: AiAnswer): string {
  return ans.citations && ans.citations.length > 0
    ? "From your data · with sources"
    : "From your data";
}

// cmdToSlash adapts a backend AiCommand (the single source of truth) to the menu
// row shape. Every command routes through the grounded engine as the raw "/cmd"
// — the backend resolves it to the same intent as the natural-language question.
function cmdToSlash(c: AiCommand): SlashCmd {
  return {
    cmd: c.command, title: c.label, desc: c.description,
    module: INTENT_BADGE[c.intent] ?? "Correlix", kind: "send", text: c.command,
    soon: c.intent === "cloud_app_summary", // cloud module still gated on ingestion
    ctx: c.requires_context, // /explain, /owner, /missing, /itsm need an incident
  };
}

export default function Iris({ controls, context, onBusyChange, onLeave, ask, onAskHandled }: {
  /** The panel's window controls (Dock / Expand), rendered in this header
   *  just before Close — components/IrisPanel.tsx owns what they do. */
  controls?: ReactNode;
  /** The panel's context chip row (the page behind the box, design §12),
   *  rendered directly under this header. */
  context?: ReactNode;
  /** Told when a question starts and stops being worked on, so the panel can
   *  show its calm "thinking" cue (design §1, §10) only while it is. */
  onBusyChange?: (busy: boolean) => void;
  /** A citation is taking the operator to another page. The panel decides what
   *  that means for its mode; without a panel, Iris closes as before. */
  onLeave?: () => void;
  /** A pending AskIris request handed down by the panel (components/AskIris.tsx). */
  ask?: { topic: string; question: string; seq: number } | null;
  onAskHandled?: () => void;
}) {
  const { setCopilotOpen, openHelp } = useShell();
  const leave = () => (onLeave ? onLeave() : setCopilotOpen(false));
  const [enabled, setEnabled] = useState<boolean | null>(null);
  // N-A7: natural-language questions are their own entitlement (ai.nlquery).
  // Hiding is cosmetic — the server refuses the NL routes without it.
  const [nlqEntitled, setNlqEntitled] = useState(false);
  const [history, setHistory] = useState<CopilotMessage[]>([]);
  // Grounded answers (from /api/ai/ask) keyed by their assistant-message index in
  // `history`, so those turns render the rich, cited card instead of plain text.
  // History only ever grows by append (or full clear), so the index stays stable.
  const [grounded, setGrounded] = useState<Record<number, AiAnswer>>({});
  // Documentation sections retrieved for a free-form turn — rendered as
  // "From the docs" links under that answer (they open the Help drawer).
  const [docRefs, setDocRefs] = useState<Record<number, CopilotDocRef[]>>({});
  // Agent-loop investigation trail for a free-form turn: which governed lookups
  // ran ("Investigated 3 sources") + the evidence citations they produced.
  const [lookups, setLookups] = useState<Record<number, ChatLookup[]>>({});
  const [chatCites, setChatCites] = useState<Record<number, ChatCitation[]>>({});
  // Statement classes (N-B4) for an agent-loop turn, and what the statement
  // rules removed or reworded in it.
  const [chatStmts, setChatStmts] = useState<Record<number, AiStatement[]>>({});
  const [chatDisc, setChatDisc] = useState<Record<number, string[]>>({});
  // Assistant turns the SERVER reported as NOT grounded (tracker 330) — the
  // general-model retry for a question the engine could not place. Keyed the same
  // way as `grounded`; the two are mutually exclusive by construction.
  const [ungrounded, setUngrounded] = useState<Record<number, boolean>>({});
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { onBusyChange?.(busy); }, [busy, onBusyChange]);
  // What Iris is doing for the question in flight (N-E2); empty = no stream.
  const [steps, setSteps] = useState<ProgressStep[]>([]);
  const [error, setError] = useState<string | null>(null);
  // Slim disclosure when the AI provider is unreachable and the grounded engine
  // answered instead (owner decision: degrade elegantly, never dead-end).
  const [fallbackNote, setFallbackNote] = useState(false);
  // Model-backed Iris on this installation (the AI add-on + the platform
  // switch); undefined until /api/features answers.
  const [aiModels, setAiModels] = useState<AIModelsState | undefined>(undefined);
  const endRef = useRef<HTMLDivElement | null>(null);
  const convRef = useRef<string | null>(loadConversation());
  // Read inside the async ask, so it tracks the latest answer without a stale closure.
  const nlqEntitledRef = useRef(false);
  nlqEntitledRef.current = nlqEntitled;
  const setConversation = (id: string | null) => { convRef.current = id; saveConversation(id); };
  // askInConversation sends a typed question in the box's conversation, so a
  // follow-up ("memory on that device") resolves against what the server
  // holds. A conversation the server no longer has is dropped and the
  // question is asked without one — the next question starts a new one.
  // askStreaming asks with live progress (tracker 337 N-E2): the steps fill in
  // while the server works, and the answer is the same one aiAsk returns. A
  // stream a proxy cut short falls back ONCE to the plain JSON ask.
  const askStreaming = async (content: string, context?: Record<string, string>, convId?: string): Promise<AiAnswer> => {
    setSteps([]);
    // The page behind the box rides along (N-G3): the server answers "what am
    // I looking at?" from that page's docs and ranks them first for product
    // questions. It is re-validated server-side and never scopes data. One
    // point covers the stream, its JSON fallback and every caller.
    //
    // What the operator is looking at (N-E4, iris/viewContext.ts) rides along
    // too — the incident or device a page registered — UNDER any explicit
    // context, and is re-resolved in the caller's own workspace server-side.
    //
    // After the operator leaves that page the conversation keeps asking about
    // the same subject (the carried view) until they clear it or ask about
    // something else on screen; the server re-resolves it on every ask.
    const view = boxIrisView();
    const merged = withViewContext(context, view);
    const sentView = merged !== context && Object.keys(viewContextKeys(view)).length > 0 ? view : null;
    context = withPageContext(merged);
    // The ONE ask path every Iris surface uses (iris/askBound.ts).
    const ans = (await askBound(content, context, convId, (ev) => setSteps((s) => applyEvent(s, ev)))).answer;
    noteAskedView(sentView, ans.view_unused);
    return ans;
  };
  const askInConversation = async (content: string): Promise<AiAnswer> => {
    let id = convRef.current;
    if (!id && nlqEntitledRef.current) {
      try { id = (await api.startIrisConversation()).id; } catch { id = null; } // conversations unavailable: ask without
    }
    // askBound drops a conversation the server no longer has (404) and asks
    // once without it; the answer says which conversation it belongs to.
    const ans = await askStreaming(content, undefined, id ?? undefined);
    setConversation(ans.conversation_id ?? null);
    return ans;
  };
  const taRef = useRef<HTMLTextAreaElement | null>(null);

  const [cfg, setCfg] = useState<CopilotConfig | null>(null);
  // Per-workspace settings (tenant admins): own provider key + platform-service
  // opt-out. Loads only for tenant admins (403/400 otherwise → stays null).
  const [tcfg, setTcfg] = useState<AITenantConfig | null>(null);
  const [showHelp, setShowHelp] = useState(false);
  // "See what you can ask" (owner 2026-12-12): the catalogue of question
  // types, shown in place of the conversation until the operator picks a
  // question or goes back. The conversation itself is untouched.
  const [showCatalogue, setShowCatalogue] = useState(false);
  // The AI models settings live on Administration → Iris → AI models (owner
  // 2026-11-19, "consolidate"); the gear, the banner and "Add API key" open it.
  const openModels = () => { setShowHelp(false); window.location.hash = IRIS_MODELS_ROUTE; };
  // Slash-command menu (like Claude Code): typing "/" surfaces pre-made questions.
  // The list is the SERVER command registry (single source of truth); the static
  // set is only a fallback if the fetch fails.
  const [slashOpen, setSlashOpen] = useState(false);
  const [slashIdx, setSlashIdx] = useState(0);
  const [cmds, setCmds] = useState<SlashCmd[]>(SLASH_COMMANDS);
  useEffect(() => {
    api.aiCommands().then((r) => { if (r?.commands?.length) setCmds(r.commands.map(cmdToSlash)); }).catch(() => {});
  }, []);

  // New conversation — clear the thread + transient panels, focus the composer.
  const newConversation = () => {
    setHistory([]); setGrounded({}); setDocRefs({}); setLookups({}); setChatCites({}); setUngrounded({});
    setChatStmts({}); setChatDisc({});
    setConversation(null); // a cleared chat forgets its follow-up context too
    setCarriedIrisView(null); // …and the subject it was carrying
    setDraft(""); setError(null);
    setShowHelp(false); setSlashOpen(false); setShowCatalogue(false);
    taRef.current?.focus();
  };

  useEffect(() => {
    api.features().then((c) => {
      setEnabled(Boolean(c?.copilot) && hasAIEntitlement(c, "ai.chat"));
      setNlqEntitled(hasAIEntitlement(c, "ai.nlquery"));
      setAiModels(c?.ai_models);
    }).catch(() => { setEnabled(false); setNlqEntitled(false); });
    // Platform owner → platform settings; tenant admin → their own workspace
    // settings. Read for the header, the readiness line and the connect banner;
    // changing them happens on Administration → Iris → AI models. Whichever
    // call the caller isn't authorized for simply stays null.
    const readModels = () => {
      api.copilotConfig().then(setCfg).catch(() => setCfg(null));
      api.aiTenantConfig().then(setTcfg).catch(() => setTcfg(null));
    };
    readModels();
    // A save on the AI models tab announces itself; read the settings again so
    // the header and the connect banner match what was saved.
    window.addEventListener(IRIS_MODELS_CHANGED, readModels);
    return () => window.removeEventListener(IRIS_MODELS_CHANGED, readModels);
  }, []);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [history.length, busy]);


  const send = async (text?: string) => {
    const content = (text ?? draft).trim();
    if (!content || busy) return;
    const newHistory = [...history, { role: "user", content } as CopilotMessage];
    const idx = newHistory.length; // index the assistant reply will land at
    setHistory(newHistory);
    setDraft("");
    setShowCatalogue(false); // an asked question is the answer the operator wants to see
    setBusy(true);
    setError(null);
    try {
      // The grounded engine answers EVERY typed question, key or no key. See the
      // ROUTING note at the top of this file for why this is unconditional.
      const ans = await askInConversation(content);
      if (!(ready && isCapabilityMiss(ans))) {
        setHistory([...newHistory, { role: "assistant", content: groundedToText(ans) }]);
        setGrounded((g) => ({ ...g, [idx]: ans }));
        return;
      }
      // The engine declined to place the question and a provider IS configured:
      // retry the CONVERSATION on the plain proxy so a follow-up ("shorter",
      // "what about the second one") still works. The answer is labelled from
      // the server's `is_grounded` — we never infer grounding here.
      const r = await api.copilotChat(newHistory);
      setHistory([...newHistory, { role: "assistant", content: extractAssistantText(r) }]);
      const nr = r as NormalizedChatResponse;
      if (nr.doc_refs?.length) setDocRefs((d) => ({ ...d, [idx]: nr.doc_refs! }));
      if (nr.lookups?.length) setLookups((d) => ({ ...d, [idx]: nr.lookups! }));
      if (nr.citations?.length) setChatCites((d) => ({ ...d, [idx]: nr.citations! }));
      if (nr.statements?.length) setChatStmts((d) => ({ ...d, [idx]: nr.statements! }));
      if (nr.disclaimers?.length) setChatDisc((d) => ({ ...d, [idx]: nr.disclaimers! }));
      // Provider-down fallback: the engine answered — render the rich grounded
      // card and disclose it with the slim banner (never a dead-end error).
      if (nr.fallback && nr.grounded) {
        setGrounded((g) => ({ ...g, [idx]: nr.grounded! }));
        // "models_off" is not an outage: the persistent models banner says
        // why, so the temporary provider-down note stays away.
        setFallbackNote(nr.fallback === "provider_unavailable");
      } else if (nr.provider && nr.provider !== "engine") {
        setFallbackNote(false); // provider is back — banner clears itself
      }
      if (nr.is_grounded !== true && !(nr.fallback && nr.grounded)) {
        setUngrounded((u) => ({ ...u, [idx]: true }));
      }
    } catch (e) {
      setError(operatorError(e, "Iris could not answer that — try again."));
    } finally {
      setBusy(false);
    }
  };

  // sendGrounded sends any text through the evidence-grounded /api/ai/ask
  // orchestrator (NOT the free-form proxy) — used for slash commands so the
  // backend resolves "/status" etc. to a structured, cited answer even when a
  // provider key is configured (a slash command is a shortcut, not a chat prompt).
  const sendGrounded = async (text: string, context?: Record<string, string>) => {
    if (!text.trim() || busy) return;
    const newHistory = [...history, { role: "user", content: text } as CopilotMessage];
    const idx = newHistory.length;
    setHistory(newHistory);
    setBusy(true);
    setError(null);
    try {
      const ans = await askStreaming(text, context);
      setHistory([...newHistory, { role: "assistant", content: groundedToText(ans) }]);
      setGrounded((g) => ({ ...g, [idx]: ans }));
    } catch (e) {
      setError(operatorError(e, "Iris could not answer that — try again."));
    } finally {
      setBusy(false);
    }
  };

  // Grounded "what's going on right now" — routes through the evidence-grounded
  // /api/ai/ask orchestrator (NOT the free-form proxy), so it works even before a
  // provider key is set (deterministic, tenant-scoped, cited). Rendered inline as
  // an ordinary assistant turn so the chat stays a single clean surface.
  const askGrounded = async () => {
    if (busy) return;
    const newHistory = [...history, { role: "user", content: "What's going on right now?" } as CopilotMessage];
    const idx = newHistory.length;
    setHistory(newHistory);
    setBusy(true);
    setError(null);
    try {
      const ans = await api.aiAsk("What is going on right now? What should the NOC focus on first?");
      setHistory([...newHistory, { role: "assistant", content: groundedToText(ans) }]);
      setGrounded((g) => ({ ...g, [idx]: ans }));
    } catch (e) {
      setError(operatorError(e, "Iris could not answer that — try again."));
    } finally {
      setBusy(false);
    }
  };

  // Grounded deep-dive on the highest-priority active incident. The backend now
  // resolves rank #1 from the priority queue itself (answerTopIncident), so a
  // single grounded ask both picks and explains the top incident — no client-side
  // two-step resolve, and it never dead-ends asking for an id. Works key-free.
  const askTopIncident = async () => {
    if (busy) return;
    const newHistory = [...history, { role: "user", content: "Explain the top incident" } as CopilotMessage];
    const idx = newHistory.length;
    setHistory(newHistory);
    setBusy(true);
    setError(null);
    try {
      const ans = await api.aiAsk("Explain the top incident");
      setHistory([...newHistory, { role: "assistant", content: groundedToText(ans) }]);
      setGrounded((g) => ({ ...g, [idx]: ans }));
    } catch (e) {
      setError(operatorError(e, "Iris could not answer that — try again."));
    } finally {
      setBusy(false);
    }
  };

  // The two starters on the empty panel (iris/questionCatalogue.ts).
  const starters = startersFor({ nlquery: nlqEntitled });
  const runStarter = (action: "now" | "topIncident" | "send", label: string) => {
    if (action === "now") void askGrounded();
    else if (action === "topIncident") void askTopIncident();
    else void send(label);
  };

  // A catalogue question with a part to fill in ("Why is BGP down on
  // <device>?") goes into the question box with that part SELECTED, so the
  // first keystroke replaces it. It is never sent with the placeholder in it.
  const fillQuestion = (q: string) => {
    setShowCatalogue(false);
    setDraft(q);
    const range = placeholderRange(q);
    requestAnimationFrame(() => {
      const ta = taRef.current;
      if (!ta) return;
      ta.focus();
      if (range) ta.setSelectionRange(range[0], range[1]);
    });
  };

  // AskIris (components/AskIris.tsx) — the `(i)` beside a number on any screen.
  // The panel catches the event and hands the pending ask down here.
  //
  // It goes through the GROUNDED route with the topic in context: the server
  // answers from its own authored file and refuses an unknown topic, so nothing
  // a page sends can widen or invent an answer.
  //
  // A ref, because the effect must fire on the ASK and nothing else: depending on
  // sendGrounded (which closes over the current history) would re-run it on every
  // turn of the conversation.
  const askRef = useRef(sendGrounded);
  askRef.current = sendGrounded;
  // An entry point's own question ("Ask Iris about this device", N-E4) is a
  // typed question in the box's conversation: the page's subject rides along
  // through the view context, exactly as if the operator had typed it.
  const sendRef = useRef(send);
  sendRef.current = send;
  // The seq already asked: an effect that runs twice for the same ask (React
  // StrictMode's mount re-run, or a remount before the panel clears it) must
  // not ask the question twice — each ask can be a model call.
  const askedSeqRef = useRef<number | null>(null);
  useEffect(() => {
    if (!ask) return;
    // An entry point usually opens Iris AND asks at once, before the caller's
    // AI entitlements have loaded. Asked then, the question went out with no
    // conversation (one starts only once ai.nlquery is known), so the server
    // never held it and the follow-up ("Who changed it?") had nothing to bind
    // to. Wait for the entitlements; drop the ask if Iris is off.
    if (enabled === null) return;
    if (askedSeqRef.current === ask.seq) return;
    askedSeqRef.current = ask.seq;
    if (enabled) {
      if (ask.topic) {
        askRef.current(ask.question?.trim() || `What does ${ask.topic} mean?`, { topic: ask.topic });
      } else if (ask.question?.trim()) {
        void sendRef.current(ask.question.trim());
      }
    }
    onAskHandled?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ask?.seq, enabled]);

  if (enabled === false) {
    return (
      <div className="op-chat" style={{ padding: 20 }}>
        <p style={{ color: "var(--muted)", fontSize: 13 }}>
          Iris AI is turned off. An administrator can enable it in the platform
          configuration.
        </p>
      </div>
    );
  }

  // Free-form readiness: the platform owner needs the platform key; a tenant
  // admin's workspace is ready on its OWN key, or on the platform AI service
  // when available and not opted out. (Non-admin users keep the grounded
  // engine; the server decides per-turn either way.)
  const tenantReady = !!tcfg?.assistant_enabled &&
    (tcfg.key_present || (tcfg.platform_key_available && !tcfg.no_platform_key));
  const ready = (!!cfg?.feature_enabled && !!cfg?.key_present) || tenantReady;
  // The header's engine line: which model answers, or the key-free engine.
  // Plain words only (owner 2026-10-17): the model family when one answers,
  // otherwise "Built-in" — never model ids, key states or engine jargon.
  const family = (p?: string) => (p === "openai" ? "GPT" : p === "gemini" ? "Gemini" : "Claude");
  const engineLine = cfg
    ? (ready ? family(cfg.provider) : "Built-in")
    : tcfg
      ? (tenantReady ? family(tcfg.provider) : "Built-in")
      : "Network assistant";

  // Slash menu: filter the pre-made questions by what's typed after "/".
  const slashQuery = draft.startsWith("/") ? draft.slice(1).toLowerCase().trim() : "";
  const slashMatches = !slashOpen ? [] : cmds.filter((c) =>
    !slashQuery || c.cmd.slice(1).includes(slashQuery) || c.title.toLowerCase().includes(slashQuery));

  // runSlash dispatches a guided command by sending the raw "/cmd" through the
  // GROUNDED engine — the backend resolves it to the same intent as the
  // equivalent natural-language question (commands are shortcuts, not bypasses).
  const runSlash = async (c: SlashCmd) => {
    setSlashOpen(false); setDraft("");
    if (c.cmd === "/help") { setShowHelp(true); return; }
    // Commands that need an incident (/explain, /owner, /missing, /itsm): resolve
    // the top-priority incident and pass it as context, so the command explains a
    // real problem instead of dead-ending at "which problem?". If nothing's
    // active, the backend answers honestly.
    if (c.ctx && !busy) {
      try {
        const id = topProblemId(await api.aiAsk("What is going on right now?"));
        if (id) { sendGrounded(c.cmd, { correlation_id: id }); return; }
      } catch { /* fall through to the context-free send */ }
    }
    sendGrounded(c.cmd);
  };

  return (
    <div className="op-chat">
      {/* Header — brand + control cluster: New · Settings · Help · [Dock · Expand] · Close. */}
      <div className="op-hd">
        <span className="op-hd-brand">
          <span className="op-hd-logo"><Icon name="copilot" size={15} /></span>
          <span className="op-hd-text">
            <span className="op-hd-title">{AI_NAME}</span>
            <span className="op-hd-sub">
              <span className={`op-dot ${ready ? "ok" : "warn"}`} />
              {/* Its own span: text-overflow does not apply to a flex container's
                  text, so a narrow (floating) header clipped the line mid-word. */}
              <span className="op-hd-sub-text" title={engineLine}>{engineLine}</span>
            </span>
          </span>
        </span>
        <span className="op-hd-actions">
          <button type="button" className="op-hd-btn op-hd-new" title="New conversation" aria-label="New conversation" onClick={newConversation}>+</button>
          {(cfg || tcfg) && (
            <button type="button" className="op-hd-btn" title="AI models" aria-label="AI models" data-testid="iris-models-link"
              onClick={openModels}>
              <Icon name="model" size={15} />
            </button>
          )}
          <button type="button" className={`op-hd-btn${showHelp ? " on" : ""}`} title="Help & documentation" aria-label="Help" aria-pressed={showHelp}
            onClick={() => setShowHelp((v) => !v)}>
            <Icon name="help" size={15} />
          </button>
          {controls}
          <button type="button" className="op-hd-btn" title="Close (Esc)" aria-label="Close Iris" onClick={() => setCopilotOpen(false)}>
            <Icon name="close" size={15} />
          </button>
        </span>
      </div>
      {context}
      {/* C5: admin-only (both config calls are 403 for operators). */}
      <ConnectModelBanner platform={cfg} workspace={cfg ? null : tcfg} onConnect={openModels} />

      {showHelp && (
        <div className="op-settings op-help">
          <div className="op-help-h">What Iris AI can do</div>
          {/* One list of question types, not two that drift: the catalogue. */}
          <button type="button" className="op-seeall op-seeall-left" onClick={() => { setShowHelp(false); setShowCatalogue(true); }}>
            See what you can ask <Icon name="chevron-right" size={14} />
          </button>
          {/* The claim, stated exactly as the routing makes it true (tracker
              330): grounded by default, labelled when it isn't. */}
          <div className="op-help-tip">Type <kbd>/</kbd> for suggested questions. Answers come from your own network data and show their sources. An answer from a general AI model is marked <b>General answer</b>.</div>
        </div>
      )}


      {/* Model-backed answers unavailable here (no add-on, or switched off):
          Iris still answers from the platform's data, and says what would
          change that. Persistent, not an error. */}
      {(() => {
        const b = modelsBanner(aiModels, cfg !== null);
        return b ? (
          <div data-testid="iris-models-banner" style={{
            display: "flex", alignItems: "center", gap: 8, padding: "6px 12px",
            fontSize: 14, color: "var(--muted)", borderBottom: "1px solid var(--line)",
          }}>
            <span className="op-dot" />
            <span style={{ flex: 1 }}>{b.text}</span>
          </div>
        ) : null;
      })()}

      {/* Provider-down disclosure — slim, dismissible, honest. */}
      {fallbackNote && (
        <div style={{
          display: "flex", alignItems: "center", gap: 8, padding: "5px 12px",
          fontSize: 12.5, color: "var(--muted)", background: "var(--panel-2, rgba(255,180,60,0.06))",
          borderBottom: "1px solid var(--line)",
        }}>
          <span className="op-dot warn" />
          <span style={{ flex: 1 }}>AI narration is temporarily unavailable — answers come straight from the correlation engine, fully cited.</span>
          <button className="op-hd-btn" style={{ width: 18, height: 18, fontSize: 12.5 }} title="Dismiss"
            onClick={() => setFallbackNote(false)}>×</button>
        </div>
      )}

      {/* Conversation */}
      <div className="op-msgs">
        {showCatalogue && (
          <QuestionCatalogue
            nlquery={nlqEntitled}
            onAsk={(q) => { setShowCatalogue(false); void send(q); }}
            onFill={fillQuestion}
            onClose={() => setShowCatalogue(false)}
          />
        )}
        {!showCatalogue && history.length === 0 && (
          <div className="op-welcome">
            <div className="op-welcome-icon"><Icon name="copilot" size={26} /></div>
            <div className="op-welcome-title">How can I help?</div>
            <div className="op-welcome-sub">Ask about your network, an incident, or setup.</div>
            {/* Exactly two starters (owner 2026-12-12), each checked against
                the route that answers it (iris/questionCatalogue.ts): what is
                wrong now — the grounded summary, key-free — and protocol
                health when the data arm can answer it. */}
            <div className="op-chips" data-testid="iris-starters">
              {starters.map((st) => (
                <button key={st.label} type="button" className="op-chip op-chip-primary" onClick={() => runStarter(st.action, st.label)}>
                  <Icon name={st.icon} size={14} /> {st.label}
                </button>
              ))}
            </div>
            <button type="button" className="op-seeall" onClick={() => setShowCatalogue(true)}>
              See what you can ask <Icon name="chevron-right" size={14} />
            </button>
            {(cfg && !cfg.key_present) || (!cfg && tcfg && tcfg.assistant_enabled && !tenantReady) ? (
              <div className="op-nokey">
                <Icon name="key" size={15} /> Connect a provider key for free-form chat.
                <button className="dash-btn accent" style={{ marginLeft: 6 }} onClick={openModels}>Add API key</button>
              </div>
            ) : null}
          </div>
        )}

        {!showCatalogue && history.map((m, i) => (
          <div key={i} className={`op-row ${m.role}`}>
            {m.role === "assistant" && <span className="op-avatar"><Icon name="copilot" size={14} /></span>}
            <div className={`op-bubble ${m.role}${m.role === "assistant" && grounded[i] ? " op-bubble-grounded" : ""}`}>
              {/* Provenance chip (tracker 330). Exactly one per assistant turn:
                  what this answer is, stated beside the answer itself rather
                  than as a blanket claim under the composer. */}
              {m.role === "assistant" && grounded[i] && (
                <div className="op-badges">
                  <span className="op-badge tone-accent" data-testid="iris-grounded-chip">
                    {groundedChipLabel(grounded[i])}
                  </span>
                </div>
              )}
              {m.role === "assistant" && !grounded[i] && ungrounded[i] && (
                <div className="op-badges">
                  <span className="op-badge tone-warn" data-testid="iris-ungrounded-chip">
                    General answer — not from your network data
                  </span>
                </div>
              )}
              {m.role === "assistant" && grounded[i]
                ? <GroundedAnswer ans={grounded[i]} onCite={leave} onClose={() => setCopilotOpen(false)} onAsk={(q) => { void send(q); }}
                    onInvestigate={() => {
                      // "Investigate this" (N-I1): the operator's own question again,
                      // as a full read-only investigation. The server binds the scope
                      // from it and refuses, in words, a caller without AI investigations.
                      const q = history[i - 1]?.role === "user" ? history[i - 1].content : "";
                      void sendGrounded(q.trim() ? q : "Investigate this", { iris_action: "investigate" });
                    }} />
                : m.role === "assistant" && chatStmts[i] && !m.content.includes("```")
                  ? <StatementText className="op-text" text={m.content} statements={chatStmts[i]} citations={chatCites[i]} onCite={leave} />
                  : renderContent(m.content)}
              {/* What the statement rules removed or reworded (N-B4). */}
              {m.role === "assistant" && !grounded[i] && chatDisc[i] && chatDisc[i].length > 0 && (
                <ul className="op-disc" data-testid="iris-chat-disclaimers" style={{ fontSize: 14, margin: "6px 0 0", paddingLeft: 18 }}>
                  {chatDisc[i].map((d) => <li key={d}>{d}</li>)}
                </ul>
              )}
              {/* Agent-loop trail: which governed lookups the assistant ran for
                  this answer, plus the evidence they produced (deep links). */}
              {m.role === "assistant" && lookups[i] && lookups[i].length > 0 && (
                <div className="op-inv">
                  <Icon name="search" size={11} /> Investigated {lookups[i].length}{" "}
                  {lookups[i].length === 1 ? "source" : "sources"} — {lookups[i].map((l) => l.label).join(" · ")}
                </div>
              )}
              {m.role === "assistant" && chatCites[i] && chatCites[i].length > 0 && (
                <div className="op-cites">
                  <span className="op-cites-h">Evidence</span>
                  {chatCites[i].map((c) => {
                    const text = c.label.length > 42 ? c.label.slice(0, 42) + "…" : c.label;
                    const href = answerCiteHref(c.href);
                    return href
                      ? <a key={c.id} className="op-cite" href={href} title={c.label}
                          onClick={leave}>{text}</a>
                      : <span key={c.id} className="op-cite" title={c.label}>{text}</span>;
                  })}
                </div>
              )}
              {/* Documentation the answer was grounded in — opens the Help drawer
                  at the exact page + section. */}
              {m.role === "assistant" && docRefs[i] && docRefs[i].length > 0 && (
                <div className="op-cites">
                  <span className="op-cites-h">From the docs</span>
                  {docRefs[i].map((r) => (
                    <a key={r.id} className="op-cite" href={r.href} title={r.label}
                      onClick={(e) => { e.preventDefault(); openHelp(r.href); }}>
                      <Icon name="docs" size={11} /> {r.label}
                    </a>
                  ))}
                </div>
              )}
            </div>
          </div>
        ))}

        {busy && (
          <div className="op-row assistant">
            <span className="op-avatar"><Icon name="copilot" size={14} /></span>
            {steps.length > 0 ? (
              <div className="op-bubble assistant"><IrisProgress steps={steps} /></div>
            ) : (
              <div className="op-bubble assistant op-typing"><span /><span /><span /></div>
            )}
          </div>
        )}
        <div ref={endRef} />
      </div>

      {error && <div className="op-error">{error}</div>}

      {/* Composer */}
      <form className="op-composer" onSubmit={(e) => { e.preventDefault(); if (!slashOpen) send(); }}>
        {/* Slash menu — pre-made questions, Claude-Code style. */}
        {slashOpen && slashMatches.length > 0 && (
          <div className="op-slash" role="listbox">
            <div className="op-slash-h">Quick questions</div>
            {slashMatches.map((c, i) => (
              <button type="button" key={c.cmd} role="option" aria-selected={i === slashIdx}
                className={`op-slash-item${i === slashIdx ? " on" : ""}`}
                onMouseEnter={() => setSlashIdx(i)} onClick={() => runSlash(c)}>
                <span className="op-slash-cmd">{c.cmd}</span>
                <span className="op-slash-title">{c.title}</span>
                <span className="op-slash-mod">{c.module}</span>
                {c.soon && <span className="op-slash-soon">not yet</span>}
              </button>
            ))}
          </div>
        )}
        <textarea
          ref={taRef}
          className="op-input"
          value={draft}
          onChange={(e) => {
            const v = e.target.value;
            setDraft(v);
            const open = v.startsWith("/");
            setSlashOpen(open);
            if (open) setSlashIdx(0);
          }}
          placeholder="Ask Iris AI…"
          rows={1}
          onKeyDown={(e) => {
            if (slashOpen && slashMatches.length > 0) {
              if (e.key === "ArrowDown") { e.preventDefault(); setSlashIdx((i) => (i + 1) % slashMatches.length); return; }
              if (e.key === "ArrowUp") { e.preventDefault(); setSlashIdx((i) => (i - 1 + slashMatches.length) % slashMatches.length); return; }
              if (e.key === "Enter" || e.key === "Tab") { e.preventDefault(); runSlash(slashMatches[slashIdx]); return; }
              // stopPropagation so Esc dismisses the menu WITHOUT the global
              // handler also closing the whole panel.
              if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); setSlashOpen(false); return; }
            }
            if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); }
          }}
        />
        <div className="op-composer-actions">
          <span className="op-composer-hint">Type / for suggestions</span>
          <button type="submit" className="op-send" disabled={busy || !draft.trim()} title="Send (⏎)">
            <Icon name="chevron" size={16} />
          </button>
        </div>
      </form>
    </div>
  );
}

// renderContent renders assistant/user text safely: fenced ``` blocks become
// <pre> (monospace, scrollable), everything else is plain pre-wrapped text. No
// HTML is ever interpreted (OWASP LLM02).
function renderContent(text: string) {
  const parts = text.split("```");
  return parts.map((p, i) =>
    i % 2 === 1
      ? <pre key={i} className="op-code">{p.replace(/^[a-zA-Z0-9_-]*\n/, "")}</pre>
      : <span key={i} className="op-text">{p}</span>,
  );
}

// topProblemId resolves the highest-priority active problem's id from a
// current-state answer: prefer the recommended-focus line (matched to its full
// citation id), else the first cited problem. Returns "" when nothing is active.
export function topProblemId(ans: AiAnswer): string {
  const cs = ans.current_state;
  const focus = (cs?.recommended_focus?.[0] || cs?.active_incidents?.[0] || "").trim();
  const short = focus.split(/[\s—-]+/)[0]; // leading short id, e.g. "614896e5"
  const cites = ans.citations || [];
  if (short) {
    const byFocus = cites.find((c) => c.id.startsWith("problem:") && c.id.slice(8).startsWith(short));
    if (byFocus) return byFocus.id.slice(8);
  }
  const first = cites.find((c) => c.id.startsWith("problem:"));
  return first ? first.id.slice(8) : "";
}

// GroundedAnswer renders an evidence-grounded answer (from /api/ai/ask) as a
// formatted card inside the chat: the narrative, per-mode structured facts, and
// clickable citations that deep-link into the source view. Model text is escaped
// React text (OWASP LLM02) — never HTML.
// faultCounts reads the live-state counts by Fault claim (RCA claims C4-4c).
// An answer saved before the server sent them has tier counts only, and a tier
// alone never confirms a fault: its confirmed cases count as suspected.
export function faultCounts(cs: AiAnswer["current_state"]): { confirmed: number; suspected: number; observed: number } {
  if (!cs) return { confirmed: 0, suspected: 0, observed: 0 };
  if (cs.confirmed_fault === undefined || cs.suspected_fault === undefined || cs.observed_fault === undefined) {
    return { confirmed: 0, suspected: cs.confirmed + cs.suspected, observed: cs.undetermined };
  }
  return { confirmed: cs.confirmed_fault, suspected: cs.suspected_fault, observed: cs.observed_fault };
}

// badgeTone maps a mode badge to a severity tone class for its pill.
function badgeTone(b: string): string {
  const l = b.toLowerCase();
  if (l === "confirmed fault" || l === "confirmed") return "crit"; // "confirmed": an answer saved before C4-4c
  if (l === "suspected" || l === "candidate" || l === "low evidence" || l === "missing evidence") return "warn";
  if (l === "evidence-only mode" || l.startsWith("ai provider")) return "muted";
  return "accent";
}

// didYouMeanAsks reads the server-written did-you-mean chips (hybrid NLU plan
// A7) off a data answer. Untrusted: only well-formed entries are kept, and a
// chip only ever re-asks the SERVER's rephrasing — the client builds nothing.
export function didYouMeanAsks(ans: AiAnswer): { label: string; question: string }[] {
  const raw = ans.mode === "data_query" ? ans.data?.did_you_mean_asks : undefined;
  if (!Array.isArray(raw)) return [];
  const out: { label: string; question: string }[] = [];
  for (const a of raw) {
    if (a && typeof a === "object" && typeof (a as { label?: unknown }).label === "string" && typeof (a as { question?: unknown }).question === "string") {
      const { label, question } = a as { label: string; question: string };
      if (label.trim() && question.trim()) out.push({ label: label.slice(0, 80), question: question.slice(0, 500) });
    }
    if (out.length === 6) break;
  }
  return out;
}

function GroundedAnswer({ ans, onCite, onClose, onAsk, onInvestigate }: { ans: AiAnswer; onCite: () => void; onClose: () => void; onAsk?: (q: string) => void; onInvestigate?: () => void }) {
  const { openHelp } = useShell();
  const [rated, setRated] = useState<"up" | "down" | null>(null);
  const rate = (r: "up" | "down") => {
    if (rated) return;
    setRated(r);
    // Send the answer's own id (IRIS Phase B) so the rating judges THIS answer,
    // not merely the principal's most recent conclusion. Answers that carry no
    // id fall back to that server-side rule.
    api.aiFeedback(r, ans.intent, undefined, ans.answer_id).catch(() => {}); // best-effort; never blocks the UI
  };
  const cs = ans.current_state;
  const faults = faultCounts(cs);
  const pr = ans.problem;
  const mod = ans.module;
  const kind =
    pr ? "RCA" : cs ? "Live state" : mod ? (mod.display_name || "Module") : ans.mode === "unavailable" ? "Notice" : "Answer";
  // Universal fields (Response-Quality layer) — fall back to the per-mode payload.
  const missing = ans.missing_evidence?.length ? ans.missing_evidence : pr?.missing_evidence;
  // Evidence the correlation engine found AGAINST its leading cause (tracker
  // 336; ai/orchestrator.go splitEvidence). It can quote device text, so it
  // renders as plain escaped text like every other bullet here (§15 LLM02).
  const against = (pr?.contradicting_evidence ?? []).filter((e) => typeof e === "string" && e.trim() !== "");
  const owner = ans.recommended_owner || pr?.recommended_owner;
  // Provider-fallback chips are pulled OUT of the top badge row and shown once as
  // a small footer note (spec §1/§8) — never a loud top badge or a headline.
  const badges = (ans.mode_badges ?? []).filter((b) => !/^(evidence-only|ai provider)/i.test(b));
  // C6: one footnote per answer — the model that answered, the specific reason
  // a model did not (timed out, paused, budget spent), or "from your data".
  const providerNote = answerFootnote(ans);
  const whyFirst = pr?.why_first ?? cs?.why_first;
  return (
    <div className="op-grounded">
      <div className="op-ans-head">
        {/* A plain "Answer" pill only repeated the provenance chip above it. */}
        {kind !== "Answer" && <span className="op-ans-kind">{kind}</span>}
        {pr && <span className="op-ans-id" title={pr.problem_id}>{friendlyProblemId(pr.problem_id)}</span>}
        <span className="op-ans-spacer" />
        <button type="button" className="op-ans-x" title="Close Iris AI" aria-label="Close" onClick={onClose}>
          <Icon name="close" size={13} />
        </button>
      </div>

      {/* Card title (spec §2) — e.g. "Current Operations Summary" — so the card is
          never labelled by a single incident's status. */}
      {ans.title && <div className="op-ans-cardtitle">{ans.title}</div>}

      {/* Badge row — status / confidence / low-evidence (spec §19). Provider
          fallback is NOT here; it is a footer note below. */}
      {(badges.length > 0 || ans.confidence_label) && (
        <div className="op-badges">
          {badges.map((b) => <span key={b} className={`op-badge tone-${badgeTone(b)}`}>{b}</span>)}
          {ans.confidence_label && <span className="op-badge tone-muted">Confidence: {ans.confidence_label}</span>}
        </div>
      )}

      {/* Statement classes (N-B4): each sentence with the server's class. */}
      {ans.text && <StatementText className="op-text" text={ans.text} statements={ans.statements} citations={ans.citations} onCite={onCite} />}
      {/* Lines of investigation (N-B3): what each check observed, beside the
          correlation engine's verdict — never a cause of Iris's own. */}
      {ans.hypotheses && <HypothesisTrace set={ans.hypotheses} />}
      {/* Read-only investigation (N-I1): how it ran, step by step. */}
      {ans.investigation && <InvestigationTrace trace={ans.investigation} />}
      {onInvestigate && !ans.investigation && ans.mode === "troubleshoot_finding" && (
        <div className="op-chips">
          <button type="button" className="op-chip" data-testid="iris-investigate" onClick={onInvestigate}>
            Investigate this fully
          </button>
        </div>
      )}
      {ans.mode === "data_query" && ans.data?.result !== undefined && (
        <div data-testid="op-data-answer">
          {/* The server chooses the view (N-E1) and sends it as `presentation`;
              an older server sends none and the client's default applies. */}
          <PresentationPlanRenderer result={ans.data.result} plan={ans.data.presentation} hint={hintFromAst(ans.data.ast)} />
        </div>
      )}
      {/* Did you mean (A7, owner D2): a name Iris could not place is offered,
          never applied — picking one asks the server's rephrasing. */}
      {onAsk && didYouMeanAsks(ans).length > 0 && (
        <div className="op-chips" data-testid="iris-did-you-mean">
          {didYouMeanAsks(ans).map((a) => (
            <button key={a.question} type="button" className="op-chip" onClick={() => onAsk(a.question)}>{a.label}</button>
          ))}
        </div>
      )}
      {/* "That's not what I meant" (N-C8): only on a data answer the server
          recorded — the id names the caller's own query-log record. */}
      {ans.mode === "data_query" && typeof ans.data?.query_log_id === "string" && (
        <QueryCorrection key={ans.data.query_log_id} queryId={ans.data.query_log_id} />
      )}

      {/* Live-state briefing: counts → focus + why → suspected list → watch items. */}
      {cs && (
        <div className="op-facts">
          <span className="op-fact op-fact-ok"><b>{faults.confirmed}</b> confirmed {faults.confirmed === 1 ? "fault" : "faults"}</span>
          <span className="op-fact op-fact-warn"><b>{faults.suspected}</b> suspected</span>
          <span className="op-fact"><b>{faults.observed}</b> not confirmed</span>
        </div>
      )}
      {/* Count legend (spec §6) — so several numbers never read as conflicting. */}
      {cs?.counts_legend && cs.counts_legend.length > 0 && (
        <ul className="op-legend">{cs.counts_legend.map((l, i) => <li key={i}>{l}</li>)}</ul>
      )}
      {cs?.recommended_focus && cs.recommended_focus.length > 0 && (
        <div className="op-section">
          <div className="op-sec-h">Recommended focus</div>
          <div className="op-focus">{cs.recommended_focus[0]}</div>
          {/* Status/confidence label the FOCUS only, inside the section (spec §2/§3). */}
          {(cs.focus_status || cs.focus_confidence) && (
            <div className="op-focus-meta">
              {cs.focus_status && <span className={`op-badge tone-${badgeTone(cs.focus_status)}`}>Recommended focus status: {cs.focus_status}</span>}
              {cs.focus_confidence && <span className="op-badge tone-muted">Evidence confidence: {cs.focus_confidence}</span>}
            </div>
          )}
          {cs.focus_reason && <div className="op-sec-note">{cs.focus_reason}</div>}
          {whyFirst && whyFirst.length > 0 && (
            <ul className="op-bullets" style={{ marginTop: 6 }}>{whyFirst.map((w, i) => <li key={i}>{w}</li>)}</ul>
          )}
        </div>
      )}
      {/* Section: active suspected incidents (breakdown) — kept SEPARATE from watch. */}
      {cs?.suspected_incidents && cs.suspected_incidents.length > 0 && (
        <div className="op-section">
          <div className="op-sec-h">Active incidents to action</div>
          <ol className="op-actions">{cs.suspected_incidents.map((it, i) => <li key={i}>{it}</li>)}</ol>
        </div>
      )}
      {/* Section: the other suspected incidents (NOC-focus "other" — spec §5). */}
      {ans.mode === "noc_focus_recommendation" && cs?.active_incidents && cs.active_incidents.length > 0 && (
        <div className="op-section">
          <div className="op-sec-h">Other active incidents to action</div>
          <ol className="op-actions">{cs.active_incidents.map((it, i) => <li key={i}>{it}</li>)}</ol>
        </div>
      )}
      {cs?.watch_note && (
        <div className="op-section">
          <div className="op-sec-h">Undetermined watch items</div>
          <div className="op-sec-note">{cs.watch_note}</div>
        </div>
      )}
      {cs?.impacted_entities && cs.impacted_entities.length > 0 && (
        <div className="op-kv"><span className="op-kv-k">Most impacted</span> {cs.impacted_entities.slice(0, 8).join(", ")}</div>
      )}

      {/* Recommended owner (inferred when unassigned). */}
      {owner && <div className="op-kv"><span className="op-kv-k">Recommended owner</span> {owner}</div>}

      {/* Evidence against the leading cause — shown beside what is missing, so
          an RCA answer never reads as more certain than the engine is. */}
      {against.length > 0 && (
        <div className="op-section" data-testid="iris-evidence-against">
          <div className="op-sec-h">Evidence against this cause</div>
          <ul className="op-bullets">{against.map((e, i) => <li key={i}>{e}</li>)}</ul>
        </div>
      )}

      {/* Missing evidence — clean operational bullets. */}
      {missing && missing.length > 0 && (
        <div className="op-section">
          <div className="op-sec-h">Missing evidence</div>
          <ul className="op-bullets">{missing.map((m, i) => <li key={i}>{m}</li>)}</ul>
        </div>
      )}

      {/* P4 module-aware answer — a focused read of one module's tools. */}
      {mod && mod.items && mod.items.length > 0 && (
        <ul className="op-modlist">
          {mod.items.slice(0, 8).map((it, i) => (
            <li key={i} className="op-moditem">{it}</li>
          ))}
        </ul>
      )}
      {mod?.notes && mod.notes.length > 0 && (
        <div className="op-kv"><span className="op-kv-k">Note</span> {mod.notes.join(" ")}</div>
      )}

      {/* N-I4: writes Iris proposed — waiting for someone else. */}
      {(ans.action_proposals?.length ?? 0) > 0 && <ActionProposalCards proposals={ans.action_proposals ?? []} />}

      {/* Recommended next actions — numbered. */}
      {ans.recommendations && ans.recommendations.length > 0 ? (
        <RecommendationCards cards={ans.recommendations} citations={ans.citations ?? []} />
      ) : ans.next_actions && ans.next_actions.length > 0 && (
        <div className="op-section">
          <div className="op-sec-h">Recommended next actions</div>
          <ol className="op-actions">{ans.next_actions.map((a, i) => <li key={i}>{a}</li>)}</ol>
          <div className="iris-card-foot">{NO_ACTION_NOTICE}</div>
        </div>
      )}

      {ans.citations && ans.citations.length > 0 && (
        <div className="op-cites">
          {ans.citations.slice(0, 12).map((c: AiCitation) => (
            // Doc citations open the Help drawer at the exact page+section;
            // evidence citations deep-link into the source view as before.
            c.href && c.href.startsWith("/docs")
              ? <a key={c.id} className="op-cite" href={c.href} title={c.label}
                  onClick={(e) => { e.preventDefault(); openHelp(c.href); }}>
                  <Icon name="docs" size={11} /> {c.label || c.id}
                </a>
              : answerCiteHref(c.href)
                ? <a key={c.id} className="op-cite" href={answerCiteHref(c.href)!} title={c.label} onClick={onCite}>
                    <Icon name="external" size={11} /> {c.label || c.id}
                  </a>
                // Not a page (a query citation has no href) or not a safe one:
                // the reference is still shown, as text.
                : <span key={c.id} className="op-cite" title={c.label}>{c.label || c.id}</span>
          ))}
        </div>
      )}

      {/* Disclaimers stay small; provider state is a single footer note, not a sentence. */}
      {ans.disclaimers && ans.disclaimers.length > 0 && (
        <div className="op-disc">{ans.disclaimers.join(" ")}</div>
      )}
      {/* Provider fallback — shown ONCE, small, as a footer note (spec §1/§8). */}
      {providerNote && <div className="op-provnote">{providerNote}</div>}

      {/* Answer feedback (privacy-safe: rating + intent only). */}
      {ans.mode !== "unavailable" && (
        <div className="op-fb">
          {rated ? (
            <span className="op-fb-thanks">Thanks — feedback recorded.</span>
          ) : (
            <>
              <span className="op-fb-q">Was this helpful?</span>
              <button type="button" className="op-fb-btn" title="Helpful" aria-label="Helpful" onClick={() => rate("up")}>👍</button>
              <button type="button" className="op-fb-btn" title="Not helpful" aria-label="Not helpful" onClick={() => rate("down")}>👎</button>
            </>
          )}
        </div>
      )}
    </div>
  );
}

// groundedToText is the plain-text fallback stored as the chat-bubble content
// (the rich card renders from the structured answer when present). It is just the
// narrative summary — badges/sections/provider-state are rendered by the card,
// not flattened into the text (no duplication).
export function groundedToText(ans: AiAnswer): string {
  return (ans.text || "").trim() || "No active correlations right now — the fleet is quiet.";
}

function extractAssistantText(r: CopilotChatResponse): string {
  if (typeof (r as { text?: unknown }).text === "string") return (r as { text: string }).text;
  if ((r as AnthropicChatResponse).content) {
    return (r as AnthropicChatResponse).content.filter((c) => c.type === "text").map((c) => c.text).join("");
  }
  if ((r as OpenAIChatResponse).choices) return (r as OpenAIChatResponse).choices[0]?.message?.content ?? "";
  return JSON.stringify(r);
}
