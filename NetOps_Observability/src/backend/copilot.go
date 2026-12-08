// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/aidecision"
	"netops/backend/internal/aientitlement"
)

// appKnowledge is the authoritative, version-controlled brief about THIS product,
// compiled into the binary and injected into the server-owned system prompt so
// the assistant is grounded in the application (architecture, config,
// troubleshooting) rather than guessing. Editing the .md updates the assistant.
//
//go:embed copilot_knowledge.md
var appKnowledge string

// copilot.go — AI Copilot endpoint.
//
// The frontend Iris AI tab posts a chat history to /api/copilot/chat.
// We forward to the configured LLM provider and stream the response back.
// Provider credentials are resolved at request time: a tenant's own key, else
// the platform key saved in the UI, else (only when nothing is saved) the env
// break-glass key — see platformProviderKeys in copilot_config.go.
//
// Trust boundary (OWASP LLM Top 10 — see CLAUDE.md §15):
//   - The endpoint is authenticated + audited (withAuth/withAudit in main.go).
//   - The system prompt is SERVER-controlled; a client-supplied "system" field
//     or "system"-role message is ignored (LLM01: no client jailbreak).
//   - The conversation is bounded (body size, message count, total chars) and
//     output tokens are capped (LLM04: no unbounded provider cost / DoS).
//   - The service does NOT auto-pull log/metric context; the UI adds any
//     context to the message list, so a misbehaving model can't reach into
//     arbitrary indices on its own.
//   - Responses are rendered as escaped text by the SPA (LLM02: no output-as-HTML).
//
// GROUNDING HONESTY (tracker 330). This endpoint is NOT the grounded engine.
// What comes back from here is, in descending order of grounding:
//   - an agent-loop answer that actually executed governed read-only lookups,
//   - the grounded orchestrator answering because no provider could be reached,
//   - a PLAIN provider completion with no tenant evidence behind it at all.
//
// Every response therefore carries `is_grounded`, and the UI labels anything
// that is false rather than rendering it beside a "grounded, tenant-scoped and
// cited" claim. The SERVER states it; the client never infers it from the
// endpoint it happened to call.

// copilotBodyCap caps the request body (LLM04: bound the request).
const copilotBodyCap = 256 << 10

type copilotRequest struct {
	Messages []copilotMessage `json:"messages"`
	// System is accepted for backward compatibility but IGNORED: the system
	// prompt is server-controlled (OWASP LLM01 — a client must not be able to
	// override the model's instructions / jailbreak it). See handleCopilot.
	System string `json:"system,omitempty"`
}

// The message sanitizer, doc-ref hygiene, provider transport and default
// system prompt moved to ai/llm_transport.go (Phase-2 W3.5). Aliases below;
// env resolution (chain/keys/models) and the docs index stay here.
type (
	copilotMessage = ai.ChatMessage
	copilotDocRef  = ai.DocRef
)

// orgBlock is the caller's approved Network context (N-F1, orgContextBlock):
// "" for none. It follows the persona and comes BEFORE the brevity contract and
// the data-not-instructions fence, so customer-declared text is never the last
// word the model reads before evidence.
func (s *server) copilotSystemPrompt(orgBlock string) string {
	persona := ai.DefaultSystemPrompt()
	if b := strings.TrimSpace(orgBlock); b != "" {
		persona += "\n\n" + b
	}
	// The brevity contract rides EVERY prompt: operators live in a console, and
	// style instructions ("too verbose", "briefly") are commands, not
	// commentary — live incident 2026-07-02.
	persona += "\n\nBREVITY: be concise by default — at most ~6 short sentences unless the operator asks for detail. ALWAYS obey style instructions immediately: \"too verbose\"/\"briefly\"/\"shorter\" means answer the operator's previous question again in 2-3 sentences keeping the counts, the top item and the next action. Never respond to a style instruction with a menu of capabilities. Your earlier replies are not part of this conversation: never quote, paraphrase or claim to remember one."
	// The data-vs-instruction fence rides EVERY prompt the same way, and for
	// the same structural reason: nothing customer-written above (Network
	// context) can delete the LLM01 stance on untrusted content (CLAUDE.md
	// §15). Concatenated after, so no earlier text can reach it. The
	// agent loop gets it a second time inside ai.AgentDoctrine — that path is
	// the one carrying live syslog, so belt and braces is correct there.
	persona += "\n\n" + ai.DataNotInstructionsFence()
	// Always ground the assistant in the embedded application knowledge.
	if k := strings.TrimSpace(appKnowledge); k != "" {
		return persona + "\n\n" + k
	}
	return persona
}

func (s *server) handleCopilot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// FEATURE_COPILOT no longer gates this route (owner 2026-11-12/13): the
	// assistant is the ai.chat entitlement below (the Iris switch), and every
	// provider call is the AI add-on gate in providerCandidatesForTier. With
	// the add-on off this route still answers, evidence-only.

	// SR-021: per-principal rate limit. Each chat turn is a paid provider call, so
	// an authenticated user spamming /api/copilot/chat is a provider-cost DoS.
	// Keyed by tenant|user (authenticated identity, not a spoofable IP);
	// COPILOT_RATE_PER_MIN tunes the budget (default 20/min, ≤0 disables).
	claims, _ := userFrom(r.Context())
	if !s.copilotLimiter.AllowN(claims.Tenant+"|"+claims.Sub, envInt("COPILOT_RATE_PER_MIN", 20)) {
		writeError(w, http.StatusTooManyRequests, fmt.Errorf("copilot rate limit exceeded — slow down"))
		return
	}
	// N-A7: ai.chat — the tier mapping, the Iris switch and the caller's own
	// tenant switch (the assistant is per-tenant, not platform-global; cross-
	// tenant principals are not tenant-gated). FEATURE_COPILOT above stays the
	// provider-proxy switch on top of it.
	if !s.requireAIEntitlement(w, claims, aientitlement.Chat) {
		return
	}

	// Bound the request body before decoding (LLM04: no unbounded input).
	r.Body = http.MaxBytesReader(w, r.Body, copilotBodyCap)
	var req copilotRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// Only the operator's own turns survive: client system AND assistant turns
	// are dropped (LLM01; tracker 337 N-A5 — the server owns the conversation).
	operatorTurns, err := ai.SanitizeMessages(req.Messages)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	question := ai.LatestUserMessage(operatorTurns)
	msgs := ai.ServerConversation(operatorTurns)
	// Server-controlled system prompt — req.System is intentionally ignored.
	system := s.copilotSystemPrompt(s.orgContextBlock(r.Context(), claims))

	// One brain (N-A5): the grounded engine for this request is built at most
	// once and shared — the agent loop runs on ITS registry and policy engine,
	// and the provider-down fallback asks it.
	var orch *ai.Orchestrator
	engine := func() *ai.Orchestrator {
		if orch == nil {
			orch = s.newOrchestrator(r, claims)
		}
		return orch
	}

	// Docs-portal grounding (intelligence plan P1): retrieve the sections most
	// relevant to the operator's LATEST question and append them as a labeled
	// reference DATA block (LLM01: retrieved content is quoted material, never
	// instructions). Retrieval is server-side and deterministic; the retrieved
	// pages ride back to the UI as clickable "From the docs" links either way.
	docRefs := []copilotDocRef{}
	if question != "" {
		hits := aiDocsIndex.Search(question, 3)
		if block := ai.PromptBlock(hits, 2000, 7000); block != "" {
			system += "\n\n" + block
		}
		for _, h := range hits {
			if h.Chunk.Href != "" {
				docRefs = append(docRefs, copilotDocRef{ID: h.Chunk.ID, Label: h.Chunk.Breadcrumb, Href: h.Chunk.Href})
			}
		}
	}

	// The AI add-on is off for this caller (not licensed, switched off, or the
	// tenant's assistant has no model): the grounded engine answers —
	// evidence-only, tenant-scoped, key-free — and the reply says why, so the
	// panel can show the right banner instead of an error.
	if d := s.aiDecide(claims, aientitlement.Model); !d.Granted {
		if question != "" {
			if ans, err := engine().Ask(r.Context(), s.aiPrincipal(claims), question, nil); err == nil {
				writeJSON(w, http.StatusOK, map[string]any{
					"provider": "engine", "text": ans.Text, "grounded": ans, "doc_refs": docRefs,
					"fallback": "models_off", "models_reason": string(d.Reason),
					"is_grounded": true,
				})
				return
			}
		}
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("Iris AI models are not available here, and the question could not be answered from your data alone"))
		return
	}

	// Agent loop (intelligence plan P2): when investigations are on and this
	// caller is in the rollout, let the model investigate with governed read-only
	// tools before answering. Falls back to plain chat when the loop can't start
	// (no budget, provider refuses) — but a turn that already executed lookups
	// fails cleanly rather than silently restarting as an unGrounded chat.
	if s.agentLoopEligible(claims) {
		if handled := s.tryAgentLoop(w, r, claims, engine, msgs, system, docRefs); handled {
			return
		}
	}

	// Provider fallback chain, resolved PER PRINCIPAL (ai_tenant_config.go): a
	// tenant's own BYO key wins outright; a strict tenant (no_platform_key) gets
	// nothing rather than riding the platform key; otherwise the platform chain
	// applies (per-provider env keys, then the UI-stored platform key), order
	// configurable via COPILOT_PROVIDER_CHAIN. Each candidate is tried in order;
	// on provider error the next is attempted; the first success wins.
	attempted := false
	tenant, _ := principalTenant(claims)
	down := map[string]bool{} // providers out as a whole (key refused, unreachable): their fallback model is not asked
	for _, cand := range s.providerCandidates(claims) {
		name := cand.name
		if down[name] {
			continue
		}
		attempted = true
		// The shared guard: breaker, one structured failure log, call metrics.
		c, err := s.callProviderGuarded(s.egressCtx(r.Context(), claims), tenant, "", cand, system, msgs)
		if err != nil && ai.ProviderWide(ai.ClassifyProviderError(err)) {
			down[name] = true
		}
		text := c.Text
		if err == nil && strings.TrimSpace(text) != "" {
			// Strip any doc citation the model INVENTED (an id not among the
			// retrieved chunks) — same fake-authority guardrail as the grounded
			// engine, scoped to doc: ids so ordinary bracketed prose survives.
			text = ai.StripFabricatedDocRefs(text, docRefs)
			// A plain completion: retrieved documentation may have been appended
			// to the system prompt, but NO tenant evidence was read and nothing
			// was verified against citations. Say so (tracker 330).
			writeJSON(w, http.StatusOK, map[string]any{
				"provider": name, "text": text, "doc_refs": docRefs, "is_grounded": false,
			})
			return
		}
		// SR-022: the provider's raw error body is logged server-side by
		// providerDo, never echoed to the client; callProviderGuarded logged
		// the failure's class. Fall through to the next.
	}
	// Provider-down fallback (owner decision 2026-07-02): the grounded engine
	// answers when no LLM can — evidence-only, tenant-scoped, key-free — with a
	// disclosure the UI renders as a slim banner. The assistant degrades, never
	// dead-ends. (No key configured at all still explains how to add one.)
	if attempted {
		if question != "" {
			// Every provider just failed this turn: the engine answers WITHOUT
			// a model, so its routing policy does not wait on one again.
			eng := engine()
			eng.LLM, eng.AgentAnswer = nil, nil
			if ans, err := eng.Ask(r.Context(), s.aiPrincipal(claims), question, nil); err == nil {
				logInfo("copilot", "provider unavailable — engine fallback answered", map[string]any{"tenant": claims.Tenant})
				writeJSON(w, http.StatusOK, map[string]any{
					"provider": "engine", "text": ans.Text, "grounded": ans, "doc_refs": docRefs,
					"fallback": "provider_unavailable",
					// The orchestrator answered: tenant-scoped, redacted, cited.
					"is_grounded": true,
				})
				return
			}
		}
		writeError(w, http.StatusBadGateway, fmt.Errorf("Iris AI couldn't reach the AI provider — please try again; if it persists, check the API key in settings"))
		return
	}
	writeError(w, http.StatusServiceUnavailable, fmt.Errorf("Iris AI isn't connected to an AI provider yet — open the assistant settings (gear icon) and add an API key"))
}

// firstUsableProvider resolves the provider and model the agent loop runs on:
// the first candidate (tenant BYO key first, then the platform chain, each
// followed by its same-provider fallback model) that has not already failed
// in this request (ai.ModelStruck) and whose (tenant, model) breaker would
// admit a call. The loop uses exactly one provider per turn (no cross-provider
// loop resumption, plan §3.d). With candidates but none usable it returns the
// reason (the first skip's error) and an empty key; with no candidate at all,
// an empty key and nil.
func (s *server) firstUsableProvider(ctx context.Context, claims jwtClaims) (name, key, model string, skipped error) {
	tenant, _ := principalTenant(claims)
	for _, c := range s.providerCandidates(claims) {
		if serr := ai.ModelStruck(ctx, c.name, c.model); serr != nil {
			if skipped == nil {
				skipped = serr
			}
			continue
		}
		if !s.breakerWouldAdmit(tenant, c) {
			if skipped == nil {
				skipped = ai.ErrProviderBreakerOpen
			}
			continue
		}
		return c.name, c.key, c.model, nil
	}
	return "", "", "", skipped
}

// tryAgentLoop attempts the tool-driven investigation for this turn. Returns
// true when it wrote the response (success OR a mid-loop failure that must not
// silently restart as plain chat); false → caller falls through to plain chat.
func (s *server) tryAgentLoop(w http.ResponseWriter, r *http.Request, claims jwtClaims, engine func() *ai.Orchestrator, msgs []copilotMessage, system string, docRefs []copilotDocRef) bool {
	name, key, model, skipped := s.firstUsableProvider(r.Context(), claims)
	if key == "" {
		if skipped != nil {
			logInfo("ai", "agent loop skipped: every configured model is paused or already failed", map[string]any{
				"tenant": claims.Tenant, "error_class": ai.ClassifyProviderError(skipped)})
		}
		return false // no usable provider — the plain path tries the chain or renders the "add a key" message
	}
	tenant, _ := principalTenant(claims)
	if !s.aiToolBudget.Allow(tenant, s.dailyTokensFor(tenant)) {
		logWarn("ai", "agent loop skipped — daily token budget exhausted", map[string]any{"tenant": claims.Tenant})
		return false // fail closed to chat-without-tools (plan §4.5), disclosed via provider note
	}
	p := s.aiPrincipal(claims)
	// One brain, one registry (tracker 337 N-A5): the loop runs on the grounded
	// engine's own toolbox — the same registry entries (Phase-A tools and
	// search_docs included), the same tenant-scoped data source and seams, the
	// same policy engine. Gate 1 is the manifest below; gate 2 re-runs inside
	// executeAgentTool through the same Toolbox.Authorize the engine uses.
	reg, pol := agentToolbox(engine())
	specs := ai.Toolbox{Registry: reg, Policy: pol}.Manifest(p)
	if len(specs) == 0 {
		return false // caller can run nothing — plain chat is strictly better
	}
	// Server-owned investigation playbook + current-time anchor (models cannot
	// resolve "last night" without knowing now).
	system += "\n\n" + ai.AgentDoctrine(time.Now().UTC())
	call := func(ctx context.Context, sys string, turns []ai.AgentTurn, sp []ai.ToolSpec) (string, []ai.ToolCall, error) {
		return ai.CallTools(s.egressCtx(ctx, claims), ai.ProviderDo, name, key, model, sys, turns, sp)
	}
	preIDs := make([]string, 0, len(docRefs))
	for _, dr := range docRefs {
		preIDs = append(preIDs, dr.ID)
	}
	// The copilot turn is a ledgered decision (tracker 337 N-A8): every tool
	// call it makes is recorded, hashes only, like an /api/ai/ask decision.
	rec := s.copilotDecisionStart(claims, msgs)
	res, err := s.runAgentLoop(aidecision.WithRecorder(r.Context(), rec), claims, p, reg, pol, specs, system, msgs, preIDs, call)
	s.copilotDecisionFinish(r, claims, rec, name, model, res, err)
	if err != nil {
		logWarn("ai", "agent loop failed", map[string]any{"provider": name, "calls": res.Calls, "err": err.Error()})
		if res.Calls == 0 {
			return false // nothing executed — plain chat retry is safe
		}
		// Lookups already ran; disclose the failure instead of silently
		// re-answering without them (plan §3.d: fail the turn cleanly).
		writeError(w, http.StatusBadGateway, fmt.Errorf("Iris AI couldn't finish the investigation — please try again"))
		return true
	}
	// Doc-kind citations from search_docs join the "From the docs" chips (and
	// the [doc:…] strip set); everything else stays an evidence citation.
	docSet := make(map[string]bool, len(docRefs))
	for _, dr := range docRefs {
		docSet[strings.ToLower(dr.ID)] = true
	}
	evCites := make([]ai.Citation, 0, len(res.Citations))
	for _, c := range res.Citations {
		if c.Kind != "doc" {
			evCites = append(evCites, c)
			continue
		}
		if docSet[strings.ToLower(c.ID)] {
			continue
		}
		if ref, ok := docRefForChunkID(c.ID); ok {
			docRefs = append(docRefs, ref)
			docSet[strings.ToLower(c.ID)] = true
		}
	}
	text := ai.StripFabricatedDocRefs(res.Text, docRefs)
	statements := res.Statements
	if text != res.Text {
		// The doc-ref strip changed the prose after it was classified: the
		// statements no longer spell it, so the UI shows the plain text.
		statements = nil
	}
	// Grounded only if the loop ACTUALLY investigated. A turn where the model
	// declined every tool and simply talked is a plain completion wearing the
	// agent loop's clothes; it must not claim to be anything else.
	writeJSON(w, http.StatusOK, map[string]any{
		"provider": name, "text": text, "doc_refs": docRefs,
		"lookups": res.Lookups, "investigated": len(res.Lookups),
		"citations": evCites, "truncated": res.Truncated,
		"is_grounded": len(res.Lookups) > 0,
		"statements":  statements, "disclaimers": res.Disclaimers,
	})
	return true
}

// docRefForChunkID resolves a doc citation id back to its chunk so the UI chip
// carries the clean breadcrumb + Help-drawer link (small embedded corpus — a
// linear scan per doc citation is fine).
func docRefForChunkID(id string) (copilotDocRef, bool) {
	for _, c := range aiDocsIndex.All() {
		if strings.EqualFold(c.ID, id) {
			return copilotDocRef{ID: c.ID, Label: c.Breadcrumb, Href: c.Href}, true
		}
	}
	return copilotDocRef{}, false
}

// copilotDocRef is one retrieved documentation section returned alongside the
// answer, so the UI can render "From the docs" links that open the Help drawer.
func slicesContains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

func copilotProviderChain() []string {
	if raw := strings.TrimSpace(os.Getenv("COPILOT_PROVIDER_CHAIN")); raw != "" {
		var out []string
		for _, t := range strings.Split(raw, ",") {
			if p := ai.NormalizeProvider(t); p != "" && !slicesContains(out, p) {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	order := []string{"openai", "gemini", "anthropic"}
	if p := ai.NormalizeProvider(os.Getenv("COPILOT_PROVIDER")); p != "" && order[0] != p {
		out := []string{p}
		for _, o := range order {
			if o != p {
				out = append(out, o)
			}
		}
		return out
	}
	return order
}

// providerKey is the ENV break-glass key for a provider (support/TAC only,
// owner rule 2026-12-07). It is consulted only when no key is saved in the UI;
// never call it directly to pick a key — use platformProviderKeys.
func providerKey(name string) string {
	switch name {
	case "openai":
		if k := os.Getenv("OPENAI_API_KEY"); k != "" {
			return k
		}
	case "gemini":
		if k := os.Getenv("GEMINI_API_KEY"); k != "" {
			return k
		}
		if k := os.Getenv("GOOGLE_API_KEY"); k != "" {
			return k
		}
	case "anthropic":
		if k := os.Getenv("ANTHROPIC_API_KEY"); k != "" {
			return k
		}
	}
	if name == ai.NormalizeProvider(envOr("COPILOT_PROVIDER", "openai")) {
		return os.Getenv("COPILOT_API_KEY")
	}
	return ""
}

// providerModel resolves the model: per-provider override, else legacy
// COPILOT_MODEL for the configured provider, else a sensible default.
func providerModel(name string) string {
	envVar := map[string]string{"openai": "OPENAI_MODEL", "gemini": "GEMINI_MODEL", "anthropic": "ANTHROPIC_MODEL"}[name]
	if m := os.Getenv(envVar); m != "" {
		return m
	}
	if name == ai.NormalizeProvider(envOr("COPILOT_PROVIDER", "openai")) {
		if m := os.Getenv("COPILOT_MODEL"); m != "" {
			return m
		}
	}
	switch name {
	case "openai":
		return "gpt-4o-mini"
	case "gemini":
		// The recommended default (ai.RecommendedModels): a GA model id, never a
		// moving alias (see the Gemini note there, 2026-11-12). A GA id can be
		// retired; that fails loudly as "model not found" in the settings Test
		// and is replaced on purpose, where an alias changes silently.
		return ai.RecommendedModels()["gemini"].Default
	case "anthropic":
		return "claude-sonnet-4-6"
	}
	return ""
}
