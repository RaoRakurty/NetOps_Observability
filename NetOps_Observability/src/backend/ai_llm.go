// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"errors"
	"fmt"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/aidecision"
	"netops/backend/internal/aiprovider"
	"netops/backend/processors"
)

// ai_llm.go — adapts the existing provider-agnostic proxy (copilot.go's chain:
// bounds, key custody, redaction, audit all live there) to the ai.LLMClient
// seam. The ai package never holds a key or makes a raw HTTP call; it asks this
// adapter to complete with a SERVER-OWNED system prompt (LLM01). The provider
// chain resolves PER PRINCIPAL (ai_tenant_config.go): a tenant's BYO key wins,
// a strict tenant never rides the platform key.
type aiLLM struct {
	srv    *server
	claims jwtClaims
}

// Complete is the tier-less completion: the pre-router behaviour, and what any
// caller that has not routed a tier gets.
func (l aiLLM) Complete(ctx context.Context, system string, msgs []ai.LLMMessage) (string, string, error) {
	return l.CompleteTier(ctx, "", system, msgs)
}

// CompleteTier satisfies ai.TieredLLMClient: the orchestrator hands over the
// tier the §10 router chose for this answer, and the per-principal provider
// chain resolves that tier to a model name. The tier NEVER changes which
// provider or which key is used — only which of that configuration's model
// names is called — so the BYO-key rules (a tenant's own key wins; a strict
// tenant rides nothing) are structurally untouched by it.
func (l aiLLM) CompleteTier(ctx context.Context, tier ai.ModelTier, system string, msgs []ai.LLMMessage) (string, string, error) {
	text, provider, _, err := l.CompleteTierWithUsage(ctx, tier, system, msgs)
	return text, provider, err
}

// CompleteTierWithUsage satisfies ai.LLMUsageClient: the same chain, plus the
// provider's OWN token accounting for the call that answered (tracker 337
// N-A4). Every completion — not only the agent loop's — is charged against the
// tenant's daily budget (LLM04): the provider-reported total when there is
// one, else the coarse chars/4 estimate the budget has always used.
func (l aiLLM) CompleteTierWithUsage(ctx context.Context, tier ai.ModelTier, system string, msgs []ai.LLMMessage) (string, string, ai.TokenUsage, error) {
	cmsgs := make([]copilotMessage, 0, len(msgs))
	chars := len(system)
	for _, m := range msgs {
		// Only user/assistant turns cross the boundary; the system prompt is the
		// orchestrator's server-owned string passed separately (never client-set).
		role := m.Role
		if role != "assistant" {
			role = "user"
		}
		cmsgs = append(cmsgs, copilotMessage{Role: role, Content: m.Content})
		chars += len(m.Content)
	}
	// LLM04: a tenant that has spent its daily budget gets no further provider
	// call. The error makes every call site take its existing deterministic,
	// evidence-only path — the product keeps answering, key-free.
	tenant, _ := principalTenant(l.claims)
	if l.srv.aiToolBudget != nil && !l.srv.aiToolBudget.Allow(tenant, l.srv.dailyTokensFor(tenant)) {
		return "", "", ai.TokenUsage{}, errAIBudgetExhausted
	}
	cands := l.srv.providerCandidatesForTier(l.claims, tier)
	if len(cands) == 0 {
		return "", "", ai.TokenUsage{}, errNoAIProvider
	}
	var lastErr error
	skipped, tried := 0, 0 // tried: candidates that reached the breaker
	ctx = l.srv.egressCtx(ctx, l.claims)
	// down: providers this call already knows are out as a whole (key refused,
	// unreachable, struck) — their fallback models are skipped silently, so a
	// bad key is not sent twice and a skip is logged once per provider.
	down := map[string]bool{}
	for i, cand := range cands {
		if down[cand.name] {
			continue
		}
		// The stage's budget is spent: no later candidate can answer in it,
		// and calling one would only record a failure that is not its own.
		if i > 0 && ctx.Err() != nil {
			break
		}
		// One strike per request (ai.ModelStruck): a model — or a whole
		// provider — that already timed out or failed in THIS request is not
		// waited on again.
		if serr := ai.ModelStruck(ctx, cand.name, cand.model); serr != nil {
			lastErr = serr
			var skip *ai.ModelSkippedError
			if errors.As(serr, &skip) && skip.Model == "" {
				down[cand.name] = true
			}
			logInfo("ai.provider", "model call skipped: the provider already failed in this request",
				map[string]any{"tenant": tenant, "provider": cand.name, "model": cand.model, "tier": string(tier), "stage": ai.StageOf(ctx),
					"error_class": ai.ClassifyProviderError(serr)})
			continue
		}
		if tried > 0 {
			// N-E2: an earlier model in this chain did not answer; the operator
			// sees the switch rather than a silent extra wait.
			ai.EmitTrace(ctx, ai.TraceEvent{Type: ai.TraceModelFallback})
		}
		tried++
		c, err := l.srv.callProviderGuarded(ctx, tenant, tier, cand, system, cmsgs)
		if err == nil {
			l.charge(c, chars)
			// The decision ledger names the model that answered (N-A6); a
			// no-op outside a ledgered request. The answer's own note feeds
			// the per-answer footnote (C6).
			aidecision.FromContext(ctx).NoteModel(aidecision.ModelUse{Provider: cand.name, Name: cand.model, Tier: string(tier)})
			ai.NoteModelUsed(ctx, cand.name, cand.model)
			if cand.fallback {
				logInfo("ai.provider", "fallback model answered", map[string]any{
					"tenant": tenant, "provider": cand.name, "model": cand.model, "tier": string(tier), "stage": ai.StageOf(ctx)})
			}
			return c.Text, cand.name, c.Usage, nil
		}
		if errors.Is(err, ai.ErrProviderBreakerOpen) {
			skipped++
		}
		ai.NoteModelFailed(ctx, cand.name, cand.model, err)
		if ai.ProviderWide(ai.ClassifyProviderError(err)) {
			down[cand.name] = true
		}
		lastErr = err
		// Raw provider error stays server-side (SR-022); fall through to the next.
	}
	if tried > 0 && skipped == tried {
		return "", "", ai.TokenUsage{}, ai.ErrProviderBreakerOpen
	}
	// Wrapped, not replaced: the caller's honest footer ("timed out", "paused")
	// is decided from the class of the last failure.
	return "", "", ai.TokenUsage{}, fmt.Errorf("no AI provider answered: %w", lastErr)
}

// egressCtx attaches the CALLER's community mask to a provider call's context
// (ai.WithEgressScrub): its own tenant's values plus the platform's, every
// tenant's only for a cross-tenant caller (internal/credscrub). It replaces the
// process default (the union, kept for callers with no request) because the
// model's answer comes back to this caller: an answer that echoed "***" where
// the caller's own log held another tenant's community would tell the caller
// the string is one. Every request path that reaches ai.ProviderDo goes through
// here: aiLLM (the grounded engine, Iris NL), the copilot's plain chat and its
// agent loop.
//
// It then applies the hiding rules of the workspaces whose data the caller can
// read (owner decision 12, 2026-12-19: nothing a workspace hides leaves for a
// model): the caller's own workspace, every workspace's for a cross-tenant
// caller. Rules that cannot be read fail closed — the body sent is "{}", the
// provider refuses it, and nothing is disclosed.
func (s *server) egressCtx(ctx context.Context, claims jwtClaims) context.Context {
	if s == nil {
		return ctx
	}
	tenant, cross := principalTenant(claims)
	var community func([]byte) []byte
	if cs := s.credScrub; cs != nil {
		community = func(body []byte) []byte { return cs.For(tenant, cross).MaskJSON(body) }
	}
	hide, herr := s.egressMasker(ctx, tenant, cross)
	if community == nil && herr == nil && hide.Empty() {
		return ctx
	}
	return ai.WithEgressScrub(ctx, func(body []byte) []byte {
		if community != nil {
			body = community(body)
		}
		if herr != nil {
			logWarn("ai", "model call refused: hiding rules could not be read", map[string]any{"error": herr.Error()})
			return []byte("{}")
		}
		out, err := hide.JSON(body)
		if err != nil {
			logWarn("ai", "model call refused: body could not be masked", map[string]any{"error": err.Error()})
			return []byte("{}")
		}
		return out
	})
}

// egressMasker is the hiding rules a model call made for this caller applies:
// its own workspace's, or every workspace's for a cross-tenant caller.
func (s *server) egressMasker(ctx context.Context, tenant string, cross bool) (*processors.Masker, error) {
	if s.processors == nil {
		return nil, nil
	}
	if cross {
		rules, err := s.processors.AllEnabled(ctx)
		if err != nil {
			return nil, err
		}
		return processors.NewMasker(rules), nil
	}
	return s.workspaceMasker(ctx, tenant)
}

// errAIBudgetExhausted is the refusal once a tenant's daily token budget is spent.
var errAIBudgetExhausted = ai.ErrBudgetExhausted

// errNoAIProvider: no provider this caller may use is configured.
var errNoAIProvider = fmt.Errorf("no AI provider configured: %w", ai.ErrNoProvider)

// breakerWouldAdmit PEEKS both breakers a call to c passes (the provider's
// and the model's) without claiming a half-open probe.
func (s *server) breakerWouldAdmit(tenant string, c providerCandidate) bool {
	if s.aiBreaker == nil {
		return true
	}
	if s.aiBreaker.State(tenant, c.name) != aiprovider.Closed {
		return s.aiBreaker.Peek(tenant, c.name)
	}
	return s.aiBreaker.Peek(tenant, aiprovider.Target(c.name, c.model))
}

// callProviderGuarded is ONE provider attempt behind the guards every model
// call shares (Iris latency batch 2026-11-10, CLAUDE.md §9/§10):
//   - the (tenant, provider) and (tenant, model) circuit breakers — an open one skips the call
//     (ErrProviderBreakerOpen) instead of paying another full timeout;
//   - one structured log line for EVERY failure (provider, model, tier, http
//     status, provider reason, error class, latency — never the key, the
//     prompt or the provider's message text);
//   - netops_ai_provider_call_seconds{provider,tier,outcome}.
//
// A call the caller abandoned (context canceled) or that never left (budget)
// is not the provider's failure and does not move the breaker.
func (s *server) callProviderGuarded(ctx context.Context, tenant string, tier ai.ModelTier, cand providerCandidate, system string, msgs []copilotMessage) (ai.Completion, error) {
	tierLabel := string(tier)
	// Two breakers per (tenant, provider): the provider's own, moved only by
	// failures that are about the whole provider (key refused, unreachable),
	// and one per model, moved by everything else that counts (overloaded,
	// retired, out of quota, slow). An open provider breaker gates every model
	// of it, and its half-open probe is claimed on the provider.
	target := aiprovider.Target(cand.name, cand.model)
	gate := target
	if s.aiBreaker.State(tenant, cand.name) != aiprovider.Closed {
		gate = cand.name
	}
	if !s.aiBreaker.Allow(tenant, gate) {
		s.aiProvCalls.ObserveCall(cand.name, tierLabel, ai.ProvBreakerOpen, 0)
		return ai.Completion{}, ai.ErrProviderBreakerOpen
	}
	start := time.Now()
	// A fast-tier call asks for the least hidden reasoning the model offers
	// (ai/thinking.go); other tiers keep the provider default.
	c, err := ai.CallProviderUsage(ai.WithTierThinking(ctx, tier), cand.name, cand.key, cand.model, system, msgs)
	took := time.Since(start)
	outcome := ai.ClassifyProviderError(err)
	// A deadline that expired because the CALLER'S context ended (client gone)
	// is a cancellation, not a provider timeout.
	if outcome == ai.ProvTimeout && errors.Is(ctx.Err(), context.Canceled) {
		outcome = ai.ProvCanceled
	}
	s.aiProvCalls.ObserveCall(cand.name, tierLabel, outcome, took.Seconds())
	switch {
	case err == nil:
		s.aiBreaker.Record(tenant, target, false)
		s.aiBreaker.Record(tenant, cand.name, false)
		// Every answered call is measured too: model, stage, latency and the
		// provider's own tokens, hidden reasoning included (aiprovider/usage.go).
		s.aiProvCalls.RecordSuccess(aiprovider.Call{Tenant: tenant, Provider: cand.name, Model: cand.model, Tier: tierLabel,
			Stage: ai.StageOf(ctx), KeySource: cand.source, Latency: took, InputTokens: c.Usage.InputTokens,
			OutputTokens: c.Usage.OutputTokens, ThinkingTokens: c.Usage.ThinkingTokens, UsageReported: c.Usage.Reported})
	case ai.CountsAgainstProvider(outcome) && ai.ProviderWide(outcome):
		s.aiBreaker.Record(tenant, cand.name, true)
		if gate == target {
			s.aiBreaker.Release(tenant, target)
		}
	case ai.CountsAgainstProvider(outcome):
		// The provider answered (or was reached) and refused only this model:
		// the key and the path work, so the provider breaker is healthy.
		s.aiBreaker.Record(tenant, target, true)
		s.aiBreaker.Record(tenant, cand.name, false)
	default:
		s.aiBreaker.Release(tenant, gate)
	}
	if err != nil {
		fields := map[string]any{
			"tenant": tenant, "provider": cand.name, "model": cand.model, "tier": tierLabel,
			"key_source": cand.source, "error_class": outcome, "latency_ms": took.Milliseconds(),
			"breaker": s.aiBreaker.State(tenant, target).String(), "provider_breaker": s.aiBreaker.State(tenant, cand.name).String(),
			"fallback": cand.fallback,
		}
		if st := ai.ProviderStatusOf(err); st != 0 {
			fields["http_status"] = st
		}
		var se *ai.ProviderStatusError
		if errors.As(err, &se) && se.Reason != "" {
			fields["provider_reason"] = se.Reason
		}
		var ee *ai.ProviderEmptyError
		if errors.As(err, &ee) {
			fields["finish_reason"], fields["block_reason"], fields["thought_tokens"] = ee.FinishReason, ee.BlockReason, ee.ThoughtTok
		}
		logWarn("ai.provider", "model provider call failed", fields)
	}
	return c, err
}

// charge meters one successful completion against the caller's tenant budget.
func (l aiLLM) charge(c ai.Completion, promptChars int) {
	if l.srv == nil || l.srv.aiToolBudget == nil {
		return
	}
	tenant, _ := principalTenant(l.claims)
	tokens := int(c.Usage.InputTokens + c.Usage.OutputTokens)
	if !c.Usage.Reported {
		tokens = (promptChars + len(c.Text)) / 4
	}
	l.srv.aiToolBudget.Charge(tenant, tokens)
}

// aiModelBudgets is the per-stage model budget (never block a ready answer on a
// model): AI_MODEL_BUDGET_FAST / AI_MODEL_BUDGET_STRONG as Go durations
// ("8s", "15s"); unset or invalid → the ai package defaults. Clamped by
// ai.StageBudgets.For to the transport ceiling.
func aiModelBudgets() ai.StageBudgets {
	return ai.StageBudgets{
		Fast:   envDuration("AI_MODEL_BUDGET_FAST", ai.DefaultFastBudget),
		Strong: envDuration("AI_MODEL_BUDGET_STRONG", ai.DefaultStrongBudget),
	}
}

// aiBreakerConfig: AI_PROVIDER_BREAKER_FAILURES consecutive failures open a
// (tenant, provider) breaker for AI_PROVIDER_BREAKER_COOLDOWN (a Go duration).
func aiBreakerConfig() aiprovider.Config {
	return aiprovider.Config{
		Threshold: envInt("AI_PROVIDER_BREAKER_FAILURES", aiprovider.DefaultThreshold),
		Cooldown:  envDuration("AI_PROVIDER_BREAKER_COOLDOWN", aiprovider.DefaultCooldown),
	}
}

// usableProviderCandidates is the caller's provider chain minus the providers
// whose (tenant, provider) breaker would refuse a call right now. It PEEKS —
// it never claims a half-open probe — so a "should we try at all" check cannot
// starve the call that follows it.
func (s *server) usableProviderCandidates(claims jwtClaims, tier ai.ModelTier) []providerCandidate {
	tenant, _ := principalTenant(claims)
	var out []providerCandidate
	for _, c := range s.providerCandidatesForTier(claims, tier) {
		if s.breakerWouldAdmit(tenant, c) {
			out = append(out, c)
		}
	}
	return out
}
