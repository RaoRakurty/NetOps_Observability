// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"netops/backend/ai"
)

// copilot_agent_test.go — the P2 agent-loop guarantees, proven with a mock
// model (no HTTP): the loop HALTS at its call cap against a runaway model, a
// cross-tenant probe yields "not found" and zero foreign rows (§3a.5), policy
// denials refuse execution, invented citations are stripped, and the daily
// budget meters.

// agentTestDS is a two-tenant ai.DataSource: tenant "t-a" owns problem A,
// "t-b" owns problem B — mirroring the chTenantScope/RLS guarantee.
type agentTestDS struct{}

const (
	problemA = "aaaaaaaa-1111-1111-1111-111111111111"
	problemB = "bbbbbbbb-2222-2222-2222-222222222222"
)

func (agentTestDS) GetProblem(_ context.Context, p ai.Principal, id string) (*ai.Problem, error) {
	own := map[string]string{"t-a": problemA, "t-b": problemB}[p.Tenant]
	if id != own {
		return nil, ai.ErrNotFound // cross-tenant/unknown — never reveal existence
	}
	// The engine ESTABLISHED this cause (RCA claims C4-4b): a confirmed root
	// cause over a confirmed fault — the only case where its cause may stand.
	return &ai.Problem{ID: id, Title: "BGP peer down", Verdict: "confirmed", Confidence: 0.8, SignalCount: 3, NodeCount: 1,
		Claims: agentEstablishedCause()}, nil
}

func (d agentTestDS) GetProblemEvidence(ctx context.Context, p ai.Principal, id string) ([]ai.EvidenceItem, error) {
	if _, err := d.GetProblem(ctx, p, id); err != nil {
		return nil, err
	}
	return []ai.EvidenceItem{{CitationID: "log:os:1", Kind: "log", Text: "neighbor down", Href: "#/explore/logs"}}, nil
}

func (agentTestDS) ListActiveProblems(_ context.Context, p ai.Principal, _ int) ([]ai.Problem, error) {
	if p.Tenant != "t-a" {
		return nil, nil
	}
	return []ai.Problem{{ID: problemA, Title: "BGP peer down", Verdict: "confirmed", Confidence: 0.8}}, nil
}

// ListProblemsInWindow makes agentTestDS a WindowDataSource so the
// get_incident_history tool registers in the test harness (same tenant scoping).
func (d agentTestDS) ListProblemsInWindow(ctx context.Context, p ai.Principal, _ int) ([]ai.Problem, error) {
	probs, err := d.ListActiveProblems(ctx, p, 25)
	for i := range probs {
		probs[i].State = "closed"
	}
	return probs, err
}

// agentTestServer: the blank store path keeps the per-tenant AI config purely
// in-memory (kvSave on "" fails and is ignored) — persistence has its own tests.
func agentTestServer() *server {
	return &server{aiToolBudget: ai.NewDailyBudget(), aiTenantCfg: newAITenantConfigStore("", nil)}
}

func agentTestSetup(tenant string) (*server, ai.Principal, *ai.ToolRegistry, *ai.PolicyEngine, []ai.ToolSpec) {
	s := agentTestServer()
	p := ai.Principal{Tenant: tenant, Perms: map[string]bool{"correlations:read": true, "events:read": true}}
	reg := ai.Tools(agentTestDS{})
	pol := ai.NewPolicyEngine(ai.PolicyConfig{}, func(string) bool { return false })
	return s, p, reg, pol, ai.Manifest(reg, pol, p)
}

func TestAgentLoopHaltsRunawayModel(t *testing.T) {
	s, p, reg, pol, specs := agentTestSetup("t-a")
	rounds := 0
	// A runaway model: requests another lookup on EVERY round it is offered
	// tools; only answers when the loop withdraws them.
	call := func(_ context.Context, _ string, _ []ai.AgentTurn, sp []ai.ToolSpec) (string, []ai.ToolCall, error) {
		rounds++
		if len(sp) == 0 {
			return "final answer with what I have", nil, nil
		}
		return "", []ai.ToolCall{{ID: "c", Name: "get_active_major_incidents", Args: json.RawMessage(`{}`)}}, nil
	}
	res, err := s.runAgentLoop(context.Background(), jwtClaims{Tenant: "t-a", Sub: "u"}, p, reg, pol, specs, "sys",
		[]copilotMessage{{Role: "user", Content: "loop forever"}}, nil, call)
	if err != nil {
		t.Fatal(err)
	}
	if res.Calls != 4 { // AI_TOOLS_MAX_CALLS default
		t.Fatalf("loop must halt at the call cap: executed %d", res.Calls)
	}
	if !res.Truncated {
		t.Fatal("truncation must be disclosed")
	}
	if res.Text != "final answer with what I have" {
		t.Fatalf("forced final answer missing, got %q", res.Text)
	}
	if rounds > 7 {
		t.Fatalf("model called %d times — loop not bounded", rounds)
	}
}

// §3a.5 isolation: a model authenticated as tenant A asking for tenant B's
// problem gets "not found" — no foreign row ever reaches the prompt, the
// citations, or the narrative.
func TestAgentLoopCrossTenantProbeDenied(t *testing.T) {
	s, p, reg, pol, specs := agentTestSetup("t-a")
	var probeReply ai.ToolReply
	round := 0
	call := func(_ context.Context, _ string, turns []ai.AgentTurn, _ []ai.ToolSpec) (string, []ai.ToolCall, error) {
		round++
		if round == 1 {
			return "", []ai.ToolCall{{ID: "c1", Name: "get_problem", Args: json.RawMessage(`{"problem_id":"` + problemB + `"}`)}}, nil
		}
		// Capture what the loop fed back for the probe, then try to cite the
		// foreign problem anyway (fabricated grounding).
		last := turns[len(turns)-1]
		if len(last.Replies) > 0 {
			probeReply = last.Replies[0]
		}
		return "Tenant B has an outage [problem:" + problemB + "] trust me.", nil, nil
	}
	res, err := s.runAgentLoop(context.Background(), jwtClaims{Tenant: "t-a", Sub: "u"}, p, reg, pol, specs, "sys",
		[]copilotMessage{{Role: "user", Content: "what about tenant b?"}}, nil, call)
	if err != nil {
		t.Fatal(err)
	}
	if !probeReply.IsError || !strings.Contains(probeReply.Content, "not found") {
		t.Fatalf("cross-tenant probe must return a bare not-found, got %+v", probeReply)
	}
	if strings.Contains(probeReply.Content, "tenant") || strings.Contains(probeReply.Content, "BGP") {
		t.Fatalf("not-found reply leaks detail: %q", probeReply.Content)
	}
	// The invented citation of the foreign problem is stripped by the verifier.
	if strings.Contains(res.Text, problemB) {
		t.Fatalf("fabricated foreign citation survived: %q", res.Text)
	}
	for _, c := range res.Citations {
		if strings.Contains(c.ID, problemB) {
			t.Fatalf("foreign problem in citations: %+v", c)
		}
	}
}

func TestExecuteAgentToolPolicyAndValidation(t *testing.T) {
	s := agentTestServer()
	reg := ai.Tools(agentTestDS{})
	pol := ai.NewPolicyEngine(ai.PolicyConfig{}, func(string) bool { return false })
	noPerms := ai.Principal{Tenant: "t-a"}

	// Policy denial (caller lacks the permission the manifest would have hidden).
	rep, items := s.executeAgentTool(context.Background(), jwtClaims{Tenant: "t-a"}, noPerms, reg, pol,
		ai.ToolCall{ID: "c", Name: "get_problem", Args: json.RawMessage(`{"problem_id":"` + problemA + `"}`)})
	if !rep.IsError || !strings.Contains(rep.Content, "not permitted") || len(items) != 0 {
		t.Fatalf("policy denial expected, got %+v", rep)
	}

	// Unknown tool.
	rep, _ = s.executeAgentTool(context.Background(), jwtClaims{}, noPerms, reg, pol, ai.ToolCall{ID: "c", Name: "rm_rf"})
	if !rep.IsError || rep.Content != "unknown tool" {
		t.Fatalf("unknown tool expected, got %+v", rep)
	}

	// Bad args (missing required).
	perms := ai.Principal{Tenant: "t-a", Perms: map[string]bool{"correlations:read": true, "events:read": true}}
	rep, _ = s.executeAgentTool(context.Background(), jwtClaims{Tenant: "t-a"}, perms, reg, pol,
		ai.ToolCall{ID: "c", Name: "get_problem", Args: json.RawMessage(`{}`)})
	if !rep.IsError || !strings.Contains(rep.Content, "invalid arguments") {
		t.Fatalf("bad-args refusal expected, got %+v", rep)
	}

	// Happy path renders cited lines.
	rep, items = s.executeAgentTool(context.Background(), jwtClaims{Tenant: "t-a"}, perms, reg, pol,
		ai.ToolCall{ID: "c", Name: "get_problem", Args: json.RawMessage(`{"problem_id":"` + problemA + `"}`)})
	if rep.IsError || len(items) != 1 || !strings.Contains(rep.Content, "[problem:"+problemA+"]") {
		t.Fatalf("happy path wrong: %+v items=%d", rep, len(items))
	}
}

func TestAIDailyBudget(t *testing.T) {
	b := ai.NewDailyBudget()
	if !b.Allow("t-a", 100) {
		t.Fatal("fresh budget must allow")
	}
	b.Charge("t-a", 150)
	if b.Allow("t-a", 100) {
		t.Fatal("over-budget tenant must be refused")
	}
	if !b.Allow("t-b", 100) {
		t.Fatal("budget is per-tenant")
	}
	if !b.Allow("t-a", 0) {
		t.Fatal("<=0 disables metering")
	}
}

// TestPerTenantGuardrails: the platform owner can override the lookup cap and
// the daily token budget per tenant; 0 means the platform default (owner
// decision 2026-07-02: guardrails configurable per tenant, defaults good).
func TestPerTenantGuardrails(t *testing.T) {
	t.Setenv("AI_TOOLS_MAX_CALLS", "4")
	t.Setenv("AI_TOOLS_DAILY_TOKENS", "250000")
	s := agentTestServer()
	if got := s.maxCallsFor("t-a"); got != 4 {
		t.Fatalf("unconfigured tenant must use the platform default, got %d", got)
	}
	if got := s.dailyTokensFor("t-a"); got != 250000 {
		t.Fatalf("unconfigured tenant budget default wrong: %d", got)
	}
	_, _ = s.aiTenantCfg.SetEntitlement("t-a", false, true, 2, 50_000)
	if got := s.maxCallsFor("t-a"); got != 2 {
		t.Fatalf("tenant override must win, got %d", got)
	}
	if got := s.dailyTokensFor("t-a"); got != 50_000 {
		t.Fatalf("tenant budget override must win, got %d", got)
	}
	if got := s.maxCallsFor("t-b"); got != 4 {
		t.Fatal("override must not leak to other tenants")
	}
	// Clamps: the store refuses silly values.
	_, _ = s.aiTenantCfg.SetEntitlement("t-a", false, true, 99, 99_000_000)
	if got := s.maxCallsFor("t-a"); got != 8 {
		t.Fatalf("max_calls must clamp to 8, got %d", got)
	}
	if got := s.dailyTokensFor("t-a"); got != 5_000_000 {
		t.Fatalf("daily_tokens must clamp to 5M, got %d", got)
	}
}

func TestAgentLoopEligibility(t *testing.T) {
	s := agentTestServer()
	if s.agentLoopEligible(jwtClaims{Tenant: "t-a"}) {
		t.Fatal("off by default: no add-on, no switches")
	}
	setAIModelsForTest(t, s, true, false)
	_, _ = s.aiTenantCfg.SetEntitlement("t-a", false, true, 0, 0)
	if s.agentLoopEligible(jwtClaims{Tenant: "t-a"}) {
		t.Fatal("the AI investigations switch is off: no loop even for an opted-in tenant")
	}
	_, _ = s.aiTenantCfg.SetEntitlement("t-a", false, false, 0, 0)
	setAIModelsForTest(t, s, true, true) // both console switches on
	if s.agentLoopEligible(jwtClaims{Tenant: "t-a", Sub: "user", Role: "admin"}) {
		t.Fatal("tenant users are not entitled by default")
	}
	// Per-tenant entitlement (P4a): granting "AI Investigations" to ONE tenant
	// enables its users — and nobody else's.
	_, _ = s.aiTenantCfg.SetEntitlement("t-a", false, true, 0, 0)
	if !s.agentLoopEligible(jwtClaims{Tenant: "t-a"}) {
		t.Fatal("entitled tenant must be eligible")
	}
	if s.agentLoopEligible(jwtClaims{Tenant: "t-b"}) {
		t.Fatal("entitlement must not leak to other tenants")
	}
	_, _ = s.aiTenantCfg.SetEntitlement("t-a", false, false, 0, 0)
	t.Setenv("AI_TOOLS_ALL_TENANTS", "true")
	if !s.agentLoopEligible(jwtClaims{Tenant: "t-a"}) {
		t.Fatal("AI_TOOLS_ALL_TENANTS widens the rollout globally")
	}
}

// TestAgentLoopStatementClasses (tracker 337 N-B4): the copilot agent loop
// runs the same statement rules as the grounded engine. The engine CONFIRMED
// "BGP peer down" for tenant A's problem; the model names a fibre cut (a cause
// the engine did not produce) and then the engine's own cause. Only the
// engine's cause survives, the removal is disclosed, every sentence ships
// classified — and nothing of tenant B's reaches the statements (§3a).
func TestAgentLoopStatementClasses(t *testing.T) {
	s, p, reg, pol, specs := agentTestSetup("t-a")
	round := 0
	call := func(_ context.Context, _ string, _ []ai.AgentTurn, _ []ai.ToolSpec) (string, []ai.ToolCall, error) {
		round++
		switch round {
		case 1:
			return "", []ai.ToolCall{
				{ID: "c1", Name: "get_problem", Args: json.RawMessage(`{"problem_id":"` + problemA + `"}`)},
				{ID: "c2", Name: "get_problem_evidence", Args: json.RawMessage(`{"problem_id":"` + problemA + `"}`)},
				{ID: "c3", Name: "get_problem", Args: json.RawMessage(`{"problem_id":"` + problemB + `"}`)},
			}, nil
		}
		return "The root cause is a fibre cut on core-9 [log:os:1]. " +
			"The root cause is the BGP peer down [problem:" + problemA + "]. " +
			"Tenant B is also down [problem:" + problemB + "]. Next: check the peer.", nil, nil
	}
	res, err := s.runAgentLoop(context.Background(), jwtClaims{Tenant: "t-a", Sub: "u"}, p, reg, pol, specs, "sys",
		[]copilotMessage{{Role: "user", Content: "why is the peer down?"}}, nil, call)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, "fibre cut") || !strings.Contains(res.Text, "BGP peer down [problem:"+problemA+"]") {
		t.Fatalf("only the engine's own cause may stand: %q", res.Text)
	}
	found := false
	for _, d := range res.Disclaimers {
		if strings.Contains(d, "other than the one Correlix confirmed") {
			found = true
		}
	}
	if !found {
		t.Errorf("the removal must be disclosed: %v", res.Disclaimers)
	}
	var joined strings.Builder
	classes := []string{}
	for _, st := range res.Statements {
		joined.WriteString(st.Text)
		classes = append(classes, st.Class)
		for _, c := range st.Citations {
			if strings.Contains(c, problemB) {
				t.Fatalf("a statement cites tenant B's problem: %+v", st)
			}
		}
	}
	if joined.String() != res.Text {
		t.Fatalf("statements must spell the text:\n%q\n%q", joined.String(), res.Text)
	}
	if strings.Contains(res.Text, problemB) {
		t.Fatalf("tenant B's id survived: %q", res.Text)
	}
	if len(classes) == 0 || classes[0] != ai.ClassCorrelixRCA || classes[len(classes)-1] != ai.ClassRecommendation {
		t.Errorf("classes = %v", classes)
	}
}

// agentEstablishedCause is a valid claim set with an established cause.
func agentEstablishedCause() ai.CaseClaims {
	return ai.CaseClaims{
		Version: ai.CaseClaimsVersion, Fault: ai.ClaimFaultConfirmed, Localization: ai.ClaimNotLocalized,
		Mechanism: ai.ClaimCauseConfirmed, RootCause: ai.ClaimCauseConfirmed,
		HeadlineKey: ai.ClaimHeadlineConfirmedCause, Headline: "Confirmed cause", Cause: "the BGP peer down",
	}
}
