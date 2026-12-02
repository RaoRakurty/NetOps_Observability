// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/aidecision"
	"netops/backend/internal/aientitlement"
	"netops/backend/internal/aiscore"
	"netops/backend/internal/apikey"
	"netops/backend/internal/chatops"
	"netops/backend/internal/entityalias"
	"netops/backend/internal/evalconsent"
	"netops/backend/internal/incident"
	"netops/backend/internal/incidentfp"
	"netops/backend/internal/irisaction"
	"netops/backend/internal/iriscache"
	"netops/backend/internal/irisconvo"
	"netops/backend/internal/irishypo"
	"netops/backend/internal/irisinvest"
	"netops/backend/internal/irislearning"
	"netops/backend/internal/irismcp"
	"netops/backend/internal/irisquerylog"
	"netops/backend/internal/irisreplay"
	"netops/backend/internal/irisstream"
	"netops/backend/internal/iristriage"
	"netops/backend/internal/iristrigger"
	"netops/backend/internal/jwks"
	nlqast "netops/backend/internal/nlquery/ast"
	"netops/backend/internal/nlquery/chips"
	"netops/backend/internal/nlquery/compile"
	"netops/backend/internal/nlquery/explain"
	"netops/backend/internal/nlquery/lex"
	"netops/backend/internal/nlquery/modelc"
	"netops/backend/internal/nlquery/plan"
	"netops/backend/internal/nlquery/present"
	"netops/backend/internal/nlquery/resolve"
	"netops/backend/internal/nlquery/validate"
	"netops/backend/internal/orgcontext"
	"netops/backend/internal/platformdb"
	"netops/backend/internal/srcauthority"
	"netops/backend/internal/tac"
	"netops/backend/internal/tenantrunbook"
	"netops/backend/models"
	"netops/backend/safehttp"
)

// ai_handlers.go — the Iris AI HTTP surface. POST /api/ai/ask runs the
// orchestrator (classify → route → Policy Engine → tenant-scoped evidence →
// grounded answer). Read-only (v1); FEATURE_AI gates it (off by default).

// aiEnabled gates the Iris AI endpoints. ON BY DEFAULT (owner directive,
// 2026-07-04): key-free grounded mode is in-process, deterministic, and makes
// NO external calls — external LLM answers still require a provider key, so no
// data leaves the host without explicit config (LLM06). Disable explicitly
// with FEATURE_AI=false or FEATURE_COPILOT=false. FEATURE_AI wins when both are
// set; the legacy FEATURE_COPILOT is honored for existing deployments.
// errIrisOffOnInstall is the refusal while aiEnabled is false. It names the
// install setting instead of telling an administrator to edit .env: customers
// never edit .env, and the Features page has no switch for it.
var errIrisOffOnInstall = errors.New("Iris is turned off on this installation (FEATURE_AI=false in its install settings)")

func aiEnabled() bool {
	if v := os.Getenv("FEATURE_AI"); v != "" {
		return v == "true"
	}
	if v := os.Getenv("FEATURE_COPILOT"); v != "" {
		return v == "true"
	}
	return true
}

// envFlagLookup answers module-availability flags (ENABLE_*) from the env.
func envFlagLookup(flag string) bool { return os.Getenv(flag) == "true" }

// aiKB is the Network Expert Knowledge Base, parsed once from the embedded
// playbooks at startup (curated, offline, no tenant data). Shared read-only
// across requests.
var aiKB = ai.LoadKB()

// aiDocsIndex is the documentation retriever (intelligence plan P1): the whole
// docs portal + the curated product knowledge + the copilot runbook brief in ONE
// BM25 index, built once from embedded markdown. Both assistant brains ground
// product/how-to answers in it and cite real /docs pages.
var aiDocsIndex = ai.LoadDocsIndex(
	ai.ExtraDoc{Name: "kb/runbook", Markdown: appKnowledge, Tier: ai.DocTierRunbook},
)

// aiSkills is the IRIS troubleshooting-method catalog (ai/skills/*/SKILL.md),
// parsed and whole-set validated once at startup. Like aiKB and aiDocsIndex it
// is embedded, immutable, tenant-free content shared read-only across requests.
//
// Unlike them, LoadSkills can FAIL — its validation is the CI gate that keeps a
// method from naming a tool, an argument or a handoff the platform does not
// have. A failure is content drift, identical on every deployment, and it is
// logged LOUDLY rather than swallowed: the orchestrator then runs with
// Skills=nil, which disables the skills layer and keeps every pre-existing
// answer path intact. Silently degrading with no log line is the one outcome
// that would be unacceptable — an operator would see the assistant get worse
// with no way to find out why.
var aiSkills = loadAISkills()

// aiExplanations is the authored UI-EXPLANATION corpus (ai/skills/explain/*.md,
// the 2026-09-06 "fewer words, Iris explains" programme). Same stance as
// aiSkills: embedded, immutable, tenant-free content, loaded once and shared
// read-only — and a load failure is content drift, logged loudly, leaving the
// layer nil rather than degrading an answer silently.
var aiExplanations = loadAIExplanations()

func loadAIExplanations() *ai.ExplainSet {
	set, err := ai.LoadExplanations()
	if err != nil {
		log.Printf("FATAL-GRADE CONFIG ERROR: iris UI explanations failed to load — the (i) affordance will report no authored explanation: %v", err)
		return nil
	}
	return set
}

func loadAISkills() *ai.SkillSet {
	set, err := ai.LoadSkills()
	if err != nil {
		log.Printf("FATAL-GRADE CONFIG ERROR: iris skills failed to load — the troubleshooting-method layer is DISABLED for this process: %v", err)
		return nil
	}
	return set
}

type aiAskRequest struct {
	Question string            `json:"question"`
	Context  map[string]string `json:"context,omitempty"` // e.g. {"correlation_id": "<uuid>"}
	// ConversationID (optional, N-C7/N-E4): the caller's own Iris conversation;
	// follow-ups ("that device") resolve against its server-held state.
	ConversationID string `json:"conversation_id,omitempty"`
}

func (s *server) handleAIAsk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !aiEnabled() {
		writeError(w, http.StatusServiceUnavailable, errIrisOffOnInstall)
		return
	}
	claims, ok := userFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
		return
	}
	// Per-principal rate limit — each ask may be a paid provider call (SR-021).
	if !s.copilotLimiter.AllowN(claims.Tenant+"|"+claims.Sub, envInt("COPILOT_RATE_PER_MIN", 20)) {
		writeError(w, http.StatusTooManyRequests, fmt.Errorf("Iris AI rate limit exceeded — slow down"))
		return
	}
	// N-A7: ai.chat (tier mapping ∩ flags ∩ the tenant's own switch; cross-
	// tenant principals are not tenant-gated). The data arm additionally
	// needs ai.nlquery — see aiNLQueryWith.
	if !s.requireAIEntitlement(w, claims, aientitlement.Chat) {
		return
	}
	// Bound the request before decoding (LLM10: no unbounded input).
	r.Body = http.MaxBytesReader(w, r.Body, copilotBodyCap)
	var req aiAskRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.Question) == "" && req.Context["correlation_id"] == "" && req.Context["problem_id"] == "" {
		writeError(w, http.StatusBadRequest, errors.New("question (or a context id) required"))
		return
	}
	// Bound the CONTENT as well as the body (LLM04). The body cap above stops a
	// huge upload; it does not stop a single ~256 KiB question riding into the
	// prompt and the provider's token bill. The copilot path has had this cap
	// since SanitizeMessages — this is the same budget, applied to the one
	// free-text field this handler forwards.
	if len(req.Question) > ai.MaxInputChars {
		writeError(w, http.StatusBadRequest, fmt.Errorf("question too large (max %d characters)", ai.MaxInputChars))
		return
	}

	// Slash commands (HLD §5) resolve to the SAME intent path as natural language:
	// "/status" becomes the canonical "what is going on right now" before Classify,
	// so there is one intent system, not two. "/help" lists the commands.
	question := req.Question
	if ai.IsCommand(question) {
		canonical, cmd, ok := ai.ResolveCommand(question)
		if !ok || cmd.Intent == "help" {
			writeJSON(w, http.StatusOK, aiHelpAnswer())
			return
		}
		question = canonical
	}

	// A conversation, when named, must be the caller's own and live: another
	// principal's id, a stale one and a malformed one are the same 404, and
	// the client starts a new conversation.
	//
	// N-A7: Iris conversations are part of ai.nlquery. A caller holding
	// ai.chat without it gets a plain ask — the named conversation is neither
	// read nor appended to, and the answer carries no conversation_id, so the
	// client drops it.
	var conv *irisconvo.Conversation
	if id := strings.TrimSpace(req.ConversationID); id != "" && s.aiEntitled(claims, aientitlement.NLQuery) {
		c, status, err := s.askConversation(r, claims, id)
		if err != nil {
			writeError(w, status, err)
			return
		}
		conv = &c
	}
	// N-E2: a client that asked for text/event-stream gets the answer's
	// progress live, then the SAME answer bytes; everyone else gets the JSON
	// response exactly as before. Every check that can fail ran above, so a
	// refusal is always a JSON error.
	if irisstream.WantsEventStream(r) && irisstream.CanFlush(w) {
		s.aiAskStream(w, r, claims, req, question, conv)
		return
	}
	ans, err := s.aiAskRun(r, claims, req, question, conv, nil)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, ans)
}

// aiAskRun answers one accepted question: the decision ledger, the
// orchestrator, the conversation turn, the hypotheses and the audit line —
// identical for the JSON and the streamed response. trace (nil = none)
// receives the answer's progress.
func (s *server) aiAskRun(r *http.Request, claims jwtClaims, req aiAskRequest, question string, conv *irisconvo.Conversation, trace ai.TraceSink) (ai.Answer, error) {
	start := time.Now()
	// The decision ledger (N-A6): from here on this question is one decision,
	// and every seam below adds its steps through the request context.
	r, rec := s.aiDecisionStart(r, claims, req)
	// N-E2: the sink also rides the request context, for the seams outside the
	// orchestrator — the agent loop's lookups and the provider chain's fallback.
	r = r.WithContext(ai.WithTrace(r.Context(), trace))
	orch := s.newOrchestrator(r, claims)
	orch.Trace = trace
	orch.ModelBudgets = aiModelBudgets() // never block a ready answer on a model
	var ran nlqRan
	if conv != nil && orch.NLQuery != nil {
		orch.NLQuery = s.aiNLQueryWith(r, claims, &conv.State, conv.ID, &ran)
	}
	if conv != nil {
		qs := make([]string, 0, len(conv.Turns))
		for _, t := range conv.Turns {
			qs = append(qs, t.Question)
		}
		orch.PriorQuestions = aiPriorQuestions(qs)
	}
	ans, err := orch.Ask(r.Context(), s.aiPrincipal(claims), question, req.Context)
	if err != nil {
		s.aiDecisionFinish(r, claims, rec, nil, err)
		// No answer, so no mode to classify by: an error is counted in the
		// slowest class rather than flattering a fast one (N-H4).
		s.aiScore.ObserveRequest(string(ai.ClassInvestigation), "error", 0)
		return ai.Answer{}, err
	}
	// Devices read by hostname, never the internal id — the asker's own visible
	// devices only (§3a). Before the turn is recorded, so the transcript and the
	// ledger hold what the asker saw.
	ans.RewriteOperatorText(s.callerDeviceNames(claims, "").Text)
	// N-H4: one observation per ask, JSON and stream alike, by the class of
	// the answer actually shipped.
	class, outcome := ai.ClassFor(ans.Mode, ans.Intent)
	s.aiScore.ObserveRequest(string(class), outcome, time.Since(start).Seconds())
	if conv != nil {
		s.recordAskTurn(r, claims, conv, question, &ans, &ran)
	}
	// N-B3: hold the investigation's hypotheses under the decision's id, in the
	// asker's tenant — before the ledger closes, so it records them.
	s.aiHypothesesHold(r, claims, rec, &ans)
	// N-I1: hold a read-only investigation's trace under the same id.
	s.aiInvestigationHold(r, claims, rec, &ans)
	decisionID := s.aiDecisionFinish(r, claims, rec, &ans, nil)
	// AI audit (best-effort): who asked, intent, modules, provider — never the
	// question text or any retrieved data (no PII/secret in the audit line).
	// The routing decision (ai/route_policy.go) is logged and counted, so a
	// question the deterministic path missed — and whether the model then
	// answered it — is visible in the api log and on /metrics.
	path, reason := ai.RoutePathDeterministic, ai.RouteReasonCovered
	if ans.Routing != nil {
		path, reason = ans.Routing.Path, ans.Routing.Reason
	}
	s.aiScore.ObserveRouting(path, reason)
	s.irisRecordMiss(r, claims, question, ans, orch.ModelFirst)
	logInfo("ai", "ask", map[string]any{
		"tenant": claims.Tenant, "sub": claims.Sub,
		"intent": ans.Intent, "mode": ans.Mode, "modules": ans.Modules,
		"provider": ans.Provider, "tier": ai.RouteFor(ans.Mode).Tier, // §10 model-router tier
		"routing_path": path, "routing_reason": reason,
		"decision_id": decisionID,
	})
	return ans, nil
}

// aiAskStreamBudget bounds a streamed answer; it is under the server's
// WriteTimeout (180 s) so the stream ends with a frame, not a reset.
const aiAskStreamBudget = 170 * time.Second

// aiAskStream answers over Server-Sent Events (internal/irisstream): progress
// while the answer is built, then `answer` — the exact bytes writeJSON would
// have sent, minus its trailing newline — or `error`, then `done`. A client
// that leaves cancels the work through the request context.
func (s *server) aiAskStream(w http.ResponseWriter, r *http.Request, claims jwtClaims, req aiAskRequest, question string, conv *irisconvo.Conversation) {
	// Read the body to EOF so the server notices a client that disconnects
	// (Go watches the connection only once the request body is consumed).
	_, _ = io.Copy(io.Discard, r.Body) // best-effort: the body was already decoded; an error here only delays disconnect detection
	ctx, cancel := context.WithTimeout(r.Context(), aiAskStreamBudget)
	defer cancel()
	r = r.WithContext(ctx)
	st := irisstream.Open(w, irisstream.DefaultConfig(), s.irisStreamMetrics, cancel)
	var (
		ans  ai.Answer
		err  error
		done = make(chan struct{})
	)
	go func() {
		defer close(done)
		ans, err = s.aiAskRun(r, claims, req, question, conv, aiTraceToStream{st})
	}()
	st.Pump(ctx, done)
	<-done // the answer's goroutine has finished with r and the ledger
	switch {
	case st.Failed():
		return // the client is gone; nothing more can be written
	case err != nil:
		if ctx.Err() != nil && r.Context().Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
			s.irisStreamMetrics.ClientGone()
		}
		st.WriteError(http.StatusBadGateway, err.Error())
	default:
		buf, merr := json.Marshal(ans)
		if merr != nil {
			jsonEncodeFailures.Add(1)
			st.WriteError(http.StatusInternalServerError, "response encoding failed")
			break
		}
		st.WriteAnswer(buf)
	}
	st.WriteDone()
}

// aiTraceToStream adapts the engine's progress to the stream's closed events
// (neither package imports the other).
type aiTraceToStream struct{ st *irisstream.Stream }

func (a aiTraceToStream) Trace(e ai.TraceEvent) {
	a.st.Emit(irisstream.Event{Type: string(e.Type), Tool: e.Tool, Outcome: e.Outcome})
}

// irisRedactor is the orchestrator's outbound DLP: the package dialect
// (ai.Redact) and then the configured SNMP communities by value
// (internal/credscrub), which no pattern can find in a ConfD session line. The
// set is the caller's own (its tenant's plus the platform's; every tenant's for
// a cross-tenant caller): the answer comes back to the caller, so masking
// another tenant's value here would tell the caller it is one.
func (s *server) irisRedactor(claims jwtClaims) func(string) string {
	cs := s.credScrub
	if cs == nil {
		return ai.Redact
	}
	tenant, cross := principalTenant(claims)
	return func(text string) string { return cs.For(tenant, cross).Mask(ai.Redact(text)) }
}

// newOrchestrator builds the grounded engine for one request — shared by
// /api/ai/ask and the copilot provider-down fallback (the engine answers when
// no LLM can). All reads ride the caller's tenant-scoped aiDataSource.
func (s *server) newOrchestrator(r *http.Request, claims jwtClaims) *ai.Orchestrator {
	ds := aiDataSource{srv: s, ctx: r.Context(), scope: s.chTenantScope(r), claims: claims}
	// IRIS Phase A: the read-only troubleshooting tools, wired to the seams this
	// deployment actually has. A nil seam means the tool is NOT registered, so
	// the assistant can never answer from a capability that is absent.
	deps := s.aiTroubleshootDeps(r, claims)
	// Tracker 337 N-A5 — one brain, one registry: this is the ONLY place an
	// Iris tool registry is built. The copilot agent loop takes its tools and
	// its policy engine from this orchestrator (orch.Toolbox()), so a tool
	// exists on both paths or on neither.
	tools := ai.BuildToolRegistry(ds, deps, aiDocsIndex)
	// Every audited tool step also lands in the decision ledger when this
	// request is a ledgered decision (nil Recorder otherwise: a no-op).
	toolAudit, ledger := s.aiToolAudit(claims), aidecision.FromContext(r.Context())
	o := &ai.Orchestrator{
		DS:    ds,
		Tools: tools,
		LLM:   aiLLM{srv: s, claims: claims},
		Flags: envFlagLookup,
		// Read-only by default; the active-probe tools (N-I3) open only when the
		// installation, investigations and this workspace's opt-in all say so.
		Policy:   ai.NewPolicyEngine(ai.PolicyConfig{NetProbes: s.aiNetProbeGate(claims)}, envFlagLookup),
		Redactor: s.irisRedactor(claims),             // outbound DLP: secrets + direct identifiers + configured communities (LLM06)
		KB:       aiKB,                               // Network Expert KB (supporting knowledge)
		Docs:     aiDocsIndex,                        // docs-portal retriever (real page citations)
		TAC:      s.aiTACKnowledge(),                 // vendor TAC knowledge Iris reads before answering
		Skills:   s.aiSkillsFor(r.Context(), claims), // troubleshooting methods + the tenant's approved runbooks (N-F2); nil = layer disabled
		Explain:  aiExplanations,                     // authored UI explanations (the AskIris (i))

		Troubleshoot: deps, // tenant-scoped Phase-A reads
		// Tool contract v2 (N-A8): the process-lived gateway, so the per-tenant
		// per-tool budget spans requests and the metrics are one set.
		Gateway: s.aiToolGateway,
		// One audit line per tool step (arg NAMES only) + its ledger entries
		// (argument/result HASHES only).
		ToolAudit: func(e ai.ToolAuditEntry) { toolAudit(e); aiLedgerToolEntry(ledger, e) },
		// IRIS Phase B: where a CONCLUDED investigation goes. It is held (in
		// memory, per principal) until an operator judges it on /api/ai/feedback;
		// only then is a tenant-scoped memory row written.
		RecordInvestigation: s.aiRecordInvestigation(claims),
		// The read-only Investigator (tracker 337 N-I1): the caller's
		// ai.investigate decision (the AI add-on, its two switches, the
		// workspace's own switch), and the tenant's runbooks linked to an
		// investigation's incident or device (N-F2), from the token's tenant.
		InvestigateAllowed: s.agentLoopEligible(claims),
		RunbooksFor:        s.aiRunbooksFor(claims),
		// Iris's approval-gated writes (N-I4): proposed only at the end of a
		// concluded investigation, each waiting for a different person.
		ProposeActions: s.aiProposeActions(claims),
		// Production scorecard (tracker 337 N-A3): counts, enums and durations
		// only — nothing tenant- or entity-identifying crosses this seam.
		Score: s.aiScoreSink(),
		// The question router's DATA arm (tracker 337 N-G4): nil when the
		// catalog is absent or the caller may not read infrastructure data.
		NLQuery: s.aiNLQuery(r, claims),
		// Network context (N-F1): the customer's approved facts, read once per
		// request, placed before the data fence.
		// Read under the narration's own rules (orgContextBlock bounds it to
		// 3 s): a cancelled request must not strip the network context from a
		// narration that still runs to its budget.
		OrgContext: func() string { return s.orgContextBlock(context.WithoutCancel(r.Context()), claims) },
		// N-F3 environment layer: the same block, its facts ordered by the
		// question when they overflow it.
		OrgContextFor: func(q string) string {
			return s.orgContextBlockFor(context.WithoutCancel(r.Context()), claims, q)
		},
		// Routing policy (ai/route_policy.go): the caller's own scope and
		// inventory facts for multi-part questions, from the token and the
		// caller's visible devices.
		Scope:     s.aiScopeFacts(claims),
		Inventory: s.aiInventoryFacts(claims),
		// Model-first routing (ai/planner.go, owner 2026-11-13): with the AI
		// add-on licensed and its models switch on, the model reads every
		// question and picks the arm; otherwise the deterministic router does.
		ModelFirst: s.aiModelFirst(claims),
		PlanCache:  s.aiPlanCache,
		// The caller's generated vocabulary for every model path (model-first
		// decision point 3): their own names, sites, aliases and the
		// catalogue's terms — built from the principal's scope only.
		Glossary: s.aiGlossary(r, claims),
	}
	// The model-with-tools path for a question no deterministic arm covers:
	// the agent loop on THIS orchestrator's registry and policy engine (one
	// brain, N-A5); nil when the caller is not entitled to it.
	o.AgentAnswer = s.aiAgentAnswer(r, claims, o)
	return o
}

// aiNLQuery binds the router's data arm to the caller: the same compiler,
// validator, scope and executor as /api/ai/query, and the same
// infrastructure:read gate (which /api/ai/ask itself does not require).
func (s *server) aiNLQuery(r *http.Request, claims jwtClaims) ai.NLQueryFunc {
	return s.aiNLQueryWith(r, claims, nil, "", nil)
}

// nlqRan records the query the data arm ran in this request, so a
// conversation turn can carry its state forward.
type nlqRan struct {
	q  *nlqast.AST
	rs *plan.ResultSet
	// logID is the query-log record of that answer ("" when capture failed):
	// a later chip edit of it is filed there as a correction.
	logID string
}

// aiNLQueryWith is aiNLQuery inside a conversation: st (may be nil) is the
// server-held state follow-ups resolve against, convID ("" outside one) is
// recorded on the query log, and ran (may be nil) receives the query that
// answered.
func (s *server) aiNLQueryWith(r *http.Request, claims jwtClaims, st *irisconvo.State, convID string, ran *nlqRan) ai.NLQueryFunc {
	return s.aiNLQueryRunning(r, claims, st, convID, ran, s.nlqRun)
}

// nlqRunFunc executes one validated query in the caller's scope.
type nlqRunFunc func(r *http.Request, claims jwtClaims, checked *nlqast.AST, vr validate.Result) (*plan.ResultSet, error)

// aiNLQueryRunning is aiNLQueryWith with the executor named: production always
// passes s.nlqRun. The phrasing eval (iris_phrasing_eval_test.go) passes a
// recorder, so it scores the data arm's REAL decisions — compile, admit,
// clarify, refuse — without reading any backend.
func (s *server) aiNLQueryRunning(r *http.Request, claims jwtClaims, st *irisconvo.State, convID string, ran *nlqRan, run nlqRunFunc) ai.NLQueryFunc {
	if s.nlqCatalog == nil || s.roles == nil || !s.roles.Allows(claims.Role, "infrastructure", LevelRead) {
		return nil
	}
	// N-A7: reaching the NL query engine needs ai.nlquery — an ask may hold
	// ai.chat without it and then keeps the classic path.
	if !s.aiEntitled(claims, aientitlement.NLQuery) {
		return nil
	}
	return func(ctx context.Context, _ ai.Principal, question string, opts ai.DataOpts) (ai.DataAnswer, error) {
		start := time.Now()
		rq := r.WithContext(ctx)
		cx := compile.Context{Loc: time.UTC, Now: time.Now()}
		if st != nil {
			cx.PriorAST = st.LastAST
			cx.Conv = &compile.Conversation{Entities: st.Entities, Actors: st.Actors, ChangeIDs: st.ChangeIDs}
		}
		ledger := aidecision.FromContext(ctx)
		c, err := s.nlqCompileWith(rq, claims, question, cx, opts.AllowModel, opts.BeforeModel, opts.SkipStrongCompile)
		if err != nil {
			rec := irisquerylog.Record{Source: irisquerylog.SourceRouter, Question: question, Outcome: irisquerylog.OutcomeError, ConversationID: convID}
			s.nlqCapture(rq, claims, &rec, start)
			ledger.Add(aidecision.Entry{EventType: aidecision.PlanCreated, Tool: nlqLedgerTool,
				ArgsSHA256: aidecision.SHA256Hex([]byte(question)), Outcome: irisquerylog.OutcomeError})
			return ai.DataAnswer{}, err
		}
		rec := c.record(irisquerylog.SourceRouter, question)
		rec.ConversationID = convID
		ledger.Add(nlqPlanEntry(ledger, question, c, rec))
		if !nlqAdmits(c, opts) {
			// Not this arm's question (hybrid NLU plan A4): the router knows
			// another arm answers it, or a symptom phrasing did not compile to
			// one entity's incidents. Recorded as not_data, not as a dead end.
			if rec.Outcome != irisquerylog.OutcomeDeclined {
				rec.Outcome = irisquerylog.OutcomeNotData
			}
			s.nlqCapture(rq, claims, &rec, start)
			return ai.DataAnswer{Status: ai.DataNotData}, nil
		}
		d, err := s.nlqDataAnswer(rq, claims, c, ran, &rec, run)
		if err != nil {
			rec.Outcome = irisquerylog.OutcomeError
		}
		id := s.nlqCapture(rq, claims, &rec, start)
		if id != "" && err == nil {
			d.Payload = withQueryLogID(d.Payload, id)
		}
		if ran != nil && err == nil {
			ran.logID = id
		}
		return d, err
	}
}

// askConversation loads the caller's own live conversation for /api/ai/ask.
func (s *server) askConversation(r *http.Request, claims jwtClaims, id string) (irisconvo.Conversation, int, error) {
	if s.nlqConvos == nil || !irisconvo.ValidID(id) {
		return irisconvo.Conversation{}, http.StatusNotFound, errors.New("not found")
	}
	tenant, _ := principalTenant(claims)
	c, err := s.nlqConvos.Get(r.Context(), tenant, claims.Sub, id)
	if errors.Is(err, irisconvo.ErrNotFound) {
		return irisconvo.Conversation{}, http.StatusNotFound, errors.New("not found")
	}
	if err != nil {
		logError("iris.convo", "read failed", errf(err))
		return irisconvo.Conversation{}, http.StatusInternalServerError, errors.New("the conversation could not be read")
	}
	return c, 0, nil
}

// recordAskTurn appends one /api/ai/ask turn. Only an answer that RAN a query
// moves the state forward; every other answer is recorded as a turn and
// leaves the references where they were. A failure to record never costs the
// operator the answer — it is disclosed instead.
func (s *server) recordAskTurn(r *http.Request, claims jwtClaims, conv *irisconvo.Conversation, question string, ans *ai.Answer, ran *nlqRan) {
	turn := irisconvo.Turn{Question: question, Intent: ans.Intent, Outcome: irisconvo.OutcomeAnswered}
	if ans.Mode == ai.ModeUnavailable {
		turn.Outcome = irisconvo.OutcomeUnparsed
	}
	next := conv.State
	if ran.rs != nil {
		next = irisconvo.Next(s.nlqCatalog, conv.State, ran.q, ran.rs)
		next.LastLogID = ran.logID
		turn.ASTHash, turn.QueryID, turn.Rows = ran.rs.ASTHash, ran.rs.QueryID, len(ran.rs.Rows)+len(ran.rs.Series)
	}
	tenant, _ := principalTenant(claims)
	// Detached from the client's cancellation, bounded on its own: an answer
	// that finished (its narration runs to its own budget, ai.ModelCallContext)
	// is kept in the conversation even when the browser left first — live
	// 2026-11-10 15:33Z the append died with "context canceled" on a reload.
	actx, acancel := context.WithTimeout(context.WithoutCancel(r.Context()), nlqCaptureTimeout)
	defer acancel()
	_, err := s.nlqConvos.Append(actx, tenant, claims.Sub, conv.ID, turn, next)
	switch {
	case err == nil:
		ans.ConversationID = conv.ID
	case errors.Is(err, irisconvo.ErrFull):
		ans.Disclaimers = append(ans.Disclaimers, "This conversation is full — your next question starts a new one.")
	default:
		logError("iris.convo", "append failed", errf(err))
		ans.Disclaimers = append(ans.Disclaimers, "This answer could not be added to the conversation, so a follow-up may not know about it.")
	}
}

// nlqAnswerable are the validation refusals that ARE the answer to a question
// Iris understood ("that window is too long", "that is too broad"). Any other
// refusal hands the question back to the classic path.
var nlqAnswerable = map[string]bool{
	validate.CodeWindowTooLarge: true, validate.CodeTooBroad: true, validate.CodeInvalidTime: true,
	validate.CodeScopeUnavailable: true, validate.CodeUnmappedProvider: true,
}

// nlqEveryWordOffered reports that each word left not understood has at
// least one did-you-mean candidate.
func nlqEveryWordOffered(res compile.Result) bool {
	offered := map[string]bool{}
	for _, d := range res.DidYouMean {
		if len(d.Refs) > 0 || len(d.Words) > 0 {
			offered[d.Word] = true
		}
	}
	for _, w := range res.NotUnderstood {
		if !offered[w] {
			return false
		}
	}
	return len(res.NotUnderstood) > 0
}

// nlqDidYouMeanText is the clarifying sentence of a did-you-mean answer.
func nlqDidYouMeanText(c nlqCompiled) string {
	var labels []string
	for _, a := range c.asks {
		labels = append(labels, a.Label)
	}
	return "I couldn't place \"" + strings.Join(c.res.NotUnderstood, "\", \"") + "\". Did you mean " + strings.Join(labels, " or ") + "? Pick one below to ask again."
}

// nlqAdmits applies the router's options to a compiled question:
//   - IncidentRefOnly ("what's wrong with X"): only an incident list about a
//     resolved entity is this arm's;
//   - an explicit router intent: a question the grammar could not parse, or a
//     lookup that found nothing, is left to the classic path (not_data).
func nlqAdmits(c nlqCompiled, opts ai.DataOpts) bool {
	if opts.IncidentRefOnly && (c.checked == nil || c.checked.Type != nlqast.IncidentList || len(c.checked.Refs) == 0) {
		return false
	}
	explicit := opts.ClassicIntent != "" && opts.ClassicIntent != "capability"
	// A question whose every unplaced word has a did-you-mean candidate stays
	// here even then: the classic path would answer it without that word
	// ("open incidents at dalas" → every incident), which is a different
	// question.
	offered := c.res.Unparsed && len(c.asks) > 0 && nlqEveryWordOffered(c.res)
	if explicit && ((c.res.Unparsed && !offered) || c.res.NotFound != nil) {
		return false
	}
	return true
}

// nlqDataAnswer turns one compiled question into the data arm's answer; rec
// (never nil) receives what the run produced — counts only.
func (s *server) nlqDataAnswer(r *http.Request, claims jwtClaims, c nlqCompiled, ran *nlqRan, rec *irisquerylog.Record, run nlqRunFunc) (ai.DataAnswer, error) {
	notData := ai.DataAnswer{Status: ai.DataNotData}
	switch {
	case c.res.Unparsed && c.res.Decline == "" && len(c.asks) > 0 && nlqEveryWordOffered(c.res):
		// Every word Iris could not place has candidates: offer them as
		// did-you-mean chips (D2: a name is confirmed by the operator, never
		// applied) instead of a dead end.
		payload, err := json.Marshal(c.body())
		if err != nil {
			return ai.DataAnswer{}, err
		}
		return ai.DataAnswer{Status: ai.DataClarify, Intent: c.res.Intent, Payload: payload, Notes: c.readingNotes(),
			Text: nlqDidYouMeanText(c)}, nil
	case c.res.Decline != "" || c.res.Unparsed:
		return notData, nil
	case c.res.NotFound != nil:
		// A bare name the caller cannot see: said so, with the caller's own
		// near matches — identical for a foreign name and a missing one.
		payload, err := json.Marshal(c.body())
		if err != nil {
			return ai.DataAnswer{}, err
		}
		return ai.DataAnswer{Status: ai.DataAnswered, Intent: c.res.Intent, Payload: payload, Notes: c.readingNotes(),
			Text: compile.NotFoundAnswer(c.res)}, nil
	case len(c.res.Clarify) > 0:
		var names []string
		for _, ref := range c.res.Clarify {
			names = append(names, ref.EntityID)
		}
		payload, err := json.Marshal(c.body())
		if err != nil {
			return ai.DataAnswer{}, err
		}
		return ai.DataAnswer{Status: ai.DataClarify, Intent: c.res.Intent, Payload: payload,
			Text: "More than one thing matches that name — which did you mean: " + strings.Join(names, ", ") + "?"}, nil
	case c.res.AST == nil:
		return notData, nil
	case c.checked == nil:
		var msgs []string
		for _, e := range c.vr.Errors {
			if !nlqAnswerable[e.Code] {
				return notData, nil
			}
			msgs = append(msgs, firstNonBlank(e.Message, e.Code))
		}
		payload, err := json.Marshal(c.body())
		if err != nil {
			return ai.DataAnswer{}, err
		}
		return ai.DataAnswer{Status: ai.DataAnswered, Intent: c.res.Intent, Payload: payload, Notes: c.readingNotes(),
			Text: "I understood the question but can't run it as asked: " + strings.Join(msgs, "; ") + "."}, nil
	}
	rs, err := run(r, claims, c.checked, *c.vr)
	nlqLedgerRun(aidecision.FromContext(r.Context()), c, rs, err)
	if errors.Is(err, plan.ErrNotFound) {
		rec.Outcome = irisquerylog.OutcomeError
		return ai.DataAnswer{Status: ai.DataAnswered, Intent: c.res.Intent, Text: "Nothing by that name is visible to you."}, nil
	}
	if err != nil {
		return ai.DataAnswer{}, err
	}
	rec.Answered(rs)
	if ran != nil {
		ran.q, ran.rs = c.checked, rs
	}
	body := c.body()
	body["result"] = rs
	view := c.presentation(rs)
	body["presentation"] = view
	payload, err := json.Marshal(body)
	if err != nil {
		return ai.DataAnswer{}, err
	}
	var notes []string
	if c.source == modelc.SourceModel {
		// The grammar did not understand this question; a model interpreted it.
		// The query shown with the answer is what ran — say so, first.
		notes = append(notes, nlqModelDisclosure)
	}
	// Every word read differently from how it was typed is said (D2).
	notes = append(notes, c.readingNotes()...)
	for _, k := range c.vr.Constraints {
		notes = append(notes, "Adjusted: "+k.Reason)
	}
	tenant, _ := principalTenant(claims)
	logInfo("iris.router", "data answer", map[string]any{"tenant": tenant, "sub": claims.Sub, "intent": c.res.Intent,
		"query_type": string(c.checked.Type), "rows": len(rs.Rows), "series": len(rs.Series), "source": c.source,
		"view": string(view.PrimaryView), "view_by": view.ChosenBy, "view_suggestion_ignored": view.Disclosure != ""})
	return ai.DataAnswer{Status: ai.DataAnswered, Intent: c.res.Intent, Payload: payload, Notes: notes,
		Text:      plan.Summarize(s.nlqCatalog, c.checked, rs),
		Citations: []ai.Citation{{ID: "query:" + rs.QueryID, Kind: "query", Label: "Live network data", Href: ""}}}, nil
}

// ---- production AI scorecard (tracker 337 N-A3, design item 19) -------------

// aiScoreSink adapts internal/aiscore to the ai package's ScoreSink seam. The two
// packages never import each other; the integrator owns the mapping. A server
// without a scorecard (tests, tools) returns nil, which disables the layer.
func (s *server) aiScoreSink() ai.ScoreSink {
	if s == nil || s.aiScore == nil {
		return nil
	}
	return aiScoreAdapter{m: s.aiScore}
}

type aiScoreAdapter struct{ m *aiscore.Metrics }

func (a aiScoreAdapter) AnswerObserved(sc ai.AnswerScore) {
	a.m.ObserveAnswer(sc.Citations > 0, sc.Citations, sc.Duration.Seconds())
}

func (a aiScoreAdapter) InvestigationObserved(sc ai.InvestigationScore) {
	a.m.ObserveInvestigation(aiscore.Investigation{
		Outcome: sc.Outcome, Seconds: sc.Duration.Seconds(), Hops: sc.Hops,
		HopsRejected: sc.HopsRejected, ToolCalls: sc.ToolOutcomes, Cutoffs: sc.Cutoffs,
		EvidenceBacked: sc.EvidenceBacked,
	})
}

func (a aiScoreAdapter) GuardObserved(guard string, removed int) { a.m.ObserveGuard(guard, removed) }

func (a aiScoreAdapter) ProviderObserved(sc ai.ProviderScore) {
	a.m.ObserveProviderCall(aiscore.ProviderCall{
		InputTokens: sc.Usage.InputTokens, OutputTokens: sc.Usage.OutputTokens,
		Reported: sc.Usage.Reported, Investigation: sc.Investigation,
	})
}

// aiScorePrice reads the operator-configured model price, in US dollars per
// MILLION tokens (the unit providers publish). Unset, unparsable or negative
// means "not configured": the cost metric is then CENSORED with a reason rather
// than computed from a price nobody set.
func aiScorePrice() aiscore.Price {
	parse := func(key string) float64 {
		v, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv(key)), 64)
		if err != nil || v < 0 {
			return 0
		}
		return v
	}
	return aiscore.Price{
		InputUSDPerMTok:  parse("AI_PRICE_INPUT_USD_PER_MTOK"),
		OutputUSDPerMTok: parse("AI_PRICE_OUTPUT_USD_PER_MTOK"),
	}
}

// aiScoreLog is the sampler's structured logger (key/value pairs → fields).
func aiScoreLog(msg string, kv ...any) {
	fields := make(map[string]any, len(kv)/2+1)
	for i := 0; i < len(kv); i += 2 {
		key := fmt.Sprint(kv[i])
		if i+1 < len(kv) {
			fields[key] = kv[i+1]
		} else {
			fields[key] = ""
		}
	}
	logInfo("ai.scorecard", msg, fields)
}

// newIrisInvestigationStore picks the investigation-memory backend (IRIS Phase
// B): RLS-scoped Postgres (migration 0040) under STORE_BACKEND=postgres, else
// the tenant-keyed file store — the same two-backend shape every other
// tenant-scoped register in this codebase uses. It is called from newServer's
// IRIS-MEMORY block; it lives here so the whole memory surface stays in the AI
// lane.
func newIrisInvestigationStore() ai.InvestigationStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return ai.NewPGInvestigationStore(ps.DB())
	}
	return ai.NewInvestigationFileStore(envOr("IRIS_MEMORY_FILE", "/data/iris_investigations.json"))
}

// aiPrincipal maps the coarse RBAC grid (overview/explore/alerts/infrastructure/
// topology/reports/administration) to the ai package's logical permission names,
// so the ai package stays decoupled from the server's RBAC vocabulary. Cross-
// tenant principals hold everything (ai.Principal.Cross).
func (s *server) aiPrincipal(claims jwtClaims) ai.Principal {
	tenant, cross := principalTenant(claims)
	can := func(module string) bool { return s.roles.Allows(claims.Role, module, LevelRead) }
	perms := map[string]bool{
		"infrastructure:read": can("infrastructure"),
		"correlations:read":   can("infrastructure"), // correlation reads are gated by infrastructure
		"applications:read":   can("infrastructure"),
		"topology:read":       can("topology"),
		"events:read":         can("alerts"),
		"incident:read":       can("alerts"),
		"flows:read":          can("explore"),
		"logs:read":           can("explore"),
		"reports:read":        can("reports"),
		"administration:read": can("administration"),
		"overview:read":       can("overview"),
	}
	return ai.Principal{Tenant: tenant, Cross: cross, Perms: perms}
}

// handleAIModules: GET /api/ai/modules — the Application Knowledge Layer's view
// for this caller (which modules are enabled + their question categories), so the
// UI can show what Iris AI can answer. Read-only, any authenticated user.
func (s *server) handleAIModules(w http.ResponseWriter, r *http.Request) {
	claims, ok := userFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
		return
	}
	if !s.requireAIEntitlement(w, claims, aientitlement.Chat) {
		return
	}
	type modView struct {
		ID                 string   `json:"id"`
		DisplayName        string   `json:"display_name"`
		Description        string   `json:"description"`
		Enabled            bool     `json:"enabled"`
		QuestionCategories []string `json:"question_categories"`
	}
	var out []modView
	for _, m := range ai.Modules() {
		out = append(out, modView{
			ID: m.ID, DisplayName: m.DisplayName, Description: m.Description,
			Enabled: ai.IsModuleEnabled(m.ID, envFlagLookup), QuestionCategories: m.QuestionCategories,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": aiEnabled(), "modules": out})
}

// handleAICommands: GET /api/ai/commands — the slash-command registry for the
// "/" menu (read-only, any authenticated user). /commands/suggestions filters by
// a typed fragment for live suggestions.
func (s *server) handleAICommands(w http.ResponseWriter, r *http.Request) {
	claims, ok := userFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
		return
	}
	if !s.requireAIEntitlement(w, claims, aientitlement.Chat) {
		return
	}
	if strings.HasSuffix(r.URL.Path, "/suggestions") {
		writeJSON(w, http.StatusOK, map[string]any{"commands": ai.SuggestCommands(r.URL.Query().Get("q"))})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"commands": ai.Commands()})
}

// handleAIFeedback: POST /api/ai/feedback — record a thumbs up/down on an answer.
// v1 audits it (no PII / no answer text); a persisted feedback loop is a later
// phase. Rating is "up" | "down".
func (s *server) handleAIFeedback(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet { // GET = the tenant-scoped feedback aggregate
		s.handleAIFeedbackStats(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	claims, ok := userFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
		return
	}
	if !s.requireAIEntitlement(w, claims, aientitlement.Chat) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		ConversationID string `json:"conversation_id"`
		Intent         string `json:"intent"`
		Rating         string `json:"rating"` // up | down
		// AnswerID names the answer being judged (Answer.answer_id, IRIS Phase
		// B). Optional: when absent the rating is taken to judge THIS
		// principal's most recent concluded investigation, which is what the
		// shipped UI (one thumbs control on the latest answer) means by it.
		AnswerID string `json:"answer_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	rating := strings.ToLower(strings.TrimSpace(req.Rating))
	if rating != "up" && rating != "down" {
		writeError(w, http.StatusBadRequest, errors.New("rating must be 'up' or 'down'"))
		return
	}
	// Persist the rating (privacy-safe: no question/answer text) so answer quality
	// can be measured over time — the feedback loop. Owner stamped from the token.
	tenant, _ := principalTenant(claims)
	if s.aiFeedback != nil {
		row := ai.FeedbackRow{
			TenantID: tenant, ID: randID(), ConversationID: req.ConversationID,
			Sub: claims.Sub, Intent: req.Intent, Rating: rating, At: time.Now().UTC(),
		}
		if err := s.aiFeedback.Put(r.Context(), row); err != nil {
			log.Printf("ai feedback persist: %v", err) // best-effort; still audit below
		}
	}
	// IRIS Phase B: a rating is also the JUDGEMENT that turns the answer's
	// concluded investigation into tenant-scoped memory. Only a rated
	// conclusion is remembered — memory whose outcome is unknown would be a
	// claim we cannot stand behind.
	remembered := s.rememberJudgedInvestigation(r, claims, tenant, rating, req.AnswerID)
	logInfo("ai", "feedback", map[string]any{
		"tenant": claims.Tenant, "sub": claims.Sub,
		"conversation_id": req.ConversationID, "intent": req.Intent, "rating": rating,
		"investigation_remembered": remembered,
	})
	w.WriteHeader(http.StatusNoContent)
}

// rememberJudgedInvestigation writes ONE investigation-memory row for the
// answer this rating judged (IRIS Phase B, design §3.5). It reports whether a
// row was written, for the audit line.
//
// It is deliberately BEST-EFFORT: the operator's rating is already recorded and
// audited, and failing their request because a memory write failed would be the
// wrong trade. A failure is LOGGED, never swallowed (§10).
//
// The owner is the tenant derived from the TOKEN (§3a rule 2) — the pending
// buffer is keyed by (tenant, subject), so a rating can only ever judge an
// investigation this principal itself concluded.
//
// The other write trigger the design names — a correlation case CLOSING with a
// verdict — is NOT wired, because there is no in-process hook for it: case
// closure is authored by the Python correlation engine and lands in ClickHouse;
// the Go backend only ever reads that state, and the one Go writer
// (corrCurrentReconcileLoop's bulk orphan-close) has no per-object seam. Adding
// a state-transition detector is a correlation-lane change, not an AI-lane one,
// so Phase B ships the operator-judgement trigger only.
func (s *server) rememberJudgedInvestigation(r *http.Request, claims jwtClaims, tenant, rating, answerID string) bool {
	if s.irisMemory == nil || s.irisPending == nil {
		return false
	}
	inv, ok := s.irisPending.Take(tenant, claims.Sub, answerID)
	if !ok {
		return false
	}
	outcome := ai.OutcomeConfirmed
	if rating == "down" {
		outcome = ai.OutcomeWrong
	}
	row := ai.InvestigationRowFrom(tenant, inv, outcome, time.Now().UTC())
	if err := s.irisMemory.Record(r.Context(), row); err != nil {
		log.Printf("iris investigation memory persist: %v", err)
		return false
	}
	return true
}

// handleAIFeedbackStats: GET /api/ai/feedback — the tenant-scoped feedback
// aggregate (up/down totals + per-intent breakdown) for the quality loop.
func (s *server) handleAIFeedbackStats(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requirePerm(w, r, "administration", LevelRead)
	if !ok || !s.requireAIEntitlement(w, claims, aientitlement.Chat) {
		return
	}
	sinceD, err := durationQuery(r, "since", 30*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, err) // malformed is a 400 even with no store
		return
	}
	if s.aiFeedback == nil {
		writeJSON(w, http.StatusOK, ai.FeedbackStats{ByIntent: map[string]*ai.UpDownCounts{}})
		return
	}
	tenant, cross := principalTenant(claims)
	since := int(sinceD.Seconds())
	st, err := s.aiFeedback.Stats(r.Context(), tenant, cross, since)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// aiHelpAnswer is the deterministic answer for "/help" — lists the commands so
// the UI can render them without a provider call.
func aiHelpAnswer() map[string]any {
	cmds := ai.Commands()
	lines := make([]string, 0, len(cmds))
	for _, c := range cmds {
		lines = append(lines, c.Command+" — "+c.Description)
	}
	return map[string]any{
		"mode":     "help",
		"intent":   "help",
		"text":     "Ask Correlix in plain English, or use a command:",
		"commands": cmds,
		"items":    lines,
	}
}

// aiTACKnowledge adapts the TAC catalogue to Iris's knowledge seam. The
// catalogue is curated, version-pinned reference data with no tenant content,
// so it needs no scoping. nil when the TAC service is not wired, which leaves
// every Iris answer exactly as it was.
func (s *server) aiTACKnowledge() ai.TACKnowledgeSource {
	svc := s.tacSvc()
	if svc == nil || svc.Catalog() == nil {
		return nil
	}
	return aiTACCatalog{cat: svc.Catalog()}
}

type aiTACCatalog struct{ cat *tac.Catalog }

func (a aiTACCatalog) Lookup(query string, limit int) []ai.TACKnowledgeHit {
	hits := a.cat.Lookup(query, limit)
	out := make([]ai.TACKnowledgeHit, 0, len(hits))
	for _, h := range hits {
		kh := ai.TACKnowledgeHit{ClassID: h.ClassID, Title: h.Title, Protocol: h.Protocol,
			Summary: h.Summary, FirstLook: h.FirstLook, Dialect: h.Dialect}
		for _, in := range h.Intents {
			kh.Intents = append(kh.Intents, ai.TACKnowledgeIntent{Title: in.Title, Command: in.Command,
				Verified: in.Verified == tac.VerifiedCapture, Consent: in.Consent})
		}
		out = append(out, kh)
	}
	return out
}

// ---- Iris NL: entity aliases + resolution (tracker 337 N-C2) ----------------
//
// /api/ai/aliases        GET own names (active + waiting) · PUT propose · DELETE ?entity_type=&alias=
// /api/ai/aliases/approve  POST {entity_type, alias} — the second administrator (owner O12)
// /api/ai/aliases/decline  POST {entity_type, alias} — an administrator, or the proposer withdrawing
// /api/ai/entities/resolve  POST {text, types[], suggest?} → the resolution ladder's answer
//      suggest=true additionally asks the AI model for the name the operator
//      probably meant when every deterministic rung found nothing; its
//      candidates are disclosed as the model's and always need confirmation.
//
// §3a: per-tenant DATA → requirePerm + tenant filter. The owning tenant is
// stamped from the principal, never the body; a Global (cross-tenant) view
// has no tenant to write for and must pick a workspace first. An alias may
// only point at an entity the caller can SEE (provider / application ids are
// tenant-scoped names that the alias itself defines).

const nlqBodyCap = 8 << 10

func (s *server) handleAIAliases(w http.ResponseWriter, r *http.Request) {
	if s.nlqCatalog == nil || s.nlqAliases == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the Iris query catalog is not available on this deployment"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
		if !ok || !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
			return
		}
		tenant, cross := principalTenant(claims)
		list := s.nlqAliases.List(tenant, cross)
		sort.Slice(list, func(i, j int) bool { return list[i].Key() < list[j].Key() })
		pending := s.nlqAliases.ListPending(tenant, cross)
		sort.Slice(pending, func(i, j int) bool { return pending[i].Key() < pending[j].Key() })
		writeJSON(w, http.StatusOK, map[string]any{
			"aliases": list, "max": entityalias.MaxPerTenant,
			"pending": pending, "max_pending": entityalias.MaxPendingPerTenant,
			// The page hides Approve on the caller's own proposals and for
			// non-administrators; the server refuses both anyway.
			"you":         claims.Sub,
			"can_approve": !cross && aliasApprover(claims) && s.roles.Allows(claims.Role, "administration", LevelAdmin),
		})
	case http.MethodPut:
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelWrite)
		if !ok || !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
			return
		}
		tenant, cross := principalTenant(claims)
		if cross {
			writeError(w, http.StatusBadRequest, errors.New("choose a workspace first — an alias belongs to one workspace"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, nlqBodyCap)
		var req struct {
			EntityType string `json:"entity_type"`
			EntityID   string `json:"entity_id"`
			Alias      string `json:"alias"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields() // a smuggled tenant_id is an error, not a silent no-op
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		a := entityalias.Alias{TenantID: tenant, EntityType: req.EntityType, EntityID: req.EntityID, Alias: req.Alias, CreatedBy: claims.Sub}
		if err := s.nlqAliases.Validate(&a); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if a.EntityType != "provider" && a.EntityType != "application" {
			vis, err := s.nlqScopeFor(r, claims).Visible(r.Context(), nlqast.EntityRef{Type: a.EntityType, ID: a.EntityID})
			if err != nil {
				writeError(w, http.StatusInternalServerError, errors.New("could not check the entity"))
				return
			}
			if !vis {
				writeError(w, http.StatusNotFound, errors.New("no such "+a.EntityType+" is visible to you"))
				return
			}
		}
		// Owner O12: a typed name waits for a second administrator, like a
		// learned name and a fact. Nothing reaches Iris until it is approved.
		res, err := s.nlqAliases.Propose(a)
		switch {
		case errors.Is(err, entityalias.ErrPendingFull), errors.Is(err, entityalias.ErrPendingElse):
			writeError(w, http.StatusConflict, err)
		case errors.Is(err, entityalias.ErrInvalid):
			writeError(w, http.StatusBadRequest, err)
		case errors.Is(err, entityalias.ErrNoReview):
			writeError(w, http.StatusServiceUnavailable, err)
		case err != nil:
			logError("iris.aliases", "alias proposal failed", errf(err))
			writeError(w, http.StatusInternalServerError, errors.New("the name could not be saved"))
		case res.Active:
			writeJSON(w, http.StatusOK, map[string]any{"state": "active", "alias": res.Alias})
		default:
			s.auditAliasReview(r, claims, tenant, "ai.alias.propose", res.Alias)
			writeJSON(w, http.StatusAccepted, map[string]any{"state": "waiting_for_second_administrator", "alias": res.Alias})
		}
	case http.MethodDelete:
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelWrite)
		if !ok || !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
			return
		}
		tenant, cross := principalTenant(claims)
		q := r.URL.Query()
		if err := s.nlqAliases.Delete(tenant, cross, q.Get("entity_type"), q.Get("alias")); err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET, PUT or DELETE"))
	}
}

// aliasApprover: approving needs a PERSON — an API key is neither a proposer's
// colleague nor a second administrator (the learning loop's rule).
func aliasApprover(c jwtClaims) bool {
	return strings.TrimSpace(c.Sub) != "" && !strings.HasPrefix(c.Sub, "apikey:")
}

// handleAIAliasReview serves POST /api/ai/aliases/{approve,decline} — the one
// approval rule for typed names (owner O12). §3a: the tenant is the caller's
// own (principalTenant, never the body); a Global view must choose a
// workspace; another workspace's pending name is the same 404 as an absent
// one. Approve needs administration:admin, a person, and a person other than
// the proposer (the store refuses the proposer); the approver must also be
// able to see the entity. Decline is an administrator's "no", or the proposer
// withdrawing their own.
func (s *server) handleAIAliasReview(w http.ResponseWriter, r *http.Request) {
	if s.nlqCatalog == nil || s.nlqAliases == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the Iris query catalog is not available on this deployment"))
		return
	}
	verb := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/ai/aliases/"), "/")
	if verb != "approve" && verb != "decline" {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, errors.New("POST"))
		return
	}
	level, module := LevelAdmin, "administration"
	if verb == "decline" {
		level, module = LevelWrite, "infrastructure" // the proposer may withdraw; others need admin (below)
	}
	claims, ok := s.requirePerm(w, r, module, level)
	if !ok || !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
		return
	}
	tenant, cross := principalTenant(claims)
	if cross || tenant == "" {
		writeError(w, http.StatusBadRequest, errors.New("choose a workspace first — a name belongs to one workspace"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, nlqBodyCap)
	var req struct {
		EntityType string `json:"entity_type"`
		Alias      string `json:"alias"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // a smuggled tenant_id is an error, not a silent no-op
	if err := dec.Decode(&req); err != nil || strings.TrimSpace(req.EntityType) == "" || strings.TrimSpace(req.Alias) == "" {
		writeError(w, http.StatusBadRequest, errors.New(`send {"entity_type": "…", "alias": "…"}`))
		return
	}
	switch verb {
	case "approve":
		if !aliasApprover(claims) {
			writeError(w, http.StatusForbidden, errors.New("names are approved by people; an API key cannot approve"))
			return
		}
		scope := s.nlqScopeFor(r, claims)
		saved, err := s.nlqAliases.Approve(tenant, claims.Sub, req.EntityType, req.Alias, func(a entityalias.Alias) error {
			if a.EntityType == "provider" || a.EntityType == "application" {
				return nil // a name these ids are defined by — no visibility check (as on propose)
			}
			vis, err := scope.Visible(r.Context(), nlqast.EntityRef{Type: a.EntityType, ID: a.EntityID})
			if err != nil {
				return err
			}
			if !vis {
				return entityalias.ErrNotFound
			}
			return nil
		})
		if err != nil {
			s.aliasReviewFail(w, err)
			return
		}
		s.auditAliasReview(r, claims, tenant, "ai.alias.approve", saved)
		writeJSON(w, http.StatusOK, map[string]any{"state": "active", "alias": saved})
	case "decline":
		p, err := s.nlqAliases.GetPending(tenant, strings.TrimSpace(req.EntityType), req.Alias)
		if err != nil {
			s.aliasReviewFail(w, err)
			return
		}
		if p.CreatedBy != claims.Sub {
			if !aliasApprover(claims) {
				writeError(w, http.StatusForbidden, errors.New("names are declined by people; an API key can only withdraw its own"))
				return
			}
			if _, ok := s.requirePerm(w, r, "administration", LevelAdmin); !ok {
				return
			}
		}
		gone, err := s.nlqAliases.Decline(tenant, strings.TrimSpace(req.EntityType), req.Alias)
		if err != nil {
			s.aliasReviewFail(w, err)
			return
		}
		s.auditAliasReview(r, claims, tenant, "ai.alias.decline", gone)
		w.WriteHeader(http.StatusNoContent)
	}
}

// aliasReviewFail maps a review refusal onto a status and plain words.
func (s *server) aliasReviewFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, entityalias.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
	case errors.Is(err, entityalias.ErrSelfApproval):
		writeError(w, http.StatusForbidden, err)
	case errors.Is(err, entityalias.ErrFull):
		writeError(w, http.StatusConflict, err)
	case errors.Is(err, entityalias.ErrInvalid):
		writeError(w, http.StatusBadRequest, err)
	case errors.Is(err, entityalias.ErrNoReview):
		writeError(w, http.StatusServiceUnavailable, err)
	default:
		logError("iris.aliases", "name review failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the name could not be reviewed"))
	}
}

// auditAliasReview records one step of a name's approval (no free text beyond
// the name itself, which is the workspace's own vocabulary).
func (s *server) auditAliasReview(r *http.Request, c jwtClaims, tenant, action string, a entityalias.Alias) {
	if s.audit == nil {
		return
	}
	s.audit.Record(AuditEvent{
		Time: time.Now().UTC(), Actor: c.Sub, Tenant: tenant, Method: r.Method, Path: r.URL.Path,
		Status: 200, Decision: "allow", Detail: map[string]any{
			"action": action, "entity_type": a.EntityType, "entity_id": a.EntityID, "alias": a.Alias,
			"proposed_by": a.CreatedBy, "approved_by": a.ApprovedBy,
		},
	})
}

func (s *server) handleAIEntityResolve(w http.ResponseWriter, r *http.Request) {
	if s.nlqCatalog == nil || s.nlqAliases == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the Iris query catalog is not available on this deployment"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, errors.New("POST"))
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok || !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, nlqBodyCap)
	var req struct {
		Text    string   `json:"text"`
		Types   []string `json:"types"`
		Suggest bool     `json:"suggest"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if len([]rune(req.Text)) > 128 || len(req.Types) > 10 {
		writeError(w, http.StatusBadRequest, errors.New("text is at most 128 characters and types at most 10"))
		return
	}
	for _, t := range req.Types {
		if _, ok := s.nlqCatalog.Entity(t); !ok {
			writeError(w, http.StatusBadRequest, errors.New("unknown entity type "+t))
			return
		}
	}
	// A request that may reach a model rides the same per-principal limit as
	// every other Iris model path (LLM04); a plain lookup does not.
	if req.Suggest && !s.copilotLimiter.AllowN(claims.Tenant+"|"+claims.Sub, envInt("COPILOT_RATE_PER_MIN", 20)) {
		writeError(w, http.StatusTooManyRequests, fmt.Errorf("Iris AI rate limit exceeded — slow down"))
		return
	}
	res, err := s.nlqResolverWith(r, claims, req.Suggest).Resolve(r.Context(), req.Text, req.Types)
	if err != nil {
		logError("iris.resolve", "entity resolution failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("entity resolution is unavailable"))
		return
	}
	if res.SuggestionError != "" {
		// The deterministic answer stands; the missing suggestion is said in
		// the response and recorded here (§10: no silent failure).
		logWarn("iris.resolve", "model name suggestion unavailable", map[string]any{"reason": res.SuggestionError})
	}
	if req.Suggest {
		s.aiSuggestAudit(r, claims, res)
	}
	writeJSON(w, http.StatusOK, res)
}

// aiSuggestAudit enters one model-suggestion request into the platform audit
// trail: who asked and how it ended (suggested / none / unavailable / not
// needed) — never the typed text or the suggested names.
func (s *server) aiSuggestAudit(r *http.Request, claims jwtClaims, res resolve.Result) {
	if s.audit == nil {
		return
	}
	outcome := "not_needed" // a deterministic rung answered; no model was asked
	switch {
	case res.SuggestionError != "":
		outcome = "unavailable"
	case res.Disclosure != "":
		outcome = "suggested"
	case len(res.Refs) == 0:
		outcome = "none"
	}
	tenant, cross := principalTenant(claims)
	s.audit.Record(AuditEvent{
		Actor: claims.Sub, Tenant: tenant, Cross: cross, SessionID: claims.Sid,
		Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow",
		Remote: auditClientIP(r), Detail: map[string]any{"action": "ai.entity_suggest", "outcome": outcome, "candidates": len(res.Refs)},
	})
}

// nlqResolverWith builds the resolution ladder over the caller's own aliases,
// visible inventory and adjacency, plus — when suggest is set, Iris is on and
// the caller may use a model — the model-suggestion rung, on the caller's own
// provider chain and daily budget (nlqModel: credential-shaped text redacted
// before it leaves, LLM06; budget refused before any call, LLM04).
func (s *server) nlqResolverWith(r *http.Request, claims jwtClaims, suggest bool) resolve.Resolver {
	l := newNLQLookups(s, r, claims)
	res := resolve.Resolver{Cat: s.nlqCatalog, L: l, Topo: l}
	if suggest {
		if fb := s.nlqModelFallback(r, claims); fb.Model != nil {
			res.Suggest = modelc.NameSuggester{Model: fb.Model}
		} else {
			res.Suggest = nlqNoSuggester{}
		}
	}
	return res
}

// nlqNoSuggester answers a suggestion request on a deployment (or for a
// caller) with no usable model: the response says the suggestion was
// unavailable rather than pretending the model found nothing.
type nlqNoSuggester struct{}

func (nlqNoSuggester) SuggestNames(context.Context, string, []string) ([]string, error) {
	return nil, errors.New("no model is available to this caller")
}

// nlqLookups implements resolve.Lookups and resolve.Topology from the
// caller's own scope. One value serves one request: the query compiler asks
// the ladder once per word group, so the reads that are not already in
// memory (the application seeds, the adjacency set) are made once and kept
// for that request only (cache) — never across requests or callers.
type nlqLookups struct {
	s      *server
	h      *nlqScope
	claims jwtClaims
	cache  *nlqLookupCache
}

type nlqLookupCache struct {
	appsOnce sync.Once
	apps     []resolve.Named
	appsErr  error

	linksOnce sync.Once
	links     []topoLink
	linksErr  error
}

func newNLQLookups(s *server, r *http.Request, claims jwtClaims) nlqLookups {
	return nlqLookups{s: s, h: s.nlqScopeFor(r, claims), claims: claims, cache: &nlqLookupCache{}}
}

func (l nlqLookups) Aliases(context.Context) ([]resolve.Alias, error) {
	tenant, cross := principalTenant(l.claims)
	var out []resolve.Alias
	for _, a := range l.s.nlqAliasList(tenant, cross) {
		out = append(out, resolve.Alias{EntityType: a.EntityType, EntityID: a.EntityID, Alias: a.Alias})
	}
	return out, nil
}

func (l nlqLookups) Inventory(ctx context.Context, types []string) ([]resolve.Named, error) {
	want := stringSet(types)
	var out []resolve.Named
	if want["site"] && l.s.sites != nil {
		tenant, cross := principalTenant(l.claims)
		for _, st := range l.s.sites.All(tenant, cross) {
			out = append(out, resolve.Named{Type: "site", ID: "site:" + st.Slug, Names: []string{st.Name, st.Slug}})
		}
	}
	if want["device"] {
		for _, d := range l.h.visibleDevices() {
			out = append(out, resolve.Named{Type: "device", ID: "device:" + d.ID, Names: []string{d.Name, d.ID}})
		}
	}
	if want["circuit"] {
		// The caller's visible circuits (the same projection nlqScope.Circuits reads).
		_, all, err := l.s.wanProject(ctx, l.s.deviceVisibilityFor(l.claims))
		if err != nil {
			return nil, err
		}
		for _, c := range all {
			out = append(out, resolve.Named{Type: "circuit", ID: "circuit:" + c.ID, Names: []string{c.ID, c.Local.Device + " " + c.Local.Interface}})
		}
	}
	if want["probe_target"] {
		// N-B5: the caller's OWN Digital Experience checks, by the name the
		// workspace gave them and the host they measure — so "loss to the ERP
		// check" resolves. The Global view and a hidden workspace own none.
		checks, err := l.h.ownChecks(ctx)
		if err != nil {
			return nil, err
		}
		for _, t := range checks {
			out = append(out, resolve.Named{Type: "probe_target", ID: "probe:" + t.ID, Names: []string{t.Name, checkHost(t)}})
		}
	}
	if want["application"] {
		// Application seeding (N-C2): the applications the caller's OWN data
		// names. Providers are not listed here — a carrier is named through
		// the caller's aliases or the catalog's public seeds (resolve rung 5).
		apps, err := l.appSeeds(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, apps...)
	}
	return out, nil
}

func (l nlqLookups) appSeeds(ctx context.Context) ([]resolve.Named, error) {
	if l.cache == nil {
		return l.h.appSeeds(ctx)
	}
	l.cache.appsOnce.Do(func() { l.cache.apps, l.cache.appsErr = l.h.appSeeds(ctx) })
	return l.cache.apps, l.cache.appsErr
}

// Neighbors implements resolve.Topology: the devices adjacent to deviceID in
// the deduped LLDP/CDP/BGP-LS link set built over the caller's VISIBLE
// devices only (the same gather /api/topology/view uses), so a neighbour
// outside the caller's inventory can never be returned. An unreadable
// adjacency source is an error — the rung must not report "no neighbours"
// for "unknown".
func (l nlqLookups) Neighbors(ctx context.Context, deviceID string) ([]resolve.Named, error) {
	id := strings.TrimPrefix(deviceID, "device:")
	devs := l.s.visibleDevicesFor(l.claims)
	byID := make(map[string]resolve.Named, len(devs))
	for _, d := range devs {
		// The role the inventory knows: an explicit role label, else the
		// inferred device type. "generic" is the inference saying it does
		// not know — passed on as unknown, so the rung asks rather than
		// excludes (or includes) the device on a guess.
		role := strings.TrimSpace(d.Labels["role"])
		if role == "" {
			if role = inferDeviceType(d); role == "generic" {
				role = ""
			}
		}
		byID[d.ID] = resolve.Named{Type: "device", ID: "device:" + d.ID, Names: []string{d.Name, d.ID}, Role: role}
	}
	if _, ok := byID[id]; !ok {
		return nil, nil
	}
	links, err := l.topoLinks(ctx, devs)
	if err != nil {
		return nil, err
	}
	var out []resolve.Named
	for _, ln := range links {
		other := ""
		switch id {
		case ln.Source:
			other = ln.Target
		case ln.Target:
			other = ln.Source
		}
		if n, ok := byID[other]; ok && other != id {
			out = append(out, n)
		}
	}
	return out, nil
}

func (l nlqLookups) topoLinks(ctx context.Context, devs []models.Device) ([]topoLink, error) {
	read := func() ([]topoLink, error) {
		tctx, cancel := context.WithTimeout(ctx, aiTopoTimeout)
		defer cancel()
		return l.s.gatherTopoLinks(tctx, devs)
	}
	if l.cache == nil {
		return read()
	}
	l.cache.linksOnce.Do(func() { l.cache.links, l.cache.linksErr = read() })
	return l.cache.links, l.cache.linksErr
}

func (l nlqLookups) Visible(ctx context.Context, entityType, id string) (bool, error) {
	return l.h.Visible(ctx, nlqast.EntityRef{Type: entityType, ID: id})
}

// aiCompileQuery binds the compile_query tool (tracker 337 N-C5) to the caller:
// the same compiler, model fallback, validator and scope as
// /api/ai/query/compile, behind the same infrastructure:read gate. It returns
// the interpretation only — nothing is executed. nil when the catalog is
// absent or the caller may not read infrastructure (the tool then does not
// register).
func (s *server) aiCompileQuery(r *http.Request, claims jwtClaims) func(context.Context, ai.Principal, string) (ai.QueryInterpretation, error) {
	if s.nlqCatalog == nil || s.roles == nil || !s.roles.Allows(claims.Role, "infrastructure", LevelRead) {
		return nil
	}
	// N-A7: reaching the NL query engine needs ai.nlquery — an ask may hold
	// ai.chat without it and then keeps the classic path.
	if !s.aiEntitled(claims, aientitlement.NLQuery) {
		return nil
	}
	return func(ctx context.Context, _ ai.Principal, question string) (ai.QueryInterpretation, error) {
		c, err := s.nlqCompileQuestion(r.WithContext(ctx), claims, question, compile.Context{Loc: time.UTC, Now: time.Now()})
		if err != nil {
			return ai.QueryInterpretation{}, err
		}
		in := ai.QueryInterpretation{Intent: c.res.Intent, Source: c.source, NotUnderstood: c.res.NotUnderstood}
		for _, e := range c.res.Entities {
			in.Entities = append(in.Entities, e.EntityID)
		}
		switch {
		case c.res.Decline != "":
			in.Status = ai.QueryDeclined
		case len(c.res.Clarify) > 0:
			in.Status = ai.QueryClarify
			for _, e := range c.res.Clarify {
				in.Clarify = append(in.Clarify, e.EntityID)
			}
		case c.res.AST == nil:
			in.Status = ai.QueryNotUnderstood
		case c.checked == nil:
			in.Status = ai.QueryInvalid
			if in.Query, err = c.res.AST.Canonical(); err != nil {
				return ai.QueryInterpretation{}, err
			}
			for _, e := range c.vr.Errors {
				in.ValidationCodes = append(in.ValidationCodes, e.Code)
			}
		default:
			in.Status = ai.QueryCompiled
			if in.Query, err = c.checked.Canonical(); err != nil {
				return ai.QueryInterpretation{}, err
			}
			for _, k := range c.vr.Constraints {
				in.Constraints = append(in.Constraints, k.Reason)
			}
		}
		return in, nil
	}
}

// nlqModelDisclosure is the note every model-compiled answer carries.
const nlqModelDisclosure = "Interpreted by the AI model, not the built-in question grammar — check the query shown with this answer before relying on it."

// nlqRewriteDisclosure is the record disclosure when the AI model rephrased
// the question and the built-in grammar read the rephrase (plan B1). The
// answer itself carries the rephrase as a reading note.
const nlqRewriteDisclosure = "Rephrased by the AI model, then read by the built-in question grammar — check the query shown with this answer before relying on it."

// nlqModelFallbackTier is the model tier the fallback asks for: turning a
// question into a checked query is structured reasoning, not a headline.
const nlqModelFallbackTier = ai.TierStrong

// nlqModelFallback binds the model fallback (tracker 337 N-C5) to the caller:
// their own aliases and inventory, and their own provider chain and daily
// budget through aiLLM. With Iris off, IRIS_NLQ_MODEL_FALLBACK=false, no
// provider this caller may use, or every such provider's circuit breaker open
// (repeated failures, cooling down), Model stays nil and the fallback is
// skipped without a call — the grammar's answer stands at once, key-free.
func (s *server) nlqModelFallback(r *http.Request, claims jwtClaims) modelc.Fallback {
	return s.nlqModelFallbackWith(claims, newNLQLookups(s, r, claims))
}

// nlqModelFallbackWith is nlqModelFallback over lookups the caller already
// holds (one per request: aliases and inventory are read once).
func (s *server) nlqModelFallbackWith(claims jwtClaims, l nlqLookups) modelc.Fallback {
	f := modelc.Fallback{Cat: s.nlqCatalog, L: l, Examples: s.nlqExamples}
	if s.nlqModelUsable(claims, nlqModelFallbackTier) {
		f.Model = nlqModel{llm: aiLLM{srv: s, claims: claims}, tier: nlqModelFallbackTier, stage: ai.StageCompile}
	}
	return f
}

// nlqModelUsable: Iris on, the NL model path not switched off
// (IRIS_NLQ_MODEL_FALLBACK=false), and a provider this caller may use at tier
// whose circuit breaker would let a call through.
func (s *server) nlqModelUsable(claims jwtClaims, tier ai.ModelTier) bool {
	return aiEnabled() && !strings.EqualFold(strings.TrimSpace(os.Getenv("IRIS_NLQ_MODEL_FALLBACK")), "false") &&
		s.aiTenantCfg != nil && s.copilotCfg != nil && len(s.usableProviderCandidates(claims, tier)) > 0
}

// nlqRewriteTier is the tier of the rephrase stage (hybrid NLU plan B1): one
// short line, so the fast model, with its least thinking (ai/thinking.go).
const nlqRewriteTier = ai.TierFast

// nlqRewriter binds the rephrase stage (plan B1, owner decision D3: on by
// default whenever a model is connected; IRIS_NLQ_REWRITE=false switches it
// off alone) to the caller: their own aliases, inventory and resolver, and
// their own provider chain and daily budget. Model stays nil — no call — on
// the same conditions as the fallback.
//
// l and res are the request's own lookups and resolver (shared with the
// grammar compile and the fallback, so aliases and inventory are read once).
func (s *server) nlqRewriter(claims jwtClaims, l nlqLookups, res resolve.Resolver) modelc.Rewriter {
	rw := modelc.Rewriter{Cat: s.nlqCatalog, L: l, R: res}
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("IRIS_NLQ_REWRITE")), "false") && s.nlqModelUsable(claims, nlqRewriteTier) {
		rw.Model = nlqModel{llm: aiLLM{srv: s, claims: claims}, tier: nlqRewriteTier, stage: ai.StageRewrite}
	}
	return rw
}

// nlqModel adapts aiLLM to modelc.Model: the server-owned system prompt goes
// in its own channel, every turn is stripped of credential-shaped text before
// it crosses the provider boundary (LLM06), and the call is charged to the
// caller's tenant budget — an exhausted budget refuses before any provider is
// called (LLM04). tier picks the model; stage labels the call's measurement.
type nlqModel struct {
	llm   aiLLM
	tier  ai.ModelTier
	stage string
}

func (m nlqModel) Complete(ctx context.Context, system string, msgs []modelc.Message) (string, error) {
	lm := make([]ai.LLMMessage, 0, len(msgs))
	for _, x := range msgs {
		lm = append(lm, ai.LLMMessage{Role: x.Role, Content: ai.RedactSecrets(x.Content)})
	}
	tier := m.tier
	if tier == "" {
		tier = nlqModelFallbackTier
	}
	text, _, _, err := m.llm.CompleteTierWithUsage(ai.WithStage(ctx, m.stage), tier, system, lm)
	return text, err
}

// ---- Iris NL: compile + execute (tracker 337 N-C5) ---------------------------
//
// POST /api/ai/query/compile  {question, incident_id?, prior_ast?, tz?}
//      → intent, resolved entities, the VALIDATED (constrained) query, or a
//        clarification / decline / "not understood" — never a guess.
// POST /api/ai/query/execute  {ast}
//      → the typed ResultSet, after the query is decoded strictly and
//        validated AGAIN (a client-supplied or client-edited query is
//        untrusted exactly like a model-written one).
//
// Gates, same as /api/ai/ask: Iris enabled, authenticated, per-principal rate
// limit, tenant entitlement, plus infrastructure:read (these read inventory
// and telemetry). The tenant is NEVER in the request: every read runs through
// nlqScope, bound to the caller's claims.

const (
	nlqQuestionMax = 1000
	nlqQueryBody   = 16 << 10
)

// nlqGate runs the shared gates and returns the caller's claims.
func (s *server) nlqGate(w http.ResponseWriter, r *http.Request) (jwtClaims, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, errors.New("POST"))
		return jwtClaims{}, false
	}
	if !aiEnabled() {
		writeError(w, http.StatusServiceUnavailable, errIrisOffOnInstall)
		return jwtClaims{}, false
	}
	if s.nlqCatalog == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the Iris query catalog is not available on this deployment"))
		return jwtClaims{}, false
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return jwtClaims{}, false
	}
	if !s.copilotLimiter.AllowN(claims.Tenant+"|"+claims.Sub, envInt("COPILOT_RATE_PER_MIN", 20)) {
		writeError(w, http.StatusTooManyRequests, fmt.Errorf("Iris AI rate limit exceeded — slow down"))
		return jwtClaims{}, false
	}
	if !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
		return jwtClaims{}, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, nlqQueryBody)
	return claims, true
}

func (s *server) handleAIQueryCompile(w http.ResponseWriter, r *http.Request) {
	w, observe := s.irisDataTimer(w)
	defer observe()
	claims, ok := s.nlqGate(w, r)
	if !ok {
		return
	}
	var req struct {
		Question   string          `json:"question"`
		IncidentID string          `json:"incident_id"`
		PriorAST   json.RawMessage `json:"prior_ast"`
		TZ         string          `json:"tz"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if q := strings.TrimSpace(req.Question); q == "" || len([]rune(q)) > nlqQuestionMax {
		writeError(w, http.StatusBadRequest, fmt.Errorf("question is 1 to %d characters", nlqQuestionMax))
		return
	}
	loc := time.UTC
	if req.TZ != "" {
		l, err := time.LoadLocation(req.TZ)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("tz must be an IANA time zone"))
			return
		}
		loc = l
	}
	cx := compile.Context{Loc: loc, Now: time.Now(), IncidentID: strings.TrimSpace(req.IncidentID)}
	if cx.IncidentID != "" && !isUUIDToken(cx.IncidentID) {
		writeError(w, http.StatusBadRequest, errors.New("incident_id is not an incident id"))
		return
	}
	if len(req.PriorAST) > 0 && string(req.PriorAST) != "null" {
		prior, err := nlqast.Decode(req.PriorAST)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("prior_ast: %w", err))
			return
		}
		cx.PriorAST = prior
	}
	start := time.Now()
	c, err := s.nlqCompileQuestion(r, claims, req.Question, cx)
	if err != nil {
		logError("iris.nlquery", "compile failed", errf(err))
		rec := irisquerylog.Record{Source: irisquerylog.SourceQueryCompile, Question: req.Question, Outcome: irisquerylog.OutcomeError}
		s.nlqCapture(r, claims, &rec, start)
		writeError(w, http.StatusInternalServerError, errors.New("the question could not be compiled"))
		return
	}
	tenant, _ := principalTenant(claims)
	logInfo("iris.nlquery", "compile", map[string]any{"tenant": tenant, "sub": claims.Sub, "intent": c.res.Intent,
		"unparsed": c.res.Unparsed, "declined": c.res.Decline != "", "source": c.source, "question_chars": len(req.Question)})
	out := c.body()
	rec := c.record(irisquerylog.SourceQueryCompile, req.Question)
	if id := s.nlqCapture(r, claims, &rec, start); id != "" {
		out["query_log_id"] = id
	}
	writeJSON(w, http.StatusOK, out)
}

// nlqCompiled is one question compiled and validated against the caller's scope.
type nlqCompiled struct {
	res     compile.Result
	checked *nlqast.AST      // the validated query; nil unless it is valid
	vr      *validate.Result // nil when nothing compiled
	// source is modelc.SourceModel when the model fallback compiled the
	// question (the grammar's queries carry none); the UI and the router's
	// data arm disclose it.
	source string
	// view is the model's raw, untrusted layout suggestion (tracker 337 N-E1);
	// only present.Select reads it. Nil unless the model compiled the query.
	view json.RawMessage
	// asks are the did-you-mean chips for the words not understood (hybrid
	// NLU plan A7): server-written rephrasings, candidates from the caller's
	// own scope only.
	asks []chips.Ask
}

// presentation is the server's PresentationPlan for rs (tracker 337 N-E1): the
// view is chosen from the validated query and the result's shape; the model's
// suggestion is honoured only as a closed-enum member that fits.
func (c nlqCompiled) presentation(rs *plan.ResultSet) present.Plan {
	return present.Select(c.checked, rs, present.Suggestion{Raw: c.view})
}

// nlqCompileQuestion runs the compiler and the validator for the caller. When
// the grammar cannot parse the question, the model fallback (tracker 337 N-C5)
// may: only then, only with a provider this caller may use, and only with a
// query that passes the same validator in the same scope.
func (s *server) nlqCompileQuestion(r *http.Request, claims jwtClaims, question string, cx compile.Context) (nlqCompiled, error) {
	return s.nlqCompile(r, claims, question, cx, true, nil)
}

// nlqCompile is nlqCompileQuestion with the model fallback optional
// (allowModel=false: grammar only — the /ask data arm on product-help
// questions).
func (s *server) nlqCompile(r *http.Request, claims jwtClaims, question string, cx compile.Context, allowModel bool, beforeModel func(context.Context) bool) (nlqCompiled, error) {
	return s.nlqCompileWith(r, claims, question, cx, allowModel, beforeModel, false)
}

// nlqCompileWith is nlqCompile with the strong structured compile (plan B3)
// optional. skipStrong is set by /api/ai/ask for a question the router found
// no intent for: the routing policy (ai/route_policy.go) hands such a question
// to the grounded model answer, so the up-to-three-call repair loop of B3 —
// the lab's 12.9 s "didn't catch that" on 2026-11-12 — is not spent first.
// The one-call rephrase (B1, fast tier) still runs.
func (s *server) nlqCompileWith(r *http.Request, claims jwtClaims, question string, cx compile.Context, allowModel bool, beforeModel func(context.Context) bool, skipStrong bool) (nlqCompiled, error) {
	// One set of lookups per question: the grammar, the rephrase stage and
	// the fallback read the caller's aliases and inventory through the same
	// cache. The model-suggestion rung is NOT wired into this ladder: nothing
	// a model suggests is ever applied to a query without the operator
	// confirming it first.
	// One strike per request (ai.ModelStruck): the tie-break, the rephrase and
	// the strong compile share the request's note, so a provider that timed
	// out once is not waited on again by the next stage. /api/ai/ask already
	// carries a note (Orchestrator.Ask); /api/ai/query/compile gets its own.
	noted, _ := ai.WithModelNote(r.Context())
	r = r.WithContext(noted)
	l := newNLQLookups(s, r, claims)
	resolver := resolve.Resolver{Cat: s.nlqCatalog, L: l, Topo: l}
	res, err := compile.Compiler{Cat: s.nlqCatalog, R: resolver}.Compile(r.Context(), question, cx)
	if err != nil {
		return nlqCompiled{}, err
	}
	if res.Unparsed && allowModel {
		fb := s.nlqModelFallbackWith(claims, l)
		if skipStrong {
			fb.Model = nil // Compile then refuses "unavailable" without a call
		}
		rw := s.nlqRewriter(claims, l, resolver)
		if (fb.Model != nil || rw.Model != nil) && beforeModel != nil && !beforeModel(r.Context()) {
			// N-G4 tie-break: a troubleshooting method also claims this
			// question and the model said "investigate" (or could not say):
			// no model compile — the question goes to the method.
			return nlqCompiled{res: res}, nil
		}
		scope := s.nlqScopeFor(r, claims)
		tenant, _ := principalTenant(claims)
		// Plan B1 first: the fast model rephrases, the grammar reads the
		// rephrase in the caller's scope. Only when that yields nothing does
		// the strong structured-output fallback (B3) run.
		if rw.Model != nil {
			ro, err := rw.Compile(r.Context(), question, cx, scope, res)
			if err != nil {
				return nlqCompiled{}, err
			}
			if ro.Calls > 0 {
				// Counts and closed reasons only — never the question or the line.
				logInfo("iris.nlquery", "model rewrite", map[string]any{"tenant": tenant, "sub": claims.Sub,
					"accepted": ro.Accepted(), "refusal": ro.Refusal, "calls": ro.Calls})
			}
			if ro.Accepted() {
				vr := ro.Validation
				return nlqCompiled{res: ro.Result, checked: ro.Checked, vr: &vr, source: ro.Source}, nil
			}
		}
		o, err := fb.Compile(r.Context(), question, cx, scope, res)
		if err != nil {
			return nlqCompiled{}, err
		}
		if o.Calls > 0 {
			// Counts and closed reasons only — never the question or the reply.
			logInfo("iris.nlquery", "model fallback", map[string]any{"tenant": tenant, "sub": claims.Sub,
				"accepted": o.Accepted(), "refusal": o.Refusal, "calls": o.Calls})
		}
		if o.Accepted() {
			vr := o.Validation
			return nlqCompiled{res: o.Result, checked: o.Checked, vr: &vr, source: o.Source, view: o.ViewSuggestion}, nil
		}
	}
	out := nlqCompiled{res: res}
	if len(res.DidYouMean) > 0 {
		out.asks = chips.DidYouMean(question, res.DidYouMean, s.nlqCandidateNamer(r, claims, res.DidYouMean))
	}
	if res.AST != nil {
		checked, vr := validate.Validate(r.Context(), s.nlqCatalog, s.nlqScopeFor(r, claims), res.AST)
		out.vr = &vr
		if vr.Valid {
			out.checked = checked
		}
	}
	return out, nil
}

// record starts the query-log record for this compiled question: the
// validated query is kept, attributed to the model when the fallback wrote it
// (so the disclosure outlives the answer — GET /api/ai/query/{id}/explain).
func (c nlqCompiled) record(source, question string) irisquerylog.Record {
	rec := irisquerylog.FromCompile(source, question, c.res, c.checked, c.vr)
	if modelc.IsModelSource(c.source) {
		rec.ByModel() // the strong fallback's query, or the grammar's reading of the model's rephrase
	}
	return rec
}

// nlqCandidateNamer names did-you-mean candidates by their display name, read
// from the caller's OWN inventory (the same scoped lookups the resolver used);
// a candidate it cannot name is shown by its id.
func (s *server) nlqCandidateNamer(r *http.Request, claims jwtClaims, sugg []compile.Suggestion) func(string) string {
	want := map[string]bool{}
	for _, d := range sugg {
		for _, ref := range d.Refs {
			want[ref.EntityType] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	types := make([]string, 0, len(want))
	for t := range want {
		types = append(types, t)
	}
	inv, err := newNLQLookups(s, r, claims).Inventory(r.Context(), types)
	if err != nil {
		logError("iris.nlquery", "did-you-mean names unavailable", errf(err))
		return nil
	}
	names := make(map[string]string, len(inv))
	for _, n := range inv {
		for _, nm := range n.Names {
			if strings.TrimSpace(nm) != "" {
				names[n.ID] = nm
				break
			}
		}
	}
	return func(id string) string { return names[id] }
}

// readingNotes are the disclosure lines of the readings the compiler applied
// ("I read \"shwo\" as \"show\".").
func (c nlqCompiled) readingNotes() []string {
	var out []string
	for _, rd := range c.res.Readings {
		out = append(out, rd.Note())
	}
	return out
}

// body is the compile answer: what was understood, and the query — the
// validated one, or the invalid one shown (never executed) so the operator
// sees what was understood.
func (c nlqCompiled) body() map[string]any {
	out := map[string]any{"intent": c.res.Intent, "entities": c.res.Entities, "clarify": c.res.Clarify,
		"decline": c.res.Decline, "unparsed": c.res.Unparsed, "not_understood": c.res.NotUnderstood}
	if c.source != "" {
		out["source"] = c.source // "model": interpreted by the model, not the grammar
	}
	// Disclosure (D2): every reading applied, and the candidates offered for
	// the words not understood (names from the caller's own scope only).
	if len(c.res.Readings) > 0 {
		out["readings"] = c.res.Readings
	}
	if len(c.res.DidYouMean) > 0 {
		out["did_you_mean"] = c.res.DidYouMean
	}
	if c.res.NotFound != nil {
		out["not_found"] = c.res.NotFound
	}
	if len(c.asks) > 0 {
		out["did_you_mean_asks"] = c.asks
	}
	if c.res.AST != nil {
		out["validation"] = *c.vr
		if c.checked != nil {
			out["ast"] = c.checked
		} else {
			out["ast"] = c.res.AST
		}
	}
	return out
}

// nlqRun executes a VALIDATED query in the caller's scope.
func (s *server) nlqRun(r *http.Request, claims jwtClaims, checked *nlqast.AST, vr validate.Result) (*plan.ResultSet, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	return plan.Planner{Cat: s.nlqCatalog}.Execute(ctx, s.nlqScopeFor(r, claims), checked, vr.Constraints)
}

func (s *server) handleAIQueryExecute(w http.ResponseWriter, r *http.Request) {
	w, observe := s.irisDataTimer(w)
	defer observe()
	claims, ok := s.nlqGate(w, r)
	if !ok {
		return
	}
	var req struct {
		AST json.RawMessage `json:"ast"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	q, err := nlqast.Decode(req.AST)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	start := time.Now()
	scope := s.nlqScopeFor(r, claims)
	checked, vr := validate.Validate(r.Context(), s.nlqCatalog, scope, q)
	rec := irisquerylog.FromQuery(q, checked, vr)
	if !vr.Valid {
		out := map[string]any{"validation": vr}
		if id := s.nlqCapture(r, claims, &rec, start); id != "" {
			out["query_log_id"] = id
		}
		writeJSON(w, http.StatusUnprocessableEntity, out)
		return
	}
	rs, err := s.nlqRun(r, claims, checked, vr)
	switch {
	case errors.Is(err, plan.ErrNotFound):
		rec.Outcome = irisquerylog.OutcomeError
		s.nlqCapture(r, claims, &rec, start)
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	case err != nil:
		logError("iris.nlquery", "execute failed", errf(err))
		rec.Outcome = irisquerylog.OutcomeError
		s.nlqCapture(r, claims, &rec, start)
		writeError(w, http.StatusInternalServerError, errors.New("the query could not be run"))
		return
	}
	tenant, _ := principalTenant(claims)
	logInfo("iris.nlquery", "execute", map[string]any{"tenant": tenant, "sub": claims.Sub, "query_type": string(checked.Type),
		"ast_hash": rs.ASTHash, "catalog": rs.CatalogVersion, "rows": len(rs.Rows), "series": len(rs.Series),
		"truncated": rs.Truncated, "duration_ms": rs.Provenance.DurationMs})
	// A supplied AST has no model behind it: the plan is the server's alone.
	out := map[string]any{"result": rs, "validation": vr, "presentation": present.Select(checked, rs, present.Suggestion{})}
	rec.Answered(rs)
	if id := s.nlqCapture(r, claims, &rec, start); id != "" {
		out["query_log_id"] = id
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- Iris NL: conversations (tracker 337 N-C7) --------------------------------
//
// POST /api/ai/conversations                 start one (owner + tenant scope from claims)
// GET  /api/ai/conversations/{id}            its turns — the owner's own only; otherwise 404
// POST /api/ai/conversations/{id}/messages   {question, tz?, incident_id?} → the compile
//      answer + the result, compiled against the SERVER-HELD state of earlier
//      turns ("that device", "what else did they change"); an answered turn
//      carries the editable filter chips of the query it ran
// POST /api/ai/conversations/{id}/edits      {base, chip, op, value?} → one
//      chip edit, regenerated and validated server-side (see below)
//
// §3a: a conversation belongs to one principal in one tenant scope; another
// user of the same tenant, the same user in another scope, and an id that
// never existed all get the same 404. The state (entity ids, actors, the last
// validated query) never leaves the server and is never accepted from the
// client; every query built from it is validated again against the caller's
// CURRENT visibility before it runs.

// newIrisConvoStore picks the conversation store: Postgres (RLS) when the
// platform database is active, otherwise memory — conversations are working
// state, and a restart simply starts new ones.
func newIrisConvoStore() irisconvo.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return irisconvo.NewPGStore(ps.DB())
	}
	return irisconvo.NewMemStore()
}

func (s *server) handleAIConversations(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.nlqGate(w, r)
	if !ok {
		return
	}
	if s.nlqConvos == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("Iris conversations are not available on this deployment"))
		return
	}
	tenant, _ := principalTenant(claims)
	c, err := s.nlqConvos.Create(r.Context(), tenant, claims.Sub)
	switch {
	case errors.Is(err, irisconvo.ErrInvalid):
		writeError(w, http.StatusBadRequest, errors.New("a conversation needs a signed-in user and a workspace"))
		return
	case err != nil:
		logError("iris.convo", "create failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the conversation could not be started"))
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

// handleAIConversation serves /api/ai/conversations/{id}[/messages].
func (s *server) handleAIConversation(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/ai/conversations/")
	id, sub, _ := strings.Cut(rest, "/")
	if !irisconvo.ValidID(id) || (sub != "" && sub != "messages" && sub != "edits") {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	switch sub {
	case "messages", "edits": // a follow-up question or a chip edit runs a data query (N-H4: class data)
		w, observe := s.irisDataTimer(w)
		defer observe()
		if sub == "messages" {
			s.handleAIConversationMessage(w, r, id)
		} else {
			s.handleAIConversationEdit(w, r, id)
		}
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET"))
		return
	}
	if !aiEnabled() {
		writeError(w, http.StatusServiceUnavailable, errIrisOffOnInstall)
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok || !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
		return
	}
	if s.nlqConvos == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("Iris conversations are not available on this deployment"))
		return
	}
	tenant, _ := principalTenant(claims)
	c, err := s.nlqConvos.Get(r.Context(), tenant, claims.Sub, id)
	switch {
	case errors.Is(err, irisconvo.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
	case err != nil:
		logError("iris.convo", "read failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the conversation could not be read"))
	default:
		writeJSON(w, http.StatusOK, c)
	}
}

func (s *server) handleAIConversationMessage(w http.ResponseWriter, r *http.Request, id string) {
	claims, ok := s.nlqGate(w, r)
	if !ok {
		return
	}
	if s.nlqConvos == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("Iris conversations are not available on this deployment"))
		return
	}
	var req struct {
		Question   string `json:"question"`
		IncidentID string `json:"incident_id"`
		TZ         string `json:"tz"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // no client-supplied state, prior query or tenant
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if q := strings.TrimSpace(req.Question); q == "" || len([]rune(q)) > nlqQuestionMax {
		writeError(w, http.StatusBadRequest, fmt.Errorf("question is 1 to %d characters", nlqQuestionMax))
		return
	}
	loc := time.UTC
	if req.TZ != "" {
		l, err := time.LoadLocation(req.TZ)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("tz must be an IANA time zone"))
			return
		}
		loc = l
	}
	incident := strings.TrimSpace(req.IncidentID)
	if incident != "" && !isUUIDToken(incident) {
		writeError(w, http.StatusBadRequest, errors.New("incident_id is not an incident id"))
		return
	}
	tenant, _ := principalTenant(claims)
	conv, err := s.nlqConvos.Get(r.Context(), tenant, claims.Sub, id)
	if errors.Is(err, irisconvo.ErrNotFound) {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	if err != nil {
		logError("iris.convo", "read failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the conversation could not be read"))
		return
	}
	st := conv.State
	start := time.Now()
	cx := compile.Context{Loc: loc, Now: time.Now(), IncidentID: incident, PriorAST: st.LastAST,
		Conv: &compile.Conversation{Entities: st.Entities, Actors: st.Actors, ChangeIDs: st.ChangeIDs}}
	c, err := s.nlqCompileQuestion(r, claims, req.Question, cx)
	if err != nil {
		logError("iris.nlquery", "compile failed", errf(err))
		rec := irisquerylog.Record{Source: irisquerylog.SourceConversation, Question: req.Question, Outcome: irisquerylog.OutcomeError, ConversationID: id}
		s.nlqCapture(r, claims, &rec, start)
		writeError(w, http.StatusInternalServerError, errors.New("the question could not be compiled"))
		return
	}
	rec := c.record(irisquerylog.SourceConversation, req.Question)
	rec.ConversationID = id
	turn := irisconvo.Turn{Question: req.Question, Intent: c.res.Intent}
	out := c.body()
	next := st
	status := http.StatusOK
	switch {
	case c.res.Decline != "":
		turn.Outcome = irisconvo.OutcomeDeclined
	case len(c.res.Clarify) > 0:
		turn.Outcome = irisconvo.OutcomeClarify
	case c.res.Unparsed || c.res.AST == nil:
		turn.Outcome = irisconvo.OutcomeUnparsed
	case c.checked == nil:
		turn.Outcome = irisconvo.OutcomeInvalid
	default:
		next, status = s.nlqConvoRun(r, claims, st, c.checked, *c.vr, present.Suggestion{Raw: c.view}, &turn, &rec, out)
	}
	// The question is recorded whether or not the turn can be appended: it
	// was compiled (and possibly run) either way.
	logID := s.nlqCapture(r, claims, &rec, start)
	if logID != "" {
		out["query_log_id"] = logID
	}
	if turn.Outcome == irisconvo.OutcomeAnswered {
		next.LastLogID = logID
	}
	s.nlqConvoSave(w, r, claims, id, turn, next, out, status)
}

// nlqConvoRun runs a VALIDATED query as a conversation turn: it fills the
// turn, the record and the answer, and returns the state the turn leaves (st
// unchanged unless the query answered) and the response status.
// suggest is the model's raw view suggestion (N-E1); a chip edit passes none, so
// its answer carries the server's own plan.
func (s *server) nlqConvoRun(r *http.Request, claims jwtClaims, st irisconvo.State, checked *nlqast.AST, vr validate.Result,
	suggest present.Suggestion, turn *irisconvo.Turn, rec *irisquerylog.Record, out map[string]any) (irisconvo.State, int) {
	next, status := st, http.StatusOK
	rs, err := s.nlqRun(r, claims, checked, vr)
	switch {
	case errors.Is(err, plan.ErrNotFound):
		// An ANSWER ("no such incident"), recorded as a turn — not a 404,
		// which the client reads as "this conversation is gone".
		turn.Outcome = irisconvo.OutcomeError
		out["error"] = "not found"
	case err != nil:
		logError("iris.nlquery", "execute failed", errf(err))
		turn.Outcome, status = irisconvo.OutcomeError, http.StatusInternalServerError
		out["error"] = "the query could not be run"
	default:
		turn.Outcome, turn.ASTHash, turn.QueryID = irisconvo.OutcomeAnswered, rs.ASTHash, rs.QueryID
		turn.Rows = len(rs.Rows) + len(rs.Series)
		next = irisconvo.Next(s.nlqCatalog, st, checked, rs)
		out["result"] = rs
		out["presentation"] = present.Select(checked, rs, suggest)
		rec.Answered(rs)
	}
	if turn.Outcome == irisconvo.OutcomeError {
		rec.Outcome = irisquerylog.OutcomeError
	}
	return next, status
}

// nlqConvoSave appends the turn and writes the answer. An answered turn also
// carries the filter chips of the query it ran (built from the state as
// STORED, so the chips and the query an edit is checked against are the same)
// and chips_for, the hash of that query, which an edit must echo.
func (s *server) nlqConvoSave(w http.ResponseWriter, r *http.Request, claims jwtClaims, id string,
	turn irisconvo.Turn, next irisconvo.State, out map[string]any, status int) {
	tenant, _ := principalTenant(claims)
	saved, err := s.nlqConvos.Append(r.Context(), tenant, claims.Sub, id, turn, next)
	switch {
	case errors.Is(err, irisconvo.ErrFull):
		writeError(w, http.StatusConflict, err)
		return
	case errors.Is(err, irisconvo.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	case err != nil:
		logError("iris.convo", "append failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the conversation could not be saved"))
		return
	}
	out["conversation_id"] = saved.ID
	out["turn"] = saved.Turns[len(saved.Turns)-1]
	if turn.Outcome == irisconvo.OutcomeAnswered && saved.State.LastAST != nil {
		out["chips"] = chips.Build(s.nlqCatalog, saved.State.LastAST, s.nlqChipKnown(r, claims, saved.State))
		out["chips_for"] = saved.State.LastAST.Hash()
	}
	logInfo("iris.convo", "turn", map[string]any{"tenant": tenant, "sub": claims.Sub, "intent": turn.Intent,
		"outcome": turn.Outcome, "edited": turn.Edited, "turns": len(saved.Turns), "question_chars": len(turn.Question)})
	writeJSON(w, status, out)
}

// ---- Iris NL: editable filter chips (tracker 337 N-C7 / N-C8) ---------------
//
// POST /api/ai/conversations/{id}/edits  {base, chip, op, value?}
//      → the answer to the query REGENERATED from one chip edit of the
//        conversation's last answer, as a new turn of the same conversation.
//
// The client never sends a query. It names a chip the server built for the
// query the SERVER holds (base = that query's hash, so an edit of an answer
// that is no longer the latest is refused), an op (set / remove) and, for
// set, one of the values the server offered for that chip. The regenerated
// query is then validated exactly like a compiled one — in the caller's
// CURRENT scope, so a foreign or vanished entity is unknown_entity — before
// anything runs. A valid edit is also filed as a wrong_filter correction on
// the query-log record of the answer it edited, carrying the regenerated
// query (offline evaluation only).
//
// §3a: the conversation is the caller's own (another tenant, a colleague and
// an as_tenant walk get the same 404 as an unknown id); entity options come
// from the caller's own conversation and scoped inventory.

const nlqChipEditBody = 2 << 10

func (s *server) handleAIConversationEdit(w http.ResponseWriter, r *http.Request, id string) {
	claims, ok := s.nlqGate(w, r)
	if !ok {
		return
	}
	if s.nlqConvos == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("Iris conversations are not available on this deployment"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, nlqChipEditBody)
	var req struct {
		Base  string `json:"base"`
		Chip  string `json:"chip"`
		Op    string `json:"op"`
		Value string `json:"value"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // no query, state or tenant from the client — ever
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Chip == "" || len(req.Chip) > 64 || len(req.Base) != 64 || len(req.Value) > 256 {
		writeError(w, http.StatusBadRequest, errors.New("an edit names the answer (base), a chip, an op and — to change it — a value"))
		return
	}
	tenant, _ := principalTenant(claims)
	conv, err := s.nlqConvos.Get(r.Context(), tenant, claims.Sub, id)
	if errors.Is(err, irisconvo.ErrNotFound) {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	if err != nil {
		logError("iris.convo", "read failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the conversation could not be read"))
		return
	}
	st := conv.State
	if st.LastAST == nil || st.LastAST.Hash() != req.Base {
		writeError(w, http.StatusConflict, errors.New("that answer is no longer the latest in this conversation — edit the filters of the newest answer"))
		return
	}
	start := time.Now()
	q, chip, err := chips.Apply(s.nlqCatalog, st.LastAST, s.nlqChipKnown(r, claims, st),
		chips.Edit{Chip: req.Chip, Op: req.Op, Value: req.Value})
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	desc := chips.Describe(chip, chips.Edit{Chip: req.Chip, Op: req.Op, Value: req.Value})
	// Untrusted exactly like a compiled or client-written query.
	checked, vr := validate.Validate(r.Context(), s.nlqCatalog, s.nlqScopeFor(r, claims), q)
	rec := irisquerylog.FromChipEdit(desc, id, q, checked, vr)
	turn := irisconvo.Turn{Question: desc, Intent: "edit_filter", Edited: true}
	out := map[string]any{"intent": "edit_filter", "validation": vr, "edit": desc}
	next, status := st, http.StatusOK
	if !vr.Valid || checked == nil {
		turn.Outcome = irisconvo.OutcomeInvalid
		out["ast"] = q // shown, never run
	} else {
		out["ast"] = checked
		next, status = s.nlqConvoRun(r, claims, st, checked, vr, present.Suggestion{}, &turn, &rec, out)
		out["correction"] = s.nlqChipCorrection(r, claims, st.LastLogID, desc, checked)
	}
	logID := s.nlqCapture(r, claims, &rec, start)
	if logID != "" {
		out["query_log_id"] = logID
	}
	if turn.Outcome == irisconvo.OutcomeAnswered {
		next.LastLogID = logID
	}
	s.nlqConvoSave(w, r, claims, id, turn, next, out, status)
}

// nlqChipCorrection files a valid chip edit as a wrong_filter correction on
// the caller's own record of the answer it edited, carrying the regenerated
// (validated) query. It never fails the edit: the outcome is reported —
// "recorded", "full" (the record holds its maximum), or "unavailable" (no
// record: its capture failed, it expired, or capture is off).
func (s *server) nlqChipCorrection(r *http.Request, claims jwtClaims, logID, desc string, checked *nlqast.AST) string {
	if s.nlqQueryLog == nil || logID == "" {
		return "unavailable"
	}
	tenant, _ := principalTenant(claims)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), nlqCaptureTimeout)
	defer cancel()
	_, err := s.nlqQueryLog.Correct(ctx, tenant, claims.Sub, logID,
		irisquerylog.Correction{Kind: irisquerylog.KindWrongFilter, By: claims.Sub, Note: desc, CorrectedAST: checked})
	switch {
	case err == nil:
		s.nlqQueryLogMetrics.Corrected(irisquerylog.KindWrongFilter)
		return "recorded"
	case errors.Is(err, irisquerylog.ErrFull):
		return "full"
	case errors.Is(err, irisquerylog.ErrNotFound):
		return "unavailable"
	default:
		logError("iris.querylog", "chip-edit correction failed", map[string]any{"tenant": tenant, "error": err.Error()})
		return "unavailable"
	}
}

// nlqChipMaxInventory bounds the inventory read behind one entity chip.
const nlqChipMaxInventory = chips.MaxOptions

// nlqChipKnown is what an entity chip may be changed to: the entities this
// conversation already showed (most recent first), then — for sites and
// devices — the caller's own visible inventory. Everything here is the
// caller's: the conversation is theirs and the inventory is read through
// their scope; whatever is picked is validated again before it runs.
func (s *server) nlqChipKnown(r *http.Request, claims jwtClaims, st irisconvo.State) chips.Known {
	cache := map[string][]chips.Option{}
	return func(typ string) []chips.Option {
		if v, ok := cache[typ]; ok {
			return v
		}
		names := map[string]string{}
		var inv []chips.Option
		if typ == "site" || typ == "device" {
			named, err := newNLQLookups(s, r, claims).Inventory(r.Context(), []string{typ})
			if err != nil {
				logError("iris.nlquery", "chip options unavailable", errf(err))
			}
			for _, n := range named {
				if len(inv) == nlqChipMaxInventory {
					break
				}
				label := n.ID
				if len(n.Names) > 0 && n.Names[0] != "" {
					label = n.Names[0]
				}
				names[n.ID] = label
				inv = append(inv, chips.Option{Value: n.ID, Label: label})
			}
			sort.Slice(inv, func(i, j int) bool { return inv[i].Label < inv[j].Label })
		}
		var out []chips.Option
		scope := s.nlqScopeFor(r, claims)
		for _, e := range st.Entities {
			if e.Type != typ {
				continue
			}
			// Cached state is not trusted: an entity is offered only while
			// the caller can still see it (an edit is validated again anyway).
			ok, err := scope.Visible(r.Context(), e)
			if err != nil {
				// A failed check is not "invisible": it is logged, and the
				// entity is withheld (fail closed) rather than offered unchecked.
				logError("iris.nlquery", "chip option visibility check failed", errf(err))
				continue
			}
			if !ok {
				continue // no longer the caller's to see
			}
			out = append(out, chips.Option{Value: e.ID, Label: names[e.ID]})
		}
		out = append(out, inv...)
		cache[typ] = out
		return out
	}
}

// ---- Iris NL: query capture + operator corrections (tracker 337 N-C8) -------
//
// Every compiled question — from the /api/ai/ask data arm, the query API and
// conversations — leaves one record (internal/irisquerylog): the question,
// intent, outcome, query hash, catalog version, validation codes, entities and
// how they resolved, counts and duration. Never result rows, never prose.
//
// GET  /api/ai/queries[?scope=tenant][&limit=N]  the caller's own recent
//      questions; scope=tenant (a workspace admin) lists the whole tenant's
// POST /api/ai/queries/{id}/corrections  {kind, note?, ast?} — "that's not what
//      I meant", on the caller's OWN record only; a corrected query is decoded
//      strictly and validated in the caller's scope before it is kept
//
// §3a: the tenant and principal come from the token, never the request; a
// record of another tenant or (for corrections) another person is the same
// 404 as one that never existed. Corrections are stored for OFFLINE
// evaluation only — nothing feeds them back into the compiler.

// newIrisQueryLogStore picks the query-log store: Postgres (RLS) when the
// platform database is active, otherwise memory.
func newIrisQueryLogStore() irisquerylog.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return irisquerylog.NewPGStore(ps.DB())
	}
	return irisquerylog.NewMemStore()
}

// nlqCaptureTimeout bounds one capture write; the operator is waiting on it.
const nlqCaptureTimeout = 3 * time.Second

// nlqCapture stores rec for the caller and returns its id, or "" when capture
// is off or failed. A failure NEVER fails the operator's question: it is
// counted (netops_iris_query_capture_total{result="failed"}) and logged.
func (s *server) nlqCapture(r *http.Request, claims jwtClaims, rec *irisquerylog.Record, start time.Time) string {
	if s.nlqQueryLog == nil {
		return ""
	}
	tenant, _ := principalTenant(claims)
	rec.Principal = claims.Sub
	rec.TenantID = tenant
	if rec.CatalogVersion == "" && s.nlqCatalog != nil {
		rec.CatalogVersion = s.nlqCatalog.Version()
	}
	rec.Took(start)
	// Detached from the request's cancellation: an operator who closes the
	// drawer mid-answer still leaves the record the evaluation needs.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), nlqCaptureTimeout)
	defer cancel()
	saved, err := s.nlqQueryLog.Record(ctx, tenant, *rec)
	s.nlqQueryLogMetrics.Captured(err == nil)
	if err != nil {
		logError("iris.querylog", "capture failed", map[string]any{"tenant": tenant, "source": rec.Source, "error": err.Error()})
		return ""
	}
	return saved.ID
}

// withQueryLogID adds "query_log_id" to a data-arm payload (a JSON object the
// server itself encoded), so the answer can be corrected. Anything that is not
// an object is returned unchanged.
func withQueryLogID(payload json.RawMessage, id string) json.RawMessage {
	var obj map[string]json.RawMessage
	if len(payload) == 0 || json.Unmarshal(payload, &obj) != nil || obj == nil {
		return payload
	}
	enc, err := json.Marshal(id)
	if err != nil {
		return payload
	}
	obj["query_log_id"] = enc
	out, err := json.Marshal(obj)
	if err != nil {
		return payload
	}
	return out
}

func (s *server) handleAIQueries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET"))
		return
	}
	if !aiEnabled() {
		writeError(w, http.StatusServiceUnavailable, errIrisOffOnInstall)
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok || !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
		return
	}
	if s.nlqQueryLog == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the Iris query log is not available on this deployment"))
		return
	}
	q := r.URL.Query()
	scope := q.Get("scope")
	f := irisquerylog.ListFilter{Principal: claims.Sub}
	switch scope {
	case "", "mine":
		scope = "mine"
	case "tenant":
		// The whole workspace's questions: its admins only. The tenant is
		// still the caller's own — there is no cross-tenant listing.
		if s.roles == nil || !s.roles.Allows(claims.Role, "administration", LevelAdmin) {
			writeError(w, http.StatusForbidden, errors.New("only a workspace admin can see everyone's questions"))
			return
		}
		f.Principal = ""
	default:
		writeError(w, http.StatusBadRequest, errors.New("scope is mine or tenant"))
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > irisquerylog.MaxListLimit {
			writeError(w, http.StatusBadRequest, fmt.Errorf("limit is 1 to %d", irisquerylog.MaxListLimit))
			return
		}
		f.Limit = n
	}
	tenant, _ := principalTenant(claims)
	recs, err := s.nlqQueryLog.List(r.Context(), tenant, f)
	if err != nil {
		logError("iris.querylog", "list failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("recent questions could not be read"))
		return
	}
	// The workspace view shows WHAT was asked about and how it went — intent,
	// outcome, entities, counts, when — never a colleague's own words: the
	// question text and correction notes of someone else's record are
	// withheld (they are that person's typed text, not operational data).
	if scope == "tenant" {
		for i := range recs {
			if recs[i].Principal != claims.Sub {
				withholdColleagueText(&recs[i])
			}
		}
	}
	// The list is a summary: the query itself is read one record at a time
	// (GET /api/ai/query/{id}); compiled_by stays, so a model-written query
	// is disclosed in the list too.
	for i := range recs {
		recs[i].Query = nil
	}
	writeJSON(w, http.StatusOK, map[string]any{"queries": recs, "scope": scope,
		"retention_days": int(irisquerylog.Retention.Hours() / 24), "kinds": irisquerylog.Kinds})
}

// handleAIQueryCorrection serves POST /api/ai/queries/{id}/corrections.
func (s *server) handleAIQueryCorrection(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/ai/queries/")
	id, sub, _ := strings.Cut(rest, "/")
	if !irisquerylog.ValidID(id) || sub != "corrections" {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	claims, ok := s.nlqGate(w, r)
	if !ok {
		return
	}
	if s.nlqQueryLog == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the Iris query log is not available on this deployment"))
		return
	}
	var req struct {
		Kind string          `json:"kind"`
		Note string          `json:"note"`
		AST  json.RawMessage `json:"ast"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // a smuggled tenant or principal is an error, not a silent no-op
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !irisquerylog.ValidKind(req.Kind) {
		writeError(w, http.StatusBadRequest, fmt.Errorf("kind is one of %s", strings.Join(irisquerylog.Kinds, ", ")))
		return
	}
	if len([]rune(req.Note)) > irisquerylog.MaxNoteLen {
		writeError(w, http.StatusBadRequest, fmt.Errorf("note is at most %d characters", irisquerylog.MaxNoteLen))
		return
	}
	// The corrected query is untrusted exactly like a model-written one: it is
	// decoded strictly and validated against what the caller can see NOW.
	checked, vr, err := irisquerylog.CheckCorrectedAST(r.Context(), s.nlqCatalog, s.nlqScopeFor(r, claims), req.AST)
	switch {
	case errors.Is(err, irisquerylog.ErrRejected):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"validation": vr})
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, err)
		return
	}
	tenant, _ := principalTenant(claims)
	rec, err := s.nlqQueryLog.Correct(r.Context(), tenant, claims.Sub, id,
		irisquerylog.Correction{Kind: req.Kind, By: claims.Sub, Note: req.Note, CorrectedAST: checked})
	switch {
	case errors.Is(err, irisquerylog.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	case errors.Is(err, irisquerylog.ErrFull):
		writeError(w, http.StatusConflict, err)
		return
	case errors.Is(err, irisquerylog.ErrInvalid):
		writeError(w, http.StatusBadRequest, err)
		return
	case err != nil:
		logError("iris.querylog", "correction failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the correction could not be saved"))
		return
	}
	s.nlqQueryLogMetrics.Corrected(req.Kind)
	// No note text in the log line — only what kind of wrong it was.
	logInfo("iris.querylog", "correction", map[string]any{"tenant": tenant, "sub": claims.Sub, "kind": req.Kind,
		"with_query": checked != nil, "note_chars": len(req.Note), "corrections": len(rec.Corrections)})
	writeJSON(w, http.StatusCreated, rec)
}

// withholdColleagueText blanks what a colleague TYPED — the question and
// their correction notes — from a record a workspace admin reads. What was
// asked about and how it went (intent, outcome, entities, the query) stays:
// that is operational data, not the person's own words.
func withholdColleagueText(rec *irisquerylog.Record) {
	rec.Question = ""
	for j := range rec.Corrections {
		rec.Corrections[j].Note = ""
	}
	// A rephrase reading carries the whole question and the model's rewording
	// of it (hybrid NLU plan B1): the colleague's words twice over.
	kept := []irisquerylog.Reading{} // a new slice: the store's own copy is never touched
	for _, rd := range rec.Readings {
		if rd.Kind != lex.KindRephrase {
			kept = append(kept, rd)
		}
	}
	rec.Readings = kept
}

// ---- Iris NL: one query, and what it does (tracker 337 N-C5) ----------------
//
// GET /api/ai/query/{id}          one query-log record: the question, the
//      outcome, the VALIDATED query and who wrote it (compiled_by: grammar,
//      model or supplied) — a model-written query carries the disclosure
// GET /api/ai/query/{id}/explain  that query in plain language (metric,
//      entities, filters, window, grouping, …), whether the grammar or the
//      model wrote it (source=model disclosed), and whether it still validates
//      for the caller NOW
//
// §3a: the tenant and principal come from the token, never the request; the
// record is read inside the caller's tenant only (RLS iris_query_log + the
// store's tenant key), so another tenant's id — and an as_tenant walk into
// another org — is the same 404 as an id that never existed. A colleague's
// record is 404 too, except to a workspace admin, who reads it exactly as the
// workspace list shows it: without the colleague's own words.

func (s *server) handleAIQueryRecord(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/ai/query/")
	id, sub, _ := strings.Cut(rest, "/")
	if !irisquerylog.ValidID(id) || (sub != "" && sub != "explain") {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET"))
		return
	}
	if !aiEnabled() {
		writeError(w, http.StatusServiceUnavailable, errIrisOffOnInstall)
		return
	}
	// N-A7: reading a captured query back (and explaining it) is part of
	// ai.nlquery, like the query log it reads.
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok || !s.requireAIEntitlement(w, claims, aientitlement.NLQuery) {
		return
	}
	if s.nlqQueryLog == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the Iris query log is not available on this deployment"))
		return
	}
	if sub == "explain" {
		if s.nlqCatalog == nil {
			writeError(w, http.StatusServiceUnavailable, errors.New("the Iris query catalog is not available on this deployment"))
			return
		}
		// Explaining re-validates the query against the caller's inventory:
		// it shares the per-principal Iris budget.
		if !s.copilotLimiter.AllowN(claims.Tenant+"|"+claims.Sub, envInt("COPILOT_RATE_PER_MIN", 20)) {
			writeError(w, http.StatusTooManyRequests, fmt.Errorf("Iris AI rate limit exceeded — slow down"))
			return
		}
	}
	rec, ok := s.nlqReadRecord(w, r, claims, id)
	if !ok {
		return
	}
	if sub == "" {
		writeJSON(w, http.StatusOK, nlqRecordView{Record: rec, Disclosure: nlqDisclosureFor(rec)})
		return
	}
	writeJSON(w, http.StatusOK, s.nlqExplainRecord(r, claims, rec))
}

// nlqRecordView is one record as GET /api/ai/query/{id} returns it.
type nlqRecordView struct {
	irisquerylog.Record
	Disclosure string `json:"disclosure,omitempty"`
}

// nlqDisclosureFor is the model disclosure for a model-written record, else "".
func nlqDisclosureFor(rec irisquerylog.Record) string {
	if rec.CompiledBy != irisquerylog.CompiledByModel {
		return ""
	}
	for _, rd := range rec.Readings {
		if rd.Kind == lex.KindRephrase {
			return nlqRewriteDisclosure
		}
	}
	return nlqModelDisclosure
}

// nlqReadRecord reads one record for the caller, writing the error response
// itself. The tenant is the caller's own; the principal filter is the
// caller's, unless the caller is a workspace admin (then the colleague's
// typed text is withheld).
func (s *server) nlqReadRecord(w http.ResponseWriter, r *http.Request, claims jwtClaims, id string) (irisquerylog.Record, bool) {
	tenant, _ := principalTenant(claims)
	principal := claims.Sub
	if s.roles != nil && s.roles.Allows(claims.Role, "administration", LevelAdmin) {
		principal = "" // the workspace's records — still this tenant's only
	}
	if strings.TrimSpace(claims.Sub) == "" || strings.TrimSpace(tenant) == "" {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return irisquerylog.Record{}, false
	}
	rec, err := s.nlqQueryLog.Get(r.Context(), tenant, principal, id)
	switch {
	case errors.Is(err, irisquerylog.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return irisquerylog.Record{}, false
	case err != nil:
		logError("iris.querylog", "read failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the question could not be read"))
		return irisquerylog.Record{}, false
	}
	if rec.Principal != claims.Sub {
		withholdColleagueText(&rec)
	}
	return rec, true
}

// nlqExplainRecord explains rec's query for the caller.
func (s *server) nlqExplainRecord(r *http.Request, claims jwtClaims, rec irisquerylog.Record) map[string]any {
	out := map[string]any{"id": rec.ID, "asked_via": rec.Source, "outcome": rec.Outcome, "question": rec.Question,
		"query_type": rec.QueryType, "compiled_by": rec.CompiledBy, "catalog_version": rec.CatalogVersion,
		"catalog_current": rec.CatalogVersion == "" || rec.CatalogVersion == s.nlqCatalog.Version()}
	if rec.CompiledBy == irisquerylog.CompiledByModel {
		out["source"] = modelc.SourceModel // interpreted by the model, not the grammar
		out["disclosure"] = nlqDisclosureFor(rec)
	}
	tenant, _ := principalTenant(claims)
	logInfo("iris.nlquery", "explain", map[string]any{"tenant": tenant, "sub": claims.Sub, "id": rec.ID,
		"own": rec.Principal == claims.Sub, "compiled_by": rec.CompiledBy, "outcome": rec.Outcome})
	if rec.Query == nil {
		out["explanation"] = nil
		out["reason"] = nlqNoQueryReason(rec.Outcome)
		out["validation_codes"] = rec.ValidationCodes
		return out
	}
	scope := s.nlqScopeFor(r, claims)
	// The stored query is re-validated against what the caller can see NOW:
	// an entity they lost access to since is reported, never silently run.
	_, vr := validate.Validate(r.Context(), s.nlqCatalog, scope, rec.Query)
	out["query"] = rec.Query
	out["still_valid"] = vr.Valid
	out["validation"] = vr
	out["explanation"] = explain.Explain(s.nlqCatalog, rec.Query, s.nlqDeviceNamer(r.Context(), scope, rec.Query))
	return out
}

// nlqDeviceNamer names the query's devices from the caller's VISIBLE inventory
// only: a device the caller cannot see (any more) is shown by its id, which
// the record already carries — never by a name looked up past their scope.
func (s *server) nlqDeviceNamer(ctx context.Context, scope *nlqScope, q *nlqast.AST) explain.Namer {
	var ids []string
	for _, ref := range q.Refs {
		if ref.Type == "device" {
			ids = append(ids, strings.TrimPrefix(ref.ID, "device:"))
		}
	}
	if len(ids) == 0 {
		return nil
	}
	devs, err := scope.Devices(ctx, plan.DeviceFilter{IDs: ids})
	if err != nil {
		logError("iris.nlquery", "explain: device names unavailable", errf(err))
		return nil
	}
	names := make(map[string]string, len(devs))
	for _, d := range devs {
		names["device:"+d.ID] = d.Name
	}
	return func(ref nlqast.EntityRef) string { return names[ref.ID] }
}

// nlqNoQueryReason says, for a record without a query, why there is none.
func nlqNoQueryReason(outcome string) string {
	switch outcome {
	case irisquerylog.OutcomeClarify:
		return "Iris needed you to choose between matches, so no query was built."
	case irisquerylog.OutcomeDeclined:
		return "Iris declined this question, so no query was built."
	case irisquerylog.OutcomeUnparsed:
		return "Iris did not understand this question, so no query was built."
	case irisquerylog.OutcomeInvalid:
		return "The query Iris built did not pass its checks, so it was never run. The check codes say why."
	case irisquerylog.OutcomeError:
		return "Iris failed while answering this question, before a query was kept."
	case irisquerylog.OutcomeNotData:
		return "This question was answered by another part of Iris, not by a data query."
	case irisquerylog.OutcomeNotFound:
		return "Iris found nothing you can see by that name, so no query was built."
	}
	return "No query was kept for this question."
}

// ---- the Iris AI decision ledger (tracker 337 N-A6,
// internal/aidecision, migration 0056).
//
// Every accepted POST /api/ai/ask is one DECISION: a Recorder rides the
// request context, and each seam the decision passes through adds its steps —
//
//	QUESTION_RECEIVED       the handler (SHA-256 of the question, the incident
//	                        id the UI named)
//	INVESTIGATION_STARTED   the first troubleshooting method of a chain
//	PLAN_CREATED            a next method chosen (rule / model), or a typed
//	                        query compiled by the data arm (result = its hash)
//	TOOL_SELECTED           a tool the plan named that is not wired here
//	POLICY_EVALUATED        every Policy Engine verdict on a tool (allow / deny)
//	TOOL_EXECUTED           every tool run, with SHA-256 of its arguments and
//	                        of its result
//	EVIDENCE_ADDED          the citations the answer rests on (hash of the ids)
//	RECOMMENDATION_CREATED  the next actions it recommends (hash)
//	ANSWER_RETURNED         the answer: mode, intent, the model that answered
//	                        (provider, model name, tier), hash of the answer,
//	                        the persisted answer id / query-log id
//
// — and the handler appends them in ONE transaction at the end. Hashes only:
// no question text, no tool values, no results, no prose (§8, §15 LLM06).
//
// A ledger write is best-effort for the operator — a failed append never
// costs them the answer — but never silent: it is counted
// (netops_ai_decision_ledger_decisions_total{result="failed"}), logged, and the
// answer then carries NO decision_id, so the UI never points at a record that
// does not exist.
//
// The ask also enters the platform AUDIT TRAIL with its decision id (aiAskAudit),
// beside the request envelope withAudit already writes: the trail says who asked
// and how it ended; the ledger says how the answer was reached.
//
// GET /api/ai/decisions[?decision_id=][&before=RFC3339][&limit=N] — workspace
// admins read their own tenant's ledger; the platform owner reads every
// tenant's. Tenant and scope come from the token only (§3a).

// newAIDecisionStore picks the ledger store: Postgres (append-only, RLS) when
// the platform database is active, otherwise the bounded in-memory store.
func newAIDecisionStore() aidecision.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return aidecision.NewPGStore(ps.DB())
	}
	return aidecision.NewMemStore()
}

// aiDecisionAppendTimeout bounds the one ledger write per decision.
const aiDecisionAppendTimeout = 3 * time.Second

// aiToolVersion is the version of every compiled-in tool: the build itself.
// "unknown" stays visible (build_provenance.go: never invent a revision).
// aiToolVersionFor is a tool's ledgered version: its contract version and the
// build it ran in ("1@v0.9.0+abc123"). Steps that are not tools (next_skill)
// carry the build alone.
func aiToolVersionFor(tool string) string {
	if c, ok := ai.ContractFor(tool); ok {
		return aidecision.Token(strconv.Itoa(c.Version) + "@" + aiToolVersion())
	}
	return aiToolVersion()
}

func aiToolVersion() string {
	sha := buildSHA
	if len(sha) > 12 {
		sha = sha[:12]
	}
	return aidecision.Token(version + "+" + sha)
}

// aiDecisionStart opens the ledger record for one accepted question and
// returns the request carrying it. Without a ledger store it returns r
// unchanged and a nil Recorder (every Recorder method is nil-safe).
func (s *server) aiDecisionStart(r *http.Request, claims jwtClaims, req aiAskRequest) (*http.Request, *aidecision.Recorder) {
	if s.aiDecisions == nil {
		return r, nil
	}
	rec, err := aidecision.NewRecorder(claims.Sub, aidecision.SurfaceAsk)
	if err != nil {
		logError("ai.ledger", "decision id unavailable — this ask is not ledgered", errf(err))
		s.aiDecisionMetrics.Failed()
		return r, nil
	}
	incident := req.Context["correlation_id"]
	if incident == "" {
		incident = req.Context["problem_id"]
	}
	rec.Add(aidecision.Entry{
		EventType:   aidecision.QuestionReceived,
		IncidentRef: incident,
		ArgsSHA256:  aidecision.SHA256Hex([]byte(req.Question)),
	})
	return r.WithContext(aidecision.WithRecorder(r.Context(), rec)), rec
}

// aiLedgerToolEntry hands one audited tool step to the request's Recorder
// (the event mapping is aidecision.Recorder.AddToolStep). The orchestrator's
// ToolAudit hook calls it; rec is nil outside a ledgered request.
func aiLedgerToolEntry(rec *aidecision.Recorder, e ai.ToolAuditEntry) {
	rec.AddToolStep(aidecision.ToolStep{Skill: e.Skill, Tool: e.Tool, Selected: e.Selected, Reason: e.Reason,
		Items: e.Items, ArgsSHA256: e.ArgsSHA256, ResultSHA256: e.ResultSHA256,
		Latency: time.Duration(e.Duration) * time.Millisecond, Truncated: e.Truncated}, aiToolVersionFor(e.Tool))
}

// nlqLedgerTool names the data arm's query execution in the ledger.
const nlqLedgerTool = "nl_query"

// nlqPlanEntry is the data arm's PLAN_CREATED: the question (hashed) became a
// typed query (its hash is the result) — or did not (the outcome says why).
// When the model fallback wrote the query, the model that did is named.
func nlqPlanEntry(ledger *aidecision.Recorder, question string, c nlqCompiled, rec irisquerylog.Record) aidecision.Entry {
	e := aidecision.Entry{EventType: aidecision.PlanCreated, Intent: c.res.Intent, Tool: nlqLedgerTool,
		ArgsSHA256: aidecision.SHA256Hex([]byte(question)), Outcome: rec.Outcome}
	if rec.ASTHash != "" && aidecision.ValidSHA256(rec.ASTHash) {
		e.ResultSHA256 = rec.ASTHash
	}
	if rec.CatalogVersion != "" {
		e.ToolVersion = "catalog:" + rec.CatalogVersion
	}
	if modelc.IsModelSource(c.source) {
		m, _ := ledger.Model()
		e.ModelProvider, e.ModelName, e.ModelTier = m.Provider, m.Name, m.Tier
	}
	return e
}

// nlqLedgerRun is the data arm's TOOL_EXECUTED: the validated query (its hash
// is the arguments) ran, and this is the hash of the result set it returned.
func nlqLedgerRun(ledger *aidecision.Recorder, c nlqCompiled, rs *plan.ResultSet, runErr error) {
	if ledger == nil || c.checked == nil {
		return
	}
	e := aidecision.Entry{EventType: aidecision.ToolExecuted, Intent: c.res.Intent, Tool: nlqLedgerTool,
		ArgsSHA256: c.checked.Hash(), Outcome: "ok"}
	if !aidecision.ValidSHA256(e.ArgsSHA256) {
		e.ArgsSHA256 = ""
	}
	switch {
	case errors.Is(runErr, plan.ErrNotFound):
		e.Outcome = "not_found"
	case runErr != nil:
		e.Outcome = "tool_error"
	case rs != nil:
		e.ItemCount = len(rs.Rows) + len(rs.Series)
		if rs.CatalogVersion != "" {
			e.ToolVersion = "catalog:" + rs.CatalogVersion
		}
		if b, err := json.Marshal(rs); err == nil {
			e.ResultSHA256 = aidecision.SHA256Hex(b)
		}
	}
	ledger.Add(e)
}

// aiDecisionFinish closes the decision: the evidence, recommendation and
// answer entries, then ONE append; on success the answer is stamped with its
// decision id. ans is nil when the orchestrator failed (askErr). It also
// writes the ask into the platform audit trail. Returns the stored decision id
// ("" when nothing was stored).
func (s *server) aiDecisionFinish(r *http.Request, claims jwtClaims, rec *aidecision.Recorder, ans *ai.Answer, askErr error) string {
	stored := ""
	if rec != nil {
		model, _ := rec.Model()
		final := aidecision.Entry{EventType: aidecision.AnswerReturned,
			ModelProvider: model.Provider, ModelName: model.Name, ModelTier: model.Tier}
		if ans != nil {
			aiLedgerAnswerEntries(rec, ans)
			final.Intent, final.Mode = ans.Intent, string(ans.Mode)
			if final.ModelTier == "" {
				// No provider answered: the tier the router chose for this mode
				// (a deterministic mode says so).
				final.ModelTier = string(ai.RouteFor(ans.Mode).Tier)
			}
			if final.ModelProvider == "" {
				final.ModelProvider = ans.Provider
			}
			if ans.Skill != nil {
				final.Skill = ans.Skill.Name
			}
			final.ItemCount = len(ans.Citations)
			final.AnswerID = ans.AnswerID
			final.QueryLogID = aidecision.QueryLogID(ans.Data)
			final.Outcome = "answered"
			if ans.Mode == ai.ModeUnavailable {
				final.Outcome = "unavailable"
			}
			// The hash is of the answer as returned, before the decision id is
			// stamped on it (the id names the record; it cannot be inside it).
			body, err := json.Marshal(ans)
			if err != nil {
				logError("ai.ledger", "answer not hashable", errf(err))
			} else {
				final.ResultSHA256 = aidecision.SHA256Hex(body)
			}
		} else {
			final.Outcome = "error"
		}
		rec.Add(final)
		if s.aiDecisionAppend(r, claims, rec) {
			stored = rec.DecisionID()
			if ans != nil {
				ans.DecisionID = stored
			}
		}
	}
	s.aiAskAudit(r, claims, stored, ans, askErr)
	return stored
}

// aiLedgerAnswerEntries records what the answer rests on and recommends.
func aiLedgerAnswerEntries(rec *aidecision.Recorder, ans *ai.Answer) {
	if ans.Skill != nil {
		// No-op when a gather step already opened the investigation.
		rec.StartInvestigation(ans.Skill.Name, "entry")
	}
	ids := make([]string, 0, len(ans.Citations))
	for _, c := range ans.Citations {
		ids = append(ids, c.ID)
	}
	rec.AddEvidence(ids)
	aiLedgerHypotheses(rec, ans.Hypotheses)
	if len(ans.NextActions) > 0 {
		// The hash covers the steps AND the cards built from them (N-I7),
		// basis included, so the ledger proves what was suggested on what.
		b, err := json.Marshal(struct {
			Steps []string            `json:"steps"`
			Cards []ai.Recommendation `json:"cards,omitempty"`
		}{ans.NextActions, ans.Recommendations})
		if err != nil {
			logError("ai.ledger", "next actions not hashable", errf(err))
			return
		}
		rec.AddRecommendation(b, len(ans.NextActions))
	}
}

// aiDecisionAppend stores the decision. Detached from the request's
// cancellation (an operator who closes the drawer still leaves the record) and
// bounded by aiDecisionAppendTimeout. Reports whether it was stored.
func (s *server) aiDecisionAppend(r *http.Request, claims jwtClaims, rec *aidecision.Recorder) bool {
	tenant, _ := principalTenant(claims)
	s.aiDecisionMetrics.Dropped(rec.Dropped())
	entries := rec.Entries()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), aiDecisionAppendTimeout)
	defer cancel()
	if err := s.aiDecisions.Append(ctx, tenant, entries); err != nil {
		s.aiDecisionMetrics.Failed()
		logError("ai.ledger", "decision append failed", map[string]any{"tenant": tenant, "entries": len(entries), "error": err.Error()})
		return false
	}
	s.aiDecisionMetrics.Appended(len(entries))
	return true
}

// aiAskAudit enters one /api/ai/ask into the platform audit trail: who asked,
// the decision id, how it ended (intent, mode, provider, tier) — never the
// question or any retrieved data.
func (s *server) aiAskAudit(r *http.Request, claims jwtClaims, decisionID string, ans *ai.Answer, askErr error) {
	if s.audit == nil {
		return
	}
	tenant, cross := principalTenant(claims)
	detail := map[string]any{"action": "ai.ask", "decision_id": decisionID}
	status, decision := http.StatusOK, "allow"
	if askErr != nil || ans == nil {
		status, decision = http.StatusBadGateway, "error"
	} else {
		detail["intent"] = aidecision.Token(ans.Intent)
		detail["mode"] = string(ans.Mode)
		detail["provider"] = aidecision.Token(ans.Provider)
		detail["tier"] = string(ai.RouteFor(ans.Mode).Tier)
		if ans.AnswerID != "" {
			detail["answer_id"] = aidecision.Token(ans.AnswerID)
		}
	}
	s.audit.Record(AuditEvent{
		Actor: claims.Sub, Tenant: tenant, Cross: cross, SessionID: claims.Sid,
		Method: r.Method, Path: r.URL.Path, Status: status, Decision: decision,
		Remote: auditClientIP(r), Detail: detail,
	})
}

// aiLedgerHypotheses records the investigation's hypotheses (tracker 337
// N-B3): one HYPOTHESIS_CREATED per hypothesis — its id and final state, the
// method that opened it, the tool that tested it, and the hash of the
// hypothesis exactly as shown — plus HYPOTHESIS_REJECTED for each one its tool
// rejected. Iris never records ROOT_CAUSE_SELECTED: the engine owns the cause.
func aiLedgerHypotheses(rec *aidecision.Recorder, set *irishypo.Set) {
	if rec == nil || set == nil {
		return
	}
	for _, h := range set.Hypotheses {
		skill, tool := "", ""
		if len(h.Transitions) > 0 {
			skill, tool = h.Transitions[0].Skill, h.Transitions[0].Tool
		}
		e := aidecision.Entry{EventType: aidecision.HypothesisCreated, Skill: skill, Tool: tool,
			Outcome: h.ID + ":" + strings.ToLower(string(h.State))}
		if b, err := json.Marshal(h); err == nil {
			e.ResultSHA256 = aidecision.SHA256Hex(b)
		} else {
			logError("ai.ledger", "hypothesis not hashable", errf(err))
		}
		rec.Add(e)
		if h.State == irishypo.Rejected {
			rec.Add(aidecision.Entry{EventType: aidecision.HypothesisRejected, Skill: skill, Tool: tool, Outcome: h.ID})
		}
	}
}

// aiHypothesesHoldTimeout bounds the one hypothesis-store write per answer.
const aiHypothesesHoldTimeout = 2 * time.Second

// aiHypothesesHold names the answer's hypothesis set and holds it in the
// asker's tenant (tracker 337 N-B3). The id is the decision's when the ask is
// ledgered (one id names the investigation everywhere), else a fresh one; the
// tenant is the token's, never anything in the request. A set that cannot be
// held keeps no id — the answer still carries it inline — and the failure is
// logged, never fatal to the answer.
func (s *server) aiHypothesesHold(r *http.Request, claims jwtClaims, rec *aidecision.Recorder, ans *ai.Answer) {
	if ans == nil || ans.Hypotheses == nil {
		return
	}
	ans.Hypotheses.ID = ""
	if s.aiHypotheses == nil {
		return
	}
	id := rec.DecisionID()
	if id == "" {
		fresh, err := aidecision.NewID()
		if err != nil {
			logError("ai.hypotheses", "no id — this investigation's hypotheses are not held", errf(err))
			return
		}
		id = fresh
	}
	set := *ans.Hypotheses
	set.ID = id
	tenant, _ := principalTenant(claims)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), aiHypothesesHoldTimeout)
	defer cancel()
	if err := s.aiHypotheses.Put(ctx, tenant, set); err != nil {
		logError("ai.hypotheses", "hold failed", map[string]any{"tenant": tenant, "error": err.Error()})
		return
	}
	ans.Hypotheses.ID = id
}

// handleAIHypotheses serves GET /api/ai/hypotheses/{id}: one investigation's
// hypotheses, in the caller's own tenant (the platform owner: any tenant).
// Another tenant's id, an expired one and a malformed one are the same 404.
// Gated by ai.investigate — hypotheses exist only where the investigation loop
// runs — and by infrastructure:read, which every read they were built from
// needs.
func (s *server) handleAIHypotheses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET"))
		return
	}
	if !aiEnabled() {
		writeError(w, http.StatusServiceUnavailable, errIrisOffOnInstall)
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok || !s.requireAIEntitlement(w, claims, aientitlement.Investigate) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/ai/hypotheses/")
	if !irishypo.ValidID(id) {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	if s.aiHypotheses == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("investigation hypotheses are not held on this deployment"))
		return
	}
	tenant, cross := principalTenant(claims)
	set, err := s.aiHypotheses.Get(r.Context(), tenant, cross, id)
	switch {
	case errors.Is(err, irishypo.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
	case err != nil:
		logError("ai.hypotheses", "read failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the investigation's hypotheses could not be read"))
	default:
		writeJSON(w, http.StatusOK, set)
	}
}

// aiInvestigationHold names a read-only investigation's trace and holds it in
// the asker's tenant (tracker 337 N-I1) — the decision's id when the ask is
// ledgered (one id names the investigation everywhere: its trace, its
// hypotheses and its ledger record), else a fresh one. The tenant is the
// token's, never anything in the request. A trace that cannot be held keeps
// no id — the answer still carries it inline — and the failure is logged.
func (s *server) aiInvestigationHold(r *http.Request, claims jwtClaims, rec *aidecision.Recorder, ans *ai.Answer) {
	if ans == nil || ans.Investigation == nil {
		return
	}
	ans.Investigation.ID = ""
	if s.aiInvestigations == nil {
		return
	}
	id := rec.DecisionID()
	if id == "" {
		fresh, err := aidecision.NewID()
		if err != nil {
			logError("ai.investigate", "no id — this investigation's trace is not held", errf(err))
			return
		}
		id = fresh
	}
	tr := *ans.Investigation
	tr.ID = id
	tenant, _ := principalTenant(claims)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), aiHypothesesHoldTimeout)
	defer cancel()
	if err := s.aiInvestigations.Put(ctx, tenant, tr); err != nil {
		logError("ai.investigate", "trace hold failed", map[string]any{"tenant": tenant, "error": err.Error()})
		return
	}
	ans.Investigation.ID = id
	logInfo("ai", "investigation", map[string]any{
		"tenant": claims.Tenant, "sub": claims.Sub, "id": id, "status": tr.Status,
		"passes": tr.Used.Passes, "tool_calls": tr.Used.ToolCalls, "tokens": tr.Used.Tokens,
		"duration_ms": tr.Used.DurationMS, "cutoffs": tr.Cutoffs,
	})
}

// handleAIInvestigations serves GET /api/ai/investigations (the caller's recent
// investigations, newest first) and GET /api/ai/investigations/{id} (one
// trace), in the caller's own tenant (the platform owner: any tenant). Another
// tenant's id, an expired one and a malformed one are the same 404. Gated by
// ai.investigate — an investigation exists only where AI investigations run —
// and by infrastructure:read, which every read in a trace needed.
func (s *server) handleAIInvestigations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET"))
		return
	}
	if !aiEnabled() {
		writeError(w, http.StatusServiceUnavailable, errIrisOffOnInstall)
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok || !s.requireAIEntitlement(w, claims, aientitlement.Investigate) {
		return
	}
	if s.aiInvestigations == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("investigation traces are not held on this deployment"))
		return
	}
	tenant, cross := principalTenant(claims)
	rest := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/api/ai/investigations"), "/")
	if rest == "" {
		list, err := s.aiInvestigations.List(r.Context(), tenant, cross, 20)
		if err != nil {
			logError("ai.investigate", "list failed", errf(err))
			writeError(w, http.StatusInternalServerError, errors.New("recent investigations could not be read"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"investigations": list})
		return
	}
	if !irisinvest.ValidID(rest) {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	tr, err := s.aiInvestigations.Get(r.Context(), tenant, cross, rest)
	switch {
	case errors.Is(err, irisinvest.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
	case err != nil:
		logError("ai.investigate", "read failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the investigation could not be read"))
	default:
		writeJSON(w, http.StatusOK, tr)
	}
}

// aiRunbooksForTimeout bounds the linked-runbook lookups of one investigation.
const aiRunbooksForTimeout = 2 * time.Second

// aiRunbooksFor is runbook retrieval for the read-only Investigator (tracker
// 337 N-I1 over N-F2): the names of the caller's tenant's runbooks LINKED to
// the investigation's incident or device. The tenant is the token's; the
// lookup is the tenant-keyed store's own (ListByLink), and the investigator
// only ever looks a name up in the caller's own skill set, so a name can
// never run outside its tenant. nil — no retrieval — for a cross-tenant
// principal or a caller whose skill set holds no runbooks (the same gate as
// aiSkillsFor).
func (s *server) aiRunbooksFor(claims jwtClaims) ai.RunbooksForFunc {
	tenant, cross := principalTenant(claims)
	if s.tenantRunbooks == nil || cross || tenant == "" || !s.aiEntitled(claims, aientitlement.RunbookAuthor) {
		return nil
	}
	return func(ctx context.Context, _ ai.Principal, t ai.InvestigationTarget) []string {
		ctx, cancel := context.WithTimeout(ctx, aiRunbooksForTimeout)
		defer cancel()
		seen := map[string]bool{}
		var out []string
		lookup := func(lt tenantrunbook.LinkType, key string) {
			if strings.TrimSpace(key) == "" {
				return
			}
			docs, err := s.tenantRunbooks.ListByLink(ctx, tenant, lt, key)
			if err != nil {
				logError("ai.investigate", "linked runbooks could not be read — the investigation uses the methods only",
					map[string]any{"tenant": tenant, "link_type": string(lt), "error": err.Error()})
				return
			}
			for _, d := range docs {
				if d.Tenant != "" && d.Tenant != tenant {
					continue // defence in depth: the store is tenant-keyed
				}
				if !seen[d.Name] {
					seen[d.Name] = true
					out = append(out, d.Name)
				}
			}
		}
		lookup(tenantrunbook.LinkIncident, t.CorrelationID)
		if t.DeviceID != "" {
			lookup(tenantrunbook.LinkEntity, "device:"+t.DeviceID)
		}
		if t.DeviceName != "" && t.DeviceName != t.DeviceID {
			lookup(tenantrunbook.LinkEntity, "device:"+t.DeviceName)
		}
		return out
	}
}

// handleAIDecisions serves GET /api/ai/decisions.
func (s *server) handleAIDecisions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET"))
		return
	}
	// A workspace admin (own tenant) or the platform owner (every tenant). The
	// ledger is an audit record: it is readable whether or not Iris is on now.
	claims, ok := s.requirePerm(w, r, "administration", LevelAdmin)
	if !ok {
		return
	}
	if s.aiDecisions == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the AI decision ledger is not available on this deployment"))
		return
	}
	q := r.URL.Query()
	var f aidecision.ListFilter
	if v := strings.TrimSpace(q.Get("decision_id")); v != "" {
		if !aidecision.ValidID(v) {
			writeError(w, http.StatusBadRequest, errors.New("decision_id is a decision id"))
			return
		}
		f.DecisionID = v
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > aidecision.MaxListLimit {
			writeError(w, http.StatusBadRequest, fmt.Errorf("limit is 1 to %d", aidecision.MaxListLimit))
			return
		}
		f.Limit = n
	}
	if v := q.Get("before"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("before is an RFC 3339 time"))
			return
		}
		f.Before = t
	}
	tenant, cross := principalTenant(claims)
	entries, err := s.aiDecisions.List(r.Context(), tenant, cross, f)
	if err != nil {
		logError("ai.ledger", "list failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the AI decision ledger could not be read"))
		return
	}
	scope := "platform"
	if !cross {
		scope = "tenant"
		for i := range entries {
			entries[i].TenantID = "" // the caller's own tenant; never echoed
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"decisions": entries, "scope": scope,
		"event_types": aidecision.EventTypes})
}

// aiReplayExportBudget bounds one capture: it is a bounded set of reads.
const aiReplayExportBudget = 30 * time.Second

// handleAIReplayExport serves GET /api/ai/replay/export/{correlation_id}: one
// correlation the caller may see, as a frozen replay case (tracker 337 N-H2,
// internal/irisreplay). This handler only wires the caller's own tenant-scoped
// reads; nothing is written on the server.
//
// §3a: per-tenant data → administration:read + the tenant filter inside every
// seam. Unknown and another tenant's id are the same 404 with the same body, a
// malformed id never reaches a store, and as_tenant walks nothing for a caller
// who cannot already reach that tenant.
func (s *server) handleAIReplayExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET"))
		return
	}
	claims, ok := s.requirePerm(w, r, "administration", LevelRead)
	if !ok {
		return
	}
	notFound := func() { writeError(w, http.StatusNotFound, errors.New("not found")) }
	id := strings.ToLower(strings.TrimPrefix(r.URL.Path, "/api/ai/replay/export/"))
	if !isUUIDToken(id) {
		notFound()
		return
	}
	tenant, cross := principalTenant(claims)
	if _, deny := s.operatorTelemetryRestriction(claims, tenant, cross); deny {
		notFound()
		return
	}
	// One capture is a few dozen store reads.
	if !s.copilotLimiter.AllowN("replay-export|"+claims.Tenant+"|"+claims.Sub, envInt("IRIS_REPLAY_EXPORT_RATE_PER_MIN", 30)) {
		writeError(w, http.StatusTooManyRequests, errors.New("too many replay exports; try again in a minute"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), aiReplayExportBudget)
	defer cancel()
	r = r.WithContext(ctx)
	orch := s.newOrchestrator(r, claims)
	ds := aiDataSource{srv: s, ctx: ctx, scope: s.chTenantScope(r), claims: claims}
	body, err := irisreplay.Export(ctx, irisreplay.CaptureSeams{
		Principal: s.aiPrincipal(claims),
		DS:        ds,
		Deps:      orch.Troubleshoot,
		Toolbox:   orch.Toolbox(),
		Snapshot:  ds.replaySnapshot,
		Decision: func(ctx context.Context, owner, incident string) ([]aidecision.Entry, error) {
			if s.aiDecisions == nil {
				return nil, nil
			}
			return irisreplay.FindDecision(ctx, cross, owner, incident, func(ctx context.Context, f aidecision.ListFilter) ([]aidecision.Entry, error) {
				return s.aiDecisions.List(ctx, tenant, cross, f)
			})
		},
		ContextFacts: func(ctx context.Context) (string, []string) {
			block := s.orgContextBlock(ctx, claims)
			if block == "" {
				return "", nil
			}
			return aidecision.SHA256Hex([]byte(block)), []string{block}
		},
	}, id)
	switch {
	case errors.Is(err, ai.ErrNotFound):
		notFound()
		return
	case errors.Is(err, ai.ErrForbidden):
		writeError(w, http.StatusForbidden, errors.New("infrastructure read permission required"))
		return
	case err != nil:
		logError("ai.replay", "export failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("the case could not be captured"))
		return
	}
	if s.audit != nil {
		s.audit.Record(AuditEvent{
			Actor: claims.Sub, Tenant: tenant, Cross: cross, SessionID: claims.Sid,
			Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow",
			Remote: auditClientIP(r), Detail: map[string]any{"action": "ai.replay.export"},
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	// JSON encoded by irisreplay.RedactedJSON and served as application/json, no-sniff.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(body); err != nil { // #nosec G705 -- a JSON document with a JSON content type, not HTML
		logError("ai.replay", "export write failed", errf(err))
	}
}

// ── Network context (tracker 337 N-F1, internal/orgcontext) ────────────────
//
// §3a: per-tenant DATA → requirePerm(administration) + tenant filter; the
// tenant comes from the principal (Authorize), never the body. Writing and
// approving need a PERSON; approval needs a DIFFERENT person than the author.
// Only APPROVED facts reach a prompt, only for a concrete tenant, and only
// while that tenant holds ai.context.author (default-closed).

// newOrgContextStore: Postgres (RLS, durable history) or nothing — approved
// context must never silently vanish on a restart, so a file-backend
// deployment answers 503 rather than keep it in memory.
func newOrgContextStore() orgcontext.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return orgcontext.NewPGStore(ps.DB())
	}
	return nil
}

func (s *server) handleAIContext(w http.ResponseWriter, r *http.Request) {
	if s.orgContext == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("network context needs the Postgres platform store on this deployment"))
		return
	}
	s.orgContextAPI().Handler(w, r)
}

func (s *server) orgContextAPI() orgcontext.Deps {
	return orgcontext.Deps{
		Store: s.orgContext,
		Authorize: func(w http.ResponseWriter, r *http.Request, level orgcontext.Level) (orgcontext.Caller, bool) {
			perm := LevelRead
			switch level {
			case orgcontext.LevelAuthor:
				perm = LevelWrite
			case orgcontext.LevelManage:
				perm = LevelAdmin
			}
			claims, ok := s.requirePerm(w, r, "administration", perm)
			if !ok || !s.requireAIEntitlement(w, claims, aientitlement.ContextAuthor) {
				return orgcontext.Caller{}, false
			}
			tenant, cross := principalTenant(claims)
			return orgcontext.Caller{Tenant: tenant, Cross: cross, Sub: claims.Sub, Person: !strings.HasPrefix(claims.Sub, "apikey:")}, true
		},
		SiteVisible: func(ctx context.Context, r *http.Request, site string) (bool, error) {
			claims, _ := userFrom(r.Context()) // Authorize already required a principal
			return s.nlqScopeFor(r, claims).Visible(ctx, nlqast.EntityRef{Type: "site", ID: "site:" + site})
		},
		ToolNames: ai.ToolNames,
		Preview: func(ctx context.Context, tenant string) (string, int, int, error) {
			return s.orgContextRender(ctx, tenant)
		},
		Audit: func(r *http.Request, c orgcontext.Caller, decision string, detail map[string]any) {
			s.audit.Record(AuditEvent{
				Time: time.Now().UTC(), Actor: c.Sub, Tenant: c.Tenant, Cross: c.Cross,
				Method: r.Method, Path: r.URL.Path, Status: 200, Decision: decision, Detail: detail,
			})
		},
		// N-H4: what Iris reads changed — drop the tenant's cached block.
		Changed:    s.irisContextCache.InvalidateTenant,
		WriteJSON:  writeJSON,
		WriteError: writeError,
		Log:        func(msg string, err error) { logError("iris.context", msg, errf(err)) },
	}
}

// ── Tenant runbooks/MOPs (tracker 337 N-F2, internal/tenantrunbook) ───────
//
// §3a: per-tenant DATA → requirePerm(administration) + tenant filter, the
// tenant from the principal (Authorize), never the body; a Global view must
// choose a workspace. Writing and approving need a PERSON, approving needs a
// DIFFERENT person (orgcontext.Apply, the same two-person rule as N-F1).
// Default-closed: without ai.runbook.author the routes refuse and no runbook
// reaches Iris.
//
// What reaches Iris (aiSkillsFor): only APPROVED, INVESTIGATIVE runbooks whose
// cases passed under the platform as it is NOW, joined to the compiled methods
// in a new per-tenant set (ai.SkillSet.Overlay — one tenant per set, and a
// compiled method can never hand off to customer text). A runbook's text never
// enters the model-first planner's prompt (ai.plannerOffers): it is selected by
// its own when_to_use phrases, and the model may only follow its authored next
// steps (§15).

// newTenantRunbookStore: Postgres (RLS, durable history) or nothing, for the
// same reason as the Network context store. The harness is the real case gate
// over the compiled methods.
func (s *server) newTenantRunbookStore() tenantrunbook.Store {
	ps, ok := platformdb.ActivePG()
	if !ok {
		return nil
	}
	gate, err := tenantrunbook.NewCaseGate(s.runbookFingerprint, ai.ToolNames)
	if err != nil {
		logError("iris.runbooks", "the runbook case gate could not be built — tenant runbooks are DISABLED for this process", errf(err))
		return nil
	}
	return tenantrunbook.NewPGStore(ps.DB(), tenantrunbook.Config{Harness: gate, ToolNames: ai.ToolNames, Metrics: s.tenantRunbookMetrics})
}

// runbookFingerprint is what a runbook's case results depend on now: the
// prompts, the tools and their contracts, the compiled methods and the
// platform's models. A change moves it, and every runbook proven under the old
// value stops running until a re-check passes.
func (s *server) runbookFingerprint() string {
	var models ai.TierModels
	if s.copilotCfg != nil {
		models = s.copilotCfg.Get().Models()
	}
	return ai.HarnessFingerprint(models)
}

func (s *server) handleAIRunbooks(w http.ResponseWriter, r *http.Request) {
	if s.tenantRunbooks == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("tenant runbooks need the Postgres platform store on this deployment"))
		return
	}
	s.tenantRunbookAPI(r).Handler(w, r)
}

func (s *server) tenantRunbookAPI(r *http.Request) tenantrunbook.Deps {
	return tenantrunbook.Deps{
		Store: s.tenantRunbooks,
		Authorize: func(w http.ResponseWriter, r *http.Request, level orgcontext.Level) (orgcontext.Caller, bool) {
			perm := LevelRead
			switch level {
			case orgcontext.LevelAuthor:
				perm = LevelWrite
			case orgcontext.LevelManage:
				perm = LevelAdmin
			}
			claims, ok := s.requirePerm(w, r, "administration", perm)
			if !ok || !s.requireAIEntitlement(w, claims, aientitlement.RunbookAuthor) {
				return orgcontext.Caller{}, false
			}
			tenant, cross := principalTenant(claims)
			return orgcontext.Caller{Tenant: tenant, Cross: cross, Sub: claims.Sub, Person: !strings.HasPrefix(claims.Sub, "apikey:")}, true
		},
		LinkTargetExists: func(ctx context.Context, _ orgcontext.Caller, t tenantrunbook.LinkType, key string) (bool, error) {
			return s.runbookLinkTargetExists(ctx, r, t, key)
		},
		Audit: func(r *http.Request, c orgcontext.Caller, decision string, detail map[string]any) {
			s.audit.Record(AuditEvent{
				Time: time.Now().UTC(), Actor: c.Sub, Tenant: c.Tenant, Cross: c.Cross,
				Method: r.Method, Path: r.URL.Path, Status: 200, Decision: decision, Detail: detail,
			})
		},
		// What Iris may run changed: drop the tenant's cached set.
		Changed:            s.tenantRunbookSets.Invalidate,
		CurrentFingerprint: s.runbookFingerprint,
		WriteJSON:          writeJSON,
		WriteError:         writeError,
		Log:                func(msg string, err error) { logError("iris.runbooks", msg, errf(err)) },
	}
}

// runbookLinkEntityTypes are the entity kinds a runbook may be linked to.
var runbookLinkEntityTypes = map[string]bool{"device": true, "interface": true, "site": true, "circuit": true, "application": true}

// runbookLinkTargetExists reports whether the CALLER'S workspace has what a link
// points at. Entities and incidents go through the same tenant-scoped resolver
// as every NL query (a foreign one is simply absent); a signature is a
// hypothesis id from the platform catalogue and an alert a platform rule name —
// neither is tenant data. Entity keys are "<type>:<id>", e.g. "device:edge-1".
func (s *server) runbookLinkTargetExists(ctx context.Context, r *http.Request, t tenantrunbook.LinkType, key string) (bool, error) {
	claims, ok := userFrom(r.Context())
	if !ok {
		return false, nil
	}
	switch t {
	case tenantrunbook.LinkEntity:
		typ, _, found := strings.Cut(key, ":")
		if !found || !runbookLinkEntityTypes[typ] {
			return false, nil
		}
		return s.nlqScopeFor(r, claims).Visible(ctx, nlqast.EntityRef{Type: typ, ID: key})
	case tenantrunbook.LinkIncident:
		// The incident record, read the way the incident API reads it: the
		// caller's own tenant only (a foreign id is simply not found).
		if s.incidents == nil {
			return false, nil
		}
		tenant, cross := principalTenant(claims)
		_, _, found, err := s.incidents.Get(ctx, tenant, cross, key)
		return found, err
	case tenantrunbook.LinkSignature:
		for _, d := range irishypo.Catalogue() {
			if d.ID == key {
				return true, nil
			}
		}
		return false, nil
	case tenantrunbook.LinkAlert:
		if s.alerts == nil {
			return false, nil
		}
		for _, rule := range s.alerts.Rules() {
			if rule.Name == key {
				return true, nil
			}
		}
		return false, nil
	}
	return false, nil
}

// aiSkillsFor is the troubleshooting-method set for one Iris request: the
// compiled methods, plus — for a concrete tenant holding ai.runbook.author —
// that tenant's approved runbooks whose cases passed under the current
// fingerprint. Any failure answers the compiled set and is logged and counted
// (never silent): a customer's runbook can only add to Iris, never take the
// compiled methods away.
func (s *server) aiSkillsFor(ctx context.Context, claims jwtClaims) *ai.SkillSet {
	tenant, cross := principalTenant(claims)
	if aiSkills == nil || s.tenantRunbooks == nil || cross || tenant == "" || !s.aiEntitled(claims, aientitlement.RunbookAuthor) {
		return aiSkills
	}
	fp := s.runbookFingerprint()
	now := time.Now()
	if set, ok := s.tenantRunbookSets.Get(tenant, fp, now); ok {
		return set
	}
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := s.tenantRunbooks.List(rctx, tenant)
	if err != nil {
		logError("iris.runbooks", "the tenant's runbooks could not be read — this answer uses the compiled methods only", map[string]any{"tenant": tenant, "error": err.Error()})
		return aiSkills
	}
	skills, skipped := tenantrunbook.ActiveSkills(tenant, rows, fp, ai.ToolNames())
	var stale []string
	for _, sk := range skipped {
		if sk.Reason == "stale_cases" {
			stale = append(stale, sk.ID)
			continue
		}
		logError("iris.runbooks", "an approved runbook no longer parses and was left out", map[string]any{"tenant": tenant, "runbook_id": sk.ID, "reason": sk.Reason})
	}
	if len(stale) > 0 {
		s.tenantRunbookRecheck.start(tenant, fp, stale, s.tenantRunbooks, s.tenantRunbookSets)
	}
	set := aiSkills
	if len(skills) > 0 {
		joined, err := aiSkills.Overlay(skills)
		if err != nil {
			logError("iris.runbooks", "the tenant's runbooks could not join the compiled methods — this answer uses the compiled methods only", map[string]any{"tenant": tenant, "error": err.Error()})
			return aiSkills
		}
		set = joined
	}
	s.tenantRunbookSets.Put(tenant, fp, set, now)
	return set
}

// runbookRecheck re-runs, in the background, the cases of approved runbooks
// whose proof predates a platform change — once per (tenant, fingerprint), at
// most one tenant at a time per process, bounded by the case gate's own slots
// and timeout. A pass restores the runbook; a failure is recorded for its page.
type runbookRecheck struct {
	mu      sync.Mutex
	started map[string]bool // tenant + "\x00" + fingerprint
}

// runbookRecheckActor is the re-check author recorded for the lazy re-check.
const runbookRecheckActor = "system:runbook-recheck"

func (rc *runbookRecheck) start(tenant, fp string, ids []string, store tenantrunbook.Store, sets *tenantrunbook.OverlayCache) {
	if rc == nil || store == nil {
		return
	}
	key := tenant + "\x00" + fp
	rc.mu.Lock()
	if rc.started == nil {
		rc.started = map[string]bool{}
	}
	if rc.started[key] {
		rc.mu.Unlock()
		return
	}
	rc.started[key] = true
	rc.mu.Unlock()
	safeGo("iris.runbook-recheck", func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(ids)+1)*(tenantrunbook.HarnessTimeout+5*time.Second))
		defer cancel()
		passed, failed := 0, 0
		for _, id := range ids {
			res, err := store.Reprove(ctx, tenant, id, runbookRecheckActor)
			switch {
			case err != nil:
				failed++
				logError("iris.runbooks", "an approved runbook could not be re-checked after a platform change", map[string]any{"tenant": tenant, "runbook_id": id, "error": err.Error()})
			case res.Passed:
				passed++
			default:
				failed++
				logInfo("iris.runbooks", "an approved runbook failed its cases after a platform change and stays out of Iris until its author fixes it", map[string]any{"tenant": tenant, "runbook_id": id, "problems": len(res.Problems)})
			}
		}
		sets.Invalidate(tenant)
		logInfo("iris.runbooks", "re-checked approved runbooks after a platform change", map[string]any{"tenant": tenant, "passed": passed, "failed": failed})
	})
}

// orgContextRender reads the tenant's active facts, re-validates every one
// (a row that no longer passes is skipped and counted), and renders the block.
func (s *server) orgContextRender(ctx context.Context, tenant string) (string, int, int, error) {
	out, err := s.orgContextFacts(ctx, tenant)
	if err != nil {
		return "", 0, 0, err
	}
	block, omitted := ai.OrgContextBlock(out, ai.OrgContextMaxChars, ai.Redact)
	return block, len(out), omitted, nil
}

// orgContextFacts reads the tenant's active facts and keeps the ones that
// still pass validation (a row that no longer passes is skipped and counted),
// in the store's render order.
func (s *server) orgContextFacts(ctx context.Context, tenant string) ([]ai.ContextFact, error) {
	facts, err := s.orgContext.ActiveFacts(ctx, tenant)
	if err != nil {
		return nil, err
	}
	tools := ai.ToolNames()
	out := make([]ai.ContextFact, 0, len(facts))
	for _, f := range facts {
		if !orgcontext.Usable(f, tools) {
			s.orgContextMetrics.Skipped()
			logError("iris.context", "a stored fact no longer passes validation and was left out", map[string]any{"doc_id": f.DocID, "version": f.Version})
			continue
		}
		out = append(out, ai.ContextFact{Kind: orgcontext.Label(f.Kind), Scope: f.Scope, Key: f.Key, Body: f.Body})
	}
	return out, nil
}

// orgContextBlock is the block for one Iris request, or "" — for a Global
// view, a tenant without ai.context.author, a deployment without the store,
// or a failed read (the answer then runs without context; the failure is
// logged and counted, never silent). A rendered block is ledgered as hashes.
func (s *server) orgContextBlock(ctx context.Context, claims jwtClaims) string {
	return s.orgContextBlockFor(ctx, claims, "")
}

// orgContextBlockFor is orgContextBlock for one question (N-F3, the
// environment layer). The block is the cached one whenever every fact fits;
// only when the workspace holds more approved facts than the block carries
// are the facts that share the question's terms rendered first, so what is
// left out is what is least related to this question. Ledgered the same way.
func (s *server) orgContextBlockFor(ctx context.Context, claims jwtClaims, question string) string {
	tenant, cross := principalTenant(claims)
	if s.orgContext == nil || cross || tenant == "" || !s.aiEntitled(claims, aientitlement.ContextAuthor) {
		return ""
	}
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// N-H4: the rendered block is cached per tenant; an approve, rollback or
	// retire invalidates it (orgContextAPI Changed).
	got, err := s.irisContextCache.Get(iriscache.Key{Tenant: tenant}, func() (orgContextRendered, error) {
		list, err := s.orgContextFacts(rctx, tenant)
		if err != nil {
			return orgContextRendered{}, err
		}
		block, omitted := ai.OrgContextBlock(list, ai.OrgContextMaxChars, ai.Redact)
		return orgContextRendered{block: block, facts: len(list), list: list, omitted: omitted}, nil
	})
	block, n := got.block, got.facts
	if err == nil && got.omitted > 0 && strings.TrimSpace(question) != "" {
		if ranked, relevant := ai.RankContextFacts(got.list, question); relevant > 0 {
			block, _ = ai.OrgContextBlock(ranked, ai.OrgContextMaxChars, ai.Redact)
		}
	}
	if err != nil {
		s.orgContextMetrics.Failed()
		logError("iris.context", "network context could not be read; answering without it", errf(err))
		return ""
	}
	if block == "" {
		s.orgContextMetrics.Empty()
		return ""
	}
	s.orgContextMetrics.Rendered()
	aidecision.FromContext(ctx).AddContext(ai.ContextBlockSHA256(block), n)
	return block
}

// ── Source authority (tracker 337 N-F6, internal/srcauthority) ─────────────
//
// Which source Iris believes when several report the same device. §3a: the
// order is per-tenant DATA → requirePerm(administration) + the principal's own
// tenant (never a body field); it is AI CONFIGURATION, so it is admin-plane —
// not gated by a usage entitlement (an admin must be able to set it while AI
// is off, like /api/ai/tenant-config).

// newSrcAuthorityStore: Postgres (RLS) or nothing — a file-backend deployment
// keeps the platform default and refuses changes rather than hold a tenant's
// order in memory that a restart would silently forget.
func newSrcAuthorityStore() srcauthority.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return srcauthority.NewPGStore(ps.DB())
	}
	return nil
}

func (s *server) handleAISourceAuthority(w http.ResponseWriter, r *http.Request) {
	s.srcAuthorityAPI().Handler(w, r)
}

func (s *server) srcAuthorityAPI() srcauthority.Deps {
	return srcauthority.Deps{
		Store: s.srcAuthority,
		Authorize: func(w http.ResponseWriter, r *http.Request, level srcauthority.Level) (srcauthority.Caller, bool) {
			perm := LevelRead
			if level == srcauthority.LevelChange {
				perm = LevelAdmin
			}
			claims, ok := s.requirePerm(w, r, "administration", perm)
			if !ok {
				return srcauthority.Caller{}, false
			}
			// An API key may read the order, never change it: same rule as the
			// network context, because the order decides what Iris tells people.
			if level == srcauthority.LevelChange && strings.HasPrefix(claims.Sub, "apikey:") {
				writeError(w, http.StatusForbidden, errors.New("changing the source order needs a signed-in person, not an API key"))
				return srcauthority.Caller{}, false
			}
			tenant, cross := principalTenant(claims)
			return srcauthority.Caller{Tenant: tenant, Cross: cross, Sub: claims.Sub}, true
		},
		Audit: func(r *http.Request, c srcauthority.Caller, detail map[string]any) {
			s.audit.Record(AuditEvent{
				Time: time.Now().UTC(), Actor: c.Sub, Tenant: c.Tenant, Cross: c.Cross,
				Method: r.Method, Path: r.URL.Path, Status: 200, Decision: "allow", Detail: detail,
			})
		},
		WriteJSON:  writeJSON,
		WriteError: writeError,
		Log:        func(msg string, err error) { logError("iris.source_authority", msg, errf(err)) },
	}
}

// deviceFacts is one device's descriptive facts as Iris states them: each
// fact's winning source under the applicable order, and the disagreements.
type deviceFacts struct {
	Resolutions []srcauthority.Resolution
	Order       []srcauthority.Class
	Customized  bool
	// PolicyFailed: the workspace's order could not be read (or no longer
	// validated) and the platform default was used — said in the answer.
	PolicyFailed bool
}

// srcAuthorityTenant is whose order applies when principal (tenant, cross)
// asks about dev. A tenant principal always uses its OWN order — it can only
// see its own and platform devices — so a store read never leaves the
// caller's tenant. A cross-tenant principal uses the device owner's order
// (platform devices: the Provider workspace's).
func srcAuthorityTenant(dev models.Device, tenant string, cross bool) string {
	if !cross {
		return tenant
	}
	if t := deviceTenant(dev); t != "" {
		return t
	}
	return TenantGlobal
}

// deviceFactsFor resolves dev's facts from every per-source record merged
// into it. Each record is re-checked against the caller (zero trust: the
// union-find is tenant-partitioned, but a record the caller may not see must
// never contribute a value to its answer).
func (s *server) deviceFactsFor(ctx context.Context, dev models.Device, tenant string, cross bool) deviceFacts {
	return s.newDeviceFactsResolver(ctx, tenant, cross, true).facts(dev)
}

// deviceFactsResolver is the ONE place a device's descriptive facts are
// resolved — for Iris (deviceFactsFor) and for every inventory read
// (stampDeviceReadFields, tracker 389), so the device page and Iris cannot
// disagree. It reads each owning tenant's source order once per request.
type deviceFactsResolver struct {
	s       *server
	ctx     context.Context
	tenant  string
	cross   bool
	observe bool // count resolutions in the Iris metrics (Iris answers only)
	orders  map[string]deviceFacts
}

func (s *server) newDeviceFactsResolver(ctx context.Context, tenant string, cross bool, observe bool) *deviceFactsResolver {
	return &deviceFactsResolver{s: s, ctx: ctx, tenant: tenant, cross: cross, observe: observe, orders: map[string]deviceFacts{}}
}

// order is the applicable source order for the workspace that owns a device,
// read once per request (a failed read is the platform default, said once).
func (r *deviceFactsResolver) order(owner string) deviceFacts {
	if o, ok := r.orders[owner]; ok {
		return o
	}
	rctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	defer cancel()
	order, customized, err := srcauthority.Effective(rctx, r.s.srcAuthority, owner)
	out := deviceFacts{Order: order, Customized: customized}
	if err != nil {
		out.PolicyFailed = true
		r.s.srcAuthorityMetrics.PolicyError()
		logError("iris.source_authority", "the workspace's source order could not be read; using the platform default", errf(err))
	}
	r.orders[owner] = out
	return out
}

// facts resolves dev from every per-source record merged into it. Each record
// is re-checked against the caller (zero trust: the union-find is tenant-
// partitioned, but a record the caller may not see must never contribute a
// value to its answer).
func (r *deviceFactsResolver) facts(dev models.Device) deviceFacts {
	var records []models.Device
	if r.s.discovery != nil {
		for _, rec := range r.s.discovery.Constituents(dev.ID) {
			if canSeeDevice(rec, r.tenant, r.cross) {
				records = append(records, rec)
			}
		}
	}
	if len(records) == 0 {
		records = []models.Device{dev} // a device served without a raw record: its own row is its one source
	}
	out := r.order(srcAuthorityTenant(dev, r.tenant, r.cross))
	out.Resolutions = srcauthority.ResolveDevice(out.Order, records)
	if r.observe {
		for _, res := range out.Resolutions {
			r.s.srcAuthorityMetrics.Observe(res)
		}
	}
	return out
}

// irisDataTimer times one data-class Iris request (tracker 337 N-H4): the NL
// query routes and conversation follow-ups. A 2xx is answered, a 4xx refused,
// anything else an error; only answered requests are timed.
func (s *server) irisDataTimer(w http.ResponseWriter) (http.ResponseWriter, func()) {
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	start := time.Now()
	return rec, func() {
		outcome := "error"
		switch {
		case rec.status < 400:
			outcome = "answered"
		case rec.status < 500:
			outcome = "refused"
		}
		s.aiScore.ObserveRequest(string(ai.ClassData), outcome, time.Since(start).Seconds())
	}
}

// ── Iris per-tenant caches (tracker 337 N-H4, internal/iriscache) ─────────

// orgContextRendered is one tenant's rendered Network context block.
type orgContextRendered struct {
	block string
	facts int
	// list and omitted let a question-aware request re-order the facts when
	// they overflow the block (N-F3); list is shared and read-only.
	list    []ai.ContextFact
	omitted int
}

// Cache bounds: invalidation on write is what keeps them correct; the TTL only
// bounds staleness against a write this process did not see.
const (
	irisAliasCacheTTL   = 60 * time.Second
	irisContextCacheTTL = 60 * time.Second
	irisCacheMaxEntries = 4096
)

func newIrisAliasCache() *iriscache.Cache[[]entityalias.Alias] {
	return iriscache.New("aliases", irisAliasCacheTTL, irisCacheMaxEntries, func(v []entityalias.Alias) []entityalias.Alias {
		return append([]entityalias.Alias(nil), v...)
	})
}

func newIrisContextCache() *iriscache.Cache[orgContextRendered] {
	return iriscache.New[orgContextRendered]("network_context", irisContextCacheTTL, irisCacheMaxEntries, nil)
}

// nlqAliasList is the caller's aliases through the per-tenant cache, keyed by
// exactly what principalTenant returned (the uncached read's inputs).
func (s *server) nlqAliasList(tenant string, cross bool) []entityalias.Alias {
	if s.nlqAliases == nil {
		return nil
	}
	if s.nlqAliases.OnWrite == nil {
		// No invalidation wired to this store: caching it could serve a stale
		// alias after a write, so read it directly (default-closed).
		return s.nlqAliases.List(tenant, cross)
	}
	v, err := s.irisAliasCache.Get(iriscache.Key{Tenant: tenant, Cross: cross}, func() ([]entityalias.Alias, error) {
		return s.nlqAliases.List(tenant, cross), nil
	})
	if err != nil {
		return s.nlqAliases.List(tenant, cross) // cannot happen: List has no error
	}
	return v
}

// irisAliasesChanged is the alias store's OnWrite: a tenant write drops that
// tenant (and every cross view); a cross-tenant delete drops everything.
func (s *server) irisAliasesChanged(tenant string, cross bool) {
	if cross {
		s.irisAliasCache.InvalidateAll()
		return
	}
	s.irisAliasCache.InvalidateTenant(tenant)
}

// ---- Iris miss triage (model-first decision point 5, owner 2026-11-13) ------
//
// Every non-data answer that left the operator with nothing is stored in the
// caller's own query log (source "ask", outcome "miss") with WHY it missed
// (internal/iristriage); the data arm already records its own outcomes. The
// admin-only triage view folds both into miss classes, so the fix for a family
// of questions is a tool, data or a route — never a phrase regex.

// irisTriageListLimit is how many of a tenant's newest query-log records the
// triage view folds (the store's own list cap).
const irisTriageListLimit = irisquerylog.MaxListLimit

// irisRecordMiss stores one classified miss of a non-data arm. Best-effort: a
// store failure is logged and never fails the answer that was already built.
func (s *server) irisRecordMiss(r *http.Request, claims jwtClaims, question string, ans ai.Answer, modelFirst bool) {
	if s.nlqQueryLog == nil || ans.Mode == ai.ModeDataQuery {
		return
	}
	class, miss := iristriage.Classify(ai.TriageSignals(ans, modelFirst))
	if !miss {
		return
	}
	tenant, _ := principalTenant(claims)
	if strings.TrimSpace(tenant) == "" || strings.TrimSpace(claims.Sub) == "" {
		return
	}
	rec := irisquerylog.Record{Source: irisquerylog.SourceAsk, Outcome: irisquerylog.OutcomeMiss, MissClass: class,
		Principal: claims.Sub, Question: question, Intent: ans.Intent}
	if _, err := s.nlqQueryLog.Record(r.Context(), tenant, rec); err != nil {
		logWarn("iris.triage", "miss not recorded", map[string]any{"class": class, "error": err.Error()})
	}
}

// irisTriageItems folds one tenant's newest records into triage items. A
// colleague's typed text is withheld exactly as the query-log read path
// withholds it (withholdColleagueText): counts are the workspace's, example
// text only the caller's own.
//
// pooled (N-H3) names the colleagues of THIS tenant who opted in to sharing
// their questions with the workspace's eval set (internal/evalconsent). Their
// questions join the CANDIDATES export, marked pooled and never named; their
// notes and the triage view's example text stay withheld. A cross-tenant
// caller never gets pooled text (counts only), and pooled is always read for
// the record's own tenant, so a question never crosses a workspace.
func (s *server) irisTriageItems(r *http.Request, claims jwtClaims, tenant string, cross bool, pooled map[string]bool) ([]iristriage.Item, []iristriage.Candidate, error) {
	recs, err := s.nlqQueryLog.List(r.Context(), tenant, irisquerylog.ListFilter{Limit: irisTriageListLimit})
	if err != nil {
		return nil, nil, err
	}
	var items []iristriage.Item
	var cands []iristriage.Candidate
	for _, rec := range recs {
		own := rec.Principal == claims.Sub && !cross
		shared := !cross && !own && rec.Principal != "" && pooled[rec.Principal]
		sharedQuestion := rec.Question // read before withholding; used only when shared
		if !own {
			withholdColleagueText(&rec)
		}
		var kinds []string
		for _, c := range rec.Corrections {
			kinds = append(kinds, c.Kind)
			switch {
			case own:
				cands = append(cands, iristriage.Candidate{Question: rec.Question, Source: "correction", Kind: c.Kind,
					Note: c.Note, Corrected: c.CorrectedHash, Route: rec.Intent})
			case shared && sharedQuestion != "":
				cands = append(cands, iristriage.Candidate{Question: sharedQuestion, Source: "correction", Kind: c.Kind,
					Corrected: c.CorrectedHash, Route: rec.Intent, Pooled: true})
			}
		}
		class := rec.MissClass
		if rec.Outcome != irisquerylog.OutcomeMiss {
			var miss bool
			class, miss = iristriage.Classify(iristriage.Signals{DataOutcome: rec.Outcome, DataAnswered: rec.Outcome == irisquerylog.OutcomeAnswered,
				DataRows: rec.Rows + rec.Series, Corrections: kinds})
			if !miss {
				continue
			}
		}
		items = append(items, iristriage.Item{Class: class, Question: rec.Question, Route: rec.Intent, Tenant: tenant})
		switch {
		case own && rec.Question != "":
			cands = append(cands, iristriage.Candidate{Question: rec.Question, Class: class, Route: rec.Intent, Source: "miss"})
		case shared && sharedQuestion != "":
			cands = append(cands, iristriage.Candidate{Question: sharedQuestion, Class: class, Route: rec.Intent, Source: "miss", Pooled: true})
		}
	}
	return items, cands, nil
}

// handleAIIrisTriage serves GET /api/ai/triage (the per-class miss summary)
// and GET /api/ai/triage/candidates (review-gated eval candidates — the
// operator's own misses and corrections, never committed automatically).
//
// §3a: a workspace admin (administration:admin) reads their own tenant only;
// a cross-tenant principal reads every tenant, with each example's tenant
// named. as_tenant widens nothing (principalTenant decides). Another
// operator's typed text is withheld from both.
func (s *server) handleAIIrisTriage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET"))
		return
	}
	claims, ok := s.requirePerm(w, r, "administration", LevelAdmin)
	if !ok {
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/api/ai/triage")
	if sub != "" && sub != "/" && sub != "/candidates" {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	if s.nlqQueryLog == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the Iris question log is not available on this deployment"))
		return
	}
	tenant, cross := principalTenant(claims)
	tenants := []string{tenant}
	if cross && s.tenants != nil {
		tenants = tenants[:0]
		for _, t := range s.tenants.List() {
			tenants = append(tenants, t.ID)
		}
	}
	var items []iristriage.Item
	var cands []iristriage.Candidate
	for _, tn := range tenants {
		if strings.TrimSpace(tn) == "" {
			continue
		}
		var pooled map[string]bool
		if !cross && sub == "/candidates" {
			p, perr := s.irisEvalConsenting(r.Context(), tn)
			if perr != nil {
				// Fail closed: without a readable consent, nobody's questions are pooled.
				logError("iris.triage", "eval consent read failed; exporting own questions only", errf(perr))
			} else {
				pooled = p
			}
		}
		it, cs, err := s.irisTriageItems(r, claims, tn, cross, pooled)
		if err != nil {
			logError("iris.triage", "read failed", errf(err))
			writeError(w, http.StatusInternalServerError, errors.New("the Iris question log could not be read"))
			return
		}
		items = append(items, it...)
		cands = append(cands, cs...)
	}
	if sub == "/candidates" {
		writeJSON(w, http.StatusOK, iristriage.Candidates(cands, irisquerylog.MaxListLimit))
		return
	}
	scope := "tenant"
	if cross {
		scope = "platform"
	}
	writeJSON(w, http.StatusOK, map[string]any{"scope": scope, "classes": iristriage.Summarize(items, cross),
		"class_order": iristriage.Classes, "window": "the newest records of each workspace's Iris question log (30 days)"})
}

// ---- Iris eval consent (tracker 337 N-H3, consented pooling) ----------------
//
// GET/PUT /api/ai/eval-consent — the CALLER'S OWN choice to share their Iris
// questions with their workspace's eval set. Opt-in, default off, revocable
// (internal/evalconsent has the decision). Any signed-in person may read and
// change their own; nobody can set it for someone else (the principal and
// tenant come from the token, a body field naming either is refused), an API
// key is not a person and is refused, and a cross-tenant platform principal has
// no workspace to share with. It is a self-plane route: never gated on an AI
// usage entitlement, so a person can always withdraw consent, even after their
// workspace's AI entitlement lapses. Every change is audited.

// newEvalConsentStore picks Postgres (migration 0077, RLS) when the platform
// database is active, otherwise memory — the same rule as the question log it
// governs.
func newEvalConsentStore() evalconsent.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return evalconsent.NewPGStore(ps.DB())
	}
	return evalconsent.NewMemStore()
}

// irisEvalConsenting returns the principals of tenant who consent now. No
// store means nobody (fail closed).
func (s *server) irisEvalConsenting(ctx context.Context, tenant string) (map[string]bool, error) {
	if s.evalConsent == nil {
		return nil, nil
	}
	return s.evalConsent.Consenting(ctx, tenant)
}

// evalConsentBody is the PUT body. Unknown fields are refused, so a body that
// tries to name another person or tenant fails instead of being ignored.
type evalConsentBody struct {
	Consented *bool `json:"consented"`
}

func (s *server) handleAIEvalConsent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET or PUT"))
		return
	}
	claims, ok := userFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
		return
	}
	if strings.HasPrefix(claims.Sub, "apikey:") {
		writeError(w, http.StatusForbidden, errors.New("sharing questions is a person's own choice; an API key cannot make it"))
		return
	}
	tenant, cross := principalTenant(claims)
	if cross || strings.TrimSpace(tenant) == "" || strings.TrimSpace(claims.Sub) == "" {
		writeError(w, http.StatusBadRequest, errors.New("sharing questions applies inside one workspace; the platform view has none"))
		return
	}
	if s.evalConsent == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("question sharing is not available on this deployment"))
		return
	}
	if r.Method == http.MethodGet {
		c, err := s.evalConsent.Get(r.Context(), tenant, claims.Sub)
		if err != nil {
			logError("iris.eval_consent", "read failed", errf(err))
			writeError(w, http.StatusInternalServerError, errors.New("your sharing choice could not be read"))
			return
		}
		writeJSON(w, http.StatusOK, c)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var body evalConsentBody
	if err := dec.Decode(&body); err != nil || body.Consented == nil {
		writeError(w, http.StatusBadRequest, errors.New(`send {"consented": true} or {"consented": false}`))
		return
	}
	c, err := s.evalConsent.Set(r.Context(), tenant, claims.Sub, *body.Consented, time.Now())
	if err != nil {
		logError("iris.eval_consent", "write failed", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("your sharing choice could not be saved"))
		return
	}
	action := "ai.eval_consent.revoke"
	if c.Consented {
		action = "ai.eval_consent.grant"
	}
	s.audit.Record(AuditEvent{
		Actor: claims.Sub, Tenant: tenant, Cross: false, SessionID: claims.Sid,
		Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow",
		Remote: auditClientIP(r), Detail: map[string]any{"action": action},
	})
	writeJSON(w, http.StatusOK, c)
}

// ---- Iris read-only MCP gateway (tracker 337 N-I5, design D17) ---------------
//
// POST /api/ai/mcp — the Model Context Protocol (Streamable HTTP, tools only)
// for an external AI client. Product checkbox, not an ecosystem (owner-
// delegated decision 2026-11-14): READ-ONLY, behind the console-only IRIS_MCP
// switch (default off, risky acknowledgement) and the workspace's own opt-in.
// The protocol lives in internal/irismcp; everything that decides what a
// caller may see or run is here, and every call runs through the SAME tool
// gateway and ledger as the investigation loop (executeAgentTool) — there is
// no second tool path.
//
// Gate order (each refusal names its own cause):
//  1. the ai.mcp entitlement (tier mapping) — the shared route guard;
//  2. the IRIS_MCP switch — off, the endpoint does not exist (404);
//  3. the credential — an API key carrying the exact iris:mcp scope, re-read
//     from the key store so the key's OWN tenant is used (as_tenant and
//     X-Acting-Tenant never move it), never an admin or platform-realm key;
//  4. the workspace's MCP opt-in (platform owner, Administration → Iris → AI models).

// mcpToolTitles is the CURATED tool set an MCP client may see, with the title
// shown to its user. Only CapRead tools: never the device-session probes
// (get_device_state, run_protocol_diagnostic), never a write. Left out on
// purpose: compile_query (it can spend the platform's own AI provider),
// get_config_diff and get_security_findings (detail that should not leave
// Correlix by default), recall_investigations (per-person investigation
// memory). A tool must also be registered on this deployment and allowed for
// the key's permissions to be listed.
func mcpToolTitles() map[string]string {
	return map[string]string{
		"get_active_major_incidents": "Active major incidents",
		"get_actionable_incidents":   "Incidents to work first",
		"get_incident_history":       "Incident history",
		"get_problem":                "Problem summary",
		"get_problem_evidence":       "Problem evidence",
		"get_rca_verdict":            "Root-cause verdict",
		"get_case_timeline":          "Case timeline",
		"get_causal_chain":           "Causal chain",
		"get_blast_radius":           "Blast radius",
		"get_affected_entities":      "Affected entities",
		"get_confidence_breakdown":   "Confidence breakdown",
		"get_owner":                  "Owner",
		"find_similar_incidents":     "Similar past incidents",
		"get_network_topology":       "Network topology",
		"get_topology_context":       "Topology around a device",
		"get_overlay_state":          "SD-WAN overlay state",
		"get_tunnel_state":           "Tunnel state",
		"get_path_evidence":          "Measured path evidence",
		"get_probe_results":          "Synthetic probe results",
		"get_device_health":          "Device health",
		"get_metric_anomalies":       "Metric anomalies",
		"get_top_talkers":            "Top talkers",
		"get_flow_summary":           "Flow summary",
		"get_service_flow_summary":   "Service traffic",
		"search_logs":                "Search device logs",
		"get_recent_changes":         "Recent changes",
		"search_docs":                "Correlix documentation",
	}
}

// mcpCallsPerMin is the per-key tools/call budget (IRIS_MCP_CALLS_PER_MIN,
// default 30, clamped 1–600).
func mcpCallsPerMin() int {
	n := envInt("IRIS_MCP_CALLS_PER_MIN", 30)
	if n < 1 {
		return 1
	}
	if n > 600 {
		return 600
	}
	return n
}

func (s *server) handleAIMCP(w http.ResponseWriter, r *http.Request) {
	claims, ok := userFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
		return
	}
	if !s.requireAIEntitlement(w, claims, aientitlement.MCP) {
		return
	}
	if s.features == nil || !s.features.Enabled(aientitlement.SwitchMCP) {
		http.NotFound(w, r)
		return
	}
	mc, err := s.mcpPrincipal(claims)
	if err != nil {
		if errors.Is(err, errMCPCredential) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="correlix-mcp", scope="`+apikey.ScopeIrisMCP+`"`)
			writeError(w, http.StatusUnauthorized, err)
			return
		}
		writeError(w, http.StatusForbidden, err)
		return
	}
	// The key's own tenant decides from here: re-run the entitlement for it.
	if !s.requireAIEntitlement(w, mc, aientitlement.MCP) {
		return
	}
	tenant, _ := principalTenant(mc)
	if !s.aiTenantCfg.MCPEnabled(tenant) {
		writeError(w, http.StatusForbidden, errors.New("MCP is not turned on for this workspace — a platform administrator turns it on under Administration → Iris → AI models → Workspace access"))
		return
	}
	// Every read below runs as the KEY's principal, so the request context
	// carries those claims (the ClickHouse scope and the tool reads take them
	// from it), never the acting-tenant view the auth layer may have applied.
	r = r.WithContext(context.WithValue(r.Context(), userCtxKey, mc))
	orch := s.newOrchestrator(r, mc)
	reg, pol := agentToolbox(orch)
	p := s.aiPrincipal(mc)
	keyID := strings.TrimPrefix(mc.Sub, "apikey:")
	tools := s.mcpToolList(reg, pol, p)
	irismcp.Serve(w, r, irismcp.Deps{
		Tools: func(context.Context) []irismcp.Tool { return tools },
		Call: func(ctx context.Context, name string, args json.RawMessage) irismcp.Result {
			return s.mcpCall(r.WithContext(ctx), mc, p, reg, pol, name, args)
		},
		AllowCall:     func() bool { return s.mcpLimiter.Allow(keyID, mcpCallsPerMin()) },
		Audit:         func(method, tool, outcome string) { s.mcpAudit(r, mc, method, tool, outcome) },
		ServerVersion: version,
	})
}

// errMCPCredential marks a refusal that is about the credential itself (wrong
// kind, missing scope, revoked) — a 401 with a WWW-Authenticate challenge.
var errMCPCredential = errors.New("MCP needs a workspace API key that carries the " + apikey.ScopeIrisMCP + " scope")

// mcpPrincipal re-derives the caller from the API-key record: its own tenant,
// scopes and derived role. Refused: anything that is not an API key, a key
// without the exact iris:mcp scope, a revoked key, an administrative key, and
// a platform-realm (cross-tenant) key — no platform power reaches MCP.
func (s *server) mcpPrincipal(claims jwtClaims) (jwtClaims, error) {
	if !strings.HasPrefix(claims.Sub, "apikey:") || s.apiKeys == nil {
		return jwtClaims{}, errMCPCredential
	}
	k, ok := s.apiKeys.Get(strings.TrimPrefix(claims.Sub, "apikey:"))
	if !ok || k.RevokedAt != nil {
		return jwtClaims{}, errMCPCredential
	}
	hasMCP := false
	for _, sc := range k.Scopes {
		switch strings.ToLower(strings.TrimSpace(sc)) {
		case apikey.ScopeIrisMCP:
			hasMCP = true
		case apikey.ScopeAdminAll:
			return jwtClaims{}, errors.New("an administrative API key cannot be used for MCP — mint a key with only read scopes and " + apikey.ScopeIrisMCP)
		}
	}
	if !hasMCP {
		return jwtClaims{}, errMCPCredential
	}
	mc := jwtClaims{Sub: claims.Sub, Role: roleFromScopes(k.Scopes), Tenant: k.TenantID, Scopes: k.Scopes}
	if isSuperAdminRole(mc.Role) {
		return jwtClaims{}, errors.New("an administrative API key cannot be used for MCP")
	}
	if tenant, cross := principalTenant(mc); cross || tenant == "" || isPlatformRealm(k.TenantID) {
		return jwtClaims{}, errors.New("MCP keys must belong to one workspace — a platform-realm key cannot be used")
	}
	if s.tenantSuspended(mc) {
		return jwtClaims{}, errors.New("tenant suspended")
	}
	return mc, nil
}

// mcpToolList is the caller's tools/list: the curated set ∩ registered here ∩
// allowed by the policy engine for this principal ∩ CapRead, in name order.
// Descriptions and schemas are the manifest's own — the same text the
// investigation loop's model reads.
func (s *server) mcpToolList(reg *ai.ToolRegistry, pol *ai.PolicyEngine, p ai.Principal) []irismcp.Tool {
	titles := mcpToolTitles()
	out := []irismcp.Tool{}
	for _, spec := range (ai.Toolbox{Registry: reg, Policy: pol}).Manifest(p) {
		title, curated := titles[spec.Name]
		if !curated {
			continue
		}
		t, ok := reg.Get(spec.Name)
		if !ok || t.Capability() != ai.CapRead {
			continue
		}
		out = append(out, irismcp.Tool{Name: spec.Name, Title: title, Description: spec.Description, InputSchema: spec.InputSchema})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// mcpCall runs one tools/call through executeAgentTool — authorize again,
// validate arguments against the tool's schema, the gateway's per-tenant rate
// and timeout, the output schema, the audit line — under its own decision
// ledger record (surface mcp: argument and result HASHES only).
func (s *server) mcpCall(r *http.Request, claims jwtClaims, p ai.Principal, reg *ai.ToolRegistry, pol *ai.PolicyEngine, name string, args json.RawMessage) irismcp.Result {
	ctx := r.Context()
	var rec *aidecision.Recorder
	if s.aiDecisions != nil {
		var err error
		rec, err = aidecision.NewRecorder(claims.Sub, aidecision.SurfaceMCP)
		if err != nil {
			logError("ai.ledger", "decision id unavailable — this MCP call is not ledgered", errf(err))
			s.aiDecisionMetrics.Failed()
			rec = nil
		} else {
			ctx = aidecision.WithRecorder(ctx, rec)
		}
	}
	reply, _ := s.executeAgentTool(ctx, claims, p, reg, pol, ai.ToolCall{ID: "mcp", Name: name, Args: args}) // discard: evidence items are for a model answer's citations; MCP returns the rendered reply only
	if rec != nil {
		final := aidecision.Entry{EventType: aidecision.AnswerReturned, Outcome: "answered"}
		if reply.IsError {
			final.Outcome = "error"
		} else {
			final.ResultSHA256 = aidecision.SHA256Hex([]byte(reply.Content))
		}
		rec.Add(final)
		s.aiDecisionAppend(r, claims, rec)
	}
	return irismcp.Result{Text: reply.Content, IsError: reply.IsError}
}

// mcpAudit enters each MCP request into the platform audit trail: method,
// tool and outcome — never arguments or results.
func (s *server) mcpAudit(r *http.Request, claims jwtClaims, method, tool, outcome string) {
	if s.audit == nil {
		return
	}
	tenant, cross := principalTenant(claims)
	detail := map[string]any{"action": "ai.mcp", "method": method, "outcome": outcome}
	if tool != "" {
		detail["tool"] = tool
	}
	decision := "allow"
	if outcome != "ok" && outcome != "notification" {
		decision = "deny"
	}
	s.audit.Record(AuditEvent{
		Time: time.Now().UTC(), Actor: claims.Sub, Tenant: tenant, Cross: cross,
		Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: decision, Detail: detail,
	})
}

// ---- Iris in Slack and Teams (tracker 337 N-I6) --------------------------------
//
// internal/chatops owns the chat protocols, the link state machine and the
// bounded answer queue; this is the seam into the rest of the server. The one
// rule that lives HERE: a chat question runs as the linked Correlix user,
// re-read from the user store on every question, confined to that user's own
// tenant, through the same aiAskRun as /api/ai/ask. The platform owner never
// answers through chat, whatever the link says.

// chatopsSwitch is the Features-page switch (console-only, risky, default off).
const chatopsSwitch = "IRIS_CHATOPS"

func (s *server) newChatops() *chatops.Service {
	var store chatops.Store
	if ps, ok := platformdb.ActivePG(); ok {
		var crypt chatops.Crypter // nil when no vault: the store then refuses secrets
		if s.vault != nil {
			crypt = s.vault
		}
		store = chatops.NewPGStore(ps.DB(), crypt)
	} else {
		store = chatops.NewMemStore()
	}
	// Outbound chat traffic goes to public Slack / Microsoft endpoints only;
	// the SSRF-guarded client refuses private and metadata addresses.
	client := safehttp.Client(20 * time.Second)
	return chatops.New(chatops.Deps{
		Store:     store,
		Enabled:   func() bool { return s.features != nil && s.features.Enabled(chatopsSwitch) },
		Asker:     s.chatopsAsk,
		Teams:     jwks.NewFromMetadata(chatops.BotFrameworkMetadata, 0),
		Slack:     chatops.SlackPoster{Client: client},
		TeamsRe:   &chatops.TeamsPoster{Client: client},
		Authorize: s.chatopsAuthorize,
		Audit: func(tenant, actor, action string, d map[string]any) {
			detail := map[string]any{"action": action}
			for k, v := range d {
				detail[k] = v
			}
			s.audit.Record(AuditEvent{Time: time.Now().UTC(), Actor: actor, Tenant: tenant, Method: "CHAT",
				Path: "/api/chatops", Status: http.StatusOK, Decision: "allow", Detail: detail})
		},
		Log: func(level, msg string, f map[string]any) {
			switch level {
			case "error":
				logError("chatops", msg, f)
			case "warn":
				logWarn("chatops", msg, f)
			default:
				logInfo("chatops", msg, f)
			}
		},
		WriteJSON:  writeJSON,
		WriteError: writeError,
	})
}

// handleChatopsInbound serves POST /api/chatops/{slack|teams}/{token}
// (JWT-exempt: the handler authenticates the platform's signature).
func (s *server) handleChatopsInbound(w http.ResponseWriter, r *http.Request) {
	if s.chatops == nil {
		http.NotFound(w, r)
		return
	}
	s.chatops.HandleInbound(w, r)
}

// handleChatopsAPI serves the admin and link endpoints under /api/chatops/.
func (s *server) handleChatopsAPI(w http.ResponseWriter, r *http.Request) {
	if s.chatops == nil {
		http.NotFound(w, r)
		return
	}
	s.chatops.HandleAPI(w, r)
}

// chatopsAuthorize: admin endpoints need administration:admin (a workspace
// admin within their own tenant — principalTenant decides which); the link
// endpoints need a signed-in person who is not the platform owner.
func (s *server) chatopsAuthorize(w http.ResponseWriter, r *http.Request, admin bool) (chatops.Caller, bool) {
	var (
		claims jwtClaims
		ok     bool
	)
	if admin {
		claims, ok = s.requirePerm(w, r, "administration", LevelAdmin)
		if !ok {
			return chatops.Caller{}, false
		}
	} else {
		claims, ok = userFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
			return chatops.Caller{}, false
		}
		if isPlatformOwner(claims) {
			writeError(w, http.StatusForbidden, errors.New("the platform administrator cannot use Iris from chat — sign in with a workspace account"))
			return chatops.Caller{}, false
		}
	}
	tenant, cross := principalTenant(claims)
	return chatops.Caller{Tenant: tenant, Sub: claims.Sub, Cross: cross, Admin: admin,
		Person: !strings.HasPrefix(claims.Sub, "apikey:")}, true
}

// chatopsAsk answers one approved chat question as the linked user.
func (s *server) chatopsAsk(ctx context.Context, q chatops.Question) (chatops.Answer, error) {
	refuse := func(msg string) (chatops.Answer, error) { return chatops.Answer{}, chatops.Refusal{Msg: msg} }
	const account = "Your Correlix account can't use Iris from chat right now — ask a workspace admin to check your chat link."
	if !aiEnabled() {
		return refuse("Iris is turned off on this Correlix installation.")
	}
	u, ok := s.users.Get(q.UserID)
	if !ok || u.Status == "disabled" {
		return refuse(account)
	}
	claims := jwtClaims{Sub: u.ID, Role: u.Role, Tenant: u.TenantID}
	tenant, cross := principalTenant(claims)
	// Platform-admin powers never reach chat, and the user must still belong
	// to the tenant whose chat app asked.
	if cross || isPlatformOwner(claims) || tenant == "" || tenant != chatops.NormTenant(q.Tenant) {
		return refuse(account)
	}
	if s.tenantSuspended(claims) {
		return refuse("Your Correlix workspace is suspended.")
	}
	// The same per-principal budget as /api/ai/ask: chat is not a way around it.
	if !s.copilotLimiter.AllowN(claims.Tenant+"|"+claims.Sub, envInt("COPILOT_RATE_PER_MIN", 20)) {
		return refuse("Iris is answering too many of your questions — wait a minute and ask again.")
	}
	if !s.aiEntitled(claims, aientitlement.Chat) {
		return refuse("Iris chat isn't available for your workspace.")
	}
	question := q.Text
	if ai.IsCommand(question) {
		canonical, cmd, ok := ai.ResolveCommand(question)
		if !ok || cmd.Intent == "help" {
			return chatops.Answer{Text: "Ask me about your network in plain English — for example: what is going on right now?"}, nil
		}
		question = canonical
	}
	r, err := http.NewRequestWithContext(context.WithValue(ctx, userCtxKey, claims), http.MethodPost, "/api/chatops/ask", nil)
	if err != nil {
		return chatops.Answer{}, err
	}
	r.RemoteAddr = "chatops"
	req := aiAskRequest{Question: question}
	var conv *irisconvo.Conversation
	if s.nlqConvos != nil && s.aiEntitled(claims, aientitlement.NLQuery) {
		if id := strings.TrimSpace(q.ConversationID); id != "" {
			if c, _, err := s.askConversation(r, claims, id); err == nil {
				conv = &c
			}
		}
		if conv == nil {
			c, err := s.nlqConvos.Create(ctx, tenant, claims.Sub)
			if err != nil {
				// Not fatal: the question is answered, only the follow-up memory is lost.
				logWarn("chatops", "conversation not started", errf(err))
			} else {
				conv = &c
			}
		}
		if conv != nil {
			req.ConversationID = conv.ID
		}
	}
	ans, err := s.aiAskRun(r, claims, req, question, conv, nil)
	if err != nil {
		return chatops.Answer{}, err
	}
	out := chatopsAnswerOf(ans)
	if conv != nil {
		out.ConversationID = conv.ID
	}
	return out, nil
}

// chatopsAnswerOf flattens an Iris answer into chat text: its words, its key
// structured lines, its next steps and its citations — never raw evidence.
func chatopsAnswerOf(ans ai.Answer) chatops.Answer {
	out := chatops.Answer{Title: ans.Title, Text: ans.Text, Disclaimers: ans.Disclaimers, Note: ans.ProviderNote, Next: ans.NextActions}
	if cs := ans.CurrentState; cs != nil {
		if out.Text == "" {
			out.Text = cs.Summary
		}
		out.Bullets = append(out.Bullets, cs.ActiveIncidents...)
		if len(cs.RecommendedFocus) > 0 {
			out.Bullets = append(out.Bullets, "Look first at: "+strings.Join(cs.RecommendedFocus, ", "))
		}
	}
	if p := ans.Problem; p != nil {
		if out.Title == "" {
			out.Title = p.Title
		}
		if out.Text == "" {
			out.Text = p.Summary
		}
		if p.Verdict != "" {
			v := "Verdict: " + p.Verdict
			if p.Confidence != "" {
				v += " (" + p.Confidence + ")"
			}
			out.Bullets = append(out.Bullets, v)
		}
		if p.RootCauseHypothesis != "" {
			out.Bullets = append(out.Bullets, "Likely cause: "+p.RootCauseHypothesis)
		}
	}
	if m := ans.Module; m != nil {
		if out.Text == "" {
			out.Text = m.Headline
		}
		out.Bullets = append(out.Bullets, m.Items...)
	}
	for _, c := range ans.Citations {
		out.Citations = append(out.Citations, chatops.Citation{Label: c.Label, Href: c.Href})
	}
	return out
}

// ── Iris learning loop (tracker 337 N-F5, internal/irislearning) ──────────
//
// §3a: per-tenant DATA → requirePerm(administration) + tenant filter; the
// tenant comes from the principal (Authorize), never the body, and a Global
// view must choose a workspace. The generators read ONLY the caller's tenant:
// its recorded resolutions and their incident fingerprints, its Iris question
// log (corrections, misses) and its aliases. Nothing here activates anything:
// a proposal is handed to its target's own review — a Network context version
// (orgcontext: a different person approves), a runbook draft (its own page:
// cases + a different person), or an alias (here: adopter ≠ approver, every
// alias check re-run). Default-closed: the routes need ai.context.author, and
// adopting into a runbook or an alias also needs that target's entitlement.

// newIrisLearningStore: Postgres (RLS) or nothing — a proposal queue that
// silently vanished on a restart would lose who adopted what.
func newIrisLearningStore() irislearning.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return irislearning.NewPGStore(ps.DB())
	}
	return nil
}

// learningResolutionLimit bounds the resolutions one refresh reads.
const learningResolutionLimit = 2000

func (s *server) handleAILearning(w http.ResponseWriter, r *http.Request) {
	if s.irisLearning == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("iris learning needs the Postgres platform store on this deployment"))
		return
	}
	s.irisLearningAPI().Handler(w, r)
}

func (s *server) irisLearningTargets() irislearning.Targets {
	t := irislearning.Targets{Context: s.orgContext, Runbooks: s.tenantRunbooks, ToolNames: ai.ToolNames}
	if s.nlqAliases != nil && s.nlqCatalog != nil {
		t.Aliases = s.nlqAliases // never a typed-nil interface
	}
	if s.irisContextCache != nil {
		t.ContextChanged = s.irisContextCache.InvalidateTenant
	}
	return t
}

func (s *server) irisLearningAPI() irislearning.Deps {
	return irislearning.Deps{
		Store:   s.irisLearning,
		Targets: s.irisLearningTargets(),
		Authorize: func(w http.ResponseWriter, r *http.Request, level orgcontext.Level) (orgcontext.Caller, bool) {
			perm := LevelRead
			switch level {
			case orgcontext.LevelAuthor:
				perm = LevelWrite
			case orgcontext.LevelManage:
				perm = LevelAdmin
			}
			claims, ok := s.requirePerm(w, r, "administration", perm)
			if !ok || !s.requireAIEntitlement(w, claims, aientitlement.ContextAuthor) {
				return orgcontext.Caller{}, false
			}
			tenant, cross := principalTenant(claims)
			return orgcontext.Caller{Tenant: tenant, Cross: cross, Sub: claims.Sub, Person: !strings.HasPrefix(claims.Sub, "apikey:")}, true
		},
		Entitled: func(w http.ResponseWriter, r *http.Request, target irislearning.Target) bool {
			claims, _ := userFrom(r.Context()) // Authorize already required a principal
			switch target {
			case irislearning.TargetRunbook:
				return s.requireAIEntitlement(w, claims, aientitlement.RunbookAuthor)
			case irislearning.TargetAlias:
				return s.requireAIEntitlement(w, claims, aientitlement.NLQuery)
			}
			return true // org_context: ai.context.author, already checked by Authorize
		},
		Inputs: func(ctx context.Context, _ *http.Request, tenant string) (irislearning.Inputs, error) {
			return s.irisLearningInputs(ctx, tenant)
		},
		Visible: func(r *http.Request) irislearning.Visible {
			claims, _ := userFrom(r.Context()) // Authorize already required a principal
			scope := s.nlqScopeFor(r, claims)
			return func(ctx context.Context, entityType, entityID string) (bool, error) {
				return scope.Visible(ctx, nlqast.EntityRef{Type: entityType, ID: entityID})
			}
		},
		Audit: func(r *http.Request, c orgcontext.Caller, decision string, detail map[string]any) {
			if s.audit == nil {
				return
			}
			s.audit.Record(AuditEvent{
				Time: time.Now().UTC(), Actor: c.Sub, Tenant: c.Tenant, Cross: c.Cross,
				Method: r.Method, Path: r.URL.Path, Status: 200, Decision: decision, Detail: detail,
			})
		},
		WriteJSON:  writeJSON,
		WriteError: writeError,
		Log:        func(msg string, err error) { logError("iris.learning", msg, errf(err)) },
	}
}

// irisLearningInputs reads the generators' inputs — every read within exactly
// tenant. A source that is not wired on this deployment contributes nothing;
// one that fails is an error (a refresh over half its inputs would propose
// from a partial picture and say nothing about it).
func (s *server) irisLearningInputs(ctx context.Context, tenant string) (irislearning.Inputs, error) {
	in := irislearning.Inputs{Fingerprints: map[string]incidentfp.Fingerprint{}}
	if s.rcaResolutions != nil {
		rows, err := s.rcaResolutions.Recent(ctx, tenant, time.Now().UTC().Add(-irislearning.ResolutionLookback), learningResolutionLimit)
		if err != nil {
			return irislearning.Inputs{}, fmt.Errorf("resolutions: %w", err)
		}
		in.Resolutions = rows
		if s.incidentFP != nil && len(rows) > 0 {
			ids := make([]string, 0, len(rows))
			seen := map[string]bool{}
			for _, r := range rows {
				if !seen[r.CorrelationID] {
					seen[r.CorrelationID] = true
					ids = append(ids, r.CorrelationID)
				}
			}
			fps, err := s.incidentFP.Get(ctx, tenant, ids)
			if err != nil {
				return irislearning.Inputs{}, fmt.Errorf("fingerprints: %w", err)
			}
			in.Fingerprints = fps
		}
	}
	if s.nlqQueryLog != nil {
		recs, err := s.nlqQueryLog.List(ctx, tenant, irisquerylog.ListFilter{Limit: irisquerylog.MaxListLimit})
		if err != nil {
			return irislearning.Inputs{}, fmt.Errorf("question log: %w", err)
		}
		in.Queries = recs
	}
	if s.nlqAliases != nil {
		in.Aliases = s.nlqAliases.List(tenant, false)
	}
	return in, nil
}

// ---- Iris approval-gated writes (tracker 337 N-I4) ---------------------------
//
// /api/ai/actions serves the workspace's requests and its own settings; the
// proposal step runs at the end of a concluded investigation (ai.ProposeActions).
// Two kinds only — a note on the case's linked ITSM ticket and Iris's finding
// saved to investigation memory — each run only after a DIFFERENT person
// approves the exact payload. Device writes are not a kind. Gates: the AI
// add-on + investigations (ai.investigate), the console kill switch
// IRIS_AI_ACTIONS, the workspace's own toggle and kind allowlist.

// newIrisActionStore: Postgres (RLS) or nothing — an approval queue that
// silently vanished on a restart would lose who approved what.
func newIrisActionStore() irisaction.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return irisaction.NewPGStore(ps.DB())
	}
	return nil
}

// newIrisActions builds the gate over a store and registers the two executors.
// A nil store disables the feature (the routes answer 503, nothing is proposed).
func (s *server) newIrisActions(st irisaction.Store) *irisaction.Service {
	if st == nil {
		return nil
	}
	svc := irisaction.NewService(st)
	if err := irisaction.Register[irisaction.ITSMNote](svc, irisaction.KindITSMNote, newIrisTicketNoteExec(s)); err != nil {
		logError("ai.actions", "ticket-note executor not registered", errf(err))
	}
	if err := irisaction.Register[irisaction.InvestigationNote](svc, irisaction.KindInvestigationNote, irisMemoryNoteExec{srv: s}); err != nil {
		logError("ai.actions", "investigation-note executor not registered", errf(err))
	}
	return svc
}

// irisMemoryNoteExec is the investigation_note executor: Iris's concluded
// finding written into the case's investigation memory, outcome "unverified"
// until an operator rates it. It lands only after a different person
// approved it — so a running investigation can never read back its own
// not-yet-verified conclusion as settled fact.
type irisMemoryNoteExec struct{ srv *server }

func (e irisMemoryNoteExec) Describe(p irisaction.InvestigationNote) (string, string) {
	return "Save Iris's finding for this case to investigation memory", p.Verdict
}

func (e irisMemoryNoteExec) DryRun(context.Context, string, irisaction.InvestigationNote) irisaction.DryRun {
	if e.srv == nil || e.srv.irisMemory == nil {
		return irisaction.DryRun{Description: "Investigation memory is not available on this deployment.", Problem: "nowhere to save it"}
	}
	return irisaction.DryRun{OK: true,
		Description: "Saves one finding for this case. Later investigations read it as prior context, marked unverified until someone rates it — never as current state."}
}

func (e irisMemoryNoteExec) Execute(ctx context.Context, tenant string, p irisaction.InvestigationNote, _ string) (irisaction.Result, error) {
	if e.srv == nil || e.srv.irisMemory == nil {
		return irisaction.Result{}, errors.New("investigation memory is not available on this deployment")
	}
	now := time.Now().UTC()
	row := ai.InvestigationRow{
		TenantID: tenant, CorrelationID: p.CorrelationID, Skills: p.Skills,
		Verdict: p.Verdict, Citations: p.Citations, Outcome: ai.OutcomeUnknown,
		CreatedAt: now, ResolvedAt: now,
	}
	if err := e.srv.irisMemory.Record(ctx, row); err != nil {
		return irisaction.Result{}, fmt.Errorf("the finding was not saved: %w", err)
	}
	return irisaction.Result{Message: "finding saved to investigation memory"}, nil
}

// irisActionWorkspace is the caller's single workspace, or "" when the
// principal has none in scope (the platform owner's all-tenants view).
func irisActionWorkspace(claims jwtClaims) string {
	tenant, cross := principalTenant(claims)
	if cross || tenant == "" || tenant == "*" || strings.EqualFold(tenant, TenantGlobal) {
		return ""
	}
	return tenant
}

// aiProposeActions is the investigation's proposal step for this caller (gate
// 1). It returns nil when actions cannot be proposed at all, so the engine
// skips the step without a card.
func (s *server) aiProposeActions(claims jwtClaims) ai.ProposeActionsFunc {
	if s == nil || s.irisActions == nil {
		return nil
	}
	return func(ctx context.Context, _ ai.Principal, seed ai.ActionSeed) []ai.ActionProposal {
		tenant := irisActionWorkspace(claims)
		if tenant == "" {
			return nil
		}
		env := s.aiActionEnv(tenant)
		if !env.Platform || !env.Settings.Enabled {
			return nil // off: no card, nothing proposed
		}
		rec := aidecision.FromContext(ctx)
		cites := make([]string, 0, len(seed.Citations))
		for _, c := range seed.Citations {
			cites = append(cites, c.ID)
		}
		var out []ai.ActionProposal
		if env.Settings.Allows(irisaction.KindITSMNote) {
			if p, ok, why := s.irisTicketNotePayload(ctx, tenant, seed); ok {
				out = append(out, s.irisProposeOne(ctx, claims, tenant, env, p, cites, rec))
			} else if why != "" {
				out = append(out, ai.ActionProposal{Kind: string(irisaction.KindITSMNote),
					Label: irisaction.KindLabel(irisaction.KindITSMNote), Status: "not_proposed", Note: why})
			}
		}
		if env.Settings.Allows(irisaction.KindInvestigationNote) {
			if verdict := strings.TrimSpace(ai.OneLine(seed.Text)); verdict != "" {
				p := irisaction.InvestigationNote{
					CorrelationID: seed.Target.CorrelationID,
					Verdict:       clampRunes(verdict, irisaction.MaxVerdictChars),
					Skills:        seed.Skills,
					Citations:     cites,
				}
				if len(p.Skills) > irisaction.MaxSkills {
					p.Skills = p.Skills[:irisaction.MaxSkills]
				}
				if len(p.Citations) > irisaction.MaxCitations {
					p.Citations = p.Citations[:irisaction.MaxCitations]
				}
				out = append(out, s.irisProposeOne(ctx, claims, tenant, env, p, cites, rec))
			}
		}
		return out
	}
}

// irisProposeOne stores one proposal and renders its card; the decision
// ledger records ACTION_REQUESTED and POLICY_EVALUATED (hashes only).
func (s *server) irisProposeOne(ctx context.Context, claims jwtClaims, tenant string, env irisaction.Env, p irisaction.Payload,
	cites []string, rec *aidecision.Recorder) ai.ActionProposal {
	k := irisaction.KindOf(p)
	card := ai.ActionProposal{Kind: string(k), Label: irisaction.KindLabel(k)}
	out, err := s.irisActions.Propose(ctx, tenant, env, irisaction.Proposal{
		Payload: p, ProposedBy: claims.Sub, DecisionID: rec.DecisionID(), Citations: cites,
	})
	tool := irisaction.ToolName(k)
	if raw, encErr := irisaction.EncodePayload(p); encErr == nil {
		rec.Add(aidecision.Entry{EventType: aidecision.ActionRequested, Tool: tool,
			IncidentRef: irisActionCorr(p), ArgsSHA256: aidecision.SHA256Hex(raw)})
	} else {
		logWarn("ai.actions", "action payload not hashable", map[string]any{"kind": string(k), "error": encErr.Error()})
	}
	rec.Add(aidecision.Entry{EventType: aidecision.PolicyEvaluated, Tool: tool, Outcome: string(out.Decision)})
	if err != nil {
		logWarn("ai.actions", "action not proposed", map[string]any{"tenant": tenant, "kind": string(k), "error": err.Error()})
		card.Status, card.Policy, card.Note = "not_proposed", string(out.Decision), irisActionRefusal(err, out.Reason)
		return card
	}
	r := out.Request
	card.ID, card.Summary, card.Policy, card.Note = r.ID, r.Summary, string(r.Policy), out.Reason
	card.Status = string(r.Status)
	if out.Existing {
		card.Status = "existing"
	}
	if s.audit != nil && !out.Existing {
		s.audit.Record(AuditEvent{Actor: claims.Sub, Tenant: tenant, Method: "PROPOSE", Path: "/api/ai/actions",
			Status: http.StatusOK, Decision: "allow",
			Detail: map[string]any{"action": "ai.action.propose", "kind": string(k), "request": r.ID, "status": string(r.Status),
				"policy": string(r.Policy), "proposed_from": r.Citations, "by": "iris"}})
	}
	return card
}

func irisActionCorr(p irisaction.Payload) string {
	switch v := p.(type) {
	case irisaction.ITSMNote:
		return v.CorrelationID
	case irisaction.InvestigationNote:
		return v.CorrelationID
	}
	return ""
}

// irisActionRefusal is the operator's words for why a proposal was not stored.
func irisActionRefusal(err error, reason string) string {
	switch {
	case errors.Is(err, irisaction.ErrDenied):
		return reason
	case errors.Is(err, irisaction.ErrTooManyOpen):
		return "this workspace already has the most actions waiting for a decision; decide some first"
	case errors.Is(err, irisaction.ErrInvalid):
		return "Iris could not build a valid action from this investigation"
	}
	return "the action could not be stored"
}

// handleAIActions serves /api/ai/actions and its sub-routes.
func (s *server) handleAIActions(w http.ResponseWriter, r *http.Request) {
	if s.irisActions == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("Iris actions need the Postgres platform store on this deployment"))
		return
	}
	s.irisActionsAPI().Handler(w, r)
}

func (s *server) irisActionsAPI() irisaction.Deps {
	return irisaction.Deps{
		Service: s.irisActions,
		Authorize: func(w http.ResponseWriter, r *http.Request, level irisaction.Level) (irisaction.Caller, bool) {
			mod, perm := "alerts", LevelRead
			switch level {
			case irisaction.LevelDecide:
				perm = LevelWrite
			case irisaction.LevelManage:
				mod, perm = "administration", LevelAdmin
			}
			claims, ok := s.requirePerm(w, r, mod, perm)
			if !ok || !s.requireAIEntitlement(w, claims, aientitlement.Investigate) {
				return irisaction.Caller{}, false
			}
			tenant := irisActionWorkspace(claims)
			if tenant == "" {
				writeError(w, http.StatusBadRequest, errors.New("Iris actions belong to one workspace — choose a workspace first"))
				return irisaction.Caller{}, false
			}
			return irisaction.Caller{Tenant: tenant, Sub: claims.Sub, Person: !strings.HasPrefix(claims.Sub, "apikey:")}, true
		},
		Env:      func(_ *http.Request, tenant string) irisaction.Env { return s.aiActionEnv(tenant) },
		Settings: s.aiActionSettings,
		SaveSettings: func(_ *http.Request, c irisaction.Caller, st irisaction.Settings) error {
			if s.aiTenantCfg == nil {
				return errors.New("no AI tenant config store")
			}
			kinds := make([]string, 0, len(st.Kinds))
			for _, k := range st.Kinds {
				kinds = append(kinds, string(k))
			}
			_, err := s.aiTenantCfg.SetActions(c.Tenant, ai.ActionSettings{Enabled: st.Enabled, Kinds: kinds, DryRunOnly: st.DryRunOnly})
			return err
		},
		Audit: func(r *http.Request, c irisaction.Caller, action, decision string, req *irisaction.Request, detail map[string]any) {
			if s.audit == nil {
				return
			}
			d := map[string]any{"action": "ai.action." + action}
			for k, v := range detail {
				d[k] = v
			}
			if req != nil {
				d["request"], d["kind"], d["proposed_from"] = req.ID, string(req.Kind), req.Citations
			}
			status := http.StatusOK
			if decision != "allow" {
				status = http.StatusForbidden
			}
			s.audit.Record(AuditEvent{Actor: c.Sub, Tenant: c.Tenant, Method: r.Method, Path: r.URL.Path,
				Status: status, Decision: decision, Remote: auditClientIP(r), Detail: d})
		},
		Ledger: s.irisActionLedger,
	}
}

// irisActionLedger records an approval and its execution as one decision
// (surface "action"): APPROVAL_RECEIVED, EXECUTION_STARTED and
// VERIFICATION_COMPLETED with the payload and result HASHES only.
func (s *server) irisActionLedger(r *http.Request, c irisaction.Caller, req irisaction.Request) {
	if s.aiDecisions == nil {
		return
	}
	rec, err := aidecision.NewRecorder(c.Sub, aidecision.SurfaceAction)
	if err != nil {
		logError("ai.ledger", "action decision not started", errf(err))
		return
	}
	tool := irisaction.ToolName(req.Kind)
	args := aidecision.SHA256Hex(req.Payload)
	rec.Add(aidecision.Entry{EventType: aidecision.ApprovalReceived, Tool: tool, IncidentRef: req.CorrelationID, ArgsSHA256: args, Outcome: "approved"})
	rec.Add(aidecision.Entry{EventType: aidecision.ExecutionStarted, Tool: tool, IncidentRef: req.CorrelationID, ArgsSHA256: args})
	verify := aidecision.Entry{EventType: aidecision.VerificationCompleted, Tool: tool, IncidentRef: req.CorrelationID, Outcome: string(req.Status)}
	if req.Result != nil {
		b, err := json.Marshal(req.Result)
		if err != nil {
			logWarn("ai.ledger", "action result not hashable", errf(err))
		} else {
			verify.ResultSHA256 = aidecision.SHA256Hex(b)
		}
	}
	rec.Add(verify)
	// The caller's workspace was resolved by Authorize (one workspace, never
	// the all-tenants scope); append under it, detached from the request's
	// cancellation like every other decision.
	s.aiDecisionMetrics.Dropped(rec.Dropped())
	entries := rec.Entries()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), aiDecisionAppendTimeout)
	defer cancel()
	if err := s.aiDecisions.Append(ctx, c.Tenant, entries); err != nil {
		s.aiDecisionMetrics.Failed()
		logError("ai.ledger", "action decision append failed", map[string]any{"tenant": c.Tenant, "entries": len(entries), "error": err.Error()})
		return
	}
	s.aiDecisionMetrics.Appended(len(entries))
}

// ── triggered investigations (tracker 337 N-I2, design of record D16) ──────
//
// A tenant admin asks Iris to run its read-only Investigator (N-I1) on its own:
// when a new incident matches a filter, or on a schedule. Each run is a SYSTEM
// principal bound to the trigger's tenant with the read-only role — never the
// platform owner, never cross-tenant — so it reads exactly what that
// workspace's read-only users read, through the same orchestrator, tool
// gateway, budgets and decision ledger as an operator's "Investigate this".
// The read-only role also keeps active probes (N-I3, infrastructure:write) out
// of every unattended run.
//
// Admission, in order (each skip is recorded with its reason except the two
// "this workspace has not turned it on" cases, which the settings page shows
// as state instead of filling the history with one row per incident):
//   1. the workspace switch for triggered investigations is on;
//   2. AI investigations are entitled for the workspace (licence, the Features
//      switches, the workspace's own Investigations access);
//   3. the workspace's daily token allowance for triggered runs, and the
//      overall per-tenant AI token budget, have room;
//   4. an AI model is reachable (an overloaded or down provider is a recorded
//      "skipped: model unavailable", never a silent retry);
//   5. the daily run cap (counted under the store's lock) and the dedupe key
//      (one run per incident, one per schedule slot) admit it.
// The result is held as an investigation trace, attached to the incident as a
// note, and announced on the workspace's own Slack or Teams lane (never PagerDuty).

const (
	irisTriggerSystemSub  = "system:iris-trigger"
	irisTriggerRunTimeout = 3 * time.Minute
	irisTriggerQueue      = 64
	irisTriggerWorkers    = 2
	irisTriggerBodyLimit  = 16 << 10
)

// newIrisTriggerStore: Postgres (RLS) when the platform store is Postgres,
// otherwise in memory — the settings page then says triggers do not survive a
// restart.
func newIrisTriggerStore() iristrigger.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return iristrigger.NewPGStore(ps.DB())
	}
	return iristrigger.NewMemStore()
}

// irisTriggerJob is one queued run: an incident trigger carries its incident.
type irisTriggerJob struct {
	trigger iristrigger.Trigger
	event   *iristrigger.IncidentEvent
}

// irisTriggerTenant is the default-closed tenant check for an unattended run:
// a concrete customer workspace, never the platform realm or a wildcard.
func irisTriggerTenant(t string) (string, bool) {
	t = strings.ToLower(strings.TrimSpace(t))
	if t == "" || t == TenantGlobal || strings.HasPrefix(t, "__") || strings.ContainsAny(t, "*\x00") {
		return "", false
	}
	return t, true
}

// irisTriggerClaims is the system principal a triggered run acts as: bound to
// exactly tenant, read-only role, no API-key scopes. principalTenant answers
// (tenant, false) for it — never cross-tenant.
func irisTriggerClaims(tenant string) jwtClaims {
	return jwtClaims{Sub: irisTriggerSystemSub, Role: RoleReadOnly, Tenant: tenant}
}

// irisTriggerModelReady reports whether an AI model can be reached for the
// tenant right now (a provider whose breaker is open, or none configured,
// answers false). s.irisTriggerModelCheck overrides it in tests.
func (s *server) irisTriggerModelReady(ctx context.Context, claims jwtClaims) bool {
	if s.irisTriggerModelCheck != nil {
		return s.irisTriggerModelCheck(ctx, claims)
	}
	_, key, _, skipped := s.firstUsableProvider(ctx, claims)
	if key == "" && skipped != nil {
		logInfo("iris.trigger", "no AI model usable for a triggered run", map[string]any{"tenant": claims.Tenant, "reason": skipped.Error()})
	}
	return key != ""
}

// irisTriggerRun admits and runs one triggered investigation. The returned run
// has an empty Status when nothing was recorded (the workspace has not turned
// triggered investigations on, or is not entitled to AI investigations).
func (s *server) irisTriggerRun(ctx context.Context, tr iristrigger.Trigger, ev *iristrigger.IncidentEvent, now time.Time) (iristrigger.Run, error) {
	if s.irisTriggers == nil {
		return iristrigger.Run{}, nil
	}
	tenant, ok := irisTriggerTenant(tr.TenantID)
	if !ok {
		return iristrigger.Run{}, fmt.Errorf("iris trigger %s has no customer workspace", tr.ID)
	}
	base := iristrigger.Run{TriggerID: tr.ID, TriggerName: tr.Name}
	if ev != nil {
		base.IncidentID, base.DedupeKey = ev.IncidentID, iristrigger.IncidentKey(ev.IncidentID)
	} else {
		base.DedupeKey = tr.ScheduleSlot(now)
	}
	set, err := s.irisTriggers.Settings(ctx, tenant)
	if err != nil {
		return iristrigger.Run{}, fmt.Errorf("settings: %w", err)
	}
	claims := irisTriggerClaims(tenant)
	if !set.Enabled || !aiEnabled() || !s.aiEntitled(claims, aientitlement.Investigate) {
		return iristrigger.Run{}, nil // state, not history: the settings page says why
	}
	skip := func(reason string) (iristrigger.Run, error) {
		r := base
		r.Reason, r.Summary = reason, iristrigger.SkipText(reason)
		out, err := s.irisTriggers.Skip(ctx, tenant, r, now)
		if errors.Is(err, iristrigger.ErrDuplicate) {
			return iristrigger.Run{}, nil
		}
		return out, err
	}
	used, err := s.irisTriggers.TokensToday(ctx, tenant, now)
	if err != nil {
		return iristrigger.Run{}, fmt.Errorf("tokens today: %w", err)
	}
	if used >= set.MaxTokensPerDay || (s.aiToolBudget != nil && !s.aiToolBudget.Allow(tenant, s.dailyTokensFor(tenant))) {
		return skip(iristrigger.SkipTokenCap)
	}
	if !s.irisTriggerModelReady(ctx, claims) {
		return skip(iristrigger.SkipModelUnavailable)
	}
	run, err := s.irisTriggers.Admit(ctx, tenant, base, set.MaxRunsPerDay, now)
	switch {
	case errors.Is(err, iristrigger.ErrDuplicate):
		return iristrigger.Run{}, nil
	case err != nil:
		return iristrigger.Run{}, fmt.Errorf("admit: %w", err)
	case run.Status != iristrigger.RunRunning:
		return run, nil // skipped at the daily run cap, recorded
	}
	return s.irisTriggerExecute(ctx, claims, tr, ev, run, set.MaxTokensPerDay-used)
}

// irisTriggerExecute runs the admitted investigation as the system principal
// and closes the run.
func (s *server) irisTriggerExecute(ctx context.Context, claims jwtClaims, tr iristrigger.Trigger, ev *iristrigger.IncidentEvent, run iristrigger.Run, tokensLeft int) (iristrigger.Run, error) {
	tenant := claims.Tenant
	finish := func(status, reason, invID string, tokens int, summary string) (iristrigger.Run, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		at := time.Now().UTC()
		if err := s.irisTriggers.Finish(fctx, tenant, run.ID, status, reason, invID, tokens, summary, at); err != nil {
			return run, fmt.Errorf("finish: %w", err)
		}
		run.Status, run.Reason, run.InvestigationID, run.Tokens, run.Summary, run.FinishedAt = status, reason, invID, tokens, summary, &at
		return run, nil
	}
	r, err := http.NewRequestWithContext(context.WithValue(ctx, userCtxKey, claims), http.MethodPost, "/internal/iris/trigger", nil)
	if err != nil {
		return finish(iristrigger.RunFailed, "internal", "", 0, "The investigation could not start.")
	}
	r.RemoteAddr = "iris-trigger"
	budget := ai.DefaultInvestigationBudget()
	if tokensLeft > 0 && tokensLeft < budget.MaxTokens {
		budget.MaxTokens = tokensLeft
	}
	ui := map[string]string{}
	if ev != nil && ev.DeviceID != "" {
		ui["device_id"] = ev.DeviceID
	}
	ans := s.newOrchestrator(r, claims).Investigate(ctx, s.aiPrincipal(claims), iristrigger.DefaultQuestion(tr, ev), ui, budget)
	trace := ans.Investigation
	if trace == nil {
		return finish(iristrigger.RunFailed, "internal", "", 0, "The investigation returned no trace.")
	}
	switch {
	case trace.Status == ai.InvestigationStatusRefused:
		return finish(iristrigger.RunSkipped, iristrigger.SkipNotEntitled, "", trace.Used.Tokens, iristrigger.SkipText(iristrigger.SkipNotEntitled))
	case ans.Mode == ai.ModeUnavailable:
		return finish(iristrigger.RunSkipped, iristrigger.SkipModelUnavailable, "", trace.Used.Tokens, iristrigger.SkipText(iristrigger.SkipModelUnavailable))
	}
	invID := s.irisTriggerHoldTrace(ctx, tenant, *trace)
	summary := irisTriggerSummary(trace.Status, ans.Text)
	s.irisTriggerAttach(ctx, tenant, tr, ev, invID, summary)
	s.irisTriggerAnnounce(tenant, tr, ev, run, summary)
	return finish(iristrigger.RunDone, trace.Status, invID, trace.Used.Tokens, summary)
}

// irisTriggerHoldTrace stores the trace under a fresh id in the run's tenant,
// so an operator opens it from the run history like any investigation. A
// trace that cannot be held keeps no id; the failure is logged.
func (s *server) irisTriggerHoldTrace(ctx context.Context, tenant string, tr ai.InvestigationTrace) string {
	if s.aiInvestigations == nil {
		return ""
	}
	id, err := aidecision.NewID()
	if err != nil {
		logError("iris.trigger", "no id — this triggered investigation's trace is not held", errf(err))
		return ""
	}
	tr.ID = id
	hctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), aiHypothesesHoldTimeout)
	defer cancel()
	if err := s.aiInvestigations.Put(hctx, tenant, tr); err != nil {
		logError("iris.trigger", "trace hold failed", map[string]any{"tenant": tenant, "error": err.Error()})
		return ""
	}
	return id
}

// irisTriggerSummary is the run's one-line outcome: the investigation's
// status in words, then the start of Iris's answer.
func irisTriggerSummary(status, text string) string {
	lead := map[string]string{
		ai.InvestigationStatusConcluded:    "Iris found a supported explanation.",
		ai.InvestigationStatusInconclusive: "Iris gathered evidence but could not support one explanation.",
		ai.InvestigationStatusNoEvidence:   "Iris found nothing it could read for this scope.",
	}[status]
	if lead == "" {
		lead = "Iris finished the investigation."
	}
	body := strings.Join(strings.Fields(text), " ")
	if r := []rune(body); len(r) > 280 {
		body = string(r[:279]) + "…"
	}
	if body == "" {
		return lead
	}
	return lead + " " + body
}

// irisTriggerAttach adds the result to the incident's timeline as a note from
// Iris, in the incident's own tenant.
func (s *server) irisTriggerAttach(ctx context.Context, tenant string, tr iristrigger.Trigger, ev *iristrigger.IncidentEvent, invID, summary string) {
	if ev == nil || s.incidents == nil {
		return
	}
	note := fmt.Sprintf("Iris investigated this incident automatically (trigger %q). %s", tr.Name, summary)
	if invID != "" {
		note += " Open the full trace in Iris → recent investigations (" + invID + ")."
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.incidents.AddNote(actx, tenant, false, ev.IncidentID, "iris", note); err != nil {
		logError("iris.trigger", "result not attached to the incident", map[string]any{
			"tenant": tenant, "incident_id": ev.IncidentID, "error": err.Error()})
	}
}

// irisTriggerAnnounce posts the outcome on the workspace's own Slack or Teams lane
// (never PagerDuty: a finished investigation is something to read, not a page).
func (s *server) irisTriggerAnnounce(tenant string, tr iristrigger.Trigger, ev *iristrigger.IncidentEvent, run iristrigger.Run, summary string) {
	subject := "the schedule \"" + tr.Name + "\""
	if ev != nil {
		subject = incidentDisplayID(ev.IncidentID) + " (trigger \"" + tr.Name + "\")"
	}
	n := s.tenantWatch.Notice(tenant, models.Alert{
		ID: "iris-trigger-run:" + run.ID, Rule: "iris_investigation", Severity: "info",
		Summary: "Iris investigated " + subject + ": " + summary, FiredAt: time.Now().UTC(),
	})
	if n == 0 {
		logInfo("iris.trigger", "result not announced: the workspace has no Slack or Teams lane opted into watch alerts", map[string]any{"tenant": tenant, "run": run.ID})
	}
}

// incidentDisplayID is the operator's handle for an incident (INC-3FA2C1).
func incidentDisplayID(id string) string { return incident.DisplayID(id) }

// irisTriggersOnIncident is called once when an incident is CREATED. Matching
// incident triggers are queued (bounded); nothing runs on the alert path.
func (s *server) irisTriggersOnIncident(inc Incident, deviceID string) {
	if s.irisTriggers == nil {
		return
	}
	tenant, ok := irisTriggerTenant(inc.TenantID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	set, err := s.irisTriggers.Settings(ctx, tenant)
	if err != nil {
		logError("iris.trigger", "settings unread — incident triggers not evaluated", map[string]any{"tenant": tenant, "error": err.Error()})
		return
	}
	if !set.Enabled {
		return
	}
	trigs, err := s.irisTriggers.List(ctx, tenant)
	if err != nil {
		logError("iris.trigger", "triggers unread — incident triggers not evaluated", map[string]any{"tenant": tenant, "error": err.Error()})
		return
	}
	ev := iristrigger.IncidentEvent{IncidentID: inc.ID, Severity: inc.Severity, Title: inc.Title, Rule: inc.SourceID, DeviceID: deviceID}
	needFacts := false
	for _, t := range trigs {
		if t.Enabled && t.Kind == iristrigger.KindIncident && (t.Filter.Site != "" || t.Filter.Role != "") {
			needFacts = true
		}
	}
	if needFacts && deviceID != "" {
		ev.Site, ev.Role = s.irisTriggerDeviceFacts(ctx, tenant, deviceID)
	}
	for _, t := range trigs {
		if t.Matches(ev) {
			e := ev
			s.irisTriggerEnqueue(irisTriggerJob{trigger: t, event: &e})
		}
	}
}

// irisTriggerDeviceFacts reads the firing device's site and role from the
// tenant's OWN inventory (the system principal's view); a device the tenant
// does not hold reads as unknown.
func (s *server) irisTriggerDeviceFacts(ctx context.Context, tenant, deviceID string) (site, role string) {
	claims := irisTriggerClaims(tenant)
	for _, d := range s.visibleDevicesFor(claims) {
		if d.ID != deviceID {
			continue
		}
		site = sotSiteFor(d, s.geoAssignments(tenant, false))
		role = strings.TrimSpace(d.Labels["role"])
		if role == "" {
			role = s.deviceRoleIndex(ctx, claims)[d.ID].Role
		}
		return site, role
	}
	return "", ""
}

// irisTriggerEnqueue hands a run to the workers without blocking; a full queue
// is logged and the run is not taken (the next incident or slot is).
func (s *server) irisTriggerEnqueue(j irisTriggerJob) bool {
	if s.irisTriggerJobs == nil {
		return false
	}
	select {
	case s.irisTriggerJobs <- j:
		return true
	default:
		logWarn("iris.trigger", "triggered-investigation queue full — this run was not queued", map[string]any{
			"tenant": j.trigger.TenantID, "trigger": j.trigger.ID})
		return false
	}
}

// irisTriggerWorker drains the queue until ctx ends.
func (s *server) irisTriggerWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-s.irisTriggerJobs:
			rctx, cancel := context.WithTimeout(ctx, irisTriggerRunTimeout)
			run, err := s.irisTriggerRun(rctx, j.trigger, j.event, time.Now())
			cancel()
			if err != nil {
				logError("iris.trigger", "triggered investigation failed", map[string]any{
					"tenant": j.trigger.TenantID, "trigger": j.trigger.ID, "error": err.Error()})
				continue
			}
			if run.Status != "" {
				logInfo("iris.trigger", "triggered investigation", map[string]any{
					"tenant": j.trigger.TenantID, "trigger": j.trigger.ID, "run": run.ID,
					"status": run.Status, "reason": run.Reason, "tokens": run.Tokens})
			}
		}
	}
}

// irisTriggerScheduleLoop queues the schedule triggers that are due, every
// tick, until ctx ends. The dedupe slot makes a second tick (or replica) in
// the same interval a no-op.
func (s *server) irisTriggerScheduleLoop(ctx context.Context, every time.Duration) {
	if s.irisTriggers == nil {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			due, err := s.irisTriggers.DueSchedules(ctx, now)
			if err != nil {
				logError("iris.trigger", "due schedules unread", errf(err))
				continue
			}
			for _, tr := range due {
				s.irisTriggerEnqueue(irisTriggerJob{trigger: tr})
			}
		}
	}
}

// ── /api/ai/investigation-triggers ─────────────────────────────────────────
//
//	GET    /api/ai/investigation-triggers           settings, triggers, recent runs
//	POST   /api/ai/investigation-triggers           create a trigger
//	PUT    /api/ai/investigation-triggers/settings  the workspace switch + caps
//	PUT    /api/ai/investigation-triggers/{id}      {"enabled": bool}
//	DELETE /api/ai/investigation-triggers/{id}
//	GET    /api/ai/investigation-triggers/runs      recent runs
//
// Reads need administration:read; every change needs administration:admin
// AND ai.investigate for the caller (a workspace not entitled to AI
// investigations cannot arm a trigger). The tenant is the token's: the
// platform owner's all-tenants view is refused (choose a workspace), an
// as_tenant on a request is ignored, and another tenant's id is 404.
func (s *server) handleAIInvestigationTriggers(w http.ResponseWriter, r *http.Request) {
	if s.irisTriggers == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("triggered investigations are not available on this deployment"))
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/ai/investigation-triggers"), "/")
	level := LevelRead
	if r.Method != http.MethodGet {
		level = LevelAdmin
	}
	claims, ok := s.requirePerm(w, r, "administration", level)
	if !ok {
		return
	}
	tenant, cross := principalTenant(claims)
	if cross {
		writeError(w, http.StatusBadRequest, errors.New("choose a workspace first: triggered investigations belong to one workspace"))
		return
	}
	if _, ok := irisTriggerTenant(tenant); !ok {
		writeError(w, http.StatusBadRequest, errors.New("triggered investigations belong to a customer workspace"))
		return
	}
	if r.Method != http.MethodGet && !s.requireAIEntitlement(w, claims, aientitlement.Investigate) {
		return
	}
	ctx := r.Context()
	switch {
	case rest == "" && r.Method == http.MethodGet:
		s.irisTriggerOverview(w, r, claims, tenant)
	case rest == "" && r.Method == http.MethodPost:
		var body iristrigger.Trigger
		if !irisTriggerDecode(w, r, &body) {
			return
		}
		body.Enabled = true
		tr, err := s.irisTriggers.Create(ctx, tenant, claims.Sub, body, time.Now())
		if !s.irisTriggerStoreErr(w, err) {
			return
		}
		s.irisTriggerAudit(r, claims, "create", map[string]any{"trigger": tr.ID, "kind": string(tr.Kind)})
		writeJSON(w, http.StatusCreated, tr)
	case rest == "settings" && r.Method == http.MethodPut:
		var body iristrigger.Settings
		if !irisTriggerDecode(w, r, &body) {
			return
		}
		if err := s.irisTriggers.PutSettings(ctx, tenant, body); !s.irisTriggerStoreErr(w, err) {
			return
		}
		s.irisTriggerAudit(r, claims, "settings", map[string]any{"enabled": body.Enabled,
			"max_runs_per_day": body.MaxRunsPerDay, "max_tokens_per_day": body.MaxTokensPerDay})
		writeJSON(w, http.StatusOK, body)
	case rest == "runs" && r.Method == http.MethodGet:
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")) // discard: a bad or absent limit reads as the default
		if limit == 0 {
			limit = 20
		}
		runs, err := s.irisTriggers.Runs(ctx, tenant, limit)
		if !s.irisTriggerStoreErr(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
	case iristrigger.ValidID(rest) && r.Method == http.MethodPut:
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if !irisTriggerDecode(w, r, &body) {
			return
		}
		if body.Enabled == nil {
			writeError(w, http.StatusBadRequest, errors.New(`send {"enabled": true} or {"enabled": false}`))
			return
		}
		tr, err := s.irisTriggers.SetEnabled(ctx, tenant, rest, *body.Enabled, time.Now())
		if !s.irisTriggerStoreErr(w, err) {
			return
		}
		s.irisTriggerAudit(r, claims, "enable", map[string]any{"trigger": tr.ID, "enabled": tr.Enabled})
		writeJSON(w, http.StatusOK, tr)
	case iristrigger.ValidID(rest) && r.Method == http.MethodDelete:
		if err := s.irisTriggers.Delete(ctx, tenant, rest); !s.irisTriggerStoreErr(w, err) {
			return
		}
		s.irisTriggerAudit(r, claims, "delete", map[string]any{"trigger": rest})
		w.WriteHeader(http.StatusNoContent)
	case rest != "" && rest != "settings" && rest != "runs" && !iristrigger.ValidID(rest):
		writeError(w, http.StatusNotFound, errors.New("not found"))
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

// irisTriggerOverview is the settings page's one read: the workspace switch
// and caps, its triggers, the recent runs, today's use, and whether the
// prerequisites (AI investigations, durable storage) hold.
func (s *server) irisTriggerOverview(w http.ResponseWriter, r *http.Request, claims jwtClaims, tenant string) {
	ctx := r.Context()
	set, err := s.irisTriggers.Settings(ctx, tenant)
	if !s.irisTriggerStoreErr(w, err) {
		return
	}
	trigs, err := s.irisTriggers.List(ctx, tenant)
	if !s.irisTriggerStoreErr(w, err) {
		return
	}
	runs, err := s.irisTriggers.Runs(ctx, tenant, 20)
	if !s.irisTriggerStoreErr(w, err) {
		return
	}
	used, err := s.irisTriggers.TokensToday(ctx, tenant, time.Now())
	if !s.irisTriggerStoreErr(w, err) {
		return
	}
	_, durable := s.irisTriggers.(*iristrigger.PGStore)
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":          set,
		"triggers":          trigs,
		"runs":              runs,
		"tokens_today":      used,
		"investigations_on": aiEnabled() && s.aiEntitled(irisTriggerClaims(tenant), aientitlement.Investigate),
		"durable":           durable,
		"limits": map[string]int{
			"max_triggers": iristrigger.MaxTriggersPerTenant, "min_every_minutes": iristrigger.MinEveryMinutes,
			"max_every_minutes": iristrigger.MaxEveryMinutes, "max_runs_per_day": iristrigger.MaxRunsPerDayCap,
			"max_tokens_per_day": iristrigger.MaxTokensPerDayCap,
		},
	})
}

// irisTriggerDecode reads a bounded JSON body and refuses unknown fields (a
// tenant, author or id in the body is a request to be refused, not ignored).
func irisTriggerDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, irisTriggerBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("the request body is not a valid trigger request"))
		return false
	}
	return true
}

// irisTriggerStoreErr writes the store error's status; true means no error.
func (s *server) irisTriggerStoreErr(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, iristrigger.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
	case errors.Is(err, iristrigger.ErrTooMany):
		writeError(w, http.StatusConflict, fmt.Errorf("a workspace can have up to %d triggers", iristrigger.MaxTriggersPerTenant))
	case errors.Is(err, iristrigger.ErrInvalid):
		writeError(w, http.StatusBadRequest, err)
	default:
		logError("iris.trigger", "store", errf(err))
		writeError(w, http.StatusInternalServerError, errors.New("triggered investigations could not be read or saved"))
	}
	return false
}

func (s *server) irisTriggerAudit(r *http.Request, claims jwtClaims, action string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	tenant, cross := principalTenant(claims)
	if detail == nil {
		detail = map[string]any{}
	}
	detail["action"] = "iris_trigger_" + action
	s.audit.Record(AuditEvent{
		Time: time.Now().UTC(), Actor: claims.Sub, Tenant: tenant, Cross: cross,
		Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow", Detail: detail,
	})
}
