<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Iris — natural-language platform: gap analysis and the one merged implementation plan

**Date:** 2026-09-26 · **Status:** implementation plan of record for Iris AI (tracker row 337)
**Inputs (both owner prompts, merged into ONE project):**
- **Part 1** — `Correlix-Ai-Iris-Part1.md` (62 sections): the AI-native platform — read-only investigator,
  evidence/RCA contract, Environment Context, runbooks + tests, tool gateway, model gateway/router,
  decision ledger, policy/approval, evaluation, incident replay, MCP.
- **Part 2** — `Iris-Ai-Enhancements.md` (71 parts): natural-language operations — typed Query AST,
  semantic schema catalog, schema/example RAG, entity resolution, conversation state and follow-ups,
  Change Intelligence, presentation plans (chart/timeline/table/diff), streaming progress.
- **Owner goal (2026-09-26):** *"this will be AI chatbot answering all the questions and goal is
  question can be answered any way related to the product."* → a third track, **product knowledge**
  (§G), sits beside the operational one.

**Relationship to the design of record.** `docs/design/IRIS_AI_DESIGN.md` (2026-09-21) remains the
**architecture** of record; this document is the **implementation plan** of record. Part 1 is ~70 %
the same material as `/var/tmp/AiStratgey.md`, which that design already absorbed — so Part 1 is not
re-designed here: every Part 1 section is *mapped* to the code and to the design's 20-item plan, and
only its genuinely unaddressed asks become new items. Part 2 is new — no prior code, branch or
document covers it (verified 2026-09-26: no `QueryAST`, schema catalog, conversation state or change
ledger exists anywhere in the tree or in git history). Part 1 §59 asks for `docs/architecture/ai-platform.md`;
that content already exists as `IRIS_AI_DESIGN.md` and is **not duplicated** — this file is the one
new architecture document.

**Binding constraints (restated, not reopened — `IRIS_AI_DESIGN.md` §10):** device writes are
structurally impossible (owner 2026-09-05); no model-callable `execute_runbook`; no fine-tuning or
proprietary model; stdlib-first Go with the CLAUDE.md §6 allowlist; §3a isolation + an isolation test
for every new store; §15 OWASP-LLM; network-first, not a SIEM/APM.

---

## 1. Method and what was found

Audit on HEAD `fc1f96eb` (three bounded research passes — AI runtime, data substrate, frontend +
product corpus — each claim spot-checked against the code before it entered this document).

**Status vocabulary:** **SHIPPED** · **PARTIAL** (exists, needs extension) · **IN-FLIGHT** (code written
2026-09-21, never committed — recovered onto `iris/nl-platform`) · **DESIGNED** (design of record only)
· **MISSING** · **DECLINED** (owner decision on record; overridable only by the owner).

**Uncommitted work recovered, not rebuilt.** Two abandoned worktrees held design items 9, 10 and 19:
- item 9 (model tiers wired to `RouteFor`) — complete + tested; landed first (N-A1).
- item 10 (`get_recent_changes`/`get_config_diff`, `ai/config_changes.go`, 449 lines) — **inert**: the
  server never populated the `RecentChanges`/`ConfigDiff` seams, so the tools never registered; no
  tests, no §3a isolation test (N-A2 finishes it).
- item 19 (`internal/aiscore`, ~1,100 lines) — zero tests and no `ScoreSink` wired (N-A3 finishes it).

### 1.1 The eight findings that shape the plan

1. **There is no server-side conversation.** `/api/ai/ask` takes `{question, context}` only
   (`ai_handlers.go:101-104`); copilot history is client-supplied **including assistant turns**
   (`ai/llm_transport.go:41-66`) — a forgeable-history injection path; the UI keeps history in
   component state and loses it when the drawer closes (`Opsis.tsx:165`, `OpsisDrawer.tsx:85`).
   Follow-ups ("who changed it?") are therefore impossible today.
2. **Two brains with disjoint tools.** The model-driven copilot loop sees `Tools()+search_docs` only
   (`copilot.go:249-250`); the grounded engine sees the Phase-A tools but not `search_docs`
   (`ai_handlers.go:185-190`). By default the copilot path is off (`FEATURE_COPILOT`, `copilot.go:107`).
3. **Intent is a regex cascade** (`ai/orchestrator.go:202-338`) ending in a capability clarification —
   "any question" dead-ends. No structured (JSON-schema) model output exists anywhere.
4. **Answers are strings** (`Timeline []string`, `ai/schemas.go:186`) — the UI cannot chart, table or
   diff anything. `ContradictingEvidence`/`ItsmNote` are declared and never populated (`schemas.go:188,191`).
   *(Closed 2026-11-30, tracker 336: contradicting evidence is filled by `splitEvidence` and shown as
   "Evidence against this cause" in the Iris answer; `ItsmNote` was removed.)*
5. **No query layer for Iris.** Stores are tenant-scoped at the database (VM `extra_filters` via
   `metricsScopeFiltersFor` `metrics_query.go:115`; CH row policies via `chTenantScopeFor`
   `clickhouse_client.go:384`; OS `oslog.TenantFilter`; PG RLS) — a solid foundation — but queries are
   hand-written strings; there is no typed builder, no semantic catalog, no alias table.
6. **A normalized change ledger exists and nothing feeds it.** `dem_change_events`
   (`migrations/0044_dem_experience.sql:59`, `experience.ChangeEvent` with actor/before/after) has one
   writer, a manual POST. Syslog `CONFIG_I` is shadowed (`correlation/parser_rules.py:524`); config
   versions carry no actor; no ticket reference exists anywhere.
7. **No decision ledger, no cost truth, no retry.** One log line per question, provider name but no
   model id, no args/result hashes, answer not persisted; tokens estimated (chars/4) and metered only
   in the agent loop (`copilot_agent.go:115`); provider errors fall through with no backoff (CLAUDE.md §9).
8. **Product knowledge is BM25 over 147 embedded pages** with no stemming (`ai/kb.go:302-315`);
   hit@3 = 0.91 vs a 0.90 floor (tracker 335); ~15 nav areas have no or thin coverage; `ProductKB` is
   dead code (tracker 336). Iris cannot yet answer "any product question" reliably.

---

## 2. Part 1 — section-by-section compliance matrix

Evidence paths are relative to `src/backend/` unless prefixed. "Closes in" names the plan item (§5).

| § | Requirement | Status | Evidence / note | Closes in |
|---|---|---|---|---|
| 1 | Competitive target (Kentik/Dynatrace strengths; seam differentiators) | PARTIAL | Seam model, grounded verdict gate shipped (`IRIS_AI_DESIGN.md` §4, §6). NL analytics, change correlation, visible progress missing | whole plan |
| 2 | Don't build the AI layer first — substrate check | PARTIAL | Substrate strong but under-populated on lab: 98 % undirected edges (tracker 334). Circuit series now carry `device` + `tenant_id` and reach their owning tenant (N-B5, 2026-11-09); `probe_*`/`synthetic_*` targets are platform-configured with no tenant owner and stay platform-only; a workspace's own Digital Experience checks answer probe loss/latency for it (N-B5, 2026-11-15) | 334 |
| 3 | Canonical entity model, stable ids | SHIPPED | 16 `EntityType`s enum-pinned Python↔ClickHouse (`correlation/signals.py:199`, `internal/chschema/corr_schema.go:80`) | — |
| 4 | Deterministic entity resolution + provenance | PARTIAL | IP/ifIndex→device only (`correlation/entity_resolver.py:44`); no name/alias resolution | N-C2 |
| 5 | Ingest-time enrichment (site, role, provider, criticality…) | PARTIAL | Pipeline honest, population empty on lab (334); no criticality/business-service tags | N-F1 (criticality kind), 334 |
| 6 | Telemetry contract (tenant/entity/source/ts/type/measure/unit/quality/provenance) | PARTIAL | `corr_signals` carries most; unit/quality are not uniform across VM series | N-C1 (catalog records unit/quality per metric) |
| 7 | Detection classes, not the LLM | PARTIAL | CUSUM change-point shipped; seasonal baselines shipped for Iris answers (N-H6 PR 1/2, 2026-11-19) and counted in the engine as a SHADOW only (step 4, `CORR_SEASONAL_SHADOW`, decision-neutral); the engine acting on them (step 5) is owner-gated | design item 18 → N-H6 |
| 8 | Preserve existing correlation | SHIPPED | Grounded edges, seams, 103 signatures; nothing in this plan touches the engine's decision path | — |
| 9 | EvidenceItem / EvidenceBundle | PARTIAL | `ai.EvidenceItem{citation_id,kind,text,href}` (`ai/tools.go:89-111`); lacks tenant, source, window, query, provenance, quality, integrity hash | N-B1 |
| 10 | Evidence correlation across dimensions; compact structures | SHIPPED | Engine cross-modality reinforcement; compact evidence already sent, not raw dumps | — |
| 11 | Deterministic RCA; model never manufactures the score | SHIPPED | `confidence = coverage × graph_support × direction` gate; verdict-honesty post-check (`ai/verify.go`) | — |
| 12 | Contradictory evidence surfaced | PARTIAL | Engine computes `contradictions` (`correlation/scoring.py:177-245`); reaches the model as text; typed `ContradictingEvidence` never filled | N-B1 |
| 13 | Hypothesis model PROPOSED/TESTING/SUPPORTED/REJECTED/INCONCLUSIVE | PARTIAL | Engine ranked hypotheses parsed (`ai/evidence_language.go:45-67`); no Iris investigation-hypothesis state | N-B3 |
| 14 | Causal chain with OBSERVED/INFERRED/DERIVED/USER_DEFINED | PARTIAL | `causal_chain` in hypothesis blob + `buildCausalChainView` (`rca_postmortem.go:110`); no relationship-provenance label | N-B1 |
| 15 | Environment Context (tenant, versioned, audited, rollback, authorship) | DESIGNED | Org Context Store, design item 6 (`IRIS_FINAL_DESIGN_2026-09-21.md` §1); 5 closed kinds do not cover Part 1's criticality, carriers, address/routing conventions, terminology | N-F1 |
| 16 | Three context scopes (always-on / retrieved / live) | PARTIAL | Live evidence = turn evidence (shipped); always-on = Org Context (designed); retrieved = docs/KB only | N-F1, N-F3 |
| 17 | Investigative runbooks (versioned, audit, rollback, ownership, tenant, search, associations) | PARTIAL | 13 compiled skills are investigative runbooks (`ai/skills/`); tenant authoring = design item 7; associations (alert/signature/entity/incident) + search missing | N-F2 |
| 18 | Runbook tests (tools, evidence, prohibited tools, hypotheses, outcome) | PARTIAL | 66 skill cases, loader-required (`ai/skill_cases.go`); no prohibited-tool / expected-hypothesis assertions; not re-run on model/prompt change | N-F2, N-H2 |
| 19 | Controlled learning loop (no self-learning) | PARTIAL | Thumbs rating promotes investigation memory (`ai_handlers.go:372-390`); no review→version→test path for context/runbook updates | N-F5 |
| 20 | Historical incident intelligence, hybrid search | MISSING | Only recurrence ranking (`timeintel_reliability.go:339`) and investigation memory recall | N-F4 |
| 21 | Read-only Iris Investigator workflow | PARTIAL | Skill chain + grounded engine shipped; no entity binding from NL, no plan/hypothesis loop, no Environment Context, no runbook retrieval | N-I1 |
| 22 | Typed tool registry with in/out schema, tenant, perms, risk, timeout, rate limit, audit | PARTIAL | 27 tools, input JSON-Schema (`ai/toolspec.go:252`); one generic output shape; no per-tool timeout/rate limit; audit = log line. Absent tools: get_service_dependencies, query_sdwan, get_configuration, compare_time_windows, compare_paths, get_environment_context, get_blast_radius, get_causal_chain, run_* | N-A8, N-B2, N-C5, N-I3 |
| 23 | Never generic execution | SHIPPED | No shell/cli/ssh/http tool; policy hard-denies write/execute (`ai/policy.go:86-97`) | — |
| 24 | NL → intent → structured query → validation → authz → engine | MISSING | Nothing; see Part 2 §3–18 | N-C1…C6 |
| 25 | Tool Gateway validates tenant/user/role/cap/perm/schema/scope/risk/rate/timeout/audit | PARTIAL | `PolicyEngine.EvaluateTool` at manifest + execution (`copilot_agent.go:196`); rate/timeout/target-scope/audit-record missing | N-A8, N-A6 |
| 26 | Tool risk tiers 1–5 | PARTIAL | `CapRead` only in use; tier 2 = `CapProbe` (design 14) missing; tier 3 = ApprovalGate (design 15); tiers 4–5 **DECLINED** (device writes prohibited) | N-I3, N-I4 |
| 27 | Modes OBSERVE/INVESTIGATE/RECOMMEND/ACT | PARTIAL | Answer modes cover observe/investigate; recommend = next-actions only; ACT = none (by design until N-I4) | N-I1, N-I7, N-I4 |
| 28 | Model Gateway (provider, model, region, creds, retry, timeout, structured output, tokens, cost, prompt version, redaction) | PARTIAL | Provider chain + BYO keys + redaction shipped; retry/backoff, structured output, real token/cost accounting, prompt versioning missing | N-A4 |
| 29 | Model Router by task | DONE | `TieredLLMClient`, per-tenant `model_fast`/`model_strong`, settings UI (N-A1) | — |
| 30 | Operational investigation trace, no chain-of-thought | PARTIAL | "Investigated N sources" after the fact, free-form path only (`Opsis.tsx:775`); no plan/queries/hypotheses view, no streaming | N-E2, N-E3 |
| 31 | Standard Iris RCA result contract | PARTIAL | Data exists across `corr_objects` + rca-report; no single typed contract for Iris | N-B1 |
| 32 | Ownership from deterministic metadata | SHIPPED | Hypothesis `owner` + seam owners (`internal/tenant/governance.go:64`); exposed as a tool in N-B2 | N-B2 |
| 33 | Change correlation (temporal ≠ causal) | PARTIAL | Engine rule: a change can corroborate, never confirm (INVARIANTS 402-403); cloud onset-anchored change read (`cloud_investigation_changes.go:160`); network ledger fed by config capture + Correlix audit (2026-09-27) and, through the signal bridge, device traps and cloud audit (2026-11-09); syslog stays shadow and Versa is refused until their evidence exists | N-D2 (rest), N-D3 |
| 34 | Deterministic blast radius | PARTIAL | `affected` JSON + `app_impact` on `corr_objects`; no tool, no user counts | N-B2 |
| 35 | Append-only decision ledger (events, model/tool version, arg/result hashes) | MISSING | Log lines only (`ai_handlers.go:172-176`) | N-A6 |
| 36 | Prompt-injection channel separation | SHIPPED | Non-overridable data fence at 5 rendering boundaries (commercial item 4); extended to new channels in N-C5/N-F3 | — |
| 37 | TenantContext/ActorContext everywhere; tenant-bound evidence ids, caches | PARTIAL | Principal carries tenant; evidence ids not tenant-bound; no retrieval caches yet | N-B1, N-C7 |
| 38 | Runbook execution safety chain | DESIGNED | ApprovalGate[T] five gates (design 15); device path DECLINED | N-I4 |
| 39 | No free-text execution; typed runbook params | SHIPPED | Skill args from closed vocabularies; no free-text execution path | — |
| 40 | Policy decisions ALLOW/DENY/REQUIRE_APPROVAL/DRY_RUN_ONLY | PARTIAL | allow/deny today | N-I4 |
| 41 | Atomic entitlements (ai.chat, ai.investigate, …), pricing external | MISSING | Coarse env flags (`FEATURE_AI`, `FEATURE_COPILOT`, `FEATURE_AI_TOOLS`) | N-A7 |
| 42 | MCP as an adapter over the gateway, read-only first | DESIGNED | Design item 17 | N-I5 |
| 43 | Evaluation corpus from resolved incidents, lab, synthetic, signatures | PARTIAL | 62 golden QA, 116 correlation fixtures, 66 skill cases; no NL-query or end-to-end answer corpus | N-C6, N-H1 |
| 44 | Per-layer scorecard | IN-FLIGHT | Item 19 recovered (`internal/aiscore`), unwired | N-A3 |
| 45 | Primary KPI: time to evidence-backed diagnosis | MISSING | Not measured | N-A3 |
| 46 | Incident Replay | MISSING | Engine replay-determinism exists for correlation; no Iris replay | N-H2 |
| 47 | Golden incident corpus incl. adversarial cases | PARTIAL | Correlation fixtures cover many classes; no Iris-level corpus with coincident-change / cross-tenant-alias / log-injection cases | N-H1 |
| 48 | Release gates before Investigator | MISSING (as gates) | Encoded as CI checks in N-H5 | N-H5 |
| 49 | Release gates before ACT | DESIGNED | ApprovalGate gates + kill switch | N-I4 |
| 50 | Milestone 1: read-only investigator | PARTIAL | See §21 | Phases A–E |
| 51 | Milestone 2: organizational intelligence | PARTIAL | See §15–19 | Phase F |
| 52 | Milestone 3: domain intelligence | PARTIAL | Seasonal detection, blast radius, ownership tool | N-B2, N-H6 |
| 53 | Milestone 4: low-risk product automation | DESIGNED | Two product/ticket write tools | N-I4 |
| 54 | Milestone 5: operational runbooks, limited autonomy, MCP writes | DECLINED (device) / DEFERRED (MCP writes) | Owner 2026-09-05; `IRIS_AI_DESIGN.md` §5.4–5.5 | — |
| 55 | Differentiators (seams, inspectable RCA, contradictions, runbook tests, replay, verified remediation, model neutrality) | PARTIAL | Seams/inspectable RCA/model neutrality shipped; contradictions (N-B1), replay (N-H2) | as listed |
| 56 | Reference UX ("Why is Salesforce slow in Dallas?") | MISSING | Needs alias resolution, NL query, RCA contract, presentation | Phases B–E |
| 57 | Reuse existing infra; no new services | COMPLIANT | Plan adds no service; Postgres/CH/VM/OS reused; no vector DB | — |
| 58 | Logical components (not microservices) | PARTIAL | Mapping in §4 | — |
| 59 | `docs/architecture/ai-platform.md` | SATISFIED BY | `docs/design/IRIS_AI_DESIGN.md` (not duplicated) + this file | — |
| 60 | Phase sequence 0–20 | ADOPTED | Folded into §5 ordering | — |
| 61 | Never-do list | COMPLIANT | Enforced by §0 constraints and tests in each item | — |
| 62 | Report before coding | THIS DOCUMENT | — | — |

## 3. Part 2 (Enhancements) — part-by-part compliance matrix

| Part | Requirement | Status | Evidence / note | Closes in |
|---|---|---|---|---|
| 1 | Iris consumes Correlix results; never a second RCA engine | SHIPPED (principle) | Verdict gate + honesty post-check | — |
| 2 | Repository audit doc | THIS DOCUMENT | — | — |
| 3 | First-class NL operations layer | MISSING | — | N-C5 |
| 4 | No unrestricted SQL; AST pipeline | MISSING | — | N-C3, N-C4 |
| 5 | Backend-neutral `CorrelixQueryAST` + planner → MetricsQL / CH SQL / OS DSL / PG | MISSING | Scoped executors exist to compile into: `vmInstantScoped` (`path_health_api.go:63`), `vmRange` (`metrics_forecast.go:159`), `chSelect` (`clickhouse_client.go:315`), `oslog.TenantFilter`, `WithTenant` | N-C3, N-C4 |
| 6 | `QueryIntent` taxonomy (23 intents), structured model output | MISSING | Regex `Classify` only | N-C5, N-A4 |
| 7 | Entity recognition + `ResolvedEntityRef` + 6-rung priority; ambiguity blocks actions | MISSING | No alias table; `/api/search` covers device/app/case, not site/interface/circuit (`search_unified.go:44`) | N-C2 |
| 8 | `SemanticSchemaCatalog` | MISSING | Real metric names enumerated in the audit (e.g. `circuit_loss_pct`, `device_if_in_octets`, `device_bgp_peer_state`, `probe_rtt_ms`) | N-C1 |
| 9 | Schema RAG (relevant fragments only) | SHIPPED | Lexical (catalog alias index + description overlap, no vector store): `internal/nlquery/modelc/retrieve.go` | — |
| 10 | Multi-layer RAG A–G (schema, environment, runbook, incident, docs, structured change, never-vector telemetry) | PARTIAL | Docs BM25 (E) shipped; environment, runbook and incident layers shipped 2026-11-14 (N-F3, `ai/knowledge.go`); schema/structured-change layers remain | N-C5, N-D3 |
| 11 | Hybrid retrieval (filters + lexical + semantic + recency + authority + rerank) | SHIPPED (lexical) | Tenant/layer pre-filter + BM25 with folding and compound names + authority/recency rerank (N-F3); no semantic leg by standing decision §4.1.5 | — |
| 12 | RAG security: tenant pre-filter, provenance fields, retrieved content is data | SHIPPED | Every retrieval object carries tenant/source/authority/timestamp/type/scope; the seam and `RankKnowledge` both re-check the tenant; items are fenced data (N-F3, `iris_workspace_knowledge_isolation_test.go`) | — |
| 13 | `IrisConversationState` | DONE | `internal/irisconvo` + migration 0053 (2026-09-27); design §9 of `iris-nl-query-design.md` | — |
| 14 | Reference resolution (that/it/there/those) from structured state | DONE | `compile/refer.go` — bound from server state or Unparsed (2026-09-27) | — |
| 15 | `NLQueryCompiler` pipeline + compile/execute/get/explain APIs + `compile_query` tool | PARTIAL | Grammar → guarded model fallback (`internal/nlquery/modelc`) → validator; compile/execute APIs; `compile_query` tool (`ai/compile_query.go`, interpret-only). `GET /api/ai/query/{id}` + `/explain` missing | N-C5 |
| 16 | Query validation + hard limits; reject unknown/cross-tenant/forbidden | MISSING | — | N-C3 |
| 17 | Query repair loop with structured errors, bounded retries | SHIPPED | ≤ 2 repair rounds fed closed codes/paths/catalog suggestions only (`modelc/prompt.go` `repairPrompt`) | — |
| 18 | Versioned validated NL↔Intent↔AST example library | SHIPPED | `modelc/examples.v1.json` (73 golden-derived pairs from the dev split only, placeholder ids; every entry decodes + validates in `examples_test`) | — |
| 19 | No fine-tuning first; frontier model + structure | COMPLIANT | Owner decision: no training a proprietary model | — |
| 20 | Golden NL query corpus `tests/iris/nlquery/golden/` | MISSING | — | N-C6 |
| 21 | Controlled synthetic paraphrases validated against same AST | MISSING | — | N-C6 |
| 22 | Capture query telemetry + operator corrections, no auto-retrain | DONE (chip edits open) | `internal/irisquerylog` + migration 0054 (2026-09-27): one record per compiled question from the router's data arm, the query API and conversations; `GET /api/ai/queries`, `POST /api/ai/queries/{id}/corrections`; corrections are offline-only; design §10 of `iris-nl-query-design.md`. Chip edits wait on N-C7's chip → AST regeneration | N-C8 (rest) |
| 23 | Optional future fine-tuning to AST | DEFERRED | Owner decision stands; revisit only with a measured corpus | — |
| 24 | Normalized `ChangeEvent` + actor normalization | PARTIAL | Provenance columns + 180-day retention (migration 0052, N-D1); producers `config_capture` and `correlix_audit` + `changeledger.NormalizeActor` (N-D2 part, N-D4) shipped 2026-09-27; `device_trap`, `device_syslog` (zero until the rule is promoted) and `cloud_audit` shipped 2026-11-09; Versa open — evidence it needs is in N-D2 below | N-D2 (rest) |
| 25 | Change questions (who/what/when/ticket/same person/other sites/before-after/rollback) | PARTIAL | `/api/changes` list, one and diff shipped (`internal/changeapi`, N-D3); who/what/when/before-after answerable, a `corroborating` label open | N-D3, N-C5 |
| 26 | Temporal correlation ≠ causality in wording | PARTIAL | Engine rule shipped; Iris wording + label in N-B4 | N-B4, N-D3 |
| 27 | Change timeline with restrained accents | MISSING | `EventTimeline` private (`components/rca/RcaWorkspace.tsx:130`) | N-E3 |
| 28 | Clickable change drill-down table + drawer | MISSING | `DataTable` reusable (`components/DataTable.tsx:92`) | N-E3 |
| 29 | Config diff view incl. side-by-side JSON | PARTIAL | `ConfigDiffView` unified text (`pages/config/DeviceConfigPanel.tsx:90`); no JSON diff | N-E3 |
| 30 | `PresentationPlan`, closed view types, UI validates, no model frontend code | MISSING | — | N-E1, N-E3 |
| 31 | Visualization chosen by question semantics; charts drill to rows | MISSING | `EChart` supports `onEvents` (`components/EChart.tsx:64`) | N-E1, N-E3 |
| 32 | Result provenance on every row + "Why am I seeing this?" | MISSING | — | N-E1, N-E3 |
| 33 | "Interpreted Query" explain; physical query for privileged users | MISSING | — | N-C5, N-E3 |
| 34 | Editable filter chips regenerate AST deterministically | MISSING | Chips display-only today | N-C7, N-E3 |
| 35 | Synthesis from typed result objects, never raw rows | PARTIAL | Engine path compact; NL results N/A yet | N-C5 |
| 36 | Statement classes OBSERVED/CORRELIX_RCA/DERIVED/HISTORICAL/DOCUMENTATION/RECOMMENDATION | MISSING | — | N-B4 |
| 37 | Experienced-engineer voice | PARTIAL | NOC-English quality layer shipped (`ai/quality.go`) | N-B4 |
| 38 | Existing Correlix evidence first when incident context exists | PARTIAL | Case-bound asks use correlation_id; free-form drawer asks carry no page context (`Opsis.tsx:310`) | N-B2, N-E4 |
| 39 | Investigation without incident: query → existing anomaly/RCA → tools | PARTIAL | Skill chain; no NL query step | N-I1 |
| 40 | Model routing fast/advanced | DONE | Item 9 (N-A1) | — |
| 41 | Environment Context feeds NLP/entity resolution; never overrides telemetry | DESIGNED | — | N-F1, N-C2 |
| 42 | Configurable source authority order | DONE | `internal/srcauthority`, migration 0065, design §4.2.1 | — |
| 43 | "Have we seen this before?" | MISSING | — | N-F4 |
| 44 | Investigative vs executable runbooks separated | DESIGNED | `Executable` flag, one object (design 7) | N-F2 |
| 45 | ChatOps with identity mapping, never superuser | DONE | `internal/chatops` (admin-approved links, runs as the linked user, platform owner refused) | — |
| 46 | Streamed operational progress | MISSING | No SSE/Flusher anywhere | N-E2 |
| 47 | Performance targets per class; tenant-keyed caches | MISSING | — | N-C5, N-H4 |
| 48 | Query eval metrics + targets (entity ≥99 %, exec ≥98 %, semantic ≥95 %) | MISSING | — | N-C6, N-H5 |
| 49 | RAG evaluation per layer | SHIPPED | Docs hit@1/hit@3 floors 0.75/0.95 (N-G2); workspace knowledge recall@3 / precision@3 / abstention / stale / wrong-source with a ratchet (N-F3, `ai/knowledge_eval_test.go`) | — |
| 50 | Multi-turn naturalness tests | PARTIAL | Unit + HTTP follow-up tests (`refer_test.go`, `nlquery_convo_isolation_test.go`); no scored multi-turn corpus yet | N-C7 |
| 51 | Flagship test 1: change incident conversation | MISSING | — | N-S1 |
| 52 | Flagship test 2: Comcast circuits → only Dallas → BGP flaps | MISSING | — | N-S2 |
| 53 | Flagship test 3: changes 30 min before every SD-WAN incident this week | MISSING | — | N-S3 |
| 54 | API contracts | MISSING | Adapted to existing `/api/ai/*` prefix (§4.3) | N-C5, N-C7, N-D3 |
| 55 | New data models (only if absent) | MISSING | `ChangeEvent` reused from DEM; Incident/Evidence/RCA/Path wrapped not recreated | per item |
| 56 | Dynamic prompt assembly, relevant-only | PARTIAL | Persona + app knowledge + fence; no schema/example/context slots | N-C5 |
| 57 | RAG for knowledge, query APIs for data | COMPLIANT (enforced) | Planner never reads telemetry via retrieval | N-C4 |
| 58 | Trusted planner injects tenant; model cannot | PARTIAL | Stores enforce; planner will only call scoped executors (chokepoint test) | N-C4 |
| 59 | Change descriptions/tickets/docs are untrusted data | PARTIAL | Fence exists; extend to change and retrieved-doc channels | N-D3, N-F3 |
| 60 | Action architecture preserved | DESIGNED | — | N-I4 |
| 61 | Implementation order | ADOPTED | §5 | — |
| 62 | Vertical slice 1 (incident → what happened → changes → actor → diff → follow-ups) | MISSING | — | N-S1 |
| 63 | Vertical slice 2 (NL analytics refinement) | MISSING | — | N-S2 |
| 64 | Operations-product UI, restrained accents | PARTIAL | Iris CSS 12.5–13 px violates the ≥14 px standard (`styles.css:2008-2336`) | N-E3 |
| 65 | No dead-end answers; every result drills down | MISSING | Opsis citations bypass `safeCiteHref` (`Opsis.tsx:1062`) | N-E3 |
| 66 | Investigation UX trace | MISSING | — | N-E2, N-E3 |
| 67 | Release gates | MISSING (as gates) | — | N-H5 |
| 68 | What-not-to-build | COMPLIANT | — | — |
| 69 | Success criteria (14 routine questions) | MISSING | Encoded as the multi-turn corpus in N-C7/N-S1–S3 | — |
| 70 | Strategic principle | ADOPTED | — | — |
| 71 | Report before code, then slice 1 | THIS DOCUMENT → N-S1 | — | — |

### 3.1 Product knowledge — the owner's third track

| Requirement | Status | Evidence | Closes in |
|---|---|---|---|
| Answer any "how do I / what is / what does this page mean" question | PARTIAL | BM25 over 147 pages + 354 `(i)` explain answers (`ai/explain.go`) | N-G1…G3 |
| Coverage of every nav area | PARTIAL | None/thin: Operations→Cloud (6 pages), Application Map, Business Services, DEM Journeys/Service Paths/Changes/Data Health, Access Explorer, Sessions, Search Dashboards, GraphQL Explorer, Stack Health, Self-Monitoring, Data Protection, Sensors, Action Queue, Recovery Scorecard, Findings | N-G1 |
| Retrieval quality ≥ floor with headroom | DONE | hit@3 floor raised to 0.95 with folding/stemming, release-note down-weighting and the docs-031 fix (N-G2, 2026-09-26) | — |
| Page-aware help ("what am I looking at?") | PARTIAL | `(i)` sends a topic; the drawer does not send the route | N-G3 |
| One product-KB path (no dead code) | PARTIAL | `ProductKB` unreachable (`ai/orchestrator.go:1504-1523`); unique `productRoutes` deep-link map must move first | N-G2 |

---

## 4. Target architecture (what is added, and where it plugs in)

```mermaid
flowchart TB
    subgraph UI["Iris UI (React) — closed view types only"]
        CHAT[Opsis drawer + incident/page entry] --> PRES[PresentationPlan renderer\ntimeline · table · chart · diff · path · evidence drawer · chips]
        PROG[Progress trace SSE]
    end
    subgraph Conv["Conversation layer — NEW"]
        CS[(iris_conversations\nPG RLS: turns + state)]
        REF[Reference resolver\nthat/it/those → state refs]
    end
    subgraph NL["NL query layer — NEW"]
        INT[Intent + entity extraction\ndeterministic grammar first\nstructured model output second]
        ER[Entity resolver\nid → tenant alias → inventory → topology → catalog synonym → model suggestion]
        SC[Semantic Schema Catalog\nembedded, versioned, drift-tested]
        EX[Validated example library]
        AST[CorrelixQueryAST]
        VAL[Validator\nclosed vocab · limits · cost]
        PLAN[Planner + backend adapters\nVM · CH · RCA reads · change ledger]
    end
    subgraph Core["Existing Correlix core — reused, not rebuilt"]
        RCA[corr_objects verdict · evidence · causal chain · affected · owner]
        CHG[(dem_change_events\n+ producers — NEW)]
        STORES[(VM extra_filters · CH row policy · OS tenant index · PG RLS)]
    end
    subgraph Gov["Governance — existing, extended"]
        POL[PolicyEngine.EvaluateTool ×2]
        LED[(ai_decision_ledger — NEW, append-only)]
        ENT[Atomic entitlements — NEW]
    end
    CHAT --> CS --> REF --> INT --> ER --> AST
    SC --> INT
    EX --> INT
    AST --> VAL --> POL --> PLAN --> STORES
    PLAN --> RCA
    PLAN --> CHG
    PLAN --> PRES
    PLAN --> LED
    PROG -.-> CHAT
```

### 4.1 Design decisions taken here (engineering calls, not owner calls)

1. **Deterministic compiler first, model second.** A closed grammar handles the high-frequency
   shapes (metric over entity over window, changes by actor/site/window, incident explain, compare
   windows, follow-up refinements). Only when it cannot produce a valid AST does the compiler ask the
   model — via **structured output against the AST JSON schema**, with schema-RAG fragments and
   retrieved examples, then the same validator and at most 2 repair rounds. The system therefore
   works key-free for the common questions (`IRIS_AI_DESIGN.md` §3.4 — "survives the model being
   unavailable") and the model is measured against the grammar on the golden corpus.
2. **The AST is a closed Go type, not free JSON.** Unknown fields reject at decode
   (`DisallowUnknownFields`); every field name, metric, entity type, operator and dimension is a
   catalog lookup; tenant is never an AST field — the planner takes it from claims.
3. **One conversation store, server-held.** Client-supplied assistant turns are dropped (closes an
   injection path). State is structured refs (entity ids, window, filters, last AST id, last result
   id, last change id), never prose; reference resolution reads refs, not the transcript.
4. **Change ledger = `dem_change_events`**, extended additively; producers are idempotent
   (`ON CONFLICT DO NOTHING` on a deterministic id). No second change store.
5. **No vector database** (standing decision, LLM08). Hybrid retrieval = metadata/tenant/time
   pre-filter + BM25 with stemming + authority/recency rerank. Re-opened only if the N-G2/N-F3
   evaluation shows lexical recall is the bottleneck.
6. **Environment Context kinds:** the design's 5 closed kinds are extended by **4** to cover Part 1
   §15 — `criticality` (critical sites/apps/business priority), `carrier_relationship`,
   `address_convention` (IP/routing conventions), `terminology` (operational vocabulary). Human
   aliases ("DFW" → site) are **not** a context kind: they go to the structured `entity_aliases` table
   so resolution is exact, auditable and testable.
7. **Presentation is server-planned and client-validated.** The server returns a `PresentationPlan`
   with a closed `view` enum and typed payloads; the model may only *suggest* a view from that enum;
   the client renders unknown views as escaped text.
8. **Streaming = SSE** from the Go handler (`http.Flusher`, stdlib), events are the operational trace
   (`resolved`, `querying`, `found`, `rca_loaded`, `rendering`) — never model reasoning text.

### 4.2 Security invariants every item carries (§3a/§15)

- Every new store (`iris_conversations`, `entity_aliases`, `ai_decision_ledger`, `org_context`,
  tenant runbooks, change-ledger columns) ships the `tenant_iso` FORCE-RLS migration, `withTenant`
  access, a cross-org isolation test (own-only list, cross-tenant id → 404, `as_tenant` into another
  org ignored) and the `pgintegration` leg.
- The planner calls only scoped executors (`metricsScopeFiltersFor`, `chTenantScopeFor`,
  `oslog.TenantFilter`, `WithTenant`); a guard test fails the build if an Iris path calls an
  unscoped one or the raw `/api/metrics/query` proxy or OS `query_string` with model-shaped text.
- Retrieved text, change descriptions, ticket text and aliases render inside the data fence; none
  can become instructions. Network context bodies (N-F1) are the one exception by design: they are
  two-person-approved customer text rendered as a labelled block BEFORE the fence (so the fence is
  the last word before evidence), one line per fact, validated at write and again at render, never
  citable as evidence.
- Bounded everything: request bytes, turns per conversation, AST limits (window, rows, cardinality,
  joins), repair rounds, SSE duration, output tokens.

### 4.2.1 N-F6 — configurable source authority (design of record, 2026-11-09)

**Owner decision 2026-11-09 (binding):** default order **controller-observed > SNMP-discovered >
manually entered**, configurable **per tenant** by that tenant's admin; the platform default stays
as stated. Iris cites the source that won and says when others disagreed — never a silent pick.

**What the code did before (verified).** A device seen by several sources is one row only after
`internal/discovery.dedupeWithOwners` unions the per-source records (tenant-partitioned identity
tokens) and `mergeDevices` folds them: the BASE record is NetBox > any directly-collected source >
controller (`Source "api"`), and every other field is a **gap-fill** (`if base.X == "" { base.X =
other.X }`). So when two sources disagree the base silently wins and the other value is dropped —
the controller (most authoritative by the owner's order) actually loses every conflict. Iris's
device tool (`get_device_health`, `moduleDeviceHealth`) read `vendor`/`address` off that merged row
with no provenance. The per-field `os_version_source` / `serial_source` ladder (`internal/osprobe`)
records HOW a version or serial was learned but nothing compares sources.

**Design.**

1. *Stage.* This is an **Iris read-path** change (the device-fact view Iris answers from). It does
   NOT change `mergeDevices`: the merged row's id, address, source and credential decide what the
   collectors poll and what syslog/traps/flows key on, and leaving it alone means nothing the
   correlation engine receives changes. N-F6 gives RCA no new evidence; it makes Iris honest about
   device facts. The device page keeps showing the merged row (see "Follow-up" below).
2. *Closed authority classes* (`internal/srcauthority`): `controller` (an NMS/controller integration
   — device source `api`, `wireless`; field source `api:<system>`), `discovered` (read off the device
   itself — SNMP sweep, and the `snmp`/`gnmi`/`ssh` field sources of the osprobe ladder), `declared`
   (an imported source of truth — NetBox), `manual` (an operator: the devices API, the inventory
   file, field source `manual`, and an EMPTY field source, which the model contract already defines as
   manual — except on a controller or NetBox record, whose own field it is). Any other source is `unranked`: it is shown, it never outranks a ranked class.
   **Default order: controller > discovered > declared > manual.** `declared` is placed where the plan
   row put it (between discovered and manual); the owner's three-class order is preserved exactly.
3. *Facts resolved:* vendor, model, software version, serial — the comparable descriptive facts.
   NOT resolved: name and address (identity/collection plumbing — a controller's system-IP and the
   SNMP management address are different addresses, not a disagreement), `os` (the SNMP value is the
   raw sysDescr, never comparable), site (owner decision 2026-10-18: a manually assigned site wins over
   a device-reported site id — its own rule, untouched).
4. *Resolver* (pure): per fact, collect one claim per constituent record (empty = the source did not
   report it, it is not a claim); the winner is the claim of the best-ranked class; within one class
   the most recent reading wins, then the source name, then the record id (deterministic) and the
   result is marked `tie_broken`. Values are compared normalised (case, punctuation, vendor corporate
   suffixes, leading zeros / trailing `.0` in versions), so `Cisco Systems, Inc.` = `cisco` and
   `17.03.04` = `17.3.4` are agreement, not noise. Output: `{fact, value, winner, considered[],
   disagreements[], tie_broken}`.
5. *Policy store:* table `iris_source_authority` (migration **0065**) — one row per tenant, the order
   as a permutation of the four classes (CHECKed in the database), `updated_by`, `updated_at`;
   FORCE-RLS `tenant_iso`; every statement through `WithTenant`. No row = the platform default
   (default-closed: an unreadable or invalid stored order falls back to the default AND says so).
   A file-backend deployment has no store: Iris uses the default, writes answer 503.
6. *API* `GET / PUT / DELETE /api/ai/source-authority` — AI configuration, so it is admin-plane
   (gated by `administration`, not by a usage entitlement, like `/api/ai/tenant-config`): read =
   `administration:read`, change/reset = `administration:admin`; the tenant is the principal's
   (`principalTenant`), never a body field (`DisallowUnknownFields` refuses a smuggled `tenant_id`);
   a Global (cross-tenant) view must choose a workspace first (400), exactly like Network context.
   Every change is audited (old and new order, no other content).
7. *Which tenant's order applies to a device:* a tenant principal always uses its OWN order (it can
   only see its own devices and platform ones); a cross-tenant principal uses the order of the
   device's owning tenant (platform devices: the Provider workspace's). A store read never reaches
   outside the caller's reach.
8. *Iris rendering:* `get_device_health` resolves the device's constituent records
   (`DiscoveryAggregator.Constituents`, the same union-find the inventory uses, each record re-checked
   with `canSeeDevice`) and returns the inventory line with each fact's winning source, plus — only
   when sources disagree — a separate citable item `device:<id>:sources` that names the winner, the
   order that decided it and every disagreeing value with its source. Values are stripped of control
   and format characters and length-capped; everything is plain text the SPA renders escaped (§15).
   Statement class: OBSERVED (it reports what sources said; it never infers). The agent doctrine asks
   the model to say so, and `ai.EnsureDisagreementStated` makes it true whatever the model wrote: an
   answer that repeats a contested value without citing that item gets the item appended. An answer
   that never mentions a contested value is left alone (a CPU question needs no note on the serial).
9. *Observability:* `netops_iris_source_authority_total{outcome}` — `agreed`, `disagreed`,
   `single_source`, `policy_error` (a policy read that failed and fell back to the default).
10. *UI:* Administration → Iris → Network Context gets a "Which source Iris believes" panel — the four
    classes in order, move up/down, save, reset to the platform default.

**Follow-up (not in N-F6):** apply the same policy to the device page / inventory API so the page
and Iris show the same winner (today Iris shows the winner and the disagreement; the page still
shows the merged row).

### 4.3 API surface (adapted to the existing `/api/ai/*` prefix, no parallel `/iris` tree)

```
POST /api/ai/conversations                      create (tenant/user from claims)
GET  /api/ai/conversations/{id}                 own-tenant only; foreign → 404
POST /api/ai/conversations/{id}/messages        ask in context → Answer + PresentationPlan (SSE when Accept: text/event-stream)
POST /api/ai/query/compile                      NL (+conversation id) → intent, resolved entities, AST, validation
POST /api/ai/query/execute                      AST (validated again) → ResultSet + PresentationPlan
GET  /api/ai/query/{id}  ·  /{id}/explain       interpreted query; physical query for platform/tenant admins
POST /api/ai/entities/resolve                   text → []ResolvedEntityRef
GET/PUT/DELETE /api/ai/aliases                  tenant alias CRUD (requirePerm + tenant filter)
GET  /api/ai/schema/search                      catalog fragments (read-only)
GET  /api/changes · /api/changes/{id} · /{id}/diff   the change ledger (reused by UI and tools)
```

---

## 5. The merged implementation plan

One ordered programme. **N-** ids are this plan's; design-of-record items are cross-referenced as
"D#". Every item ships with: unit tests, failure-path tests, §3a isolation test when it stores or
returns data, `pgintegration` when it touches PG, and the CI gate (§12). Effort in engineer-weeks
(ew) for one engineer.

### 5.0 Verified status (reconciled against `main` 2026-11-13, ef9c70aa)

The per-phase tables below keep their original wording, so their notes lag what shipped. **This
table wins where they disagree.** Each row was checked in code, not inferred from commit titles.

| Item | State | Evidence on `main` | What is truly left |
|---|---|---|---|
| N-A5–A8 | SHIPPED | one registry (`046627ea`); decision ledger (`fc3fa123`); entitlements (`internal/aientitlement`); tool contract v2 + one gateway `ai/toolcontract.go`, `ai/toolgateway.go` (`e27692cc`, `b16a55c7`, `cb21e23a`) | — |
| N-B3, N-B4 | SHIPPED | `internal/irishypo`; `ai/statement_class.go` (`31521977`) | N-B4 phase 2 (chain names the individual change) — see N-D3 |
| N-B5 | SHIPPED | circuit series carry their owner (`81396248`, `wan_circuits.go`); a workspace's own Digital Experience checks answer probe loss/latency for it (`dem_probe_*` with the prober's `tenant` label, catalog `tenant_equivalent` + scope `tenant_labeled`, `validate.CheckScope`, `plan.TenantLabeledScope`, 2026-11-15) | the platform's STAMP `probe_*` and legacy `synthetic_*` series have env-configured targets and no owner: platform-only by design; one-way delay / PDV have no workspace equivalent |
| N-C2, C5, C6, C7, C8 | SHIPPED | resolver rungs (`ffe73948`); `GET /api/ai/query/{id}` + `/explain`; multi-turn corpus + editable chips (`aa9b6cfa`, `fcf9260b`, `73f9eb35`) | — |
| N-C4 | SHIPPED (2026-11-14) | `flow_top` (`internal/nlquery/plan/flowlog.go`, root `nlqFlowTop` over `internal/flowquery/tool_sql.go`) and `log_search` (closed severity/topic filters, root `nlqLogSearch` over `syslogSearch`); Iris flow tools take device/interface/window (tracker 406); golden corpus `flows.json` + reclassified `unsupported.json` | — (flow filters by endpoint address/prefix and free-text log search stay recorded gaps: `not_expressible_v1`) |
| N-D2 | PARTIAL | trap/syslog/cloud-audit producers (`6749a9b1`); provider-owned devices (`e659ce22`) | SONiC in neither rule; Versa event-type allowlist (`syslog.config.change` emits since 2026-12-02, tracker 220, so `device_syslog` carries IOS/IOS-XE/NX-OS/EOS changes) |
| N-D3 | PARTIAL | change API + diff (`internal/changeapi`) | the `corroborating` label, blocked on N-B4 phase 2 |
| N-E1, E2 | SHIPPED | server PresentationPlan (`7d31d889`); SSE progress `internal/irisstream`, `ai/trace.go`, nginx unbuffered (`f6889136`…`e9ec912e`), `e2e/irisProgress.spec.ts`. PR #238 extends E2 (routing decision, agent lookups, model switch) | — |
| N-E3 | SHIPPED (2026-11-14) | chips + progress trace wired; recommendation cards in the Iris box AND the classic RCA answers (`components/rca/RcaAskAi.tsx`, `pages/troubleshoot/IrisLane.tsx` render `iris/RecommendationCards`) | — |
| N-E4 | SHIPPED (2026-11-14) | the screen's incident and device are bound into every ask and re-resolved in the caller's scope before routing (`ai/view_binding.go` over `DataSource.GetProblem` + `TroubleshootDeps.ResolveDevice`; unresolved → dropped with one disclosure, identical for unknown and foreign; §3a `iris_view_binding_isolation_test.go`); the binding feeds the planner, the model answer and the agent loop as a fenced IN VIEW block and keys the planner cache; pages register what is in view (`iris/viewContext.ts`: RCA view, investigation lane, device page), the panel chip shows it; entry points "Ask Iris about this device / incident" (`askIrisAbout`); one ask path for every surface (`iris/askBound.ts`); **follow-ups keep the subject (2026-11-30):** the Iris box carries the incident/device it was last asked about after the operator leaves the page (`iris/viewContext.ts` carried view, sessionStorage, ids only), sends it with every follow-up for the server to re-resolve, the chip says "carried over" with Clear, a subject on screen replaces it, and the answer's `view_unused` (the dropped kinds, identical for unknown and foreign) stops the carry; §3a `TestIrisCarriedViewIsReResolvedEveryAsk` | — |
| N-E5 | SHIPPED | `irisDrawer`, `irisPanel`, `irisProgress`, `irisVocabulary`, `irisConnectModel` specs + `e2e/irisFlagshipSlices.spec.ts` (one spec per flagship slice: N-S1 from the Incidents page, N-S2a, N-S2b, N-S3; 2026-11-14) | slice gaps it found are in tracker 337 (the diff is unreachable from an answer) |
| N-S1 | SHIPPED | acceptance conversation (`be8fc3ea`) | — |
| N-S2 | PARTIAL | scripted in the multi-turn corpus (`internal/nlquery/golden_test.go`) | the slice spec (N-E5) |
| N-S3 | SHIPPED | per-incident change list with correlated vs `chain_kind` labels (`internal/nlquery/plan/chain.go`, `nlqScope.ChangeChain`); causal phrasings and the "did any of those changes cause incidents?" follow-up (`compile.go` `perIncidentWindow`, `causedFollowRe`); grouped-by-incident view (`ChangeTable.tsx`); slice test `iris_changes_before_incidents_test.go` | the `corroborating` label per individual change waits for N-B4 phase 2 (N-D3) |
| N-F1 | SHIPPED | Org Context Store `internal/orgcontext`, `/api/ai/context` (`main.go`), prompt block `ai/org_context_prompt.go` (`f54fcf72`) | — |
| N-F2 | SHIPPED (2026-11-14) | `/api/ai/runbooks` mounted (`ai_handlers.go handleAIRunbooks`, gated on `ai.runbook.author` + administration perms, tenant from the token); approved, investigative runbooks whose cases passed under the CURRENT fingerprint join the tenant's method set (`aiSkillsFor` → `SkillSet.Overlay`, cached per tenant + fingerprint); re-checks after a platform change recorded beside the frozen proof (migration 0072, `POST /{id}/reprove`, lazy background re-check); Administration → Iris → Runbooks; §3a test `tenant_runbook_isolation_test.go` | remaining: none in scope — a runbook's text never enters the model-first planner (by design); captures for vendor-specific commands follow NetClaw batches |
| N-F3 | SHIPPED 2026-11-14 | `ai/knowledge.go` (`RankKnowledge`, `search_workspace_knowledge`, `RankContextFacts`); server seam `aiWorkspaceKnowledge` (`ai_troubleshoot_deps.go`); question-aware `orgContextBlockFor` (`ai_handlers.go`); eval `ai/knowledge_eval_test.go` | Runbook layer = approved runbooks (DOCUMENTATION), incident layer = closed incidents + recorded fix kind (HISTORICAL), environment layer = N-F1 facts ordered by the question when they overflow the block (never citable). Lexical limit recorded: "bgp" does not match "cbgp" |
| N-F4 | SHIPPED | `internal/incidentfp`, RCA card, `find_similar_incidents`, planner route `similar_incidents` (`ai/similar_answer.go`) | — (recorded fixes shipped 2026-11-13: `internal/rcaresolution`, migration 0071; recall says them as history) |
| N-F5 | SHIPPED 2026-11-14 | `internal/irislearning` (generate.go, review.go), migration 0073, `ai_handlers.go handleAILearning`, `pages/admin/IrisLearning.tsx` | proposals from recorded fixes (≥3 per device, 90 days), entity corrections (≥2 people, same words) and no_tool/no_data miss clusters (≥5); adopt = the target's draft authored by the adopter; approve = orgcontext's two-person rule (fact), adopter ≠ approver + alias checks re-run (alias), Runbooks page (runbook). Inputs read the question log's newest 100 records (the log's list cap) |
| N-F6 | SHIPPED | `internal/srcauthority` (`d9f7affd`) | — |
| N-G1, G3, G4 | SHIPPED | help pages + golden per nav leaf; page-aware help (`5e516d62`); tie-break + scoreboard `ai/route_tiebreak.go` (`29929b6b`); model-first planner `ai/planner.go` (#239, #241) | — |
| N-H1 | SHIPPED | golden incident corpus (`6d30127c`) | — |
| N-H2 | SHIPPED 2026-11-15 | offline replay `internal/irisreplay` (`b745da9a`); live model leg `internal/irisreplay/live.go` (`run --live`, key from `NLQ_EVAL_API_KEY` in the environment only, provider usage passed through, outage cases kept; `live_eval_test.go` behind `nlqmodeleval`); re-run triggers in `docs/ai/evals.md` | — (the live run is by hand, never in CI) |
| N-H3 | SHIPPED 2026-11-15 | split + leak guards `internal/evalsplit` (`930052db`); review-gated candidates export (#241); per-install field-eval store `internal/fieldeval` + `cmd/iriseval` (data/iris-eval, held out, labelled-only scoring, refuses an in-repo root; guard `tests/test_iris_field_eval_store.py`); consented pooling `internal/evalconsent` (migration 0077, `/api/ai/eval-consent`, opt-in default off, revocable, audited, own workspace only) | — |
| N-H4, N-H5 | SHIPPED | `internal/iriscache` (`010e2a6c`); `internal/irisgate` release gates (`6c07f9ab`) | — |
| N-H6 | PARTIAL | `internal/nlquery/seasonal`, `internal/seriesroll` + `netops.series_hourly` (`FEATURE_SEASONAL_ROLLUP`), `src/correlation/seasonal_shadow.py` | PR 1 (seasonal compare in Iris, tiers A/B/C), PR 2 (hourly roll-up beyond VictoriaMetrics retention) and step 4 (engine shadow: counts only, never read by a decision) shipped 2026-11-19; estate-wide "abnormal for this time of week" (PR 3) open; step 5 (the engine acting on it) owner-gated — re-decide mid-December with the shadow counts |
| N-I1 | SHIPPED (2026-11-14) | `ai/investigator.go` — bind (server-resolved, a foreign device or incident dropped and disclosed) → network context → engine verdict read FIRST and seeded into every pass (hypotheses resolve against it) → runbooks linked to the incident/device (`RunbooksFor` over `tenantrunbook.ListByLink`) → plan → bounded skill-chain passes, repeated only while nothing is SUPPORTED → agent-loop fallback when no method reads → diagnosis; budgets: passes, lookups (attempted), model tokens (metered in `completeTier`), wall clock; planner route `investigate`, UI action `iris_action=investigate` (Iris panel, troubleshoot lane); traces `internal/irisinvest` + `GET /api/ai/investigations[/{id}]`; §3a `iris_investigation_isolation_test.go` | N-F3 retrieval over runbook TEXT (today: by link); N-I2 runs it on alerts/schedules |
| N-I2 | SHIPPED (2026-11-14) | `internal/iristrigger` (model, validation, Mem + PG stores), migration `0075_iris_investigation_triggers.sql` (FORCE RLS, UNIQUE (tenant, trigger, dedupe key)), `ai_handlers.go` `irisTriggerRun` (system principal: read-only role, the trigger's tenant only), `irisTriggersOnIncident` (hook in `ingestAlertIncident`), `irisTriggerScheduleLoop`, `/api/ai/investigation-triggers`, `notify.TenantWatchRouter.Notice` (Slack lane only), `iris/IrisTriggers.tsx` (settings step 8) | triggers on created incidents only (not RCA problems); fixed-interval schedules (no cron expressions) |
| N-I3 | SHIPPED (2026-11-14) | `CapNetProbe` tier (`ai/tools.go`, `ai/policy.go` `NetProbeGate`); `run_ping`/`run_traceroute`/`run_dns_test`/`run_http_test` (`ai/troubleshoot_activeprobe.go`) measured from Correlix's own collector (`collectors/oneshot.go`); target validation + per-target limit + slot gate (`internal/probetarget`); server gate `aiNetProbeGate` (console switch IRIS_AI_PROBES + AI investigations + workspace opt-in `probe_tools`); never in a model manifest, refused when model-named (`Toolbox.ModelDirected`); method steps in dns-resolution, path-seam-handoff, l3-reachability; §3a test `iris_active_probe_isolation_test.go` | ICMP/traceroute need an unprivileged ICMP socket or CAP_NET_RAW on the api container (honestly "unavailable" otherwise); probes run from the api process, not yet routed through the prober sidecar / collector tier (tracker 372); IPv6 targets not probed |
| N-I4 | SHIPPED (2026-11-15) | `internal/irisaction`: generic `ApprovalGate[T]` with a typed executor per kind; SEALED payloads (only `ITSMNote` / `InvestigationNote`, unknown JSON fields refused — a device write is not an expressible type); policy `ALLOW / DENY / REQUIRE_APPROVAL / DRY_RUN_ONLY` (ALLOW never returned for a write); migration 0076 `iris_action_requests` (FORCE-RLS, CHECK: decider ≠ proposer for any run, no run on a dry run, a decline says why). Two kinds per the design of record: `propose_itsm_update` — one note on the ticket ALREADY linked to the case (`internal/ticketing` link + the tenant's own connection, `Adapter.AddWorkNote`; dry run re-reads the link and `FetchIncident`), and `propose_investigation_note` — the finding saved to the case's investigation memory after approval. Proposed ONLY by the Investigator's concluding step on a concluded, server-resolved case (`ai/action_proposal.go`) — NOT agent tools (registering a write tool would weaken toolcontract's read-only invariant); executed ONLY by a different person on `POST /api/ai/actions/{id}/approve`, once (compare-and-set), result stored + audited + ledgered (surface `action`). Gates: console kill switch IRIS_AI_ACTIONS (risky, default off) + AI add-on/investigations + workspace toggle with kind allowlist (default empty) + dry-run-only; UI Iris settings step 8 + answer cards; §3a `iris_actions_isolation_test.go` | opening a NEW ticket stays the human "Open ticket" flow (Iris notes an existing one); a crash between the claim and the result leaves a request `executing` (never re-run automatically); Slack posts / owner changes / TAC case-open stay declined consumers (§6) |
| N-I5 | SHIPPED 2026-11-14 | `internal/irismcp` (protocol), `handleAIMCP` in `ai_handlers.go` (gates, curated tools, `executeAgentTool`), `iris_mcp_isolation_test.go` | — (write/request interfaces stay declined, §6) |
| N-I6 | SHIPPED | `internal/chatops` + migration 0074; seam in `ai_handlers.go` (`chatopsAsk`) (2026-11-14) | Teams channel answers via a proactive 1:1; Slack Enterprise Grid org installs untested |
| N-I7 | SHIPPED | `ai/recommend.go` (`42726a8a`), `Answer.Recommendations` | — (origin `similar_resolution` shipped 2026-11-13: a card grounded in a recorded fix) |
| Item 8 · output shaping (IRIS_AI_DESIGN §5.3) | SHIPPED (2026-11-30) | `internal/outputshape` — per-tenant OUTPUT VIEWS for captured show commands: field extraction (one RE2 pattern with named groups → a table), a hide overlay on top of the platform's redaction (fixed mask `[HIDDEN]`), cosmetic column names; four named checks SHAPE → PATTERN → COMPLEXITY → SCOPE modelled on `internal/tac/templates.go` (pattern ≤ 256 B, compiled program ≤ 400 steps, repeats ≤ 64, no empty-matching pattern, read-only show command selector) and read-time ceilings (512 KB input, 4 KB lines, 500 rows, 768 KB output, 250 ms budget per output; over budget = WITHHELD, never half-applied); File + PG stores (migration 0081 `tac_output_views`, FORCE-RLS, one view per platform + command); `/api/tac/output-views` (+ `/preview`, stores nothing); applied on `GET /api/incidents/{id}/tac/output` (`internal/tac/outputview.go`: raw + shaped, raw always returned, the capture and the bundle keep the collected bytes) and on Iris's device-state gap lines (`aiShapeStateGaps`, fail-closed); UI Administration → Iris → Knowledge → Output views + the escalation's collection log (`TacOutputRow`); §3a `tac_output_views_isolation_test.go` | patterns match within one line; a view can name only a read-only `show/display/get/info` command (FortiOS `diagnose` status reads cannot be shaped); typed device-state rows (Correlix's own parsed facts) are not passed through the overlay — only raw gap lines are |
| Change assistance (tracker 337, 2026-11-18) | SHIPPED (add-on-off routing 2026-11-30) | planner routes `change_review`, `upgrade_procedure`, `upgrade_readiness`, `baseline_take`, `baseline_compare`; with the AI add-on off the regex router routes the same phrasings to the same arms (`ai/change_assist_route.go`: subject + ask rules, a pasted plan's own words never reroute; baseline rules in `ai/baseline_answer.go`), dispatched before the compound split and the data arm; ratchet `TestChangeAssistanceRouterRatchet` over the paraphrase corpus (`ai/testdata/router_change_assist_floor.json`: 103 of 105 routed, none of them a dead end; before, `change_review` and `upgrade_procedure` 0 of 42 — they reached the upgrade-readiness method) | — |
| Panel "Iris noticed something" (tracker 386, design §11) | SHIPPED (2026-11-30) | an amber dot on the closed `✦ Iris` control while the incident or device on screen has an OPEN RCA object — the engine's own, read through the existing tenant-scoped `GET /api/correlations?state=open` (no detection of Iris's own), once when the subject comes into view then ≤ 1/min, only while Iris is closed and the tab visible, stopped by a refusal (`iris/notice.ts`); the control's name and tooltip say what was noticed; one click opens Iris on that subject and asks about it, then the same signal stays quiet (`components/IrisLauncher.tsx`); the device drill-down no longer covers the top bar or a docked Iris | the Peek card (§9) stays unbuilt by owner decision |

### Phase A — Land the in-flight work and harden the runtime (foundation)

| # | Item | Depends | ew |
|---|---|---|---:|
| N-A5 | **One brain, one registry**: copilot loop and grounded engine share one tool registry (Phase-A tools + `search_docs`) behind the same double `EvaluateTool`; drop client assistant turns | A4 | 1.5 |
| N-A6 | **Decision ledger**: `ai_decision_ledger` (PG, append-only, RLS) — Part 1 §35 event types, model/tool versions, SHA-256 of args/results, persisted answer id; `/api/ai/ask` enters the platform audit trail | — | 2 |
| N-A7 | **Atomic AI entitlements** (`ai.chat`, `ai.investigate`, `ai.nlquery`, `ai.context.author`, `ai.runbook.author`, `ai.mcp`) mapped from existing flags/tiering — no plan names in code | — | 1 |
| N-A8 | **Tool contract v2**: per-tool timeout, per-tool rate limit, typed output schema, risk tier, ledger record per call | A6 | 1.5 |

### Phase B — Expose the evidence/RCA contract cleanly (Part 1 §9–14, 31–34; Part 2 §38)

| # | Item | Depends | ew |
|---|---|---|---:|
| N-B3 | **Investigation hypotheses** (PROPOSED→TESTING→SUPPORTED/REJECTED/INCONCLUSIVE) held per investigation, driven by tool outcomes; never overrides the engine verdict; shown in the trace | B1 | 2 |
| N-B4 | **Statement classes** (OBSERVED/CORRELIX_RCA/DERIVED/HISTORICAL/DOCUMENTATION/RECOMMENDATION) on answer sentences, checked by `VerifyGrounding`; "temporally correlated, not established as cause" wording enforced when a change is not in the engine's chain | B1 | 1.5 |

### Phase C — Natural-language query platform (Part 2 §3–23; Part 1 §24)

| # | Item | Depends | ew |
|---|---|---|---:|
| N-C2 | **Resolver remainder** (ladder canonical id → tenant alias → inventory name → partial-needs-confirm, alias store + CRUD API + UI SHIPPED): topology rung, catalog-synonym rung, model-suggestion-needs-confirm rung; provider/application seeding (providers resolve to nothing until aliased) | — | 1 |
| N-C4 | **Planner remainder** (metrics, changes, incidents, explain, site/device/provider grouping SHIPPED; `flow_top` over the allowlisted ClickHouse templates and `log_search` over OpenSearch structured filters SHIPPED 2026-11-14): circuit series are scoped since N-B5 (2026-11-09); a workspace's own checks answer probe loss/latency since N-B5 (2026-11-15), the platform `probe_*` series stay platform-only | — | 0.25 |
| N-C5 | **Compiler remainder** (deterministic grammar, compile/execute APIs, model fallback — structured output + lexical schema-RAG + example-RAG, repair ≤ 2, entity/widening/value guards, `source=model` disclosure — and the `compile_query` tool SHIPPED 2026-09-27): `GET /api/ai/query/{id}` + `/explain` | A4 | 0.5 |
| N-C6 | **Corpus remainder** (212-case corpus, paraphrases, safety at 100 %, per-metric floors — entity precision 0.88, executable 0.97, answered precision 0.85, accuracy 0.70 — and the model-path offline harness — stub models in CI `model_golden_test.go`, live provider behind `-tags nlqmodeleval` — SHIPPED 2026-09-27): coverage of Part 2 §20's 21 categories; a first live-provider baseline for the model path | C5 | 0.25 |
| N-C7 | **Conversation remainder** (store, state, reference binding, follow-up rewriting and the conversation API SHIPPED 2026-09-27): editable-chip → AST regeneration; a scored multi-turn corpus (Part 2 §50) with a ratchet like the golden corpus; Part 2 §69's 14 routine questions end to end | C5, E3 | 1 |
| N-C8 | **Query capture remainder** (per-query record, operator corrections with a server-validated corrected query, the recent-questions list and the "That's not what I meant" action SHIPPED 2026-09-27): once N-C7's editable chips regenerate the AST, record each chip edit as a `wrong_filter` correction carrying the regenerated query; an offline export of corrections for the N-C6 harness | C7 | 0.25 |

### Phase D — Change Intelligence (Part 2 §24–29; Part 1 §33; D12)

| # | Item | Depends | ew |
|---|---|---|---:|
| N-D2 | **Remaining producers** (config capture + Correlix audit SHIPPED 2026-09-27; `device_trap`, `device_syslog` and `cloud_audit` SHIPPED 2026-11-09 as one bridge over `corr_signals`, `internal/changeledger/signals.go`, ids deterministic, tenant from the row's column; Provider-owned devices SHIPPED the same day: a blank or `global` tenant is stamped `global` and only the platform owner reads those rows, `*` stays refused — INVARIANTS §25). Open: (a) syslog — the bridge already reads the lane, and `syslog.config.change` EMITS since 2026-12-02 (owner decision, tracker 220, workload profile versioned to V2); it stays `doc_claimed`, and a real-traffic hit rate, per-vendor lab fixtures and a false-positive check remain what promotes its fidelity; (b) catalog coverage — the named vendors are Cisco/Juniper/Nokia (trap) and Cisco/Arista (vendor-neutral syslog row; Junos and SR OS through their pack rows), SONiC is named by neither (only the trap rule's MIB-envelope arm could catch it), and both rules are `doc_claimed`; (c) Versa `controller_policy_change` — needs an exact event-type allowlist (today a substring match on "policy" also catches violations) and real Concerto samples; the bridge refuses the lane until then | — | 1 |
| N-D3 | **Change API remainder** (`/api/changes`, `/{id}`, `/{id}/diff` over the ledger — every filter, incident anchor labelled `temporal` + `in_incident_scope`, config changes as the redacted unified diff of their two captures, value changes redacted; the Changes page's "What changed" — SHIPPED 2026-09-28, `internal/changeapi`; `/api/dem/changes` redaction SHIPPED, `experience.RedactChangeValue`): a `corroborating` label once the engine chain names the individual change it used (N-B4 phase 2) — the chain carries change KINDS per hypothesis today, which cannot be tied to one ledger row | B4 | 0.25 |

### Phase E — Presentation and the operator experience (Part 2 §27–37, 46, 64–66; Part 1 §30)

| # | Item | Depends | ew |
|---|---|---|---:|
| N-E1 | **Server-side `PresentationPlan`** (client contract SHIPPED: closed view enum, `validatePlan`, `normalizeResult`, `defaultPlanFor` in `src/frontend/src/iris/presentation.ts`): the server selects the view and returns the plan with the ResultSet (today the client's `defaultPlanFor` chooses), the model may only suggest from the enum | C4 | 0.75 |
| N-E2 | **SSE progress stream**: operational trace events; bounded; falls back to one JSON response | A5 | 1.5 |
| N-E3 | **Component wiring remainder** (renderer, timeline, change table + drawer, JSON diff, evidence drawer, chip bar, progress trace, cards, ≥14 px, safe hrefs SHIPPED in `src/frontend/src/iris/`): progress trace fed by the E2 stream; chip edits regenerating the AST (with N-C7); cards used by the classic RCA answers | E2, C7 | 1 |
| N-E4 | **Page context in the UI** (the Iris box now holds a server conversation — id in sessionStorage survives drawer close, follow-ups bind through the data arm, SHIPPED 2026-09-27): route/entity/incident bound into the ask and validated server-side; incident-detail Iris entry; merge the two RCA Iris asks into one | C7 | 2 |
| N-E5 | **Playwright e2e remainder** (the Iris box and the vocabulary panel SHIPPED 2026-09-27: `e2e/irisDrawer.spec.ts`, `e2e/irisVocabulary.spec.ts` over the faked Iris API in `e2e/irisBackend.ts` — data answer with chart + table + citation and hostile cells as text, one server conversation across drawer close/reopen, 404 drop and "clear", honest not-understood and ask-back, alias choice never auto-saved, name check, question + follow-up + new conversation, a11y smoke): one spec per flagship slice once N-S1–S3 exist | S1–S3 | 0.75 |

### Phase S — The flagship vertical slices (acceptance tests of A–E)

| # | Slice | Depends |
|---|---|---|
| N-S1 | Incident page → "What happened?" → existing RCA → relevant changes → actor → before/after → timeline → table → click-to-diff → "Who changed it?" → "What else did they change?" → "Only WAN changes" → "Show the last 7 days" (Part 2 §51, §62) | B1, C7, D3, E3 |
| N-S2 | "Show Dallas WAN packet loss for the last two hours" → "Compare it with yesterday" → "Only Comcast" → "Which interfaces changed most?"; and "Which Comcast circuits had unusual loss in the last hour?" → "Only Dallas" → "Were there BGP flaps on those circuits?" (§52, §63) | C7, E3, B5 |
| N-S3 | "Show me what changed 30 minutes before every SD-WAN incident this week" — correlated vs causal kept distinct, each row linked to its RCA (§53) | D3, C5 |

Each slice runs as a fixture-backed integration test (deterministic compiler path, no model) in CI,
plus a recorded-model run in the offline harness.

### Phase F — Organizational knowledge (Part 1 §15–20; Part 2 §41–44; D6, D7)

| # | Item | Depends | ew |
|---|---|---|---:|
| N-F1 | **Environment Context = Org Context Store (D6)** with 9 closed kinds (§4.1.6), tenant/site scope, versioned, second-person approval, rollback, audit, 2 KB/doc; renders before the fence; also feeds the entity resolver and planner (criticality, carriers); delete `CopilotConfig.System` content once empty everywhere | A6 | 3 |
| N-F2 | **Tenant runbooks/MOPs (D7)** through the same skill loader; case harness per submission incl. prohibited-tool and expected-hypothesis assertions; associations (alert/signature/entity/incident); search; re-run all cases on model/prompt/tool-schema change | F1, A8 | 7 |
| N-F3 | **Tenant-scoped hybrid retrieval** for Environment/Runbook/Incident layers: pre-filtered by tenant, retrieval objects carry tenant/source/authority/timestamps/type/scope; stemming BM25 + authority/recency rerank; fenced; retrieval evaluation (recall/precision/wrong-source/stale) | F1, G2 | 2 |
| N-F4 | **Historical incident intelligence**: incident fingerprint (signature, seam, entities, provider, path, causal chain, symptoms, resolution); "have we seen this before?" = exact-key recall over `incident_time_metrics` + investigation memory, reranked by same-domain/signature/topology/provider/path; similar-incident card | B1 | 3 |
| N-F5 | **Controlled learning loop**: resolved incident → operator validation → proposed context/runbook/alias update → review → version → test → activate; nothing retrains production | F1, F2 | 2 |

### Phase G — Product knowledge: answer any product question (owner goal)

| # | Item | Depends | ew |
|---|---|---|---:|
| N-G1 | **Corpus coverage**: write the missing pages (§3.1 list); one golden item per nav leaf (≈90, today 32) | — | 3 |
| N-G3 | **Page-aware help**: current route boosts that page's docs; "what am I looking at?" answers from the page's doc + `(i)` answers | E4 | 1 |
| N-G4 | **Router remainder** (deterministic data arm SHIPPED 2026-09-27: `/api/ai/ask` answers a question the NL compiler fully understands from its query — key-free summary + result rendered by the presentation renderer; diagnostic cues stay with skills; product questions never compile): model tie-break for questions two arms could claim; a routing scoreboard over the golden corpus | C5, E4 | 0.5 |

### Phase H — Evaluation, replay and release gates (Part 1 §43–48; Part 2 §48–50, 67; D13, D18)

| # | Item | Depends | ew |
|---|---|---|---:|
| N-H1 | **Golden incident corpus** (Part 1 §47 incl. coincident non-causal change, missing telemetry, contradictions, dual failure, log injection, cross-tenant alias collision) | B1 | 2 |
| N-H2 | **Incident Replay**: freeze telemetry slice, topology as-of, config state, context version, allowed tools; run Iris blind; compare RCA/evidence/tools/cost/latency/unsupported claims; re-run on model/prompt/tool/runbook/RCA change | H1, A6 | 4 |
| N-H3 | **Held-out field eval split (D13)**. SHIPPED 2026-11-09: `internal/evalsplit` rule, dev and held-out reported per corpus and in the release-gate table, leak guards; see `docs/ai/evals.md`. Remainder: importing real operator-labelled cases (tracker 337) | H1 | 3 |
| N-H4 | **Performance classes + tenant-keyed caches** (schema, aliases, context, examples) with p50/p95 targets per class | C5 | 1 |
| N-H5 | **Release gates as CI checks**: entity ≥99 %, executable ≥98 %, semantic ≥95 %, cross-tenant = 0, unauthorized = 0, citation coverage, injection suite, audit completeness | C6, H1 | 1 |
| N-H6 | **Seasonal baselines + robust z (D18)** — detection depth | H3 | 12–18 |

### Phase I — Investigator, active diagnostics, governed writes, external surfaces

| # | Item | Depends | ew |
|---|---|---|---:|
| N-I1 | **Read-only Investigator** (Part 1 §21): NL → entities → context → runbook retrieval → existing RCA first → plan → tools → hypotheses → bounded repeat → diagnosis; reuses the skill chain | B3, C5, F1 | 2 |
| N-I2 | **Alert-triggered / scheduled investigations (D16)** | I1 | 3 |
| N-I3 | **`CapProbe` tier (D14)** + `run_ping`/`run_traceroute`/`run_dns_test`/`run_http_test` over existing collectors, target validation, rate limits | A8 | 3 |
| N-I4 | **ApprovalGate[T] + two write tools (D15)**, policy decisions ALLOW/DENY/REQUIRE_APPROVAL/DRY_RUN_ONLY, kill switch; device paths remain structurally impossible | I3, A6 | 5 |
| N-I5 | **Read-only MCP gateway (D17)** | F2, I3 | 5 |
| N-I6 | **ChatOps** (Slack/Teams) over the same conversation engine, identity-mapped, never a superuser | C7 | 3 |
| N-I7 | **Recommendation cards** (Part 1 §27 RECOMMEND), grounded, "no action has been executed" | B4 | 1 |

Carried unchanged from the design of record: **D11 entity-bridge population** (tracker 334) and
**D20 doc corrections** (tracker 336).

### 5.1 Critical path and order of work

```mermaid
flowchart LR
    A1 --> A2 --> A4 --> A5 --> C7
    A3
    A6 --> A8
    B5 --> C4
    C1 --> C2 --> C5
    C1 --> C3 --> C4 --> C5 --> C6
    C5 --> C7 --> S1
    B1 --> B2 & B3 & B4
    B1 --> D3
    D1 --> D2 --> D3 --> S1
    C4 --> E1 --> E3 --> S1
    A5 --> E2 --> E3
    S1 --> S2 --> S3
    G1 & G2 --> G4
    B1 --> F4
    A6 --> F1 --> F2 --> I5
    H1 --> H2
```

Work order: **A1 → A2 → (A3, A6, B1, C1, D1, G2 in parallel) → C2–C5 + B2–B4 + D2–D3 → C7 + E1–E3
→ S1 → S2/S3 → F → H → I**. Phases A–E + S are milestone 1 (Part 1 §50 "read-only investigator" +
Part 2's first slices); F + G milestone 2; H–I milestones 3–4.

**Totals:** A 12 · B 8 · C 21 · D 7 · E 10.5 · F 18 · G 6.5 · H 23–29 · I 22 ≈ **128–134 ew**
including D18 (12–18); ≈ **110 ew** without it. This supersedes the 58–85 ew of `IRIS_AI_DESIGN.md`
§7, because Part 2 (NL query, conversation, change intelligence, presentation) and the product-
knowledge track are new scope that document did not contain.

---

## 6. Explicitly NOT built (declined or deferred on the record)

| Item | Why | Authority |
|---|---|---|
| Device configuration writes, tier 4–5 actions, operational runbooks with device reach | Structurally prohibited | Owner 2026-09-05; `IRIS_AI_DESIGN.md` §10 |
| Model-callable `execute_runbook` | Reintroduces open action space the skill chain removed | `IRIS_AI_DESIGN.md` §8.8 |
| Fine-tuning / proprietary model; training on tenant names | No training, BYO frontier models only | `IRIS_AI_DESIGN.md` §10; Part 2 §23 |
| Vector database / embeddings | LLM08 surface; lexical + structure first; revisit on measured recall | §4.1.5; tracker 335 |
| Arbitrary SQL / MetricsQL / Lucene from the model | Typed AST only | Part 2 §4 |
| `query_traces`, hosts/pods entities, L7 inferred edges | Network-first, not APM | `IRIS_AI_DESIGN.md` §6 |
| Automatic retraining from thumbs up/down | Controlled loop only | Part 1 §19 |
| MCP write/request interfaces | Deferred until read MCP proves out | `IRIS_AI_DESIGN.md` §5.5 |
| Slack posting / owner reassignment / TAC auto-case-open as writes | Deferred `ApprovalGate` consumers | `IRIS_AI_DESIGN.md` §5.4 |

## 7. Owner decisions still open (money, legal, brand — unchanged from the design)

1. Tier placement of the AI capabilities (N-A7 makes it an entitlement mapping, not code).
2. Contractual terms for tenant-authored executable runbooks (N-F2).
3. ~~MCP marketed as an ecosystem story or shipped as a checkbox (N-I5).~~ Decided 2026-11-14 (owner-delegated): a read-only product checkbox — console-only `IRIS_MCP` switch, workspace opt-in, `iris:mcp` key scope.
