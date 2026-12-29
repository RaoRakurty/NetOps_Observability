# RCA claim states (governance policies 2 and 4)

Owner governance decisions, 2026-12-20: fault confirmation, localization,
mechanism and root cause are different claims, and a confirmed fault whose
cause is unknown reads exactly **"Confirmed fault — cause not determined."**
Every surface's wording must come from one canonical model. This page is that
model. Code: `src/backend/internal/rca/rca_claims.go`. Tests:
`rca_claims_test.go`.

## Why

The engine's CONFIRMED tier means two independent witnesses saw the same
**fault** (`src/correlation/CLAUDE.md` §5, the `verdicts.py` gate). It says
nothing about **why** the fault happened. Before this model, the owner's D4
phrase mapping turned that tier into "Confirmed cause", so every confirmed case
read as a confirmed cause, often next to "Root cause: under investigation".
The reviewed reports P-D96E4C and P-3335CF showed up to three different
answers to one question.

## The claims

`Report.Claims` (`json:"claims"`, version `claims/1`). Every claim has `state`,
`basis` (the sentence it rests on), an optional `subject` (what it is about, in
NOC words) and `evidence` (observer ids, engine clause ids or object names).

| Claim | States | Rule |
|---|---|---|
| `fault` | `observed` · `suspected` · `confirmed` | `confirmed` only when the headline verdict tier is confirmed AND the leading hypothesis recorded an independent pair of two different observers. A confirmed tier with no pair (an older or malformed record — the engine never emits one) is downgraded to `suspected`. `suspected` for a suspected tier or a `likely` label. A ranking where every explanation was ruled out reaches no verdict (`observed`). |
| `localization` | `not_localized` · `suspected` · `localized` | `localized` only for a confirmed fault whose evidence converges on one object (`FaultLocalization.Localized`) and whose leader is not a symptom classification. `suspected` when there is a fault verdict and a named possible cause but no single object. |
| `mechanism` | `not_determined` · `possible` · `likely` · `confirmed` | `possible` when a live causal hypothesis exists (its catalog problem text is the `subject`). Never higher today. |
| `root_cause` | `not_determined` · `possible` · `likely` · `confirmed` | `possible` when a live causal hypothesis exists (not ruled out, not a symptom classification, not a nearest competitor); its title is the `subject`. `confirmed` only when the report identified both the causal mechanism and the originating object. Never `likely` today. |
| `observation` | `still_observed` · `no_longer_observed` | Open case → still observed; closed or merged → no longer observed. Not being observed is never recovery. |
| `recovery` | `not_observed` · `partial` · `recovered` | From the recovery reconciler: `recovered` = recovery evidence at or after the last fault observation in every participating scope; component-only, partial or failed validation → `partial`; silence → `not_observed`. |
| `service` | `not_applicable` · `not_verified` · `restored` · `failed_validation` | `restored` only when an end-to-end check took part and recovered. Any recovery without one → `not_verified`. No recovery → `not_applicable`. |
| `case` | `open` · `closed` · `merged` | The stored object state. |

**Corroboration never raises the cause.** More witnesses of the same fault
move `fault` only. `mechanism` and `root_cause` rise above `possible` only from
causal evidence of their own — engine E8 mechanism / cause clauses, whose
witnesses must be disjoint from the fault's confirming pair, related to the
fault locus (E1) and ordered in time (E9). Until E8 ships, "Confirmed cause"
and "Likely cause" are unreachable. That is the honest answer, not a gap in
the model.

## The headline

Generated from the claims only (`claims.headline`: `key`, `phrase`, `cause`,
`secondary`):

| Condition | key | phrase | secondary |
|---|---|---|---|
| root cause confirmed | `confirmed_cause` | Confirmed cause | — |
| root cause likely | `likely_cause` | Likely cause | — |
| fault confirmed | `confirmed_fault` | Confirmed fault — cause not determined. | "Possibly because of X (unconfirmed)" when a possible cause exists |
| fault suspected, possible cause named | `possible_cause` | Possibly because of X | — |
| otherwise | `not_determined` | Cause not determined | — |

The cause is named by what the hypothesis proposes (its title). The catalog's
problem prose is the possible **mechanism** and often narrates impact
("every application … lost its private path"), so it never names the cause.

## One rule for the list and the report

`ClaimsFromMeta(meta)` derives the verdict claims (fault, mechanism, root
cause, case, observation, headline) from the object row alone, failing closed,
so the correlation list can use it without signals. `BuildReport` applies the
same `verdictClaims` rule and completes localization, recovery and service from
its evidence. `TestReportClaimsAgreeWithTheRow` holds them together.

### The narrow projection (C4)

The case list reads `corr_current`, which never carries the hypotheses blob
(#100: reading it cost about 1.3 GiB a page at storm size). The tier alone is
not the Fault claim: the engine's seed verdict floor (`_seed_verdict_floor`,
tracker 155b) keeps a case's stored tier at confirmed after an ownership
handoff while that version's own hypotheses carry no independent pair. So the
engine records the claim beside the tier:

- `fault_claim LowCardinality(String) DEFAULT ''` on `corr_objects` and
  `corr_current`: `observed`, `suspected` or `confirmed`, the Fault claim of
  `verdictClaims` over the version's own blob; `''` = not recorded (a row
  written before C4, or by an older engine).
- The reconciler, its drift repair, the boot backfill and the orphan-close
  janitor copy it from history verbatim.
- A reader states the claim through `rca.FaultFromProjection(tier,
  recorded)`, which fails closed: "confirmed" only while the tier is
  confirmed AND the engine recorded a confirmed claim; a recorded value never
  lifts a case above its tier; a missing or unknown value under a confirmed or
  suspected tier is a suspected fault, otherwise observed evidence.
- One fixture, `internal/rca/testdata/fault_claim_parity.json`, is read by
  the Go test (`ClaimsFromMeta`) and the engine's test, so the value the engine
  records is the value the report computes. It covers a pair, a duplicate or
  empty observer, the floor-carried tier, background stories on top (flagged
  and by fallback id), a capped causal leader, contradicted tops with and
  without a live alternative, an undetermined tier with a likely label, an
  empty ranking, a missing blob and a malformed one.
- The cause is never stated from the projection: the list's wording stops at
  the fault ("Confirmed fault", "Suspected fault"), and the cause phrase stays
  on the RCA page and the report, which read the full claims.

## Rollout

- **C1 (this change):** the model and `Report.Claims`, beside the existing
  `States`. No wording changes.
- **C2-1 (2026-12-21):** the report's sentences come from the claims.
  - The NOC document's cause phrase and its level are `Claims.Headline`
    (`documentLevel`). A confirmed fault has its own level, `confirmed_fault`,
    shown blue; its possible cause gets its own "(unconfirmed)" line.
  - The summary, at-a-glance, evidence verdict reason, confidence, root
    statement, why-wording, quick-read and severity basis read
    `wordingAnalysis`. A confirmed tier without a recorded pair is worded as
    suspected, and the quick-read says why.
  - "Localized" is worded only from the Localization claim.
  - Decisions stay on the tier and the fault localization: escalation, ticket
    recommendation, ownership, report type, fault domain and mechanism state.
  - `ReportPolicyVersion` is `rca-policy-2026.12.21-claims`, so every report
    re-renders with a new hash.
- **C2-2 (2026-12-21):** the report gate (`rca_claims_gate.go`) checks that
  no sentence says more than the claims do.
  - The rules read the narrative fields (title, summary, at-a-glance, root
    statement, decision reason, verdict reason, confidence basis, the NOC
    document's what-broke, status and cause), one sentence at a time.
  - A hedged or negated sentence ("not localized", "no independent pair
    confirms the fault yet", "would confirm it") is a statement of absence,
    and is exempt.

  | Rule | Kind | Fires when |
  |---|---|---|
  | `headline_not_from_claims` | P1 | The claims are missing, or the headline or the document's phrase differs from `headlineFor(claims)` |
  | `cause_phrase_without_cause_claim` | P1 | "Confirmed cause" or "root cause has been identified" without a confirmed RootCause; "likely cause" below likely |
  | `localized_wording_without_localization` | P1 | "localized to" or "has been localized" without a localized Localization claim |
  | `independent_wording_without_pair` | P1 | "independent evidence/sources/confirmation", "independently confirmed" or "cross-checked by" without a confirmed Fault (impact sentences, which have their own evidence, are exempt) |
  | `closed_worded_as_recovered` | P1 | A closed case without a recovered claim says "recovered" (a partial count such as "1 of 2 … recovered" is exempt) |
  | `confirmed_verdict_without_recorded_coverage` | **P2 warning** | A confirmed tier whose verdict recorded fewer than a pair, 2 modalities or 2 observers |

  - The P2 rule is a warning because C2-1 already words such a record as
    suspected. It flags the engine record without holding the document
    (P-D96E4C carries it).
  - A validation report held at draft keeps its class: "Draft Validation
    Assessment — Consistency Review — Nonproduction".
- **Later:** `States.Analysis`, `Mechanism` and `RootCauseState` become
  projections of the claims. The owner-reviewed snapshots change and go to the
  owner as one batch.
- **C3 (2026-12-22):** the RCA page reads the claims (`readCaseClaims` in
  `rcaCase.ts`, via `caseExtrasFromReport`).
  - The headline level, phrase and secondary line come from
    `claims.headline`.
  - The page's "confirmed" is the Fault claim; the owner line reads the
    RootCause claim.
  - A claim set with an unknown version, key or state is ignored as a whole.
  - The page's stream-count rule stays only as the fallback for a report
    without claims (an older server, or a failed report read). It then says at
    most "Confirmed fault — cause not determined.", never a confirmed cause.
  - `confirmed_fault` is a fifth page level (blue pill).
  - Parity tests read the Go source: the phrase, the five headline keys, and
    the reading guide line for line.
- **C4:** the correlation list API, dashboard labels and Iris read the claims,
  in five changes:
  - **C4-1 (2026-12-22):** the `fault_claim` column (converge, both
    `init.sql` copies, every history copy), `FaultFromProjection` and the
    parity fixture. Nothing writes the column yet, so every row reads fail-closed.
  - **C4-2 (2026-12-22):** the engine records `fault_claim` at every persist
    and heartbeat touch (`src/correlation/claims.py`, the line-for-line
    mirror of the Go rule, checked against the same parity fixture). When the
    blob size cap shortened the stored ranking, the row states the claim of
    the stored blob, and a touch of that version never states more. No
    version, hash or replay pin moves.
  - **C4-3 (2026-12-22):** `/api/correlations` returns `fault` (the
    recorded claim read fail-closed by `FaultFromProjection`; the raw column
    is not served) and accepts `?fault=`; stats add `open_confirmed_fault`
    and `confirmed_fault_7d_pct`, summary adds `confirmed_fault`, beside the
    tier counts, which keep their meaning. Counts and the filter use one SQL
    expression, `corrFaultExpr`, proved equal to the Go reader for every
    (tier, recorded) pair in a real ClickHouse. §3a test:
    `correlations_fault_claim_test.go`.
  - **C4-4:** Iris words verdicts from the claims (prompt, tools, gates,
    ChatOps); `noclabel`'s tier phrases are removed. Three PRs:
    - **4a (2026-12-22), plumbing, no behaviour change:** `ai.CaseClaims`
      (`ai/case_claims.go`) is the verdict half of the claim set — Fault,
      Localization, Mechanism, RootCause, their bases and the headline — in a
      package that does not import `internal/rca`; the server converts with
      `aiCaseClaimsOf`, and `TestAICaseClaimsVocabularyMatchesRCA` pins the two
      vocabularies together. The reader fails closed: a missing set, another
      version, a state outside its vocabulary or a headline stronger than its
      claims drops the WHOLE set (no fault confirmed, no cause established, no
      line). `CauseEstablished` needs a confirmed root cause AND a confirmed
      fault. Every text is one bounded prompt line. `ai.Problem.Claims` comes
      from `GetProblem` (`rca.ClaimsFromMeta` over the same row, which now also
      selects `state`), `RCAResult.Claims` from the report, and replay cases
      carry them (`ReplayProblem.Claims`; an older case reads as not read).
      `Problem.Verdict` stays the tier (routing, policy). Tests:
      `ai/case_claims_test.go`, `ai_case_claims_test.go` (parity over
      `fault_claim_parity.json`, GetProblem positive/negative/contradictory/
      missing, §3a, replay export).
    - **4b-1 (2026-12-22), the gates:** `verdictHonesty` reads `CaseClaims` at
      three levels — established cause passes; confirmed fault strips only
      the cause-certainty markers (`causeCertaintyMarkers`; "confirmed" is
      true of the fault); anything else, a confirmed tier with unread claims
      included, strips every certainty marker. The statement rules move from
      the tier to the claims: `itemCauseEstablished` / `anyCauseEstablished`
      / `causeEstablished` (R2 own-cause, foreign cause, change causality).
      `EvidenceItem.Claims` is stamped beside `Verdict` by `get_problem` and
      `get_rca_verdict`; `stampIncident` takes the incident's claims; the
      agent loop and the skill path take the claims of the ONE incident
      their items carry (`incidentClaims`; two incidents → unread). Today no
      case has an established cause (the report never sets
      `RootCause.Identified`), so on real data every cause sentence is a
      candidate; the established level is exercised by fixtures. The tier
      still routes (`CondVerdictTier`) and labels.
    - **4b-2 (2026-12-22):** wording. Every Iris text that states how sure
      Correlix is now repeats the case's claims line (`CaseClaims.Line`, or
      `ClaimsUnreadLine` — "fault and cause not established (claims
      unavailable)" — when the set is not read): the problem prompt's
      `headline:` line (the tier stays, relabelled `verdict tier:`),
      `get_problem`, `get_rca_verdict`, `get_confidence_breakdown` and
      `ProblemExplanation.Headline`. `problemClosingInstruction` takes the
      claims: an established cause may be narrated; a confirmed fault may be
      stated with its cause only "possibly … (unconfirmed)"; anything else
      states the symptom. Ranked hypotheses read "candidate cause
      (unconfirmed)" — their label grades fault evidence and is never
      appended as a cause level. The AgentDoctrine tells the model to repeat
      the headline verbatim; ChatOps shows `Status: <headline>` instead of
      "Verdict: X (82%)" and "Likely cause: …". No case confidence is a
      percentage anywhere (`ProblemExplanation.Confidence` stays in the API,
      empty). `noclabel/confidence.go` (`LevelFor`, `PhraseFor`,
      `ConfidencePhrase`, the four phrase constants) is deleted;
      `IsContextStory` moved to `noclabel/context_story.go`.
      `rca_claims_phrase_guard_test.go` fails on any string literal holding
      "Confirmed cause"/"Likely cause" outside `rca_claims.go`, and on any
      `x.Confidence * 100` in the backend.
    - **4c-1 (2026-12-23):** the Iris list surfaces. `ai.Problem.Fault` is the
      Fault claim a list row recorded (`fault_claim`, now selected by the
      active-problems and time-window reads) read by
      `rca.FaultFromProjection`. `Problem.FaultState` words every case:
      readable claims decide, else the recorded fault under the tier's
      ceiling, else the tier's floor (a confirmed or suspected tier is a
      SUSPECTED fault). `FaultLabel` uses the dashboards' words ("Confirmed
      fault", "Suspected", "Not confirmed"). `MaturitySentence` takes the
      case, the counts gain `confirmed_fault_count`, `suspected_fault_count`
      and `observed_fault_count` beside the tier counts (which still rank and
      select the queue), and the shift handover, time-window, quick-summary
      and focus texts count confirmed faults. "What is the top incident"
      re-reads the leader as a single case, so its claims decide the wording.
      The hypothesis engine note names the fault, never the tier. Tests:
      `ai/case_fault_test.go`, `ai_case_claims_test.go` (parity with
      `FaultFromProjection`), `irishypo/hypothesis_test.go`, and
      `ai_list_fault_integration_test.go`, which runs both list reads against
      a real ClickHouse in CI (the root package's `…InClickHouse` tests now
      run there).
    - **4c-2 (2026-12-23):** the same words in the Iris panel. The live-state
      card counts faults (`faultCounts` in `tabs/Iris.tsx`; an answer saved
      with tier counts only shows no confirmed fault), the status badge reads
      "Confirmed fault", and the hypothesis and investigation traces share one
      engine heading (`iris/engineVerdict.ts`, `faultOf` + `FAULT_NOC`). Tests:
      `HypothesisTrace.test.tsx`, `InvestigationTrace.test.tsx`,
      `Iris.starters.test.tsx`.
  - **C4-5 (2026-12-22):** the dashboards word each case from its Fault
    claim (`faultOf` in `rcaPhrases.ts`, the client tail of
    `FaultFromProjection`): Command Center ("Confirmed fault" state, KPI
    "Confirmed faults"), Correlations (status column, chips, filter and
    `?fault=` deep links; a legacy `?tier=` link maps to its claim), the
    Overview and Front Page spotlight, recommended action and KPIs, the path
    banner and the time view. Stats add `open_suspected_fault`; the summary
    adds `suspected_fault` and `observed_fault`, from the same `corrFaultExpr`.
    The path view keeps `verdict` = the tier (ticket policy) and adds `fault`;
    its narration and drawn state use `wordingAnalysis`, and a confirmed fault
    reads "Fault confirmed by independent sources; the grounded evidence points
    to X. Cause not determined." — no location or cause claimed. The time view
    adds `fault` = the report's Fault claim.
- **C5 (2026-12-22):** ticket text from the claims. The path view carries the
  whole claim set (`PathView.Claims`, not serialized); `buildTicketPayload`
  copies the version, headline key, `Headline.Line()`, the Fault and RootCause
  states and the named cause onto the payload as plain strings
  (`internal/ticketing` cannot import `internal/rca`: rca's tests import it).
  `internal/ticketing/claims.go` renders `FaultWords`, `CauseWords`,
  `ClaimsLine` ("Fault: … · Cause: …") and `LeadLine`, fail closed: a payload
  with no claims (queued before C5) or an unknown state is at most a suspected
  fault with the cause not determined; a cause is stated as fact only with a
  confirmed fault; a cause or confirmed-fault headline over an unconfirmed
  fault falls back to the claims line. ServiceNow/Jira description and update
  note, Slack, Teams and PagerDuty read them; no destination shows the
  confidence as a percentage, and PagerDuty no longer sends `confidence`.
  `Verdict` stays the tier and the only priority input (P3 owns priority).
  The claims are in `PayloadHash`, so a change of claims (or of the claims
  version) is one update note; since 2026-12-24 a change of wording alone sends no note.
- **C6:** engine E8 cause/mechanism clauses (shadow).
