# RCA-Driven Auto-Ticketing (Correlix → ServiceNow) — DONE (loop closed)

**Status: P1–P6 SHIPPED. P6 (2026-06-28) closed the last leg — the external
ServiceNow Table-API CREATE was exercised end-to-end on the running stack against
a bundled mock ServiceNow: a real `suspected` correlation object auto-filed
`INC0000001` over real HTTP, with the Correlix ticket link advancing to
`state=open`.** Queued 2026-06-16.

- **P1 (`a1ca360`, 2026-06-27):** data model (migration `0016`, 4 net-new tenant
  tables + FORCE RLS), `buildTicketPayload` (reuses `buildRcaPathView`), pure
  `evalTicketDecision` policy engine, in-mem/pg `ticketingStore` seam, tests +
  cross-tenant isolation.
- **P2 (2026-06-27):** `serviceNowAdapter` (Table API, SSRF-guarded, secret-safe
  errors, RCA `correlation_id` dedupe + `u_correlix_*` fields), httptest mock
  ServiceNow, outbox `ticketWorker` (SKIP-LOCKED claim, exp-backoff+jitter,
  dead-letter, never-double-create via correlation-id lookup, audit + link
  advance). `make test-ticketing-unit` / `test-servicenow-mock`.
- **P3 backend (2026-06-27):** request-free `chRowsScope`/`loadCorrSlice`
  (`552c7a2`) so background jobs build payloads off-request; conn resolver
  (`itsmConfigStore.ticketSystemConfig` — each tenant's OWN ServiceNow);
  `ticketSweeper` (`efb7a88`) = the policy→enqueue path (scan recent corr objects
  across tenants → `buildRcaPathView`→facts→payload → `evalTicketDecision` →
  enqueue create/update; pure `decideSweepAction`, tenant-scoped `resolvePolicy`
  w/ default-on fallback + explicit-disable opt-out); worker + sweeper started in
  `main()` under `FEATURE_RCA_TICKETING`. REST APIs: incident-policy CRUD +
  `/{id}/test` simulator, `/api/correlations/{id}/{tickets,ticket,ticket/sync}`,
  `/api/tickets/{outbox,audit}`, and `ticket_status` on `GET
  /api/correlations/{id}`. Tenant-isolation tests (store + HTTP: token-stamped
  owner, own-only list, cross-tenant 404, no outbox leak).
- **P4 UI (2026-06-27, `b7bf4f3`):** RCA Inspector **Ticket card**
  (`RcaTicketCard`, a self-contained slot on the correlation detail) — live
  state (No ticket / Creation queued / Open / Updated / Resolved / Failed),
  number→deep-link, last-synced + verdict, action audit trail, and
  perm-gated (infrastructure:write) Create/Sync that enqueue + re-poll;
  read-only callers see status only. Admin **RCA Auto-Ticketing** page
  (`IncidentPoliciesAdmin`, under Incident Response) — per-tenant incident-policy
  CRUD + a pure decision **Simulator** (`/{id}/test`). ServiceNow connection
  reuses the existing Integrations connector. Label maps keep engine enums out of
  the UI; 3 new component tests.
- **P5 live E2E (2026-06-28, `73b29ee`+`270f625`):** deployed to the running
  stack with `FEATURE_RCA_TICKETING=true`; migration 0016 applied; sweeper+worker
  started; incident-policy CRUD + simulator + outbox/audit + `ticket_status`
  validated on REAL data; manual create → 202 → outbox row → worker claim → conn
  resolver correctly **held** ("no ticketing connection configured") with no link
  / no double-anything. **Found + fixed a latent P2 bug** (the outbox claim SQL's
  ambiguous `id` in `RETURNING`, invisible to the in-mem tests) and added a
  `DATABASE_URL_TEST`-gated Postgres regression test that fails on the bug and
  passes on the fix.
- **P6 external create leg validated (2026-06-28):** a standalone, stdlib-only
  **mock ServiceNow** (`deployment/docker/mock-servicenow/`, incident Table API
  subset + Basic/Bearer auth + `/inspect` + a chaos knob) is shipped as an opt-in
  compose service (`--profile mock-snow`, off by default → fresh-install safe).
  The api reaches it via `SSRF_ALLOWED_HOSTS=mock-servicenow`. The repeatable
  driver `scripts/validate-rca-ticketing-e2e.sh` configures the global tenant's
  connection → mock, installs a permissive policy, and drives a REAL correlation
  through sweeper→outbox→worker→**HTTP create**→ticket link. **Live result:** a
  `suspected` object (`sig.ent.middle-mile.dia-egress-latency`) filed
  `INC0000001` carrying `correlation_id` + `u_correlix_*`, and
  `GET /api/correlations/{id}/tickets` reported `state=open number=INC0000001`.
  **Found + fixed a second latent bug** (again invisible to the in-process
  tests): the platform/global tenant's correlation objects are written with
  `tenant_id=""`, but its incident policy is stored under the canonical id
  `"global"` (principalTenant), so `resolvePolicy("")` missed it and the sweeper
  silently fell back to the DEFAULT policy — a configured global policy could
  never take effect. Fixed by canonicalizing the sweeper's candidate tenant
  (`canonicalCorrTenant`, `""`→`global`) so policy, link, outbox, and connection
  all key the same tenant the operator configured; guarded by
  `TestSweeperCanonicalizesGlobalTenant`. See
  `deployment/docker/mock-servicenow/README.md` for the run.

  **Remaining (optional, not blocking):** point at a real ServiceNow PDI for a
  vendor-side confirmation; per-tenant connections beyond the global tenant.

## Goal & core principle

When Correlix detects a ticket-worthy incident, open/update **one** external ticket
from the **RCA correlation object** — never one ticket per raw alert. The ticket
carries the RCA diagnosis: verdict, confidence, evidence used, missing evidence,
affected scope, owner recommendation, recommended action, and a link back to
Correlix.

**Bad:** 4 tickets (interface down · BGP down · probe loss · path degraded).
**Good:** 1 ServiceNow incident tied to one RCA object — *"Suspected local link
fault on e2e-edge1 Gi0/1"* with all evidence as work-note context.

Primary rule: **tickets are wired to `corr_object_id`, not raw alert IDs.**

## Architecture

```
Redpanda → correlation service → corr_objects/signals/edges/evidence
        → incident policy engine → ticket outbox → ServiceNow adapter → ServiceNow
```

- Correlation creates the RCA object. Incident policy decides ticket-worthiness.
  Adapter creates/updates. Ticket lifecycle follows the correlation object.
- **Ticketing must never block correlation.** Use an **outbox + retry** pattern.
- Builds on the existing ITSM control plane (see `netops-integration-platform-build`,
  `netops-security-policy-system`) — reuse async outbox/reconciler + cred encryption
  (`netops-secret-custody`) rather than greenfield.

## Data model (Postgres, tenant-scoped + FORCE RLS)

- **incident_policies** — when to create/update (external_system, min_verdict,
  min_severity, require_customer_facing, allow_probe_only, allow_internal_monitoring,
  require_persistence_seconds, suppress_flapping_seconds, assignment_group,
  default_impact/urgency, filters jsonb).
- **correlix_ticket_links** — RCA object ↔ external ticket (corr_object_id,
  external_system/instance_url/ticket_number/sys_id, dedupe_key, status, last_verdict,
  last_confidence, last_payload_hash, last_synced_at). Unique
  (tenant_id, corr_object_id, external_system).
- **ticket_outbox** — reliable async actions (create|update|add_work_note|resolve|
  reopen, idempotency_key unique, payload, status pending|sent|failed|retrying|
  dead_letter, retry_count/max_retries/next_retry_at/last_error). Index
  (status, next_retry_at).
- **integration_configs** — ServiceNow connection (instance_url, auth_type basic|oauth,
  encrypted creds, default assignment_group/category, custom_field_mapping jsonb,
  rate_limit_per_minute). Secrets encrypted; masked in API responses; never logged.
- **ticket_audit_log** — every action (actor system|user, old/new status, payload_hash,
  result, error). Compliance trail.

## Incident policy (MVP)

Create when **a named affected entity** (`HasAffectedEntity`; the JSON field
keeps its historical name `require_customer_facing`) AND (verdict=confirmed) OR (verdict=suspected AND
severity=critical) OR (critical health contributor persists > threshold) OR
(affected service/site/path is business-critical).

Never create when: internal/debug-only · active-check-only low-authority ·
undetermined · cleared within suppression window · duplicate open ticket exists ·
no meaningful affected entity. Raw critical alerts with no RCA object → no immediate
ticket unless a **fallback "health contributor" policy** is explicitly enabled.

## Payload — `BuildTicketPayload(corr_object_id, policy_id) -> TicketPayload`

Gathers corr_object + signals + evidence used + missing evidence + affected
device/interface/path/site/service + verdict/confidence/signature + recommended
action + RCA URL + owner. **Reuse `buildRcaPathView` (already shipped) as the
evidence/affected/missing/owner source** — it already produces this. Title:
`Suspected|Confirmed <fault type> on <entity/path>`. ServiceNow fields incl.
custom `u_correlix_*` (object_id/verdict/confidence/signature/owner/affected_*/rca_url),
configurable field mapping. Work-note templates for opened / verdict-change /
new-evidence / recovery / no-longer-correlated.

## Idempotency / dedupe

dedupe_key = tenant_id+corr_object_id+external_system. Idempotency keys:
`servicenow:create:<t>:<obj>` · `:update:<t>:<obj>:<hash>` · `:note:<t>:<obj>:<event_hash>`.
Never a 2nd active ticket per corr_object unless policy allows splits. On
create-success-but-link-store-fail → `LookupByCorrelationID` before re-creating.
Set ServiceNow correlation_id/correlation_display.

## ServiceNow adapter — `services/integrations/servicenow`

`ValidateConfig · CreateIncident · UpdateIncident · AddWorkNote · ResolveIncident ·
LookupByCorrelationID · HealthCheck`. HTTP w/ timeouts; retry only idempotent ops;
respect rate limits; capture error bodies with secrets redacted; structured logs
(tenant_id, corr_object_id, action, ticket_number). **Validate outbound URL belongs
to the configured instance** (SSRF guard). Stdlib `net/http` — no new dep.

## Outbox worker

Poll pending/retrying with `SKIP LOCKED` (reuse the report-scheduler pattern,
`netops-reporting-async-pipeline`); concurrency cap; exp backoff; dead_letter after
max retries; write ticket_audit_log; update link on success.

## APIs

Integrations: GET/POST/PUT `/api/integrations/servicenow` + `/test`. Policies:
GET/POST/PUT/DELETE `/api/incident-policies` + `/{id}/test`. Tickets:
GET `/api/correlations/{id}/tickets`, POST `.../ticket`, POST `.../ticket/sync`,
GET `/api/tickets/outbox`, GET `/api/tickets/audit`. Add `ticket_status` to
`GET /api/correlations/{id}`.

### Contract details (2026-07-11)

- **One enabled policy per (tenant, external system).** Enforced three-deep:
  partial unique index `incident_policies_one_enabled` (migration 0021), store
  layer (`errPolicyConflict`), HTTP 409 naming the conflicting policy. Runtime
  (`resolvePolicyState`) resolves default | active | opted_out | held — a
  multi-enabled violation FAILS CLOSED (ticketing held), never first-row-wins.
- **Simulator** (`POST /api/incident-policies/{id}/test`) returns `create`,
  `reason`, plus the exact policy evaluated (`policy_id/name/enabled/updated_at`)
  and `runtime_state`: `active` (this policy governs), `shadowed`
  (+`runtime_policy_id/name`), `held`, or `opted_out`. The simulator never
  reserves idempotency or enqueues.
- **Merged objects:** (the close sweep never acts on a merged object either.)
  Manual create/sync on a merged correlation returns **409**
  with `requested_correlation_id`, `canonical_correlation_id` (the TERMINAL
  survivor — merge chains followed ≤5 hops, cycle-safe, never across a tenant
  boundary) and `merge_depth`. Checked after the ownership guard, so the
  redirect never leaks a foreign object. Sweeper skips merged objects entirely.
- **ServiceNow field mapping:** `category=network` always; impact/urgency start
  at the policy's `default_impact/urgency`; only URGENCY escalates by verdict
  (confirmed → urgency 1). IMPACT is business priority and never rises
  automatically while customer impact is unmeasured (governance policy 3,
  2026-12-20): confirmed+critical → 2/1 = P2 with the 2/2 defaults, never an
  automatic P1. Explicit per-verdict slots win (the customer's own mapping).
  `Payload.PriorityBasis` records why (SNOW description, PD custom_details);
  excluded from `PayloadHash`. An UPDATE never sends `impact`.
- **Idempotency:** outbox key `system:create:tenant:corr_id` (no hash — one
  create per object ever) / `system:update:tenant:corr_id:payload_hash`;
  `UNIQUE(idempotency_key)` + `ON CONFLICT DO NOTHING` collapse manual/sweeper
  races; the link PK `(tenant, corr_object, system)` is the live-ticket anchor.
- **Tenant canonicalization:** object rows may carry `""` (platform); the ONE
  equivalence rule is `canonicalCorrTenant` (`""`→`global`, case/space
  normalized); `itsmKey` maps `global`→`""` for the env-seeded platform
  connector. Distinct real tenants never collapse (tested).

## RBAC

`integrations.read/write · tickets.read/create/sync · incident_policies.read/write`.

## UI

RCA Inspector "Ticket" card (status Not created|Open|Updated|Failed|Resolved,
number→link, last-synced, Create/Sync buttons gated by perm, history). Overview /
Recommended Action: "ServiceNow incident INC… is open for this RCA object" /
"Ticket creation pending" / blocked-reason ("active-check-only / internal monitoring
/ not customer-facing / below policy threshold"). Admin: ServiceNow setup + Incident
Policy editor. NO raw-alert ticketing language anywhere.

## Implementation order

P1 data model + BuildTicketPayload + policy eval · P2 mock ServiceNow + adapter +
outbox worker + retry/dedupe · P3 APIs + ticket_status on correlation detail · P4 UI
· P5 E2E on golden object `936cc7fe-…` (short desc "Suspected local link fault on
e2e-edge1 Gi0/1", payload incl. all evidence, outbox create, mock INC + sys_id,
link stored, ticket_status in API, UI card).

Make targets: `test-ticketing-unit · -integration · -e2e · test-servicenow-mock`.

## When a root cause closes (O11 2026-12-01, amended by governance policy 1, 2026-12-20)

O11 (2026-12-01): notify everywhere, auto-resolve only pages. **Policy 1
(owner, 2026-12-20) removes the page resolve:** never auto-resolve a PagerDuty
incident because anomalous events stopped — silence, telemetry gaps, event
expiry and correlation-window expiry are not recovery. An object closes on
quiesce OR on cap eviction; neither proves anything recovered.

| Destination | Close action (outbox `action`) | Ticket state at the destination |
|---|---|---|
| ServiceNow | ONE work note (`close_note`): "No longer observed: Correlix closed this case at <time> because its evidence went quiet. Recovery was not verified, so this is not a resolution; Correlix evidence: <link>" | unchanged — a person resolves it with a resolution code |
| Jira | ONE comment (`close_note`), same text | unchanged — never transitioned to Done |
| PagerDuty | the resolution gate (below): `resolve` with `resolution_basis=recovery_validated` only on validated recovery; otherwise nothing (`netops_ticketing_close_recovery_not_verified_total`) | resolved only on validated recovery |
| Slack, Teams | ONE "No longer observed" follow-up (`close_note`, `ClearedPoster`, warning accent) naming the Problem ID + evidence link; never a new alert | n/a |

**Resolve gate (worker).** A `resolve` outbox item is delivered only when its
payload carries `resolution_basis` = `recovery_validated` (the resolution gate)
or `operator` (an authorised manual resolve, P1-3). Anything else — including
every system resolve queued by the pre-policy close sweep — is audited
`refused_recovery_not_verified` and never retried. Default-closed.

**Resolution gate** (`internal/ticketing/resolution_gate.go`, policy 1). For a
PagerDuty link whose object is closed and settled, `CloseSweeper` calls the
injected `RecoveryReader`; the root package's `caseRecoveryVerdict` builds the
case's `rca.Report` from the same slice, later recoveries and monitoring
evidence as the RCA page, in the OWNER's tenant scope (read-only principal
bound to that tenant; a meta row naming another tenant is an error). Pure
`DecideResolve` resolves only when `States.Incident == "recovered"` (observed
recovery in every participating scope) AND `States.Monitoring ==
"completed_no_recurrence"` AND the monitoring end is after the recovery. Any
failed read, `active`, `not_started`, `recurred`, `not_verified` or
contradictory facts → hold with a stable reason. Service verification is not
required (`ServiceVerified=false` is stated in the resolve note); a case that
had end-to-end evidence cannot reach "recovered" until it recovered too.
Bounds: ≤ 25 verdict reads per tick, one page re-read at most every 5 min, the
recheck map reset past 10 000 entries. Idempotency key
`…:resolve_validated:…` (distinct from the pre-policy close key, which a
refused silence resolve holds). Metric
`netops_ticketing_resolve_recovery_validated_total`. The monitoring window is
the tenant's PagerDuty policy's (`rca.MonitoringWindow`); the RCA page uses the
first enabled policy, so the two agree when the PagerDuty rule's flap
suppression matches.

Mechanics (`internal/ticketing/close.go`, driven from `ticketing_sweeper.go`):

- **When.** The engine closes an object after `CORR_QUIESCE_S` (900 s) unseen; a
  flap inside that window keeps the SAME object open. The close sweep then
  waits `RCA_TICKETING_CLOSE_SETTLE` (default 15 m = the quiesce window) from the
  closed version's write time (`corr_current.created_at`) and re-reads the
  CURRENT state every sweep: not still `closed` → nothing.
- **Which tickets.** Links-first: a bounded, rotating page of live links (status
  `open`/`updated`, real `sys_id`) — only a ticket that was actually filed gets
  a close action, and an unconnected destination is skipped like the create
  path. A `merged` object is never acted on: the survivor carries the problem.
  The object row's tenant must equal the link's tenant (invariant; counted).
- **Once.** Idempotency key `system:action:tenant:corr:sha(sys_id)`; a close
  that was delivered or dead-lettered (audit ledger) is never re-enqueued, so a
  refusing destination is not re-asked every minute. Successful note → link
  `cleared` (still `Open()`: the ticket lives until a person closes it, and the
  inbound sync still moves it to resolved/closed).
- **No resolve → re-create cycle.** `DecideSweepAction` never creates or updates
  for a `closed`/`merged` object; the worker no-ops a stale create/update on a
  `cleared` link. Proven by `TestCloseNoteNeverStartsAResolveRecreateCycle`.
- Metrics: `netops_ticketing_close_{actions_enqueued,already_tried,recovery_not_verified,tenant_mismatch,failures}_total`.

## Non-goals (MVP)

No bidirectional sync · ServiceNow/Jira tickets are never closed by Correlix (a
person closes them; see above) · ServiceNow first (Jira/PD later,
same outbox/policy model) · no raw-alert tickets · no Redpanda→ServiceNow direct ·
never bypass the correlation object · internal/debug checks never create
customer-facing tickets.

## Acceptance

One incident per RCA object · ticket has RCA summary+evidence+missing+scope+action+
link · RCA updates add work notes to the same ticket · no duplicates · internal/debug
excluded · failures retry without blocking correlation · UI shows ticket status ·
tests prove the full flow.
