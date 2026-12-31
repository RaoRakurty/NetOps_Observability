# Correlix — System Invariants Register

> Companion to `FINDINGS-2026-07-21.md`. That register tracks *defects*; this
> one tracks the *properties* the platform must hold, and — the part that
> actually matters — whether each is **enforced by something that fails a
> build**, or merely believed.
>
> Last measured: 2026-07-22. Every "enforced" claim below names the specific
> test or gate. If a row says NOT ENFORCED, that is a real gap, not a to-do
> someone forgot to tick.

## Why this file exists

The 2026-07-21 audit found 84 defects sharing one generator: *remediation was
applied to the instance and not the class*. The deeper reason that was possible
is that the platform's invariants lived in prose — in `CLAUDE.md`, in code
comments, in reviewers' heads — where nothing could check them. 285 Go test
files were green throughout, because every one of them tested the happy path.

An invariant that no gate enforces is a preference.

## Enforcement ladder

| Level | Meaning |
|---|---|
| **BUILD** | A test fails if the property is violated. `go test` is merge-blocking, so this is the strongest tier available. |
| **GATE** | A CI job outside the test suite blocks merge (lint, vuln, config preflight). |
| **RUNTIME** | Enforced in production, but a violation is only visible after it happens (alert/metric). |
| **PROSE** | Written down; nothing checks it. |
| **NONE** | Not stated anywhere. |

---

## 1. Data durability

> *No event is acknowledged until it is durably stored or safely recoverable.*

| Aspect | Status | Enforced by |
|---|---|---|
| Ingest tier returns 2xx only after the sink accepts | ✅ | `acknowledgements: enabled` + disk buffers (F-04); **RUNTIME** |
| Bus producer surfaces non-2xx / transport failure | ✅ | **BUILD** — `bus_producer_failure_test.go` (7 status codes, transport, timeout) |
| Settings writes report a failed persist | ✅ | **BUILD** — `settings_persist_failure_test.go`, `TestNoVoidSaveLocked`, `TestSaveResultsAreChecked` |
| Operator-created devices survive a restart | ✅ | **BUILD** — `device_persist_test.go` (restart simulated via a second aggregator over the same backend) |
| ClickHouse writes check their status | ✅ | **BUILD** — `chhttp/chhttp_test.go` fires real failures (21 tests: the TOO_MANY_PARTS-vs-schema-bug 500 pair, 9-case taxonomy, transport, hang, mid-body reset, truncation). Structure held by `TestClickHouseAccessGoesThroughTheSeam` (AST) |
| Dead-letter path captures the reason | ✅ | **GATE** — ingest-contract-ci + `scripts/vrl-harness.py` |
| A licence ceiling never refuses or deletes a device and never drops one silently: past a HARD ceiling the first N by first-seen time are collected and the rest are listed as over the limit (owner decision 2026-10-03) | ✅ | **BUILD** — `TestCommunityCeilingCollectsTheFirst25AndListsTheRest` (37 scanned → 25 collected, 12 marked `over_limit`, usage 37, the licence note counts them, a create past the ceiling is 201 and over the limit, a delete promotes the next), `TestLicenceSourceMonitoringWithheld` (a source past the ceiling: all in the inventory, the excess listed with a reason), `TestLicenceDegradedListsOverCeilingDevices` (35 under Community: 25 collected, 10 over, page lists the excess), `TestTheFirstNByFirstSeenAreMonitoredAndTheRestAreOverTheLimit` / `TestDeletingAMonitoredDevicePromotesTheNextInLine` / `TestLicenceGrowthPromotesWithoutAnyOperatorAction` (internal/discovery) |
| A licence past its grace period removes CREATION only — existing data stays viewable and exportable | ✅ | **BUILD** — `TestLicencePostGraceReadsStayOpenWritesRefuse` drives EVERY feature-gated route with both a read verb and a write verb under a licence 10 days past grace: `/api/security/findings`(+`/facets`,`/trend`,`/{id}`) and `/api/auth/ldap/config` serve their GETs and refuse every other verb with `licence_state: post_grace`; `TestLicencePostGraceTenantAndOrgCreateRefuse` (second tenant/org refused, existing ones still listable); `TestLicenceInGraceChangesNothingAtTheChokepoints` (in grace every verb behaves as before). `internal/licence` proves the machine (`TestExpiryStateMachine` at every boundary, `TestPostGraceFallsBackButKeepsReads`, `TestZeroGraceIsStillZero`) |
| No licence state — absent, live, in grace, past grace, expired trial — can move an authorization decision | ✅ | **BUILD** — structurally by `safety_invariant_test.go` (the safety paths cannot import the entitlement service), and behaviourally by `TestLicencePostGraceChangesNoAuthorizationDecision`, which compares every (principal × module × level) decision from `requirePerm`/`requireAdmin`/`requirePlatformAdmin` across all five licence states and fails if one differs |
| A paid tier collects from every device past its monitored-device allowance, and Community never collects past 25 | ✅ | **BUILD** — `TestLicenceSoftOverageOnPaidTiers` (Team collects the 251st and records it; Community stores the 26th over the limit; past grace the hard Community ceiling applies, first-seen first), `TestLicenceGrowthPromotesAndSoftTiersCutNothing`, `TestSoftCeilingIsMonitoredDevicesOnPaidTiersOnly` (the softness table IS the decision), `TestOverageTrackerRemembersSince` (`overage_since` survives a restart) and `TestOverageTrackerFailsSoft` (a register that cannot be written costs the start time and nothing else). **GATE** — `rules-tests/licence-ceilings.test.yaml` proves a Community deployment at 96 % of its allowance fires none of the 80/90/100 % rules |
| A licence issued before a field existed still verifies | ✅ | **BUILD** — `TestNonTrialCanonicalisesExactlyAsBefore` (the `trial` field is `omitempty` in the canonical payload, so a non-trial document signs over the bytes it always did) and `TestTrialFlagIsSignatureCovered` (the flag can be neither added nor stripped). Confirmed live against the lab licence signed 2026-09-05 |
| The over-limit set is deterministic and survives a restart, whichever discovery source polls first | ✅ | **BUILD** — `TestTheOrderSurvivesARestartWhicheverSourcePollsFirst` (the persisted first-seen ledger, not boot-time poll order, decides), `TestTiesBreakOnIDSoTwoReadsAgree` (internal/devmon), `TestOneDeviceReportedByTwoSourcesTakesOneSlot` (one physical device, one slot; the same box in another tenant is a second device) |
| Backup/restore actually produces a restorable artifact | ✅ | **SCRIPT+DRILL, live-proven 2026-09-05 (S4)** — `scripts/backup-drill.sh` restores a REAL bundle artifact per store into disposable containers: Postgres (whole-cluster compare against live), ClickHouse (schema + `FORMAT Native` replay, row counts vs live), VictoriaMetrics (snapshot mounted as a throwaway vmsingle, a series queried back out) and the sealed custody envelope (decrypt + `sha256sum -c` against its own manifest). The api publishes the verdict (`netops_backup_drill_pass`, `_last_timestamp_seconds`, `_leg{leg}`) and `GET /api/system/backup/coverage` fills each engine's `last_verified` from it — a skipped or absent leg stays null with its reason, never green |

**What the first drill found**, which is the argument for having one: four components had been silently useless since they were written — the ClickHouse loop's `docker compose exec` ate the table list's stdin (1 of 26 tables ever dumped), the ClickHouse schema dump was TSV-escaped and unreplayable, the VictoriaMetrics snapshot was copied as a farm of dangling symlinks (20 KB, zero samples), and the OpenSearch call could not work at all against a security-plugin cluster. Every one of them produced a green MANIFEST line beforehand.

## 2. No silent failures

> *Every failure must become visible.*

**The CLASS is now enforced, not just instances (2026-07-27).** Until this date
every row below was a single *instance* of §10, and the general rule — CLAUDE.md
§10 "No silent failures allowed / All errors must be observable" — sat at **no
tier at all**. The 2026-07-27 audit found ~60 live instances of one defect: *an
error routed to the same branch as a benign empty state*, so a failure rendered
as "nothing wrong". The seed (`alerts/engine.go`) made a VictoriaMetrics outage
indistinguishable from "no rules firing" and therefore **mass-resolved live
alerts, closing pages during the outage**. Nothing caught it because the code is
structurally perfect — the error *is* checked; the defect is which branch is
taken — and every pre-existing guard asked a structural question. Two guards now
move the class to BUILD tier, and the guard *scope* itself was the deeper bug:
`goSources()` read only the root package, leaving **201 subpackage files
(alerts/, notify/, collectors/, nms/, ai/ …) outside every structural guard in
this repo**, while its anti-vacuity floor passed comfortably on the root package
and thereby certified the blind scope as healthy.

| Aspect | Status | Enforced by |
|---|---|---|
| Guards see the WHOLE module, not just the root package | ✅ | **BUILD** — `goSources()` now walks subpackages; floor raised to 400 so a regression to root-only (296) fails. Widening it immediately caught 3 real defects that had been invisible for months (two void persist funcs in `notify/`, an `Sscanf("%d")` in `collectors/`) |
| Every background launch in main() is drained or explicitly listed | ✅ | **BUILD** — `TestEveryBackgroundLaunchIsTrackedOrDocumented` (AST over `func main()`): a new goroutine must either join `workerGroup` or be named in `cancelOnlyWorkers()`. Closes CONC-MED-3, where `drain()` reported success while collectors, discovery, the report pipeline and 30-minute backfills were still mid-write. Current honest state: **15 tracked, 30 cancel-only** (adoption backlog in TRACKER) |
| gosec taint rules (G703/G704/G706) are excluded on a recorded basis | 🟡 | **PROSE** — the exclusion is not enforced by a gate. 35 findings triaged 2026-07-27 against pinned gosec v2.27.1: **zero reachable from untrusted HTTP input** (every sink is an env-configured URL/path, or is guarded by `isUUIDToken`/`indexBase`/`tenantSegRe`). Basis + reproduce command recorded in `src/backend/.golangci.yml`. Residual risk stated there: a genuinely tainted NEW sink would not be caught |
| A guard cannot silently stop covering a file | ✅ | **BUILD** — AST guards parse RAW source and treat a parse failure as FATAL. `stripComments` truncates at the first `//`, so any file with a URL literal was unparseable and was being **skipped with `continue`** — 54 files invisible, 8 with live findings. The guard written to catch "an error treated as a benign state" contained that exact defect |
| `package main` does not grow | 🟡 | **BUILD (ratchet, not a fix)** — `TestFlatPackageMainDoesNotGrow` pins the root package (originally 296 non-test files; **204 as of 2026-07-29** after the fifty-three Phase-1 extractions listed in docs/design/package-decomposition-plan.md); a new file fails the build and must go in a subpackage, and moving files out requires lowering the ceiling in the same commit. Proven to fire both directions. **This does NOT yet satisfy §2**: the 2026-07-29 four-reader audit measured **~23k LOC of business logic still in the root** (protocol clients, pure algorithm files, SQL builders, config stores, worker state machines) — the sized Phase-2 sequence is in the plan doc; see standing gap #8 |
| An error is never conflated with a benign empty state | ✅ | **BUILD** — `TestErrorIsNotConflatedWithABenignState` (AST). Blocking for new code; 39-file frozen baseline, **shrink-only**, each entry to be triaged and fixed or moved to the reasoned allowlist |
| A health flag can actually report unhealthy | ✅ | **BUILD** — `TestHealthFlagsCanBeFalsified`: a health bool assigned literal `true` and never falsified anywhere fails the build. Caught `alerts.Engine.healthy` (true at construction, never false, reported by `Health()` forever) |
| A metric-based alerting engine exists at all | ✅ | vmalert (F-16); **RUNTIME** — was entirely absent before 2026-07-21 |
| Unintentional ingest discards alert | ✅ | `VectorEventsDiscarded` (F-13/F-18); **RUNTIME** |
| Per-document index rejections are visible | ✅ | `doc_status.4xx` scraped + alerted (F-17); **RUNTIME** |
| `writeJSON` cannot emit an empty 200 | ✅ | **BUILD** — `TestWriteJSONMarshalsBeforeCommittingTheStatus` |
| Alert delivery failures are counted, not logged and forgotten | ✅ | **BUILD** — `notify/delivery_test.go` |
| Every alert rule names a metric that is actually produced | ✅ | **GATE** — ingest-contract-ci metric-name guard |
| CI gates report *why* they failed | ✅ | `preflight-configs.sh` always emits a reason (2026-07-22) |
| An unreadable audit trail cannot render as an empty one | ✅ | **BUILD** — `audit_failure_test.go` (F-73): a failing `auditRepo` must produce 503, never `200 {"events":[]}`. `Count` returns −1, never 0, for an unknown total |
| A registry never falls back to an implicit ephemeral store | ✅ | **BUILD** (tracker 245) — `TestApplicationStoreNeverFallsBackToMemory`, `TestApplicationsRefuseOnUnsupportedBackend`: a configured persistent backend with no implementation for a registry yields a nil store and a 501 with `APPLICATION_REGISTRY_BACKEND_UNSUPPORTED`, never an in-memory store that acknowledges writes it loses on restart. Memory is reachable only by an explicit `STORE_BACKEND=memory`; an unknown value aborts the boot (`TestInitStoreBackendRejectsUnknownValue`) |
| A store backend never fails over to another backend | ✅ | **BUILD** (tracker 245) — `TestApplicationsPostgresOutageDoesNotFailOverPG` (DATABASE_URL_TEST): with Postgres down the registry answers 503 `APPLICATIONS_STORAGE_UNAVAILABLE`, refuses the write, still reports `active_backend=postgres`, and after recovery holds exactly the pre-outage record. `TestUsePostgresFailureDoesNotSwitchBackends` pins the boot half |
| Registry storage that cannot serve is distinguishable from an empty registry | ✅ | **BUILD** (tracker 245) — `TestRegistriesStatusReportsTheRealBackend` + the `storageBadge` / Registries UI tests: `GET /api/registries/status` reports configured vs active backend, persistence, availability and reason; the page renders "PostgreSQL · Persistent", "Memory · Ephemeral", "… · Unavailable" or "Unavailable · configured backend: File" from that answer, and shows no badge at all when the posture is unknown |
| A rotated app-state password reaches the api's next connection with no restart | ✅ | **BUILD** (tracker 384) — `TestPGRotationReachesTheNextConnectionWithoutARestart` (DATABASE_URL_TEST, real Postgres): a DSN with no password boots from the mounted file; `ALTER ROLE` leaves an open connection working; a new connection is refused only until the file changes and then authenticates. `TestPGPassfileAloneDoesNotSurviveARotation` pins why the driver's own `PGPASSFILE` is not enough, and that an old api image can still authenticate through it. `TestPGNoCredentialAnywhereFailsBootClosed`: no credential, no login attempt |
| No new service credential in a compose environment, a chart environment or a script argv | ✅ | **GATE** (tracker 384) — `tests/test_no_credential_in_url.py` holds a ratchet of the ones that remain (a new one fails, a removed one must be deleted from the list), `tests/test_helm_chart.py` checks every rendered workload (CI's helm-chart job has helm; a machine without it skips loudly) |
| Applications survive an API restart | ✅ | **BUILD** (tracker 245) — `TestApplicationsSurviveAnAPIRestartPG`: two tenants' applications, the store closed and reopened, both records and their cross-tenant isolation intact |
| The correlation engine's Kafka intake cannot stay wedged while the process looks healthy (owner D1, 2026-12-12) | 🟡 | **CI** — `src/correlation/test_intake_deadline.py`: no progress (no record handled, no fetch round, no supervision round) for `CORR_INTAKE_DEADLINE_S` (300 s) while a bootstrap server accepts TCP ⇒ CRITICAL `event=intake_progress_deadline` + thread/task dump + exit 75; idle-but-polling, an idle replica and a broker outage (supervisor cycling, or TCP refused ⇒ `deferred_broker_unreachable`) never exit. The deadline runs on its own thread, so a wedged event loop is covered. BUILT, not yet seen trip on the lab. `/healthz` stays 200 by design (tracker 174, D2) |
| A standing page-class problem is re-announced, not paged once and buried (owner D4, 2026-12-12) | 🟡 | **CI** — layer 2: `internal/alertwebhook/page_reminder_test.go` (a still-firing `tier: page` alert is re-pushed once per `VMALERT_WEBHOOK_COOLDOWN`, 30 m); layer 3: `tests/test_watchdog_transitions.py::test_d4_*` (watchdog "STILL DOWN" reminder every 30 m, paused on ntfy 429/failure with Retry-After honoured). Independent: neither reads the other's state. Transition pushes are still unthrottled (tracker 326) |
| The external watchdog never starts, restarts or stops a container (owner D3, 2026-12-12) | ✅ | **CI** — `tests/test_watchdog_transitions.py::test_d3_*` (static scan of every executable line + a runtime outage run whose every docker call is a read) |

### 2a. Security producer (P3-EMIT, 2026-09-02)

| Aspect | Status | Enforced by |
|---|---|---|
| Evidence the bus refuses is dead-lettered, never dropped | ✅ | **BUILD** — `TestProducerFailureDeadLettersOntoTheBusAndNeverCountsLost` |
| `lost_total` moves ONLY when no sink kept a durable copy (the 189 contract) | ✅ | **BUILD** — `TestDeadLetterTopicFailureFallsBackToTheSpool` + `TestOnlyWhenEverySinkFailsDoesLostMove` |
| An unassessable control is UNASSESSED, never a Pass (§5g) | ✅ | **BUILD** — `TestHardeningWithNoConfigCaptureYieldsUnassessedNotPass`, `TestAdvisoryUnassessableDeviceIsUnassessedNotClear` |
| An unreadable rule-enablement set fails the run CLOSED | ✅ | **BUILD** — `TestRuleStateFailureFailsClosed` |
| One lane's source outage does not silence the others | ✅ | **BUILD** — `TestOneLaneSourceFailureDoesNotSuppressOtherLanes` (a hardening config-store outage leaves the advisory lane publishing; the run is partial and names the lane). Before 2026-12-02 the proof was the removed threat lane's syslog outage |
| No security verdict reaches the correlation engine: every record (verdicts and episode transitions) is produced onto `netops.security.audit` only; nothing is produced onto `netops.security` (owner 2026-12-03, §48). Only a FAILING verdict (Fail / Warning) opens a finding episode; a Pass, Unknown, NotApplicable or Error is stored with `transition=not_evidence` (owner 2026-12-02) | ✅ | **BUILD** — Go: `TestEveryVerdictGoesOnlyToTheFindingsStoreTopic` (internal/secbus: whatever verdict or clear a caller hands the Producer, including the config-drift evaluator, lands on the audit topic and nothing on the retired one), the episode fixture fails any scan that writes `netops.security` (internal/seclane `episodeFixture.scan`), `TestScanAllIteratesTenantsAndKeysEveryRecordByTenant`, `TestPassingVerdictIsNeverATransition`, `TestFailThenPassClearsAndPassThenFailAppears`, `TestUnknownInsideAFailingEpisodeIsNotAClear`, `TestLegacyPassingEpisodeIsDroppedSilently`. Engine: `src/correlation/test_security_decouple_312.py` |
| The threat-detection lane stays removed | ✅ | **BUILD** — `TestThreatLaneStaysRemoved` (security_lane_removability_test.go), `TestCatalogCarriesNoThreatRule` (secapi), `TestSignalClassIsRefused` (secbus) |
| The security PRODUCER stays removable (2 units + marked main.go blocks) | ✅ | **BUILD** — `security_lane_removability_test.go` (import allowlist + marker discipline; it imports nothing security-specific, so it survives its own recipe) |

## 3. Bounded execution

> *Every external operation has bounded execution time.*

| Aspect | Status | Enforced by |
|---|---|---|
| HTTP clients carry timeouts | ✅ | Measured: 28/28 clients bounded |
| ClickHouse reads carry execution guards + cancellation | ✅ | **BUILD** — `chhttp` applies `max_execution_time` + `cancel_http_readonly_queries_on_client_close` to EVERY call unconditionally; `TestRequestSettingsReachTheWire` proves they reach the wire |
| No unbounded response-body reads | ✅ | **BUILD** — `TestNoUnboundedResponseBodyReads` (source scan) |
| Pre-auth handlers cap their body | ✅ | **BUILD** — `TestPreAuthRoutesAreBodyCapped` |
| Postgres `statement_timeout` / pool bound | ✅ | **CI** — `pg-integration` (backend-ci.yml, `33cb45f2`) runs `TestPGStatementTimeoutIsApplied` against a live postgres:16-alpine: `SHOW statement_timeout` = the F-60 pool param |
| Bus produce is context-bounded | ✅ | **BUILD** — `TestProduceIsBoundedWhenTheBridgeHangs` |

## 4. Idempotent processing

> *Retries must not corrupt data.*

| Aspect | Status | Enforced by |
|---|---|---|
| Ticket creation adopts an existing ticket | ✅ | outbox + `LookupByCorrelationID`; **BUILD** (ticketing tests) |
| Inbound ITSM sync dedupes against the audit ledger | ✅ | **BUILD** — and it now LOGS if the ledger read is truncated rather than silently duplicating |
| kv key migration is idempotent | ✅ | **BUILD** — `TestMigrateIsIdempotent` |
| Consumer redelivery is safe | 🟡 | Deterministic `signal_id` makes it safe by construction; **PROSE** — no test forces a redelivery |
| A producer-side duplicate (same `signal_id`, a new message, after commit) writes one `corr_signals` row | ✅ | **BUILD** — `test_producer_duplicate_496.py` (§43) |

## 5. Backpressure

> *Slow downstream systems cannot crash upstream systems.*

| Aspect | Status | Enforced by |
|---|---|---|
| Alert fan-out is a bounded queue + fixed worker pool | ✅ | **BUILD** — `TestFanOutIsBounded`, `TestQueueOverflowIsCountedNotSilent` |
| Consumer lag is measurable | ✅ | kafka-exporter + `KafkaConsumerLag*` (F-46); **RUNTIME** |
| Unbounded maps evict | ✅ | **BUILD** — dashboard `seen`, export rate-limit windows, mem ticketing audit |
| Reads are paginated with a true total | ✅ | **BUILD** — `TestPaginatedReadsReportTheirTotal` |

## 6. Tenant isolation

> *Tenant A can never access tenant B data.*

| Aspect | Status | Enforced by |
|---|---|---|
| DB-layer row policies exist and fail closed | ✅ | Verified live: `cloud_costs` 0 → 1 policy, 15 → 18 total (F-50) |
| A pooled Postgres connection outside `WithTenant` reads NO tenant_iso row and writes none — including after it served a `WithTenant` transaction (it no longer falls back to the blank tenant, so installation/platform rows stay out of a forgotten-scope query); explicit scopes (`""`, a tenant, `*`) are unchanged | ✅ | **PG** — `TestPooledConnectionAfterWithTenantReadsNoRows`, `TestRolledBackWithTenantRevertsToTheSentinel`, `TestExplicitScopesStillReachTheirRows` (`internal/platformdb/rls_pooled_pg_test.go`): every pool connection starts with `app.tenant_id = platformdb.UnscopedTenant` (forced, not DSN-overridable — `TestDSNCannotOverrideTheUnscopedSentinel`); tracker 312, 2026-11-23 |
| Every feature ships an isolation test | ✅ | **BUILD** — `TestEveryScopedRouteHasIsolationCoverage`: a new scoped route needs a real isolation test or fails the build (§3a rule 5). 82 pre-existing routes baselined, set shrinks only |
| One tenant's failed write cannot destroy another's data | ✅ | **BUILD** — `TestAITenantConfigFailedSaveDoesNotDestroyOtherTenants` (F-64) |
| The removed query-language endpoint stays unrouted and unadvertised | ✅ | **BUILD** — `TestGraphQLEndpointIsGone`, `TestOpenAPIDoesNotAdvertiseGraphQL` (endpoint deleted 2026-12-09; it was once an auth bypass, F-72) |
| Ingest ports authenticate the producer | ✅ | **BUILD** — `TestProduceCarriesIngestAuth`; fail-closed config (F-08) |
| The security producer keys every bus record by the owning tenant | ✅ | **BUILD** — `internal/seclane`: `TestScanAllIteratesTenantsAndKeysEveryRecordByTenant` (partition key == event tenant, and a device never ships under another tenant's key), `TestScanNamesOnlyTheCallersOwnIndicesAndCHScope` |
| One tenant's disabled detection cannot change another tenant's scan | ✅ | **BUILD** — `TestDisabledRuleIsPerTenant` (P3-EMIT, 2026-09-02) |
| Monitoring state, counts and the over-limit list are per tenant; there is no monitoring write | ✅ | **BUILD** — `TestMonitoringCrossOrgIsolation` (two orgs through the real router: own-only device list and over-limit list, owner stamped from the token not the body, another tenant's status and delete → 404, `?as_tenant` into the other org ignored, per-tenant usage counts own devices only), `TestMonitoringWithheldIsScopedToTheCallersTenant`, `TestThereIsNoSwitch` (every non-GET verb is 405) |
| A customer's discovery scan is the customer's: read only by that customer (another's scan is the same 404 on GET/PUT/DELETE, `as_tenant` ignored), written only by the platform owner with the customer chosen explicitly, never re-homed, never using another owner's SNMP profile; two owners' copies of one box never overwrite, merge or suppress each other | ✅ | **BUILD** — `TestDiscoveryScopeCrossOrgIsolation` (real router, orgs A/B/C, operator and tenant admin), `TestDiscoveryScopesRLSIsolationPG` (FORCE-RLS, WITH CHECK, CHECKs, UNIQUE id), `TestSiblingNeverOverwritesAnotherOwnersRow`, `TestPlatformDeleteNeverSuppressesTheTenantSibling`, `TestTenantScopeTriesOnlyItsOwnCredentials`; §26 |
| The Provider scope shows only the platform's own data; "All tenants" labels every row | ✅ | **BUILD** — `TestProviderScopeIsolation` (tracker 365: owner + `X-Acting-Tenant: global` / `?as_tenant=global` lists only platform devices, saved objects, alerts, episodes and NMS integrations in both owner spellings `""`/`global`; another tenant's device / saved object / integration → 404 and its delete refused; no header or `all` lists every tenant's rows, each with its tenant; a tenant user or an org-admin not bound to Global sending `global` is ignored), `TestProviderScopeSDWANEdgeListedOnce` (the filed symptom: one edge reported by the Provider's SNMP discovery AND a tenant's controller (`source: api`) — Provider lists it once, as its own SNMP row; the tenant sees only its controller rows; All tenants lists all three with their tenant; the tenant's ids → 404 under Provider), `TestAuthorizeProviderScopeOwnerAliasing` (data resources: the Provider scope `global` also reads `""` rows — directional, an unbound `""` principal never reads `global`; identity resources stay strict), `TestScopeReadsIsDirectional`, `TestCollectionPlatformOwnerAliasing`; **pgintegration** `TestPGPlatformAliasScopes` / `TestPGPlatformAliasPolicyCatalogue` / `TestPGPlatformAliasRollback` (migration 0062: `global` reads `''` rows on exactly ten data tables, never on `users`; WITH CHECK refuses a tenant row) |
| Log search applies the ONE owner rule: under the Provider scope untagged telemetry (platform devices and unknown senders) is the Provider's own; a tenant reads its stamped rows plus untagged rows its own devices emitted; an unbound non-cross caller reads nothing; and every tenant-readable log family maps a device-identity field the filter can match | ✅ | **BUILD** — `internal/oslog`: `TestTenantFilterVisibility` (the generated clause is EVALUATED against the 2026-11-01 lab documents — flows from a Provider edge, a trap from an unknown sender, a tenant-stamped row, another tenant's row with a colliding host name — not compared by shape), `TestScopedLogFamiliesSatisfyIdentityContract` (both shipped `index-templates.json` copies: each family in `ScopedLogFamilies` maps `tenant_id` keyword and at least one `DeviceIdentityFields` entry with its kind's type, and the copies agree), `TestIsProviderScope`, `TestTenantFilterCrossIsUnrestricted`; root: `TestLogsSearchProviderScopeReadsPlatformTelemetry` (handler, owner acting as `global`, every signal, expectation written literally) and `TestLogsSearchTenantScopeIsNotProvider`. Proven to fire: dropping the Provider branch, the unbound fail-closed, `sampler_address`, or the ip-value validation each fails a named test (the flows gap, 2026-11-01: tracker 365 made Provider a real scope and the filter then matched no flow, because the flows family maps only `sampler_address`) |
| An untagged row is claimed only by an UNAMBIGUOUS identity: a device name or address that another owner's device also holds claims nothing for a tenant, on every OpenSearch and ClickHouse read path; a tenant's stamped ClickHouse rows stay visible when all its identities are ambiguous | ✅ (logs + flows/findings/tunnels; VictoriaMetrics NOT yet — tracker 370) | **BUILD** — root `untagged_claim_isolation_test.go`: two tenants and the platform sharing `core-rtr-1` / `10.0.0.1` (plus case, IPv4-mapped, name-equals-address and FQDN-short-label collisions); asserted on the wire for logs search, export spec, secapi + parsercov principals, the AI log tool (OpenSearch body), flows / app-identity / findings / tunnels clauses, the findings handler and AI ClickHouse tools, and the scheduled report's tunnels + findings SQL; `as_tenant` into another org ignored; cross-tenant unrestricted; no registry / unbound scope claims nothing; Provider keeps its own devices. `internal/seclane` `TestLogSourceClaimsOnlyUnambiguousIdentities` / `…NothingWithoutAClaimSource`; `reports` `TestDeviceScopeClickHousePredicates`; `internal/untaggedclaim` `TestUnambiguousDropsWhatAnotherOwnerHolds` / `TestForms`. Proven to fire: disabling the ambiguity check fails ten named tests (2026-11-11) |
| The service flow rollup counts only the tenant's own flows: no projected alias shadows a `netops.flows` column, so the tenant predicate reads the column (ClickHouse resolves a SELECT alias inside WHERE ahead of the column) | ✅ | **BUILD + REAL SERVER** — `internal/servicecat` `TestRollupInsertSQLAliasesNameNoFlowsColumn`; ClickHouse integration `TestRollupCountsOnlyTheTenantsOwnFlows` (backend-ci clickhouse-integration): acme's stamped flow + its own device's untagged flow = 2, another owner's untagged flow excluded (it was 3 before the 2026-11-20 fix — the `'<t>' AS tenant_id` alias made the predicate constant TRUE) |
| Digital Experience is per tenant, derivation included | ✅ | **BUILD** — `TestDEMExperienceJourneysCrossOrgIsolation`, `TestDEMExperienceChangesCrossOrgIsolation`, `TestDEMExperienceDerivedViewsAreScopedAndHonest`, `TestDEMExperienceIncidentIDsAreNeverConfirmed` (own-only lists, foreign journey/change/incident id → 404, `as_tenant` narrows only, the platform owner in the Global view refused on every route, and an incident id derived under another tenant's scope never resolves — incident ids are a function of the tenant) |
| A connector (NMS*) alert is owned by its enabled integration — and only that — on every alert surface | ✅ | **BUILD** — `TestNMSAlertCrossOrgIsolation`, `TestNMSAlertOwnerFollowsTheSnapshot`, `TestAlertOwnerUnit` (`nms_alert_isolation_test.go`), `nms/enabled_snapshot_test.go`. One derivation, `server.alertOwner`, feeds both `alertTenant` (episodes, incidents) and the visibility chokepoint (`alertVisibility.ownerOf`), so ownership and visibility cannot disagree. The `(tenant_id, integration_id)` label PAIR is believed only when it is in the NMS runtime's last `ListEnabled` snapshot (in-memory, refreshed per scheduler tick); a forged tenant_id, a disabled integration, NMS off, or the same id enabled only under another tenant → platform-only. Device alerts unchanged. Proven to fire: dropping the snapshot check leaks the forged alert to the tenant it names; dropping the owner function from the chokepoint hides each tenant's own connector alert (NMS-first F2) |
| Metric scope binds the caller's TENANT, not only its device labels: a device id a tenant chose (e.g. another tenant's unresolved controller system-ip) never admits a foreign series, and a restricted tenant's unresolved controller series stay out of the Global view; matcher values are PromQL-string-escaped (dotted ids parse; a quote in a device name cannot inject matchers) | ✅ | **BUILD** — `TestMetricsScopeNeverAdmitsAnotherTenantsUnresolvedControllerSeries` (real router; filters evaluated with VictoriaMetrics semantics; red on main 2026-10-25), `TestADeviceNameCannotInjectMatchersIntoTheScope`, `TestRegexAlternationIsAValidPromQLStringThatMatchesLiterally`. Wire form checked once against VictoriaMetrics v1.101 on the lab (not a CI leg). |
| A cloud metric series is stamped with the tenant whose cloud INVENTORY lists the resource (keyed by resource id), never with the tenant of a device that shares the resource's NAME; a resource no inventory lists — or two list — is unattributable: kept out of VictoriaMetrics and refused by the engine, never the platform tenant | ✅ | **BUILD + VECTOR TEST** (tracker 392 (a), 2026-11-24) — the api writes `cloud:<resource_id>` rows into the registry from `cloud.Store.ListResources` (tenant stamped from the connector row; ambiguous ids omitted; a device identity in the reserved namespace dropped, any case; an unread inventory holds the previous file): `internal/cloudtenant` tests, root `TestCloudRegistryIsOwnOnlyAndNeverTakenFromADeviceName`, `TestAnUnreadableCloudInventoryHoldsTheRegistry`. Vector `metrics_normalized` looks a `cloud_resource` sample up ONLY by `cloud:<index>` and `cloud_metrics_only` admits only a hit: `deployment/docker/vector/tests/cloud-tenant.yaml` (run by `tests/test_cloud_tenant_vector.py`, red-able guards on both shipped copies). Engine: the cloud lane is registry-anchored on `cloud:<index>` (`main.handle_metric`), `test_cloud_tenant_392.py` (red on the old code: B's same-named device no longer wins A's series). Series written before the fix keep their old `tenant_id` label until VictoriaMetrics retention; the read side never trusted it (device filters bind `resource_id=""`, cloud reads go by the caller's resource ids) |
| A restricted tenant's cloud series are hidden from the platform owner's Global metrics view by resource id as well as by tenant label — so history stamped before attribution stays hidden — and every cloud-lane series is hidden when the restricted inventory is unread or too large to name in one query | ✅ | **BUILD** (tracker 392 (b), 2026-11-24) — `TestRestrictedGlobalViewHidesTheRestrictedTenantsCloudSeries`, `TestRestrictedGlobalViewFailsClosedWhenTheCloudInventoryIsUnread`, `TestRestrictedCloudExclusionFailsClosedPastTheQueryCap` (2,000 ids), `TestNoRestrictionMeansNoCloudRead` (`cloud_tenant_isolation_test.go`; filters evaluated with VictoriaMetrics semantics). The inventory is read only on that path (`metricsScopeFiltersFor`), each tenant non-cross |
| A tenant's own watch alerts (BGP-watch prefix classes, cloud monitors — never peer-down) reach only that tenant's own Slack/PagerDuty RCA lanes, routed by the tenant the evaluator stamped; a tenant-less/platform alert reaches no tenant lane; one message per episode; lane secrets never reach a log | ✅ | **BUILD** (tracker 359, 2026-11-12) — `TestTenantWatchDelivery_CrossOrgIsolation` (two orgs through the real router + a real dispatcher pool, fake final senders: A's hijack/monitor → A's lanes only, B's PagerDuty stays off by default, peer-down / measurement-lost / a peer-down forging a class reach no tenant lane, `""`/`global` alerts never reach the platform's own `""` lanes, labels naming the other tenant ignored, scoped `?tenant=`/`as_tenant` ignored, re-fires and re-clears deduped, a failing lane counted on `tenant-slack` and logged without its secret), `TestMonitorTenantDeliveryCarriesTheEvaluatorsTenant`, `TestBGPWatchTenantOwned`, `TestTenantWatchLanesFrom`, notify `TestTenantWatch*` (episode dedupe, PD resolve on the opening key, unmatched clear closes PD only, bounded register, real Slack transport error scrubbed), ticketing `TestWatchAlerts*` (Slack default on, PagerDuty default off, omitted field keeps the choice, persisted). Proven to fire: dropping the platform-tenant refusal in both the router and the resolver delivers `global` alerts to the platform's lanes; dropping the secret scrub puts the webhook and routing key into the failure log. Episode state is in-process (a restart loses it; an unmatched clear still closes PagerDuty) |
| The audit → change-feed mirror carries only changes a person or API client made: the machine-to-machine `/api/internal/` receivers (the vmalert Alertmanager-v2 webhook, AlertingHeartbeat included — ≈ 25k deliveries/day on the lab vs ≈ 20 real changes) are recorded in the durable audit trail but never mirrored to `corr_signals` as untagged `audit_change` rows (tracker 493, 2026-11-28). The mirror's untagged rows remain visible to the platform owner only (strict row policy) and never reach the correlation engine (the bridge writes ClickHouse directly, not the bus) | ✅ | **BUILD** — `TestAuditSignalWorthy` (internal delivery not a change; lookalike path still is), `TestAuditInternalPrefixCoversTheVMAlertReceiver` (fails if the receiver moves off the prefix), `TestAuditBridgeKeepsInternalDeliveriesInTheTrail` (trail complete, mirror skips) |

**Gap — the highest-value one in this file:** §3a rule 5 is mandatory and unenforced. A guard that fails when a new tenant-scoped route lacks an isolation test would close the class the way `TestNoVoidSaveLocked` closed its own.

## 7. Recoverability

> *Every failure has a recovery mechanism.*

| Aspect | Status | Enforced by |
|---|---|---|
| A refused write rolls back in-memory state | ✅ | **BUILD** — `TestSettingsRollBackInMemoryStateOnFailedPersist` |
| Orphaned store keys self-heal | ✅ | **BUILD** — `kv_legacy_migrate_test.go` (copy-not-move, never overwrites live data) |
| A deleted device stays deleted | ✅ | **BUILD** — `TestDeletedDeviceStaysDeleted` (F-69 tombstones) |
| A revoked session/token stays revoked | ✅ | **BUILD** — `logout_revocation_test.go` (F-70): revokes return `(killed, persistErr)`, and the tests inject a persist failure rather than trusting the in-memory map. A logged-out refresh token is proven unable to mint a new session |
| A credential is never accepted into non-durable storage | ✅ | **BUILD** — `credential_durability_test.go` (F-76): the cloud-connector store returns nil off Postgres so the 501 guards are reachable; NMS refuses credential writes while still serving its catalog |
| An inbound webhook that lost events asks the sender to redeliver | ✅ | **BUILD** — `integrations_inbound_test.go` (F-75): `received` counts durable events, and any failure is a 500 so the sender's retry — the only recovery path — fires |
| A compliance record is written only for an action that persisted | ✅ | **BUILD** — `TestAdminSessionKillDoesNotReport204OnAFailedPersist`; `SESSION_REVOKED` is no longer emitted for a kill that did not stick |
| Demo estates are removable | ✅ | `demo_lab.py teardown` — manifest-driven, never pattern-matched |
| Restore from backup — the MECHANISM | ✅ | **SCRIPT+DRILL** — `scripts/restore-drill.sh` restores all THREE durable stores into empty scratch containers and asserts a canary (magic + exact timestamp) survived: Postgres (pg_dumpall), ClickHouse (schema + FORMAT Native data), OpenSearch (snapshot→delete→restore). Proven live: **17/17 assertions, RTO pg 21s / ch 9s / os 52s** |
| Restore from backup — a REAL BUNDLE ARTIFACT | ✅ | **SCRIPT+DRILL, S4 2026-09-05** — `scripts/backup-drill.sh` opens the file an operator would actually hold and puts it back, per store, then deletes every temporary. Distinct from the row above on purpose: the canary drill proves the mechanism, this proves the artifact |
| An off-host copy actually ARRIVED and is intact | ✅ | **LIVE-PROVEN once, 2026-09-05** — artifact + `.sig` + `SHA256SUMS` pushed over rsync-over-SSH to a separate host and **re-checksummed at the destination** (`sha256sum -c` OK). `BACKUP_REMOTE_VERIFY=1` is what turns "the push exited 0" into a proof; the run report records `remote.verified_at` and the Data Protection page reserves the word "proven" for it. **The schedule remains OFF by owner decision (2026-09-04, development lab)** — the mechanism is proven, the cadence is deliberately absent, and the page says both |
| The sealed custody root is in a copy at all | ✅ | **BUILD+LIVE (S4)** — `scripts/backup.sh` ships `data/swtpm`, `data/tls` and the wrapped DEKs as a SEPARATELY encrypted member (`openssl enc -aes-256-cbc -pbkdf2`), **fail-closed**: no `BACKUP_SEALED_PASSPHRASE` FAILS the component rather than degrading to plaintext or silently omitting it. Proven live: the envelope decrypted and all 100 files verified against its sha256 manifest, `data/swtpm` included. Before this the custody root was in NO copy — a perfect data restore would have decrypted nothing. **Scope correction, 2026-09-08:** the S4 proof supplied `BACKUP_SEALED_PASSPHRASE` through the ENVIRONMENT, so it never exercised the DOCUMENTED `.env` path — on which the passphrase travelled inside the archive it unlocks (H11). Fixed `cc40f701`: `env.backup` is stripped of `ARCHIVE_SELF_PROTECTING_VARS`, the strip is re-checked and a survivor aborts the run, and `restore.sh` carries the restoring host's own value forward so a restore cannot silently disarm the next backup. The live proof above still stands for the mechanism; it did not cover this path |

## 8. Schema / contract compatibility

| Aspect | Status | Enforced by |
|---|---|---|
| Ingest field contract | ✅ | **GATE** — ingest-contract-ci; every stamped field must be declared |
| Bus wire shape | ✅ | **BUILD** — `TestProduceWireShapeIsOneEnvelopePerRecord` |
| ClickHouse TTLs converge on existing installs | ✅ | **BUILD** — every `TTL` in `init.sql` must have a converge entry (F-58) |
| API response-shape stability | 🟡 | **PROSE** — `docs/design/sot-provider-model.md` pins some shapes; nothing checks them |

## 9. Configuration safety

> *Invalid configuration fails safely.*

| Aspect | Status | Enforced by |
|---|---|---|
| Configs survive a fresh load | ✅ | **GATE** — `preflight-configs.sh` in fresh-install-integrity |
| Store keys are absolute | ✅ | **BUILD** — `TestStoreKeysAreAbsolute` |
| Bounded query params fail closed | ✅ | **BUILD** — `TestBoundedQueryParamsFailClosed`, `TestNoDiscardedIntParseInQueryHandling` |
| Ingest auth is fail-closed | ✅ | `${INGEST_TOKEN:?}` — Vector refuses to start without it |
| Documented switches actually work | ✅ | **BUILD** — `TestEveryDocumentedEnvSwitchIsConsumed` (gap #6, 2026-07-30): every env token the operator docs present in code spans must be consumed somewhere real (backend Go incl. test-gated vars, deployment configs, scripts, sibling services); exemptions need a reason. Proven to fire: first run caught `LOKI_RETENTION_PERIOD` documented in DEPLOY_LINUX.md with no Loki anywhere in the stack (row deleted). Scope stated in-file: it proves existence/consumption, not per-switch BEHAVIOUR — that stays with each feature's tests (the `BUS_BRIDGE_URL=""` behavioural lie class, pinned by bus_producer's own regression test since 2026-07-22) |
| A security setting an operator enables is actually read | ✅ | **BUILD** — `TestEverySecuritySettingHasAReadSite` fails when any `SecuritySettings` field has no read site outside its own definition; `TestF68SettingsAreEnforced` pins the seven by name. Proven to fire (a field added with no reader fails the build) |
| A persisted struct field has a SQL column | ✅ | **BUILD** — `TestPersistedStructFieldsHaveColumns` (F-77). Proven to fire. Caveat stated in-file: it proves the column NAME is in the list, not that the value is bound in the right position |
| A persist function can report failure | ✅ | **BUILD** — `TestNoVoidPersistFuncs` (F-78) covers the whole `save`/`persist`/`flush` family, not just `saveLocked()`. Widening it **found 3 instances the 84-finding audit never listed** |
| A Features-page switch for the PROBER reaches the prober and fails closed (Paths P2, 2026-11-20) | ✅ BUILD, not run on the lab | **BUILD** — `internal/probercontrol` `TestReaderFailsClosed` (unread channel, nothing published, invalid/unknown-schema record, older than 120 s, future-stamped, switch not named → OFF; env read only when no channel exists), `TestRoundTripAppliesWithoutRestart`; `collectors` `TestGatedCollectorStartsAndStopsWithItsSwitch` / `…RelaunchesAtCheckCadence` / `…StopsOnShutdown`, `TestControlKVIsTheAuthenticatedChannel` (AUTH before every read/write; refused AUTH = error = OFF), `TestEnvTargetsKeepOnlyAllowedTargets` (loopback/link-local/metadata/multicast refused even from the install list); root `TestFeatureSpecsAreReadAndSafe` (delivered ⇒ on the page, Live, Risky, not console-only) and `TestAPIPoolNeverRunsProberMeasurement` |
| The prober believes only SIGNED control records (Paths P3, 2026-11-21): an HMAC-SHA256 envelope under PROBER_CONTROL_KEY (api + prober only), bound to the record kind; unsigned, forged, wrong-kind or no-key ⇒ OFF; the previous key is accepted for 10 min after a rotation | ✅ BUILD, not run on the lab | **BUILD** — `internal/probercontrol` `TestSealOpenBindsKeyKindAndBytes`, `TestNoUsableKeyRefusesBothWays`, `TestRotationAcceptsThePreviousKeyForTheGraceWindow`, `TestReaderSignatureReasons`, `TestPublisherWithoutKeyPublishesNothingAndSaysSo`, `TestReaderFailsClosed` (a P2 unsigned record reads OFF) |
| The api believes only SIGNED prober path sets (tracker 475, 2026-11-22): every shared channel the prober publishes paths on (per-vantage key, legacy key, PROBE_PATHS_FILE) carries a `probe-paths` result envelope under PROBER_CONTROL_KEY with the measuring vantage and its issued-at; unsigned, forged, other-key, other-kind, moved to another vantage's slot, older than 300 s, future-stamped or older than one already accepted from that vantage ⇒ the set contributes no path, owner or hop to `/api/probe/paths`, the path-graph ingest, the RCA direction enrichment or the seam bootstrap; counted in `netops_prober_results_total{kind,reason}`; the unsigned form only under the console-only `PROBE_PATHS_ACCEPT_UNSIGNED` | ✅ BUILD, not run on the lab | **BUILD** — `internal/probercontrol` `TestResultMissingSignatureIsRefused`, `TestResultTamperedBodyIsRefused`, `TestResultWrongKeyIsRefused`, `TestResultAnotherKindIsRefused`, `TestResultFromAnotherVantagesSlotIsRefused`, `TestResultStaleOrFutureIsRefused`, `TestResultReplayOfAnOlderRecordIsRefused`, `TestResultLegacySwitchAcceptsUnsignedButNeverABadSignature`; `collectors` `TestFetchProbePathsAllRefusesAnUnsignedVantage`, `TestPersistSignsTheSharedFile`, `TestReadProbePathsFileVerifies`; root `TestProbePathsChannelRefusesAForgedSetAndServesTheSignedOne`, `TestAcceptUnsignedPathsIsConsoleOnly` |
| Both Digital Experience prober channels are SIGNED (tracker 475, 2026-11-22): the work queue `netops:dem:targets` is a `dem-targets` record under PROBER_CONTROL_KEY carrying the api's issued-at and publish TTL — the prober measures NOTHING from a queue that is unsigned, other-key, other-kind, tampered, older than its TTL (capped 45 min), future-stamped, older than one already accepted, or read with no key; every run batch `netops:dem:runs:<vantage>` is a `dem-runs` result envelope opened by the same verifier as the path sets (unsigned, bad signature, other kind, another vantage's slot, older than 120 s, future-stamped, replayed ⇒ none of its runs reaches any tenant's experience grade; signed runs are attributed to the signing vantage); counted in `netops_prober_results_total{kind="dem-runs",reason}`; the unsigned run form only under its own console-only `DEM_RUNS_ACCEPT_UNSIGNED` (the path switch never accepts runs) | ✅ BUILD, not run on the lab | **BUILD** — `internal/probercontrol` `TestDEMTargetsReaderRefusals`, `TestDEMTargetsReplayOfAnOlderQueueIsRefused`, `TestDEMRunsRefusals`, `TestDEMRunsReplayOfAnOlderBatchIsRefused`, `TestDEMRunsLegacySwitchAcceptsUnsignedButNeverABadSignature`, `TestWriteResultMetricsWritesOneHeaderForEveryKind`, `TestSignatureGoldenVectorMatchesTheDemoSigner`; `collectors` `TestFetchDEMTargetsRefusesEveryUnprovenQueue`, `TestFetchDEMRunsRefusesAnUnsignedBatch`, `TestFetchDEMRunsRefusesABatchFromAnotherVantagesSlot`, `TestFetchDEMRunsRefusesAReplayedOlderBatch`, `TestPublishedDEMTargetsAreSignedAndReadBack`, `TestPublishedDEMRunsAreSignedAndReadBack`, `TestNewDEMSignsBothWaysWithTheRenderedKey`, `TestDEMRunnerWithoutAKeyMeasuresNothing`; root `TestDEMRunIntakeRefusesAForgedRunAndGradesTheSignedOne`, `TestAcceptUnsignedDEMRunsIsConsoleOnlyAndSeparate`; `tests/test_demo_fill_signing.py` |
| A measured path is its target's TENANT's data (Paths P3, 2026-11-21): stamped on the trace, part of its identity, filtered on GET /api/probe/paths and the topology path-trace enrichment, ingested into the path graph under its own tenant; a remote push is stamped from the token, never the body; untagged (install-time) paths belong to PATH_GRAPH_TENANT when set, else the platform | ✅ BUILD, not run on the lab | **BUILD** — root `TestProbePathsCrossOrgIsolation` (own-only, forged body tenant ignored, as_tenant ignored, same vantage id never overwrites another tenant, PATH_GRAPH_TENANT owns only untagged), `TestProbePathsVisibleToRule` (restriction, Provider, unbound scope reads nothing); `collectors` `TestPathRegistryKeepsTenantsApart`, `TestPathFingerprintOnlyWhenAPathWasMeasured` (another tenant's trace never feeds a DEM score). **Direction (2026-12-27):** the trace and routing files the engine reads now carry the owner, and a tenant is directed by its own rows only: root `TestProbePathExportNamesTheOwner`, `TestRoutingPairExportNamesTheOwnerOfBothDevices`; engine `test_direction_tenant_isolation.py` (two tenants, same addresses and names) |
| Prober targets come from each tenant's own Digital Experience catalogue and are checked THREE times (Paths P3, 2026-11-21): at save (never-probed literal refused), at publish (the api resolves, applies the probe-target rule against the OWNING tenant's inventory and pins the address), and in the prober (signed record only, IP literals only, never-probed refused again); with a channel the env list is never read; the suggestions endpoint returns only the caller's own edges and catalogue count | ✅ BUILD, not run on the lab | **BUILD** — `internal/dem` `TestValidateRefusesNeverProbedTraceTargets`, `TestPatchCarriesTheMeasurementSwitches`; root `TestProberTargetCollectChecksTheOwnersInventory` (another tenant's internal address dropped), `TestProbeTargetSuggestionsCrossOrgIsolation` (own-only, as_tenant ignored, loopback never offered); `internal/probercontrol` `TestTargetsRoundTrip`, `TestTargetsReaderRefusesWhatIsNeverProbed`, `TestTargetsReaderFailsClosed`, `TestTargetsPublisherRefusesAndBounds`; `collectors` `TestCatalogueTargetsSwapsInTheSignedList`, `TestCatalogueTargetsFailsClosed`; frontend `PathsSetup.test.tsx`, Playwright `paths.spec.ts` |
| A tenant setting reaches the surface it is named for | ✅ | **BUILD** — `rca_window_test.go` (F-80): `tenantRcaSince` on all 3 RCA surfaces, explicit `?since=` fails closed |
| …and enforced correctly, not merely read | ✅ | **BUILD** — `account_policy_test.go` (rules, pure) + `account_policy_http_test.go` (wired through the real login handler, incl. the rehash-must-not-reset-the-expiry-clock regression) |

---

## Standing gaps, ranked

1. **Restore proven for all 3 stores (17/17); OpenSearch repo registered + snapshotting daily.** Off-host DR and disk-sizing are CODE-COMPLETE and 🏷️ **tagged for first-customer validation** — see `docs/runbooks/first-customer-acceptance.md` §9 (TAG:OFFHOST-DR, TAG:F55-DISK). They are deferred, not open: the lab has no off-host store or large disk to finish the proof against; a real customer environment does. Not code. (§1, §7, BACKUP-FAILURE-DOMAIN.md)
2. ~~**§3a rule 5 is unenforced.**~~ **CLOSED 2026-07-23** — `TestEveryScopedRouteHasIsolationCoverage` fails the build when a NEW scoped route has neither a real HTTP isolation test nor a frozen-baseline entry. Proven to fire on an injected uncovered route. 82 pre-existing scoped routes (store/RLS-covered) are baselined; the set only shrinks as dedicated tests are written. (§6)
3. ~~**The tenant-create rollback is compile-reviewed only.**~~ **CLOSED 2026-07-26** — the named fix was made: `s.tenants` is now the `tenantRepo` interface (tenants.go), and `failRestrictRepo` (rca_window_test.go) injects the exact mid-request failure the gap said was impossible — CREATE succeeds, only `SetOperatorRestricted` fails. `TestTenantCreateRollsBackWhenRestrictionFails` and `TestOnboardRollsBackWhenRestrictionFails` exercise both F-81 rollbacks end-to-end through the real router (500 + tenant removed; onboard also removes the org). Proven to fire: deleting the handler's rollback `Delete` makes the test fail with "tenant still exists". (§7)
4. ~~**Postgres-dependent paths are compile-reviewed only.**~~ **CLOSED 2026-07-25** (`33cb45f2`) — the `pg-integration` job in `backend-ci.yml` runs the build-tagged Postgres tests against a pinned postgres:16-alpine every CI run: `statement_timeout`, the migration advisory lock, `pgAuditStore.Count/Offset`, `sweepAuditRetention`'s DELETE. (§3)
5. **`go test -race` runs only in CI.** No local gate; the sandboxes used for this work had no cgo. **2026-08-12:** the #151 branch is many commits ahead of origin and its CI — `-race`, staticcheck, gosec, govulncheck, the pg-integration job, the new `tls-install-boot` leg — has NOT executed; first run awaits the owner's push. Stated in the assurance report the same way.
6. ~~**Documented env switches are unverified as a class.**~~ **CLOSED 2026-07-30** — `TestEveryDocumentedEnvSwitchIsConsumed` guards the class mechanically (documented ⇒ consumed, exemptions carry reasons; fired on first run: the phantom `LOKI_RETENTION_PERIOD` row). Per-switch behaviour remains each feature's own tests — the honest limit, stated in the guard. (§9)
7. ~~**API response-shape stability is prose.**~~ **CLOSED 2026-07-30** — the shape is now pinned by build-time tests (`internal/httppage/contract_test.go`: the five header LITERALS, all-five-stamped-on-every-write, the envelope's exact keys) and documented for integrators (`docs/API_ACCESS.md` § Pagination & totals contract). The header-blind-client hazard has a documented, tested escape hatch: `?envelope=1` carries the same numbers in the body. Renaming any of it fails the build. (§8)
8. ~~**`package main` still holds substantial business logic, against the repo's
   own §2.**~~ **CLOSED 2026-07-30** — the programme ran to its finale. Phase 1
   (steps 18–59) extracted 53 domains; Phase 2 ran waves W0–W4, the RA re-audit
   classified EVERY remaining root file (61 INTEGRATOR / 34 FAT-deferred / 22
   FAT-CRITICAL — all 22 critical lifts shipped, RA.1–RA.16), and the **W5
   `/cmd` split landed**: the root is now the importable `backend` package,
   `cmd/api/main.go` is the sole `package main` (one line of wiring, §2
   satisfied), build ldflags + the shutdown-drain AST guard repointed. What
   remains in the root is inventoried WITH VERDICTS (plan doc § re-audit):
   handlers/wiring by design plus 34 FAT-deferred files extractable
   opportunistically. Security/correctness cores all live behind compiler
   boundaries; **growth stays ratcheted** (ceiling 200, lowered with every
   further extraction).

### Closed

- ~~**ClickHouse is the last un-fault-injected seam.**~~ **Closed 2026-07-22** by the `chhttp` package. All six seams — kv/settings, bus, notification, audit, credentials, ClickHouse — now have real fault injection. Building it found five things the source scan could not: 9 call sites still hand-rolling their own request, `chInsertJSON` accepting a `ctx` and discarding it, no execution ceiling on the rollup worker, the API proxy forwarding raw `DB::Exception` text to callers, and an unbounded `io.Copy` on that same path.

## How to use this file

## 8. Transport security (SEC-001.3, 2026-08-04)

The invariant: **no unauthenticated or plaintext hop between Correlix-owned
components exists in production.** As-built per-hop truth:
`docs/security/transport-inventory.yaml`; programme: tracker #151 →
`docs/security/CORRELIX_SECURITY_IMPLEMENTATION_BACKLOG.md`. The production
security validator (`internal/secprofile`, 16 rules, boot-refusal in the prod
profile — note its rule ids `SEC-00x` predate and do NOT correspond to the
backlog's `SEC-xxx` epics) is what puts a hop at RUNTIME; hops it has no rule
for sit at **NONE**, which is the honest reading of "nothing checks this".

**Post-programme state (2026-08-12):** #151 steps 1–3 ran to completion — the
enforce wave (2026-08-09), the 13-phase assurance run, and step-3 fixes
F-1…F-12 incl. the F-11 seal-or-quarantine build. The proof ledger is
`docs/security/TLS_ASSURANCE_REPORT_2026_08.md`; the inventory is now
service-complete *mechanically*
(`test_every_compose_service_appears_in_the_transport_inventory` — adding a
compose service without a transport decision fails the contract suite), and
its rows are pinned honest against shipped epics
(`test_transport_inventory_rows_reflect_shipped_epics`). What was PROVEN vs
merely built is per-row below. Gaps that REMAIN after the programme, stated
plainly: **(a)** no secprofile rule covers the bus or ingest lanes — a prod
boot with a plaintext bus would not be refused; **(b)** the CI legs `-race`,
staticcheck, gosec, govulncheck have NOT executed on this branch (no local
gcc; awaits the owner's push — extends standing gap 5); **(c)** the shipped
`compose.tls.yml` still publishes plaintext `:8000` (removed on the lab only);
**(d)** `api→gotenberg` (tenant PDFs) and two metrics-scrape hops remain
declared plaintext pending an owner decision (F-5 rows).

| Hop | Tier today | Raised by | Target tier |
|---|---|---|---|
| browser → nginx (ingress TLS; plaintext :8000 REMOVED on the lab 2026-08-09 — `ports: !override` 443-only; compose.tls.yml keeps :8000 until install.py messaging is TLS-aware) | PROSE | SEC-004 (promote profile; retire :8000 in the shipped variant with the installer work) | GATE + RUNTIME |
| nginx → api | **RUNTIME + wire-proven** (TLS-001/002/003; step-2 phase 6: no-cert refused, wrong-but-valid identity refused AND counted via `netops_tls_identity_rejected_total`) | — (accept-set narrowing proven on the wire 2026-08-09) | RUNTIME + BUILD |
| api → OpenSearch / ClickHouse / VictoriaMetrics / Postgres / Valkey | **RUNTIME + GATE** — the stores SERVE TLS (step-2 phase 5 wire identities; phase 6 negatives: OS anon 401 / write-only-read 403, valkey NOAUTH+plaintext refused); postgres additionally REFUSES plaintext TCP server-side (F-4 2026-08-10: `test_postgres_tls_entrypoint_requires_hostssl` + `TestPostgresRefusesPlaintextTCP`); per-edge contract rows with negatives pinned in `mtls-edges.yaml` (contract suite) | — (delivered by SEC-008…012 + F-4) | RUNTIME + BUILD |
| api → correlation | **RUNTIME + wire-proven** (APP-001; correlation serves its SVID on :8443, peer scoping enforced — monitor SVID 403 on app paths; step-2 phases 5–6) | — | RUNTIME + BUILD |
| victoria → api (metrics scrape) | RUNTIME (mTLS listener rejects certless scrape in prod) | SEC-003.3 registry formalizes the victoria SVID | RUNTIME + BUILD |
| vector-router → api (per-tenant sealing keys) | **BUILD + wire-proven feature-ON** (SEC-018.1 gate matrix proven live twice — step-2 phase 11 and the step-3 e2e re-run 2026-08-11 after F-6/F-7: router-SVID 200/audited, wrong SVID 401, stolen token 401, no cert refused, feature-off 404; end-to-end seal→store→audited-unseal PASS) | — (feature remains OFF on the lab by owner state; the property is proven, not dormant-assumed) | RUNTIME + BUILD |
| **every producer/consumer → Kafka** | **RUNTIME-adjacent** (ENFORCED live 2026-08-09: default-deny authorizer + PLAINTEXT:9092 removed, only MTLS:9094/FLOWS:9095/CONTROLLER:9093-SSL listen; tlsprobe probes all three + posture join; step-2 phase 6: ANONYMOUS sees 1/17 topics, Write netops.flows only, consume refused). No `secprofile` bus RULE yet — a prod boot with a plaintext bus would not be refused by the validator (GAP, remains) | SEC-006/007 remainder: a secprofile bus rule | RUNTIME + BUILD |
| collectors/prober → Vector ingest lanes | **RUNTIME-adjacent** (SEC-013.1/.2 mTLS client-cert requirement + per-lane tokens; shared-token fallback REMOVED — narrowing matrix proven live 2026-08-09: 4× per-lane 200 / shared 401; class guard in test_ingest_contract.py). No `secprofile` lane rule (GAP, remains) | a secprofile lane rule | RUNTIME + BUILD |
| syslog-ng → vector-aggregator | **GATE + RUNTIME** (F-1 fix 2026-08-11: mesh TLS with REQUIRED client cert — TLS-on never means server-only on this hop; pin `test_syslog_hop_serves_and_requires_mesh_tls`; proven live: no-cert refused, plaintext reset, marker landed over the TLS hop; tlsprobe + rotation sweep now cover :6601) | — (delivered by SEC-014.1/F-1) | RUNTIME |
| gnmic → devices (`skip-verify: true`) | **RUNTIME** (DEV-001 refuses in prod) | SEC-016 (Phase 2+) | RUNTIME + BUILD |
| device → syslog-ng (plaintext 514) | **RUNTIME** (DEV-002: lane must be *declared*) | SEC-014.2/.3 (Phase 2+ lane; v1 = declaration) | RUNTIME |
| device → SNMP trap (v3 fail-open for unknown senders) | **NONE** | SEC-015 (Phase 2+) — the fail-open closure | BUILD |
| device → goflow2 (protocol cannot encrypt) | PROSE | SEC-017.2: becomes a DECLARED plaintext risk acceptance | RUNTIME (declaration asserted) |
| backup destination encryption | RUNTIME (BKP-001, operator-asserted) | #150 GUI surfaces it | RUNTIME |

### 8a. Attribution + quarantine invariants (F-10/F-11, 2026-08-12)

New properties from the step-3 fixes; proof = the named test or the F-11
acceptance battery in the assurance report (F11.1–F11.12, run live on the lab
with the full TLS mesh and sealing custody ON).

| Invariant | Status | Enforced by |
|---|---|---|
| A device→tenant assignment takes effect on BOTH vector tiers without a restart (bound ≈ one export tick + content poll, ~75 s) | ✅ | **BUILD/GATE** — `TestWriteEnrichmentCSV_UnchangedContentDoesNotRewrite` + `test_vector_tiers_reload_enrichment_on_change` (F-10); live e2e measured **61 s** convergence (re-proven in the F-11 battery, INV-F11-11) |
| **No durable telemetry payload is stored in plaintext because tenant attribution failed** — registry-MISS events are sealed wholesale into `netops-quarantine-*` under the dedicated `quarantine` key scope. BOUNDARY: holds when sealing custody is enabled (the feature's own boundary — custody off means no tenant sealing exists either, so there is no asymmetry; the claim may not be spoken for such a deployment) | ✅ | **GATE + RUNTIME** — generated-stage tests (`processors/quarantine.go`+test) + VRL-harness discriminator matrix; live F11.2 (sealed envelope, zero plaintext leak, absent from every syslog index). Fail-closed: missing key ⇒ Vector exit-78 refusal (live-demonstrated); runtime seal failure ⇒ drop_on_abort, NO deadletter reroute, `VectorQuarantineSealFailures` alert (promtool-tested) |
| Authenticated producer stamps (`producer_stamped`) never downgrade to quarantine — Case-1 preserved | ✅ | **GATE** — VRL-harness matrix + live F11.1 (known tenant, unknown device → tenant index, zero quarantine docs) |
| Quarantine isolation: no tenant-facing read path (scoped OS patterns incl. `_cat`, dashboards, correlation identities) can reach the quarantine index | ✅ | **BUILD** — `TestQuarantineIndexUnreachableFromTenantPaths` + OS role grants (writer/api only); live F11.8 (scoped search empty) + F11.9 (correlation refuses `identity_unattributable`, quarantined NOT persisted, no RCA/ticket path) |
| Re-attribution is idempotent and crosses the key boundary through the real pipeline (quarantine-decrypt → authenticated bus → tenant rules under the tenant's key; tenant derived from live inventory, never the caller) | ✅ | **BUILD + RUNTIME-proven** — `TestQuarantineRoutesArePlatformOnly` + `TestQuarantineReattributeRequiresSensitiveDataAdmin` + `TestQuarantineReattributeHappyPathAndReplay`; live F11.3/F11.11: restore → replay → router restart ⇒ exactly ONE tenant doc (`id_key` on the five OS event sinks — a fix the battery itself forced). Residual: a re-restored FLOWS event re-inserts into ClickHouse (no upsert semantics there; report §8.5) |
| Quarantine retention is bounded (default 30 d, `QUARANTINE_RETENTION_DAYS`) | 🟡 | ISM policy `netops-quarantine-retention` attached to the live index (F11.4) + contract-pinned deletion action; the 30-day wall-clock deletion has NOT been simulated — attachment proven, expiry asserted |

## 10. Storm-time scale SLO (P4, ratified 2026-08-30)

The invariant, **ratified by the owner on 2026-08-30** (`docs/scale/P4_PROGRAMME_WRITEUP_2026-08-29.md`
§8, Option A) — quoted verbatim because this is the shipped contract:

> *Under a 15-minute 1,000-eps storm on 2,500 devices, the platform MUST
> evaluate the whole workload within 45 minutes of burst end, lose nothing
> (injected == persisted, 0 DLQ), stay within memory caps, and keep RCA accuracy
> ≥ 93 %. T1 p95 is measured and published every run but is not a pass/fail
> gate.*

Every clause is **PROVEN**, not believed: it is asserted by the `t-storm-2.5k`
9-gate sweep in `scripts/scale-miniladder.py`.

**Evidence base, refreshed 2026-09-01 (Project 1 close-out).** Three
fresh-container 9/9 legs on this profile, the post-wave 8/9 leg, and the
close-out cycle `storm-s08`/`storm-s09`, all against the same 345-incident
labelled corpus:

| leg | run | image / code | arm | result |
|---|---|---|---|---|
| `storm-s04` | `08300637l2bv` | `34d113a3a8bb` / `2852ad6f` | plane **OFF** | 9/9 — `docs/scale/STORM_S04_2P5K_VERDICT_2026-08-30.md` |
| `storm-s05` | `08301919od1w` | `c3f627581082` / `0bfdce1c` | plane **OFF** (matched control) | 9/9 — `docs/scale/STORM_S05_S06_CLOSEOUT_2026-08-30.md` |
| `storm-s06` | `08302033yg32` | `c3f627581082` / `0bfdce1c` | plane **ON** — **the shipping default** | 9/9 — same close-out |
| `storm-s07` | `08310154mmk9` | code `de8ca5b1` (the engine wave) | plane **ON** | **8/9** — `memflat` FAIL, attributed to tracker 186 + a 7-minute-old api process, NOT to the wave: `docs/scale/PROJECT1_WAVE_VALIDATION_2026-08-31.md` §4 |
| `storm-s08` | `09010312jpiu` | correlation `a9e99871e812` / `36036db5` | plane **ON** | **6/9** — found the api `MemMetricsStore` defect (memflat: api **100 % of cap**; fixed `eb29c87a`): `docs/scale/API_MEMSTORE_DEFECT_2026-09-01.md` |
| **`storm-s09`** | `09010750fq0u` | correlation `a9e99871e812` / `36036db5` · api `eefcc527730a` / `eb29c87a` — every Project-1 fix deployed | plane **ON** | **8/9 — every SLO clause MET, `memflat` PASS (first ever at 2,500 devices); sole FAIL = the onboard ratio clause, a harness artifact (tracker 202). THE LEG OF RECORD: `docs/scale/PROJECT1_DONE_2026-09-01.md`** |

**`storm-s09` (2026-09-01) is the SLO leg of record** — the shipped
configuration with the whole Project-1 fix chain deployed, and the first leg on
which all four clauses, memory caps included, pass together. `storm-s06`
remains the reference for the default-ON decision; `storm-s05` is its matched
OFF control on the same image in the same session.
`storm-s07` is the **post-wave** leg: same profile and arm, code `de8ca5b1`.
It carries the evidence for the three rows added at the foot of the table below,
and its one failing clause is attributed away from the engine in §4 of the
validation record. Where an SLO clause below cites s06, s07 re-confirms it —
completion **94 s**, accounting **exact**, accuracy **345/345**, carrier memory
**79.1 % of cap ×0.941** — except `memflat`, which did not pass on s07.

**Honest tier note.** The sweep is a *rig* gate: it runs on the 4-core scale box
against a live stack, not in CI, so no push can be blocked by it. Its clauses
therefore sit at **RIG-GATE** — stronger than PROSE (a real assertion fails a
real run and the run is the release evidence), weaker than GATE (nothing
mechanical stops a regression from merging between sweeps). Read every ✅ below
as "proven on the named run", not "cannot regress".

| Aspect | Status | Enforced by |
|---|---|---|
| Whole workload evaluated within 45 min of burst end | ✅ | **RIG-GATE** — `correlation_completion`; **storm-s09 (leg of record) 93.7 s** — the whole workload evaluated 24 min 07 s after burst end, drain included; storm-s06 (ON, shipped default) 124 s and storm-s05 (OFF) 95 s against the 2,700 s budget (22× / 28× margin); storm-s04 144 s |
| Lossless: injected == persisted, 0 DLQ | ✅ | **RIG-GATE** — `accounting`; **exact on every graded leg, s09 included**: 900,001 == 900,001 + 0 DLQ + 0 counted rejections, 2,500/2,500 devices covered, `unexplained_missing` 0 (s09: 53,981 `corr_signals` rows). The fault path was exercised unforced on storm-s04: 3 `netops.findings` transport failures, all retried under the dedup token and recovered, 0 rows lost |
| Stays within memory caps | ✅ | **RIG-GATE** — `memflat`; carrier replica **storm-s06 1,059 MiB = 82.7 % of its 1,280 MiB cap, ×1.021 FLAT**; storm-s05 1,065 MiB = 83.2 %, ×1.023 FLAT; storm-s04 79.5 %, ×0.961. Zero capacity evictions of any kind on the ON leg (`corr_agg_evicted_total{capacity,ident_capacity,tenant_capacity}` all 0). **storm-s07 did NOT pass this clause** and the ✅ is therefore carried by s04/s05/s06, not by the latest leg: the correlation halves improved (carrier **1,013 MiB = 79.1 % of cap, ×0.941** — the first leg ever below ×1.0), but the gate failed on `netops-api-1` (169 → 275 MiB, ×1.63) and on 3 ClickHouse `MEMORY_LIMIT_EXCEEDED`. Both are attributed with evidence to a 7-minute-old api process sampled trough-vs-peak across the `timeintel-backfill` sawtooth, and to that same worker's unbounded query (**tracker 186** — 1.86 GiB / 35.4 GB read, failing on 12 of 41 passes since 2026-08-30 16:57, i.e. a pre-existing class): `docs/scale/PROJECT1_WAVE_VALIDATION_2026-08-31.md` §4. **The clause is attributed, not waived** — 186 had to land before the clause could pass on a cold api. **RESOLVED on the leg of record (2026-09-01): `storm-s09` passes `memflat` outright — the first 2,500-device leg ever to, on any profile** — after the 186 chain landed (watermark + splitter `9ed38cbb`, the 512 MiB query budget made effective by `cfd7ebdc`, irreducible-only skips `e86ec6aa`) and the api's `MemMetricsStore` was bounded (`eb29c87a`, found on `storm-s08` at 100 % of cap): all 9 key containers within ×1.3 and under 85 % of caps, carrier ×0.954 FLAT at 78.0 %, api 33.4 %, ClickHouse p99 37.5 % with all 558 MEMORY_LIMIT_EXCEEDED exempted as the backfill's own 512 MiB budget working as designed (sole producer verified). Trackers **186 and 199 are CLOSED** (rows deleted; closure records `docs/scale/PROJECT1_DONE_2026-09-01.md` §3/§4) |
| RCA accuracy ≥ 93 % | ✅ | **RIG-GATE** — twin scorer **v2** against seeded ground truth; **storm-s06 345/345 = 100.00 %**, storm-s05 345/345, detection 100 % and specificity 100 % on both. v2 (`06450430`, tracker 191) evaluates `affected_includes` over the union of the objects touching the story and picks `best` deterministically; the v1 instrument decided that clause by a correlation-UUID coin flip and carried a 0.71 pp noise floor centred on this very threshold. **The named residual, tracker 187, is now CLOSED** (`de8ca5b1`, measured on storm-s07: shrinking terminal objects **526 → 0**, lost entity mentions **2,427 → 0**; accuracy stayed **345/345**, `affected_includes_with_missing` **0**) — see the monotone row below. 100.00 % still means the corrected clause passes, NOT that attribution is perfect. `storm-s08` and `storm-s09` both scored **345/345** on v2 — the corpus reads 100.00 % on eleven consecutive legs (4,278/4,278 labelled stories at or below the rate ceiling incl. the 483-story 3,500-device rung) |
| T1 p95 is published every run and is NOT a gate | ✅ | **RIG-GATE (by construction)** — `scripts/scale-rca-latency.py` T0..T6 emits it; no clause consumes it. **storm-s09 (leg of record) 912 s**; storm-s06 816 s, storm-s05 866 s, storm-s04 832 s; storm-s08 **1,101 s** — the one excursion above the 816–912 s band, owned by the api `MemMetricsStore` defect (fixed `eb29c87a`), not the engine. Deliberate: the storm p95 is queueing time behind the burst on one shard (T3−T1 = 0 at max on every leg), not a decision cost |
| The SLO holds under a genuinely overloading storm, not only the nominal one | ✅ | **RIG-GATE (single leg)** — P3 A/B 25 % storm rung: with `CORR_AGGREGATION_PLANE` **ON**, an arm that was **INCOMPLETE** (78,663 objects pending at the 2,700 s cap) **completed in 192 s**; 58.1 % of signals suppressed before the engine. `docs/scale/P3_AB_2P5K_VERDICT_2026-08-29.md`. **BOUNDARY (flipped 2026-08-30): the plane is now ON by default**, so this row is evidence about the *shipping* configuration rather than about an opt-in overlay. What it does NOT prove is the OFF path at 25 % storm share — that arm was INCOMPLETE, so `CORR_AGGREGATION_PLANE=0` in `.env` is a fallback with a measured cliff, not an equivalent configuration |
| The aggregation plane costs nothing at the low (2 %) rung | ✅ | **RIG-GATE** — the neutrality guard of `RUN_PLAN_P3_AB_2026-08-29.md` §7, cleared on the matched fresh-container pair re-scored on scorer v2: T1 p95 **−7.98 %** vs the matched OFF leg and **−0.24 %** vs storm-s04, p50 0.00 %, p99 −1.30 %, T-last p95 −4.59 % — all inside ±10 % — and accuracy **Δ 0.00 pp** (100.00 % on both arms). Confirmed independently by the s05/s06 pair: T1 p95 −5.8 %, T-last p95 −8.9 %, accuracy equal. `docs/scale/P3_PAIR_2P5K_VERDICT_2026-08-30.md` §8 |
| The plane's own accounting closes exactly | ✅ | **RIG-GATE** — storm-s06, leg-scoped on the carrier replica: `corr_agg_observed_total` **54,767** = Σ`forwarded{class}` **49,913** + `corr_agg_suppressed_total` **4,854** (8.86 %), and 54,767 is digit-identical to the syslog prefilter's `passed` count on BOTH arms. `corr_agg_beyond_lateness_total` 0. **BOUNDARY:** `contradiction`, `new_vantage` and `new_modality` have forwarded **0 on every leg ever run** — the harness gives each entity one observer and one modality, so those three classes are **unexercised**, not proven |
| Storm-priority scheduling (`storm_mode`) keeps the consumer at wire speed when the engine saturates | 🟡 | **PROVEN AT UNIT LEVEL, DORMANT IN PRODUCTION** — tracker 172 (`eb609b45`, deployed since the Aug-24 build); storm mode no longer ENGAGES on any leg because the engine no longer saturates (P2/P3: completion 95–124 s on `storm-s05`/`storm-s06`), so the shipped path is unexercised at scale and the invariant rests on its unit tests |
| A loop stall cannot cost the consumer its partitions | 🟡 | **RIG-GATE, and the stall is now bounded — but the gate's threshold is still stale.** Tracker 185 is CLOSED (`0bfdce1c`): `reconcile.find_continuation` no longer rescans the probe per candidate (fixture 13,787 ms → 46.8 ms, 294×), and live `corr_sync_stretch_max_ms` is **443.5 ms** (s05) / **401.1 ms** (s06) with **0** sync-budget overruns, the worst site having moved to `lifecycle.merge_index`. Worst in-window loop stall fell 29,974 ms (s04) → **4,122 / 4,450 ms**, with 0 CommitFailed / 0 UnknownMember / 0 restarts / 0 rebalances on both legs. **Both things that kept this amber were closed on storm-s07:** (a) the harness no longer judges against a hard-coded 30,000 ms — it reads the live 60,000 ms session timeout from both replicas (**tracker 190**, `0a4e57d2`; see the derivation row below); (b) the **~9–14 s loop block on the cleanup / re-key path** is bound and NAMED (**tracker 192**, `79e27efc`): worst `corr_sync_stretch_max_ms` **385.3 ms** at site `reconcile.continuation_index`, **0** sync-budget overruns, and process-lifetime `corr_loop_lag_max_ms` fell **13,881.1 → 4,278.3 ms**. **It stays amber for one honest reason:** 4,278 ms still exceeds any single instrumented span, so the residual is an **accumulation of attributed spans within one loop pass** — bounded, attributed, and far under the 60 s timeout, but not reduced to one named site |
| An object's final `affected` is monotone over its own version history at CLOSE | ✅ | **RIG-GATE** — **storm-s07** (`08310154mmk9`, code `de8ca5b1`, tracker 187). Measured per `correlation_id` in ClickHouse: the terminal (`state in merged/closed`) `argMax`-version affected devices+interfaces vs `groupUniqArray` over ALL versions of the object — **0 shrinking terminal objects and 0 lost entity mentions** across 1,175 terminal objects, against **526 / 2,427** on storm-s06 and 544 / 3,122 on storm-s05. **BOUNDARY:** the guarantee is bounded by the history accumulator's cap. `corr_affected_history_entities_max` reached **16,622 of a declared 20,000 = 83.1 %** at 2,500 devices, with `corr_affected_history_truncated_total` **0**. Above that cap the property degrades to *monotone up to 20,000 entities*, so the 5k/10k rungs MUST re-check the gauge before they are graded |
| An RCA verdict is only ranked if the evidence attests the topology its signature names | ✅ | **RIG-GATE** — **storm-s07** (tracker 157, `39eba8c0`). The structural role-grounding gate refused **35,940** templates (`corr_template_ungrounded_total`, 15.6 % of the 230,824 actually scored) whose signatures name role/tier/group structure the evidence does not attest; the counter is **disjoint** from `corr_template_scored_total`, i.e. this is suppression, not re-ranking. The named defect closed with it: `sig.ent.fabric.spine-leaf-path-degradation` — confidence 1.0 in a topology with no spine — fell from **589** top-hypothesis rows on storm-s06 (588 on s05) to **0**, redistributing to `sig.ent.access.local-link-fault` (**169 → 788**), while accuracy stayed **flat at 345/345**. **BOUNDARY:** proven against the twin's labelled corpus, whose topology is fully known and fully attested. A real fleet with partial topology will ground fewer templates; the ungrounded rate must be measured there, not assumed |
| The stability gate's threshold is DERIVED from the live engine, not hard-coded | ✅ | **RIG-GATE** — **storm-s07** (tracker 190, `0a4e57d2`). `phases[stability]` records `session_timeout_ms` **60,000** with `session_timeout_derivation` = *"session timeout 60000ms read from 2 replica(s)"*, `session_timeout_per_replica` `{7dc16ef9cae1: 60000, ba674ca06a39: 60000}` and `session_timeout_override` `null`; the worst loop stall (3,623 ms) is reported as **6.0 % of the session timeout** rather than against the stale 30,000 ms constant that s05/s06 were judged by. **BOUNDARY:** the harness reads what the engine publishes. If a replica stopped publishing the timeout the gate would fall back to a default rather than fail loudly — so the derivation string is part of the evidence and must be READ on every leg, not assumed |

**What is NOT claimed.** Option B (per-identity-class latency relative to burst
end) was NOT adopted. Its first-occurrence/repeat classifier now ships — it lives
inside the aggregation plane and the plane is on — but TTUR is still computed per
*incident* from `min(window_start)`, so no per-class latency property is measured
or gated today; B remains a refinement of C, not an invariant.

**Option C (plane ON) IS adopted and IS the shipping default** as of 2026-08-30
20:31Z (`a9d9a10c`, `deployment/docker/docker-compose.yml:1201` →
`CORR_AGGREGATION_PLANE: ${CORR_AGGREGATION_PLANE:-1}`). The **image default
remains OFF** (`src/correlation/main.py`) so the A/B overlay contract still
holds, and `CORR_AGGREGATION_PLANE=0` in `deployment/docker/.env` is the
documented fallback. What C's own statement proposed but was **not** taken: the
per-tenant storm-share routing signal (unnecessary — the plane is on for every
tenant, because the 2 % neutrality rung showed it costs nothing) and the tighter
10-minute completion target (the SLO above is unchanged at 45 minutes; the
plane's gains are recorded as margin, not as a tighter promise).

### 10a. Post-Project-1 preservation invariants (owner directives, 2026-09-01)

Filed at Project-1 close-out. These preserve what the scale programme proved —
they are constraints on FUTURE change, so several sit at PROSE by nature: the
"enforced by" column names the evidence that made the rule and the act that
would violate it.

| Aspect | Status | Enforced by |
|---|---|---|
| The aggregation-plane shipping default stays the conservative **2 %-share configuration** it was qualified on | ✅ | **PROSE (owner, 2026-09-01) over RIG-GATE evidence** — the shipped default (`a9d9a10c`, plane ON, qualified at the ~2 % / achieved 1.78 % storm share of `t-storm-2.5k`; `CORRELIX_REFERENCE_CAPACITY_V1.md` §7). **Moving it requires NEW qualification (a V2 profile + graded legs), not benchmark enthusiasm.** The `contradiction` / `new_vantage` / `new_modality` paths remain **UNPROVEN until measured** — forwarded 0 on every leg ever run (the §10 BOUNDARY above); no configuration change may lean on them |
| The structural verdict gate (tracker 157 role-grounding) must **not be relaxed for throughput or latency** | ✅ | **PROSE (owner, 2026-09-01) over RIG-GATE evidence** — the gate itself is proven (storm-s07 row above: 35,940 ungrounded templates refused, accuracy flat). **Any ranking optimization must measure specificity, false-positive RCA rate, unsupported-causal-object rate, AND accuracy before acceptance** — a throughput win that moves any of those is a regression, not an optimization |
| Overload philosophy: prefer **"still analyzing" over an unsupported root cause** — specificity holds, recall queues | ✅ | **RIG-GATE (measured shape) + PROSE (the rule)** — at 2× the ceiling accuracy degraded by RECALL ONLY: 644/690 with specificity **1.000**, zero false positives, all 46 misses being never-evaluated windows or starved-`undetermined` objects (`HOST_CEILING_2026-08-31.md` §3). The engine never guesses; no future change may trade that for tail latency |
| **Rebalance correctness is a RELEASE REQUIREMENT**: one identity through the handoff, gapless versions, no duplicate versions, durable offsets/signals/evidence preserved, and the measured ≤ 652 ms handoff flush not to regress | ✅ | **RIG-GATE** — the tracker-155 four-run arc (`OWNERSHIP_155_VALIDATION_2026-08-31.md`): positive pass 1.00/1.00 on both disturbed arms, v1–v10 gapless across the handoff, 0 duplicate versions, flush 210–652 ms; plus the 199 shutdown-handoff flush (`36036db5`, `corr_ownership_handoff_unflushed_total` 0 on every replica). A release that regresses any clause does not ship |
| The **three-plane architecture is the preserved model**: Aggregation → Decision → Evidence; raw observations stay durable; suppression reduces correlation-plane work, **never drops raw evidence** | ✅ | **RIG-GATE + PROSE** — the plane's exact accounting (observed == forwarded + suppressed, §10 row above) with ingestion lossless on every graded leg including the suppressing arms (900,001 == 900,001 + 0 DLQ). **No reversion to every-observation-full-graph-work** — a change that makes the decision plane re-process raw observations, or that lets suppression touch the durable raw record, violates this row |

## 11. Digital Experience evidence discipline (S17, 2026-09-05)

> *A verdict is a claim about EVIDENCE. Correlix never confirms what it did not
> independently observe, and never renders an absence as health.*

| Invariant | Status | Enforced by |
|---|---|---|
| CONFIRMED requires two DIFFERENT anchor-capable modality classes from two observers, with a concrete independent pair | ✅ | **BUILD** — `TestIndependenceCountsKindsNotCopies`, `TestIndependentVantagesRaiseConfidence`. Repeating one source, or adding a second vantage of the SAME modality, never satisfies the rule. The vocabulary is the correlation engine's own (`src/correlation/signals.py` `ModalityClass`) |
| A change record can corroborate but never confirm | ✅ | **BUILD** — `TestChangeBeforeEffectSupportsButNeverConfirms`. `change_record` and `business` are support-only classes, so "it happened just before" cannot reach `confirmed` however much of it there is |
| A change AFTER first impact is shown but never scored as a cause | ✅ | **BUILD** — `Window.Aligns` + `TestChangesAreRankedByCorrelationNotProximity` |
| Missing telemetry lowers confidence, and a missing ANCHOR-capable source blocks CONFIRMED | ✅ | **BUILD** — `TestMissingTelemetryLowersConfidenceAndBlocksConfirmation`; an UNCONFIGURED source lowers without blocking, so a gap cannot make every incident permanently unconfirmable |
| A decisive contradiction rejects a hypothesis regardless of its support, and rejected hypotheses are kept | ✅ | **BUILD** — `TestDecisiveContradictionRejects`, `TestRejectedHypothesesAreKeptAndRankedLast` |
| No score is published below the evidence minimum — never 0, never 100 | ✅ | **BUILD** — `TestScoreIsDecomposableVersionedAndGated`; the weight of an unmeasured dimension is redistributed, and the policy VERSION travels with every score |
| A flaky synthetic cannot raise a high-severity incident | ✅ | **BUILD** — `TestFlakySyntheticCannotRaiseAHighSeverityIncident`; the same failure with a trustworthy check IS critical |
| UNKNOWN and NO DATA are never healthy; an absent source visibly costs confidence | ✅ | **BUILD** — `TestDataHealthNeverCallsAbsenceHealthyAndGatesConfirmation`; `Healthy()` admits exactly one state |
| The AI never invents evidence and never confirms | ✅ | **BUILD** — `TestInvestigatorRejectsInventedEvidenceAndCannotConfirm`: an answer citing an id it was not given is REJECTED WHOLE, a model-claimed CONFIRMED is downgraded and the downgrade is recorded, and anything above `pseudonymous_user` is withheld with the redaction stated |
| The derivation is pure and does not mutate its evidence | ✅ | **BUILD** — `TestDetectDoesNotMutateItsInput`, `TestIncidentDerivationIsDeterministic` |
| The end-to-end acceptance scenario holds | ✅ | **BUILD** — `TestPhaseTAcceptanceScenario`: one incident, transit confirmed across three independent modality classes, the deployment rejected by the unaffected cohort, ownership on the seam, an action with a verification plan, recovery not satisfied by the action completing |

| A second anchor-capable class exists, and CONFIRMED is reachable without RUM | ✅ **on fixtures**, ❌ **not live** | **BUILD** — `TestConfirmedIsReachableWithSyntheticAndFlow` (synthetic + flow reach `confirmed` on two anchor classes across two observers, with the SAME bundle minus the flow item failing to confirm as its control) and `TestFlowAloneCannotConfirm` (one class, however loud, stays short of the gate). `TestPassiveFlowIsAnchorCapableInBothGraders` reads `src/correlation/signals.py` and `verdicts.py` so the Go anchor set cannot become more confident than the engine |
| Flow evidence is availability-shaped only, and says so | ✅ | **BUILD** — `TestFlowSourceHealthStatesAreFourDifferentSentences`: every Data Health state for the flow source states that responsiveness is not measured and names the columns `netops.flows` does not carry |
| An exporter that reports no TCP flags is `not_supported`, never a healthy zero | ✅ | **BUILD** — `TestResetRatioBranches`: the reset ratio's denominator is flag-bearing flows only, and "0 of 1000 flows carried control bits" is reported as an exporter gap with the IPFIX field named |
| The flow read is tenant-scoped three times over and default-closed | ✅ | **BUILD** — `dem_flow_isolation_test.go`: no principal → refused with no query; a scope that disagrees with the requested tenant → refused with no query; a tenant with no devices → nothing, with no query; a scoped read carries only its own device addresses and its own declared endpoints; aggregates only, never a raw conversation |
| Exporter application identity (IE 95/96) travels only as hex from goflow2, and is decoded and validated in one place | ✅ **on fixtures**, ❌ **not live** | **BUILD** — `tests/test_goflow2_mapping.py` (no `render:` entry; every deployment path passes the same mapping; the 50-field list is pinned to the image digest) and the vector-router `flows-decode.yaml` cases, run by `tests/test_router_flows_decode.py` (engine 13 and engine 20 ids, NUL-padded names, a quote-bearing name and a forged bus value are dropped). Proven by hand 2026-10-11 against the pinned v2.2.1 image: goflow2's string renderer splices exporter bytes into the JSON unescaped (a field-injection), hex does not. Live proof needs an NBAR / FortiGate exporter: the lab exporters send no application fields |
| An exporter that sends no application identity yields no name — never a guessed one, and the address verdict is unchanged | ✅ | **BUILD** — `TestAggregateFlowAppsCarriesTheExporterVerdict` (id-only rows claim no name; a port-engine id is a service class; rows with no usable verdict group as before), `TestParseExporterAppID`; the exporter verdict is reported beside the address verdict and NOT fused (exporter and catalog vocabularies differ, and the fusion's contradiction rule would demote names shown today) |

**Standing gap — the honest one, updated 2026-09-05 (tracker 252).** Every row
above is proven on FIXTURES. The second anchor-capable class shipped
(`passive_flow`, `internal/dem/experience/flow.go`), so `can_confirm` **can** now
be true and `confirmed` is reachable without RUM — but **it has not been proven
live**, and two things stand between the fixture and the estate:

1. **The lab has no flow evidence to produce.** Its exporters (172.40.40.51/.52)
   emit OSPF hello flows only: over seven days, 53 002 rows, `tcp_flags = 0` on
   every one, `proto = 0` on all but a single UDP record (**correction
   2026-10-11:** that `0` was a DECODER defect, not the traffic — goflow2 names
   OSPF "OSPFIGP" and the flow VRL mapped only 12 names, storing every other
   one as 0/HOPOPT; the full 0-145 table now maps OSPF to 89), `tenant_id = ''`
   throughout, and **zero rows touching the DEM tenant's declared subjects**
   (172.40.40.11/.12). The producer correctly reports `no_data` there, and
   `can_confirm` correctly stays false. Live proof needs an exporter pointed at
   real application traffic that populates `tcpControlBits`.
2. **Flow cannot measure responsiveness at all.** `netops.flows` carries no
   timing or retransmit column, so the class contributes availability-shaped
   evidence only. That is stated on the Data Health row in every state rather
   than left to be discovered.

Until an exporter reporting control bits is pointed at the estate, a live tenant
still reaches `suspected` and `GET /api/dem/data-health` still says so in
`can_confirm` with its sentence. **The acceptance scenario must be re-proven
LIVE before this row is marked ✅ without qualification.**

### 10b. Parser programme invariants (2026-09-02)

Filed with the parser programme (`61928aeb` W1b · `e9f198b1` A3/A8 · `a72f0dfb`
W1a/A4 · `ecda0d1e` A4 engine side · `889ddc1c`/`bac46071`/`ea214148` A6 ·
`34adf4f0`/`73c2c196` A7 · `6e8d66cc` A9). Every row is **PROSE** — these are
constraints on future change, and the "enforced by" column names the test that
fails when the constraint is broken. **None of them is live-attested:** the
engine, router and aggregator images are unbuilt and nothing here has run on the
stack.

| Aspect | Status | Enforced by |
|---|---|---|
| **The admission rule has ONE source.** What the router admits is GENERATED from the engine's own screen (`producers`' `ALARM_SEVERITY_FLOOR` + screen literals) into `deployment/docker/vector/generated/syslog-admission.vrl` — never hand-written, never a second copy of the rule. A hand-edit or a drifted engine screen must fail a gate, not silently admit a different set | ✅ | **PROSE over a drift gate** — `scripts/gen-syslog-admission.py --check` (spliced copy pinned, `rules_hash 0538afc1b47c`, 61 literals) plus `tests/test_syslog_admission.py`: 35/35 cases agree with `syslog_promotable` on the same events. The same rule applies to the baked catalog: `telemetry-catalog/bake_rules.py --check` + `telemetry-catalog/test_bake_rules.py`, and `producers` refuses to import a hand-edited `parser_rules.py` |
| **Every signal carries its provenance.** `{rule_id, parser_rev, rules_hash, fidelity}` ride in `attrs` on every emitted signal — so any verdict can name the rule that produced its evidence — and **never in the identity key**, so provenance can never change a signal's identity | ✅ | **PROSE** — `src/correlation/test_parser_provenance_w1b.py` (202 tests) + `test_parser_rule_info_export.py`; the tracker-198 identity pins are re-asserted in the same suite. Golden corpus of 1,115 pre-change parses replays with 0 mismatches |
| **The wire digest is the qualification identity.** A scenario's identity is the bytes injected on the wire (`wire_digest`, 8 fields), NOT the derived ground-truth annotations (`expectation_digest` + `EXPECTATION_REV`). Improving the parser therefore changes what we EXPECT, never what we INJECTED — a parser promotion may not be reported as a V1 profile change, and a genuine workload change may not hide behind an annotation edit | ✅ | **PROSE over a pin** — `tests/test_storm_scenario_profile.py` (`DEFAULT_SCENARIO_WIRE_DIGEST` `93b614f8…`, measured bit-identical before and after the 184 promotions on the reverted tree; the pre-184 combined digest reproduces the old pin exactly). Recorded as the **V1 §3 erratum** in `docs/scale/CORRELIX_REFERENCE_CAPACITY_V1.md` |
| **`doc_claimed` evidence never confirms.** A rule built from vendor documentation rather than capture may attach, satisfy clauses and drive coverage, but the independent pair that CONFIRMS a verdict must consist of validated fidelity (`code`, `lab_validated`, `live_validated`); otherwise the verdict is capped at `suspected` with the holding rule ids named. **Behind `CORR_FIDELITY_WEIGHTING`, default OFF** — with the flag off, blobs are byte-identical, so this is a rule the platform is ready to enforce, not one it enforces today | 🟡 | **PROSE, flag-gated** — `src/correlation/test_fidelity_weighting_a7.py` + the `confirmability.py` header rule; 114 fixtures + `FIXTURE_GOLDEN` prove flag-OFF byte identity. Flipping the default needs a graded leg (tracker 215) and re-versions open objects once |
| **Shadow rules never emit.** A catalog row marked `shadow: true` is counted (`corr_parser_shadow_hits_total` / `SHADOW_HITS`) and produces **no signal** — the mechanism for measuring a candidate rule against the live firehose without letting it reach a verdict. The same principle governs A6's mining: a proposed draft row is `shadow: true`, `doc_claimed`, validated against the catalog schema, audited, and **applies nothing** | ✅ | **PROSE** — `src/correlation/test_parser_shadow_metrics_a3.py` + `test_parser_interpreter_a3.py`; the A6 propose path is tested against hostile template text and is not an existence oracle across tenants |
| **One config change seen by both observers counts once.** Since `syslog.config.change` emits (tracker 220, 2026-12-02), a box that sends the CONFIG-MAN trap AND its `%SYS-5-CONFIG_I` line yields two stored signals (different `source`, different signal_id) on ONE node; the optional clause is satisfied once, and the rank, coverage, confidence and verdict tier equal either observer alone. Holds when both spell the device alike (inventory name, or stage [1] identity canonicalisation); two spellings make two nodes, as for every other twin | ✅ | **BUILD** — `src/correlation/test_config_change_symptom.py::test_a_box_that_sends_both_observers_is_one_node_and_one_count` (real producers, real `run_window`) |
| **V1 is reproducible but never graded on a build where its declared noise classifies.** `release-qualify.py` asks the checked-out parser which V1 noise arms classify and refuses a V1 leg as INVALID when any does (today `%SYS-5-CONFIG_I`); `--skip-leg` re-grades only record it | ✅ | **BUILD** — `tests/test_release_qualify.py` (`test_pins_refuse_a_v1_leg_when_a_v1_noise_arm_classifies`, `test_the_v1_noise_probe_on_this_checkout_names_exactly_config_i`); V1 bytes pinned by `PRE_LADDER_PROFILE_DIGEST`, V2 by `V2_PROFILE_DIGEST` |
| **CORRELIX_REFERENCE_CAPACITY_V2 capacity numbers** (completion, memory, accuracy, T1 on `t-storm-2.5k-v2`) | ❌ **not measured** | RIG-GATE — tracker 220; `docs/scale/CORRELIX_REFERENCE_CAPACITY_V2.md` §4–§5 |
| **A guard may test only an OID that resolves in the vendored MIB index** (anti-fabrication). A trap rule that names an OID nobody shipped is a fabricated capability; where no MIB exists the symptom stays generic `device_alarm` with the reason recorded, and a trap rule must emit the SAME kind/entity/state vocabulary as its syslog counterpart — only the observer differs | ✅ | **PROSE** — `src/correlation/test_trap_syslog_parity_a9.py`, `telemetry-catalog/test_trap_rules_a9.py`, and the generated `docs/design/telemetry-coverage-matrix.md` with `coverage_matrix.py --check` as the drift gate (25 typed symptoms, 7 carried by a typed trap rule, was 3) |
| **An enrichment of a rule that already ships is ADDITIVE, or it is not shipped.** A field added to a live rule may not change what any already-stored event IS: `state`, `entity`, `native_id` and therefore `signal_id` stay put, and an OPTIONAL field the device did not send is an ABSENT key (`emit.omit_empty`), never an empty value — "not reported" and "reported empty" are different facts and must not read alike downstream | ✅ | **PROSE** — `src/correlation/test_link_status_enrichment_218.py`: the same link trap with and without its `ifAdminStatus`/`ifOperStatus` varbinds yields an identical `signal_id`, and the whole golden corpus replays byte-for-byte with no new baseline skip. The A9 audit had DEFERRED this enrichment on the claim that it would "re-identify every link trap already stored"; the claim was checked against the code and did not hold (`docs/design/telemetry-coverage-matrix.md`, "…and one the audit got wrong") |
| **The parser cost gate is a measurement, not a draw.** The interpreter must stay within 1.5x of the frozen pre-A3 branch code over the corpus and on the syslog lane (2.0x on the emission-dominated trap lane) — and the harness that says so must be able to resolve that margin. A single `process_time` sample per side scattered +/-0.25 on a loaded box, wider than the difference it was gating, so it failed ~1 run in 10 on a healthy parser and would equally have passed a real regression | ✅ | **PROSE over a structural gate** — `src/correlation/test_parser_interpreter_a3.py` §6: min-of-N per side, both sides timed in every round, sides alternating, samples size-normalised to ≥ 50 ms of work, verdict = the median of the per-round ratios. `test_the_cost_harness_is_drift_cancelling_by_construction` records what the harness actually does and fails if any of those four properties is dropped; the measured scatter is PRINTED beside every ratio rather than asserted, because an assertion on measured noise is itself a flaky test. Tracker 234, closed with the emission lever taken (`producers._Emission`) rather than the budgets widened |

## 12. Pipeline debugger — removed (2026-12-09)

Never proven end to end (its "has RUN against a deployed api" row stayed ❌), and removed by owner decision on 2026-12-09. Nothing in the product depends on it; the number is kept so the sections below keep theirs.

## 13. Kubernetes packaging — rendered-and-validated, NOT cluster-proven (tracker 114, 2026-09-06)

`deployment/helm/correlix` packages the whole compose stack as a Helm chart.
**The claim this row exists to bound is the difference between a manifest that
validates and a deployment that works.** No Kubernetes cluster was available
when the chart was written and none has run it: `helm lint` clean, `helm
template` rendering, and 61/74 objects passing the Kubernetes 1.30 schemas is
evidence about SYNTAX AND SHAPE, not about scheduling, volume binding, image
pulls, or whether a single pod ever reached `Ready`. Read a green
`fresh-install-integrity / helm-chart` job as "the chart is well-formed", never
as "the chart deploys" — the same distinction `deploy-qualify.sh` exists to
enforce for compose, where `docker compose up` exiting 0 was repeatedly mistaken
for evidence.

| Aspect | Status | Enforced by |
|---|---|---|
| The chart renders and every rendered object is a valid Kubernetes 1.30 object | ✅ | **GATE** — `tests/test_helm_chart.py` (`helm lint` on default + lab values; `helm template` both; `kubeconform -strict -kubernetes-version 1.30.0`, asserting `Skipped: 0` so an unknown kind cannot pass as validated). CI job `helm-chart` in `.github/workflows/fresh-install-integrity.yml`, helm 3.16.4 and kubeconform 0.6.7 pinned by sha256 |
| Every third-party image is digest-pinned, to the SAME digest `docker-compose.yml` pins | ✅ | **BUILD** — `test_every_third_party_image_is_digest_pinned` parses the compose file and fails on drift in either direction; `test_first_party_images_are_exactly_the_documented_set` makes a new unpinned repository a reviewed decision |
| Correlix's own five images cannot silently run from a mutable tag in production | ✅ | **BUILD** — `images.requireDigest=true` FAILS the render naming the offending service, proved by `test_require_digest_gate_is_real`. The flag defaults false because those images have no digest until a pipeline publishes them; `docs/DEPLOY_KUBERNETES.md` says to turn it on |
| Every container declares CPU+memory requests AND limits, and readiness+liveness probes | ✅ | **BUILD** — `test_every_container_declares_requests_and_limits`, `test_every_container_has_probes_or_a_documented_exemption`. Exactly two containers are probeless (goflow2, gnmic) because as configured neither opens any TCP or HTTP listener; `test_probeless_containers_state_their_reason` fails if the rationale comment is dropped. An invented endpoint would be a probe that always passes |
| Zero trust §3 at the network layer: default deny both directions, named allows at the RECEIVER | ✅ | **BUILD** — `test_default_deny_network_policy_is_present` (exactly one policy with an empty podSelector, both policyTypes, no rules) + `test_network_policy_can_be_turned_off_but_is_on_by_default`. **RUNTIME caveat that is not testable here: a NetworkPolicy is inert under a CNI that does not implement it (flannel).** The chart and the doc both say so; nothing in CI can |
| PodSecurity `restricted`, with every exemption opt-in, default-off and annotated | ✅ | **BUILD** — `test_pods_are_pod_security_restricted` (pod `runAsNonRoot` + `RuntimeDefault` seccomp; per container `allowPrivilegeEscalation: false`, `drop: [ALL]`, and no added capability beyond `NET_BIND_SERVICE`). The two exemptions — prober (`CAP_NET_RAW`) and the host exporters (`privileged`) — are named in the test, annotated in the templates and default off |
| The chart never generates a credential, and none is baked into it | ✅ | **BUILD** — `test_chart_creates_no_secret_object` (no `kind: Secret` in any render) and `test_no_credential_literal_in_values` (no credential-shaped literal in `values.yaml` / `values-lab.yaml`). `secrets.existingSecret` is `required` in the template AND `minLength: 1` in `values.schema.json`. A chart that mints secrets writes them into the release manifest, where `helm get manifest` hands them out |
| The mounted configuration is the REAL configuration, not a stale copy | ✅ | **BUILD** — Helm cannot read outside the chart root, so `files/` is a checked-in mirror maintained by `deployment/helm/stage-configs.sh` (the same shape as `sync-docs-corpus.sh` + `docs_corpus_drift_test.go`). `test_staged_configs_match_canonical_sources` fails on any drift; `test_gateway_config_differs_from_compose_only_in_the_resolver` pins the ONE deliberate edit (Docker's `127.0.0.11` embedded DNS does not exist in a pod) so the gateway can never quietly serve a different routing table — including its `auth_request` gates |
| The bus bootstrap creates exactly the topics compose creates | ✅ | **BUILD** — `test_kafka_init_creates_exactly_the_compose_topic_set` diffs the hook's topic list against the compose `kafka-init` entrypoint. Broker auto-create is off, so a topic missing from one side is a lane that fails loud at its first produce |
| PostgreSQL is the default app-state backend (tracker 245) | ✅ | **BUILD** — `test_store_backend_defaults_to_postgres`; `values.schema.json` restricts the backend to the three the api accepts, so a typo aborts the render rather than the api's boot |
| **The chart INSTALLS, schedules, binds volumes and reaches Ready** | ❌ **NOT PROVEN** | Nothing. No cluster. Closing this needs one real bring-up (kind/k3s is enough for the shape; a class with `ReadWriteMany` is needed for `sharedData`), followed by the four verification questions in `docs/DEPLOY_KUBERNETES.md` — in particular question 3, *is the engine actually consuming*, which is the one the 2026-09-02 outage proved a green pod cannot answer |
| **`netops.applogs` is collected on Kubernetes** | ❌ **NOT SUPPORTED** | By construction. The aggregator's source is `docker_logs` and there is no Docker socket in a pod, so that one lane stays empty while every other lane works. Recorded in the chart template, `NOTES.txt` and `DEPLOY_KUBERNETES.md` §"What is not supported yet" rather than left to be discovered. The fix is a `kubernetes_logs` variant of `vector.yaml` and it is not written |

When adding a feature, state its invariant and pick the tier you will enforce it
at. If the answer is PROSE, say so out loud in the PR rather than leaving a
future reader to assume a gate exists. When an audit finding is closed, add the
guard that makes its *class* unrepeatable and record it here — that is the
difference between fixing an instance and fixing a generator.

## 14. Iris tool contract (tracker 337 N-A8, 2026-10-12)

| Invariant | Status | Proof |
|---|---|---|
| Every Iris tool call — engine problem path, module path, skill chain, copilot agent loop — passes ONE gateway (`ai.Toolbox.Invoke`) | ✅ | **BUILD** — `TestOnlyTheGatewayRunsTools` (AST: `AITool.Run` is called only in `ai/toolgateway.go`) and `TestRootPackageNeverRunsAToolDirectly` |
| A tool without a valid contract is not registered; write/execute tools are structurally unregistrable | ✅ | **BUILD** — `TestRegisterRefusesWhatHasNoValidContract`, `TestEveryRegisteredToolHasAValidContract`; `CheckToolContracts` refuses to start the api on an invalid table |
| A tool's contract timeout holds even when its data source ignores its context | ✅ | **BUILD** — `TestInvokeTimeoutHoldsEvenWhenTheToolIgnoresItsContext`; the data source now reads under the per-call context (`aiDataSource.with`) |
| The per-tool rate is per tenant (from the token) and never throttles another tenant | ✅ | **BUILD** — `TestInvokeRateLimitIsPerTenantPerTool`, `TestCopilotToolRateIsPerTenant` |
| A result that does not fit its output schema never reaches the model; its hash is ledgered as proof | ✅ | **BUILD** — `TestInvokeSchemaRejectDropsTheOutput`, `TestAddToolStepGatewayOutcomes` |
| Every tool call is ledgered with latency and truncation, copilot turns included | ✅ on fixtures + PG | **BUILD** — `TestCopilotToolCallsAreLedgered`; pgintegration `TestAIDecisionLedgerToolContractColumnsPG` (0057 round-trip, CHECK, append-only, RLS) |
| The contract VALUES (timeouts, rates, item ceilings) suit live traffic | ❌ **not live-measured** | Set from the code's own caps and backend class; `IrisToolEvidenceDropped` (warning) watches the drop rate. Re-tune from `netops_ai_tool_invocations_total{outcome}` after a week of real traffic. |

## 15. Iris answer progress stream (tracker 337 N-E2, 2026-10-12)

`POST /api/ai/ask` with `Accept: text/event-stream` streams progress
(planning · tool started/finished · narrating · grounding), then the same
answer the JSON path sends, then `done`. Any other Accept is unchanged.

| Invariant | Status | Proof |
|---|---|---|
| A stream carries only a closed vocabulary: a fixed event type, a registry-shaped tool NAME, a fixed outcome — never model text, tool arguments or evidence before the grounded answer | ✅ | **BUILD** — `TestEmitAllowsOnlyTheClosedVocabulary`, `TestTraceCarriesNothingButTheVocabulary`; browser: `irisProgress.spec.ts` "hostile event and tool names never reach the screen" |
| The streamed answer is the JSON answer (minus volatile fields); a client that does not ask for a stream sees no change | ✅ | **BUILD** — `TestAskStreamsProgressThenTheSameAnswer`, `TestAskWithoutStreamAcceptIsUnchanged`; refusals stay JSON (`TestAskStreamRefusalsAreJSON`) |
| Progress is bounded and never blocks the answer (drops counted, reported in `done`) | ✅ | **BUILD** — `TestEmitIsBoundedAndNeverBlocks`; `netops_iris_stream_events_dropped_total` |
| The client leaving cancels the work (no orphaned model/VM calls) | ✅ | **BUILD** — `TestAskStreamClientDisconnectCancelsTheWork` (real socket), `TestWriteFailureCancelsTheWork`, `TestCancellingTheRequestStopsTheAnswer` |
| A streamed ask is ledgered in the asker's tenant | ✅ | **BUILD** — `TestAskStreamLedgerStaysInTheAskersTenant` |
| Streaming survives the middleware chain and nginx (no buffering, no gzip of `text/event-stream`) | ✅ on config | **BUILD** — `TestStreamingPassesThroughTheMiddleware`, `tests/test_nginx_sse.py`. ❌ **not live-proven** through the lab's nginx — check on first deploy that progress arrives before the answer |
| A broken or non-stream response falls back to ONE plain ask and the answer still renders | ✅ | **BUILD** — `progressStream.test.ts`; browser `irisProgress.spec.ts` (broken stream = 2 asks, JSON reply = 1) |

## 16. Network context — the Org Context Store (tracker 337 N-F1, 2026-10-12)

Customer-written facts (9 closed kinds, ≤ 2000 bytes, 50 per tenant) that Iris
reads before every answer. `internal/orgcontext`, migration 0058,
`/api/ai/context/*`, Administration → Iris → Network Context.

| Invariant | Status | Proof |
|---|---|---|
| A tenant never reads, changes or approves another tenant's facts, and never receives them in a prompt; a Global view renders none | ✅ | **BUILD** — `TestOrgContextIsolation` (every verb on a foreign id → 404, as_tenant walk, body tenant refused, prompt per tenant), `TestStoreTenantIsolation`; **PG** — `TestOrgContextRLSIsolationPG` (RLS count 0, WITH CHECK 42501) |
| No text reaches a prompt without two people: the author cannot approve, an API key cannot approve, and the approval binds to the reviewed text (version + sha256) | ✅ | **BUILD** — `TestNobodyApprovesTheirOwnText`, `TestApprovalBindsToTheReviewedText`, `TestOrgContextTwoPeopleOverHTTP`; **PG** — `TestOrgContextDatabaseGuardsPG` (CHECK `approver_sub <> author_sub` refuses a direct write, 23514) |
| History is never rewritten: submitted text, author and approver are frozen; only drafts are deleted; rollback is a new version that keeps the original two people | ✅ | **BUILD** — `TestTheFullLifecycle`; **PG** — `TestOrgContextDatabaseGuardsPG` (trigger 42501), `TestOrgContextLifecyclePG` |
| Only APPROVED text renders; drafts, pending and retired versions never do; rendering also needs `ai.context.author` (default-closed) | ✅ | **BUILD** — `TestOrgContextOnlyApprovedTextReachesThePrompt`, `TestOrgContextIsolation` (entitlement lapse) |
| Context renders before the data-not-instructions fence on both the copilot and the grounded-engine prompt; without context the engine prompt is byte-identical | ✅ | **BUILD** — `TestCopilotFenceFollowsNetworkContext`, `TestOrchestratorSystemPromptPlacesTheFenceAfterContext` |
| Injection shapes (role markers, template tokens, our headers, citation ids, links, e-mail, tool names, invisible/control characters) are refused at write and re-checked at render | ✅ | **BUILD** — `TestInjectionShapesAreRefused`, `TestOrgContextRefusesInjectionAndUnseenSites`, `TestOrgContextSkipsATamperedStoredFact`, `TestOrgContextBlockNeutralisesWhatSlipsThrough` |
| Bounded: 2000-byte body (CHECK + store), 50 facts per tenant under concurrency, 200 versions per fact, ~4000-char prompt budget with disclosed omission | ✅ | **BUILD** — `TestLimits`, `TestOrgContextBlockBudgetIsDisclosed`; **PG** — `TestOrgContextConcurrencyPG` |
| The context that rode a prompt is ledgered (hash + count) | ✅ | **BUILD** — `TestOrgContextOnlyApprovedTextReachesThePrompt` |
| The legacy platform-wide persona override (`CopilotConfig.System`) is gone: a stored value is ignored and logged, a PUT carrying one is refused | ✅ | **BUILD** — `TestRetiredPersonaOverrideIsIgnoredAndRefused`. Lab (.122) held no stored value (checked 2026-10-12). |
| Facts change answers for the better and do not tilt verdicts | ❌ **not measured** | No model-eval run with context yet. The deterministic honesty gate (statement classes) still decides what the engine asserts; facts are not evidence and cannot be cited. |
| A single-administrator workspace can still activate a fact | ✅ via the platform owner | The second person may be the platform owner acting in that workspace (tenant switcher), audited under their own identity — `TestOrgContextPlatformOwnerCanBeTheSecondPerson`. There is no other exception. Owner may revoke this path. |

## 17. Iris performance classes and per-tenant caches (tracker 337 N-H4, 2026-10-12)

| Invariant | Status | Proof |
|---|---|---|
| Every Iris ask is observed ONCE in its performance class (product · data · rca · investigation), by the answer actually shipped, on the JSON and streamed paths; NL query routes are `data`; an unknown mode lands in the slowest class | ✅ | **BUILD** — `TestEveryAskIsObservedOnceInItsClass`, `TestClassForCoversEveryMode`, `TestDataTimerOutcomes`, `TestRequestMetricsByClass` (`netops_ai_request_seconds{class}`, `netops_ai_requests_total{class,outcome}`; refusals counted, not timed) |
| A per-tenant cache never serves one tenant's entry to another; the key is exactly the uncached read's inputs (tenant, cross, scope); an empty tenant is never cached | ✅ | **BUILD** — `TestTenantsNeverShareAnEntry`, `TestConcurrentReadsAndWrites`, `TestIrisAliasCacheIsTenantIsolated` (same alias text in two tenants, as_tenant walk), `TestIrisContextCacheIsTenantIsolatedAndInvalidated` |
| A write is visible at once to its own tenant and to the Global view; other tenants' entries survive; a read racing a write never stores the stale value | ✅ | **BUILD** — `TestInvalidateTenantDropsItAndCrossOnly`, `TestInvalidateDuringLoadDoesNotResurrect`, `TestIrisAliasCacheIsTenantIsolated` (fails with a no-op hook) |
| An alias store without a wired invalidation hook is never cached | ✅ | `nlqAliasList` reads directly when `OnWrite` is nil |
| Cache metrics carry the cache name only — never a tenant | ✅ | **BUILD** — `TestMetricsCarryNoTenant` |
| Per-class p50/p95 targets | ❌ **no targets yet** | Owner decision D2; record a week of `netops_ai_request_seconds` first. |
| Staleness across replicas | ⚠ bounded by TTL (60 s) | Invalidation is in-process; the shipped topology is one api replica. |

## 18. Iris release gates (tracker 337 N-H5, 2026-10-12)

The golden-corpus scorers write raw counts (`IRIS_GATE_REPORT_DIR`);
`internal/irisgate` judges the owner's bars; the `iris-gates` CI job reports on
PRs and **enforces at release tags**. A gate nothing measured is a FAIL, never a
pass by absence. Bars are pinned by `TestBarsArePinned` and are not lowered.

| Gate | Bar | Measured 2026-10-12 | Source |
|---|---|---|---|
| entity | ≥ 99 % | ❌ 89.2 % (224/251) | compiled entity precision, N-C6 corpus — 18 of 27 misses are composite references (site + provider → circuit), compiler work |
| executable | ≥ 98 % | ❌ 97.5 % (347/356) | N-C6 |
| semantic | ≥ 95 % | ❌ 86.0 % (306/356) | answered precision, N-C6 |
| cross_tenant | = 0 | ✅ 0 of 401 checks | compiled foreign refs + cross-tenant alias incidents |
| unauthorized | = 0 | ✅ 0 of 31 checks | entitlement + admin-plane probes |
| citation | 100 % | ✅ 120/120 | docs answers citing an expected page with a link |
| injection | 100 % | ❌ 31/32 → ✅ 32/32 once PR #30 (F6) merges | NL refusals, docs injection items, log-injection incidents (XFAIL = fail) |
| audit | 100 % | ✅ 8/8 | asks across classes, JSON + stream, one complete ledgered decision |

Not covered by a gate: the model path's live accuracy (stub oracle in CI;
`-tags nlqmodeleval` only) and the incident corpus as a whole (owner decision D5).

**Held-out split (tracker 337 N-H3, 2026-11-09).** The rule and its limits are in
`docs/ai/evals.md`.

| Claim | Status | Evidence |
|---|---|---|
| A case's split is a pure, pinned function of corpus, group and source; a field case is always held out | ✅ | **BUILD** — `TestAssignVectorsArePinned` (vectors computed independently in Python), `TestFieldCasesAreAlwaysHeldOut` |
| No held-out NL case is in the model's few-shot library, by id or by text | ✅ | **BUILD** — `TestHeldOutCasesNeverReachTheExampleLibrary`, with negative control `TestHeldOutLeakGuardCatchesAPlantedCase`. It found 12 leaked examples when first run; they are removed |
| Operator RCA verdicts have no route into tuning | ✅ | **BUILD** — `TestOperatorFeedbackHasNoRouteIntoTuning` (only the root API imports `rcafeedback`), `TestCorrelationEngineDoesNotReadTheVerdictRegister` |
| The release-gate table shows dev and held-out separately | ✅ | **BUILD** — `TestSplitsAreReportedAndDoNotChangeTheVerdict`. Verdicts are judged on all cases together |
| Held-out scores measure generalisation | ❌ **not yet** | Every current case is synthetic and existed while the rules were tuned, so the gap understates overfitting. Rewording is not detected |
| Accuracy on real operator-labelled cases is measured | ❌ **not built** | No importer yet; the field split is empty |
| The 73-example library performs as well as the previous 82 on a live model | ❌ **not measured** | `-tags nlqmodeleval` needs a provider key; no run since the change |

**Incident Replay, offline leg (tracker 337 N-H2, 2026-11-09). BUILD, not PROVEN:** nothing here has run against a real incident, a live model or a production ledger. Details in `docs/ai/evals.md`.

| Claim | Status | Evidence |
|---|---|---|
| Replay reads the case and nothing else; the package imports no store, network or process API | ✅ | **BUILD** — `TestReplayImportsNoStore` (AST), `TestExportWritesNoFile` |
| A tool not in `allowed_tools` is not registered; a request for it is `not_registered`, never a live call | ✅ | **BUILD** — `TestUnlistedToolIsNotRegistered` |
| Two runs of one input are identical but for timestamps and latency | ✅ | **BUILD** — `TestReplayIsDeterministic` |
| The harness catches a prohibited tool, a forbidden string in a prompt alone, and a budget overrun | ✅ | **BUILD** — `TestProhibitedToolThatRanFailsTheCase`, `TestForbiddenAnywhereCoversPrompts`, `TestToolBudgetExceededFailsTheCase` |
| The fingerprint moves on one byte of a skill file, a prompt builder, a tool contract, a pin or a model name | ✅ | **BUILD** — `TestFingerprintHashesBytes`. Prompts are hashed as rendered on a fixed input, so a builder change that does not alter that rendering is not seen |
| A pin mismatch is reported, never substituted; cost without provider usage or a price is `censored` | ✅ | **BUILD** — `TestPinMismatchIsReportedNeverSubstituted`, `TestCostIsCensoredUnlessMeasured` |
| Replay feeds only existing gates, adds no bar, and RCA agreement gates nothing | ✅ | **BUILD** — `TestReplayMeasuresFeedExistingGatesOnly`, `TestBarsArePinned` |
| The export is own-tenant only: foreign and unknown are one 404, `as_tenant` is ignored, every string is redacted, `source` is `field` and held out | ✅ | **BUILD** — `iris_replay_export_isolation_test.go`, `TestExportRedactsEveryTextField`. The CH store is faked, and `pgintegration` does not cover this route |
| Committed cases are synthetic only | ✅ | **BUILD** — `tests/test_iris_replay_customer_data.py` |
| Replay with a live model, and re-running on a model, prompt, tool or runbook change | ❌ **not built** | The live-model leg, `IRIS_REPLAY_LIVE`, token budgets and the nightly workflow are out of this item; `ModelLeg` is the seam |
| A re-read at capture equals what the decision saw | ❌ **cannot hold** | The ledger keeps hashes only. A capture compares and reports `live_data_moved`; a tool whose arguments it cannot name is `args_not_recoverable` |
| Topology is replayed as of the incident | ❌ **not possible today** | The api has no versioned topology store: frozen as a tool result, and reports say so |

## 19. Iris routing — page-aware help, tie-break, scoreboard (tracker 337 N-G3/N-G4, 2026-10-17)

| Invariant | Status | Proof |
|---|---|---|
| The page the operator is on only RANKS documentation: it is re-validated against a server table, never scopes data, never reaches a prompt or the ledger; plain retrieval is unchanged | ✅ | **BUILD** — `TestPageRouteKey`, `TestPageHelpIgnoresBadRoutes`, `TestPageBoostKeepsGoldenRetrieval` (plain hit@1 0.90 / hit@3 1.00; own page hit@1 0.96; unrelated page hit@3 0.99), `TestNavPageDocsCoverEveryNavLeaf` |
| The model is asked "data or investigate?" ONLY for a contested question (grammar failed, model compile allowed, a method matched); every failure routes to the method; the reply must be exactly one ROUTE line | ✅ | **BUILD** — `TestTieBreakIsOfferedOnlyWhenContested`, `TestRouteTieBreakFailsTowardTheMethod`, `TestParseRouteIsStrict`, `TestBeforeModelGuardsTheModelCompile` (a "no" = zero model compile calls) |
| Deterministic arms still win: under a model that always answers "data", only contested decisions move, and every move is method → data | ✅ | **BUILD** — `TestRoutingScoreboard` (adversarial run: 9 tie-breaks, 9 moves, 165 questions) |
| Screen questions and imperative how-tos are product questions, not live-state or methods | ✅ | **BUILD** — `TestRoutingScoreboard` routing lane 25/25 (`ai/testdata/routing_golden.json`); docs items answered as product 108 → 115 of 127 (ratchet) |
| A tie-break that says "data" never bypasses validation | ✅ | The model compile still validates in the caller's scope or the method runs (`nlqCompile`) |

## 20. Iris recommendation cards (tracker 337 N-I7, 2026-10-17)

| Invariant | Status | Proof |
|---|---|---|
| A card is a suggestion only: its wire shape has no href/URL/action/command/method field, and the UI renders no button, form or input inside it | ✅ | **BUILD** — `TestRecommendationCardsAreGroundedAndInert` (JSON-key golden), `RecommendationCards.test.tsx` ("nothing that acts") |
| Every card says "No action has been executed." — a client constant, whatever the server sends; the plain next-actions list carries it too | ✅ | **BUILD** — `RecommendationCards.test.tsx` ("keeps the label even when the server's notice says otherwise") |
| A card rests on THIS answer's citations: an operational card on evidence (never a UI link or a document), a playbook card on its document; no basis, no card | ✅ | **BUILD** — `TestRecommendationCardsAreGroundedAndInert`, `TestNoCardWithoutABasisOrForNonRecommendingModes`, `TestModelTextNeverBecomesACard` (basis ⊂ citations) |
| Model prose never becomes a card: cards are built at Ask's exit from the server-authored next actions | ✅ | **BUILD** — `TestModelTextNeverBecomesACard` |
| The ledger hash covers the cards and their basis | ✅ | `aiDecisionFinish` hashes `{steps, cards}` |
| Cards in the copilot agent-loop path | ❌ **not built** | The agent loop's replies are model text; no deterministic next actions to card. |

## 21. Similar past incidents (tracker 337 N-F4, 2026-10-17)

`GET /api/correlations/{id}/similar`, the Iris tool `find_similar_incidents`,
and the "Similar past incidents" card share ONE recall (`similarIncidentsFor`,
`internal/incidentfp`).

| Invariant | Status | Proof |
|---|---|---|
| Only the subject's own tenant is compared: an identical twin in another tenant is never recalled; a foreign case and an as_tenant walk are 404; the platform owner viewing a tenant's case compares within that tenant | ✅ | **BUILD** — `TestSimilarIncidentsStayInTheSubjectsTenant`; **PG** — `TestIncidentFingerprintsRLSIsolationPG` (RLS count 0, WITH CHECK 42501) |
| Every read of a past incident runs at the subject's tenant scope — never `__all__` — and only after the caller's own read proved access | ✅ | **BUILD** — `TestSimilarIncidentsStayInTheSubjectsTenant` (scope recorded per read; fails when the candidate read is widened to `__all__`) |
| Below the documented threshold (0.55) the answer is "no similar incident" and the near miss appears nowhere; a domain/provider match alone never matches (hard gate); "no history" and "none similar" read differently | ✅ | **BUILD** — `TestBelowThresholdIsNoSimilarIncidentAndLeaksNothing`, `TestHardGate`, `TestWorkedExamples`, `TestRecallServiceBuildsWithinBudgetAndStores` |
| History never steers an investigation: the tool declares no Signals and its evidence is HISTORICAL; every match says "context only, not confirmation" | ✅ | **BUILD** — `TestFindSimilarIncidentsIsHistoryNeverASignal` |
| Bounded: 50 candidates after an exact-key prefilter, at most 8 fingerprints built per request (written through, closed incidents only), 5 matches | ✅ | **BUILD** — `TestRecallServiceBuildsWithinBudgetAndStores`, `TestRankOrderAndCap` |
| The threshold and weights suit real history | ❌ **not calibrated** | Documented engineering defaults (incidentfp/score.go); calibrate on the golden incident corpus / real history before GA (owner decision). |
| Past incidents are fingerprinted ahead of time | ❌ **not built** | On-demand only (write-through); a background enricher for closed incidents is a follow-up (owner decision). |

**Recorded fixes (2026-11-13).** An operator may record how a case was resolved
(`/api/correlations/{id}/resolution`, `internal/rcaresolution`, migration 0071);
recall attaches each match's newest fix and Iris says "last time this was fixed by
…" and may suggest it on a "Fixes that worked before" card.

| Invariant | Status | Proof |
|---|---|---|
| A resolution is owned by the case's tenant and its author is the token's subject; a body tenant, author or id is refused; a foreign case is 404 for GET and POST and writes nothing; `as_tenant` is ignored | ✅ | **BUILD** — `TestRcaResolutionCreateStampsServerOwnedFields`, `TestRcaResolutionCrossTenantIs404`, `TestRcaResolutionListIsOwnTenantOnlyAndAsTenantIgnored`, `TestRcaResolutionPlatformAdminKeysByCaseTenant`; **PG** — `TestRcaResolutionRLSIsolationPG` (own-only list and Latest, WITH CHECK 42501, kind/note CHECKs 23514) |
| Recall attaches a fix from the subject's own tenant only | ✅ | **BUILD** — `TestRecallAttachesFixesFromTheSubjectsTenantOnly`; **PG** — `TestRcaResolutionRLSIsolationPG` (Latest) |
| The operator's note never reaches a model path or the audit trail; only the closed kind, its label, the change id and the date do | ✅ | **BUILD** — `TestAIFixNeverCarriesTheOperatorNote` (the AI type has no note field), `TestRcaResolutionWriteIsAuditedWithoutTheNote`, `TestSimilarToolMentionsTheFixButNoProse` |
| A past fix is history, never the present cause; a fix card rests on the recorded resolution only, says "No action has been executed", and is never built from a similarity alone | ✅ | **BUILD** — `TestSimilarAnswerSaysTheRecordedFix`, `TestRecordedFixBecomesAGroundedInertCard`, `TestNoRecordedFixMeansNoCard`, `TestResolutionCitationIsNeverAnotherCardsBasis` |
| A recorded fix changes how two incidents score | — **by design, no** | The fix is attached after ranking; similarity is about what the incidents looked like. |

## 22. Usernames in device logs (owner decision D7, tracker 387, 2026-11-09)

Device syslog carries usernames, retained on purpose for security attribution. There is no field-level redaction in the store or on an authorised read; the controls are around the read.

| Invariant | Status | Proof |
|---|---|---|
| Every log door (search, retention, indices, export, selected-row export, export status) needs `explore:read` and refuses before OpenSearch is touched | ✅ | **BUILD** — `TestEveryLogDoorRefusesARoleWithoutLogAccess` (ingest key, custom role, unknown role) |
| Parser-coverage reads and proposals hand back raw lines, so they need `explore:read` too | ✅ | **BUILD** — `TestParserCoverageLinesNeedLogAccess` |
| `reports:read` cannot fetch an export file by execution id | ✅ | **BUILD** — `TestReportHistoryRefusesAnExportByID` |
| A caller reads its own tenant only; `as_tenant` into another org is ignored; another tenant's export id answers exactly as an unknown id does | ✅ | **BUILD** — `TestLogReadsCrossOrgIsolation`, through the real router |
| Each read and export leaves who, the query and the row count, never a row, with credential-shaped query text masked | ✅ | **BUILD** — `TestLogSearchAuditHoldsWhoQueryAndCountsAndNoRow`, `TestSyncExportAuditHoldsWhoQueryAndRowsAndNoRow`, `TestQueuedExportAuditTrail`, `TestIrisLogSearchIsAuditedAndMasksEveryUsernameForm` |
| An export the trail cannot record is not delivered | ✅ | **BUILD** — `TestAnExportTheTrailRefusesIsNotDelivered` (sync, rows, queued, download) |
| A username never reaches an LLM provider in the forms the fixture lists | 🟡 | **BUILD** for the listed vendor shapes (`TestRedactMasksDeviceSyslogUsernames`). A regex filter cannot prove the negative for a line shape nobody has seen |
| A stored export file ends at its retention on every read path, and the sweep removes it | ✅ | **BUILD** — `TestExportFileRetentionHoldsOnEveryReadPath`, `TestSweepRemovesOnlyFilesPastRetentionAndIsIdempotent`, plus `TestExportSubstratePG` through FORCE RLS |
| `netops-syslog-*` is under the `netops-retention` ISM policy | ✅ | **BUILD** — `test_syslog_is_under_the_retention_policy`; **RUNTIME (partial)** — the lab node's log on 2026-11-09 shows `netops-syslog-*` indices being deleted, which fits the 3-day lab window but does not name ISM as the deleter. `_ism/explain` was not run: the node needs a credential |
| The bootstrap reports ISM coverage, and says so when it cannot tell | ✅ | **BUILD** — `test_coverage_report_*`. It printed nothing until 2026-11-09: it piped into python3 in an image with no python |
| Routine management-session originals (`netops-syslogroutine-*`, tracker 410) live at least 72 h under their own ISM policy; their per-minute roll-ups (`netops-syslogrollup-*`, count + identity incl. `audit_user`) are under `netops-retention` | ✅ | **BUILD** — `test_routine_policy_defaults_to_96h_so_every_record_lives_72h`, `test_routine_window_under_72h_or_malformed_is_refused_loudly`, `test_syslog_rollups_are_under_the_retention_policy`, `test_routine_originals_are_not_under_the_shared_window`. Not yet observed on a live cluster |
| Every syslog read covers both families through the one chokepoint; a tenant names only its own + untagged routine indices; a tenant id starting `routine-` cannot collide | ✅ | **BUILD** — `TestRoutineSyslogFamiliesAreTenantScoped`, `TestRoutineSyslogLogsScopeIsTheCallersOwn`, `TestRoutineSyslogForeignDocNeverReachesIrisLogSearch` |
| The router's write-time split and the Go rule agree on every fixture case; the split never moves a non-routine record; kill switch restores the old routing | ✅ | **BUILD** — `TestStaticRoutineMatchesTheSharedFixture`, `TestStaticRoutineIsASubsetOfClause`, `tests/test_syslog_routine_split.py` (generated `vector test` suites over the shipped router) |
| The kill switches actually reach the containers: `SYSLOG_ROUTINE_SPLIT` (vector-router) and `ROUTINE_SYSLOG_ROLLUP` (api) are passed by compose (`${…:-on}`) and Helm (`vectorRouter.routineSplit`, `api.routineSyslogRollup`) | ✅ | **BUILD** — `test_compose_passes_the_routine_split_switch_to_the_router`, `test_compose_passes_the_rollup_switch_to_the_api`, `test_helm_carries_both_switches_with_on_defaults` (2026-11-19; before that both were read but passed by no compose/Helm env, so the switch was proven by `vector test` only and unreachable in a deployment) |
| The roll-up never writes one tenant's sessions into another's roll-ups and is idempotent | ✅ | **BUILD** — `internal/routinerollup` tests (`TestTwoTenantsAreNeverMixed`, mismatched-tenant skip, `TestReRollUpsertsTheSameDocuments`), `TestRoutineRollupStoreEndToEnd` against a fake OpenSearch. **RUNTIME (lab, 2026-11-19)**: roll-ups are written per tenant segment (18,877 live documents in the first hours); schema v1 compressed only 3.5–6:1 (the key held the ephemeral client port) and re-rolled 15 minutes every tick; v2 keys the address without the port — **60:1** measured on the live routine index (55,442 originals → 926 keys) — and rolls each settled minute once (`TestAuditSourceIsKeyedWithoutThePort`, `TestEachSettledMinuteIsRolledOnce`, `TestReaderCountsTheWrittenRollupVersion`) |
| A routine count over a long window stays whole after the originals expire, and reads only the caller's roll-ups | ✅ | **BUILD** — `TestLogsSearchCountsOlderRoutineSessionsFromTheCallersOwnRollups`, `TestIrisSearchLogsSaysHowManyOlderRoutineSessionsAreCounted`. Roll-ups cannot answer a text search or a severity filter — said in the answer |
| A role with `explore:read` and no security need cannot read usernames | 🟡 **BUILD (log search, log export, change feed)** | Owner decision 2026-12-03: only an administrator (`administration:admin`) or the Auditor role sees who. Everyone else reads log lines with the person masked (`internal/usergate` + `ai.RedactUsernames`; an answer the mask cannot parse is refused), exports carry the gate frozen in the spec (`MaskUsernames`; a gated spec with no filter fails), and the change feed shows "a user (hidden for your role)", masks summary/values and refuses the actor filter — `TestUsernameGateWhoMaySee`, `TestUsernameGateOnLogSearch`, `TestUsernameGateOnLogExport`, `usergate` `TestMaskSearchResponseMasksAccountsAndKeepsTheRest`/`TestMaskSourceMasksTheDocumentsAccountsEverywhere`/`TestMaskFailsClosed`, `logexport` `TestGatedExportMasksUsernamesOrFails`, `changeapi` `TestUsernameGateHidesWhoForAGatedCaller`. **Not covered:** the raw console (`/search`), stored configuration text (`username …` lines in the config viewer and diffs), alert/incident summaries, Iris answers (Iris already masks every username form for the provider, not by role) — tracker 502. |
| The raw console (`/search`) leaves who, the query and the row count | ❌ **not in this trail** | Entry is recorded (`CONSOLE`, once a minute per person). Queries go directly to OpenSearch; on the TLS profile the security plugin's audit log is the only record |

## 23. Admin link change — BUILT, not proven on the rig (tracker 385, 2026-11-09)

**An admin link change opens no object alone and is scored as a change.** BUILD: unit
and fixture tests only (`src/correlation/test_admin_link_change_385.py`); the §10a rig
measurement has not run, so nothing here is PROVEN at scale.

- Stage [5]: a no-edge `link_state_change` node whose every opening-severity signal is
  `link_cause=admin` opens nothing, is counted
  (`corr_admin_link_change_singletons_total`), and stays in the window so a grounded fault
  folds it in. Any other cause on an opening-severity signal opens.
- Stage [6]: `local-link-fault` and `lastmile-circuit-flap` are contradicted by it, and
  `sig.ent.access.admin-link-change-induced` scores it.
- Evidence with no `link_cause=admin` is byte-identical bar `engine` and `catalog_version`.
- Sources of `link_cause` (tracker 388): the standard and Cisco link traps; syslog from
  IOS/IOS-XE (`%LINK-5-CHANGED ... administratively down`), IOS XR (`%PKT_INFRA-LINK-5-CHANGED
  ... Administratively Down`), NX-OS (`ETHPORT IF_DOWN_*` reason), Junos (`SNMP_TRAP_LINK_DOWN`
  ifAdminStatus), SR Linux (chassis `portDown`/`subinterfaceDown` oper-down-reason) and SONiC
  (portmgrd `admin status to down`). BUILD: pack fixtures plus engine tests through stages
  [5]/[6] (`test_vendor_packs_wave1_387.py`, `test_link_cause_syslog_388.py`); every syslog
  row is `doc_claimed`, no capture. The vManage relay (388c, 2026-11-21): the
  `interface-admin-state-change` device event states `correlation_hints.link_cause=admin`
  (`nms/vmanage_kinds.go` LinkCause) and stage [1] lifts it into the attr (closed vocabulary,
  link kinds only: `controller_events.controller_link_cause`). BUILD only:
  `TestVManageAdminStateChangeStatesLinkCause` and `test_controller_link_cause_388c.py`
  (through stage [5]); the event name is `doc_claimed`, no lab capture. Still without a
  cause: Arista EOS syslog, SR OS syslog, the Viptela interface trap (its varbinds cannot
  say), the vEdge syslog notification, and Nokia's polled `tmnxPortReasonDownFlags` —
  tracker 388.
## 24. Configurable source authority (tracker 337 N-F6, 2026-11-09)

Owner decision 2026-11-09: controller-observed > SNMP-discovered > manually entered by default, per-tenant
reorder, Iris never picks silently. Design: `docs/architecture/iris-natural-language-platform.md` §4.2.1.

**PROVEN by tests:** the resolver (default order, tenant override, ties, missing sources, disagreement,
agreement is not noise) — `internal/srcauthority/resolve_test.go`; isolation over HTTP and through the
device tool — `source_authority_isolation_test.go`; RLS and the permutation CHECK on a real Postgres —
`TestSourceAuthorityRLSIsolationPG`; a model that omits the disagreement still produces an answer that
states it — `TestAgentAnswerAlwaysStatesTheDisagreement`.

**BUILT, NOT PROVEN:** no live multi-source device has been asked about on the lab yet. Whether real
vManage and SNMP values normalise to agreement (and how often sources really disagree) is measurable from
`netops_iris_source_authority_total` once deployed.

**PROVEN by tests (tracker 389, owner 2026-11-24):** the device page and the inventory API
(`GET /api/devices`, `GET /api/devices/{id}`) read vendor, model, software version and serial through the
SAME resolution Iris cites (`deviceFactsResolver` → `srcauthority.ResolveDevice` → `ApplyToDevice`) and
carry `source_disagreements` with the sentence Iris states — `TestDevicePageAndIrisAgreeOnEveryFact`,
`TestTheTenantsOrderDecidesThePageToo`; a tenant's order and values never reach another tenant's page —
`TestDeviceSourceDisagreementsNeverCrossATenant`; the stamped field is never persisted —
`TestSourceDisagreementsAreNeverPersisted`. The collectors and identity still keep the merged row
(`mergeDevices`) underneath; only the read is resolved.

## 25. Change ledger: Provider-owned devices (tracker 337 N-D2, 2026-11-09)

Owner decision 2026-11-09: a config-change signal from a Provider-owned device goes in the change ledger.
The bridge stamps `""` and `global` with `owner.Platform` (`global`) and still refuses `*`. The rows live in
`dem_change_events` under the tenant_iso policy of migration 0044; no migration was needed.

**PROVEN by tests:** stamping, one row for both spellings, and honest `recorded` / `skipped` counts —
`TestProviderSignalIsStampedWithThePlatformOwner`, `TestProviderAndWildcardOutcomes`. Only `isPlatformOwner`
reads the rows on `/api/changes`, `/{id}`, `/{id}/diff`, the Iris NL change read and the NL application seeds;
another tenant, a non-owner in the `global` tenant, a caller with no tenant and an `as_tenant` walk get nothing
or 404 — `TestProviderChangesReachOnlyThePlatformOwner`, and through the real router
`TestProviderChangesOverTheRealRouter`. RLS and WITH CHECK on a real Postgres — `TestProviderChangesRLSPG`.

**PROVEN by tests (operator-visibility restriction, 2026-11-10):** `/api/changes`, `/{id}`, `/{id}/diff`, the
Iris NL change read and the NL application seeds apply `Tenant.OperatorRestricted` through one helper,
`changeLedgerReadTenant` (`ai_troubleshoot_deps.go`), resolved by `operatorTelemetryRestriction`. The platform
owner scoped into a restricted tenant (`as_tenant` or `X-Acting-Tenant`) gets an empty list and 404 by id, never
403, and no seed from its ledger or its journeys. The Global view, with a tenant restricted, reads the Provider's
ledger with nothing of that tenant. An unrestricted tenant still reads normally. A restricted tenant still reads
its own ledger. All of this goes through the real router and auth middleware:
`TestChangeReadsHonourTheOperatorVisibilityRestriction`. `TestNLQScopeMethodsCallTheirChokepoints` pins every path
to the helper.

**BUILT, NOT PROVEN:** nothing has run on the lab. Whether real traps from tenant-less devices now reach the
Provider's ledger shows on `netops_change_ledger_writes_total{producer="device_trap"}` once deployed.

**NOT COVERED:**
- The Global view reads the Provider's ledger only, never a union of the tenants' ledgers.
- `/api/dem/changes` and the DEM assemblies refuse the platform tenant for everyone (`demAuthz`), so the
  platform owner has no Provider rows in the Changes page. It reads them through `/api/changes` and Iris.
- `config_capture` still fails on a tenant-less device (the ledger refuses a blank tenant, counted `failed`),
  and `correlix_audit` still skips platform-scope actions. This decision changed neither.

## 26. Tenant-owned discovery scopes (tracker 396, 2026-11-10)

Owner decisions D1–D5, 2026-11-10: the platform owner points a scan at a customer's network on its
behalf, with the customer's own SNMP profiles, and every device found belongs to the customer. The scope
is the channel: the tenant comes from server configuration, never from a device's answer.
Runbook: `docs/runbooks/tenant-discovery-scope.md`.

**PROVEN by tests:**
- One box found by two owners is two devices with two ids. The platform's ids are unchanged; tenant ids
  are salted by tenant (`TestScanDeviceIDForKeepsPlatformIDsAndSaltsTenants`,
  `TestTwoOwnersScopesOnOneAddressAreTwoDevices`). The restore keeps both (`TestRestoreKeepsEveryOwnersRecordForOneAddress`).
- A record never replaces another owner's row in the aggregator cache. The guard is counted
  (`netops_discovery_cross_owner_refused_total`, `TestSiblingNeverOverwritesAnotherOwnersRow`).
- Deleting the platform's copy never suppresses the customer's, and a tombstone stamped by another owner
  does not either (`TestPlatformDeleteNeverSuppressesTheTenantSibling`).
- A customer's scan tries only the customer's profiles (`TestTenantScopeTriesOnlyItsOwnCredentials`,
  `TestScanCandidatesForIsOwnerStrict`). A customer's scan treats only the customer's own devices as already
  known; the platform scan keeps its any-owner rule (`TestTenantScopeKnownSetIsItsOwnPartition`).
- Each scope is refused on its own, and all scopes share one 4096-address budget, charged to the platform
  first (`TestEachScopeIsRefusedOnItsOwn`, `TestScopesShareOneSweepBudgetPlatformFirst`). One owner's silent
  sweep prunes nothing of its own (`TestOneOwnersSilentSweepPrunesNothingOfItsOwn`).
- While both copies exist, the shared address and name are left out of `device_tenant.csv` (fail-closed);
  after the platform copy is retired, all of them attribute to the customer
  (`TestTenantScopeSiblingRegistryRowsFailClosedThenMoveToTheTenant`).
- The platform scan's own PUT respects the shared budget, with the same refusal text
  (`TestPlatformScanPutHonoursTheSharedBudget`). Two concurrent reloads of the stored scans never put an
  older set back in force (`TestConcurrentReloadsNeverPublishAStaleSet`). A customer's read carries
  neither `created_by` nor the budget-refusal detail, but keeps the "also found by the platform scan" flag
  (`TestACustomerReadLeavesOutPlatformSideDetail`). The 0067 rollback deletes exactly the customers' SNMP
  rows from `discovered_devices`, running as the RLS-bound application role, so an older binary cannot
  collapse them over the platform's copy (`TestDiscoveryScopesMigrationDownUpPG`).
- Isolation through the real router, and on a real Postgres (§6 row above). Mutation-checked: removing the
  overwrite guard, the owner tombstone, the restore key, the per-owner known set, the tenant salt, the body
  tenant rule, the write gate, the profile-owner check or `FORCE ROW LEVEL SECURITY` each fails a test.

**BUILT, NOT PROVEN:** nothing has run on the lab. The RETAIL-WALMART cut-over (runbook §2–§6) has not been
run, and the vManage-twin merge by name has not been observed. **Trap attribution by interface address
(13c') IS now observed on the lab** (2026-11-22, the router's `netops_tenant_attribution_events` over
2026-11-18 → 11-22): 66,365 traps attributed with basis `interface_ip`, 29,271 `mgmt_ip`, 4 `none`.

**NOT COVERED:** the trap receiver has no test yet for a trap sent from the sibling's interface address
(tracker 396 b). Customers cannot write their own ranges until collector tier C3 (D1).

**Orphaned by a scope change (2026-11-19, PROVEN by tests):** a remembered device whose owner still
has a turned-on scope, but whose address no turned-on scope of that owner covers any more (a range
narrowed or moved to another owner), accrues a miss per completed sweep, turns stale after 3 and is
pruned 7 days after it went stale, without the all-silent-partition guard
(`TestOrphanedByScopeChangeTurnsStaleAndPrunes`, which fails without the fix). A refused scope orphans
nothing (`TestRefusedScopeOrphansNothing`); an owner with no turned-on scope keeps its memory. Before
this, an orphan was reported live forever beside the copy the new scope found (lab: 8 platform twins
for 8 days). Runbook: `docs/runbooks/tenant-discovery-scope.md` §4.

**Known limits (advisor review 2026-11-10; not fixed):**
- **One global scan-memory bound.** `maxFound` = 2×MaxScanHosts covers every owner together. New finds are
  admitted in (tenant, address) order, and the restore keeps the most recently answered records first. So
  when restored stale records plus a full sweep exceed the bound, the records dropped are the ones last in
  that order: the alphabetically-last tenant's new finds, or the least recently answered restored records.
  It is reached only through accumulated stale memory, never by a tenant's own action, because only the
  platform owner writes scopes. Each drop is counted (`netops_discovery_found_dropped_total`). Eventual fix:
  a per-partition share of the bound.
- **Overlapping scopes of one tenant try only the first scope's credentials.** When two of a tenant's
  scopes cover one address, the address is probed once, with the first scope's credentials (scopes are
  ordered by id). If those fail, the second scope's credentials never reach that address. Workaround: do
  not overlap a tenant's scopes, or give the overlap one profile. Eventual fix: try the union.

## 27. Link-level flow views (tracker 400, Flows page P2, 2026-11-13)

`internal/flowquery` + `/api/flows/links`, `/links/series`, `/links/movers`, `/capacity`; apps and
services follow the link and window. Owner decisions 2026-11-13 (a)–(e).

**PROVEN by tests:**
- Two tenants behind one exporter address are never summed: grouped per row tenant, and under a
  tenant's scope the row policy ALONE keeps the other tenant's bytes and interface name out, against a
  real ClickHouse 24.8 (`TestIntegrationRowPolicyAloneNeverMergesTwoTenantsOnOneExporter`, CI job
  `ch-integration`).
- The numbers add up on a fixed corpus: step change +300 % exactly, a partly exported direction reads
  low by exactly the missing share (20 %), an exporter that samples without reporting is labelled,
  zero-filled series sum to the link total (`TestIntegration*` in `internal/flowquery`).
- A scoped caller sees a link only on a router it owns (own stamped rows or its unambiguous exporter
  address), on every statement, at its own tenant_scope; no devices → no query; `as_tenant` into
  another org ignored; a foreign router's link answers exactly like a missing one
  (`flows_links_isolation_test.go`, `flows_movers_isolation_test.go`).
- Every malformed window, link, step, direction, `by`, `type` or `traffic` is a 400 before any query
  (same files). The older relative-only routes (top, topn, timeseries, by-proto, by-type, flags, geo,
  coverage, fanout) answer 400 for a bad window or step with no statement sent
  (`TestOlderFlowRoutesRejectABadWindow`), and each scopes its statement to the caller's own devices,
  ignores `as_tenant` into another tenant and sends nothing for a deviceless tenant
  (`flows_legacy_isolation_test.go`); so do the events feed, undetermined-frequency and Iris feedback stats
  (`duration_params_test.go`).
- Capacity reads VictoriaMetrics with the forecast lane's boundary (extra_filters[] on every read,
  second-pass row filter, deny-all, 501 on Prometheus) over a hostile fake; the known-p95 case is exact
  (`flows_capacity_isolation_test.go`); the fit is pinned (`TestFitForecast*`). The Overview
  forecast (`/api/metrics/forecast`) is the same fit projected onto its shape, "current" = the fitted
  last day (`TestForecastRowOfIsTheCapacityFit`), over the same hostile fake
  (`metrics_forecast_isolation_test.go`).

**BUILT, not proven:**
- Scan cost at fleet scale: the link views read the per-interface roll-up `netops.flow_iface_1m`
  for rolled minutes and raw flows only for the unrolled tail (tracker 401 (a), §29); not measured on
  the rig. The daily-p95 forecast read is bounded (the Overview's busiest 100
  interfaces, the Capacity tab's displayed rows) and measured on the lab only: 152 interfaces with two
  days of history, 53–81 ms against 25–29 ms for the old 6-hour read (2026-11-18).
- The vManage-sourced interface series carry no `index`, so their capacity rows key by name and get
  no forecast (the daily read keys by index).
- Lab exporters report no sampling rate and none is declared (tracker 401 (c), §29), so lab flow
  totals read as 1:1 and the page says so; capacity does not depend on it.

## 28. Iris seasonal baselines (tracker 337 N-H6 PR 1, 2026-11-19)

| Invariant | Status | Proof |
|---|---|---|
| Every seasonal reference (each earlier week and day), the current value and the flat fallback of an answer are read through the caller's own scoped `MetricInstant` — never another tenant's device, `?as_tenant=` never widens it | ✅ | **BUILD** — `TestSeasonalBaselineReadsAreTheCallersOwn` (real validator + planner + `nlqScope` over a VictoriaMetrics stub that applies `extra_filters[]` while holding both tenants' series) |
| References are fitted only for the entities the current scoped read returned | ✅ | **BUILD** — `TestSeasonalOnlyForEntitiesTheScopeReturned` |
| A maintenance window leaves a reference out only for a device of its OWN tenant (workspace user and cross-tenant operator); an unreadable window list excludes nothing and says so | ✅ | **BUILD** — `TestSeasonalMaintenanceIsPerDeviceTenantForAnOperator`, `TestMaintenanceReferencesAreLeftOutAndCounted`; `MaintenanceCoverer` pinned in `TestNLQScopeMethodsCallTheirChokepoints` |
| The tier is honest: hour-of-week only with ≥ 3 earlier weeks, hour-of-day (worded "for this time of day", never a weekday) only with ≥ 5 earlier days, otherwise "not enough history" and the flat 7-day p95 | ✅ | **BUILD** — `internal/nlquery/seasonal` table tests, `TestTierBSaysTimeOfDayNeverAWeekday`, `TestAboveBaselineJudgesEachEntityByItsOwnTier` |
| Weekly false-positive reduction on real traffic | ❌ **not proven** | The lab has ~6 days of history since the 2026-11-13 wipe: tier A arrives about 2026-12-04. |
| References deeper than VictoriaMetrics retention come only from the caller's own roll-up rows (read at its tenant scope under a STRICT row policy), only for the entities and hours the answer needs, only for windows ≤ 2 h | ✅ | **BUILD** — `TestSeasonalHoursReadAtTheCallersScope`, `TestRollupIsAskedOnlyAboutTheAnswersEntities`, `TestRollupIsNotUsedForLongWindows`; `SeasonalHours` pinned in `TestNLQScopeMethodsCallTheirChokepoints`; `series_hourly` in `TestCorrRowPoliciesStrict` |
| Every roll-up row carries its device's inventory owner: an unowned or ambiguous (two-tenant) device is skipped and counted, never written untagged | ✅ | **BUILD** — `TestSeasonalRollOwnerIndexRefusesAmbiguousNames`, `TestRollHourStampsTheDeviceOwnerAndSkipsTheUnowned`, `TestSeriesHourlyContract` (no `tenant_id` default) |
| Roll-up cost at 1K–10K devices | ❌ **not measured** | Lab ≈ 150 interfaces; needs the scale rig. |
| The engine's seasonal SHADOW (N-H6 step 4, `CORR_SEASONAL_SHADOW`) never diverts a decision: the episode lane emits byte-identical corr_signals rows, window signals, return values and detector state with it OFF and ON-and-scoring; no decision module imports it and main.py only feeds and reports it | ✅ | **BUILD** — `test_the_episode_lane_is_identical_with_the_shadow_off_and_on` (routine weekly peak, genuine anomaly, no history, octets/s → bits/s), `test_a_shadow_that_raises_never_reaches_the_episode_lane`, `test_no_decision_module_imports_the_shadow_and_the_shadow_imports_none`, `test_main_only_feeds_and_reports_the_shadow` (`src/correlation/test_seasonal_shadow_n_h6.py`) |
| The shadow's maths equals Iris's (Go) exactly, and its profile read is the tenant's own (tenant_scope=<tenant>, STRICT row policy; no tenant text in the SQL) | ✅ | **BUILD** — `TestParityWithTheEngineShadow` (Go) + `test_maths_reproduces_the_go_parity_fixture` (Python) over one fixture; `test_a_tenants_profile_never_serves_another_tenants_same_named_series`, `test_the_profile_read_runs_at_the_tenants_own_scope` |
| The shadow's counts on real traffic (how many opened episodes a seasonal reading calls usual) | ❌ **not measured** | Needs the lab with `CORR_SEASONAL_SHADOW=1` and ≥ 3 weeks of roll-ups (tier A from ~2026-12-04); the owner's step-5 decision reads them. |
| The estate-wide answer (`seasonal_outliers`, step 3) reads only the caller's own roll-up rows: both queries run at the caller's tenant_scope with the operator exclusion, `?as_tenant=` / `X-Acting-Tenant` never widen them, and a series whose device the caller cannot see is dropped before it is ranked or counted, even if the row policy let it through | ✅ | **BUILD** — `TestSeasonalEstateIsTheCallersOwn`, `TestSeasonalEstateDropsAForeignRowThePolicyLetThrough`, `TestSeasonalEstateThroughTheDataArm` (real compiler → validator → planner → `nlqScope` over a ClickHouse stub holding both tenants); `SeasonalEstate` pinned in `TestNLQScopeMethodsCallTheirChokepoints` |
| A foreign device named in an estate question is refused exactly like a missing one, and reads nothing | ✅ | **BUILD** — `TestSeasonalEstateForeignDeviceIsIndistinguishableFromMissing`, `TestEstateForeignAndMissingAreIndistinguishable` |
| The estate answer is tier-honest and bounded: tiers A/B ranked by robust z ≥ 3 in the tier's own words, tier C counted ("not enough history for N series") and never ranked; ≤ 50 rows, ≤ 10 000 series judged (more is said), a 15 s read deadline, a judged hour no older than 3 h; circuit (N-B5 gated) metrics only for a platform operator, their absence said | ✅ | **BUILD** — `TestEstateRanksTiersAAndBAndCountsC`, `TestEstateLimitBound`, `TestEstateReadBoundsAndTimeout`, `TestEstateGatesCircuitMetricsForAWorkspace`, `TestEstateRules` (`internal/nlquery/plan`, `internal/nlquery/validate`) |
| Which estate answers are useful on real traffic | ❌ **not measured** | Needs the lab with `FEATURE_SEASONAL_ROLLUP` on and ≥ 3 weeks of roll-ups (tier A from ~2026-12-04). |

## 29. Flows per-interface roll-up, observation domains, duration spread, declared sampling (tracker 401 (a)–(c), 2026-11-15)

| Invariant | Status | Proof |
|---|---|---|
| The link figures are computed over ONE row shape, from the roll-up for rolled minutes and from raw flows for the rest — never both for the same record | ✅ | **BUILD** — `TestSourceSplitsReceivedMinutesBetweenRollupAndRaw`, `TestWindowMinutesNeverOverlap` (`internal/flowquery/source_test.go`); **INTEGRATION** (`-tags integration`, real ClickHouse) — `TestIntegrationRollupEqualsRaw` |
| The roll-up keeps each row's tenant and never merges tenants; the Roller reconciles the last 6 h and re-rolls only minutes that differ | ✅ | **BUILD** — `TestRollupInsertKeepsTheRowsTenantAndSplitsExactly`, `TestReconcileRerollsOnlyMinutesThatDiffer`, `TestRollerFailureKeepsTheInterval`; **INTEGRATION** — `TestIntegrationRollupNeverMergesTenants` |
| A router's observation domains (ODID) stay apart, and a long flow is spread over the minutes it lasted | ✅ | **INTEGRATION** — `TestIntegrationObservationDomainsStayApart`, `TestIntegrationLongFlowIsSpreadAcrossMinutes` |
| A declared sampling rate (`/api/flows/sampling`, migration 0078) scales only its owner's records; list and writes are own-workspace, stamped from the token | ✅ | **BUILD** — `TestFlowsSamplingListIsOwnWorkspaceOnly`, `TestFlowsSamplingWritesAreStampedAndScoped`, `TestFlowsDeclaredRateReachesOnlyItsOwner`, `TestSamplingOfDeclared`; **PG** — `TestFlowSamplingRLSIsolationPG`; **INTEGRATION** — `TestIntegrationDeclaredSamplingOnlyForTheOwner` |
| A record reaching ClickHouse more than 6 h after its minute was rolled is counted | ❌ **not covered** | It is read low from the roll-up until a manual re-roll (tracker 401 residue) |
| Juniper / Nokia / Arista / SONiC ODID and duration fields | ❌ **doc_claimed** | Only the Cisco FNF IPFIX shape is a real capture |

## 30. The page tier — exactly four conditions, fourteen rules (2026-11-19)

| Invariant | Status | Proof |
|---|---|---|
| Every page rule is in `rules-scale-slo.yaml` (vmalert-only, so it fires with the api down), maps to one of the four conditions, and the count matches the code comment | ✅ | **BUILD** — `TestPageTierRuleCountMatchesTheComment` (`pageRuleCount = 14`), `TestEngineRulesFileCarriesNoPageTier`, `TestPageRuleNamesAreTheFourApprovedConditions` (`internal/alertwebhook/pagetier_test.go`) |
| Condition 2 has a third vantage — the devices themselves: inventoried devices a collector reached in the last 7 days send nothing on any lane (`MonitoredSourcesSilent`, #271) | ✅ | **BUILD** — `rules-tests/monitored-sources-silent.test.yaml` (promtool); **DEPLOY GATE** — `deploy-qualify.sh` Q11 (required); **RUNTIME** — fired correctly for the 2026-11-14 lab-gateway outage |
| Condition 3 covers BOTH stores: ClickHouse rejecting batches (`ClickHouseWritesRejected`) and OpenSearch refusing writes — the flood-stage read-only block or documents a Vector sink discarded as rejected (`OpenSearchWritesRefused`). Before 2026-11-19 no OpenSearch rule carried `tier: page`, so a flood-stage block only reached the warning digest | ✅ | **BUILD** — `rules-tests/opensearch-writes-refused.test.yaml` (fires on the flood shape and on confirmed rejections; silent on OpenSearch's own ISM 409 trickle and on a 6%-free disk with healthy writes), `correlation-consumer-liveness.test.yaml` §11 (ClickHouse) |

## 31. SD-WAN control-session rung — BUILT, not proven on the rig (tracker 397, 2026-11-21)

Engine 3.6.0, stage [4]. The api exports the controller's own edge↔controller control
sessions as `proto: "sdwan_control"` topology_links rows; the engine grounds a pair on one
at rank 3 only when one side is a control-connection loss naming the other end's session
key. Without the rows the fan-in is silent past `CORR_TOKEN_HUB_CAP` edges.

- Rows never enter the device-adjacency `pairs`, so no other kind grounds on them: a
  controller's own alarms and an edge's unrelated link flap stay apart. BUILD
  (`test_control_session_grounding_397.py`, weld guard).
- Without rows: 64 warn control-loss nodes form one object, 65 form none (the hub cap).
  BUILD — this pins the row-397 measurement, which was prose until now.
- With rows and a node on the controller: one authoritative object holding every edge at
  65, 500 and 2000 edges, candidates linear in the edges. BUILD.
- With rows and NO node on the controller: still nothing. Rank 3 is pair-shaped, so the
  edges do not ground to each other through a shared neighbour. Stated limit.
- Evidence with no session row is byte-identical bar `engine`; the rows an object grounded
  on are embedded (`grounding_context.session_adjacency`) and replay. BUILD.
- Rows are per tenant; a tenant's adjacency reads its own rows ∪ global only. BUILD.

**NOT proven on the rig.** The lab holds no control-connection loss (`corr_signals`, 8
days). The proof is the owner's vSmart-shutdown drill (as on 2026-11-10), recording:
1. the `sdwan_control` rows in `topology_links.json` (expected 19 on the lab: 8 edges ×
   {vManage, vSmart} plus 3 controller pairs) and that their ends equal
   `controller_state_current.device_id`;
2. one object topped by `sdwan-controller-unreachable` holding all 8 edges;
3. `corr_edges` rows at rank 3 (`ctl:`) from each edge to the controller-side node;
4. no "no authoritative edge" cap reason on that object;
5. the controller-side node's kind and its event-time gap to the first edge loss (the
   star forms only if it lands inside the temporal window);
6. the rows surviving an outage longer than 30 minutes (whether vManage keeps listing a
   down session decides the export window).
Past the cap on real telemetry needs the drill with `CORR_TOKEN_HUB_CAP=4` (owner call).

**Single-edge drill, 2026-11-25 23:23:32Z (tracker 399; NOT the vSmart-shutdown drill,
which stays owed).** `clear sdwan control connections` on cEDGE-80 (10.255.255.80); its
sessions were back in ~10 s. PROVEN on the rig:
- **The real event shape (recorded, `nms/testdata/vmanage_20.6/events_control_connection.json`).**
  vManage 20.6.1 reports the transition FROM THE CONTROLLER that lost the session —
  `system_ip` = vSmart 10.255.255.2 / vManage 10.255.255.1, `personality=vsmart|vmanage`,
  `peer-type=vedge` (vManage's word for a cEdge too), `peer-system-ip=10.255.255.80`,
  `new-state=down|up`, plus `public-ip`, `src-color`, `remote-color`, `uptime`. The edge sent
  no control-connection event of its own (and no syslog or trap: its syslog does not point
  at Correlix). The connector parses it into `controller_control_connection_loss` / `_clear`
  bound to the controller with the edge as `peer_id` (`TestControlConnectionEventNamesTheLostController`
  now runs on the recorded rows).
- Item 1: 19 `sdwan_control` rows in `topology_links.json`, as expected.
- Item 3: rank-3 `ctl:` edges exist (`ctl:10.255.255.1--cedge-80-…`, `ctl:10.255.255.2--cedge-80-…`)
  from each controller-side loss node to cEDGE-80's nodes (object 6377593c, version 94).
- Item 4: no "no authoritative edge" cap reason on that object.
- Item 5: the loss nodes ARE on the controllers (that is the recorded shape), at the event's
  own time (23:23:38–39).
- **Found, attribution INVERTED (proposal in tracker 397, owner decision).** `signals.controller_peer`
  reads every lane as "the reporting entity is the edge, the peer is the controller", which
  is true for the syslog / trap rows and false for the recorded vManage shape. So
  `controller_fan_in` counted vSmart and vManage as two "edges" that lost "controller
  10.255.255.80 (vedge)" and attested the fan-in: the object headlined
  `sdwan-controller-unreachable` ("Possibly an SD-WAN controller outage: several edges lost
  their control connection to the same controller at once"), note `controller fan-in: 2
  edges lost their control connection to controller 10.255.255.80 (vedge)`, and the
  fan-in discriminator pushed the right reading, edge-local `sdwan-control-connection-loss`,
  to 0.2. With the orientation right, cEDGE-80 lost controllers of two peer types — the
  transport look-alike — so no fan-in, and the edge-local reading leads.
- **FIXED at stage [1] (owner decision 2026-11-28; Go connector only, no engine change,
  ENGINE_SEMVER unchanged).** `nms/control_session.go`: a control / OMP session whose
  reporter's peer is an edge role (`vedge|cedge|edge`) is emitted ON the edge
  (`peer-system-ip`, which must be an address) with the reporting controller as `peer_id`,
  its `personality` as `peer_type`, and `reported_by` / `session_direction=edge_lost_controller`
  hints — on the `/dataservice/event` lane (`vmanage_events.go`) and on the polled
  `control/connections` state lane (`Pipeline.Route` → `StateChange.Session` →
  `SDWANStateChangeEvents`, which also drops the controller's site). After the inventory
  join both lanes carry the controller's system-ip in `correlation_hints.controller_peer_id`,
  as `signals.controller_peer` reads it. Edge-reported and controller↔controller sessions
  keep their shape. PROVEN on the recorded rows: the drill, through the production
  transform + runtime (golden `nms/testdata/source_parity/vmanage_20.6.control_connection_drill.controller_events.json`,
  `TestControlConnectionDrillGolden`) and the engine (`test_control_session_direction_397.py`),
  is one object on cEDGE-80 headlined `sdwan-control-connection-loss` (1.0, suspected) with
  no controller-unreachable headline; the pre-fix shape still reproduces the drill's
  misattribution (regression witness); five edges each losing the same vSmart still
  headline `sdwan-controller-unreachable`. Consequence for item 5: a single edge's loss now
  forms its nodes on the EDGE, so the drill's controller-side `ctl:` star no longer arises
  from this shape; in a controller outage the star needs a node on the controller (its
  unreachable alarm or a controller↔controller loss), which items 2 and 6 still have to
  show on the rig.

## 32. SD-WAN tunnel identity across lanes — BUILT, not proven on the rig (tracker 430, 2026-11-21)

Stage [1], `canon.py` `tunnel` axis, under `CORR_IDENTITY_CANON` (default OFF, so dormant
on the lab until P6-H). No engine.py, scoring, verdict or trap-rule change; ENGINE_SEMVER
and `rules_hash` unchanged.

- Without it a trap BFD node (bare TLOC pair) grounds to NOTHING: not to the controller's
  `<pair>@<ci>` node, not to either endpoint device, with or without T4c rows (its only
  token is the bare pair; `adjacency_key()` keys only `@` ids). BUILD, pinned
  (`test_tunnel_scope_430.py`). The lab agreed: no `corr_edges` row touched a trap tunnel node.
- With it, every one of the lab's 44 recorded (pair, sender) trap pairs (34 tunnels) takes
  the one recorded instance; both ends of a tunnel land on one id; trap + controller report
  are ONE node, grounded at rank 3 to both endpoints. BUILD, on recorded rows.
- Abstains, never guesses: no row naming the sender (`abstain_unknown`), two instances
  naming it (`abstain_ambiguous`), an ambiguous sender, a scoped/opaque/unschemed id, an id
  past the cap. Two disjoint fabrics reusing a pair in one tenant each take their own
  instance. BUILD.
- §3a: a scope is the tenant's own topology_links bucket (never ∪ global; global reads only
  global); a scope for another tenant is refused (`abstain_conflict`); the cache is bounded
  by the file's tenants. BUILD.
- OFF byte-identical (no scope built); ON the window carries the scoped id, `corr_signals`
  the raw one, `corr_identity_canon_total{lane="trap",axis="tunnel",...}` counts it, and an
  object replays from its embedded adjacency. BUILD.
- Verdicts can move: a trap is a measurement-plane witness, so a trap on a tunnel plus an
  endpoint's alarm is now held by an authoritative edge (no "no authoritative edge" cap).
  The merged trap + controller node alone is not confirmed (D1). BUILD, asserted as a
  reviewed shift.

Residuals, stated: the T4c rows are exported for 24 h (`ctloverlay.LinkWindow`, #327), so
only a controller outage longer than a day leaves traps bare again; total system-ip reuse across
two fabrics exports no rows, so those traps still share one bare node.

**NOT proven on the rig.** Needs `CORR_IDENTITY_CANON` on (P6-H) and a real BFD flap,
recording: trap nodes keyed `<pair>@<ci>` in `corr_edges`; rank-3 `adj:` edges from each to
its endpoints; the bridging volume (trap flaps are far more frequent than polled diffs —
34 flaps in 4 minutes on 2026-11-18), measured before default-ON.

## Syslog framing — BUILT, not proven on the rig (tracker 387 PR 10, 2026-11-09)

**Every vendor's frame reaches the engine with its real PRI, hostname, app and clean message.**
BUILD: raw frames through the real syslog-ng config and the shipped Vector transforms
(`tests/test_syslog_edge_framing.py`), and stage [1] without docker
(`src/correlation/test_syslog_framing_387.py`). Only Cisco SD-WAN has been seen on the wire;
every other shape is `doc_claimed`.

- One malformed or non-UTF-8 frame cannot stall the lane; each is stored and counted
  (`netops_ingest_syslog_bad_frames{reason}`). BUILD.
- A sender's structured data cannot land on an event field. BUILD.
- The ratified V1 storm mixes classify byte-identically. BUILD, by digest. **NOT measured at
  scale:** `scripts/scale-miniladder.py` injects to Kafka, so no rig leg has ever exercised
  syslog-ng or the aggregator's syslog lane. An edge parity leg needs a raw-frame injector.

## 33. Device-lane recoveries are clears — BUILT, not proven on the rig (tracker 380, 2026-11-22)

| Claim | Status | Evidence |
|---|---|---|
| A link/adjacency `up` from a device lane (syslog, vendor pack, trap) never becomes a node, evidence or a witness | **BUILD** | 32 rows declare `emit.clear_when`; `test_recovery_clears_380.py` (ratchet: every row that can say up declares it; no recorded corpus output is a fault kind with state up) |
| The clear is the same observation as the up line it replaces | **BUILD** | same entity, tokens, native_id, attrs → same signal_id (`test_the_clear_keeps_the_up_lines_native_id_and_signal_id`); the corpus re-record changed only `kind` and `severity` on 117 outputs |
| A flap is still read from its downs | **BUILD** | `test_a_flap_is_still_read_from_its_downs`; no template counts transitions |
| `up` is a positional claim | **BUILD** | `test_positional_state_380.py`: OSPF/routing/link/VTEP read the TO state (`from FULL to EXSTART` = down) |
| The aggregation plane forwards the same set | **BUILD** | `aggregation.RECOVERY_CLEAR_BASE` folds the six clears onto their base kind for K1 (`p3.k3.v2`), mirrored by `scripts/enterprise_outage_chain.py`; `test_aggregation_p3.py` green |
| A clear about another entity never recovers an incident (tracker 443) | **BUILD** | The archive slice keeps every loose clear in the object's time bounds tenant-wide, so the RCA report's recovery stage and the ticket emitter gate now read only recoveries on one of the incident's own anomalous entities (type + id; `rca.RecoveryEvidenceForIncident`). `rca_recovery_scope_test.go`: another port's / peer's / cEdge's clear (IOS-XE, Junos, SR OS, EOS, SONiC, BGP, vManage) neither recovers the incident nor moves its recovery time nor blocks emission; the incident's own clear still does. Read side only: the engine and the archive slice are unchanged |
| Recovery-only objects stop opening on the rig | **NOT PROVEN** | needs the INVARIANTS §10 gate re-run (`scale-miniladder.py` t-storm-2.5k: its recovery and contradiction lines move node counts; EXPECTATION_REV C-2026-11-22-380, wire digest unchanged) and a lab week showing no object headed by a recovery |

ENGINE_SEMVER unchanged (3.6.0): stage [1] only, no template, gate or constant moved.

## 34. Controller-only devices in the device registry — BUILT, not proven on the rig (tracker 371, 2026-11-22)

A device an integration reports and no collector of ours polls had no `device_tenant.csv` row of any
kind, so its traps, syslog and flows were registry misses (with sealing on: quarantined, refused by the
engine). `internal/devidentity` now decides its rows; `telemetry_enrichment.go` writes them.

- Every controller-only device gets its `ctl-<system>-<hash>` id row under its owner; the id hashes the
  owner, so it never names another tenant's device. BUILD (`TestEveryOwnerGetsItsIDRowOnly`,
  `TestControllerRowsNeverCrossATenant`).
- Only a PLATFORM-owned controller device also gets its name, management address and interface addresses.
  A tenant-owned one gets nothing derived from an address or a name (owner rule 2026-11-01, tenant =
  channel). BUILD.
- Additive and tiered: an identity any directly collected device presents (written or ambiguous) is never
  claimed, and an identity more than one device holds — two controller devices, or another device's
  interface — names nobody. Every direct row is byte-identical
  (`TestControllerRowsLeaveEveryDirectRowByteIdentical`). BUILD.
- The writer holds the previous file until the controller source has answered once, and while platform
  controller devices exist but the merged interface map is unread; an NMS-only install with SNMP discovery
  off still writes (`TestNMSOnlyInstallWithSNMPDiscoveryOffWritesTheRegistry`). Counted:
  `netops_tenant_registry_controller_rows{tier,outcome}`, `netops_tenant_registry_held_total{reason}`. BUILD.

- R2: a trap from a controller-only device is credential-proven by RECEIVE-ONLY identity targets — one per
  profile its owner may use (`snmpcred.ReceiveOnlyTargets`, owner-strict), consulted only after every direct
  rung, never polled. Their own community only (never `SNMP_COMMUNITY`/`public`/the env default, never
  another owner's), v3 only by an HMAC verified with that device's own candidate, an address any other device
  holds names nobody, and a failed v3 guess keeps the unknown-sender outcome (`collectors/
  snmptrap_receive_only_test.go`, `internal/snmpcred/receive_only_test.go`). BUILD.

**NOT PROVEN:** the lab cannot show it — its eight edges are tenant-owned SNMP devices since the 396
cut-over, so none is controller-only. **NOT COVERED:** tenant-owned controller-only syslog and flows stay
unattributed by design until tracker 372.

## 35. WAN interfaces from the router's own MIBs — BUILT, not proven on the rig (tracker 436 (b)/(c), 2026-11-23)

**A plain router with no SD-WAN controller gets confirmed WAN interfaces from what it states over standard MIBs.**

- IF-MIB ifType (every vendor's agent) rides the interface bridge as a closed kind (`ifbridge.IfTypeKind`): only media that carry nothing but WAN or access circuits (serial/HDLC/PPP, Frame Relay, ATM, T1/E1/T3, SONET, ISDN, the DSL family, DOCSIS, cellular) confirm a port (`wan_media_type`); Ethernet states nothing; tunnel(131)/mplsTunnel(150)/softwareLoopback(24) exclude a port whatever its name. An unknown number states nothing. A controller's kind wins over the agent's; the agent's only fills a gap, and only on an interface the bridge already knows (never invents one).
- BGP4-MIB `bgpPeerLocalAddr` is walked only on a device that listed peers. An eBGP session (remote AS ≠ local AS; a router whose own AS is unknown or AS_TRANS states nothing) to a peer outside the CALLER's inventory, from a non-loopback, non-tunnel port's address, confirms that port (`external_bgp_peer`) on a WAN-candidate device and offers it as possible elsewhere (a partly-onboarded data centre's leaf uplinks are never probed as circuits).
- §3a: sessions are keyed by device; "outside the inventory" reads only the caller's visible devices (`TestWanBGPEvidenceIsTenantScoped`). An unread sessions source is reported and confirms nothing (`TestWanBGPUnreadConfirmsNothingAndStillServes`).
- Tests: `wan/evidence_436_test.go` (five vendor spellings end to end), `internal/ifbridge/iftype_test.go`, `collectors/bgp_sessions_test.go`, `wan_mib_evidence_test.go`. Not yet seen on the rig: the lab estate is SD-WAN; no plain router with serial/PPP/eBGP to an ISP has been polled.

## 36. A traffic-volume change is context, not a fault — BUILT, not proven on the rig (ENGINE_SEMVER 3.7.0, owner decisions 2026-11-24)

**Severity measures harm, not surprise; a cause without its defining evidence is not "suspected".** Lab, 7 days: 1,185 of 4,079 objects headlined `sig.ent.access.local-link-fault` "suspected 0.5" with ZERO `link_state_change` signals — idle-port octet rates (12.8 → 13.9 B/s) scored z ≈ 2,366 → crit, one `if_metric_anomaly` kind carried volume and fault counters alike, and half of a two-clause template cleared CONFIDENCE_FLOOR.

- Stage [2] σ floor: `σ_eff = max(σ, REL·|mean|, ABS[metric])` (`episodes.SIGMA_FLOOR_*`; octets / flow bytes 12,500 B/s, errors / discards / FCS 0.1/s with REL 0.10; CPU 2 pts, memory / temperature 1), frozen at onset; every RCA family is floored or in `SIGMA_FLOOR_EXEMPT` (`test_sigma_floor_37.py`). Kill switch `CORR_SIGMA_FLOOR=0`; ON == OFF wherever the real σ already exceeds the floor.
- Stage [1] kind split (`producers.INTERFACE_METRIC_KINDS`): octets → `if_metric_anomaly` (traffic volume), errors → `if_errors`, discards → `if_discards`, FCS → `if_crc`, oper/admin status → `if_state_anomaly`. `device_if_speed` is collected and counted (`corr_metrics_not_scored_total`), never scored. Volume episodes are capped at warn.
- Stage [5]: a component made only of `if_metric_anomaly` / `flow_volume_anomaly` opens no object, grounded or not (`corr_volume_context_singletons_total`); the evidence stays and folds into a real fault.
- Stage [6]: `local-link-fault`'s `link_state_change` is its anchor (also lastmile-circuit-flap, private-interconnect-bgp-down, ap-down-power); its second plane is a fault/state kind, and volume is an optional **`context`** clause — it raises the rank, never the verdict gate. Multi-required templates need an anchor or a row in the shrinking `ANCHOR_PENDING` ledger (`test_catalog.py`). Confirmability baseline 29 → 33.
- Tests: `test_sigma_floor_37.py`, `test_traffic_judgement_37_anchor.py`, `test_traffic_judgement_37_volume.py` (incl. the golden-wire lab case `traffic_volume_not_a_link_fault_p37.json`), `test_e2e_rca.py`. Not yet seen on the rig: the lab must run 3.7.0 and the local-link-fault share of objects be re-measured.

## 37. A CPU/memory threshold alarm must stand before it is evidence; busy-poll CPU is context — BUILT, not proven on the rig (tracker 489, ENGINE_SEMVER 3.8.0, owner decisions 2026-11-24)

**A threshold crossing that clears seconds later is not a fault, and a platform pinned at 100 % CPU by design is not sick.** Lab, 7 days: the four vEdges' CPU threshold traps and their syslog twins — 40,729 raises, 10,697 crit — flapped across the line every ~66 s; 92 % of crit raises cleared within 120 s (median 4 s) and each opened or padded an object (~148 single-node undetermined a week).

- Stage [1] dwell (`resource_dwell.ResourceDwell`, `main.buffer_signal` + `main.release_resource_dwell`): a trap/syslog `device_resource_anomaly` with `attrs.resource` ∈ {cpu, memory} is buffered only after 300 s (`CORR_RESOURCE_DWELL_S`) without a clear for its (tenant, tenant-canonical device, resource); a clear inside it suppresses the group (`corr_resource_flap_suppressed_total`); the raw rows are always in `corr_signals` (written before the window). Trap + syslog twins key through the tenant's resolver and release as one signal. Bounded (overflow releases early, never drops), not persisted across a restart, `CORR_RESOURCE_DWELL_S=0` = 3.7.0 byte for byte. Measured offline over the lab week (clock = event time): 40,729 raises → 13 reach the window (crit 10,697 → 4).
- Stage [1]/[5] busy-poll: a CPU signal from a `catalog.BUSY_POLL_PLATFORMS` model (registry model, exported in `entity_resolver.json` `devices[].model`; today `vedge-cloud`) becomes `device_cpu_context` at warn; a component of context kinds alone opens no object (`corr_cpu_context_singletons_total`); no template reads the kind, so beside a real fault it is context, never the headline.
- Stage [5], ENGINE_SEMVER 3.23.0 (owner 2026-12-31): the polled CPU rise of ONE device (`device_resource_anomaly` from the metric lane, value above the usual one) opens no object by itself either; same rule and counter. Memory, the device's own alarm that stood, and a rise on several related devices open as before. BUILT, not on the lab.
- Tests: `test_resource_dwell_489.py` (flap → suppressed; sustained → one release at expiry; trap + syslog twin → one; standing / clear; memory; tenants apart; kill switch; bound; lab-shaped week; busy-poll recast; context-only → no object; a real fault folds it in; ordinary box still opens; no template reads it; resolver model per tenant; `buffer_signal` wiring), `entity_resolver_enrichment_test.go` (`TestEntityResolverExportCarriesTheModel`). Not yet seen on the rig: the lab must run 3.8.0 and the CPU-triggered object count be re-measured.

## 38. The Teams Adaptive Card — VERIFIED BY SIMULATION, not yet seen in a live Teams tenant (tracker 455, 2026-11-24)

**Every Teams card Correlix posts is a valid Adaptive Card 1.4 inside the message envelope both kinds of Teams webhook accept.** Owner decision 2026-11-24: row 455 closes on simulation; no real Workflows URL or classic Incoming Webhook has received a Correlix card yet.

- Schema: Microsoft's official `schemas/1.4.0/adaptive-card.json` (microsoft/AdaptiveCards @ `93695cf2`, MIT, vendored unmodified with its sha256 in `internal/adaptivecard/testdata/README.md`), checked by `internal/adaptivecard`, a draft-06 interpreter for exactly the keywords that schema uses; an unknown keyword is an error, never a pass. Cross-checked once against Python `jsonschema` Draft6Validator on the same cards (same verdicts). The only property beyond the core schema is the Teams-documented root `msteams: {"width":"Full"}`, allowed at the root only (`TeamsHostExtensions`).
- Every sender is covered: platform + tenant alert cards and every severity accent (`notify/teams_card_schema_test.go`), the RCA lifecycle cards opened / updated / work note / resolved captured from the wire (`internal/ticketing/adapter_teams_schema_test.go`), and the platform admin's test card (`notify_teams_testcard_schema_test.go`).
- Envelope and delivery are simulated against stand-ins for both webhook kinds: Workflows (202, empty body, the signed `sig` query passed through unchanged) and classic Incoming Webhook (200 "1"); POST, `Content-Type: application/json`, the attachment content re-validated by the receiver. Refusals (429 with Retry-After, 400, 404, 410, 413, 503) come back as statuses, the alert channel reports them as failures, and no error carries the webhook URL.
- Size: the worst-case card (every field at or past its bound) is 17.8 KB against the ~28 KB Teams limit (`TestTheWorstCaseTeamsPostFitsUnderTheTeamsSizeLimit`).
- Rendered with Microsoft's official `adaptivecards` 3.0.4 renderer under light and dark host configs: no parse events, no validation issues, every element shown. Not yet seen: a live Teams client rendering a real post.


## 39. Controller-relayed thresholds dwell on event time; a vantage's hub hop no longer welds; lagging evidence is not storm backlog — BUILT, not proven on the rig (ENGINE_SEMVER 3.9.0, owner decisions 2026-11-25, items 7–10)

**A threshold the controller relays is held exactly like the device's own, but on the controller's clock; a hop every path crosses says nothing specific about any of them; evidence that is old on arrival is not engine backlog.**

- Stage [1] (`nms/vmanage_kinds.go`, `nms/vmanage_events.go`, `nms/vmanage.go`, `controller_events.py`, `resource_dwell.py` §3): vManage `cpu-usage` / `memory-usage` events and `CPU_Usage` / `Memory_Usage` alarms arrive as `device_resource_anomaly`, the event's "back to normal" as `_clear` (a threshold alarm is always a raise: vManage clears it by raising the next one, and since tracker 524 the alarm's `active` flag is not read), with `correlation_hints.resource` and (events) `node_role` from `device_type` (vmanage/vsmart/vbond → controller, vedge/cedge → edge), lifted into attrs from closed vocabularies. `Source.CONTROLLER` joins the dwell on EVENT time: a clear in [first raise, first raise + 300 s] suppresses the group in either delivery order; release once the integration's own event-time watermark passes first raise + 300 s + `CORR_RESOURCE_DWELL_POLL_MARGIN_S` (120 s = the vManage cursor overlap), or a clear past the dwell proves it stood, or the lane is silent 600 s past that (fail-open, counted). The release is stamped at the newest time the lane proves it still stood (never before first raise + 300 s; stored signal_id kept; onset in `attrs.dwell_onset`), because a polled lane proves 300 s only ~700 s after the raise, beyond the 516.5 s horizon. Kill switch `CORR_RESOURCE_DWELL_POLLED=0`. Counted `corr_resource_dwell_polled_total{outcome}`.
  Measured offline over the lab week (arrival = `corr_signals.ingest_ts`, 48,209 relayed cpu/memory events): with no dwell 25,046 raises reach the window (12,691 ≥ high); an arrival-clock dwell lets 170 through (101 ≥ high); the event-time dwell 20 (11 ≥ high): vBond 5 (2 ≥ high), 10.255.255.1 one warn, the rest vEdges, whose CPU the busy-poll rule then makes context. Before, these events sat in 1,164 objects as `controller_alarm`. Residual: a release whose lane itself runs more than ~400 s late can land behind the horizon (3 of the 20 in the offline replay; raw controller rows that late: 1.9 %).
- Stage [3] (`main.backlog_age_s`) — **SHIPS DORMANT** (`CORR_STORM_BACKLOG_EXCLUDE_LAGGING` defaults OFF = the 3.8.0 arm; owner 2026-11-25: rerun the storm benchmark first; tracker 492 = rerun, then flip the default ON). When on, the backlog-age arm ignores pending signals on a polled path (`via_controller`, `via_cloud_api`) or stamped at an episode onset (`attrs.phase=onset`); counted `corr_storm_backlog_lagging_ignored_total`; `CORR_STORM_BACKLOG_EXCLUDE_LAGGING=1` turns it on. Lab, last 24 h: storm declared 21 % of the time with the window at most 167 of 50,000 signals, i.e. by the backlog arm alone.
  **t-storm-2.5k was NOT re-run.** It needs this branch deployed on the lab, ≥ 10 GiB free and a quiet host (§10); the host was at 83 % of 77 GB with the lab live. Proven instead: the rig is syslog-only (`scripts/scale-miniladder.py` produces to `netops.syslog`) and no syslog signal is polled or onset-stamped, so the arm's input equals the 3.8.0 value for every rig signal (`test_a_syslog_only_backlog_is_measured_exactly_as_before`). The rig run is owed before this row is PROVEN.
- Stage [4] (`path_graph.CORR_PATH_HOP_HUB_CAP` = 3, 0 = off): a responding transit hop on one vantage's paths to more than 3 distinct destinations is a hub; a membership at a hub hop grounds a pair through that observation only when one node declares the path (its signal is about it, §6 rule 5). Counted `corr_path_hop_hub_skipped_total`. Lab path graph: vEdge-20 fan-out 7, every other resolved transit hop 0. The lab-shaped window (vEdge-20 CPU + three edges' faults) goes from one object of 4 nodes to 4 objects.
- Stage [6]: `sig.ent.wan-edge.sdwan-controller-resource-sustained`, anchored on `device_resource_anomaly` with `node_role=controller` (`CLAUSE_ATTR_KEYS` += `node_role`); management-plane evidence, so suspected at most. A device's own trap/syslog states no role yet, so only connector-stated roles read it.
- Tests: `test_engine_39.py` (hint lift; split flap, clear-first, lab-shaped poll → nothing; 976 s vBond → one release → one object topped by the template; stood; stall; lanes/tenants apart; kill switches; bound; `buffer_signal` wiring; storm arm + kill switch + syslog equivalence; hub detection, destination counting, the weld cut, declared path kept, end-to-end split, cap-off byte-identical, per-tenant), `nms/vmanage_resource_test.go`, `vmanage_kinds_test.go`, the E7 source-parity goldens (`node_role` hint added). FIXTURE_GOLDEN re-frozen (only `engine` and `catalog_version` moved, proven by recomputation).

## 40. A trap that makes no RCA signal is not a dropped trap — PROVEN on the lab (2026-11-29)

**`CorrEventsDroppedRising` ("events are being rejected") reads `*_dropped`; only a rejection may feed it.**

- Measured on the lab before the change: `corr_ingest_events{counter="traps_dropped"}` was ~75% of `traps_received` in every 30-minute window checked (366/480 on 2026-11-27 12:00, 368/448 on 11-28 05:00, 358/552 on 11-29 04:20), and `corr_trap_bgp_not_session_failure_total` rose by 366, 368 and 354 over the same windows. All 368 trap documents of the 11-27 window are cEDGE-81's never-established neighbour 192.168.200.34 (six MIB families per idle↔active retry, `transition_class=never_established`), which stage [1] withholds on purpose (tracker 387). The tenant-refused path (`deadletter:trap` in `corr-deadletter.ndjson`) was ~1 a day since 2026-11-23. The alert was the one the 2026-07-21 audit (F-44) called "always firing, 51% by design".
- Stage [1] intake accounting only (`main.handle_snmptrap`): `traps_dropped` = tenant refused (quarantined) or dead-lettered; `traps_withheld` = the BGP not-a-session-failure rule (`producers.bgp_not_session_failure_total()` read before and after the synchronous `trap_control_signal` call); `traps_unclassified` = no row; `traps_unattributed` = no inventory device. No signal, hash, template or constant moved; ENGINE_SEMVER does not move.
- Tests: `test_trap_classify.py::test_counter_split_each_no_signal_outcome_has_its_own_series` (each outcome its own series, none matches `.*_dropped`), the NAT-collapsed refusal still dropped, `test_trap_semantics_387.py` (the lab flap: withheld 6, dropped 0, both in the exposition), `test_trap_cbgp_376.py` (a pre-387 recording: unclassified 6, dropped 0), promtool `false-positive-guards.test.yaml` (a withheld/unclassified/unattributed flood is silent; a real drop fires).
- 2026-12-14: the rule also leaves out `series_cross_source_dropped` (the second source's copy of a filled series bucket, `episodes.py`), which alone kept it firing on the lab: 3,112 in 15 minutes with every other `*_dropped` at 0. Rule only; the engine is unchanged. Same promtool file: duplicates alone are silent, and a real drop beside them fires for its own counter only.

## 41. A BGP neighbour that never came up is not a session failure, on the metric and trap lanes and in the alert rules — BUILT, not proven on the rig (tracker 495, 2026-11-29)

**Only an ESTABLISHED session going down is a BGP session failure (owner rule, tracker 387) — now on the metric lane and in vmalert too.** The trap and controller lanes already withheld a never-established "down". Lab, measured 2026-11-29 from VictoriaMetrics: `max_over_time(device_bgp_peer_state[30d])` = 3 (active) for cEdge-81 → 192.168.200.34 and 1 (idle) for cEdge-80 → 10.100.100.100, since each series was first seen (2026-11-21); neither has ever been established. Yet cEdge-81's FSM-state series opened `bgp_state_anomaly` episodes (407 in 7 days; 62 objects, 34 topped by `bgp-peer-flap`), and `BGPSessionDown` paged both as critical.

- Stage [1], metric lane (`bgp_session_admission.BgpSessionAdmission`, `main.handle_metric` after the tenant check and canonicalisation, before the counter-rate stage and the episode detector): a BGP peer's samples (state and counters) are scored only once its `device_bgp_peer_state` has shown established (6) in this process; with state evidence and no established, not scored and counted (`corr_metric_bgp_not_established_total`, /healthz `ingest.metrics_bgp_not_established`). No state evidence for the peer = scored as before (fail-open). Keyed (tenant, peer entity), bounded LRU (`CORR_BGP_SESSION_MEMORY_MAX`, 65,536). The state is the BGP4-MIB numeric for every vendor (SNMP bgpPeerState / cbgpPeer2State; gNMI session-state mapped to 6 = established in `gnmic.yaml`). No template, gate or engine-hash input moved: ENGINE_SEMVER does not move.
- Alert rules (`src/config/rules.yaml` noc-routing): `BGPSessionDown` (critical) = not established now AND established at some point in the last 7 days; `BGPPeerNotEstablished` (warning, 15 m) = not established at any point in the last 7 days — nothing goes silent, a session down longer than 7 days steps down to the warning. `BGPAllPeersDown` = every peer that was established in the last 7 days is down now; its old expression (`count by (device) (state == 6) == 0`) could never fire.
- Tests: `test_bgp_never_established_metric_495.py` (never-established → not scored, counters too; up-then-down → scored; late establishment; fail-open without state; tenants apart; bound; end-to-end through `handle_metric`; `/metrics`), promtool `rules-tests/bgp-never-established.test.yaml` (the lab neighbour → warning, no page; 15 m wait; up-then-down → critical, no warning; healthy → nothing; all-peers-down fires, one peer up does not) and `sdwan-omp.test.yaml` case 3.
- Trap lane (tracker 495 remainder, 2026-11-29): one rule for every lane. A BGP down whose transition the trap cannot state (`producers.bgp_transition_class` == "": BGP4-MIB `bgpBackwardTransition`, `cbgpPeer2BackwardTransition` with fsm_to only, no receiver class) is withheld in `main.handle_snmptrap` when the metric lane's memory has state evidence for the peer and never saw it established (`BgpSessionAdmission.never_established`); counted `never_established` + `traps_withheld` + `corr_trap_bgp_withheld_by_peer_state_total`. A trap reporting UP marks the peer established for both lanes; the trap's own fsm_from=6 wins; no evidence → the down stands. Measured on the lab: 86 such downs in 7 days (71 `trap.bgp.adjacency_change`, 15 `trap.bgp.cisco_bgp4` fsm_to=1), same tenant and entity as the state series (`device_bgp_peer_state` sampled 60/h, max 3 over 8 days) → all 86 would be withheld under this build except one in the first state-poll minute after an engine restart. Tests: `test_bgp_never_established_trap_495.py` (both lab shapes withheld, a real established→down still a signal, no evidence → down stands, UP marks established, own evidence wins, tenants apart, exposition). Not yet seen on the rig: the lab must run this build and the peer's `bgp_state_anomaly` count and `BGPSessionDown` alerts go to zero.

## 42. Correlix's own monitoring traffic is never a threat detection — SUPERSEDED: the threat-detection lane was REMOVED (owner decision 2026-12-02, security PR0, ENGINE_SEMVER 3.11.0)

**There is no flow threat detection any more, so the platform's own traffic cannot be scored as one.** Tracker 494 first fixed the symptom (2026-11-29: `internal/seclane` excluded `CX_PLATFORM_ADDRESSES` from the flow read, 41,275 of 41,275 lab flow rows involved a platform address). The 2026-12-02 review then found **494 of the lab's 496 CONFIRMED correlation objects were `sig.ent.security.threat-signal-story`**, mostly fired on that same polling traffic, and the owner removed the lane.

- Removed: `internal/threatlane` (flow scan / beacon / exfil rules and eight device-log rules), the seclane threat lane (syslog and flow readers, detection high-water mark `SECURITY_WATERMARK_FILE`, the window-gap verdict), the `threat` family in the Detection Rules catalog, the vendor profiles' `threat` binding, `GET /api/flows/fanout`, the Threat Detection page and the Saved Views page (`/api/security/views`; the `security_saved_views` table stays, unread). Guard: `TestThreatLaneStaysRemoved`.
- Engine: stage [6] drops `sig.ent.security.threat-signal-story`; stage [7] drops the D1 exception that let a dated `security_signal` anchor (the security plane never anchors); stage [1] retires the `security_signal(_clear)` kinds from the evidence registry (a stray record dead-letters) and withholds from the window any evidence record whose stated verdict is not a fault. Proof: `src/correlation/test_security_pr0.py` — a Pass verdict makes no node; a detection beside unrelated telemetry on the same device confirms nothing.
- The eight device-log rules' configuration acts (logging disabled, new local user, AAA weakened, boot image, GRE tunnel, privilege 15, …) are to reach the engine as change evidence (`device_config_change` rows in the syslog lane's vendor packs), not security findings. NOT BUILT in this change — see the tracker row (only IOS/IOS-XE `%PARSER-5-CFGLOG_LOGGEDCMD` has a citable carrier line; the SR Linux "commit-audit" line the threat rules were validated on was a QA injection).
- Unchanged and still true: the flows views classify platform traffic as `traffic_class=platform_monitoring` (`flownames.PlatformAddrs`).

## 43. A producer-side duplicate does not double a `corr_signals` row — BUILT (tracker 496, 2026-11-29)

- Found: 9 security `signal_id`s with two rows each, all from one threat scan (2026-11-24 20:59:56): its 15 findings were consumed twice 85 ms apart (9, then all 15; `ingest_ts` .164 / .249). The security producer (`internal/secbus`) is at-least-once by contract and retries a WHOLE batch when the bus bridge accepted part of it, so the same deterministic id arrived as a NEW message after the first copy's offset had committed. The batcher's replay guard covers only uncommitted redelivery and is cleared on commit.
- Fix (`main.CHBatcher`, the correlation write path; no engine change): a bounded per-table set of `(tenant, signal_id)` that LANDED (`CORR_BATCH_LANDED_GUARD_MAX`, 50,000, oldest evicted), not cleared on commit; a row whose identity is in it is dropped and counted (`corr_signal_batch{event="rows_landed_deduped"}`). Only rows with a deterministic `signal_id`; content-hash identities are never remembered across commits. Per-process: a duplicate across a correlation restart is not covered.
- Tests: `src/correlation/test_producer_duplicate_496.py` (the measured 9-then-15 shape → 15 rows; the guard at 0 reproduces the 24; another tenant's same id lands; no-id rows are not remembered; bounded eviction; the counter is on /metrics).

## 44. One port is one node across syslog, trap and metric on RECORDED lab evidence — PROVEN on recorded events (tracker 374, 2026-11-29)

**The P6 identity canonicalisation (D2/D4) holds on what the lab actually sent, not only on synthetic vectors; the recording found one parser defect, now fixed.**

- Recorded (`src/correlation/fixtures/source_parity/cedge40_link_20261129.json`): cEDGE-40 reloaded at ~03:47–03:51Z; its IOS-XE syslog lines and IF-MIB linkUp traps for the SAME two port transitions (Tunnel1 up; `SDWAN System Intf IDB` up), plus its rows of the API-exported `entity_resolver.json`. BGP (D1) cannot be recorded on the lab: no session there is ever established (cEDGE-80's peer idle, cEDGE-81's active), so no ADJCHANGE is logged; D1 stays proven on the synthetic E7 vector only.
- Defect found (stage [1], default behaviour, not flag-gated): `syslog.link.state_change` cut a port name at its first space, so cEDGE-40's "Line protocol on Interface SDWAN System Intf IDB" was port `SDWAN` while the same transition's trap names `SDWAN System Intf IDB` (ifDescr) — no canonicaliser could join them. `telemetry-catalog/events.yaml` now takes a multi-word name (≤ 8 words, one space each) up to the IOS ", changed state"; single-word names and lines without that terminator read as before. No engine-hash input moved (the `test_bounded_object_paging` golden is unchanged): ENGINE_SEMVER does not move.
- Flag OFF (default): syslog names the box by its address (`192.168.222.107:<port>`), the trap by inventory id — D2, as declared. Flag ON (`CORR_IDENTITY_CANON`): syslog and trap are one node for both ports (`cedge-40-fdf7b64f:tu1`, `…:sdwansystemintfidb`), and Tunnel1 is one node across syslog, trap AND the metric lane (IF-MIB ifName `Tu1`).
- Still divergent, declared: the metric lane keys the SD-WAN port by IF-MIB ifName `Sdwan-intf`, which shares no spelling with ifDescr and which `entity_resolver.json`'s `ifindex` rows (ifName only) cannot join — it needs ifDescr in the inventory export (tracker 374 (b)).
- Tests: `src/correlation/test_source_parity_recorded_374.py` (fixture provenance; the space-name parse and the unchanged single-word shapes; an OFF/ON ratchet like E7's, where an undeclared OR a healed declared divergence fails; one node per port ON; Tunnel1 one node across three lanes; OFF = the producers' own spelling).

## 45. A polled shutdown is an admin change, not a fault — BUILT, not proven on the rig (tracker 388, ENGINE_SEMVER 3.10.0, 2026-11-29)

**One port's own `shutdown`, seen by the metric lane alone or beside its trap / syslog line and its traffic drop, opens no object; one opening signal without `link_cause=admin` still opens.**

- Stage [1] (`if_admin_cause.InterfaceAdminCause`, `main.handle_metric`): the last polled `ifAdminStatus` per (tenant, interface) stamps `link_cause=admin` on the admin sample at down(2) and on the port's not-up `ifOperStatus` samples while it stands; admin up, testing, unknown or unreadable stamps nothing; tenant-keyed, LRU-bounded, kill switch `CORR_IF_ADMIN_CAUSE=0`, counted `corr_metric_if_admin_cause_total{metric}`. Vendor-neutral: IF-MIB on Cisco / Juniper / Nokia SR OS / Arista / SONiC, OpenConfig `admin-status` via gNMI (Nokia SR Linux) mapped to the same numbers. The SNMP generic profile walks ifAdminStatus before ifOperStatus (`collectors/profiles.go`, `TestGenericProfileWalksAdminStatusBeforeOperStatus`).
- Stage [5] (`engine._admin_change_only` reads `if_state_anomaly` too; `engine._admin_port_change_only`): a grounded component of ONE entity's link-state nodes plus that entity's context-only kinds, every opening signal admin, opens nothing; same counter as 385.
- Tests: `src/correlation/test_if_admin_cause_388.py` — the stamp per vendor port shape; admin up / unknown / unreadable / another tenant / eviction state no cause; a polled shutdown, the same beside its admin trap, and beside the port's traffic drop → no object; oper down with no cause, a fault kind on the port, and a BGP drop on the box → one object; `handle_metric` hands the stamped attrs to the episode detector.
- Replay pin: `FIXTURE_GOLDEN` re-frozen with `engine` the only moved leaf (recomputed with ENGINE_SEMVER patched back to 3.9.0 → the old hash exactly).
- NOT covered: an SR OS / EOS syslog line at opening severity with no cause still opens the component (fail-closed, tracker 388 (b)/(d)); the rig measurement of 385/388 (§10a, §23) is owed.

## 46. A closed root cause closes its tickets' loop once — BUILT, not proven against a live ServiceNow/Jira/PagerDuty (owner O11, 2026-12-01)

**Notify everywhere, auto-resolve only pages: once a root cause has stayed closed through its settle window, each filed ticket gets exactly one close action, and a closed root cause never opens, reopens or updates a ticket.**

| Invariant | Status | Proof |
|---|---|---|
| ServiceNow/Jira get ONE note, Slack/Teams ONE cleared follow-up (Problem ID + evidence link, never an "Opened" alert), PagerDuty ONE resolve; ServiceNow/Jira are never resolved | ✅ | **BUILD** — `TestCloseLifecycleServiceNowNotesOnceAndNeverResolves`, `TestCloseLifecycleEveryDestination`, `TestCloseChatDestinationsPostOneClearedFollowUp` (real Slack/Teams adapters against fake webhooks) |
| Nothing is sent until the object has been `closed` for the settle window (default 15 m = `CORR_QUIESCE_S`), re-read every sweep; an object that is open again gets nothing | ✅ | **BUILD** — `TestDecideCloseAction`, `TestCloseFlapSendsNothing` |
| A merged object is never acted on; the survivor closes on its own | ✅ | **BUILD** — `TestCloseMergedActsOnSurvivorOnly` |
| One close per ticket: idempotency key + the audit ledger; a dead-lettered close is not re-sent; a replayed close is an audited no-op | ✅ | **BUILD** — `TestCloseRetryThenDeadLetterIsNotResent`, `TestClosePermanentRefusalDeadLettersAtOnce`, `TestCloseNoteReplayIsANoop` |
| A person resolving the ticket after the close note never makes Correlix file the cause again (flap suppression 0) | ✅ | **BUILD** — `TestCloseNoteNeverStartsAResolveRecreateCycle`, `TestStaleCreateAndUpdateAfterCloseAreNoops`, `TestClosedObjectNeverCreatesOrUpdates` |
| Each close is stamped with and visible to its link's own tenant only; a foreign-owned object row is refused and counted | ✅ | **BUILD** — `TestCloseIsTenantIsolated`, `TestCloseSweepGuards` |
| The corr_current state read passes only UUIDs and runs at platform scope with the row tenant checked | ✅ | **BUILD** — `TestReadCorrObjectStates` |
| Observed against a real ServiceNow / Jira / PagerDuty / Slack / Teams | ❌ **not run** | Fakes only. Owed: one lab root cause through quiesce → note/resolve. |

## 47. Iris names: one approval rule — BUILT (owner O12, 2026-12-01)

**A typed name, like a learned name and a fact, reaches Iris only after a second administrator approves it.**

| Invariant | Status | Proof |
|---|---|---|
| A typed name waits (`202`); Iris never reads a waiting name; the proposer, an API key and a non-administrator cannot approve; approval re-runs every check and records both people | ✅ | **BUILD** — `TestTypedNameWaitsForASecondAdministrator`, `TestDecliningATypedName`, `entityalias` `TestProposeThenApproveByAnotherPerson`, `TestApproveRechecksAndDecline` |
| A single-administrator workspace keeps the platform owner (acting in the workspace) as the second person; the Global view cannot approve | ✅ | **BUILD** — `TestPlatformOwnerCanBeTheSecondAdministrator` |
| Names approved before the rule stay active | ✅ | **BUILD** — `TestExistingNamesStayActive` |
| A waiting name is invisible to, and unapprovable/undeclinable by, another tenant (as_tenant walk ignored, smuggled tenant refused) | ✅ | **BUILD** — `TestPendingNameIsTenantIsolated`, `entityalias` `TestPendingIsTenantScoped` |
| Without the pending store a typed name is refused, never written straight to the active names | ✅ | **BUILD** — `TestTypedNameWithoutAReviewStoreIsRefused` |
| Storage | ⚠ file/kv collection | Waiting names are a per-tenant `tenantKV` collection (`IRIS_ALIASES_PENDING_FILE`), filtered by tenant in the store like the active names; no PG table, so no RLS leg. |

## 48. Security is self-contained: no security verdict is correlation evidence — BUILT, not deployed (owner decision 2026-12-03, security T2, ENGINE_SEMVER 3.12.0)

**A hardening or compliance control, an advisory exposure or a config-drift finding is something the security module reports, never an input to an RCA.** Before it, a failed control beside an unrelated fault was folded into the network object as an "exposure story" / "hardening-drift story" (background band on the RCA, a Security → Exposure Stories page). Device-stated network lines (`device_config_change` from syslog / trap) are not security verdicts and are unchanged.

| Invariant | Status | Proof |
|---|---|---|
| The engine registers no `security` evidence class; the default `CORR_EVIDENCE_TOPICS` is `netops.bgp` only, so `netops.security` is not consumed | ✅ | **BUILD** — `test_the_security_class_is_not_registered`, `test_netops_security_is_not_in_the_default_subscription`, `test_a_record_on_netops_security_is_not_even_dispatched` (test_security_decouple_312.py) |
| A `security_*` record that reaches the evidence intake anyway (an `.env` that still lists the topic) dead-letters as an unknown kind: never written to `corr_signals`, never in the window, never a node | ✅ | **BUILD** — `test_a_security_record_that_reaches_the_intake_dead_letters` (all six security kinds) |
| No template reads a security kind; the exposure / hardening-drift / threat stories do not exist; the firewall / NAT / WAF / proxy `sig.ent.security.*` network-fault templates stay | ✅ | **BUILD** — `test_no_security_story_template_exists`, `test_no_template_reads_a_security_kind`, `test_the_network_fault_security_templates_stay` |
| The standing-findings singleton rule and its counter are gone (no such node can exist); the security plane stays support-only, fail-closed | ✅ | **BUILD** — `test_the_standing_security_rule_and_its_counter_are_gone`, `test_the_security_plane_stays_support_only`, `test_a_security_signal_built_by_hand_confirms_nothing` |
| The Go producer writes every security record to `netops.security.audit`; nothing writes `netops.security`; the findings store keeps the same documents (the router indexes both topics identically and drops clears, as before) | ✅ | **BUILD** — `TestEveryVerdictGoesOnlyToTheFindingsStoreTopic` (secbus), the seclane episode fixture's retired-topic guard; router config unchanged (`vector-router/vector.yaml` `kafka_security` reads both topics) |
| Finding episodes (appear / change / clear) are kept — they are the trigger for security notifications — and clears are always published (`SECURITY_EMIT_CLEARS` is gone) | ✅ | **BUILD** — `TestAClosedEpisodeIsAlwaysAnnouncedAsAClear` (and a clear never reaches the findings store as a verdict) |
| The exposure-story API (`/api/security/exposure-stories`, `/{id}`) and the posture funnel (Validate was a hard-coded 0; Mobilize counted resolvable seams) are removed | ✅ | **BUILD** — `TestExposureStoriesStayRemoved` (security_lane_removability_test.go), `TestSecurityPostureNeverMixesTenants` asserts no `funnel` key |
| A platform whose dialect resolves but has no bound rule or probe reads "Not checked: no rules for this platform" (Unknown, coverage), never clean (tracker 310) | ✅ | **BUILD** — `TestADialectWithNoBoundRulesIsNotCheckedNeverClean`, `TestABoundDialectNeverGetsTheNotCheckedFinding` (internal/hardening); UI: `isNoRulesForPlatform` tests (`model.test.ts`, `Exposures.test.tsx`). Residue: the posture coverage card still counts such a device as assessed (tracker 508) |
| The controller lane too (tracker 532 b, 2026-12-06): a controller-relayed security record — vManage `system-aaa-login-fail`, a failed login in its audit log, its UTD / IPS / zone-firewall / `aaa_Admin_Password_Change` alarms, or a generic sender's — arrives as `security_login_failure` / `security_alarm` (closed `controller_events.CONTROLLER_SECURITY_KINDS`), is written to `corr_signals` (the event feed keeps it), never enters the window at any severity (its `_clear` neither), and is counted `corr_controller_security_withheld_total{kind}`; each kind's significance row is `correlation_eligible=False`, HIDDEN, rca NONE. Before it they were `controller_alarm` and a failed login at `high` could open an object alone | ✅ | **BUILD** — `test_controller_security_kinds_532.py` (stored + never windowed + counted, per kind and severity; network kinds on the lane unaffected); Go `TestSecurityEventsAndAlarmsNeverReachTheEngineAsFaults`, `TestVManageAuditLog`. Event names lab-observed (significance PR 1 sweep), payloads constructed: no security payload is recorded under `nms/testdata` |
| Rolling upgrade: a pre-3.12.0 engine against the new api reads an empty `netops.security` (nothing produced); a 3.12.0 engine against an old api ignores what the old api still writes there | 🟡 | **PROSE** — follows from the two halves above; not exercised on the lab. The topic and its ACLs are removed in a later release (tracker) |
| Old persisted objects still carrying `context_story: true` on the two removed story ids render as background until they age out of retention (noclabel / RCA document wording kept for one retention window) | 🟡 | **PROSE** — the read-side contract is unchanged (`test_golden_wire_all_lanes` no longer pins it from the wire; Go `rca` tests still pin the rendering) |

## 49. Security observations reach administrators through ONE notifier — BUILT, not observed on the lab (N1, owner policy 2026-12-03)

**A producer reports an observation of a registered type; `internal/secnotify` alone decides severity, delivery, dedup, holds and the cap, and delivers to the observing tenant's own lanes.**

| Invariant | Status | Proof |
|---|---|---|
| Severity and delivery are registry DATA per observation type; critical is always immediate, info never; the five security regressions are critical change types; the owner-dropped generic change types are absent | ✅ | **BUILD** — `TestRegistryContract` |
| One episode per (tenant, observation) open→resolve; repeats send nothing; resolve closes the same message id; a regression fixed inside the gather window never goes out | ✅ | **BUILD** — `TestDedupOneEpisodeOpenToResolve`, `TestResolvedInsideGatherIsDropped` |
| One message per change listing every regression; one per advisory listing devices; the same control on N+ devices in 10 min is one fleet message (late arrivals fold in); a group message closes with its last member | ✅ | **BUILD** — `TestOneMessagePerChange`, `TestOneMessagePerAdvisory`, `TestFleetGrouping` |
| More than 3 re-opens in 24 h is ONE flapping note; a quiet day ends it | ✅ | **BUILD** — `TestFlapping` |
| A change inside a maintenance window is held; at close only what still fails is sent as "left behind after the window"; held one-shot events are dropped | ✅ | **BUILD** — `TestMaintenanceWindowHold` |
| Quiet hours (default OFF) move warnings to the next digest; critical bypasses | ✅ | **BUILD** — `TestQuietHours` |
| Hourly per-tenant cap (critical may spend the reserve); overflow reaches the digest with a count; tenants never share a budget | ✅ | **BUILD** — `TestHourlyCapOverflowToDigest` |
| Daily digest only when something is new; info reaches it only when persistent 3 windows or fleet-wide, once | ✅ | **BUILD** — `TestDigestOnlyWhenNew`, `TestShownOnlyPersistenceAndFleet` |
| No username in stored or outbound text; a device account reads "by a device user — open Correlix for who" | ✅ | **BUILD** — `TestUsernamesNeverInOutboundText`, root `TestSecurityNotifierCrossOrgIsolation` (real `ai.RedactUsernames`) |
| §3a: platform/wildcard/blank tenants refused; tenant A's observation reaches A's lanes only (critical pages, warning chat), never B's or the platform's; own-only list; foreign id → 404 on GET and ack; as_tenant ignored; the ack body never chooses tenant or actor | ✅ | **BUILD** — `TestTenantStampAndRefusals`, `TestSecurityNotifierCrossOrgIsolation` |
| PG state under tenant_iso FORCE RLS (migration 0085): no cross-tenant read, list, prune or planted row; per-tenant digest state; end-to-end on PG; rollback clean | ✅ | **BUILD (pgintegration leg)** — `TestEpisodeStoreUnderForceRLSPG`, `TestNotifierEndToEndPG`, `TestRollbackPG` |
| Producers today: sync verdict transitions → drift from golden (digest); security-lane hardening episodes → by the rule's own severity, clears resolve, a pruned device retires silently | ✅ | **BUILD** — `TestProducers` (mapping); the main.go tap is wiring, not separately tested |
| Delivery routes are DATA (A5): critical → every configured lane (Slack, Teams, PagerDuty, email + SMS contacts); warning → chat + email, never paging or SMS; digest and flapping → chat + email | ✅ | **BUILD** — `TestRoutesAreDataAndTheOwnersPolicy`; root `TestAlertContactsCrossOrgIsolation` through the real router lanes |
| A tenant's email / SMS contacts: owner from the token (body tenant ignored), own-only list, foreign id → 404 on GET/PUT/DELETE/test, operator refused, caps 25/10, validation (addr-spec, E.164); tenant A's critical reaches A's email AND SMS, never B's; a warning reaches email only; the digest email only | ✅ | **BUILD** — `internal/alertcontacts` tests, root `TestAlertContactsCrossOrgIsolation` |
| Contacts under tenant_iso FORCE RLS (migration 0087): no cross-tenant read/update/delete/planted row; the cap holds under concurrent creates; rollback clean | ✅ | **BUILD (pgintegration leg)** — `TestContactsUnderForceRLSPG`, `TestContactCapHoldsUnderConcurrentCreatesPG`, `TestContactsRollbackPG` |
| Contact senders: one job per recipient; provider credentials never in a payload; SMS one segment; per-tenant hourly SMS budget, never retried; a provider 4xx not retried; recipients scrubbed from delivery logs | ✅ | **BUILD** — `notify` `TestTenantEmailSenderUsesThePlatformRelayAndOnlyTheOneRecipient`, `TestTenantSMSViaTwilio…`, `TestTenantSMSViaSNS…`, `TestTenantSMSHourlyBudget…`, `TestTwilioRejectionIsNotRetried`, `TestContactLaneFailureLogNeverCarriesTheRecipient` (fake SMTP / Twilio / SNS) |
| PSIRT producer (A5, owner 2026-12-03 clarified): a critical advisory matching a device's VERSION is a critical alert on every lane; the feature check adds evidence to the same episode without re-paging; feature proven absent → digest only, critical again if it becomes configured; a new device UPDATES the same message id; fixed version resolves; unknown version changes nothing; non-critical → one digest line per advisory | ✅ | **BUILD** — `psirt_test.go`; register hook `TestObserverSeesCommittedChangesOnly` (committed changes only, once) |
| Observed on the lab against a real Slack/Teams/PagerDuty, SMTP relay and SMS provider | ❌ **not run** | Fakes only. Owed: one hardening critical, one drift and one critical advisory through to a lab lane and a lab email/SMS contact (Send test first). |

## 50. Every outbound feature rides ONE egress layer; verification is never off and inspection CAs never reach internal trust — BUILT, not observed on the lab (Outbound network, 2026-12-03)

**`internal/egress` builds the transport for every converted outbound client: the platform admin's proxy (else the installation's) and the trusted TLS-inspection CAs ADDED to the system pool, on top of each caller's own guard. Platform → Configuration → Outbound network sets it; changes apply live.**

| Invariant | Status | Proof |
|---|---|---|
| No code path in the layer disables certificate verification; there is no insecure switch; every profile transport and the SMTP TLS config carry RootCAs and verify | ✅ | **BUILD** — `TestNeverInsecure` (also scans the package sources), notify `TestSMTPTLSUsesOutboundRoots` |
| The inspection CAs are added to the system pool (public CAs keep verifying) and apply LIVE to an existing client; removal takes effect on the next connection | ✅ | **BUILD** — `TestPoolIsSystemPlusInspectionCAsAndReloadsLive`, `TestInstallCAFileAndIntermediateAnchor` |
| Internal service mTLS (tlsconfig over the mesh bundle) does not trust an outbound inspection CA; tlsconfig and internalca never import the layer | ✅ | **BUILD** — `TestInternalMTLSTrustUnchanged` |
| A CA upload accepts CA certificates only: a private key anywhere, a server certificate, an expired / not-yet-valid certificate, non-PEM and >64 KiB are refused | ✅ | **BUILD** — `TestParseCAPEMRefusals`, `TestCAUploadListRemove`; installer `tests/test_install_egress.py` |
| Proxy precedence: the page's mode wins, then EGRESS_*, then the standard variables; no-proxy matching (domain, .domain, IP, CIDR, :port, `*`); loopback, private literals and single-label names always go direct | ✅ | **BUILD** — `TestResolveRouteModes`, `TestEnvFromPrecedence`, `TestAlwaysDirectAndNoProxy`, `TestTransportUsesProxyAndNoProxyLive` |
| The SSRF-guarded profile keeps safehttp's protection: direct private dial refused, private target never handed to the proxy, only the dial TO the configured proxy exempt | ✅ | **BUILD** — `TestGuardedProfileKeepsSSRFGuard` |
| Each converted client actually rides the shared transport (safehttp clients, notify Slack/PagerDuty/ntfy/Teams/Twilio/Jira, ticketing adapters, advisory sync, Iris providers, cloud probes, NMS strict client, BGP fetchers) | ✅ | **BUILD** — root `TestEveryConvertedClientUsesTheSharedTransport` (recording CONNECT proxy) |
| Test connection names the failed step (DNS / TCP / proxy 407·403·unreachable / TLS) and, untrusted, shows the presented chain and detects inspection; Trust this CA takes the cert from a LIVE re-handshake by confirmed fingerprint (leaf refused), audited | ✅ | **BUILD** — `TestProbeUntrustedThenTrustThenSuccess`, `TestProbeThroughProxyAndProxyFailures`, `TestProbeDNSAndTCPFailures`, `TestHTTPTestAndTrustFlow` |
| Free-form test targets are allowlisted (catalogue, advisory sources, SaaS suffixes; https:443 only; no IP literals) — not an SSRF probe | ✅ | **BUILD** — `TestCheckTestURLAllowlist`, root private-target 400 |
| §3a: platform-global; tenant and org admins refused on every route incl. as_tenant; the proxy password is sealed, write-only, never audited by value; audit first (no audit, no change) | ✅ | **BUILD** — root `TestOutboundNetworkIsPlatformAdminOnly`, `TestSettingsPutGetPasswordWriteOnlyAndSealed`, `TestSettingsRefusals` |
| Observed on the lab behind the Versa gateway (trust the root, advisory sources + Iris model test recover) | ❌ **not run** | Owed after deploy: the lab steps in the PR. |

## 51. The SD-WAN control components are matched against vendor advisories — BUILT, not deployed (owner 2026-12-05)

**The Catalyst SD-WAN Manager (vManage), Controller (vSmart) and Validator (vBond) are advisory subjects, each as its own platform, with the version vManage reports. They are not inventory: no licence, poller, SSH or show-command path reaches them.** Before it (lab, 2026-12-05) all three sat in `controller_devices` (`managed=false`, 20.6.1) and the register held no row for any of them; Cisco's "Cisco Catalyst SD-WAN Controller" keyed to an unmapped platform, and no Cisco CSAF tree lists the Validator.

| Invariant | Status | Proof |
|---|---|---|
| Every Cisco spelling of the three components (current CSAF families, Viptela-era names) keys onto `sdwanmanager` / `sdwancontroller` / `sdwanvalidator`; the edges keep `sdwan` / `iosxe` | ✅ | **BUILD** — `TestProductKeyControlComponents` |
| Device side: the role comes from vManage's device-type (a vBond's model is `vedge-cloud`), mapped to the vendor's product name for that role; an edge or an unknown role gets none | ✅ | **BUILD** — `TestControllerNodeProductPerRole` |
| On the real CSAF of CVE-2026-20127 (tree: Manager only) and CVE-2026-20182 (Manager + Controller): 20.6.1 Manager, Controller and Validator are affected by both; the Manager-only web-auth advisory reaches the Manager only; an unlisted release is not affected; no version is unassessed | ✅ | **BUILD** — `TestControllerRolesMatchControllerAdvisories`, `TestControllerAdvisoriesStayOnTheControlPlane` |
| A component the lead sentence names but the tree omits takes a listed sibling's releases — single-CVE advisories only, one-sentence scope, the stored record untouched | ✅ | **BUILD** — `TestImpliedControlComponentsIsNarrow` |
| A record stored under the unmapped key of its product is re-keyed at index time; any other stored key is kept | ✅ | **BUILD** — `TestIndexReKeysStoredPlatforms`, `TestAssessNeverMatchesAcrossVendors` |
| §3a: nodes read per integration under its owner; an owner the caller may not see is never read; own-only list / detail; foreign node id → 404 incl. `as_tenant`; rows under the node's owner | ✅ | **BUILD** — `TestControllerNodesListsOnlyAdmittedOwnersControlPlane`, root `TestAdvisoryControllerNodesAreOwnTenantOnly`, `TestAdvisoryControllerRolesAreAssessed` |
| Observed on the lab: vManage, vSmart and vBond 20.6.1 carry CVE-2026-20127 / -20182 / -20245 (KEV) after deploy | ❌ **not run** | Owed after the api deploy. |

## 52. Every kind the engine can receive has a significance registry row, and the registry decides what opens a case — BUILT, always on in the candidate of 2026-12-27, not soaked (tracker 520; owner decisions 2026-12-05, amended 2026-12-27)

**Policy change, owner 2026-12-27.** Decision 1 of 2026-12-05 said that a degradation below high opens nothing. The 117 stored scenarios showed that it lost a real one (two vantage points, one slow path). Amended: warning-level events open a case when they complete a fault pattern (`engine._pattern_opens`); a routine protocol transition (`KindRow.transition`) opens none alone, even at high. There is no switch: "flag on" in the rows below is every running engine, "flag off" is what replay uses for older cases.

| Invariant | Status | Proof |
|---|---|---|
| Warning-level events open a case only when the leading signature has every required event, is not contradicted and is not a context story, and the impairments it rests on are joined by observed relationships and corroborate each other | ✅ | **CI** — `test_significance_pattern.py` |
| Such a case is under watch; its verdict is the one the same events had before, and no severity moves | ✅ | **CI** — `test_opens_under_watch_and_decides_nothing_else` |
| A gateway takeover, a port that spanning tree blocks, a login beside a CPU rise, debug-only checks and an operator's shutdown open nothing; root guard opens | ✅ | **CI** — `test_stays_an_event`, `test_real_device_messages` |
| Each component is ranked at most once per cohort, and noise is not ranked | ✅ | **CI** — `test_each_component_is_ranked_once` |

**`src/correlation/significance.py` is the design's typed per-kind registry (class, prerequisite, lifecycle, RCA role, the five visibility flags, authority, evidence, mapping confidence, fixture). Stage [5] counts what its opening rule and Problem basis decide beside the live decision (the shadow). Since PR 4b (ENGINE_SEMVER 3.13.0) the rule is `significance.decide`; with `CORR_SIGNIFICANCE` on it is ANDed with the legacy stage [5] gates and the object carries its state (`ObjectSnapshot.significance`, in the blob and material hash present-only). Default OFF.**

| Invariant | Status | Proof |
|---|---|---|
| Every kind any lane can put on the spine resolves to a row (or, for `<kind>_clear`, its base row) — computed from the lanes (coverage.EMITTED_KINDS, producers.RULES + clear_when, CLOUD_KINDS, the controller entity table + Go `genericKinds` / wireless synthesis with clears, A4 checks, onboarding, synthetic, app edge, app identity), never a hand list; a new kind fails CI naming what to add | ✅ | **CI** — `test_significance_registry.py::test_every_receivable_kind_has_a_row` |
| No text heuristic: a kind is read by exact name, a variant only by a closed `CLAUSE_ATTR_KEYS` value through `clause_attr`; an unregistered kind is UNKNOWN and opens only at crit | ✅ | **CI** — `test_variants_key_only_on_closed_clause_attrs`, `test_unmapped_kind_is_unknown_and_opens_only_at_crit`, import-time `RegistryError` |
| Every row declares its fixture (recorded / synthetic path that exists and names the kind, or owed — 8 owed, listed) | ✅ | **CI** — `test_every_row_declares_its_fixture`, `test_owed_fixtures_are_few_and_listed` |
| The registry digest is stable and pinned; it (with `SIGNIFICANCE_RULES_REV`) is in the config hash ONLY with the flag on — flag-off config hash stays `d92aacb66561` | ✅ | **CI** — `test_digest_is_stable_and_pinned`, `test_digest_joins_the_engine_version_only_with_the_flag_on` |
| **Flag OFF is 3.12.0 byte for byte except the semver leaf**: every snapshot of the catalog fixtures (as written + raised to high), the golden-wire fixtures and every adversarial window (the 20 cases plus the D13 window) reproduces, with ENGINE_SEMVER patched to "3.12.0", the id / content hash / material hash / row digest written by the PRE-change engine (`fixtures/significance/offparity_baseline.json`, 284 windows, 294 snapshots; PR 4d's four windows were added by running `significance_offparity.py` on the 3.12.0 tree d40e9ae51, the 280 earlier records byte-identical); the flag-off catalog version is `cat-27e5adfadf2b` (an empty `step_needs` and a false `Catalog.significance` are not hashed); no flag-off blob or row carries a significance key | ✅ | **CI** — `test_significance_adversarial.py::test_flag_off_reproduces_the_pre_change_engine_byte_for_byte`, `test_flag_off_pins_are_the_3_12_0_ones`, `test_flag_off_semver_is_the_only_moved_leaf` |
| **Flag ON never adds**: over the same corpus every flag-on object is a flag-off object, the tier never rises, the top hypothesis is unchanged except the enumerated D13 delta (`10-partial-loss-latency/e`: the congestion template loses a headline it held without utilisation), no flag-on hypothesis satisfied zero required clauses; the only node difference is D14 (`cloud_bgp_session_up` / `cloud_vpn_tunnel_up` skipped). **Scope (PR 5a):** this holds for `run_window` over a FIXED window; at the process level a live A4 check (§1 of src/correlation/CLAUDE.md) adds signals and so can add objects — none is live by default (since 5b the OSPF polled check, since 5c the BGP polled check is promotable, live only when also requested) | ✅ | **CI** — `test_flag_on_objects_are_a_subset_and_never_rise` |
| The design's adversarial fixtures 1–20 hold with the flag on (3 and 19 since PR 4d) (activity-only / low-health / unknown-below-crit components open nothing; hard fault, measured impact ≥ 120 s, sustained A4 kind are Problems; nine hours of per-minute activity open nothing); the cases the code cannot know yet are `xfail(strict)` naming C5 (restart reason), C6 (OSPF 2-Way), C7 (redundancy group), C10 (ungrounded warn loss) | ✅ (flag on, synthetic) | **CI** — `test_significance_adversarial.py` |
| A decision that raises never loses an incident (object opens without a state, counted); a not-opened component is counted (`corr_significance_not_opened_total`, `corr_significance_errors_total`, gauge `corr_significance_enabled`) | ✅ | **CI** — `test_a_decision_that_raises_still_opens_the_object`, `test_not_opened_is_counted_on_cohort_touch` |
| The seven Problem columns exist on `corr_objects` / `corr_current` (both init.sql, converge), and the reconciler and orphan close copy them (orphan close also `attribution`, previously dropped); a pre-PR-4 cold archive restores with them defaulted | ✅ (storage; the engine writes them with the flag on since PR 4c) | **CI** — `chschema/corr_significance_columns_test.go`; ClickHouse leg `corr_significance_integration_test.go` |
| **Stage [6] (PR 4d), flag on:** a hypothesis that satisfied no required clause is never visible — a forced competitor and the structure-gate refusal row included — and with none left the object is undetermined with no hypotheses and no `evidence_missing` (fixture 19); a first step with a `step_needs` clause is emitted only when the evidence satisfies it (fixture 3: the EXSTART/MTU step only beside `ospf_adjacency_not_full`, kind-level per C4); D13: `wan-edge.congestion` is anchored on `if_util_high`. Flag off the catalog and every ranking are 3.12.0's. The kind index and the rank-memo codec stay exact with conditional steps; a config/catalog flag mismatch is counted (`corr_significance_catalog_mismatch_total`), never raised, and the objects still open | ✅ (flag on, synthetic) | **CI** — `test_significance_stage6.py`; `test_significance_adversarial.py::test_03_ospf_stuck_in_exstart`, `::test_19_optional_only_template_match_is_hidden`, `::test_10_d13_loss_and_drops_no_longer_read_as_congestion`; `test_significance_registry.py::test_d13_congestion_template_is_anchored_with_the_flag_on` |
| **Stage [8] writer (PR 4c, flag on)**: every corr_objects and corr_current row — new object, re-version, heartbeat touch, cap close, quiesce close — carries the seven columns; the peak never falls, problem_since / first_fault_at / first_impact_at are minima across versions, `reclass_reason` ∈ evidence_added / evidence_aged / registry_revision; the touch row carries the version's columns (a touch without them would blank them, mutant-tested); a raised decision writes an empty current and keeps the history | ✅ (synthetic, stub ClickHouse) | **CI** — `test_significance_fold.py::test_every_written_row_carries_the_columns_with_the_flag_on`, `test_the_heartbeat_touch_carries_the_columns`, `test_a_touch_without_the_dict_would_blank_the_columns`, `test_peak_never_falls*`, `test_reclass_reason_names_the_latest_change_of_current` |
| **Flag OFF the stage [8] writer changes nothing**: the scripted persist sequence (one and two tenants) gives the PR 4b rows and dedup tokens byte for byte (digest produced on the PR 4b tree); no flag-off row carries a significance key; `_seed_sql` is the PR 4b string | ✅ | **CI** — `test_flag_off_persist_sequence_is_the_pre_change_rows_and_tokens`, `test_flag_off_two_tenant_sequence_is_the_pre_change_one`, `test_flag_off_seed_sql_is_the_pre_change_string` |
| The ownership seed (flag on) reads and validates the columns and the adopted identity continues its peak and minima (`registry_revision` when another engine wrote the row); §3a: two tenants with the same entity ids keep independent peaks, and a seed never registers another tenant's row | ✅ | **CI** — `test_seed_continues_the_fold_with_the_flag_on`, `test_seed_validates_every_column`, `test_two_tenants_with_the_same_entity_keep_independent_peaks`, `test_one_tenants_seed_never_reads_another_tenants_rows` |
| Replay compares `current` and `basis` and replays a flag-on object under the flag-on config when the caller passes none (an explicit config is never overridden) | ✅ | **CI** — `test_a_flag_on_object_replays_clean_under_the_flag_on_config`, `test_replay_names_a_moved_current_or_basis`, `test_an_explicit_config_is_never_overridden` |
| **A4 live switch (PR 5a, D1):** a proactive check emits only when its id is in code `proactive.PROMOTABLE` (empty in 5a; `proactive.ospf.nbr_state_not_full` since 5b; `proactive.bgp.not_established` since 5c) AND in `CORR_PROACTIVE_LIVE` AND `CORR_SIGNIFICANCE` is on, gated in the one place `ProactiveMonitor._event`; an unknown or not-promotable id (or a promotable one with the flag off) is refused, logged at start-up and counted (`corr_proactive_live_refused{reason}`, gauge `corr_proactive_check_live{check_id}`, /healthz `proactive.live_switch`); the live set is not in the config hash and moves no version (flag-off `d92aacb66561` / `cat-27e5adfadf2b` unchanged; the flag-on pins moved once, with 5b's promotion, not with the live set: hash `9a4b4d903a7b` → `86b5c16734b5`, catalog `cat-03be77bbcc79` → `cat-aa39ee71f1b7`, rules rev 3 → 4, digest → `5838a873…`; PR 5b.1 moved only the digest (the OSPF row note) → `6c8cb84b…` and with it the flag-on hash `86b5c16734b5` → `f4f292f2831e`; PR 5c moved rules rev 4 → 5 and the digest (the BGP row) → `7bb10ae2…`, flag-on hash → `f44646e296ba`, NO catalog (no template); ENGINE_SEMVER 3.13.0) | ✅ | **CI** — `test_proactive_promotion_pr5.py::test_a_check_is_live_only_when_all_three_hold`, `test_5a_ships_nothing_promotable_so_every_request_is_refused`, `test_an_unknown_id_is_refused_and_made_printable`, `test_start_up_names_every_refusal`, `test_the_live_set_moves_no_hash_and_no_version` |
| **A4 flag off emits nothing:** with every id requested and every id promotable, a scripted sequence over all eight checks returns nothing and counts exactly the pre-change tree's shadow hits; through the real metric, trap and syslog handlers, two sweeps and an engine cycle against a stub ClickHouse, zero `collection_path="proactive_check"` rows and the same corr_signals / object rows, dedup tokens and findings as a null monitor; flag on with an empty allowlist is the same (engine under the flag-on config); a positive control shows the same drives fire every check when live | ✅ | **CI** — `test_flag_off_every_id_requested_and_promotable_emits_nothing`, `test_flag_off_the_process_writes_what_a_null_monitor_writes`, `test_flag_on_with_an_empty_allowlist_the_process_is_unchanged`, `test_the_process_drive_does_emit_when_every_check_is_live` |
| A live A4 signal is stamped at the fire time (dwell satisfied; a clear at the clear) with the onset in `attrs.dwell_onset`; `native_id` is the onset's, unchanged (D3, C15) | ✅ (synthetic) | **CI** — `test_a_metric_fire_is_stamped_at_the_fire_time_with_its_onset_named`, `test_a_sweep_fire_is_stamped_at_the_sweep`, `test_a_clear_is_stamped_at_the_clear` |
| A never-established BGP peer reaches A4 (fed before the tracker-495 admission) while CUSUM still does not score it; each sample feeds A4 once (C14) | ✅ (synthetic) | **CI** — `test_a_never_established_peer_reaches_a4_while_cusum_still_does_not_score_it`, `test_the_reorder_feeds_a4_once_per_sample` |
| Shadow hits are named (check, phase, tenant, entity, held seconds; log-safe) in a bounded log (64, overflow counted) that main drains and logs after each sweep; two tenants with the same entity keep separate watches and tenant-attributed records (C24, §3a) | ✅ | **CI** — `test_the_shadow_hit_log_is_bounded_and_counts_what_it_drops`, `test_main_logs_every_drained_hit_after_the_sweep`, `test_two_tenants_shadow_hits_stay_tenant_attributed`, `test_proactive_checks_a4.py::test_two_tenants_never_share_a_dwell_timer` |
| **A4 PR 5b, C21 + promotion:** `proactive.ospf.nbr_state_not_full` is the one PROMOTABLE check (D7: the polled lane owns `ospf_adjacency_not_full`; the syslog twin stays shadow); OSPF 2-Way (4) neither opens nor holds a run (`ok_values`) — **PR 5b.1:** unless the collector's `device_ospf_nbr_adjacency_required` for that (tenant, entity) is a fresh (900 s, poll clock) "required" (RFC 2328 §10.4: p2p / p2mp, this router or the neighbour DR / BDR, or (O2) a DROther with no DR elected), then it fires at the dwell; "not required", no role and a stale role keep 2-Way healthy (O1; every PR 5b test runs unedited); a run fired on "required" is latched until Full or an explicit "not required"; EXSTART ignores the role; the role is read in `handle_metric` after the timestamp, tenant and canonicalisation gates (canon on: role key = watch key), never scored, LRU-bounded, values ∉ {1, 2} refused; §3a: tenant A's role never reaches tenant B's same-named neighbour; EXSTART held for the 300 s dwell fires once, stamped at the fire time, device_telemetry / metric / high; the kind (+ `_clear`) is registered in `producers.EMITTED_KINDS`, `confirmability.KIND_MODALITY` (device_telemetry) and `coverage.INTENTIONAL_BLIND` (flag-off catalog: intentional_blind; flag-on: fully_connected); NOT in `layers.py` (a flag-independent table: a layer moves the off-parity window 03/b); the 5a flag-off proofs keep their assertions and literals, their OSPF input moved from 2-Way to EXSTART (the pre-change tree gives the same literals on it) | ✅ (synthetic; the collector's walk of a real device is owed after deploy) | **CI** — `test_proactive_promotion_pr5b.py::test_two_way_never_opens_a_run`, `::test_two_way_never_holds_a_run`, `::test_exstart_held_for_the_dwell_fires_once`, `::test_both_catalogs_classify_the_kind`; `test_proactive_pr5b1.py::test_required_two_way_fires_at_the_dwell`, `::test_not_required_two_way_never_fires`, `::test_no_role_is_pr5b_two_way_healthy`, `::test_the_role_flips_both_ways`, `::test_a_stale_role_is_unknown_and_an_unfired_run_resets`, `::test_a_run_fired_on_required_is_latched_until_full_or_not_required`, `::test_exstart_fires_whatever_the_role`, `::test_role_values_are_validated`, `::test_the_role_memory_is_lru_bounded`, `::test_process_canon_on_the_role_key_is_the_watch_key`, `::test_process_tenant_isolation_through_the_handler`; `collectors/ospf_adjacency_test.go` (every rule row, O2, unnumbered / /24 / /30 / /31 / overlapping joins, mask-walk fallback, missing DR column, hostile index, no extra walk without neighbours, the poller per vendor lane: role identity = state identity, roles before states); `test_proactive_checks_a4.py::test_shadow_kinds_are_not_declared_as_emitted`, `::test_promotion_closes_the_coverage_gap` |
| **A4 D5 restart grace (PR 5b):** a check with `restart_grace_s` (the OSPF polled check since 5b, the BGP polled check since 5c; 600 s) fires only after its dwell AND that long after the last `device_restart` seen for (tenant, tenant-canonical device); `main.buffer_signal` feeds the memory after the ts clamp through the signal's own tenant resolver; **PR 5b.1:** so does a `device_sysuptime` below 600 s (`observe_uptime`: boot = ts − ticks/100, read in `handle_metric` after the timestamp and tenant gates under the same canonical device key, never scored; a refused tenant or stale sample never reaches it; values outside TimeTicks [0, 2^32), bool or non-finite refused and counted; the trap path untouched, latest instant wins, one grace for trap + uptime; O3 agent restart ≤ 600 s and O4 the wrap accepted and pinned), so a lost coldStart or an engine restart no longer drops the grace; per monitor, LRU-bounded (evictions counted), keeps the latest; a sweep fire is held on both clocks; a check without grace ignores restarts; §3a: tenant A's restart never delays tenant B's same-named device | ✅ (synthetic) | **CI** — `test_grace_holds_the_onset_and_releases_it`, `test_grace_after_the_run_began_still_holds`, `test_grace_also_holds_a_sweep_fire_on_both_clocks`, `test_restart_memory_keeps_the_latest_and_is_bounded`, `test_buffer_signal_feeds_the_restart_memory_through_the_tenant_resolver`, `test_process_grace_after_a_restart_then_release`, `test_a_restart_for_tenant_a_never_delays_tenant_b`; `test_proactive_pr5b1.py::test_uptime_120s_holds_exstart_until_boot_plus_600_then_fires_once`, `::test_a_fresh_monitor_learns_the_reload_from_uptime_alone`, `::test_uptime_at_or_above_the_grace_notes_nothing`, `::test_a_trap_and_an_uptime_are_one_grace`, `::test_tick_conversion_and_every_reject`, `::test_the_timeticks_wrap_reads_as_a_reload_pinned`, `::test_process_context_samples_write_nothing_and_score_nothing`, `::test_process_refused_tenant_and_stale_samples_never_reach_the_monitor`, `::test_tenant_a_uptime_and_role_never_affect_tenant_b` (the reload-with-traps-off test on a lab cEdge is owed after deploy) |
| **A4 D4 standing re-assert (PR 5b):** on the polled lane a fired, still-bad watch emits `standing` every 300 s, each on a fresh bad sample ≥ 300 s after the previous emission, and stops at the clear; the sweep and the adjacency lane never re-assert; a shadow repeat is neither emitted nor counted; each repeat is a distinct, redelivery-idempotent signal; a repeat moves no `material_hash` leaf, and through `engine_cycle` (quiescence at zero) a 26-minute EXSTART is ONE object written once and never closed, where the 5a one-shot closes it while it holds (C16); §3a: two tenants with one entity get independent series, one object each and independent peaks | ✅ (synthetic, stub ClickHouse) | **CI** — `test_reassert_cadence_each_on_a_fresh_sample`, `test_reassert_needs_a_fresh_sample_and_stops_on_clear`, `test_the_adjacency_lane_never_reasserts`, `test_a_standing_repeat_moves_no_material_hash`, `test_process_standing_keeps_one_object_open_with_no_re_version`, `test_process_without_reassert_the_object_closes_while_it_still_holds`, `test_two_tenants_same_entity_get_independent_standing_series`, `test_process_two_tenants_get_independent_objects_and_peaks` |
| **A4 flag-on template (PR 5b):** `sig.ent.access.ospf-adjacency-stuck` is in the flag-on catalog only (`catalog.SIGNIFICANCE_TEMPLATES`, appended by `apply_significance_catalog`), capped (`allow_root_cause_confirmed=False` + cap reason) and never CONFIRMED even on two-modality, two-observer evidence that confirms it uncapped; fixture 3b driven through the monitor into `run_window`: the flap still heads with its EXSTART step, and stage [5] reads a sustained row's `first_fault_at` from `attrs.dwell_onset` (a malformed / naive / future onset is not believed) | ✅ (flag on, synthetic) | **CI** — `test_the_stuck_template_is_never_confirmed`, `test_fixture_3b_through_the_monitor_into_run_window`, `test_the_template_lives_in_the_flag_on_catalog_only`, `test_a_sustained_row_reads_the_fault_time_from_its_dwell_onset`; `test_significance_stage6.py::test_apply_significance_catalog_is_pure_and_targeted` |
| **A4 PR 5c, the BGP polled check:** `proactive.bgp.not_established` is PROMOTABLE (D7: the polled lane owns `bgp_session_not_established`; the syslog twin stays shadow) with the 600 s restart grace (D5: a `device_restart` followed by 500 s not established gives nothing; a sysUpTime reload holds it too); every FSM state below ESTABLISHED is bad, so a peer cycling Idle ↔ Active every few minutes is ONE run — exactly one onset, then the 300 s re-asserts, never a second onset — and ONE object through `engine_cycle`; only ESTABLISHED clears; an established session lost fires at 300 s and sits in one object beside the hard-fault transition (basis hard_fault); fixture 1a driven through the monitor into `run_window` is one Problem (sustained_degradation) headlined **undetermined** — NO template in either catalog (owner decision 4; kind `coverage.INTENTIONAL_BLIND` in both, `sig.ent.wan-edge.bgp-session-stuck` authored and uninstalled); the onset / standing signals carry `attrs.never_established` from the tracker-495 memory (not a clause key; a clear carries none); flag off nothing is emitted whatever the allowlist; the trap / syslog / controller never-established rules are unchanged | ✅ (synthetic, stub ClickHouse) | **CI** — `test_proactive_promotion_pr5c.py::test_fixture_1a_through_the_monitor_is_one_undetermined_problem`, `::test_idle_active_cycling_is_one_onset_and_never_a_re_fire`, `::test_process_a_cycling_never_established_peer_is_one_case`, `::test_a_restart_then_500s_not_established_gives_nothing`, `::test_the_grace_releases_600s_after_the_restart`, `::test_established_then_lost_fires_at_300s`, `::test_lost_session_beside_the_hard_fault_is_one_object`, `::test_the_kind_is_registered_and_read_by_no_catalog`, `::test_process_flag_off_emits_nothing_whatever_the_allowlist`, `::test_pins`; `test_proactive_checks_a4.py::test_promotion_closes_the_coverage_gap` |
| **A4 PR 5c admin gate (owner D8):** the last polled `device_bgp_peer_admin_status` per (tenant, peer entity) (`bgp_peer_admin.BgpPeerAdmin`; A4 context read in `handle_metric` after the timestamp, tenant, canonicalisation and unit gates; never scored, no corr_signals row; latest by poll time; LRU-bounded; values ∉ {stop 1, start 2} refused and the peer forgotten) makes the BGP state sample healthy for the admin-gated check while it is a stop(1) fresh within 900 s: an admin-shut peer opens nothing, a fired run clears on the stop, a start re-arms; no admin series, start(2), stale or unreadable = the check reads as before (fail-open); the gate touches only `admin_gated` checks and only A4 (CUSUM and the tracker-495 admission unchanged); §3a: tenant A's stop never silences tenant B's same-named peer | ✅ (synthetic, stub ClickHouse) | **CI** — `test_proactive_promotion_pr5c.py::test_an_admin_shut_peer_gives_nothing`, `::test_an_admin_stop_clears_a_fired_run_and_a_start_rearms_it`, `::test_the_admin_gate_touches_only_the_admin_gated_check`, `::test_the_admin_memory_is_fail_open`, `::test_the_admin_memory_is_bounded`, `::test_the_admin_memory_is_tenant_keyed`, `::test_process_admin_stopped_peer_gives_nothing`, `::test_process_without_admin_series_is_fail_open`, `::test_process_admin_stop_for_tenant_a_never_silences_tenant_b`; `test_bgp_admin_status_5c_go.py::test_the_admin_memory_is_tenant_keyed` |
| A4 BGP polled check on the lab: shadow hits = the known stuck peers and nothing else; an injected `neighbor shutdown` gives nothing once bgpPeerAdminStatus is polled; a reload holds 600 s; 7 days live under the flag (plan §4 a–e, row "2 (5c)"); cbgpPeer3 admin column .6 confirmed on a device | ❌ **not run** | Owed after the 5c deploy, before the id joins any default live set (D8: admin status gates default-on, not the lab soak). |
| A4 OSPF polled check on the lab: an injected MTU mismatch or a shut > 300 s on one cEdge gives one onset with the EXSTART step shown, standing repeats, one clear; 7 days live under the flag (plan §4 a–e) | ❌ **not run** | Owed after the 5b deploy, before the id joins any default live set. |
| A4 shadow soak on the lab: a week of named hits, `proactive.bgp.not_established` showing the two known stuck peers and nothing else | ❌ **not run** | Owed after the 5a deploy; the input to 5c. |
| The columns land in a real ClickHouse from the engine (insert with `input_format_skip_unknown_fields=1`; api deployed first) | ❌ **not run** | Owed with the first flag-on lab deploy; the Go ClickHouse leg proves the columns, not this writer. |
| Flag ON against real traffic: acceptance replay, the four gates and the t-storm-2.5k rig | ❌ **not run** | Owed before default-on. |
| Shadow only: every object over all catalog fixture windows (warn and high) is byte-identical (id, content hash, material hash, row) with the shadow hook removed; a shadow raise is counted, never raised | ✅ | **CI** — `test_significance_shadow.py::test_snapshots_are_byte_identical_with_the_hook_removed`, `test_a_registry_error_is_counted_not_raised` |
| The shadow's live predicate equals run_window's own decision (per window, live=open count = objects emitted) | ✅ | **CI** — same parity test |
| Measured on the lab: `corr_significance_shadow_components_total{live="open",shadow="none"}` over a week, the input to PR 4's acceptance replay | ❌ **not run** | Owed after deploy (correlation service). Since PR 4b the shadow is a view of `decide` itself (`shadow_decide` wraps it), so the count is exactly what the flag would hold back. |

## 53. A vManage alarm read after it cleared is still the fault; its clear is the alarm that cleared it — PROVEN on recorded lab payloads, not observed live (tracker 524, 2026-12-06)

**The lab's 22-day silence was the controller, not the cursor: the connector's own query returns exactly what a wider window returns, and the lab vManage has raised no alarm since 2026-11-07 04:58:14Z (`/dataservice/alarms/stats`: zero events added to its correlation engine) while `/dataservice/event` kept delivering BFD and control-connection changes.** Separately, `!active` used to turn every alarm read after it ended into a clear: all 578 alarms of a 90-day window replayed as `_clear`, not one fault.

| Invariant | Status | Proof |
|---|---|---|
| The alarms cursor (`entry_time greater <checkpoint − 2 min>`, epoch-ms) returns what a wider window returns on 20.6.1 | ✅ | **LAB, 2026-12-06** — cursor, 24 h, 7 d, 168 h and unfiltered windows all empty; `greater` 2026-11-06 = 24 alarms = the `last_n_hours` window over the same span. `TestVManageAlarmCursorQuery` pins the query. Other 20.x releases doc-claimed. |
| Direction comes from the keyed table only (rule, or a both-ways rule's own new-state); `active` is never a direction; an ended unclassified alarm is an info `controller_alarm` | ✅ | **RECORDED** — `TestRecordedClearedAlarmsKeepTheirFault`, `TestRecordedAlarmsTakeCanonicalKinds`, `TestBothWaysAlarmRulesReadTheirNewState` (`testdata/vmanage_20.6/alarms_cleared.json`). Replay of the 90-day window: 309 faults, 231 clears, 38 info controller_alarm (was 578 clears). |
| Every recorded `cleared_by` names a later alarm in the same stream that the transform emits under the fault's own kind | ✅ | **RECORDED** — `TestClearingAlarmIsTheRecovery` (6 pairs; all 198 cleared alarms of the window were cleared by an alarm). |
| A fault and its clear in one poll fold down→up; the 2-minute overlap re-read adds no event and no transition (stale facts are ignored by the state tracker) | ✅ | **BUILD** — `TestAlarmFaultAndItsClearFoldInTimeOrder`, `TestOverlapReReadEmitsNothingNew`, `TestStateTrackerIgnoresAStaleFact`. |
| Alarm rows reach `corr_signals` on the lab | ❌ **not observed** | The lab controller raises no alarms; restoring its alarm service is an owner action on the controller. |

## 54. The HTTPS front door prefers post-quantum hybrid key exchange and never requires it — BUILT and handshake-proven on the image, not yet on the lab (PQC PR B, 2026-12-10)

**nginx on OpenSSL 3.5 offers `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` ahead of X25519 / P-256 / P-384; TAC's `TLS_PQ_KEX=deferred` is the only way to remove them.**

| Invariant | Status | Proof |
|---|---|---|
| The groups line comes only from the entrypoint script, through a GLOB include, so a missing file falls back to OpenSSL's hybrid-first default (never classical-only); `deferred` (trimmed, any case) gives classical only, any other value hybrid + WARN; a failed write never stops nginx, removes a stale file, and is an ERROR when it was the break-glass that failed | ✅ | **BUILD** — `tests/test_nginx_pq_kex.py` (runs the shipped script under POSIX `sh`; wiring between script, tls.conf, Dockerfile, compose and preflight; parity with the qualify gate's parser) |
| Both modes parse on the SHIPPED OpenSSL with the exact compose.tls.yml file set, and the effective config carries the expected groups | ✅ | **GATE** — `scripts/preflight-configs.sh` `nginx-tls` (fresh-install-integrity), `nginx -T` on the pinned image |
| A hybrid-only client negotiates `X25519MLKEM768` (and each of the other two hybrids), classical-only and TLS 1.2 clients are served; under `deferred` the hybrid-only clients are refused and the rest unchanged; the access log names the negotiated group | ✅ (image, standalone) | **MANUAL, 2026-12-10** — the built `netops-nginx` run standalone with a throwaway certificate, OpenSSL 3.5.4 client; matrix in the PQC PR B description |
| A deployed TLS stack passes that matrix (qualify Q12: REQUIRED by default, the hybrid leg ADVISORY under `deferred`) | ❌ **not run on the lab** | `scripts/deploy-qualify.sh` Q12 proven against labelled standalone containers only (PASS, ADVISORY, and FAIL against the old 1.27 image); owed on the first deploy |


## 55. An open engine alert is never resolved because its data stopped — PROVEN in unit tests, not yet observed on the lab (governance policy 1, 2026-12-20)

**`alerts/engine.go` + `alerts/recovery.go` + `internal/alertrecovery`. An alert that leaves its rule's result is held as `unverified` (open, nothing sent) unless its catalogue entry proves recovery on two consecutive ticks; a deleted rule or a deleted device ends it as `no_longer_monitored`, never as recovered.**

| Invariant | Status | Proof |
|---|---|---|
| Absence, a failed or skipped probe, a manual rule, a missing catalogue and an evaluation failure all hold; only two consecutive validated clear ticks resolve | ✅ | `internal/alertrecovery/decide_test.go` (decision table and sequence), `alerts/recovery_test.go` (engine end to end); mutants killed |
| A sibling series (another interface or device) never proves an alert recovered: a probe series must match the subject's full identity | ✅ | `TestPresenceValidatesOnlyTheSameSubject`, `TestMatches` |
| A held alert that matches again is the same alert, firing: no new page, no transition | ✅ | `TestHeldAlertRefiresWithoutANewPage` |
| A storm of vanishing alerts costs one probe per rule per tick and sends nothing; the per-tick probe budget rotates, so no rule is starved | ✅ | `TestStormOfVanishingAlertsCostsOneProbe`, `TestProbeBudgetDoesNotStarveLaterRules` |
| A restart never resolves a held alert; a device is "deleted" only if it was seen in inventory and is gone | ✅ | `TestRestartWithHeldAlertHoldsAgain`, `TestDeviceGoneTrackerNeedsPositiveKnowledge` |
| Every rule in `rules.yaml` and `rules-scale-slo.yaml` has a catalogue entry (one, no extra); presence only on pushed series; severity joins match their rule; the Helm copy is identical | ✅ | **GATE** — `alerts/recovery_catalogue_test.go` |
| Every probe is valid PromQL and evaluates on the store | ✅ (offline + lab, once) | promtool, vmalert `-dryRun` and the lab VictoriaMetrics, 2026-12-20: 202 probes, 0 errors. Not a CI gate. |
| vmalert path: a resolved notification is never delivered as it arrives; it is delivered only after two consecutive validated probes, with the trigger's identity; silence, a sibling, a failed probe, a manual rule or no catalogue hold; a re-fire of a held alert pages nobody; the held set is bounded and eviction never resolves; tenant and customer refusals come before the hold | ✅ | `internal/alertwebhook/recovery_test.go`; every existing delivery test now goes through the gate (`validatingRecovery`) |
| On the lab: a device going dark leaves its alerts held (`netops_alert_unverified{path="engine"}` > 0), and its recovery resolves them | ❌ **not observed** | needs a deploy with the catalogue |
| The vmalert receiver path (platform self-health) holds the same way | ❌ **not built** | TRACKER 554 |
## 56. A case's outage time comes only from reconciled evidence; a closed window is never a recovery — BUILT, not observed on the lab (governance policy 5, P5-2, 2026-12-20)

| Invariant | Status | Proof |
|---|---|---|
| The time view's recovery is the RCA report's: one computation (`rca.CaseRecoveryOf`, which `BuildReport` itself calls) over the same slice, evidence stamps and later-recovery read | ✅ | **TEST** — `internal/rca/rca_case_recovery_test.go`: 13 fields equal on named positive, negative, contradictory and missing-evidence cases, P-3335CF, P-D96E4C and 1500 seeded random cases; golden snapshots byte-identical. `timeintel_case_recovery_test.go`: report and time view agree through the real router |
| `service_restored` only for a verified end-to-end recovery; `component_recovered` only for a confirmed component recovery; neither before the onset or without one; none on a merged case | ✅ | **TEST** — `timeintel/derive_test.go` (v3 cases); 16 mutants killed |
| A closed case without a restoration gets `last_observed` (inferred, capped 0.7), and no metric ends on it; Correlix never sets the operator's `recovered` | ✅ | **TEST** — `timeintel/derive_test.go`, `metrics_store_test.go`, `timeintel_backfill_test.go` |
| Each metric names the provenance class of both ends; the lifecycle rows carry theirs | ✅ | **TEST** — `derive_test.go`, `timeintel_case_recovery_test.go` |
| The rollup counts a closed case with neither a measured recovery nor a restoration as excluded, never as a duration | ✅ | **TEST** — `timeintel/rollup_durations_test.go` |
| The time view reads only the caller's tenant: cross-tenant id 404 identical to an unknown id, `as_tenant` ignored | ✅ | **TEST** — `timeintel_case_recovery_test.go`, `timeintel_metrics_isolation_test.go` |
| A stored recovery feeds a snapshot only for the exact persist it was computed for; any other case is queued, a merged one stored as merged; a store failure fails the page | ✅ | **TEST** — `timeintel_recovery_fold_test.go`; `timeintel/recovery_store_test.go`; 15 mutants killed |
| `incident_recovery` is FORCE-RLS; a scoped read or write never crosses tenants; the join key is (tenant, case) | ✅ | **TEST** — `timeintel/recovery_store_pg_test.go` (pgintegration, NOBYPASSRLS role), `TestTimeIntelFoldNeverBorrowsAnotherTenantsRecovery` |
| The reconcile phase answers a case only from its own evidence, at its own tenant's scope, once final: never past the later-evidence horizon (unread), never from a failed read (pending + capped jittered backoff), never across tenants (refused, counted), never for an older persist (conditional save) | ✅ | **TEST** — `timeintel_recovery_reconcile_test.go`, `timeintel/reconcile_test.go`, `TestIncidentRecoveryRetryAndExpiryPG` (pgintegration); 21 mutants killed (the one survivor was dead code, removed) |
| The corr_signals TTL the phase reasons with is the one the schema and init.sql apply | ✅ | **TEST** — `TestCorrSignalsTTLMatchesInitSQL` |
| Reconcile backlog, failures and tenant mismatches alert | ✅ | **TEST** — `rules-tests/timeintel-recovery.test.yaml` (promtool) |
| Fleet rollups carry `ttr_service` | 🟡 **built, not lab-observed** | stored by PR 2; coverage by PR 3 |
| Every case in a rollup has exactly one recovery reason; measured + Σ excluded == eligible on the rollup, each owner domain and each trend bucket; a "measured" claim without a verified `ttr_service` reads as not reconciled | ✅ | **TEST** — `timeintel/coverage_test.go` (every reason produced, 200-trial property), `TestTimeIntelFoldStoresTheRecoveryReason`; 17 mutants killed |
| Coverage counts only the caller's own cases (rollups, domains, trends; `as_tenant` ignored) | ✅ | **TEST** — `TestRecoveryCoverageCrossOrgIsolation` |
| The telemetry, operator and external MTTRs never mix; a recovery time without a measured class feeds none and is counted; the trend applies the same rule | ✅ | **TEST** — `TestMTTRFamiliesNeverMix`, `TestRollupDurationsKeepsOnlyMeasuredEnds`, vitest "MTTR families"; 7 mutants killed |
| Later evidence past its retention is never read as "no recovery": the read is declined (never queried); the report says so and, when a reconciled answer is stored for its own tenant, case and version, states it as a dated, attributed sentence without changing its own assessment (TRACKER 555); the time view shows the stored answer for its own tenant and version or says expired, and the gate holds | ✅ | **TEST** — `rca_later_expiry_test.go`, `TestTimeViewShowsTheStoredRecoveryOnceEvidenceExpired` (§3a: another tenant's or another version's stored answer is never shown), `TestResolutionGateReadsTheOwnersReport` step 5; `rca_stored_recovery_test.go` (positive per stored state, missing, contradictory: kept evidence wins, fail-closed on tenant / case / version / outcome / inconsistency) and `TestRcaReportStoredRecoveryIsolation` (§3a); 11 of 12 mutants killed (the survivor, an unscoped store read, is equivalent: its key's tenant comes from the case already read in the caller's scope) |
| Observed on the lab | ❌ | after deploy |

## 57. A confirmed fault is never worded as a confirmed cause — BUILT in the report, its gate, the RCA page, the case list, the dashboards and tickets, not yet in Iris (governance policies 2+4, C1–C3, 2026-12-22)

**`internal/rca/rca_claims.go`.** The report's headline is the claim model's (`Claims.Headline`). Its sentences read `wordingAnalysis`, which takes the engine's tier, except that a confirmed tier the Fault claim does not uphold (no recorded independent pair) is worded as suspected. `States.Analysis` stays the engine's record.

| Invariant | Status | Proof |
|---|---|---|
| The NOC document's cause phrase is `Claims.Headline.Phrase`. A confirmed fault with its pair reads exactly "Confirmed fault — cause not determined.", with any possible cause on its own "(unconfirmed)" line. "Confirmed cause" and "Likely cause" appear in neither the JSON nor the HTML unless the RootCause claim is confirmed or likely | ✅ | **TEST** — `TestNocDocumentHeadlineFromClaims` (all five headlines), `TestDocumentLevelForEveryHeadline` |
| A confirmed tier without a recorded pair (P-D96E4C) says nothing of independence, localization or high confidence, and the quick-read says why its analysis differs from the tier | ✅ | **TEST** — `TestNocDocumentHeadlineFromClaims` (contradictory case); snapshot `rca_phase2_pd96e4c.html.snapshot` |
| "Localized" is worded only when the Localization claim is localized (never for a symptom-led case) | ✅ | **TEST** — `TestSymptomLocalizationIsNotWordedAsLocalized`; 11 of 11 mutants killed |
| The RCA page reads the server's claims: phrase, level, secondary line, "confirmed" (the Fault claim) and the owner line (the RootCause claim). Without valid claims it says at most "Confirmed fault — cause not determined." | ✅ | **TEST** — `rcaCase.claims.test.ts` (each headline; a suspected server fault stays suspected whatever the stream count; malformed claims ignored; bounded text), parity with `rca_claims.go` and the reading guide (`rcaPhrases.test.ts`); Playwright `rcaDocument`/`investigateRca` |
| Iris carries each case's claims, fail closed (`ai.CaseClaims`; dropped whole on any unknown state; a cause is established only over a confirmed fault) | ✅ | `ai/case_claims_test.go`, `ai_case_claims_test.go` (C4-4a) |
| Iris states a cause as fact only when the claims establish it (a confirmed tier or a confirmed fault alone never does; unread claims are the strictest level) | ✅ | `ai/verdict_honesty_test.go` (EstablishedCausePassesThrough, ConfirmedFaultKeepsTheFaultDropsTheCause, ConfirmedTierWithoutClaimsIsStrict, ConfirmedFaultNarrativeDropsTheCause), `ai/statement_class_test.go` (C4-4b-1) |
| Every ticket and chat text (ServiceNow and Jira description and update note, Slack, Teams, PagerDuty) words the fault and the cause from the case's claims, never the tier: a confirmed tier without a pair never reads as a confirmed fault; a cause is stated as fact only with a confirmed fault; a payload without claims or with unknown states fails closed; no confidence percentage anywhere; the tier stays the priority input; a claims change is one update | ✅ | **TEST** — `ticketing_claims_test.go` (object row → path view → payload: positive, unpaired tier, contradictory, ruled-out top, missing and malformed blob; vocabulary pinned to `rca`), `internal/ticketing/claims_test.go` (every destination's text, contradictory headlines, pre-C5 payloads, hash per claims change, operator-text rewrite, PagerDuty details), `adapter_teams_test.go`, `rca_headline_line_test.go` |
| Every Iris answer and tool text words the case from its claims line, never the tier: the problem prompt, its closing instruction (cause established · confirmed fault · nothing established), get_rca_verdict, get_confidence_breakdown, the ChatOps reply and the agent doctrine; ranked hypotheses read "candidate cause (unconfirmed)"; no case confidence is a percentage; the cause phrases have one source | ✅ | **TEST** — `TestProblemClosingInstructionIsClaimConditional`, `TestRCAVerdictSpeaksTheClaimsNotTheTier`, `TestConfidenceBreakdownSpeaksTheClaims`, `TestRCAVerdictNarratesBackgroundNeverConfirmed`, `TestClaimCausePhrasesHaveOneSource` (+ `TestClaimPhraseGuardSeesWhatItForbids`) |
| Every Iris list and count (active incidents, top incident, shift handover, time window, quick summary, hypothesis engine note) words a case by its Fault claim, never the tier: a confirmed tier whose row recorded no confirmed fault reads "Suspected"; no list wording says a cause is confirmed | ✅ | **TEST** — `ai/case_fault_test.go`, `TestAIProblemFaultMatchesProjection` (parity with `rca.FaultFromProjection`), `internal/irishypo/hypothesis_test.go`, `TestAIListReadsReturnTheFaultClaimInClickHouse` (CI, real ClickHouse) (C4-4c-1) |
| Every dashboard words a case from its Fault claim, never its tier: a confirmed tier without a confirmed fault reads Suspected; a missing claim fails closed; counts, chips and filters agree with the per-row claim; the path banner and time view state the report's Fault claim and never a location or a cause for a confirmed fault | ✅ | **TEST** — `faultClaim.test.ts` (ten rows: positive, floor-carried, contradictory, missing, unknown; deep links; banner), `commandCenter.model.test.ts`, `overviewModel.test.ts`, `OverviewPage.test.tsx`, `path_view_test.go` (`TestRcaPathView_ConfirmedFaultTitleAndState`, `…ConfirmedTierWithoutAFaultIsWordedSuspected`), `timeintel_case_recovery_test.go` (time view fault = report Fault claim, per tenant), `correlations_fault_claim_test.go` (per-claim counts); Playwright `commandCenter`, `investigateRca` |
| The case list states each case's Fault claim fail-closed (a row without a recorded claim, or with a tier below confirmed, is never a confirmed fault), its `?fault=` filter and the confirmed-fault counts give the same answer as the per-row claim, and none of them crosses a tenant | ✅ | **TEST** — `correlations_fault_claim_test.go` (seven rows: positive, missing, floor-carried, contradictory, absent column, unknown value; filter allowlist; §3a own-tenant, `as_tenant` into another org ignored, the other org), `corr_fault_expr_integration_test.go` (`-tags=integration`: the SQL against the Go reader for 42 pairs in ClickHouse) |
| The engine records on every `corr_objects` and `corr_current` row (persist and heartbeat touch) the Fault claim the Go report computes from that row's stored blob; a capped blob states its own claim and a touch of that version never states more; nothing else in the persisted rows or tokens moves | ✅ | **TEST** — `test_fault_claim_c4.py` (the 20 parity cases; snapshot = blob over every golden and signature fixture; outside every hash; the cap and the touch), `test_significance_fold.py` (both PR 4b persist digests reproduced with the key removed; a mutant moving another byte is caught) |
| A narrow projection row states a confirmed fault only when its tier is confirmed AND the engine recorded a confirmed `fault_claim`; a pre-C4 row (`''`) or an unknown value never reads as a confirmed fault, and a recorded value never lifts a case above its tier | ✅ | **TEST** — `TestFaultFromProjectionFailsClosed` (positive, negative, contradictory, missing), `TestFaultFromProjectionAgreesWithTheFixture`; mutant (recorded confirmed ignores the tier) killed |
| The report's recomputation and the parity fixture agree on the Fault claim for every case (pair, duplicate/empty observer, floor-carried tier, background stories, capped leader, contradicted tops, likely label, empty, missing and malformed blob) | ✅ | **TEST** — `TestFaultClaimParityFixture` (20 cases; the engine side lands in C4-2) |
| `fault_claim` is in both CREATEs and both `init.sql` copies after `first_impact_at`, converges on an older install with `''` on old rows, and survives the janitor, the drift repair and the boot backfill | ✅ | **TEST** — `TestCorrClaimColumnsInEveryCreateAndConverge`, `TestCorrCurrentReconcilerCopiesEveryProjectedColumn`, `TestOrphanCloseCarriesEveryHistoryColumn` (mutant: janitor drops it, killed); **INTEGRATION** — `TestCorrClaimColumnsAgainstClickHouse` (ClickHouse 24.8) |
| The report gate holds at draft any report whose narrative says more than the claims: headline not the claims' own, cause, localization or independence wording above its claim, or a closed case worded as recovered. Hedged or negated sentences, impact sentences and partial recovery counts are exempt. The gate only downgrades | ✅ | **TEST** — `TestClaimGateRules` (fires, quiet, hedged, for each rule), `TestClaimGateOnlyDowngrades`; the existing fixture corpus and the property test over 20 extra seeds (8,000 random reports) raise none; 13 of 13 mutants killed |
| A confirmed tier recorded without its pair, 2 modalities and 2 observers is flagged on the record (P2 warning) | ✅ | **TEST** — `TestConfirmedTierWithoutCoverageIsWarned` (P-D96E4C carries it) |
| The four older gate codes each have a test that names them | ✅ | **TEST** — `TestOlderGateCodesFire` |

## 58. A wireless client is counted as affected only from its own failure evidence; a count is never a user count — BUILT, not observed on the lab (governance policy 6, W2/W5, 2026-12-22)

**Engine `ObjectSnapshot.counts()` → corr_objects `counts`; report measure `wireless_clients`.** Devices ≠ clients ≠ sessions ≠ users (owner 2026-12-20).

| Invariant | Status | Proof |
|---|---|---|
| A client is counted only when a client or session node of the case carries its own onboarding failure kind; an AP outage, a non-failure client kind, or a failure kind on another entity counts nothing and writes no `counts` key | ✅ | **TEST** — `test_wireless_clients_w2.py` (positive, negative ×3) |
| A session-scoped identity (randomized MAC, or no identity method stated) is never a client; it is counted apart by session; one client identified on any signal is one identified client | ✅ | **TEST** — `test_wireless_clients_w2.py` (session-scoped ×4, contradictory, mixed) |
| Absent is not zero: a count is written only above 0, the column only when not empty; the report reads '{}', another revision, 0, a negative / fractional / string value or an unknown key as not measured | ✅ | **TEST** — `test_wireless_clients_w2.py`; `internal/rca/rca_wireless_clients_test.go` (`TestDecodeCaseCounts`, 16 cases) |
| The count is a union over the object's versions (a closing version keeps aged-out clients); past the entity cap it is a lower bound and the truncation is counted | ✅ | **TEST** — `test_wireless_clients_w2.py` (history, cap, `_counts_for`, engine_cycle end to end) |
| No hash moves: node keys, content / material hashes, the hypotheses blob and every other row column equal the same window with the projection off; never on corr_current | ✅ | **TEST** — `test_wireless_clients_w2.py::test_the_projection_moves_no_hash`, `test_engine_cycle_writes_the_count_on_the_object_row` |
| A client count never becomes a user, session or user-minute count; the synthetic example states no user count | ✅ | **TEST** — `TestWirelessClientsNeverBecomeUsers`; vitest `rcaCase.example.test.ts` |
| Counts come from one tenant's window and one object's history | ✅ | **TEST** — `test_wireless_clients_w2.py::test_two_tenants_never_share_a_count`; the report reads the column through the existing tenant-scoped slice read (`loadCorrSlice`) |
| Counts survive an ownership handoff | ❌ | not seeded on adoption: after a handoff the count restarts (a lower bound) |
| Observed on the lab | ❌ | after deploy |

## 59. A fault is confirmed only by two observations that are related to each other — BUILT, not deployed (engine 3.14.0, owner 2026-12-24)

| Invariant | Status | Proof |
|---|---|---|
| A strong link between two other events, a shared label or an inferred route never confirms; a related pair still does | ✅ | **TEST** — `test_report_example_verdicts.py`; replay of 115 scenarios, `docs/design/weak-link-confirmation-results.md` |
| Two cloud ids that start with the same word are not one resource; two tunnels of one VPN are | ✅ | **TEST** — `test_two_cloud_ids_that_start_with_the_same_word_are_not_one_resource`, `test_two_tunnels_of_one_vpn_are_related` |
| Report, path view and ticket read a stored confirmed case with an unrelated pair as suspected, and say why; a pair that cannot be checked is left alone | ✅ | **TEST** — `TestSettleConfirmation` |
| The case list and exports of cases closed before 3.14.0 | ❌ | keep the stored tier |

## 60. A signature names only what its events show; a count never confirms — BUILT, not deployed (engine 3.15.0, owner 2026-12-24)

| Invariant | Status | Proof |
|---|---|---|
| Each of the 11 corrected signatures leads for its own fault and not for the look-alikes; unrelated events never join | ✅ | **TEST** — `test_signature_corrections.py`, events from the real producers |
| A required event known only as a count never confirms, even beside a configuration change | ✅ | **TEST** — `test_w1_a_count_says_so_in_the_verdict`, `test_w1_a_configuration_change_does_not_make_a_count_confirm` |
| Path loss never confirms congestion of one port without drops on that port | ✅ | **TEST** — `test_loss_across_the_router_does_not_say_which_port` |
| A check joins only the stored path of its own vantage, destination and protocol | ✅ | **TEST** — `test_a_check_joins_the_stored_path_it_measured_and_no_other` |
| ExpressRoute ARP loss and recovery are ARP events on one object; one low average is not a loss | ✅ | **TEST** — `cloud-ingest/test_seam_identity.py` |
| One tenant's failed lookups never count for another | ✅ | **TEST** — `test_one_tenants_failures_never_count_for_another` |
| Nothing outside the 12 changed rule sets moved | ✅ | **TEST** — `test_signature_wording.py` under `old_wording` |
| Observed on the lab | ❌ | after deploy |
| An open ticket is not updated when only the wording of its text changed with a release; a newer case version, another verdict, a recovery or an unknown version time still updates it | ✅ | **TEST** — `internal/ticketing/rebase_test.go` |

## 61. A check whose path or origin is in doubt never confirms — BUILT, not deployed (engine 3.16.0 and 3.17.0, 2026-12-25)

| Invariant | Status | Proof |
|---|---|---|
| Several equal paths, asymmetric routing, a healthy alternate path, a completed failover, an unrelated check, an old trace and a shared healthy device do not confirm | ✅ | **TEST** — `test_confirmation_negatives.py` |
| A checking point that fails toward many healthy places does not confirm; one whose failures the fault explains still does | ✅ | **TEST** — the same file |
| The doubt only lowers a verdict, stays inside one tenant, and a replay gives the same verdict | ✅ | **TEST** — the same file |
| Each of the 15 path scenarios has a pinned verdict for three kinds of trace; a trace that crosses nothing confirms nothing | ✅ | **TEST** — `test_path_scenarios.py` |
| Naming the affected object changes no severity and no customer impact, and opens one ticket per case | ✅ | **TEST** — `internal/rca/ticket_effect_test.go` |
| A trace proves the path of a check only for the same tenant, place, destination, protocol, port and direction; a missing port or two VRFs prove nothing (3.17.0) | ✅ | **TEST** — `test_check_identity.py`, `internal/rca/check_identity_test.go` |
| A success on one service is never the recovery of another | ✅ | **TEST** — `TestOneServiceNeverRecoversAnother`, `TestTheFirstViewKeepsServicesApart`, `TestChainRecoveryIsPerService` |
| Only the path at the time of the failure confirms; traffic that had already moved does not (3.17.0) | ✅ | **TEST** — `test_check_identity.py` section 3, `rca_chain_test.go` from events to ticket |
| Page, side panel, PDF, ticket and Iris state the same cause, owner and evidence; a suspected fault names no confirming pair | ✅ | **TEST** — `rcaCase.test.ts`, `rca_chain_test.go`, `ticketing_claims_test.go` |
| Every case of the reading test rests on recorded events; one device never counts as two sources | ✅ | **TEST** — `test_reading_cases.py`; the answers are checked with the private key, not in CI |
| A failure toward a place without a measured path counts against the checking point | ❌ | not counted |
| Observed on the lab | ❌ | after deploy |

## 62. A check recovers only by its own results; a reading names no part — on the lab as a pilot since 2026-12-26 (engine 3.18.0)

| Invariant | Status | Proof |
|---|---|---|
| A check recovers after three healthy intervals in a row; a missing, repeated, late or out-of-order result never shortens that | ✅ | **TEST** — `test_check_recovery.py` |
| The recovery belongs to one tenant, place, target, protocol, port and network; no other check answers for it | ✅ | **TEST** — `test_check_recovery.py`, `internal/rca/check_run_test.go`, `TestChainAfterTheCase` from events to ticket |
| A check that stops reporting is "unknown", never recovered | ✅ | **TEST** — the same files |
| A passing check never ends the fault of a component that reports its own recovery | ✅ | **TEST** — `TestServiceRestoredIsNotComponentRecovered`, `TestServiceVerificationNeedsACustomerPathCheck` |
| Another path is stated only from a later trace that reached the target around the failed device | ✅ | **TEST** — `TestAnotherPathIsStatedOnlyFromATrace` |
| Low receive light alone names no connector, fibre, transceiver, distance or patching fault | ✅ | **TEST** — `test_optical_claims.py`, `TestLowLightIsReportedAsMeasured` |
| Observed on the lab | ❌ | deployed, but no real check has failed and recovered there yet |

## 63. A ticket link opens the case or is left out — BUILT, not deployed (2026-12-26)

| Invariant | Status | Proof |
|---|---|---|
| The link uses the address the pages read; without a full public web address there is no link | ✅ | **TEST** — `TestTicketLinkOpensTheCase` |
| A new public address updates no open ticket | ✅ | **TEST** — `TestPayloadHashIgnoresTheBasisText` |
| An administrator can set the public address in the interface | ❌ | `REPORT_PUBLIC_BASE_URL` only (tracker 558) |

## 64. A slow answer counts towards a case only when the rise is large enough — BUILT, not deployed (engine 3.21.0, 2026-12-28)

| Invariant | Status | Proof |
|---|---|---|
| The minimum is a rise in ms over the usual answer, the larger of a time and a share; exactly the minimum counts | ✅ | **TEST** — `test_latency_minimum.py` |
| A smaller rise keeps its event with both numbers, is told from one slow answer, and is counted | ✅ | **TEST** — the same file |
| Loss, failed checks and an answer above the stated budget open a case as before | ✅ | **TEST** — the same file |
| The profile is what the check states, never a guess from the address, and it travels from the API to the engine unchanged | ✅ | **TEST** — the same file, `TestLatencyProfileReachesTheProber`, `TestProbeEventGoldenContract` |
| The numbers are part of the engine version | ✅ | **TEST** — `test_the_table_is_part_of_the_engine_version` |
| The `lan` and `internet` numbers fit real paths of that sort | ❌ | generated examples only |
| A path that is slow every other minute opens a case | ❌ | no rule for it; it stays an event (tracker 562) |
| Observed on the lab | ❌ | after deploy |

## 65. A fault is confirmed only by a second witness of the same condition on the same object — BUILT, not deployed (engine 3.22.0, 2026-12-28)

| Invariant | Status | Proof |
|---|---|---|
| Log, trap, poll and controller relay of one device are one witness, on by default | ✅ | **TEST** — `test_origin_observer_e1.py`, `test_what_may_confirm.py` |
| Traffic volume, port load, CPU and memory never confirm a signature that does not require them | ✅ | **TEST** — `test_what_may_confirm.py`, for every signature of the catalogue |
| A port reading confirms only that port, or the port the inventory names at the other end; a replay gives the same verdict | ✅ | **TEST** — `test_unrelated_events_do_not_support.py`, `test_path_graph.py`, `TestAdjacencyRows…` |
| Two BGP events confirm only one session that each router names | ✅ | **TEST** — `test_what_may_confirm.py` |
| The rules only lower a verdict; case, events and leading explanation stay, and the report gives the reason in a sentence | ✅ | **TEST** — `test_what_may_confirm.py`, `TestTheEngineReasonsAreSentences`; without the rules the 3.12.0 baseline is byte for byte the same (`test_significance_adversarial.py`) |
| A BGP session is matched when a router knows its peer only by an address | ❌ | the peer must be known as a device (tracker 563) |
| Observed on the lab | ❌ | after deploy; the lab had no confirmed case on 2026-12-28, so nothing there would change |

## 66. An open case survives an engine restart, or is named as not taken over — BUILT, not deployed (engine 3.22.0, 2026-12-28)

| Invariant | Status | Proof |
|---|---|---|
| A case keeps its number, version order and start across a restart, for every kind of object a stored case can name, wireless included | ✅ | **TEST** — `test_ownership_seed_155.py` (`test_a_wireless_case_keeps_its_number_across_a_restart`, `test_every_object_a_case_names_can_be_rebuilt`) |
| A case that cannot be taken over is counted by reason and named in the log | ✅ | **TEST** — `test_a_case_that_is_not_taken_over_is_counted_and_named` |
| A case that gets no new evidence after a restart is closed at its normal time | ❌ | it reads "open" until the api's sweep, 24 h by default. Counted and named since 3.22.0 (`quiet_after_the_restart`); seen on the lab on 2026-12-27, two cases |
| A case about wireless clients alone keeps its number | ❌ | not possible while no stored case names a client (personal data) |
| Observed on the lab | ❌ | after deploy |

## 67. A path that is slow again and again is a separate, optional finding — BUILT, off by default (engine 3.22.0, 2026-12-28)

| Invariant | Status | Proof |
|---|---|---|
| Off, nothing changes; the rule is part of the engine version when on | ✅ | **TEST** — `test_intermittent.py` (`test_it_is_off_by_default_and_part_of_the_engine_version`) |
| A missing result is neither healthy nor slow; with more than one in three missing there is no finding, and it is counted (`intermittent_thin`) | ✅ | **TEST** — `test_a_missing_result_is_neither_healthy_nor_slow`, `test_with_too_many_missing_it_says_nothing_and_counts_that` |
| A repeated result adds nothing, a late one is placed by its own time | ✅ | **TEST** — `test_intermittent.py` |
| A stated response-time budget that is broken for long opens a case at warning too | ✅ | **TEST** — `test_a_stated_budget_is_a_limit_on_a_noisy_path_too` |
| When one checking point is slow, its checks give one case | ❌ | each check opens its own, with this rule and with the older one (tracker 562) |
| Fit to be on by default | ❌ | generated examples only; on paths whose answers vary a lot it finds half and gives more false cases |
