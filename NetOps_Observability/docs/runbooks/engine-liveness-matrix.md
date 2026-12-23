# Engine liveness matrix — what proves each service is *working*

> **The question this answers:** "How many engines does Correlix need to
> function, and how do I know each one is doing its job?"
>
> `docker compose ps` answers a different and much weaker question. On
> 2026-09-02 every container read `healthy` while the correlation engine
> consumed nothing for three hours
> (`docs/runbooks/engine-not-consuming.md`). **Running ≠ working.** This file
> is the inventory of the difference, per service.

## How to read it

* **Doing its job** — the claim that must be true, phrased as work performed,
  never as "the process exists".
* **Proof** — the metric that carries that claim, verified present in the live
  VictoriaMetrics store on 2026-09-02. Where a service has **no metric**, the
  row says so; nothing here is aspirational.
* **Expected-idle guard** — how the rule avoids paging for a legitimately quiet
  lab. Getting this wrong is worse than no rule: a pager that cries wolf gets
  muted, and then the platform is blind again.
* **Tier** — see below.
* **Covered by** — the specific rule / layer. `NEW` marks something this change
  added.

### Tiers (owner ruling, 2026-09-02)

| Tier | Meaning | Routing |
|---|---|---|
| **page** | One of exactly **four** page-worthy conditions | `severity: critical`, `tier: page` → delivered to the phone |
| **watch** | Real, actionable, not worth waking someone | `severity: warning` → status surfaces + digest |
| **heartbeat** | Plumbing, never routed to a human | `AlertingHeartbeat` only |

**The four page conditions, and nothing else:**

1. **An engine consumer is not consuming** — a consumer group has zero members,
   or lag is rising while a member is still joined.
2. **Ingest is silent when it should not be** — the funnel emits nothing while
   an independent producer says there is data to carry.
3. **Storage is refusing writes** — OpenSearch in flood stage refusing bulk
   writes or rejecting documents (`OpenSearchWritesRefused`, 2026-11-19), or
   ClickHouse rejecting batches (`ClickHouseWritesRejected`). OpenSearch
   cluster RED stays warning-tier (`OpenSearchClusterRed`): RED with writes
   still landing is a degraded cluster, not a refusal.
4. **The alerting heartbeat stopped arriving** — the delivery chain itself is
   broken, so every other alert is unproven.

Everything else is `watch`. The stack already carries ~140 warning/critical
rules in `src/config/rules.yaml`; this matrix **maps services onto them**
rather than minting duplicates.

### Where an alert goes (two audiences, two routes)

| Alert class | Route | Destination |
|---|---|---|
| **Platform self-health** (everything in this matrix: layers stack/host/clickhouse/platform, the four page conditions, the watch tier) | `internal/alertwebhook` host route → ntfy and/or Twilio SMS | the channels set on **Platform → Platform alerts** (GUI only since 2026-11-11; `PLATFORM_ALERTS_NTFY_*` retired, `WATCHDOG_NTFY_TOPIC` no longer a fallback). Default: pages to every enabled channel, the warning digest to ntfy only |
| **Product / tenant** (monitor rules, BGP watch, per-tenant security findings) | `notify.Dispatcher` | the channels an operator configured, which still **refuse** the watchdog topic (#101) |

The platform route is deliberately independent of the product channel config —
it is how the stack reports on **itself**. It needs one channel set on the
Platform alerts page; until then it is LOUD, not quiet
(`netops_alert_webhook_host_route_enabled 0`, a boot WARN, a banner for the
platform admin), and the external watchdog (layer B below) still covers the
stack's death from outside. Tier → priority: `page` → high, `watch` →
default, a resolution → low; the **heartbeat is never pushed** (it exists for
the watchdog's freshness probe). Counted in
`netops_alert_webhook_pushed_total{route="host_monitoring",tier}` /
`netops_alert_webhook_push_failures_total{route,reason}`.

#### What actually goes out, per tier (noise + rate-limit control, 2026-09-03)

ntfy.sh's free public server rate-limits **per topic/IP**. On 2026-09-03 ~04:00
UTC the api log carried a repeating `platform alert push to host monitoring
FAILED … "ntfy: status 429"` for `VectorComponentErrors` (tier `watch`): chronic
warnings were spending one push each, and that is budget a real **page** needs
in the next minute. The route now spends its budget deliberately.

| Tier | What happens |
|---|---|
| `page` | **Immediate**, high priority, as before. Retries on 429/5xx/transport with capped exponential backoff + jitter (5 attempts, 2 m deadline, `Retry-After` honoured when the server sends it). A page that still never lands is logged at **ERROR** with its alertname and counted under `reason="rate_limited"` or `reason="send_error"` — never dropped silently. **Reminder (D4, 2026-12-12):** while it keeps firing, vmalert re-sends it every evaluation and the cool-down (`VMALERT_WEBHOOK_COOLDOWN`, default 30 m) admits it once per window — so a standing page is re-pushed every 30 minutes (`internal/alertwebhook/page_reminder_test.go`). |
| resolution **of a page** | **Immediate**, low priority. |
| `watch` / everything else | **Never pushed on its own.** Folded into a per-topic **digest** — alertname × count × first/last seen × one summary line — sent at most once per `PLATFORM_ALERTS_WARNING_DIGEST_INTERVAL` (default `30m`), bounded in size and explicit about any overflow. A warning that **resolves inside the window** is folded into the same entry as `RESOLVED` and never pushed alone. A digest takes exactly **one** attempt: if it fails it is re-sent next window with the accumulated content. |
| heartbeat | Never pushed, as before. |

A **token budget** backstops all of it: `PLATFORM_ALERTS_PUSH_BUDGET` (default
`30`/hour, `-1` disables) with `PLATFORM_ALERTS_PUSH_BUDGET_PAGE_RESERVE`
(default `10`) that **only a page may spend** — a warning digest can never be
the reason a page is refused. Watch
`netops_alert_webhook_push_budget_remaining` (`-1` = no budget configured): a
value sitting at the reserve means warnings are being held back on purpose; `0`
means even a page is now being refused locally. Supporting series:
`netops_alert_webhook_digest_alerts_total` (warnings folded),
`netops_alert_webhook_digest_overflow_total`,
`netops_alert_webhook_push_retries_total`, and
`netops_alert_webhook_push_failures_total{reason="rate_limited"|"budget_exhausted"}`.

The digest flush is driven by **request arrival**, not a timer: the always-firing
`AlertingHeartbeat` guarantees vmalert posts on every evaluation, so a due digest
leaves within one evaluation interval. If vmalert stops posting entirely, a
pending digest waits — the heartbeat-freshness alert is what reports that, not a
stale warning summary.

### The three layers (each works without the other two)

| Layer | Mechanism | Survives |
|---|---|---|
| **A** | vmalert rule → delivered via the webhook to `notify.Dispatcher` | api-side rule engine being down |
| **B** | `scripts/stack-watchdog.sh` → ntfy (independent channel) | **the entire stack**, alerting included |
| **C** | container healthcheck / `restart:` policy | nothing subtle — it is the floor, not the ceiling |
| **D** | the engine's own liveness exits: a loop task that ends (exit 70) and the intake **progress deadline** (300 s, exit 75), both acted on by the `restart:` policy | the event loop being wedged (the deadline runs on its own thread) |

**Who acts, and who only tells (owner decisions D2–D4, 2026-12-12):**

* **D2 — `/healthz` stays 200 by design (tracker 174).** The correlation
  healthcheck answers from a loop-independent sidecar and never fails on engine
  liveness: under a storm the loop is legitimately busy, and a healthcheck that
  failed then would have Docker restart a working engine mid-backlog. Liveness
  is carried in the body (`status`, `health_reasons`, `consumer_down_s`,
  `intake`) and in the metrics; the remedy for a wedge is layer D, which exits
  the process on evidence (no intake progress for 300 s with the broker up),
  not on a probe timeout.
* **D3 — the watchdog (B) is detect-only.** It never starts, restarts, stops or
  kills a container; its only mutation is reclaiming Docker build cache above
  `DISK_PRUNE_PCT`. A watchdog that restarted things would race the restart
  policy, override an operator's deliberate stop (see `STRANDED_SERVICE`) and
  hide the evidence a person needs. Pinned by
  `tests/test_watchdog_transitions.py::test_d3_*`.
* **D4 — reminders live in A and B, independently.** A: the page cool-down
  re-push above. B: `⏰ NetOps STILL DOWN` every `WATCHDOG_REMIND_INTERVAL_S`
  (1800) while a page-class problem stands (engine not consuming, log ingest
  stalled, ClickHouse unreachable, alert delivery broken / unrouted, api
  unresponsive, dashboard down — a dead tier-2 service is announced once and
  not reminded), paused while ntfy refuses pushes (429 or failure: 300 s
  doubling to `WATCHDOG_NTFY_BACKOFF_MAX_S` 7200, or `Retry-After` when longer;
  reset by any delivered push). Neither reads the other's state, so the
  reminder survives whichever layer is down. Transition pushes themselves are
  still unthrottled (tracker 326).

---

## Tier-1 engines — the pipeline. If one of these stops, data is lost.

| Service | Doing its job means | Proof metric | Expected-idle guard | Tier | Covered by |
|---|---|---|---|---|---|
| **correlation** | Its Kafka consumer is joined **and draining** the 12 required lanes (`REQUIRED_TOPICS`, `src/correlation/main.py`) into RCA — plus 1 optional evidence lane (`netops.bgp`; `netops.security` is no longer consumed since engine 3.12.0, 2026-12-03), whose absence is a warning, not a page | `kafka_consumergroup_members{consumergroup="netops-correlation"}`; `corr_consumer_running`; `corr_consumer_down_seconds` (since 2026-12-09); `kafka_consumergroup_lag_sum` | None needed — the prober ticks 24/7, so this lane is *never* legitimately idle | **page** | A: `CorrelationConsumerDead` **NEW**, `CorrelationLagGrowing` **NEW**, `CorrConsumerNotRunning` **NEW**, `CorrConsumerRestartLoop` **NEW** · B: watchdog consumer probe **NEW** · C: `:8094` (HTTP-200 only, tracker 174 — deliberately weak) · D (2026-12-09): a loop task that ends outside shutdown exits the process with code 70 so the restart policy acts (`_lifespan_task_done`); a stray aiokafka `CancelledError` is a counted restart (`corr_consumer_stray_cancel_total`), not an exit · D (2026-12-12, D1): **intake progress deadline** — no record handled, no fetch round (empty polls count) and no supervision round for 300 s while the broker accepts TCP ⇒ exit 75 (`corr_intake_since_progress_seconds`, `corr_intake_deadline_state{state}`; a broker outage is `deferred_broker_unreachable`, never an exit; `engine-not-consuming.md` §3.2.2) |
| **correlation** (required lanes) | Every REQUIRED lane is *subscribable* — the broker neither refuses nor lacks it. Membership cannot see this: `start()` resolves the whole subscription at once, so one refused lane stops all of them | `corr_required_topic_unavailable{topic,reason}`; `corr_required_topic_unavailable_count` (always published, `0` = healthy) | Labelled gauge only exists while a lane is refused; the `_count` is always there, so `0` is a positive statement | warning | A: `CorrRequiredLaneUnauthorized` **NEW** (the *page* for the outcome is `CorrConsumerNotRunning` above) · `scripts/deploy-qualify.sh` **Q1b** |
| **correlation** (evidence lanes) | Each optional `CORR_EVIDENCE_TOPICS` lane is subscribed | `corr_evidence_topic_dropped{topic,reason}` | Gauge only exists while a lane is dropped | watch | A: `CorrEvidenceLaneNotGrounded` **NEW** |
| **correlation** (engine internals) | Loop not starved; window not evicting; batches landing | `corr_loop_lag_stalls_total`, `corr_window_signals`, `corr_signal_batch_pending` | Counter-based (`increase`), silent when idle | watch | A: `CorrelationEventLoopStalling`, `CorrWindowBufferNearCap`, `CorrSignalBatchBacklog`, `CorrSignalRowsQuarantined`, `CorrelationRebalanceChurn`, `CorrelationWindowStaysCold`, `CorrelationReplicaIdle` |
| **vector-router** | All `netops-router-*` groups joined and draining bus → OpenSearch/ClickHouse | `kafka_consumergroup_members{consumergroup=~"netops-router-.*"}` | Membership is independent of traffic volume — a joined consumer on an empty topic still reports members | **page** | A: `RouterConsumerDead` **NEW**, `RouterConsumerLagGrowing` **NEW** · B: watchdog router probe **NEW** |
| **vector-router** (consumption, tracker 353) | Every partition a joined member owns is actually READ: its committed offset advances whenever records arrive. Membership cannot see this — on 2026-10-17 and 2026-10-30 a member stayed joined while it read nothing (Vector kafka-source rebalance wedge, upstream vectordotdev/vector#22006) | `kafka_consumergroup_current_offset`, `kafka_topic_partition_current_offset`, `kafka_consumergroup_lag` — the BROKER's offsets via kafka-exporter, never Vector's own lag gauge (vectordotdev/vector#21134) | **The end offset must have moved** in the same 15m: a quiet lane cannot match, and a slow lane's committed offset moves | **page** | A: `RouterConsumerWedged` **NEW** (per partition; silent while `RouterConsumerLagGrowing` owns the lane) · B: watchdog check 2b **NEW** · in-router self-heal `cx-lane-watch.sh` (restarts within ~5 min) · `deploy-qualify.sh` **Q2c** **NEW** (router lanes + correlation) |
| **vector-aggregator** | Every non-flow lane (syslog, traps, collector metrics, probes, applogs) reaches the bus | `vector_component_sent_events_total{component_kind="sink"}` @ `vector-aggregator:9598` | **`collector_targets_reachable > 0`** — an independent producer must confirm data exists to carry. On an idle lab this is `0` and the rule is silent *by design* | **page** | A: `IngestPipelineSilent` **NEW** |
| **vector-aggregator** (container logs) | Its `docker_logs` source follows at least one container. It can end for good when docker is slow at boot (2026-12-12), and the sink total above stays positive because the other lanes flow | `vector_containers_watched_total{component_type="docker_logs"}` @ `vector-aggregator:9598` (absent = dead) | None needed: the aggregator's host always runs containers | self-heals | `cx-docker-watch.sh`: restart after ~5 min, at most 3 an hour; the watchdog's `log ingest stalled` covers the rest |
| **api** (NMS poll runtime) | Every integration that has delivered keeps delivering controller events/metrics to the engine; an NMS-only tenant has no other lane | `netops_nms_last_success_timestamp_seconds`, `netops_nms_poll_interval_seconds`, `netops_nms_ever_succeeded`, `netops_nms_poll_runs_total{stream,result}`, `netops_nms_consecutive_failures`, `netops_nms_circuit_open` — api's own scrape (`job="netops-api"`), absent when the api is down | **`ever_succeeded == 1`** — an integration that never delivered cannot go silent (it warns instead); budget `max(3 × interval, 15m)` | **page** (condition 2, owner D4) | A: `NMSIngestSilent` **NEW** (page) · `NMSIntegrationDown` **NEW** (warning) |
| **monitored devices** (2026-11-15) | Some device telemetry arrives: the collectors can poll a device, or syslog / SNMP traps reach vector-aggregator's own sources. The pipeline checks above can all be green with nothing arriving — on 2026-11-14 the lab gateway was down for 24 h and only the NMS vantage paged | `collector_targets_reachable`; `vector_component_received_events_total{component_id=~"syslog_in\|trap_in"}` @ `vector-aggregator:9598`; inventory `netops_monitored_devices_total` | **inventory > 0 AND a collector reached a device within 7 days** — a fresh install or a never-connected one cannot go silent | **page** (condition 2, third vantage) | A: `MonitoredSourcesSilent` **NEW** (page) · deploy gate: `deploy-qualify.sh` Q11 **NEW** (required) · runbook `devices-silent.md` |
| **vector** (both) | No events discarded, no component erroring, sink buffers not filling | `vector_component_discarded_events_total{intentional="false"}`, `vector_component_errors_total`, `vector_buffer_events` | `increase(...) > 0` — silent when idle | watch | A: `VectorEventsDiscarded`, `VectorComponentErrors`, `VectorSinkBufferFilling`, `VectorOpenSearchRetryStorm`, `VectorDeadLetters`, `VectorQuarantineSealFailures` |
| **api** (collectors) | SNMP/tunnel collectors reach targets and produce samples | `collector_up`, `collector_targets`, `collector_targets_reachable`, `collector_samples`, `collector_poll_duration_ms` | `and collector_targets > 0` — no configured devices, no alert | watch | A: `CollectorDown`, `CollectorTelemetryMissing`, `CollectorAllTargetsUnreachable`, `CollectorPartialReachability`, `NoSamplesIngested`, `CollectorPollSlow` |
| **monitored sites** (tracker 368, 2026-11-23) | No site with polled devices goes dark unnoticed. On 2026-10-20 every SNMP target of one lab site stopped answering in the same minute and nobody was told for four days: `DeviceUnreachable` names devices, never a site; `CollectorAllTargetsUnreachable` sees a whole collector; `MonitoredSourcesSilent` / `NMSIngestSilent` see a whole estate or integration | `collector_target_up` (any collector but netconf, last 3 m) joined on `device` with `netops_device_site_info{device,tenant_id,site,site_label}` — the api's own scrape, published from the SAME site rule the Topology canvas boxes by (`internal/sitecollect`); `netops_device_site_refresh_ok` / `_timestamp_seconds` say whether that membership is current | **>= 2 polled devices at the site** — a one-device site is `DeviceUnreachable`'s; no membership series (older api) = the rule is silent and `DeviceUnreachable` behaves exactly as before | watch (customer network; owned by the tenant whose `(tenant_id, site)` pair the api published, delivered through that tenant's lane — vmalert's platform-global webhook drops it by design, §3a) | A: `SiteCollectionLost` **NEW** (warning); the site's devices' `DeviceUnreachable` alerts are folded into it. It means COLLECTION was lost, not that the devices are down: check the path from the collector to the site first. The RCA engine is unaffected: Correlix's own poll results (`collector_target_up`) never reach it, so a missing poll is never read as an outage; its device-reachability evidence is the controller's own report (`controller_device_unreachable`, `src/correlation/controller_events.py`) |
| **case priority** (tracker 551, shadow, 2026-12-19) | Every open case gets an automatic priority each minute (api worker `case-priority`, `internal/priorityeval`), read in the case's own tenant; a case whose facts could not be read keeps its last level and is counted, never written quieter | `netops_case_priority_eval_last_success_timestamp_seconds` (only a tick with a full listing and no budget skip advances it); `_skipped_total{reason}`, `_list_errors_total`, `_writes_total{outcome}`; the shadow business priority: `_business_level{level}`, `_held{impact_basis}` (technical P1 without measured impact) | no open cases = a successful empty tick, still advances the timestamp; ClickHouse not configured = the worker is not built and the series are absent | none yet — the level is not shown or sent; an alert on a stale timestamp lands with step 4, when people read it | A: none (shadow). Check: the timestamp advances each minute; `skipped_total{reason="gather_failed"}` rising means case reads are failing |
| **api** (serving) | Answers on `:8000` with a non-empty body | `up{job="netops-api"}` | Always expected | **page**-equivalent | A: `ScrapeTargetDown` · B: `check_api_liveness` (`API_UNRESPONSIVE`) |
| **api** (security lane) | Findings emitted, not dead-lettered | `netops_security_findings_emitted_total`, `netops_security_dead_lettered_total`, `netops_security_lost_total` | Counter-based | watch | Flag-gated (`FEATURE_SECURITY_LANE`); metrics exist, no dedicated rule. `findings_emitted` counts every scan's stored verdicts (all on `netops.security.audit` since 2026-12-03 — security is self-contained and the correlation engine reads no security verdict); the finding-episode transitions (appear / change / clear) are `netops_security_transitions_total{transition,outcome}`, and `netops_security_unchanged_suppressed_total` climbing every scan with `transitions_total` flat is the healthy steady state. `netops_security_episode_state_errors_total{op}` moving means change tracking is degraded: verdicts are still stored, no transition is recorded, and a finding that opens and closes inside the outage is never announced. Alerted (warning tier, `rules-scale-slo.yaml`): **SecurityEpisodeStateErrors** (any state error in 30 m) and **SecurityLaneTransitionsStalled** (verdicts published for 1 h with neither transitions nor unchanged moving). First check: the episode store (PG `security_finding_episodes`, or `SECURITY_EPISODE_DIR`) and the api log for `security.lane` episode-state errors |
| **kafka** | Partitions have leaders and in-sync replicas; consumers can commit | `kafka_brokers`, `kafka_topic_partition_in_sync_replica`, `kafka_consumergroup_current_offset_sum` | Offset-advance rules gate on `lag > 100` | watch → **page** via the consumer rules | A: `KafkaConsumerStalled`, `KafkaConsumerLagGrowing`, `KafkaConsumerLagHigh`, `KafkaLagMetricsMissing` · C: TCP accept on 9092 |
| **kafka-exporter** | Exports consumer-group series at all | `absent(kafka_consumergroup_lag_sum)` | Optional `self-monitoring` profile — the watchdog reports a **named skip**, never a pass, when it is not running | watch | A: `KafkaLagMetricsMissing` · B: named-skip branch **NEW** |
| **opensearch** | Cluster not red; documents accepted, not rejected; indexing advancing | `opensearch_cluster_status`, `opensearch_indexing_doc_status{code}`, `opensearch_indexing_index_failed` — **polled by vector, not by a scrape job**, so there is deliberately no `up{job="opensearch"}` (see G1) | `LogIngestRateDegraded` self-baselines over 6 h with a `> 100` floor — **median**, not mean (2026-09-03: a restart's catch-up spike poisoned a mean baseline and held a false CRITICAL for ~4 h) | **page** (condition 3) via `OpenSearchWritesRefused` (`rules-scale-slo.yaml`; flood-stage block OR documents rejected by the store); the rest are warning tier | A: `OpenSearchWritesRefused` **NEW** (page, 2026-11-19 — before it, no OpenSearch rule carried `tier: page` and a flood-stage block only reached the warning digest), `OpenSearchClusterRed`, `OpenSearchFloodStageBlock`, `OpenSearchDocumentsRejected`, `OpenSearchRejectionRatioHigh`, `LogIngestStalled`, `OpenSearchStatsMissing` (the meta-alert for the lane itself disappearing) |
| **clickhouse** | Accepts write batches; queries not failing; memory bounded | `netops_clickhouse_write_outcomes_total{outcome="rejected"}` (writes only; failed reads are `netops_clickhouse_read_failures_total`), `ClickHouseProfileEvents_*`, `up{job="clickhouse"}` | `increase(...) > 0` | **page** | A: `ClickHouseWritesRejected` **NEW**, `CHMemoryLimitExceeded`, `CHFailedQueriesRising`, `StorageBackendDown`, `StorageExporterAbsent` **NEW** · B: `check_clickhouse_health` |
| **victoria** | Ingesting rows; series cardinality stable; fast path holding | `vm_rows_inserted_total`, `vm_slow_row_inserts_total`, `vm_cache_entries` | Ratio-based | watch | A: `VMSlowInsertRatioHigh`, `VMActiveSeriesSurge`, `ScrapeTargetDown`, `StorageBackendDown`, `StorageExporterAbsent` **NEW** · B: telemetry-freshness probe |
| **vmalert** | Evaluating rules **and delivering** them | `netops_alert_webhook_heartbeat_timestamp_seconds` (end-to-end, **NEW**) | Gated on `netops_alert_webhook_enabled == 1` — delivery switched off on purpose is not "broken" | **page** | A: `AlertingHeartbeat` **NEW** + `AlertDeliveryBroken` **NEW** + `PlatformAlertsReachNobody` (the last hop: pages reach no channel set on Platform → Platform alerts; 2026-11-11) · B: watchdog heartbeat probe **NEW** + `PLATFORM_ALERTS_UNROUTED` (critical) · C: `/health` on 8880 |
| **prober** | Synthetic probes keep arriving at the engine | `corr_ingest_events{counter="probes_received"}` — **no `prober` scrape job exists**, so the lane is only observable at the engine end | **Trailing-24h activity** (`increase(...[24h]) > 0`). The original premise here — "the prober ticks 24/7, so a flat line is unambiguous" — was **FALSE and is corrected**: `prober` is a compose *profile* whose `FEATURE_ACTIVE_PROBE` / `FEATURE_SYNTHETICS` / `FEATURE_WAN_ECHO` default `false` with empty `*_TARGETS`, so a lab with no probe targets is legitimately silent and was paging for it | **page**-equivalent | A: `CorrProbeLaneFlatlined` (guarded 2026-09-03; annotations name "engine not consuming" first). Cold-start blind spot (an install that has never had a probe) is covered by `CorrelationConsumerDead` + the watchdog consumer probe, which read Kafka group membership rather than lane traffic |

## Tier-2 — supporting services. Failure degrades, it does not lose data.

| Service | Doing its job means | Proof metric | Tier | Covered by |
|---|---|---|---|---|
| **postgres** | Serving app-state queries | **no exporter, no scrape job, no metric.** Proven today ONLY by the container's `pg_isready` healthcheck and the watchdog's compose service loop. `StorageBackendDown` does **not** cover it (G1) and no longer pretends to | watch | C: `pg_isready` healthcheck · B: service loop (`postgres: not running` / `health=`) |
| **redis** | Serving cache/session ops | **no exporter, no scrape job, no metric.** Same as postgres: container healthcheck + watchdog service loop only | watch | C: healthcheck · B: service loop |
| **nginx** | Fronting `:8000` | indirect: `up{job="netops-api"}` + the watchdog's `:8000` probe | watch | B: `api_probe_once` |
| **frontend** | Serving the SPA bundle | indirect: the `:8000` probe returns a non-empty body | watch | B: `api_probe_once` · C: healthcheck |
| **syslog-ng** | Accepting syslog on 514 (TCP **and** UDP) and forwarding to the aggregator | indirect: `vector_component_received_events_total{component_id="syslog_in"}`; `check_syslog_udp_drops` | watch | B: UDP-drop probe · C: socket-level healthcheck **NEW** — TCP connect to :514 + UDP socket bound (G3, fixed) |
| **gnmic** | Streaming gNMI telemetry | **none scraped** — see gap G2 | watch | C: container only |
| **goflow2** | Receiving NetFlow/sFlow → `netops.flows.raw` | indirect: `vector_component_received_events_total{component_id="kafka_flows_raw"}` on the router | watch | A: indirect via router lanes · C: container only |
| **keycloak** | Issuing SSO tokens | **none scraped** | watch | C: healthcheck (`sso` profile) |
| **vmauth** | Proxying VM read/write with per-service creds | **none scraped** | watch | C: container (`vmauth` profile) |
| **secrets-seal** | Serving the KEK to the api | `netops_tls_*`, vault errors in the api | watch | C: healthcheck (`seal` profile) |
| **grafana / opensearch-dashboards** | Rendering dashboards | `up{job="grafana"}`; OSD none | watch | A: `ScrapeTargetDown` (grafana) · C: healthcheck |
| **cadvisor / node-exporter** | Supplying container/host metrics that ~20 other rules depend on | `container_last_seen`, `node_*` | watch | A: `ContainerMetricsMissing` (meta-alert) |
| **telegraf** | Retired — `legacy` profile, not started | n/a | n/a | deliberately excluded from `EXPECTED_SERVICES` |

**Every container**, tier-1 and tier-2 alike, additionally gets `ContainerDown`,
`ContainerRestartLoop`, `ContainerOOMKilled`, `ContainerMemoryNearLimit` and
`ContainerCPUSaturated` from cadvisor. That is the floor.

---

## Known gaps (honest, not aspirational)

| # | Gap | Consequence | Status |
|---|---|---|---|
| **G1** | `StorageBackendDown` selected `up{job=~"opensearch\|clickhouse\|victoria\|postgres\|redis"}` but only `clickhouse` and `victoria` are real job names (checked in **both** `vmscrape.yml` and `vmscrape-mtls.yml`). The other three matched nothing, so the rule read three stores broader than it was. | the rule *looked* like coverage that did not exist — same class as the blackholed notifier | **FIXED 2026-09-02.** Selector narrowed to the jobs that exist; `StorageExporterAbsent` **NEW** added as the meta-alert for a scrape job disappearing (`up == 0` cannot fire when there is no `up` series). Regression-tested in `rules-tests/storage-backend-coverage.test.yaml`, including a case that fails if the selector is widened back. **Residual:** postgres and redis still have no exporter — that is now *stated* in their rows above rather than implied away. Adding exporters remains a separate change. |
| **G2** | gnmic and goflow2 expose no scraped metrics, so "is it collecting?" is only answerable indirectly (downstream lane volume). | a silently-collecting-nothing gNMI target is invisible | Not fixed here |
| **G3** | `syslog-ng` inherited the **image's** baked-in healthcheck (`syslog-ng-ctl healthcheck --timeout 5`), which fork/execs the vendor CLI to round-trip the control socket. It was observed `unhealthy` on 2026-09-02 (~22:55Z) and healthy again shortly after; **the cause was not captured** — Docker keeps only the last 5 health-log entries and all five were exit 0 by the time it was inspected. The structural problem stands regardless of that one event: a probe that spawns processes fails whenever the container cannot fork, which this stack has already suffered (ClickHouse at pids.max, 2026-08-15, `healthy`→`unhealthy` while serving perfectly — the reason `check_pid_capacity` exists). On the ingest EDGE a false `unhealthy` sends an operator to restart the thing devices are logging to. | false `unhealthy` indistinguishable from real failure | **FIXED 2026-09-02.** Replaced with a socket-level probe: a `/dev/tcp` connect to :514 (bash builtin, no second binary fork/exec'd) plus a `/proc/net/udp`+`udp6` bound-socket check for the UDP lane, which cannot be connect-tested. Uses `CMD` + explicit `bash` because `/bin/sh` in this image is **dash** and has no `/dev/tcp` (verified). Verified live against the running container including negative controls (unlistened TCP port and unbound UDP port both fail). |
| **G5** | On TLS installs the external watchdog probed OpenSearch at `https://localhost:9200`, but the wire cert's SANs are `DNS:opensearch` + the SPIFFE URI — **no `localhost`** — so every OpenSearch check failed hostname verification (curl exit 60) and reported `OPENSEARCH_UNVERIFIABLE`, "BLIND this run", on every run since the TLS cutover. | the entire search tier was unwatched by the one layer that survives the stack dying, and the log said "TLS/auth mismatch?" — a guess, not a diagnosis | **FIXED 2026-09-03.** Probe host changed to `opensearch` (in-SAN, resolves via compose DNS); **never** `-k`. Added an evidence-keyed self-test that classifies a blind result as TLS_HOSTNAME / TLS_CA / AUTH / UNREACHABLE / UNCLASSIFIED from the curl exit code and HTTP status instead of guessing. Regression-tested in `tests/test_watchdog_transitions.py`. **Unblinding it immediately surfaced two real, previously invisible problems — see below.** |
| **G4** | The `notify` package has no digest/rollup channel, so the `watch` tier surfaces on the status boards and in `ALERTS`, but is not mailed as a daily summary. | warning-tier findings need someone to look | Noted; a digest channel would be a `notify/` change |

## Deliberate non-goals

* **No new custom probes.** The watchdog gained exactly four checks (three
  consumer-group — two membership, one router consumption added for tracker
  353 — and one heartbeat). Everything else reuses metrics that already
  existed.
* **No rule per service.** One rule *pattern* per lane, parameterised with
  `by (consumergroup)` / label selectors, so a lane added tomorrow is covered
  without anyone remembering to write a rule.
* **No paging on tier-2.** A degraded dashboard is not worth a 3 a.m. phone
  call, and pretending otherwise is how the pager gets muted.
* **No healthcheck that fails on engine liveness (D2).** `/healthz` stays 200;
  layer D acts on the evidence instead (see "Who acts" above).
* **No auto-remediation in the watchdog (D3).** It reports; the restart policy
  and the engine's own exits act.

## Surfaced by this work (pre-existing, owner attention)

Unblinding the checks above turned up conditions that were real the whole time
and simply had nothing watching them. None is caused by this change:

* **The newest OpenSearch snapshot is `PARTIAL`** — some shards were not
  captured, so a restore from it would be incomplete. The backup exists; it is
  not a backup you can rely on.
* **`docker-hygiene` cron has been dead for 17 days** with the disk at **90%**.
  OpenSearch sets every index read-only at 95% and ingestion stops with no
  error (`OpenSearchFloodStageBlock`, and the 2026-06-10 outage mode).
* **The api reports no git SHA** — it was built without `GIT_SHA`, so the
  build-drift check cannot tell which source the running binary came from.
