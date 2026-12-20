# Runbook — "the engine is not consuming"

**Symptom class:** a pipeline service is *running and healthy* and is *doing no
work*. Nothing is obviously broken. The UI shows an honestly empty incident
list, which reads as "a quiet network".

**Alerts that route here:** `CorrelationConsumerDead`, `CorrelationLagGrowing`,
`CorrConsumerNotRunning`, `CorrConsumerRestartLoop`, `RouterConsumerDead`,
`RouterConsumerLagGrowing`, `RouterConsumerWedged`, `IngestPipelineSilent`, `NMSIngestSilent`,
`NMSIntegrationDown`, `ClickHouseWritesRejected`, `AlertDeliveryBroken`,
`PlatformAlertsReachNobody`, `CorrEvidenceLaneNotGrounded`, `CorrProbeLaneFlatlined`.

---

## 1. What happened on 2026-09-02 (why this file exists)

Between **19:04 and 22:10 UTC the correlation engine's Kafka consumer never
started.** Its `subscribe()` raised `TopicAuthorizationFailedError` and then
`UnknownTopicOrPartitionError` on the **optional** `netops.security` topic, and
that abandoned the *whole* 14-topic subscription. For three hours the engine
correlated nothing.

Every control that should have caught it was green:

| Control | What it said | Why it was wrong |
|---|---|---|
| container healthcheck | `healthy` | It polls the `:8094` sidecar, a daemon **thread** that outlives the consumer *by design* (tracker 174: a busy loop must not read as a dead service). |
| `scripts/stack-watchdog.sh` | green | It checked services running/healthy, `:8000`, and api liveness. None of those distinguishes *running* from *doing work*. |
| `vmalert` | `CorrProbeLaneFlatlined` fired at 19:18 | Delivered **nowhere**. vmalert shipped with `-notifier.blackhole`; 13 alerts were firing, some since 2026-08-27, and not one had ever been delivered. |

`kafka-exporter` had the proof in VictoriaMetrics the entire time —
`kafka_consumergroup_members{consumergroup="netops-correlation"}` was `0` and
the group's lag climbed to ~23k — and **no rule read it**.

A near-identical incident on **2026-08-16** hit `vector-router` *and*
correlation for ~80 minutes: a `data/kafka` wipe emptied the KRaft ACL store,
every non-super-user principal was denied, lag froze, and every container
stayed `healthy`.

**The lesson, in one line:** *"the container is up" and "the process is
consuming" are different claims, and only the second one matters.*

---

## 2. The three layers that now cover it

Each layer works **without the other two**. That is the design requirement, not
a nicety — the 2026-09-02 outage is what one-layer coverage looks like.

| # | Layer | Where | Fails when | Independent of |
|---|---|---|---|---|
| 1 | **vmalert rules** | `src/config/rules-scale-slo.yaml`, group `engine-liveness` | rules are wrong, or vmalert is down | the api |
| 2 | **Delivery** | vmalert `-notifier.url` → `POST /api/internal/vmalert/api/v2/alerts` → `notify.Dispatcher` | the api is down, or the token is wrong | — (this is the layer that was missing entirely) |
| 3 | **External watchdog** | `scripts/stack-watchdog.sh`, `ENGINE_CONSUMER_CHECK` block → ntfy | the host is dead (healthchecks.io dead-man's-switch catches that) | **the whole stack**, including its own alerting |

Layer 3 exists because *a stack cannot report its own death*. It queries
VictoriaMetrics directly and pages over ntfy, which is deliberately not one of
the platform's own notifiers.

**What each layer does about it (owner decisions D2–D4, 2026-12-12):**

* **None of them restarts anything.** The watchdog is detect-only (D3): it never
  starts, restarts or stops a container — `tests/test_watchdog_transitions.py`
  pins that. The only thing that restarts the engine is the engine itself (the
  exits in §3.2.1–3.2.2) plus Docker's restart policy.
* **`/healthz` keeps answering 200 (D2, tracker 174).** The container
  healthcheck must not turn a busy engine into a restart; the engine's own
  progress deadline (§3.2.2) is what acts on a wedge.
* **A standing page is re-announced, from two independent places (D4).** Layer 2
  re-pushes a still-firing `tier: page` alert once per cool-down
  (`VMALERT_WEBHOOK_COOLDOWN`, 30 min), because vmalert re-sends it every
  evaluation. Layer 3 re-pushes `⏰ NetOps STILL DOWN` every 30 min
  (`WATCHDOG_REMIND_INTERVAL_S`) while a page-class problem stands, and pauses its
  reminders while ntfy refuses pushes (429 or failure: 5 min doubling to 2 h, or
  the server's `Retry-After`). Neither reads the other's state, so either one
  still reminds when the other is the thing that is down. On 2026-12-09 the one
  watchdog push was buried among ~72 flap transitions and never repeated.

### The heartbeat (how layer 2 proves itself)

`AlertingHeartbeat` fires **always** (`expr: vector(1)`, `severity: info`,
`tier: heartbeat`). The api's receiver recognises it by name, records the
arrival time in `netops_alert_webhook_heartbeat_timestamp_seconds`, and
deliberately does **not** fan it out to any channel — a heartbeat on your phone
every 30 minutes is pure noise.

A fresh timestamp is end-to-end proof of
`vmalert evaluates → notifier delivers → api receives`. **Its absence is the
alarm**, and it is checked in two independent places: `AlertDeliveryBroken`
(in-stack) and the watchdog (over its own channel — because an alert about
broken alert delivery obviously cannot rely on alert delivery).

### Where an alert goes (two audiences, two routes)

| Alert class | Route | Destination | Depends on |
|---|---|---|---|
| **Platform self-health** — everything vmalert sends through the receiver (layers stack/host/clickhouse/platform, the four page conditions, the warning tier) | `internal/alertwebhook` host route, destinations from `internal/platformalert` | the channels set on **Platform → Platform alerts** in the web console: ntfy and/or Twilio SMS, by tier (default: pages to every enabled channel, the warning digest to ntfy only — SMS costs money). Configured in the GUI only since 2026-11-11 (owner decision); `PLATFORM_ALERTS_NTFY_*` is retired and ignored (one boot WARN names it), and `WATCHDOG_NTFY_TOPIC` is no longer a fallback | the platform-global setting, cached in memory as the last good copy (an unreadable store keeps it in force and is loud). Independent of the product notification channels |
| **Product / tenant** — monitor rules, BGP watch, per-tenant security findings | `notify.Dispatcher` | the channels configured in Settings → Notification channels | operator configuration; still **refuses** the watchdog topic (watchdog independence, #101) |

Tier → push priority on the host route: `tier: page` → **high**, everything
else firing → **default**, a resolution → **low**. The `AlertingHeartbeat` is
**never** pushed — it exists for the freshness probe, and a heartbeat on the
phone every 30 minutes is how a pager gets muted. Delivery is counted in
`netops_alert_webhook_pushed_total{route="host_monitoring",tier}` and
`netops_alert_webhook_push_failures_total{route,reason}`
(`reason="not_configured"` means no channel is configured at all — see
`netops_alert_webhook_host_route_enabled`; a tier the administrator routed
nowhere on purpose is counted in `netops_alert_webhook_host_unrouted_total`
instead). The configuration's own health is `netops_platform_alert_*`
(`store_readable`, `store_ever_read`, `page_routed`, `sms_budget_remaining`).

A resolution is not pushed when vmalert reports it. It is held until the
recovery catalogue (`src/config/alert-recovery.json`) proves the component
recovered on two checks about 30 s apart (governance policy 1). A dead
exporter therefore keeps its page open instead of sending an all-clear. Held
resolutions: `netops_alert_webhook_resolves_held`; the reason each is held:
`netops_alert_webhook_resolve_withheld_total{reason}`. After an api restart the
holds are gone and those pages stay open: resolve them in the paging system.

SMS cap: at most `max_per_hour` text messages an hour across all recipients
(default 10, one message per recipient, set on the page), half of it reserved
for pages. Past the cap the SMS is refused locally
(`reason="budget_exhausted"`, an ERROR line for a page) while ntfy still
carries the page.

Platform alerts still reach the product dispatcher as well, unchanged; the host
route is an **additional** destination with the same cool-down, so nothing
buzzes twice. One exception (tracker 314, 2026-11-23): a page or resolution
push that reached **no** host channel — every target failed its retry ladder,
was refused by its push budget, or found the queue full — releases its own
cool-down, so the next vmalert resend after 2 minutes retries the host route
(`netops_alert_webhook_host_released_total`,
`netops_alert_webhook_host_redelivered_total`). Product channels are not
re-sent, and one channel reaching the operator keeps the full cool-down.

**Both routes share ONE push budget, keyed by the push SERVER (2026-09-03).**
ntfy.sh rate-limits per **source IP**, not per topic, so the product channel and
the platform host route spend one allowance. They now draw from one bucket per
server host, and the page reserve is honoured across both:

| Sender | What may spend the page reserve | Retries against `429` |
|---|---|---|
| `internal/alertwebhook` host route | `tier: page` (the four page conditions) and the **resolution** of a page | up to 4, capped backoff + jitter, honours `Retry-After` |
| product ntfy channel (`notify/ntfy.go`) | severity `critical` on a channel configured as a **pager** (`min_severity = critical`) — a critical on a channel gated at `warning`/`info` is a *feed* and may not | **one** bounded retry for a page, **none** for anything else |
| product ntfy channel, non-429 4xx | — | none (a bad token will not fix itself) |
| any sender, local budget refusal | — | none (the request was never made) |

Metrics: `netops_notify_push_budget_remaining{server}` and
`netops_notify_push_budget_refused_total{server}` are the per-server view (the
one to watch); `netops_alert_webhook_push_budget_remaining` is the same bucket
seen from the host route. `PLATFORM_ALERTS_PUSH_BUDGET` and
`PLATFORM_ALERTS_PUSH_BUDGET_PAGE_RESERVE` keep their names and now govern that
**shared, per-server-host** allowance rather than one route's topic; a negative
budget still disables the guard for a self-hosted server with no limits.

**A deploy no longer re-pages what was already paged (2026-09-03).** The
in-API rules engine's "already notified" record used to live in memory only, so
every api restart made every still-firing alert look brand new and paged for it
again — two deploys in an hour produced exactly that burst, which is what
exhausted the push budget above. The record is now persisted per tenant in
`ALERT_NOTIFY_STATE_FILE` (default `/data/alert_notify_state.json`,
`alerts/notifystate.go`): a still-firing alert is **not** re-notified after a
restart, an alert that cleared while the api was down **is** resolved once on
the first tick, and the boot log says how many records were restored. Deleting
that file is safe — the cost is one duplicate notification per still-firing
alert.

**Warnings do not buzz individually (2026-09-03).** ntfy.sh's free public server
rate-limits per topic/IP and started answering `429` here while chronic warnings
were each spending a push — budget a real page needs. The `page` tier and the
resolution of a page stay immediate (and a page now retries on 429/5xx with
capped backoff + jitter, honouring `Retry-After`); everything else is folded
into a **digest** sent at most once per
`PLATFORM_ALERTS_WARNING_DIGEST_INTERVAL` (default `30m`), including any warning
that resolved inside the window. An hourly token budget
(`PLATFORM_ALERTS_PUSH_BUDGET`, default 30) reserves
`PLATFORM_ALERTS_PUSH_BUDGET_PAGE_RESERVE` (default 10) tokens that only a page
may spend. So a *missing* warning push within the window is expected behaviour,
not a delivery fault — see `netops_alert_webhook_digest_alerts_total` and
`docs/runbooks/engine-liveness-matrix.md` for the full per-tier table.

---

## 3. Triage — in this order

> **Did a deploy just add or change a lane?** Then start at
> [`upgrade-bootstraps.md`](upgrade-bootstraps.md) instead. A lane can be
> *silent* rather than *stalled*: on 2026-09-03 the security-findings lane wrote
> nothing because `netops-secfindings-*` was missing from the `netops_writer`
> OpenSearch role — every bulk write 403'd on `indices:admin/create`, Vector
> dropped the batch as non-retriable, and there was no lag, no rejected-doc
> counter and no red healthcheck to see. That file lists every bootstrap an
> upgraded stack must re-run (Kafka ACLs, kafka-init, opensearch-security-init,
> index templates, ISM) and the one-command read-only audit
> (`bash scripts/bootstrap-opensearch.sh --verify`).

### 3.1 Is it consuming? (30 seconds, no guessing)

```bash
# Broker's view: does the group have members? 0 = not consuming.
docker exec "$(docker ps -qf label=com.docker.compose.service=victoria)" \
  wget -qO- --timeout=5 \
  'http://127.0.0.1:8428/api/v1/query?query=kafka_consumergroup_members'

# Ground truth from the broker itself (works with no exporter):
docker compose -f deployment/docker/docker-compose.yml exec kafka \
  /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:9092 \
  --describe --group netops-correlation
```

Read `--describe` carefully:

* **`Consumer group has no active members`** → the consumer is not joined.
  Continue to §3.2.
* **members present, `LAG` large and not falling** → joined but not draining.
  Go to §3.4.
* **`CURRENT-OFFSET` blank / `-`** → the group has never committed. This is a
  first-boot or post-wipe bootstrap problem: §3.3.

### 3.2 Why did the subscription fail?

```bash
docker compose -f deployment/docker/docker-compose.yml logs --tail=200 correlation \
  | grep -Ei 'TopicAuthorizationFailed|UnknownTopicOrPartition|GroupAuthorizationFailed|subscribe'
curl -s localhost:8000/../healthz   # or: docker exec <correlation> wget -qO- 127.0.0.1:8094/healthz
```

`/healthz` now carries `status`, `health_reasons` and `consumer.subscription`,
and the engine exports `corr_consumer_running`,
`corr_consumer_start_failures_total`, `corr_consumer_restarts_total`,
`corr_required_topic_unavailable{topic,reason}` (+ the always-published
`corr_required_topic_unavailable_count`) and
`corr_evidence_topic_dropped{topic,reason}`. **These name the exact topic and
error.** Two shapes:

* **authorization** (`TopicAuthorizationFailedError`) → §3.3, ACLs.
* **missing topic** (`UnknownTopicOrPartitionError`) → §3.3, `kafka-init`.
  Broker auto-create is **OFF by design** (SEC-006.1), so a missing topic never
  fixes itself.

> Since the 2026-09-02 fix, an **optional** `CORR_EVIDENCE_TOPICS` lane failing
> no longer takes the subscription down: it is dropped, re-probed, and reported
> via `corr_evidence_topic_dropped` / `CorrEvidenceLaneNotGrounded` (warning,
> not a page). Only a **REQUIRED** lane is fatal.

> Since tracker 309 a **REQUIRED** lane the broker refuses is named the same
> way: `corr_required_topic_unavailable{topic,reason}` /
> `CorrRequiredLaneUnauthorized` (warning — the *page* for the outcome is
> `CorrConsumerNotRunning` / `CorrelationConsumerDead`, and there are still only
> four page conditions). `consumer.subscription.required_unavailable` on
> `/healthz` is the same map, and `consumer.subscription.principal` is the
> identity the broker refused — the string to grep for in
> `kafka-acls --list`. `scripts/deploy-qualify.sh`'s **Q1b** fails a deploy on
> it, and the gauge is retracted the instant `start()` succeeds, so a firing
> alert always means "right now".

### 3.2.1 No lane fault, no restart loop — the supervisor itself stopped (2026-12-09 shape)

**What it looked like.** The consumer group had 0 members for 2 h, but there was no
`TopicAuthorizationFailed`, no repeating `consumer failed; restarting` line, and
`corr_consumer_start_failures_total` / `corr_consumer_restarts_total` were flat.
`/healthz` answered 200 (it always does, tracker 174). The engine's Kafka supervisor
`consume()` had *ended*: aiokafka 0.11.0's `Fetcher.close()` raised a stray
`CancelledError` into `consumer.stop()` after a connection failure, the supervisor took it
for a shutdown, and nothing awaited the task until shutdown.

**Since the fix this shape cannot stay silent:**

* a stray `CancelledError` is a counted consumer failure and the round restarts:
  `corr_consumer_stray_cancel_total{site}` rises, and the log has
  `stray CancelledError at consumer <site> — nobody cancelled the supervisor`.
  An occasional `site="stop"` after a broker blip is the known aiokafka 0.11.0 defect,
  absorbed. A steady climb means the broker connection keeps failing: go to §3.2 / §3.4.
* if any engine loop task (`consume`, `engine_loop`, `batch_flush_loop`, …) still ends
  while the process is serving, the engine logs
  `lifespan task <name> ENDED outside shutdown (…)`, dumps every thread's stack to stderr
  and exits with code **70**. Docker's restart policy restarts it. Look for it with:

  ```bash
  docker compose -f deployment/docker/docker-compose.yml logs --tail=500 correlation \
    | grep -E 'ENDED outside shutdown|stray CancelledError|Current thread|Thread 0x'
  docker inspect -f '{{.RestartCount}} {{.State.ExitCode}}' "$(docker ps -aqf label=com.docker.compose.service=correlation)"
  ```

  A rising restart count with exit code 70 is a crash loop with a named task. Read the
  CRITICAL line and the stack dump under it before restarting anything by hand.
* `/healthz` carries `consumer_down_s` (seconds since the consumer last stopped running,
  0 while running) and `/metrics` carries `corr_consumer_down_seconds`. A value that keeps
  growing while the process is up is this file's whole subject.

**Live forensics with SIGUSR1 (read-only, the engine keeps running).** The engine dumps
every thread's stack (from C, so it answers even when the event loop is wedged) and every
asyncio task with its await chain (once the loop turns):

```bash
# Host PID of the python process (the container's PID 1 is docker-init, not python).
docker top "$(docker ps -qf label=com.docker.compose.service=correlation)" -o pid,args
sudo kill -USR1 <python pid>
docker compose -f deployment/docker/docker-compose.yml logs --since=1m correlation
```

Do **not** use `docker kill -s USR1` / `docker compose kill -s USR1`: a `docker kill` with
a signal sets Docker's manual-stop flag, so the container is not restarted after the next
reboot (the 2026-11-23 vmauth `STRANDED_SERVICE`, see `scripts/stack-watchdog.sh`).

### 3.2.2 Joined, "running", and not moving — the intake progress deadline (D1, 2026-12-12)

The supervisor in §3.2.1 guarantees the intake never *ends* silently. The engine also
has a **progress deadline** for the intake that does not end but stops *moving*: a handler
await that never returns, an aiokafka fetcher that stopped fetching, a rejoin that never
completes, an event loop that stopped turning.

**Progress** is any of: a record handled (handler returned, offset in the commit ledger); a
fetch round completed for the assignment (`AIOKafkaConsumer.last_poll_timestamp` changed —
aiokafka stamps every successful fetch response, **including an empty one**, so an idle topic
is progress); a supervision round begun (each `consumer.start()` attempt). A record whose
handling began and has not finished means no progress since it began, however busy the other
partitions are. Not armed: deadline 0, shutdown, before supervision starts, or a replica that
holds zero partitions after an assignment (`CorrelationReplicaIdle` owns that).

If none of that happens for `CORR_INTAKE_DEADLINE_S` (default **300 s**) and a bootstrap
server accepts a TCP connection, the engine logs

```
CRITICAL correlation event=intake_progress_deadline since_progress_s=… deadline_s=300 consumer_running=… handling_record=… exit_code=75 — …
```

dumps every thread (faulthandler) and every asyncio task's await chain (when the loop still
turns, bounded at 5 s), and exits **75**. Docker's restart policy restarts it; the fresh
engine replays from the last committed offset and dedup absorbs the overlap. The check runs
on its own thread (`intake-deadline`), so a wedged event loop is covered too.

**A Kafka outage does not trip it:**

| Outage shape | What happens |
|---|---|
| Consumer not running (start() failing) | Every supervision round is progress; a failing round is bounded (start 90 + diagnosis 15 + stop 30 + backoff ≤ 60 s = 195 s < 300 s). The engine stays up in its own retry loop however long the outage lasts; `CorrConsumerNotRunning` pages. |
| Consumer running, broker gone (TCP refused / timing out) | Fetch rounds stop; at the deadline the TCP probe fails, so the state becomes `deferred_broker_unreachable` (`corr_intake_deadline_deferred_total` rises, one ERROR `event=intake_deadline_deferred` per transition) and the engine stays up — a restart cannot cure an absent broker. When the broker returns, fetching resumes and the state is `progressing` again. |
| Broker answers TCP, our intake still does not move | That is the wedge: exit 75. The restarted engine is then in row 1 or healthy. At most one restart per outage. |

**Reading it:**

```bash
docker inspect -f '{{.RestartCount}} {{.State.ExitCode}}' "$(docker ps -aqf label=com.docker.compose.service=correlation)"
docker compose -f deployment/docker/docker-compose.yml logs --tail=2000 correlation \
  | grep -E 'event=intake_|Current thread|Thread 0x|--- task '
```

Exit **75** = this deadline; exit **70** = a loop task ended (§3.2.1). `/metrics` carries
`corr_intake_since_progress_seconds` (time since progress, as last judged),
`corr_intake_deadline_seconds`, `corr_intake_deadline_state{state}` and
`corr_intake_deadline_deferred_total`; `/healthz` carries the same under `intake` and still
answers 200 (D2). A restart count that climbs every ~5 min with exit 75 and the broker up is a
repeating wedge: the thread and task dump under each CRITICAL line names where it sat — read
it before anything else. `CORR_INTAKE_DEADLINE_S=0` disables the deadline (TAC only); the engine
warns at start-up when the deadline is not longer than one failing supervision round.

### 3.3 Bootstrap: ACLs and topics

Both are **idempotent** — safe to re-run, safe after every rebuild, and safe
after a `data/kafka` wipe (which is exactly when they are needed, because the
KRaft ACL store *is* the authorization state and a wipe empties it).

```bash
cd deployment/docker

# 1. ACL matrix. The script lives in the repo, not in the image; on a non-TLS
#    lab broker there is no /acls mount, so PIPE it in rather than exec a path
#    that may not exist.
docker compose exec -T kafka sh -s < kafka/apply-acls.sh
#    (TLS deployments: it auto-detects /tmp/kafka-tls/admin.properties and uses
#     the mTLS listener kafka:9094. install.py runs it after TLS phase B.)

# 2. Canonical topics. kafka-init is a `restart: "no"` one-shot in the
#    embedded-bus profile; re-running it re-creates nothing that exists.
docker compose --profile embedded-bus up kafka-init

# 3. Verify — the ONLY step that proves anything.
docker compose exec kafka /opt/kafka/bin/kafka-consumer-groups.sh \
  --bootstrap-server localhost:9092 --describe --group netops-correlation
docker compose exec kafka /opt/kafka/bin/kafka-topics.sh \
  --bootstrap-server localhost:9092 --list | grep '^netops\.'
```

Then let the consumer re-join (the supervisor retries on its own). **Restarting
the container is not the remedy** — without the bootstrap it reproduces the
same failure in a fresh process, which is what `CorrConsumerRestartLoop`
detects.

The full principal matrix (who may produce/consume what, and why goflow2 is
`ANONYMOUS`) is in the header of `deployment/docker/kafka/apply-acls.sh`.

### 3.4 Joined but not draining

Membership is not liveness. Work down in this order:

1. `corr_loop_lag_stalls_total` / `corr_loop_lag_max_ms` — event-loop
   starvation (`CorrelationEventLoopStalling`; known residual ~1.0–1.3 s,
   tracker 156).
2. Downstream persistence — `ClickHouseWritesRejected`,
   `CorrSignalRowsQuarantined`, `OpenSearchDocumentsRejected`,
   `VectorSinkBufferFilling`, `OpenSearchClusterRed`.
3. Per-partition lag skew — one hot tenant pins one partition, and more
   partitions will not move it.
4. `corr_consumer_revoke_commits_total{outcome!="ok"}` — rebalance churn.

**Do not** raise session/heartbeat/max-poll timeouts. That converts a visible
backlog into a silent one.

#### 3.4.1 vector-router: joined, records arriving, nothing committed (tracker 353)

`RouterConsumerWedged` (page) · watchdog `ENGINE_NOT_CONSUMING: router lane(s)
JOINED but NOT CONSUMING` · `deploy-qualify.sh` **Q2c** `STALLED` / `FROZEN`.

**The shape.** A `netops-router-*` group still has its member, the partition is
receiving records, and its committed offset does not move. Seen 2026-10-17
(`netops-router-applogs`, lag 22,643, Q2 "router consumers joined" PASSED) and
2026-10-30 (applogs, flows, snmptrap, ~30 h). Both followed an OpenSearch
flood-stage event.

**The mechanism, reproduced 2026-11-12** against the shipped image
(`timberio/vector:0.40.0-alpine`, the router's kafka source and
elasticsearch sink settings verbatim, a throwaway broker, a stub `_bulk`
answering `503 OpenSearch Security not initialized.`):
while the sink is retrying, the router process stalls long enough for the broker
to expire its session; librdkafka logs `SESSTMOUT … revoking assignment and
rejoining group`, the revoke-time commit fails with
`Unable to update consumer offset … AssignmentLost (Local: Group partition
assignment lost)` — **that is the `kafka_offset_update` error in the
incident**, a symptom of the lost assignment, not its cause — and the member
rejoins. Vector's kafka source runs one task per partition; across that
revoke→assign it can come back owning a partition with no task reading it.
Upstream: [vectordotdev/vector#22006](https://github.com/vectordotdev/vector/issues/22006)
("On kafka consumer rebalance, Vector consumer stops consuming", 0.40.0, open;
users report it on 0.47, 0.49, 0.54 and 0.55, and the rdkafka bump in 0.44 did
not fix it). **Upgrading Vector (tracker 350) is not the fix for this.**
Vector's own lag gauge is also unreliable after the glitch
([#21134](https://github.com/vectordotdev/vector/issues/21134)), which is why
every check here reads the broker's offsets through kafka-exporter instead.

The wedge itself is intermittent: in 12 session expiries and 4 member-join
rebalances during 503 storms every partition resumed once the stub recovered,
which matches upstream's "randomly". That is why detection (below) does not
depend on reproducing it.

**The 503 class is not where data was lost.** In the same reproduction the
sink retried ~20 minutes of 503s (≈1.86 M document attempts) and discarded
nothing, while 20 seconds of `401` discarded 3,097 — Vector 0.40 classes
any 5xx and 429 as retriable (`src/sinks/elasticsearch/retry.rs`), bounded by
the router's pinned 43-minute envelope (`retry_attempts: 90`). What the sink
DOES discard (`vector_component_discarded_events_total{intentional="false"}`,
`VectorEventsDiscarded`) is a **non-retriable** answer — a 4xx other than 429
(401/403 while the security plugin is still loading its users and roles, 400
mapping rejections) or a batch that outlived the envelope. Vector 0.40 has no
option to retry a 4xx; the lane's own audit
(`bash scripts/bootstrap-opensearch.sh --verify`) and the role/ISM bootstraps
are the remedy for that class.

**First response.**

1. Rule out storage back-pressure first: `OpenSearchFloodStageBlock`,
   `OpenSearchClusterRed`, `VectorSinkBufferFilling`, `ClickHouseWritesRejected`.
   A blocked store freezes commits on purpose (#209: Kafka is the buffer) and
   restarting the router will not help.
2. With storage healthy, the router heals itself: `cx-lane-watch.sh` restarts
   vector-router within ~5 minutes of a wedge (container exit 75 + a
   `cx-lane-watch:` log line + a restart-count bump the watchdog reports). The
   page fires after ~20 minutes, so a page means the self-heal did **not**
   clear it — check `docker logs vector-router | grep cx-lane-watch`.
3. Restart vector-router. Acknowledgements are end-to-end (F-04), so the lane
   resumes from its last committed offset and nothing durably unwritten is
   skipped.
4. Re-run `scripts/deploy-qualify.sh --no-bootstrap`; Q2c must report every
   partition consuming or idle.

### 3.5 Alert delivery itself

```bash
# Is the receiver configured and being fed?
docker exec "$(docker ps -qf label=com.docker.compose.service=victoria)" \
  wget -qO- --timeout=5 \
  'http://127.0.0.1:8428/api/v1/query?query=netops_alert_webhook_enabled'
docker exec "$(docker ps -qf label=com.docker.compose.service=victoria)" \
  wget -qO- --timeout=5 \
  'http://127.0.0.1:8428/api/v1/query?query=time()-netops_alert_webhook_heartbeat_timestamp_seconds'

# What does vmalert think it is doing?
docker compose exec vmalert wget -qO- 127.0.0.1:8880/api/v1/alerts
docker compose logs --tail=50 vmalert | grep -i notifier
```

| Reading | Meaning | Fix |
|---|---|---|
| `netops_alert_webhook_enabled` absent | api predates the receiver, or is not scraped | upgrade / check the `netops-api` scrape job |
| `enabled == 0` | `VMALERT_WEBHOOK_TOKEN` unset → route not registered (fail-closed, by design) | set it in `deployment/docker/.env`; `scripts/install.py` generates it |
| `vmalert` will not start, compose says `environment variable "VMALERT_WEBHOOK_TOKEN" required by secret … is not set` | since D-16 (2026-09-03) the token reaches vmalert as a compose **secret file** (`-notifier.basicAuth.passwordFile=/run/secrets/vmalert_notifier_password`), not in the url userinfo — argv is disclosed verbatim by `docker inspect`. Compose refuses to materialise a secret from an unset variable, and says which one. | set `VMALERT_WEBHOOK_TOKEN` in `deployment/docker/.env` (`scripts/install.py` mints it on every install) |
| `enabled == 1`, heartbeat stale | vmalert down/wedged, flag reverted to `-notifier.blackhole`, or a token mismatch | check `netops_alert_webhook_unauthorized_total`; compare the token on both sides |
| `netops_alert_webhook_host_route_enabled == 0` | no channel receives page-tier platform alerts: they reach the configured product channels only, and an install with none configured is silent. The admin page shows a banner | configure a channel on **Platform → Platform alerts** and press **Send test**. Env does nothing here (`PLATFORM_ALERTS_NTFY_*` is retired) |
| `netops_platform_alert_store_readable == 0` | the saved platform alert settings could not be re-read (store down, vault unseal failure); the last good settings stay in force. At start-up the api falls back to the sealed on-host copy `data/platform_alert_route.lastgood.json` (`store_from_cache 1`, page shows "last copy kept on this server") so pages keep reaching the configured channels. `store_ever_read == 0` means neither could be read — opening the copy still needs the vault, the one dependency it cannot remove — so nothing is in force | fix the store / vault; the api retries the store and the copy every minute. If the record is beyond repair, re-enter it on the page and tick *Replace the saved settings* |
| **`PlatformAlertsReachNobody`** (page, condition 4 — the alerting path broken at its last hop) / watchdog **`PLATFORM_ALERTS_UNROUTED`** (critical) | the receiver is fed, but `netops_platform_alert_page_routed == 0` (no channel receives pages), `store_ever_read == 0` (nothing in force), or the routing gauge is absent from a scraped api. The rule waits `for: 15m`; the watchdog pages after 10 minutes at 0 and only once the gauge is older than that window — so a fresh install has time to be configured, and then pages through the watchdog's own ntfy **on purpose** | configure a channel on **Platform → Platform alerts** and press **Send test**; for `store_ever_read == 0`, fix Postgres / the vault. `PLATFORM_ALERT_ROUTE_CHECK=0` disables the watchdog block |
| `netops_alert_webhook_push_failures_total{reason="send_error"}` rising | the ntfy server/token or the Twilio credentials/numbers are wrong, or the provider is unreachable from the api (the page's **Send test** names which) | check the api log line `platform alert push to host monitoring FAILED` (it never carries the topic) |
| `..._push_failures_total{reason="rate_limited"}` rising | the ntfy server is refusing (429) even after the bounded retry ladder — the free public server limits per topic/IP | check `netops_alert_webhook_push_retries_total`; move to a self-hosted/paid ntfy, or lengthen `PLATFORM_ALERTS_WARNING_DIGEST_INTERVAL` |
| `..._push_failures_total{reason="budget_exhausted"}` rising | *we* refused locally: the hourly push budget is spent. Warnings stop at the page reserve; only a `tier="page"` refusal is logged at ERROR | inspect `netops_alert_webhook_push_budget_remaining` (`-1` = guard disabled); raise `PLATFORM_ALERTS_PUSH_BUDGET` only after confirming the server itself is not rate-limiting |
| `netops_alert_webhook_push_budget_remaining` pinned at the reserve | normal under a warning storm — warnings are being held back so a page can still go out | nothing; confirm with `netops_alert_webhook_digest_alerts_total` |

To deliberately turn delivery off, set
`VMALERT_NOTIFIER_FLAG=-notifier.blackhole` — that is the supported opt-out and
it makes `AlertDeliveryBroken` silent rather than lying.

### 3.6 NMS lane silent (`NMSIngestSilent` page, `NMSIntegrationDown` warning)

NMS controller data never crosses vector-aggregator: the api's poll runtime
produces straight to `netops.controller_events` and pushes controller metrics
to VictoriaMetrics. So `IngestPipelineSilent` (guarded on SNMP collectors)
cannot see an NMS-only tenant going dark — `NMSIngestSilent` is the same page
condition (2, "ingest silent") seen from the NMS lane (owner decision D4,
2026-10-24). It counts integrations that **have delivered before** and have
delivered nothing for `max(3 × poll interval, 15m)`; one page, the value is
how many. An integration that has never delivered only raises the
`NMSIntegrationDown` warning.

```bash
# WHICH integrations (VictoriaMetrics / vmui):
(time() - netops_nms_last_success_timestamp_seconds{job="netops-api"})
  > clamp_min(3 * netops_nms_poll_interval_seconds{job="netops-api"}, 900)
  and on(tenant_id, integration_id) netops_nms_ever_succeeded{job="netops-api"} == 1

# WHY — the per-stream result of their recent cycles:
sum by (tenant_id, integration_id, stream, result) (
  increase(netops_nms_poll_runs_total{job="netops-api",result!="ok"}[30m]))
netops_nms_circuit_open{job="netops-api"} == 1
increase(netops_nms_sink_failures_total{job="netops-api"}[30m]) > 0
```

| Result dominating | Meaning | First response |
|---|---|---|
| `auth_failed` | The controller refused the credential (rotated password, locked or expired service account). The breaker opened to stop locking the account further | Fix the credential in the integration, then **Poll now** — it probes at once instead of waiting out the cooldown |
| `unreachable` | No TCP/DNS path from the api to the controller | Routing / firewall / controller down; check from the api container |
| `timeout` | Connected but no answer inside the cycle deadline (`min(interval, NMS_POLL_DEADLINE)`) | Controller overloaded or hung; streams after it show `skipped_deadline` |
| `circuit_open` | Polling is suspended after 3 tripping cycles; one login probe follows each cooldown (≤ 30 min) | Fix the underlying class above; Poll now forces the probe |
| `ok` but the page holds | Data arrives but a correlation lane refused it | `netops_nms_sink_failures_total{lane="events"}` / `{lane="metrics"}` — the bus or VictoriaMetrics, see 3.3 |

The run history (per-stream status, migration 0064) is on the integration's
page in the UI. If the api itself is down these series go **absent**, not
frozen, and this page stays quiet — `ScrapeTargetDown` and the watchdog own a
dead api.

---

## 4. Prevention

* **`scripts/deploy-qualify.sh`** — run it after every `compose up`. It runs the
  bootstraps above and then *proves* the consumers joined, every router lane
  and the correlation group is actually **consuming** (Q2c: per partition, the
  committed offset advanced or there was nothing new to read — membership alone
  passed during the 2026-10-17 wedge), lag is draining, the
  aggregator and router are emitting, and no `TopicAuthorizationFailedError` /
  `UnknownTopicOrPartitionError` appears in the engine or router logs.
  `docker compose up` exiting 0 is not evidence of anything.
* **`docs/runbooks/engine-liveness-matrix.md`** — what "doing its job" means for
  every service, the metric that proves it, and which layer covers it.
* **`docs/runbooks/upgrade-bootstraps.md`** — the bootstraps an UPGRADED stack
  must re-run when a deploy adds a lane, and `deploy-qualify.sh`'s B4 audit that
  a lane is actually writable. A lane whose OpenSearch role was never updated is
  silent, not stalled: none of the consumer/lag checks above will see it.
* Never wipe `data/kafka` without re-running §3.3 immediately afterwards.
