---
title: Monitor Correlix itself
sidebar_label: Monitor Correlix itself
description: Send Correlix's own platform self-health alerts to ntfy or text messages from the Platform alerts page, and run the external watchdog that survives the stack dying.
page_type: task
sidebar_position: 6
---

# Monitor Correlix itself

Correlix has two alert audiences, and they are not the same people.

| Audience | What it carries | Where it goes |
|---|---|---|
| Platform self-health | Everything the rule evaluator sends through the alert receiver: engine liveness, ingest, bus, storage, host and platform layers. | The host-monitoring route on this page: ntfy and/or text messages, set up on Platform → Platform alerts. |
| Product and tenant alerts | Monitor rules, BGP watch, per-tenant security findings. | The configured [notification channels](/incident-response/notifications), unchanged. |

A tenant-facing channel can never be pointed at the operator's host-monitoring
topic or at the watchdog's topic, and the refusal that enforces that is
described under [Configure a notification channel](/incident-response/notifications).

## Why this is a route and not another channel

The product channel set is tenant-facing alert routing, with severity gates and
contact points. The host-monitoring route is the stack reporting on itself to
the operator, by tier. It is a different audience with a different policy, so it
has its own page and its own settings.

The route is set up in the web console only. There is no environment variable
for it: `PLATFORM_ALERTS_NTFY_TOPIC`, `PLATFORM_ALERTS_NTFY_SERVER` and
`PLATFORM_ALERTS_NTFY_TOKEN` were retired on 2026-11-11 and are ignored. If one
is still set, the api logs a warning at start-up and the page lists it.
`WATCHDOG_NTFY_TOPIC` is no longer a fallback destination either. It only stops
a product channel from reusing the watchdog's topic.

Until a channel is set up, the route is loud rather than quiet: the api logs that
platform alerts reach nobody, `netops_alert_webhook_host_route_enabled` reads 0,
and the platform administrator sees a banner.

## Before you begin

- The platform administrator account. Tenant and organisation administrators do
  not see this page.
- For ntfy: a topic you subscribe to on your phone. On the public
  `https://ntfy.sh` service the topic name is the only secret: anyone who learns
  or guesses it can read and publish your alerts. Mint a high-entropy name with
  `openssl rand -hex 16`, or run a self-hosted ntfy server with authentication.
  The server address must start with `https://`, and Correlix refuses a server
  on a private address unless the installation allows it (`SSRF_ALLOWED_HOSTS`).
- For text messages: a Twilio Account SID, auth token, a Twilio number to send
  from, and up to five numbers to text, all in international format such as
  `+14155550100`. Text messages cost money; see the limit below.
- `VMALERT_WEBHOOK_TOKEN` set, so the alert receiver exists at all. Without it
  the receiver is not registered and nothing reaches this route.

## Steps

### Step 1: open the page

Go to **Platform → Platform alerts**.

### Step 2: set up one or both channels

1. Under **ntfy**, turn it on, keep or change the server, enter the topic and,
   for a protected topic, the access token.
2. Under **Text messages (Twilio)**, turn it on and enter the Account SID, auth
   token, the number to send from and the numbers to text.
3. Choose what each channel receives: **Pages** (the four page conditions and
   the all-clear after each) and **Warning summary** (everything else, sent at
   most once per digest window). By default ntfy receives both and text messages
   receive pages only.
4. Select **Save**. The change applies at once, with no restart, and is audited.

Secrets are write-only. After saving, the page shows that a token is set but
never shows it. Leave a secret field empty to keep the saved value.

### Step 3: send a test

Select **Send test** for each channel. The page answers in plain words: sent,
credentials refused, rate limited, could not reach the service, or the service
refused the message. A test uses the saved settings, and a text message test
counts against the hourly limit.

### Text-message limit

At most the configured number of text messages leave per hour, across all
numbers (default 10, one message per number). Half of the limit is kept for
pages, so the warning summary can never use up what a page needs. Past the
limit, the text message is not sent and the api logs an error for a page; ntfy
still carries it if it is turned on.

### Tune the noise controls (install defaults)

These remain install-time defaults in `.env`:

1. `PLATFORM_ALERTS_WARNING_DIGEST_INTERVAL` is how often the accumulated
   warning tier may be summarised into a single push. It takes a Go duration such
   as `30m` or `1h`, and the compose default is `30m`.
2. `PLATFORM_ALERTS_PUSH_BUDGET` is the sustained outbound ntfy push allowance
   per hour for the push server, shared with the product ntfy channel. The
   compose default is `30`. A value of `0` or lower disables the guard, which is
   the escape hatch for a self-hosted ntfy with no limits of its own.
3. `PLATFORM_ALERTS_PUSH_BUDGET_PAGE_RESERVE` is how many of those tokens only a
   page may spend. The compose default is `10`, clamped into `[0, budget-1]`.

An invalid duration or a non-numeric count falls back to the default and logs a
warning. A typo never silently turns the digest off.

### If the saved settings cannot be read

The api keeps the last settings it read and retries every minute;
`netops_platform_alert_store_readable` reads 0 and the page says so. If the
settings cannot be read when the api starts, it uses the sealed copy it keeps on
the server (`data/platform_alert_route.lastgood.json`), so pages still reach your
channels. Opening that copy still needs the vault. If neither can be read,
nothing is in force: re-enter the settings and tick **Replace the saved
settings** to overwrite the unreadable record.

### When platform alerts reach nobody

If no channel receives pages, or nothing could be read, for 15 minutes, the
`PlatformAlertsReachNobody` page rule fires, and the external watchdog pushes a
`PLATFORM_ALERTS_UNROUTED` alert over its own ntfy topic after 10 minutes. A fresh
install that never sets up this page therefore pages through the watchdog. That
is intended: set up a channel.

## Result

Platform self-health alerts arrive on the channels you chose, classified by tier.

| Tier | What it is | Priority | How it is sent |
|---|---|---|---|
| `page` | One of the eleven `tier: page` rules. | High | Pushed immediately, and retried. Sent again every 30 minutes while it keeps firing. |
| `resolved` | The resolution of any alert, once its recovery is proven. | Low | Pushed when the recovery is proven (about a minute after the rule clears), if it resolves a page. |
| warning | Every other firing alert. | Default | Folded into the periodic digest. |

The lock-screen title leads with the tier and the rule name, because the first
two words decide whether you get out of bed. The body repeats the rule and
summary, then a fixed, ordered set of labels: `severity`, `layer`, `rule_layer`,
`tier`, `service`, `instance`, `job`, `consumergroup`, `container`. The list is
fixed rather than "every label", because an unbounded label dump makes the one
line that matters unreadable.

### Reminders while a page keeps firing

A page that is still firing is sent again once every 30 minutes until it
resolves. The rule evaluator re-sends a firing alert on every evaluation, and
the receiver lets the same alert through once per cool-down
(`VMALERT_WEBHOOK_COOLDOWN`, install default `30m`). A longer cool-down means
fewer reminders.

### When an alert ends

A rule that stops matching is not proof of recovery: it also stops matching
when its data stops, for example when the component that reports the metric
is itself down. So Correlix does not send the all-clear when the rule clears.
It first checks, twice, about 30 seconds apart, that the component is reported
again in a healthy state. Only then is the all-clear pushed and the paging
incident closed.

- Until then the page stays open, and nothing is sent.
- If the condition comes back in the meantime, it is the same alert. You are
  not paged again.
- How each rule's recovery is proven is in `src/config/alert-recovery.json`.
  A rule listed as `manual` (`AlertingHeartbeat`, `DataRulesNotApplied`,
  `LogIngestRateDegraded`) never closes on its own. Resolve it in your paging
  system once you have checked it.
- After a restart of the api, alerts whose recovery was still being checked
  stay open. Resolve them in your paging system.

`netops_alert_webhook_resolves_held` counts the alerts waiting for proof, and
`netops_alert_webhook_resolves_held_oldest_seconds` gives how long the oldest
has waited.

The external watchdog sends its own reminders over its own topic (see below).
The two do not depend on each other, so you are still reminded when the stack
itself is what is down.

### What never reaches this route

- **Anything naming a tenant.** An alert carrying `tenant`, `org`, `customer`,
  `account` or their variants is dropped and logged. This is platform-global
  plumbing, and one tenant's identity on every operator's phone is a
  cross-tenant disclosure.
- **Anything naming a customer network object.** An alert with no platform
  `layer` stamp that nevertheless carries `device`, `interface`, `peer`,
  `circuit` or a similar label is customer telemetry. It belongs to the
  tenant-scoped RCA policy lane, and it is dropped here.
- **The heartbeat.** `AlertingHeartbeat` always fires and is never routed to a
  person. It stamps `netops_alert_webhook_heartbeat_timestamp_seconds`, which is
  the only end-to-end proof that the delivery chain works. Paging an operator
  every cool-down to say the pager works is how a pager gets muted.

### How delivery is bounded

Delivery is asynchronous. The evaluator's POST does not wait on an external
push: a single batch can carry hundreds of alerts and the evaluator retries
anything slow, so a blocking push turns into a self-inflicted request storm.

- The push queue is bounded at 256 jobs. Beyond it, a job is dropped, counted and
  logged rather than blocking the request or growing without limit.
- Only the page tier retries: one send plus four retries, with exponential
  backoff from 2 seconds, each wait capped at 30 seconds and the whole delivery
  capped at 2 minutes. The server's own `Retry-After` wins when it sends one.
  Backoff carries jitter so two api instances sharing a topic do not retry in
  lockstep.
- A digest is never retried. It is re-sent next window with the accumulated
  content, so a retry would spend the budget the digest exists to protect for no
  new information.
- Title and tag text ride HTTP headers, so CR, LF and every other control or
  non-ASCII byte collapses to a space before the request is built. That closes
  header injection from a rule annotation.
- A transport error is scrubbed of the request URL before it is logged, because
  the topic is a credential.
- A page that is refused or never lands is logged at error level, not warning.
  Nobody was told about a page-worthy condition, and that log line is the only
  remaining trace.

## The external watchdog

The watchdog is set up on the host, not on the Platform alerts page, on purpose:
it is the layer that must keep working when the whole stack is down.

`scripts/stack-watchdog.sh` runs outside the stack, from cron, once a minute. It
is the only layer that survives the whole stack dying, and it is deliberately
independent of the stack's own notifiers, because they cannot report their own
death.

Each run:

1. Checks that every compose service is running, and healthy where a healthcheck
   exists.
2. Probes the console on `:8000` and the api liveness endpoint.
3. Queries the metric store directly for consumer-group membership on the
   correlation group and every `netops-router-*` lane, and for the age of the
   alert-delivery heartbeat. Set `ENGINE_CONSUMER_CHECK=0` to disable that block.
4. Pings the healthchecks.io URL when healthy. If the host or its network dies,
   the pings stop and healthchecks.io alerts you off-host. That is the
   dead-man's-switch.
5. Pushes an ntfy notification on a state transition, up to down and down to up,
   tracked per problem class. A sustained outage produces one push, not one per
   minute, and a standing advisory problem can no longer swallow the push for a
   new critical one.
6. Sends a reminder, **NetOps STILL DOWN**, every 30 minutes while a page-class
   problem stays open. Page-class problems are: the engine not consuming, log
   ingest stalled, ClickHouse unreachable, alert delivery broken or reaching
   nobody, the api not answering, and the console down. A stopped supporting
   service, such as the dashboards, is announced once and not repeated.

If ntfy refuses a push, for example with HTTP 429 from the public server's rate
limit, the watchdog pauses its reminders: 5 minutes, doubling after each further
refusal up to 2 hours, or longer when the server asks for it with `Retry-After`.
A push that gets through resets the pause. The watchdog never queues reminders
during a pause, so it cannot make the rate limiting worse. A new problem is
still pushed immediately.

### The watchdog only reports

The watchdog never starts, restarts or stops a container. It tells you what is
wrong and how to fix it, and you, or the container's own restart policy, act on
it. A watchdog that restarted services would race Docker's restart policy,
undo a stop you made on purpose, and destroy the evidence you need. The only
change it ever makes is to reclaim Docker build cache when the disk passes the
prune threshold.

Configuration lives in `scripts/stack-watchdog.env` beside the script, or in
`/etc/correlix/stack-watchdog.env` on a packaged install. The sibling file wins
when both exist, and `WATCHDOG_ENV` overrides both. No secrets are baked into
the script.

| Variable | What it sets |
|---|---|
| `NTFY_TOPIC` | The topic phone pushes go to. Required for any ntfy delivery. |
| `NTFY_SERVER` | A self-hosted ntfy server. Defaults to the public service. |
| `NTFY_TOKEN` | Bearer token for an authenticated server. |
| `HC_PING_URL` | The healthchecks.io ping URL. Blank disables the dead-man's-switch. |
| `WATCHDOG_WEBHOOK_URL` | A generic webhook posted on every up-to-down and down-to-up transition. |
| `WATCHDOG_SERVICES` | Overrides the compose services checked. |
| `WATCHDOG_REMIND_INTERVAL_S` | Seconds between reminders while a page-class problem stays open. Default `1800`; `0` turns reminders off. |
| `WATCHDOG_NTFY_BACKOFF_BASE_S` | First reminder pause after a refused push. Default `300`. |
| `WATCHDOG_NTFY_BACKOFF_MAX_S` | Longest reminder pause. Default `7200`. |

To confirm delivery works, run the script with `--test`. It exercises every
configured channel, including the api liveness probe.

:::caution
`--test` sends a real push to the phone subscribed to the topic. Do not run it
casually.
:::

:::tip Behind a proxy or TLS inspection?
If a platform alert test fails with *TLS inspection detected* or a proxy error, Correlix probably cannot reach ntfy or Twilio through your network. Set your
HTTPS proxy, or trust your TLS-inspection gateway's CA, in **Platform →
Configuration → Outbound network** — see
[Outbound network, proxies & TLS inspection](/administration/outbound-network).
:::

## When the correlation engine stops moving

The correlation engine checks its own intake from Kafka. If it has handled no
record, completed no fetch from the bus and started no new connection attempt
for **5 minutes**, while the Kafka broker still accepts connections, the engine
logs `event=intake_progress_deadline`, records where every thread and task was
waiting, and exits with code 75. Docker's restart policy starts it again, and it
resumes from the last committed position, so no event is skipped.

- **A quiet network does not trip it.** An empty poll of the bus counts as
  progress.
- **A Kafka outage does not trip it.** While the engine cannot connect, it keeps
  retrying inside the running process. If the broker refuses connections while
  the engine was consuming, the engine waits for it rather than restarting
  (`corr_intake_deadline_state{state="deferred_broker_unreachable"}`).
- **The health endpoint keeps answering 200.** The container health check
  (`/healthz` on port 8094) deliberately never fails because the engine is busy
  or stuck, so Docker never restarts a working engine in the middle of a burst.
  The engine's own 5-minute check is what restarts it, on evidence. The body of
  `/healthz` shows the state under `intake`, and
  `corr_intake_since_progress_seconds` shows how long since the last progress.

To see whether it has happened, read the container's exit code and restart
count: exit code 75 means this check restarted the engine.

```bash
docker inspect -f '{{.RestartCount}} {{.State.ExitCode}}' \
  "$(docker ps -aqf label=com.docker.compose.service=correlation)"
```

## When container logs stop after a reboot

Correlix collects the logs of its own containers through Docker. If Docker is
very slow to answer while the host is starting, the collector gives up on
container logs and does not try again by itself. Everything else it carries,
such as syslog, SNMP traps and metrics, keeps working.

The `vector-aggregator` container checks for this. If it is following no
container after about **5 minutes**, it logs `CONTAINER LOGS STOPPED`, exits
with code 75, and Docker's restart policy starts it again. It restarts itself at
most **3 times an hour**. If container logs are still missing after that, it logs
`CONTAINER LOGS NOT COLLECTED` and stays up, so the other lanes are not
interrupted. Check then that Docker answers on the host.

```bash
docker logs "$(docker ps -aqf label=com.docker.compose.service=vector-aggregator)" 2>&1 \
  | grep cx-docker-watch
```

`container logs are being collected` is the healthy answer. Container logs
written while collection was stopped are not collected afterwards; read them
with `docker logs`.

## Related

- [Monitoring and alerting](/monitoring/overview)
- [Alert rules reference](/reference/alert-rules)
- [Configure a notification channel](/incident-response/notifications)
- [Verify a deployment](/deploy/verify-deployment)
