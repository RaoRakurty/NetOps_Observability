# Runbook — Digital Experience (DEM)

What to do when an experience alert fires, and how to tell a real service
problem from a broken measurement. Rules live in the `noc-experience` group of
`src/config/rules.yaml`; the model is `docs/design/DEM_DATA_MODEL_2026-09-05.md`.

**The rule that governs every step below:** an empty experience view means
*nothing was measured*, which is NOT a healthy result. If you take one thing
from this page, take that.

---

## First: is the measurement alive at all?

The prober is **not** a scrape target and exports no `up` gauge. The only
evidence it is alive is that its samples are arriving.

```bash
# Are experience samples landing at all, and for whom?
curl -s 'http://localhost:8000/api/internal/... ' >/dev/null   # (api is behind auth; use the compose network)
docker compose exec victoria wget -qO- \
  'http://localhost:8428/api/v1/query?query=sum%20by%20(tenant)%20(count_over_time(dem_probe_success%5B15m%5D))'

# Is the prober container running at all?
docker compose --profile prober ps
docker compose --profile prober logs --tail=50 prober | grep -i dem

# What did the api publish as the work queue? (a signed envelope since
# tracker 475: {"v":1,"payload":"…","sig":"…"}; plain JSON here means an
# api older than the prober, and the prober measures nothing from it)
docker compose exec redis redis-cli --no-auth-warning GET netops:dem:targets | head -c 400

# Is the api refusing the prober's run batches? (anything but "verified"
# rising means runs are not reaching any grade — the reason says why)
docker compose exec victoria wget -qO- \
  'http://localhost:8428/api/v1/query?query=sum%20by%20(reason)%20(increase(netops_prober_results_total%7Bkind%3D%22dem-runs%22%7D%5B15m%5D))'
```

A prober status of `the experience work queue could not be read: dem targets:
the work queue was refused (<reason>)` means the prober saw a queue it could
not prove: `no_key` (its `PROBER_CONTROL_KEY_FILE` is missing or unreadable),
`unsigned` (an api older than the prober, or something else wrote the key),
`bad_signature` (another key — re-run `install.py --rotate-app-secrets` so both
sides hold the same one), `stale` (the api stopped publishing).

Three distinct answers, three different faults:

| symptom | meaning | fix |
|---|---|---|
| `dem_targets` present, `dem_probe_success` absent | the api is publishing work and the prober is not doing it | prober not running, or `FEATURE_DEM` not `true` on the prober |
| both absent, catalogue has rows | the api is not publishing the work queue | check the api log for `dem` warnings; the published key has a 3-minute TTL, so a stopped projector goes silent within one |
| both absent, catalogue is empty | nobody declared a target | expected; the page says so |

---

## Availability below budget

`ExperienceAvailabilityBelowBudget` — the target's success ratio over 15
minutes fell under its own budget for 10 minutes.

1. **Read the failure reason before believing the service is down.** Open the
   target and look at the fail class: `dns` · `tls` · `connect_refused` ·
   `connect_timeout` · `timeout` · `reset` · `status` · `nxdomain` ·
   `no_answer`. A vantage that lost its own path produces the same *shape* as a
   service that stopped answering, and they need opposite responses.
2. **Check whether the whole site went quiet.** If every target at one site
   failed at the same second, suspect the vantage or the site's uplink, not each
   of the services independently.
3. `connect_refused` is a service that is up and refusing — a process died or a
   listener moved. `connect_timeout` is a path or a firewall.
4. `status` means the endpoint answered with a code other than the one the
   operator declared. Check whether the declared `expect_status` is still right
   before chasing the application.

## Latency over budget

`ExperienceLatencyOverBudget` — p95 over 15 minutes exceeded the **declared**
latency budget for 10 minutes. Targets with no declared budget never fire this.

Read it with the **phase split**, never as a single total: DNS, TCP connect, TLS
handshake and time-to-first-byte fail in different places, and a total that
doubled tells you nothing about which one moved.

| phase that moved | look at |
|---|---|
| `dns_ms` | the resolver (pin one on the target to separate "our resolver" from "the internet") |
| `tcp_connect_ms` | the path, and the server's accept queue |
| `tls_ms` | the server's CPU, or a re-signing middlebox on the path |
| `ttfb_ms` | the application itself — the network already did its part |

## Path instability

`ExperiencePathUnstable` — the observed forward path changed more than 6 times
in 30 minutes. This is deliberately not an outage: a re-route is normal, and it
only becomes evidence when it is frequent and sustained. It usually shows up in
the experience numbers as jitter long before it shows up as loss.

Requires the traceroute collector (`FEATURE_TRACEROUTE`, needs `CAP_NET_RAW`).
Without it there are no path samples and the score honestly reports path
stability as **not measured** — not as stable.

## Prober not reporting

`ExperienceProberNotReporting` — no sample for 15 minutes from a tenant that
was being measured within the last 24 hours.

The 24-hour clause is the guard: a deployment that never had a target must be
silent, not page forever about a feature nobody switched on. (That is the
`CorrProbeLaneFlatlined` lesson, applied before it bit.)

Work the "is the measurement alive" table at the top of this page, in that
order: prober container → `FEATURE_DEM` on the prober → the published work queue.

---

## Turning it on

```bash
# api
FEATURE_DEM=true
# prober (same flag; it gates the collector there)
docker compose --profile prober up -d --force-recreate prober
```

Then declare targets through `POST /api/dem/targets` (or the page, once it
ships). Scores appear within one target interval plus one projector cycle.

## What the numbers mean

* **Availability** is scored as **error-budget burn**, not as a raw percentage.
  99.0% against a 99.9% budget is a tenfold overrun; a raw-percentage score
  would render that as "99 out of 100" and flatter it.
* **A site or app score weights its worst target** at 0.4. Nine healthy targets
  and one dead one is not "90% well", and a plain mean is how a hard outage
  disappears into a green tile.
* **A component that was not measured contributes nothing** and its weight is
  redistributed. A target with no declared latency budget is scored on
  availability and path stability alone, and the response says so.

---

## The Experience screen says a cause is only "suspected"

This is usually correct, and it is the most common question the screen raises.

Correlix confirms a cause only when **two different kinds of instrument, from
two different vantages, observed the same thing** — the correlation engine's
independence rule, applied to experience evidence. Today most deployments run
exactly one anchor-capable evidence class, the synthetic prober, so the honest
ceiling is `suspected`. That is a statement about the evidence, not about the
analysis, and nothing on the screen should be read as a defect.

Check it in one place:

```bash
# Which sources can anchor a verdict, and are they reporting?
curl -sS -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/dem/data-health?window=1h" | jq '.data_health
   | {can_confirm, anchor_sources_flowing, explanation,
      sources: [.sources[] | {source, state, anchor_capable, confidence_influence}]}'
```

`can_confirm: false` with `anchor_sources_flowing: 1` is the expected answer on
a synthetic-only deployment, and `explanation` is the sentence to quote. It
becomes `true` when a **second** anchor-capable producer reports.

Two such producers are declared and one is built: the flow lane
(`source: "flow"`, modality `passive_flow`) shipped with tracker 252; first-party
RUM and an endpoint agent have not. So the first thing to check on a
`can_confirm: false` deployment is the flow row, whose `detail` says exactly
which of four things is true:

| `state` on the `flow` row | What to do |
|---|---|
| `off` — "no flow store is wired" | ClickHouse is unreachable from the api, or the surface was built without it. Same investigation as any ClickHouse outage. |
| `off` — "no declared target names an application AND an IP address" | A flow subject is `<app>@<site>` folded from the DEM catalogue. Give the targets an `app`, and point at least one at an **IP literal** — a target declared by hostname contributes no flow endpoint on purpose. |
| `misconfigured` — "the flow store did not answer" | A real query failure. The api log carries "the wire could not be read for this tenant". |
| `no_data` — "no flow record touched any declared subject" | The exporters are not seeing this application's traffic. Check `sampler_address` coverage and whether the exporter is on the path. |
| `no_data` — "none could be graded" | Flows arrived, but the exporter reports no TCP control bits. The ratio needs `tcpControlBits` (IPFIX IE6 / NetFlow `TCP_FLAGS`); enable it on the exporter. This is why "0 resets" never reads as healthy. |

Note what the flow source can and cannot say: it measures whether TCP
conversations **completed**, never how fast they were. `netops.flows` carries no
timing column, so `responsiveness` still comes from the prober alone, and every
flow row states that.

Open an incident and read `gate_reasons` on the leading hypothesis: it names the
specific thing that is missing, in order. "only one independent modality class
observed it" means the ceiling above. "a source required to confirm this
reported nothing" means a source that WAS reporting has stopped — that one is a
fault, and it is the same investigation as **Prober not reporting** above.

## A check through a tunnel failed: what it shows, and what it does not

A ping that fails says that no answer came back. It does not say which part of
the path failed, and it says nothing about users at either end. Read the failed
check together with a **control**: a check from the same place to an address
that does not use the tunnel, for example the site's own gateway.

| Control | Check through the tunnel | Tunnel session, as its own device reports it | What it shows | What it does not show |
|---|---|---|---|---|
| answers | answers | up | The tested address answered at that minute | That every application works |
| answers | one address fails | up | A fault at that address, its network, a filter, or a route for it | A tunnel fault |
| answers | every address behind the tunnel fails | up | Something they share fails: a route, a filter, or the path inside the tunnel | Which of these |
| answers | every address behind the tunnel fails | down | The tunnel is the leading suspect: two sources agree | Why the session went down |
| fails | fails | any | A shared failure on the checking side | Any fault at the remote end |
| answers | answers | down | Traffic uses another path, or the session record is old | That the tunnel works |
| no result | no result | any | Nothing. The check did not run | A failure |

Correlix applies this table (engine 3.20.0):

- One failed ping names no cause. The report says "cause not determined" and asks
  for the same check from a second place.
- When every recent check of one place fails within five minutes, at least three
  targets, the case reads "Shared failure on the checking side". Give each place
  at least one control, or this cannot be told apart from a remote fault.
- "IPsec tunnel down" needs the tunnel's own event.
- A check of a private address never points to the internet provider.
- A slow or lossy result counts as lasting only when results in a row show it. One
  result per ten minutes cannot show a two-minute fault.

## A check is slower than usual: when it becomes a case

Correlix compares each answer with the usual answer of that same check (engine 3.21.0):

| Step | Rule | Unit |
|---|---|---|
| Unusual? | The answer differs from the usual one by more than this check normally varies | the check's own standard deviation |
| Large enough? | measured − usual ≥ the larger of the two numbers in the table below. Exactly the minimum counts | ms |
| Does it last? | Three such answers in a row over at least two minutes. A normal, a smaller or a missing answer starts the count again | results |
| Strong enough? | At its peak at least five standard deviations above the usual answer | the same standard deviation |
| Over again? | Three answers in a row within one standard deviation of the usual one. The minimum plays no part here | results |

| `latency_profile` of the check | Minimum rise | Judged on |
|---|---|---|
| not stated, or `wan` | 2 ms or 3 % | lab paths of 2 to 31 ms, and generated examples |
| `lan` | 1 ms or 10 % | generated examples only: provisional |
| `internet` | 5 ms or 5 % | generated examples only: provisional |

Set it with `PUT /api/dem/targets/{id}` and `{"latency_profile": "lan"}`; an empty text takes it away. A private
address does not make a check `lan`: it may be behind a WAN.

What the minimum never touches: failed checks, timeouts, loss, and an answer above the check's own
`latency_budget_ms`. The alert `ExperienceLatencyOverBudget` works as before.

To see what was kept out: the events `probe_rtt_anomaly` with `below_minimum_since` carry `rise_ms`,
`minimum_rise_ms` and `latency_profile`. `corr_ingest_events{counter="probe_rises_below_minimum"}` counts them. Every
raw result is in `dem_probe_latency_ms`.

Before you believe a small rise, look at the checking machine. When many checks get slower in the same minutes and
the first hop does too, the measurement is slow and not the network.

To prove that a check really uses the tunnel, compare the packet counters of the
tunnel before and after a known number of pings, or look up the route on the edge
device. The name of the target proves nothing.

## The Experience score is not shown at all

The score is deliberately withheld rather than rendered as 0 or 100 whenever
fewer than two of its six dimensions were measured. There are two reason codes
to read and they answer different questions: `reason` at the TOP LEVEL of
`GET /api/dem/overview` says why the whole view has nothing, and `score.reason`
says why the score specifically was not published.

Top-level `reason`:

| `reason` | What it means | What to do |
|---|---|---|
| `feature_off` | `FEATURE_DEM` is not true on the api | Turn it on (see **Turning it on**) |
| `no_targets` | the tenant has declared no target and no journey | Declare at least one |
| `query_failed` | the metrics store did not answer | Investigate VictoriaMetrics; this is not a healthy result |

`score.reason`:

| `reason` | What it means | What to do |
|---|---|---|
| `below_evidence_minimum` | fewer than two dimensions had any measurement | Usually no declared latency budget and no observed path; declare a budget, or accept the two-dimension floor |
| `no_dimensions_measured` | on one dimension: nothing produced it in this window | Expected for the two dimensions that have no producer (below) |
| `no_score_policy` | no weights loaded for this application class | A policy-load failure; check the api log for the score-policy line |

A journey's own `health.reason` is separate again: `journey_not_measured` means
no required step is bound to a target that reported, and `step_not_bound` /
`step_no_measurement` say which step.

Two dimensions — error-free interaction and user friction — have **no producer
yet** and will report as not measured on every deployment. That is expected and
is stated in the response; it is not a collection fault.

## A change does not appear on an incident

The change feed only shows what a producer sent to `POST /api/dem/changes`.
Three things suppress a change that exists:

1. **It happened after the first impact.** It is still listed, marked
   `precedes_impact: false`, and can never support a cause — it cannot have
   caused what had already started.
2. **It is outside the lookback** (90 minutes before first impact by default).
3. **Nothing sent it.** The config-capture, cloud and BGP producers do not yet
   write to this feed automatically; an empty feed means "nothing was reported",
   which the response says explicitly and which is not the same as "nothing
   changed".
