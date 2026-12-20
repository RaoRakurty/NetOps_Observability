# Alert recovery validation

**Status:** the decision core (`src/backend/internal/alertrecovery`), the
catalogue for all 205 shipped rules (`src/config/alert-recovery.json`) and the
alert-engine hold (`alerts/recovery.go`) and the vmalert receiver gate
(`internal/alertwebhook/recovery.go`) are built (TRACKER 554).
**Owner policy:** governance policy 1, 2026-12-20. Silence, telemetry gaps and
missing data are not recovery. An alert resolves only after recovery is
validated.

## The problem

A threshold rule (`metric > N`) returns nothing in two cases:

- the condition cleared;
- the data stopped.

The alert engine (`alerts/engine.go`) and vmalert both treat an empty result
as clear. So a device that stops reporting has its alerts resolved, and its
PagerDuty incidents closed. The tracker-368 site fold in `DeviceUnreachable`
does this today: it removes the devices of a dark site from the result.

## The decision

`alertrecovery.Decide(Evidence) Verdict` is the one decision every alert path
uses. It is pure: the caller gathers the evidence and applies the verdict.
Checks run in this order, first match wins:

| # | Evidence | Action | Reason |
|---|---|---|---|
| 1 | Condition still matches | keep (firing) | `still_firing` |
| 2 | Rule deleted or subject left inventory | close: ended, NOT recovered | `no_longer_monitored` |
| 3 | Rule failed to evaluate | hold | `evaluation_failed` |
| 4 | Rule is manual, has no catalogue entry, or has an unknown mode | hold | `manual_recovery_required` |
| 5 | Probe did not run (budget) or did not answer | hold | `probe_failed` |
| 6 | Probe found no series for this alert | hold | `not_observed` |
| 7 | Probe found it; first clear tick | hold | `confirming_recovery` |
| 8 | Probe found it; second consecutive clear tick | resolve | `recovery_validated` |

- **While held**, the alert stays open and shows state `unverified` with the
  time it was first held. **Nothing is sent**: the silence rules
  (`DeviceUnreachable`, `CollectorDown`) already page once for the silence.
- **A re-fire** returns the alert to `firing` without a new page.
- **Stale:** after 7 days held (`StaleAfter`) the alert is marked stale and
  probing backs off. Being stale never resolves anything; there is no maximum
  hold.
- **Shared reason words:** `recovery_validated` and `recovery_not_verified`
  are the same words the ticket resolution gate uses
  (`internal/ticketing/resolution_gate.go`).

## The catalogue

`src/config/alert-recovery.json` declares how each rule's recovery is proven.
It is a separate file, so no rule, promtool test or receiver payload changes.

```json
{"version": 1, "rules": [
  {"rule": "HighCPU", "mode": "presence", "selector": "device_cpu_percent", "match": ["device"]},
  {"rule": "BGPSessionDown", "mode": "recovery", "expr": "device_bgp_peer_state == 6",
   "match": ["device", "peer"], "note": "the rule stops matching after 7 days down"},
  {"rule": "SiteDark", "mode": "manual"}
]}
```

**Modes**

- `presence`: the subject is still reported (`present_over_time(selector[window])`)
  and the rule no longer matches it.
  - Use it only for a plain `metric OP threshold` rule, and only on a
    **pushed** series (`device_*`, `port_optics_*`, `collector_*`,
    `opensearch_cluster_*`). The coverage test enforces this.
  - On a **scraped** series it gives false resolves (measured 2026-12-20,
    VictoriaMetrics v1.101 with a node-exporter):
    - when the target dies, VictoriaMetrics marks the series stale within
      about 25 s, so the rule stops matching;
    - `present_over_time` keeps answering for the whole window;
    - two ticks would therefore resolve a dead target.
  - Scraped series use `recovery` with the instant inverse of the rule, which
    goes stale together with the rule.
  - A rule with a time window, a join or an `unless` can stop matching while
    the fault persists, so it must use `recovery`. Examples:
    - `BGPSessionDown` after 7 days;
    - `InterfaceDown` once the port is admin-shut;
    - `DeviceUnreachable` under the site fold.
  - Window: default 3m, at most 10m.
- `recovery`: `expr` returns the series that prove the subject recovered.
  - A window function such as `rate(x[5m])` keeps returning a value on stale
    data. A window-based inverse is therefore paired with a freshness check:
    `and x` for a scraped series, `and present_over_time(x[3m])` for a pushed
    one.
  - An alert with no labels of its own (a global aggregate) is joined on
    `severity`, which the probe sets with `label_replace`. The coverage test
    checks that this constant equals the rule's severity.
- `manual`: nothing can prove recovery; only an operator resolves the alert.

**Rules for every entry**

- `match` names the labels that join a probe series to an alert. It must be
  the subject's **full identity**: an interface rule that joined on `device`
  alone would let a sibling interface prove a vanished one recovered.
  - Every match label is equal on the alert and the series, where absent
    equals absent (a label that is optional on the metric).
  - At least one match label must be set on the alert. If none is, that is
    missing evidence, and the alert is held.
- A rule with no entry is `manual` (fail closed).
- The loader refuses the whole file on any error, so a half-read catalogue can
  never turn a manual rule into one that resolves on its own. Errors include:
  - an unknown field or the wrong version;
  - a duplicate rule;
  - a non-plain selector or a window out of range;
  - unbalanced brackets or quotes, or a control character;
  - a `match` list that is empty, too long or repeats a label;
  - a file larger than 1 MiB.
- The package checks expressions structurally only, because there is no PromQL
  parser in the stdlib. The coverage test that ships with the catalogue
  evaluates every entry against VictoriaMetrics.

**Probing**

- Each rule gets one instant query per tick (`Entry.ProbeQuery`), at the
  evaluation's timestamp, within a per-tick budget.
- The caller matches each open alert against the returned series with
  `Observed`.

## Paths

| Path | Status |
|---|---|
| Cloud monitors | Hold on `no_data` / `error`; resolve on a measured OK (#620). No probe needed. |
| BGP watch | Resolves only on a measured up; vanished down peers are kept (#619). |
| Ticket close | Resolution gate (P1-2) and operator resolve (P1-3). |
| Alert engine | Built: hold, probe (32 rules per tick, rotating), `models.Alert.State`, `DeviceRemoved` on positive knowledge only, metrics. |
| vmalert receiver | Built. vmalert cannot tell a vanished series from a cleared one, so the gate sits in the receiver: a resolved notification is held, and `RunRecovery` (every 30 s, 32 probes per tick, rotating) delivers it after two validated ticks. A re-fire of a held alert pages nobody. Holds live in memory (at most 5000; a restart or an eviction leaves the page OPEN). `AlertingHeartbeat` never resolves, so it is never probed. |
| Operator resolve on alert episodes | **Open:** "Resolved by `<user>` — recovery not verified", audited. |

## The shipped catalogue

| Mode | Rules |
|---|---|
| `recovery` | 177 |
| `presence` | 25 (device, optics, collector and OpenSearch-cluster series) |
| `manual` | 3 (`AlertingHeartbeat`, `DataRulesNotApplied`, `LogIngestRateDegraded`) |

- Every probe parses on promtool, on vmalert `-dryRun` and on the lab's
  VictoriaMetrics. When the lab was checked, 157 of the 202 probes returned
  series.
- `alerts/recovery_catalogue_test.go` checks:
  - exactly one entry per rule in `rules.yaml` and `rules-scale-slo.yaml`;
  - presence only on pushed series;
  - each severity join matches its rule;
  - the Helm copy is identical.

Rules whose recovery proof is stricter than the rule itself, so they may hold
longer than they used to:

- **Strict on purpose:**
  - `TunnelDown` (sessions that are always down hold);
  - the flapping rules (zero changes across the window);
  - `OpenSearchDocumentsRejected`;
  - `CorrEvidenceLaneNotGrounded`.
- **Validate rarely, so in practice they wait for an operator:**
  - slow sources (10-minute collectors, NMS 5-minute cadence);
  - rules checked against a fixed floor on installs whose normal level is
    above it.

Rule defects found while building the catalogue (to fix separately):

- `OpenSearchRejectionRatioHigh` and `CorrSyslogLaneFlatlined` can never fire:
  their join needs `ignoring(code)` and `ignoring(counter)`.
- `LicenceInGrace` and `LicenceExpired`: the rule label `tier` collides with
  the metric label `tier`.
- `TemperatureStateAbnormal`, `FanFailed` and `PowerSupplyFailed` (`>= 2`) also
  count Cisco's `notPresent(5)`.
- `DataRulesNotApplied` clears through `offset` while the refused config is
  still in place.

## Metrics

Alert engine (`alerts/recovery.go`):

- `netops_alert_unverified{path="engine"}`
- `netops_alert_unverified_oldest_seconds`
- `netops_alert_resolutions_total{path,reason}`
- `netops_alert_resolve_withheld_total{path,reason}`
- `netops_alert_recovery_probe_total{outcome}`
- `netops_alert_recovery_catalogue_loaded`, `_rules`

vmalert receiver (`internal/alertwebhook/recovery.go`). These carry the
webhook prefix because one metric family has one writer on `/metrics`:

- `netops_alert_webhook_resolves_held`
- `netops_alert_webhook_resolves_held_oldest_seconds`
- `netops_alert_webhook_resolutions_total{reason}`
- `netops_alert_webhook_resolve_withheld_total{reason}`
- `netops_alert_webhook_recovery_probe_total{outcome}`
- `netops_alert_webhook_held_evicted_total`
- `netops_alert_webhook_held_refired_total`

## Limits

- A wrong catalogue entry can still claim a false recovery. That is why join
  rules use `recovery` mode and resolution takes two ticks.
- Held alerts accumulate until they are validated or an operator resolves
  them; the `stale` mark keeps them readable.
- PagerDuty incidents stay open longer. This is intended.
