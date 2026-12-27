# Correlation Engine v2 — Persistent Causal Correlation Objects

Status: **APPROVED — binding architecture (owner sign-off 2026-06-11, incl. 5 pre-freeze amendments)** · Owner: correlation service (`src/correlation/`)
Related: `docs/design/front-page.md` (consumer), failure-signature catalog (rule base,
user-authored), tracker #53 (unified event feed — shares the normalized-signal spine),
memory `netops-frontpage-rca-direction`.

---

## 0. Objective and differentiator

Today the correlation service is a **real-time anomaly annotator**: z-score per
(device, metric), each crossing emitted as an isolated finding row in ClickHouse.
Findings have no relationship to each other, no lifetime, no causal claim, and no
replay. That is exactly what every incumbent ships, and it is the ceiling we
committed to break.

v2 produces **Correlation Objects**: persistent, versioned, queryable causal graphs
of incidents. Each object explains *what changed, when it started, what co-occurred,
what likely caused what (ranked, with confidence), and which infrastructure paths
were involved* — and can be deterministically reconstructed from stored inputs.

Hard constraints (what we are NOT building):

- ❌ dashboard-side correlation (query-time joins pretending to be insight)
- ❌ ad-hoc ML inference at query time
- ❌ single-event root-cause guesses that collapse alternatives
- ✔ time-windowed causal graph builder, incremental over the object's lifetime
- ✔ persistent, versioned correlation store (append-only history)
- ✔ replayable incident reconstruction (same inputs + same engine version ⇒ same object)
- ✔ multiple competing hypotheses maintained and re-scored, never silently collapsed

Honesty rule (house style): confidence values are **calibrated heuristic ranks, not
probabilities**. The API labels them `confidence_rank`; UI copy says "correlation
strength" / "evidence coverage", never "probability the cause is X".

---

## 1. Position in the stack

```
                       ┌─────────────────────────────── Go API ───────────────────────────────┐
                       │  alerts engine · topology/discovery · SoT/compliance · authz (RLS)   │
                       └───────────────┬───────────────────────────────▲──────────────────────┘
                                       │ POST events                   │ GET /api/correlations*
                                       ▼ (Vector http_server,          │ (tenant-scoped proxy,
                              snmptrap pattern)                        │  same backend_client TLS)
 syslog-ng ─┐                          │                               │
 goflow2 ───┤→ Vector agg → Redpanda ──┼── rp.telemetry.flows ─┐  ┌────┴──────────┐
 telegraf ──┘                          └── rp.platform.events ─┤  │  Correlation  │
 prober (STAMP/ICMP/HTTP) → rp.telemetry.metrics ──────────────┼─▶│  Engine v2    │
 gNMI ────────────────────→ rp.telemetry.metrics ──────────────┘  │  (Python,     │
                                                               │  src/correlation)
                                                               └───┬───────┬───┘
                                                 ClickHouse ◀──────┘       └──────▶ Postgres
                                                 (signals, objects,               (active registry,
                                                  edges, evidence —                RLS, ops lifecycle,
                                                  append-only, replay)             hypothesis templates)
```

**Topic naming (owner review, 2026-06-11):** bus topics and storage tables must
not share names — `netops.flows` is a ClickHouse table, so the Kafka topic cannot
also be `netops.flows`. Canonical scheme: **`rp.telemetry.*`** (flows, metrics,
logs) for raw telemetry transit, **`rp.platform.*`** (events, events.dlq) for
platform-generated events. Storage keeps its names: ClickHouse `netops.flows` +
`corr_*`, VictoriaMetrics raw metrics, OpenSearch raw logs, Postgres
`corr_active`/templates. The currently-live Vector topics (`netops.flows`,
`netops.metrics`, `netops.syslog`, `netops.snmptrap`) are **legacy names — renamed
to the `rp.*` scheme at engine-P1 wiring** (one coordinated vector.yaml/router
change; the engine subscribes to `rp.*` names only, never the legacy ones).

Component responsibilities:

| Component | Responsibility |
|---|---|
| **Vector / Redpanda** (exists) | Transport. No correlation logic. New topic `rp.platform.events` for alert-state transitions + topology/discovery/SoT-drift events pushed by the Go API via the existing Vector `http_server` pattern (same as snmptrap :8688). |
| **Normalizer** (new, in engine) | Every consumed record → one `Signal` in the canonical schema (§2.1). Stamps tenant via the existing `device_tenant.csv` enrichment. Assigns event-time, source watermark. |
| **Episode detector** (evolves existing z-score) | Turns continuous metric streams into bounded **anomaly episodes** (onset/clear with CUSUM-style hysteresis, §4.1). Discrete signals (alerts, topology changes) pass through as point episodes. |
| **Window manager** (new) | Sliding co-occurrence windows 30 s / 5 m / 1 h per tenant; watermark + allowed-lateness; storm-mode degradation (§8). |
| **Graph builder** (new) | Maintains the live correlation graph per open object: nodes = episodes, edges = weighted co-occurrence with direction (§4.2–4.4). |
| **Hypothesis scorer** (new) | Evaluates declarative hypothesis templates (failure-signature catalog) over each object's graph; maintains ranked top-K (§4.5). |
| **Persistence** (new) | Versioned snapshots to ClickHouse (append-only), active-state registry to Postgres (RLS). Idempotent writes keyed (correlation_id, version). |
| **Go API** | Public query surface `/api/correlations*` (authz, tenant scoping — engine itself trusts nothing, Go re-checks); pushes alert/topology events onto the bus; WebSocket hub emits object updates to the UI. |

Topology input — **two triggers, not one** (owner review 2026-06-11): the engine
pulls the topology graph + seam inventory from the Go API on an interval (same
`backend_client` mTLS seam in reverse) as the *safety net*, AND consumes
`topology_delta` / `sot_drift` events on `rp.platform.events` as the *immediate
invalidation trigger* — a delta event refreshes the cached topology/seam model at
once instead of scoring against a stale graph until the next pull. Each refresh is
versioned (`topology_version` = hash); graphs embed the version they scored against
(§8 staleness rules unchanged: the admission gate never relaxes).

---

## 2. Canonical objects and storage design — **FROZEN (build step ①, 2026-06-11)**

> The DDL below is the build artifact: mirrored verbatim in
> `deployment/docker/clickhouse/init.sql` (fresh installs) +
> `src/backend/corr_schema.go` (self-healing on live deployments) +
> `src/backend/migrations/0009_correlation_engine.sql` (PG), and guarded by the
> freeze contract test `src/backend/corr_schema_test.go`. House conventions applied
> at freeze: partitions lead with `tenant_id` (at-rest separation, #20 Phase 3);
> edges/evidence gained `created_at` (the draft's `toYYYYMM(now())` partition was
> non-deterministic); templates PK is `(tenant_id, id)` so a tenant can shadow a
> built-in signature id; `corr_objects` carries `verdict_tier` + `evidence_missing`
> (pre-freeze amendments). NO materialized view may ever read these tables (row
> policies error MV inserts — the flows_hourly lesson).

### 2.1 Normalized signal (the spine — shared with #53's event feed)

One schema for everything the engine sees. ClickHouse table `corr_signals`:

```sql
CREATE TABLE corr_signals (
    tenant_id      LowCardinality(String),          -- '' = platform/global
    signal_id      UUID,                            -- deterministic: UUIDv5(source, native_id, ts)
    ts             DateTime64(3),                   -- event time (source clock)
    ingest_ts      DateTime64(3),                   -- engine receipt (skew/lateness analysis)
    source         Enum8('flow'=1,'probe'=2,'metric'=3,'alert'=4,
                         'topology'=5,'syslog'=6,'sot_drift'=7),
    kind           LowCardinality(String),          -- e.g. probe_loss, if_errors, bgp_peer_down
    -- Observer block (MANDATORY, owner review 2026-06-11) — confirmation depends on
    -- observer independence, so observation provenance is non-optional:
    observer_id    LowCardinality(String),          -- WHO measured it (CHECK != '')
    observer_type  Enum8('device'=1,'vantage_agent'=2,'cloud_api'=3,
                         'flow_exporter'=4,'platform'=5),
    observer_location     LowCardinality(String),   -- site / cloud region of the observer
    observer_trust_domain LowCardinality(String),   -- enterprise|cloud_tenant|platform
    collection_path       LowCardinality(String),   -- direct|via_controller|via_cloud_api|
                                                    -- via_aggregator — fate-sharing analysis:
                                                    -- two signals via the same SD-WAN
                                                    -- controller are NOT independent
    modality_class Enum8('active_probe'=1,'passive_flow'=2,
                         'control_plane'=3,'device_telemetry'=4),  -- C4 gate, explicit
    source_clock_quality LowCardinality(String),    -- ntp|ptp|free_running|unknown —
                                                    -- widens onset uncertainty (§4.1)
    entity_type    Enum8('device'=1,'interface'=2,'path'=3,'segment'=4,
                         'site'=5,'service'=6,'prefix'=7),
    entity_id      String,                          -- canonical id within type
    entity_tokens  Array(String),                   -- dedup identity aliases (same chain as discovery)
    site           LowCardinality(String),
    path_id        LowCardinality(Nullable(String)),
    service_id     Nullable(String),                -- NULLABLE from day one (Phase-2 catalog fills it)
    severity       Enum8('info'=0,'warn'=1,'high'=2,'crit'=3),
    metric_name    LowCardinality(String),
    value          Float64,
    baseline       Float64,                         -- rolling mean at scoring time
    deviation      Float64,                         -- z-score (signed)
    attrs          String                           -- JSON, bounded 4 KiB, schema-checked per kind
) ENGINE = MergeTree
PARTITION BY (tenant_id, toYYYYMMDD(ts))      -- house rule: tenant leads (#20 P3)
ORDER BY (tenant_id, ts, source, entity_type, entity_id)
TTL toDateTime(ts) + INTERVAL 30 DAY;
```

Notes:
- `signal_id` is **deterministic** (UUIDv5 over source+native id+event time) so reprocessing
  the same input produces the same ids — the foundation of replay and idempotency.
- Raw stores stay as they are (flows in `netops.flows` CH tables, metrics in VM, logs in OS).
  `corr_signals` holds only what crossed the engine's attention threshold (anomalous
  episodes + discrete events), not the firehose — bounded by design.
- This table IS the #53 unified event feed's backing store; the Events Explorer reads
  it directly. One spine, two consumers.
- **Observer block is mandatory**: the normalizer dead-letters any record it cannot
  stamp with `observer_id`/`modality_class` — guessed provenance would silently
  corrupt the independence gate. `CHECK observer_id != ''` backstops at the DB.

**Replay retention (owner review 2026-06-11 — closes the hidden replay gap):**
`corr_objects` has no TTL, but replay re-runs the engine over `corr_signals[window]`
— which has a 30-day TTL. Without a fix, "replayable forever" would silently become
"replayable for 30 days". Tiered retention:

| Data | Retention | Why |
|---|---|---|
| `corr_objects` / `corr_edges` / `corr_evidence` | **no TTL** | the verdict + its explanation, forever |
| `corr_signals_archive` — full window slice of every persisted object | **no TTL** | replay input, forever; written at stage [8] alongside the snapshot (the *whole* window, not just attached signals — candidate-pool decisions depend on non-attached episodes too, so a participating-only archive would break bit-perfect replay) |
| `corr_signals` (hot spine) | 30 days | event feed + recent correlation |
| raw firehose (flows/VM/OS) | normal store retention | not replay input |

Replay guarantee, stated honestly in product copy: **objects are re-runnable
forever; signals outside any object's window age out at 30 days.** Reads dedup
archive ∪ hot by `signal_id` (deterministic ids make this exact).

```sql
-- Same columns as corr_signals, plus provenance of the archiving snapshot; no TTL.
CREATE TABLE corr_signals_archive (
    /* …all corr_signals columns… */
    archived_for   UUID,                            -- correlation_id whose window slice this is
    archived_at    DateTime64(3)
) ENGINE = MergeTree
PARTITION BY (tenant_id, toYYYYMM(ts))
ORDER BY (tenant_id, ts, signal_id);
```

### 2.2 Correlation object (versioned snapshots)

ClickHouse `corr_objects` — append-only; every material change writes version N+1:

```sql
CREATE TABLE corr_objects (
    tenant_id        LowCardinality(String),
    correlation_id   UUID,
    version          UInt32,                        -- monotonic per object
    state            Enum8('open'=1,'closed'=2,'merged'=3),
    window_start     DateTime64(3),
    window_end       DateTime64(3),                 -- advances while open
    trigger_signal   UUID,                          -- first episode that opened the object
    top_hypothesis   String,                        -- template id, or 'undetermined'
    top_confidence   Float32,                       -- 0..1 heuristic rank (NOT probability)
    verdict_tier     Enum8('undetermined'=0,'suspected'=1,'confirmed'=2),
                                                    -- rank ≠ verdict invariant (§4.5)
    hypotheses       String,                        -- JSON: ranked top-K [{id, confidence, coverage,
                                                    --   modality_coverage, observer_coverage, contradicted}]
    evidence_missing String,                        -- JSON: what would confirm (undetermined honesty)
    affected         String,                        -- JSON: {devices[], interfaces[], sites[], paths[], services[]}
    signal_count     UInt32,
    node_count       UInt16,
    engine_version   LowCardinality(String),        -- semver + config hash → replay contract
    topology_version LowCardinality(String),
    catalog_version  LowCardinality(String),        -- signature-catalog version scored against
                                                    -- (rca-market-research.md C6: replay after a
                                                    -- catalog edit must not silently diverge)
    merged_into      Nullable(UUID),
    created_at       DateTime64(3)
) ENGINE = MergeTree
PARTITION BY (tenant_id, toYYYYMM(window_start))  -- no TTL: queryable forever (replay)
ORDER BY (tenant_id, correlation_id, version);
-- "latest" = argMax(version) view:
CREATE VIEW corr_objects_latest AS
SELECT * FROM corr_objects
ORDER BY tenant_id, correlation_id, version DESC
LIMIT 1 BY tenant_id, correlation_id;
```

### 2.3 Graph edges + evidence

```sql
CREATE TABLE corr_edges (
    tenant_id       LowCardinality(String),
    correlation_id  UUID,
    version         UInt32,                         -- edges written per snapshot version
    from_node       String,                         -- episode key: entity_type:entity_id:kind
    to_node         String,
    grounding_kind  Enum8('seam'=1,'topo'=2),       -- REQUIRED: no ungrounded edges (§4.2)
    grounding_ref   String,                         -- seam_id or topology node id
    weight          Float32,                        -- combined w (§4.2)
    w_temporal      Float32,
    w_topo          Float32,
    w_reinforce     Float32,
    direction_conf  Float32,                        -- 0 = undirected co-occurrence
    direction_basis LowCardinality(String),         -- 'onset_order'|'topo_updown'|'layer_prior'|'mixed'
    created_at      DateTime64(3)                   -- freeze fix: draft's toYYYYMM(now())
                                                    -- partition was non-deterministic
) ENGINE = MergeTree
PARTITION BY (tenant_id, toYYYYMM(created_at))
ORDER BY (tenant_id, correlation_id, version, from_node, to_node);

CREATE TABLE corr_evidence (
    tenant_id       LowCardinality(String),
    correlation_id  UUID,
    version         UInt32,
    subject_kind    Enum8('edge'=1,'hypothesis'=2),
    subject_id      String,                         -- edge key or template id
    signal_id       UUID,
    role            Enum8('supports'=1,'contradicts'=2,'discriminates'=3),
    note            String,                         -- human-readable "why": rendered in UI evidence log
    created_at      DateTime64(3)
) ENGINE = MergeTree
PARTITION BY (tenant_id, toYYYYMM(created_at))
ORDER BY (tenant_id, correlation_id, version, subject_kind, subject_id);
```

Every edge and every hypothesis score is **explainable by construction**: the evidence
rows are written in the same transaction batch as the snapshot, with a human-readable
`note` ("probe_loss onset 09:43:02 on segment dallas-edge→equinix-pop precedes
teams_latency onset 09:44:40 by 98 s; topology: segment is upstream of site dallas").

### 2.4 Postgres — active registry + templates (RLS, transactional)

```sql
-- migrations/000X_correlation_engine.sql  (RLS like every other tenant table)
CREATE TABLE corr_active (
    correlation_id  UUID PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('open','closed','merged')),
    opened_at       TIMESTAMPTZ NOT NULL,
    last_update     TIMESTAMPTZ NOT NULL,
    current_version INT NOT NULL,
    quiesce_after   TIMESTAMPTZ NOT NULL,           -- close timer
    ack_by          TEXT,                            -- ops lifecycle (ack/assign), UI-driven
    incident_id     TEXT                             -- link once promoted to an incident
);
CREATE TABLE corr_hypothesis_templates (             -- the failure-signature catalog, AS DATA
    tenant_id       TEXT NOT NULL DEFAULT '',        -- '' = built-in/platform set
    id              TEXT NOT NULL,                   -- 'sig.wan_congestion'
    version         INT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    spec            JSONB NOT NULL,                  -- declarative predicate, §4.5
    PRIMARY KEY (tenant_id, id)                      -- freeze fix: tenant can SHADOW a
                                                     -- built-in signature id with its own
);
```

**Store ownership is strict** (owner review 2026-06-11 — binding, not stylistic):

| ClickHouse owns | Postgres owns |
|---|---|
| append-only signal spine (`corr_signals` + archive) | active-object lifecycle (`corr_active`) |
| versioned object snapshots (`corr_objects`) | ack / close / merge state (ops actions) |
| edge + evidence history | catalog/templates + catalog version |
| replay input windows | user/tenant template overrides |
| analytics & rollups | RLS-protected operational state |

Postgres must never become the evidence/event warehouse; ClickHouse must never
become the authoritative lifecycle system. Lifecycle truth lives in PG (claiming,
ack, close timers — `FOR UPDATE SKIP LOCKED`, the report-queue pattern); history
truth lives in CH. Neither duplicates the other's job, and any feature that needs
both reads each for its own half.

---

## 3. Streaming pipeline

Eight stages (canonical form, owner 2026-06-11):

```
Redpanda (rp.telemetry.flows | rp.telemetry.metrics | rp.telemetry.logs | rp.platform.events)
   │  aiokafka consumer group "correlation-v2" (manual commit, §8 crash recovery)
   ▼
[1] Normalize → canonical Signal
   │   tenant_id · observer_id/type/location/trust_domain · collection_path ·
   │   modality_class · source_clock_quality · deterministic signal_id (UUIDv5) ·
   │   event-time. Signals missing mandatory observer fields → dead-letter, never guessed.
   ▼
[2] Episode detection
   │   CUSUM onset/clear with onset_uncertainty; discrete events = point episodes;
   │   per-source timing budget (clock quality + sampling interval widen uncertainty).
   ▼
[3] Event-time window manager
   │   per-tenant sliding 30s/5m/1h; watermark = min(source watermarks) − lateness;
   │   storm-mode degradation declared in snapshots (§8).
   ▼
[4] Grounding gate  (HARD constraint — before any weighting)
   │   pair admits an edge ONLY with seam or explicit topology grounding;
   │   else → topology_gap_hint (counted, surfaced, feeds seam bootstrap);
   │   an ungrounded causal edge is never created, under any condition.
   ▼
[5] Graph builder
   │   bounded seam-scoped subgraph; incremental edge recompute; object router
   │   (ATTACH_FLOOR join / open / candidate pool); graph density budget +
   │   candidate-root-cause budget tracked as product metrics (research C3).
   ▼
[6] Hypothesis scorer
   │   versioned signature catalog (templates as data); discriminators vs
   │   look-alikes force-evaluate competitors; top-K always maintained.
   ▼
[7] Verdict tiering
   │   confidence_rank = heuristic rank (never probability);
   │   suspected vs confirmed from modality_coverage × observer independence;
   │   undetermined + evidence_missing when floors unmet. Rank ≠ verdict.
   ▼
[8] Persist + emit
       material change → snapshot version++ : CH batch (corr_objects + corr_edges +
       corr_evidence + corr_signals_archive of the window slice) + PG corr_active;
       then Go API webhook → WS topic "correlations" → UI; optional meta-alert
       ("correlated incident") dedups member alerts.
```

Windows are **event-time** with per-source watermarks; late signals within the
lateness budget (default 120 s) are inserted retroactively and trigger re-score of
any object whose window covers them. Later than that → appended to the evidence log
flagged `late`, never silently dropped.

---

## 4. Correlation logic

### 4.1 Episode detection (replaces "every z-crossing is a finding")

The current per-(device,metric) rolling window stays, but crossings now open an
**episode** with hysteresis instead of emitting isolated findings:

- onset: CUSUM accumulator over signed deviation crosses `h` (default 4σ cumulative)
  → `onset_ts` = the crossing side's **run start**, recorded **with uncertainty
  ±(one sampling interval + clock-quality budget)**. One full interval, not half
  (amended at build ②, empirically): the run-start estimator can include up to one
  noise sample as prefix — a noise sample that opened the accumulator just before
  the real change — so ±half-interval put the true onset outside the stated band
  in testing. Each CUSUM side tracks its own run start (alternating noise
  ping-pongs between sides). Onset is what matters for causal ordering — NOT the
  alert's firing time (alert evaluation delay would systematically lie about order).
- clear: deviation back inside 1σ for `clear_hold` (default 3 intervals).
- episode carries: peak deviation, integral (area = magnitude×duration), onset
  uncertainty. Discrete signals (BGP peer down, alert fired, SoT drift, config
  change) are point episodes with onset = event ts, uncertainty = source skew bound.

### 4.2 Edge weight — temporal × topological × reinforcement

**Edge admission precondition (HARD CONSTRAINT, owner 2026-06-11):**
> **No correlation edge exists without a seam context or explicit topology
> grounding.** Every causal link must attach to a canonical seam
> (DX/VPN/SDWAN/DIA/CLOUD_BACKBONE) **or** a topology node (site, cloud region,
> device, gateway) that relates both endpoints.

Before any weight is computed, the pair (A,B) must **resolve a grounding**; the
grounding is stored on the edge (`grounding_kind` + `grounding_ref`, §2.3 — NOT
NULL by construction). Pairs that fail resolution never become edges *regardless of
temporal alignment*: they are counted (`corr_ungrounded_cooccur_total` metric +
sampled log) and surfaced as **topology-gap hints** ("recurring co-occurrence with
no modeled relation — define a seam or topology link?"), excluded from graphs,
hypothesis scoring, and object attachment. This is the structural guard against
degeneration into ungrounded statistical correlation ("AI mush"): temporal
proximity alone can never manufacture causality, and any future learned/ML scoring
(P4 calibration) inherits the same admission gate — it may re-weight grounded
edges, never create ungrounded ones.

For admissible episodes A, B (onset times tA ≤ tB):

```
w_temporal(A,B) = exp(−(tB − tA) / τ)          τ = 60 s (30s window) / 300 s (5m) / 1800 s (1h)
w_topo(A,B)     = max over relation:
                    same interface            1.00
                    same device               0.85
                    L2/L3 adjacent device     0.65
                    same path (segment overlap = Jaccard of segment sets, scaled 0.3–0.8)
                    same site                 0.40
                    same ASN / provider       0.30   (weakest ADMISSIBLE grounding —
                                                      provider/ASN is a topology entity;
                                                      ungrounded pairs never reach here, §4.2)
w_reinforce     = 1 + 0.25 × (distinct source types on {A,B} − 1)
                  (flow + probe + alert agreeing is worth more than three alerts)

weight = clamp01( w_temporal × w_topo × w_reinforce )
edge kept iff weight ≥ EDGE_FLOOR (0.15); episode attaches to an object iff its best
edge against the object ≥ ATTACH_FLOOR (0.30).
```

All constants live in engine config, are part of the **config hash** in
`engine_version`, and get re-fit later from labeled history (Phase-4 calibration) —
deterministic first, learned second.

> #### ⚠ GROUNDING COVERAGE — implementation status (2026-06-23 RE-AUDIT vs LIVE DATA)
>
> The `w_topo` ladder above is the **target**. The shipped `resolve_grounding`
> (engine.py) implements **three of its rungs**:
> - ✅ **seam** — both nodes' tokens intersect an active seam's endpoints.
> - ✅ **containment** (`same interface` / `same device`) — both nodes **share a
>   token** (e.g. `leaf1:Eth1` and `leaf1:bgp_peer` share `leaf1`).
> - ✅ **L2/L3 adjacent device** (`adj:a--b`, w_topo 0.65, G1, 2026-06-22) — two
>   DIFFERENT devices joined by a known link ground here. The Go backend exports the
>   collected LLDP/CDP/BGP-LS links to `topology_links.json`
>   (`startTopologyLinksEnrichment`, tenant-scoped); the engine loads it
>   (`topology_links_by_tenant`) into a `TopologyAdjacency` passed to `run_window`.
>   Unlocks intra-fabric link-flaps + IGP adjacency faults. Golden fixture:
>   `test_fabric_link_flap_forms_one_grounded_incident_with_adjacency`.
>
> Still **SPECIFIED BUT NOT WIRED** (lower value; adjacency covers the interior class):
> - **same site / same ASN-provider** — no input feeds these weaker rungs yet. Note
>   these are *relational* rungs, NOT per-protocol — see the three-layer model below.
>
> **Grounding is protocol-AGNOSTIC and is now essentially complete for the relational
> structure we collect.** It asks only "are these two entities topologically related?"
> — never "what protocol is this?" A BGP flap, an IS-IS adjacency drop, an HSRP
> failover, and an STP topology-change on two adjacent devices all ground through the
> *same* adjacency rung. **You do NOT add a grounding rung per protocol.** What scales
> per-protocol lives in two OTHER layers (signal coverage + signatures) — see below.
>
> #### G2 / G3 — RE-AUDITED 2026-06-23 (the 2026-06-22 framing was partly stale)
>
> Verified against live lab signals (`corr_signals_archive`) + the verdict gate
> (`verdicts.py`). Both follow-on "gaps" were overstated:
>
> - **G2 — entity_id canonicalization: NARROW, not broad.** Live data shows
>   syslog (`leaf1:Ethernet2`, `spine1`) and metric (`leaf1:Ethernet3`,
>   `spine2:ethernet-1/4`) ids are **already canonical and already reconcile**; no
>   `ifIndex`-style ids exist in practice. The ONLY non-canonical producer is **SNMP
>   traps** → `10.70.245.120:peer` (the lab NATs every device to the `.120` gateway).
>   ⚠️ **Delicate:** that un-canonical trap observer is precisely what CONFIRMED
>   `local-link-fault` live at 23:10 (`independent_pair: .120 ⟂ leaf1`, 2 modalities).
>   Resolving the trap to its real device would make it the *same* observer as that
>   device's telemetry → no longer an independent pair → it would STOP confirming, OR
>   reveal the confirm as false-independence. So G2 must be done **independence-aware**
>   (a resolved trap must not masquerade as an independent witness for the same
>   device), and validated carefully given lab NAT. Net: a small, careful fix — not a
>   broad resolver, and not a prerequisite for fabric confirmation (which already works).
> - **G3 — "metric anomalies mostly bypass the v2 spine": STALE.** The 2026-06-22
>   "~5 signals" was a point-in-time low. Live, **device_telemetry is the DOMINANT
>   modality** (~2.5k signals / hr across ~50 entities vs control_plane ~1.7k, probe
>   ~0.8k) and already acts as a **trusted confirming modality** (it appears in
>   `trusted_modalities` of confirmed objects). Essentially moot; doc correction only.
>
> **Confirmation already works for the fabric/IGP class** — verified live: a
> `sig.ent.access.local-link-fault` object reached `tier=confirmed` (cross-modality,
> independent pair). "Suspected" objects are suspected because the coincident
> independent witness isn't present in that window — evidence timing, not a missing
> feature. The verdict gate (`verdicts.py`) is generic: ≥2 independent cross-modality
> witnesses confirm ANY signature, so adding modalities/signals strengthens
> confirmation automatically — there is no per-protocol confirmation logic to build.

#### The three layers — "do we add a new element per protocol?" (architecture)

A recurring question: to cover BGP, IS-IS/OSPF, VLAN/STP, HSRP/VRRP, MAC-move, etc.,
do we add a new *grounding element* for each? **No.** The cases that look like
"elements" (DIA/probe, fabric-IGP) are **signatures**, not grounding. The engine has
three independent layers; only two of them grow per-protocol, and neither is grounding:

| Layer | Question it answers | Protocol-specific? | Where | Cost to extend |
|-------|--------------------|--------------------|-------|----------------|
| **1 · Grounding** (§4.2 gate) | "Are these two entities topologically related enough to link?" | **NO — agnostic** | `engine.py resolve_grounding` | ~done (generic rungs: seam / containment / adjacency; 2 weak rungs unwired) |
| **2 · Signal kinds** (collect + normalize) | "Does this protocol's event reach the engine as a canonical `kind`?" | **YES** | collectors (`src/backend/collectors/…`) + normalizer | the real work — *telemetry-coverage program* |
| **3 · Signatures** (catalog) | "Does this cluster of kinds have a NAMED, owned, confirmable root cause?" | **YES** | `catalog.py` / PG `corr_hypothesis_templates` (declarative data) | one dict per fault family (§4.5 guide) |

How a new fault class (say **HSRP failover**) actually lands:
1. **Layer 2** — a collector emits FHRP state and the normalizer maps it to a canonical
   kind, e.g. `hsrp_state_change` (entity `device` or `device:vlan`/`device:group`).
   *Without this there is nothing to ground — collection is the gate, not correlation.*
2. **Layer 1** — nothing to do. The standby going Active on one device and a
   gateway-reachability blip on the adjacent device already **ground via the existing
   adjacency rung**. Grounding never learns the word "HSRP."
3. **Layer 3** — add one signature dict: `requires` the `hsrp_state_change` kind (+ a
   corroborating probe/loss kind for the cross-modality confirm), set `owner`,
   `first_steps`, and `discriminators` (e.g. *not* a full link-down → it's a real FHRP
   election, not a cable pull). The generic verdict gate then confirms it whenever an
   independent second modality is present.

So **"more to build" = Layers 2 + 3, sequenced under the telemetry-coverage program —
not grounding.** The expensive, generic machinery (grounding, direction inference,
verdict gate, persistent objects) is built once and absorbs every new protocol for free.

**Seam-relative correlation (owner spec, 2026-06-11):** `path`/`segment` entities
are instances of the five **canonical ownership-transition seams**
(`cloud-ingestion.md` §4: DX, VPN, SDWAN, DIA, CLOUD_BACKBONE). Correlation is
computed *relative to seams*: episodes on opposite sides of a seam crossing get the
seam itself as the candidate boundary node, and a seam's `control_plane_owner`
(enterprise/isp/cloud/sdwan_controller) feeds the hypothesis verdict's `owner` field
directly — causality localizing *at* a seam is what makes "open carrier ticket" vs
"our edge" assignable. A seam's `visibility` (full/partial/blind) caps the
direction confidence claimable across it (blind seams never get onset-order votes
from inferred interior state, only from bracketing probes).

### 4.3 Causal direction inference

Directed edge A→B claimed only when at least two of three agree (else edge stays
undirected co-occurrence, `direction_conf = 0`):

1. **Onset order** — `tA + uA < tB − uB` (uncertainty intervals must NOT overlap).
   Strength scales with gap/uncertainty ratio.
2. **Topology up/downstream** — A on an entity upstream of B's entity along the
   traffic direction of an involved path (WAN edge upstream of branch users; the
   underlay segment upstream of the overlay tunnel riding it).
3. **Layer prior** — OSI causality: L1 errors → L2 → L3 reroute → L4 retrans/session
   → tunnel/overlay → DNS/TLS → L7 latency. Each `kind` maps to a layer; lower-layer
   onset directs toward higher-layer. (This prior is exactly what the failure-signature
   catalog encodes from practitioner knowledge.)

`direction_conf = weighted agreement`, `direction_basis` records which signals agreed —
auditable, shown in the evidence log.

> ⚠ **IMPLEMENTATION STATUS — vote #2 (topology up/down) is BLOCKED, not just deferred
> (re-audit 2026-06-23, checklist C7).** `_direction` casts only votes #1 (onset) and #3
> (layer); the topology vote abstains because the engine receives **undirected** adjacency
> (`TopologyAdjacency` = unordered pairs) and **role-ambiguous** seams (a seam is an
> ownership *boundary*, not a causal direction). There is no directed traffic-path graph to
> vote from. **Concrete cost:** same-layer cross-device (fabric) pairs — where `_LAYER[a]==
> _LAYER[b]`, so vote #3 abstains too — are left with only vote #1, never reaching the
> 2-vote bar even on clear onset (~46% of live edges are `direction_basis="none"`). Wiring
> #2 needs a directed source (**seam-anchored tier inference** — heuristic, north-south
> assumption, validate first; or exported **BGP-LS/IGP SPF direction**) and is research-gated
> like G4 — NOT a blind build. The 2-of-3 bar keeps this safe: a wrong topo vote can never
> force a false claim (it needs a second agreeing vote).

### 4.4 Graph maintenance

- Node cap per object: 200 (top-weighted kept, evictions logged to evidence as
  `note='evicted: weight below floor at cap'` — no silent truncation).
- Incremental: a new node only scores edges against existing nodes sharing an entity
  relation (topology index lookup) or within the temporal window — O(candidates), not O(n²).
- Two open objects sharing ≥ J% affected-entity overlap (default 40%) AND overlapping
  windows → **merge**: older `correlation_id` wins, younger gets terminal snapshot
  `state='merged', merged_into=elder`. Deterministic rule; merge event in both evidence logs.

### 4.5 Hypothesis templates — the failure-signature catalog as the rule base

Templates are **declarative data** (PG `corr_hypothesis_templates.spec`), not code:

```jsonc
{
  "id": "sig.wan_congestion",
  "title": "WAN edge congestion",
  "layer": "L3/L4",
  "requires": [                       // evidence coverage: fraction satisfied drives score
    {"kind": "if_util_high",   "entity_type": "interface", "role": "wan_edge"},
    {"kind": "probe_loss",     "entity_type": "segment",   "min_deviation": 3.0},
    {"kind": "qos_drops|if_discards", "entity_type": "interface", "optional": true}
  ],
  "discriminators": [                 // the look-alike killers — practitioner gold
    {"not": {"kind": "bgp_path_change", "within": "10m"},
     "else_prefer": "sig.routing_instability"},
    {"not": {"kind": "if_errors", "min_deviation": 3.0},
     "else_prefer": "sig.physical_degradation"}
  ],
  "direction_expect": "interface → path → service",
  "verdict": {
    "owner": "netops",                // netops | carrier | cloud_provider | app_team
    "first_steps": ["Check QoS queue drops per class on the WAN edge",
                    "Compare utilization vs CIR on the affected circuit",
                    "Verify no recent traffic-shift (routing change, new top-talker)"]
  }
}
```

Scoring per open object:

```
coverage      = satisfied required clauses / total required        (optional clauses add ≤ 0.1 bonus)
contradiction = any discriminator's "not" clause violated → score ×0.2 AND the
                else_prefer template is force-evaluated (competing hypotheses by construction)
confidence_rank = coverage, × 0.2 when contradicted
```

`confidence_rank` orders the hypotheses of one case. It says how much of a signature the evidence matches. It is
no probability and no measure of proof. The first design multiplied it by the weight of the graph and by the
direction; the engine never did, and since 3.20.0 neither the code nor this text says so. The graph acts
elsewhere: it decides which events share a case, and which events are related closely enough to confirm.

The label beside a hypothesis comes from rules, not from the number:

| Label | Needs |
|---|---|
| confirmed | the corroboration gate below |
| likely | every required event, nothing against it, and a further event from a witness that is independent of a required one. Several events of one observer, and context such as more traffic or a login, are not enough (3.20.0) |
| suspected | anything less |

Top-K (default 4) kept **always** — ranked list, never a single answer. Rank flips
require min-dwell 2 evaluation cycles (no flapping headline). Every satisfied/violated
clause writes a `corr_evidence` row with role `supports`/`contradicts`/`discriminates`.

**Verdict tiering — corroboration gate (rca-market-research.md C4):** every modality
class has a documented blind spot (probes ≠ app-traffic fate; SNMP/flows blind to
gray failures — verified; control plane blind to silent data-plane drops), so **no
single modality class confirms a data-plane verdict**. Each hypothesis score carries
`modality_coverage` = distinct modality classes among its satisfying episodes
(active probe / passive flow / control plane / device telemetry); a verdict renders
as `confirmed` only with ≥ 2 classes, else `suspected` — regardless of
confidence_rank. This generalizes `w_reinforce` from a score bonus into a verdict
gate; templates' `requires` clauses choose *which* modalities matter per fault class.

**Evidence independence (owner, pre-freeze 2026-06-11):** modality diversity alone
is not corroboration — two measurements that are operationally dependent on the same
failed observer must never confirm each other (a device's own `if_down` plus loss on
a probe *launched from that same device* share the observer's fate). Every signal
carries `observer_id` (§2.1): the entity that produced the measurement — the device
itself for SNMP/gNMI/syslog, a vantage-agent id, a cloud API account, a flow
exporter. `confirmed` requires ≥ 2 modality classes from **≥ 2 distinct observers**;
hypotheses expose `observer_coverage` alongside `modality_coverage`, and templates
may declare stricter per-fault-class independence (e.g. tunnel verdicts require
evidence from both tunnel ends).

**`undetermined` is a first-class outcome (owner, pre-freeze 2026-06-11):** an
object whose best hypothesis fails the coverage/confidence floors is NOT assigned a
forced root cause. `top_hypothesis = 'undetermined'`, and the object carries
`evidence_missing` — derived mechanically from the nearest templates' unsatisfied
`requires` clauses plus blind/partial seam visibility: *"affected path confirmed;
root cause not confirmed. Missing: no cloud-side probe, no DX BGP state, no underlay
loss source."* Impact confirmation and cause confirmation are independent
statements; declaring the second absent is what builds NOC trust.

**Invariant — ranking and verdict are orthogonal, kept sacred:** rank-1 ≠ confirmed.
A hypothesis can lead the ranking and remain `suspected` (or the whole object
`undetermined`). The API returns both fields; the UI renders both; no layer may
collapse them into one.

Built-in starter set ships with the engine (wan_congestion, routing_instability,
physical_degradation, dns_impairment, cloud_region_degradation, tunnel_mtu_blackhole);
the user-authored catalog replaces/extends these — same schema, hot-reloaded from PG,
versioned. **The engine's quality scales with the catalog, by design.**

#### Authoring a new signature — the per-fault-family checklist (Layer 3)

This is how the catalog grows to cover new fault classes (VLAN/STP, HSRP/VRRP,
MAC-flap, …). It is **declarative authoring, not engine surgery** — grounding (Layer 1)
and the verdict gate already absorb the new class. The only hard prerequisite is
**Layer 2**: the relevant events must already arrive as canonical signal `kind`s (if
not, that collector/normalizer work comes first — there is nothing to match otherwise).

For each new fault family, add one entry with:

1. **`id`** — `sig.<scope>.<class>` (scope ∈ access / wan-edge / middle-mile / internet
   / cloud; or add a scope for a new layer, e.g. `sig.access.fhrp-failover`).
2. **`requires`** — the canonical kinds that *define* the class. **For a `confirmed`
   verdict to be reachable, require at least two DIFFERENT modality classes from
   INDEPENDENT observers** (the gate in `verdicts.py`): e.g. a control-plane event on
   the device + a probe/flow witness off-box. A single-modality signature can only ever
   reach `suspected` — that is correct, not a bug.
3. **`discriminators`** — the look-alike killers (`not {kind…} else_prefer sig.…`). This
   is the practitioner gold that prevents "everything looks like X." Name the sibling
   it should defer to (e.g. FHRP election vs. a real uplink-down → prefer
   `local-link-fault`).
4. **`verdict.owner`** + **`first_steps`** — who acts and the first 3 NOC moves.
5. **`direction_expect`** — the causal arrow (e.g. `device → gateway → service`).
6. **A fixture** in `test_fixtures.py` (`{name, signals[], expect:{top, tier}}`) — the
   regression that proves the new signature fires at the intended tier and doesn't
   steal objects from its discriminators. **No signature is complete without it** (§11).

Worked sketch — **HSRP/VRRP failover** (assuming Layer-2 `hsrp_state_change` exists):

```jsonc
{
  "id": "sig.access.fhrp-failover",
  "title": "First-hop redundancy failover (HSRP/VRRP)",
  "layer": "L2/L3",
  "requires": [
    {"kind": "hsrp_state_change", "entity_type": "device", "role": "fhrp_group"},
    {"kind": "probe_loss|probe_rtt_anomaly", "entity_type": "segment",   // independent
     "min_deviation": 3.0, "optional": true}                            //  cross-modality witness
  ],
  "discriminators": [
    {"not": {"kind": "link_state_change", "within": "2m"},              // a real cable pull,
     "else_prefer": "sig.ent.access.local-link-fault"}                  //  not an FHRP election
  ],
  "direction_expect": "device → gateway → service",
  "verdict": {"owner": "netops",
    "first_steps": ["Confirm which member is Active and why the prior Active demoted "
                    "(priority/preempt, tracked-object/interface down, timer expiry)",
                    "Check the standby uplink + tracked interface for a coincident flap",
                    "If flapping, raise priority hysteresis / fix the tracked object"]}
}
```

Grounding links the standby's `hsrp_state_change` to the adjacent device's symptom via
the **existing** adjacency rung; the verdict gate confirms it the moment an independent
second modality (the gateway probe) is present. Nothing in Layers 1–2 changed.

---

## 5. API design

Engine-internal (FastAPI, mTLS via the existing tlsconfig seam, never exposed raw):

```
POST /internal/signal-ingest        # non-bus producers (Go API alert/topology pushes
                                    # if Vector hop is down); schema-validated; idempotent
GET  /internal/healthz              # consumer lag, watermark age, open-object count
```

Public, on the Go API (authz + tenant scoping enforced there — zero-trust toward the
engine; Go re-derives tenant from the principal, never from the engine response):

```
GET /api/correlations?from=&to=&state=&entity=&service=&min_confidence=
        → corr_objects_latest page (tenant-filtered in the CH predicate, RLS pattern)
GET /api/correlations/active
        → PG corr_active join latest snapshot (the NOC "needs attention" feed)
GET /api/correlations/{id}                      [?version=N]
        → one snapshot (default latest): object + hypotheses + affected + evidence summary
GET /api/correlations/{id}/graph                [?version=N]
        → nodes + corr_edges + per-edge evidence notes (the UI causal-graph view)
GET /api/correlations/{id}/timeline
        → version history: how hypotheses/graph evolved over the object's life
POST /api/correlations/{id}/ack | /close        # ops lifecycle → PG registry (audited)
GET /api/correlations/{id}/replay   (admin)
        → re-runs the engine pure-function over corr_signals[window] at the snapshot's
          engine_version; returns diff vs stored object (drift = bug or config change)
```

WebSocket: existing event hub gains topic `correlations` (object opened / version++ /
closed / merged) — powers the front page's live "Top Active Issues".

---

## 6. Example lifecycle (the Dallas mockup scenario, step by step)

1. `09:42:10` Telegraf/gNMI util sample → z-deviation on `dallas-edge:Gi0/1 if_util`
   accumulates; CUSUM crosses → **episode E1** (onset 09:42:04 ± 15 s). Severity high
   → **object C-7f3a opens**, version 1: one node, zero edges, hypotheses: none ≥ floor.
2. `09:43:20` STAMP probe segment `dallas-edge→equinix-pop` loss 4.2% → **E2**
   (onset 09:43:02 ± 5 s). Router: best edge vs C-7f3a = w_t(58 s, τ=300)≈0.82 ×
   w_topo(interface on segment's path = 0.8) × reinforce(metric+probe = 1.25) = **0.82**
   ≥ ATTACH → joins. Direction: onset order ✓ (gap 58 s ≫ uncertainties) + topo
   upstream ✓ + layer prior (L2/util → path) ✓ → **E1→E2, direction_conf 0.9**.
   Version 2 persisted: `sig.wan_congestion` coverage 2/2 required (util + probe loss),
   no contradictions yet → confidence_rank 0.66, rank 1.
3. `09:44:40` Teams latency SLO alert (rp.platform.events) → **E3** on service `teams`
   (attached via path overlap; service_id present because attribution Phase 2 — in
   Phase 1 the same signal arrives entity_type=path). Edges E2→E3 (onset+topo+layer).
   `09:45:55` VPN degradation alert → **E4**, same pattern. Version 3–4.
4. `09:46:00` scheduled topology pull: **no BGP path change** in window → discriminator
   `not bgp_path_change` **passes**; `sig.routing_instability` force-evaluated anyway,
   scores 0.18 (coverage 1/3) — kept as rank-2 competing hypothesis, shown as such.
5. Object stabilizes: rank-1 `sig.wan_congestion` 0.74, affected = {dallas-edge,
   Gi0/1, segment dallas→equinix, services teams+vpn}, verdict owner=netops,
   first_steps rendered on the front page's Recommended Actions. Meta-alert raised;
   member alerts deduped under it.
6. `10:31` all episodes cleared ≥ quiesce window (15 m) → **closed**, terminal
   version 9. Object queryable forever; `?replay` reproduces it bit-for-bit from
   `corr_signals`; the front page's "What changed" renders version timeline.

---

## 7. Multi-tenancy & zero trust

- Every signal, object, edge, evidence row carries `tenant_id`; engine state
  (windows, candidate pools, objects) is partitioned per tenant — **episodes never
  correlate across tenants**. Platform/global ('') correlates only infra-stack signals
  (strict-tenancy model).
- Engine validates every consumed record against per-kind schemas (malformed →
  dead-letter topic `rp.platform.events.dlq` + counter, never a crash).
- Go API is the only public surface; it enforces authz/RLS exactly as for findings
  today. OperatorRestricted tenants: their correlation objects are hidden from the
  platform operator on every endpoint (same enforcement point as flows/findings).
- LLM note: if Iris later summarizes objects, it receives the rendered evidence log
  (already sanitized, no secrets by construction) — §15 OWASP rules apply unchanged.

## 8. Failure modes and handling

| Failure | Handling |
|---|---|
| **Late / out-of-order signals** | Event-time windows + per-source watermark; lateness ≤ 120 s → retroactive insert + re-score; later → evidence row flagged `late`, object NOT rewritten (append-only honesty). |
| **Clock skew across sources** | Per-source skew estimate (ingest_ts − ts EWMA) widens that source's onset uncertainty; direction inference refuses onset-order votes when uncertainty intervals overlap — degrades to undirected, never guesses. |
| **Alert storm / signal flood** | Bounded per-tenant queues; storm mode at threshold: collapse episodes by entity prefix, coarsen to the 5 m window only, log `storm_mode` in every snapshot produced under it (scores are marked degraded). Backpressure to Kafka (pause/resume), never OOM. |
| **Topology stale/unavailable** | Snapshots embed `topology_version`; staleness > 2 pull intervals → grounding still resolves against the **last-known** topology/seam inventory with w_topo capped at 0.4 + evidence note (stale grounding is declared, never silent). Pairs that cannot ground even against the stale snapshot are **deferred to the candidate pool** until topology refreshes (and counted) — the §4.2 admission gate never relaxes; the engine never falls back to ungrounded temporal correlation. |
| **Engine crash / restart** | Manual offset commit AFTER snapshot persist; on boot: reload open objects from PG + latest CH snapshots, resume from committed offsets. Versioned idempotent writes ⇒ at-least-once delivery is safe (duplicate snapshot = same (id,version) content, deduped at read by version). |
| **Hypothesis flapping** | Min-dwell 2 cycles before rank-1 flip; full ranked history preserved in version timeline (a flip is itself diagnostic signal). |
| **Cardinality explosion** | Node cap 200/object with logged evictions; candidate pool TTL = window span; per-tenant open-object cap (default 50, breach raises a platform alert — that's an incident in itself). |
| **Split-brain objects** | Deterministic merge rule (§4.4); merge recorded in both evidence logs; API redirects merged ids to the survivor. |
| **False merges** | Merge requires entity-overlap ≥ 40% AND window overlap AND combined graph diameter ≤ 6 — three independent brakes; merges are versioned and visible, never silent. |
| **Replay drift** | `engine_version` = code semver + config hash; replay compares stored vs recomputed and reports diff — CI gains a golden-incident replay test (lab-generated scenarios as fixtures). |

> **Build note (⑥, 2026-06-12, `engine.py`/`replay.py`):** shipped as a pure
> deterministic core (`run_window`: signals × catalog × seam views → snapshots)
> + persistence loop + replay runner. Two contract decisions recorded here:
> (1) **snapshots embed their grounding context** — the seam views the gate
> grounded against (plus `topology_version` = their content hash) are stored
> inside the `corr_objects.hypotheses` JSON under `grounding_context`, so
> replay rehydrates the context from the snapshot and NEVER grounds against
> live state: objects stay re-runnable bit-for-bit forever even as the seam
> inventory evolves, and inventory drift can't masquerade as engine drift.
> (2) **pins are compared, never substituted** — replay cannot time-travel
> code, so an engine/catalog pin mismatch is itself a reported finding,
> distinct from structural drift (drift on matching pins = determinism bug,
> CI-grade). Rehydrated signals keep their stored `signal_id` verbatim
> (identity round-trip). v0 direction claims need both available votes
> (onset order + layer prior) while the topology up/down vote abstains until
> the graph-topology feed lands; the engine consumes ACTIVE seams from the
> Go API's enrichment export (`seams.json`, the device_tenant.csv plane).
> Golden fixture: `fixtures/golden-dallas-window.json` (the §6 Dallas scenario,
> incl. an ungrounded bystander that must stay excluded), CI-gated by
> `test_replay.py`.

## 9. Phasing (aligns with the front-page MVP cut)

- **P1 (with front-page Phase 1):** normalizer + `corr_signals` (this IS #53's spine) +
  episode detection + 5 m window + graph builder + built-in template set + CH/PG
  persistence + `/api/correlations*` + WS emit. Infra-only (service_id null).
  Existing `/findings` API kept, backed by episodes (compat view). **Seam inventory
  is a P1 dependency, not later** — populated by the seam bootstrap engine
  (cloud-ingestion.md §4.1); the grounding gate's differentiator is worthless
  against an empty inventory.
- **P2 (with service catalog):** service dimension joins the graph (attribution
  stream); path/segment entities from probe placement; hypothesis templates gain
  service-scoped clauses.
- **P3:** user's failure-signature catalog loaded as templates (the differentiator
  moment); per-signature lab replay fixtures; meta-alert dedup feedback loop.
- **P4 — Replay-driven calibration (named milestone, owner):** input = labeled
  incident fixtures (lab scenarios + replayed production objects); output = fitted
  node caps, EDGE/ATTACH floors, τ constants, dwell cycles, modality/independence
  thresholds. **Until P4 completes, accuracy claims are qualitative only** — product
  copy cites replayability and evidence coverage, never accuracy numbers. Also P4:
  cross-domain (cloud-log) signals as new sources — schema already admits them
  (`source` enum extension).

Out of scope here: UI views (front-page doc), cloud-log collectors (own lane),
ML-learned causal discovery (post-calibration research, only on top of the
deterministic core — never replacing it).

## Competitive note — config/drift as causal signals (Cisco study, 2026-06-15)

The Cisco Cloud Control / AI Canvas study
(`docs/design/research/cisco-cloud-control-aicanvas-study.md`) flagged a real white
space: Cisco's network and **security** assurance live in *separate* products, so a
policy/config change is never a first-class node in the same causal object as the
network symptom it caused. Our spine can close this without new architecture:
**admit change / config-drift / policy events as `corr_signals` via a `source` enum
extension** (e.g. `change`, `sot_drift`), grounded like any other signal (the device
/ seam it touches), so "what changed" sits *on the causal graph*, not in a side feed.
Roadmap, post-P1 — the front page already reads these as discrete change kinds
(front-page §5); this is the deeper "fold into the object" step. Keeps the grounding
gate (no edge without seam/topology grounding) unchanged. The study also validates
the honesty posture: their RCA rests on an opaque LLM (self-reported accuracy, no
independent benchmark) — our `undetermined` + `evidence_missing` + replay is the
checkable counter-position, worth keeping prominent rather than hiding.
