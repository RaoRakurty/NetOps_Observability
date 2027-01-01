# Telemetry Catalog — the load-bearing replacement for MIB templates

A source-agnostic, **validated-fidelity** catalog of how this product collects and
normalizes telemetry across vendors/platforms/versions. The governing principle:

> **Validated fidelity is the product truth — not vendor documentation.**
> A path that exists in a vendor model but doesn't actually stream is *worse* than
> no path: it reads as covered and fails silently. So no row is "supported" until
> a captured fixture proves it normalizes correctly.

## The three catalogs + shared identity

| File | Role |
|------|------|
| `identity.yaml` | **Shared identity model** — canonical entity keys (device, ifName, vrf, peer, …) + the raw per-vendor aliases that reconcile to them, so metrics + events + flows join on the same identity. |
| `collection.yaml` | **Collection catalog** — `(vendor, platform, os_version, signal_family, method, path/OID/API, mode, interval)` → **fidelity_status**, last_validated, fixture, cost. |
| `normalization.yaml` | **Normalization catalog** — raw → canonical `device_*` (path match, enum map, unit, label set, **owner transport**, dedup key). Applied by `normalize.py` (code-owned, tested) — NOT buried in gnmic YAML. |
| `events.yaml` | **Event/parser catalog** — syslog/trap grammars → canonical event schema, AND (since A3) the EXECUTABLE rule table the correlation engine's parser runs. |

## Fidelity ladder (collection.yaml `fidelity_status`)

`doc_claimed` → `lab_validated` → `live_validated` → `degraded` → `failed`

- **doc_claimed** — a reference says it exists; untested. *Candidate, not supported.*
- **lab_validated** — a captured fixture replays to correct canonical output in CI.
- **live_validated** — confirmed flowing end-to-end on the live lab.
- **degraded** — works in some conditions, fails in others (must carry `issue_ref`).
- **failed** — claimed by docs but proven not to work (must carry `issue_ref`).

Only `lab_validated` / `live_validated` may be advertised as supported.
**See the `arista/ceos … device_bgp_peer_state … degraded` row** (`ceos-bgp-gnmi-issue.md`)
— established BGP not delivered under a persistent multi-target subscription. That
row is exactly why this catalog exists.

### What the ladder does NOT say: correlation delivery

`fidelity_status` grades ONE thing — whether the (vendor, platform, signal-family)
row's path collects the correct canonical value. It says nothing about which
*consumer* receives it. Until now that distinction was invisible, because every
gNMI row had exactly one destination: VictoriaMetrics.

As of 2026-09-02 gnmic can also produce canonical MetricEvents to the correlation
bus (`netops.metrics`) — `deployment/docker/gnmic/gnmic-correlation.yaml`, gated
by `ENABLE_GNMI_CORRELATION` / `GNMIC_CONFIG_FILE` and **off in every shipped
profile**. That lane is CONFIGURED AND FIXTURE-PROVEN, **not live-attested**: no
deployment has yet been observed turning a gNMI sample into a `corr_signals` row.

So **no row's `fidelity_status` was promoted, and no `delivery:` column was
added.** Adding a `delivery: victoria | victoria+correlation` attestation column
here would be a claim about a path this catalog has not seen work, which is
exactly the failure mode the ladder exists to prevent (the cEOS BGP row above).
The column lands when a live run shows the signal, together with the rows it
actually covers — which, given the ownership gate, will be the gNMI-OWNED
families only (BGP session state / FSM transitions, Nokia SRL memory), not the
interface or CPU/temperature rows that SNMP owns.

Status meanwhile: `docs/TEST_REPORT_metric-trap-lane.md` and `docs/INGESTION.md`.

## Tooling

```bash
cd telemetry-catalog
python3 catalog.py          # invariant check (fidelity ladder, owner collisions, fixtures exist)
python3 conformance.py      # replay validated fixtures through normalize.py, assert canonical output
python3 -m pytest -q        # invariants + conformance + explicit canonical anchors
```

`conformance.py` is the gNMI analogue of LibreNMS `.snmprec` replay: capture real
subscribe streams (`fixtures/*.jsonl`), replay through the engine, assert the
contract. This is how a `doc_claimed` row earns promotion to `lab_validated`, and
the regression guard that keeps the catalog honest.

## Phasing

- **Phase 1 (done)** — schema + harness + 3 validated families: interfaces (oper/admin status), BGP peer-state, memory.
- **Phase 2 (done)** — event/parser catalog (`events.yaml` + `parse_events.py`): BGP/OSPF adjchange + link-state syslog grammars → canonical event schema, sharing the identity model. Each event family declares `correlates_with` + `join_on` so events ⨝ metrics on the same identity (a BGP adjchange event joins `device_bgp_peer_state` on `(device, peer)`). It is the authoritative spec for the correlation engine's `src/correlation/producers.py`. Firewall fw_event schema (PAN/FortiOS) lands with Phase 3.
- **Phase 3** — import P1–P5 research rows as `doc_claimed` candidates (OSPF/ISIS/BFD/MPLS/LDP/IPsec/QoS/SD-WAN/firewall).
- **Phase 4** — validate vendor-by-vendor; promote rows to `lab_validated`.

### Event catalog tooling
```bash
python3 -m pytest test_events.py -q      # grammar parsing + the correlation invariant
python3 -m pytest test_bake_rules.py -q  # the rule table + its bake
python3 -m pytest test_trap_rules_a9.py -q   # the trap rows, replayed through the producer
python3 -m pytest test_config_change_rules.py -q  # the A9b config-change rows, likewise
python3 bake_rules.py                    # regenerate src/correlation/parser_rules.py
python3 bake_rules.py --check            # CI drift guard (exit 1 if stale)
python3 coverage_matrix.py               # regenerate docs/design/telemetry-coverage-matrix.md
python3 coverage_matrix.py --check       # CI drift guard for that artifact
```
`catalog.py` also validates the event catalog: every event family must declare a
`join_on` of canonical identity keys it actually produces. An event whose paired
metric is a not-yet-built Phase-3 family is printed as a tracked forward-reference,
not a failure.

---

## A3 — the catalog IS the parser

Until A3, `events.yaml` was a **spec** that `src/correlation/producers.py`
mirrored by hand: one `if` branch per family, one copy of every regex on each
side, and nothing that could tell you when the two disagreed. (They did — see
*The one declared divergence* below.) Now the catalog **is** the parser:

```
events.yaml  rules[]            ← the single source of truth
      |
      |  bake_rules.py                (validate → compile → generate)
      v
src/correlation/parser_rules.py       GENERATED, checked in, drift-guarded
      |
      +--> producers.classify()       runtime: raw event → Signal
      +--> parse_events.parse_event() conformance: raw event → canonical event
```

**Why a bake and not a runtime read.** The correlation image copies
`src/correlation/` only (`deployment/docker/Dockerfile.correlation`);
`telemetry-catalog/` is a repo artifact and is not shipped. A runtime YAML read
would resolve to the real rules in tests and to *nothing* in production. So the
table is compiled at development time into a checked-in module, and CI proves
the two agree (`bake_rules.py --check`, plus `test_bake_rules.py` here and
`test_parser_interpreter_a3.py` in the engine).

**Adding a symptom is a ROW plus a fixture**, never a code branch.

### Rule row schema

| Field | Meaning |
|-------|---------|
| `rule_id` | Stable id — the Prometheus label and the provenance stamp on every signal. Fixed set: no device string can widen it. |
| `lane` | `syslog` \| `trap` \| `port` \| `catalog`. The first three are producer lanes and are baked into the image; `catalog` is conformance-only (a family the canonical schema covers and no correlation lane consumes yet — the NGFW rows). |
| `source` | The wire `Source` stamped on the Signal: `syslog` \| `trap`. |
| `kind` | The emitted Signal kind (∈ `producers.EMITTED_KINDS` for syslog/trap). |
| `entity_type` | `device` \| `interface` \| `device_or_interface` — the declared scope. |
| `family` | The event family it implements → fidelity ladder + canonical `event_type`. `null` = a grammar with no family; it stamps fidelity `code` and the conformance reader skips it. |
| `vendors` | The vendor grammars the rule targets (documentation + audit). |
| `markers` | UPPER-CASE classification-token literals the guard tests — **the ingest pre-filter is derived from these** (`producers._CP_GUARD_MARKERS`). |
| `pattern_src` | The message regex the guard tests, as source text; the screen's other half. Must occur as a live `re` node of the row's own `guard` — the bake refuses it otherwise. |
| `severity` | A fixed severity, when the rule has one. |
| `state` / `state_re` | The fixed state / the regex it derives state with (provenance + digest metadata). |
| `generic` | The unclassified severity-floor safety net (#80 §4), counted apart from typed rules in the promotion rate. |
| `fidelity_status` | **A9** — this ROW's own rung on the ladder, for a rule whose symptom is already a family but whose grammar is evidenced differently from the family's other rules (a TRAP twin of a syslog symptom is exactly that). It WINS over the family lookup, and it is a CATALOG claim, so it never enters `rules_hash`. |
| `shadow` | **A8** — evaluated and COUNTED (`corr_parser_shadow_hits_total{rule_id}`), emits nothing, falls through. How a candidate grammar earns promotion on real traffic before it is allowed to produce evidence. |
| `guard` | The boolean tree that decides whether the rule fires. |
| `extract` | Named field extractions — **lazy and memoized**, so a row can carry a grammar only the conformance reader needs without taxing ingest. |
| `emit` | `kind`, `metric`, `modality`, `entity{type,id,when,else}`, `severity`, `native_id`, `content_tag`, `tokens`, `attrs`. |

**Guard nodes** — `{all: […]}` `{any: […]}` `{not: n}` `{always: b}`
`{contains: [FIELD, "LIT"]}` `{re: [FIELD, "pat", FLAGS]}` `{eq|ne: [FIELD, v]}`
`{equals_any|not_in: [FIELD, [...]]}` `{truthy: FIELD}` `{var_true: name}`
`{severity_floor: syslog|trap}`.

**FIELD** is a lane haystack or `$var` (an extraction, run lazily):

| Lane | Haystacks |
|------|-----------|
| `syslog`, `catalog` | `msg`, `msg_u`, `tag`, `ctoken`, `ctoken_msg_u` |
| `port` | `pctoken`, `msg` |
| `trap` | `oid`, `name`, `etype` |

**Extraction specs** — `{const: v}` `{field: F}` `{var: n}` `{lane: n}`
`{ev: [k1, k2]}` (raw event keys, first truthy) `{re: [[F, pat, group, flags], …]}`
(first alternative) `{findall: [F, pat, flags]}` `{nth: [listvar, i]}`
`{vb: [oid…]}` / `{vbname: [substr…]}` / `{vbindex: [column oid…]}` / `{inetaddr: FIELD}` (SNMP varbinds; `vbindex` = the table index, `inetaddr` = an InetAddress index → canonical IP text or empty)
`{pick: {find: […], reject: […]}}` `{alt: [spec, …]}` `{bool: guard}`
`{case: [{when: guard, value: template}]}` `{template: "…"}` `{severity_num: true}`
`{scan: {target, target_order, order, field, default, target_scope,
target_fallthrough}}` — the state primitive. Any spec also takes `lower: true`
and `slice: N`.

**Templates** are `{var}` and `{var|default}`. A token whose vars are all empty
is **dropped**, never rendered as a stub; `local: true` qualifies a
DEVICE-LOCAL name as `<device>:<name>` (tracker 168 — a bare `Gi0/5` welded
every switch in the estate into one RCA object).

### The one declared divergence

`bgp_adjacency_change` declares `new state (\w+)` as its transition target with
`target_scope: catalog`. The conformance reader honours it (a flap *into*
Established is an `up`); the executable rule does not, because consulting it
would re-classify every "old state X new state Y" line already stored. The
defect is **recorded in the row** rather than hidden in a second grammar, and
`test_parser_interpreter_a3.py` pins the list of such divergences at exactly
one, so a new one cannot appear quietly.

## Vendor packs (tracker 387)

A vendor pack is one YAML file in `vendor-packs/`. **Adding a vendor means adding a
file.** The engine, the bake and the Vector generator name no vendor.

| Key | What it holds |
|---|---|
| `pack`, `vendor` | The pack's name and the vendor it stamps. `vendor: null` is a vendor-neutral pack; it runs after every vendor pack and stamps nothing |
| `grammars` | Body grammars, first match wins: `parser_id`, a `literal` the line must contain, an optional `apps` list, `pattern` with named groups (`\w` and `\d` are baked as the ASCII letters and digits: Vector pays memory for each repeat of a Unicode class), `{group}` templates for `facility`, `event_type` and `summary`, `severity` (`{digit: group}` or `{word: group}`), `native_text`, `native_code`, `alarm_floor`, `category`, `fidelity`, `source`, `with_msgid` (read `<MSGID>: <message>` when the frame carries an RFC 5424 MSGID; no severity reader allowed), `fields` (event-model templates: `title`, `correlation_key`, `audit_user`, `audit_action`, `audit_source`, `audit_via`, `session_id`, `audit_groups`, `dump_id`; `{host}`, `{device}` and `{minute}` (the record's UTC event minute, `YYYY-MM-DDTHH:MM`) read the record; `[ ... ]` is an optional clause dropped when a group in it is empty) and `metrics` (`name: group` for a number, `name: {text: group}` for the matched text; written as `{value, basis: observed}`). Any template may read a group through a pack label table, `{group|table}`: the label when the table names the value, else the value. Templates in every key may use `[ ... ]` clauses |
| `severity_words` | The vendor's severity words to RFC 5424 numbers, for `{word: group}` |
| `edge_shapes` | Frame shapes syslog-ng's legacy parser cannot read, run on the raw frame before it: `match` (anchored at the PRI), then `replace` (back to plain RFC 3164) or `no_header: true` (the whole body is the message), `fidelity`, `source`. Names a shape, never a vendor |
| `envelopes` | Rewrites of a line's framing after the parser: `literal`, `pattern`, the `message` group, `lift` (field to group), `preserve_as`. No pack needs one today |
| `rules` | Ordinary rule rows (schema in `events.yaml`), each with its own `fidelity_status`. They run after the vendor-neutral rules and before the generic net |
| `guidance` | Per fault family: `event_types`, `impact[]`, `next_checks[]`; written onto a matching record as `guidance` with `basis: pack_guidance`. Advice only: it moves no signal and stays out of the rules hash, as do `fields` and `metrics` |
| `labels` | Vendor-scoped plain-language names, `{table: {value: label}}`, read by `{group|table}`. Printable ASCII with no quote, backslash or dollar sign. Part of the rules hash: a summary may read one |
| `fixtures` | Lines with the parse (`expect`) and the signal (`signal`) they must produce, each with its fidelity. `signal` may also assert `state`, `link_cause`, `peer`, `failure` and `entity` by value. Optional `msgid` (the frame's RFC 5424 MSGID), `timestamp` (the record's event time, a quoted RFC 3339 string with its zone; a fixture without one is run at a fixed time) and `source` (where the line comes from; required for a doc_claimed vendor pack without captures). A pack with no fixtures does not bake |
| `wanted` | Rows that have no source yet, so the gap is recorded rather than guessed |

**`alarm_floor` is the D3 rule as data.** It is the worst severity at which a line of
that grammar may alarm on severity alone. A line beyond the floor reaches the engine
only through a typed row, at the severity the row states. Only `crit` may open an
object alone from a pack, and `test_vendor_packs.py` enforces it over the table.

**A `doc_claimed` row must cite its `source`,** and the bake refuses it otherwise.

After editing a pack:

```bash
python3 telemetry-catalog/bake_rules.py && python3 telemetry-catalog/coverage_matrix.py
python3 telemetry-catalog/source_equivalence.py && python3 telemetry-catalog/record_pack_corpus.py
python3 scripts/gen-syslog-packs.py && python3 scripts/gen-syslog-admission.py
cp deployment/docker/vector/generated/syslog-admission.vrl deployment/helm/correlix/files/vector/
cp deployment/docker/vector/vector.yaml deployment/helm/correlix/files/vector/
```

`tests/test_syslog_packs.py` runs every fixture on the shipped transform and adds a
synthetic vendor through a data file alone. The two executors are `src/correlation/syslog_packs.py`
and the block the generator splices into `syslog_normalized`. `gen-syslog-packs.py` also
splices `edge_shapes` into `deployment/docker/syslog-ng/core.conf`;
`tests/test_syslog_edge_framing.py` sends raw wire frames through the real syslog-ng, Vector
and classifier. Add a frame there for any new shape, and assert on values.

## Relationship to the runtime

The gnmic canonical lane (`deployment/docker/gnmic/gnmic.yaml`) is a *derived
runtime applier* of these same rules. `scripts/audit_metric_contract.py` already
checks the gnmic lane against the emitted contract; the catalog is the authoritative
spec it must agree with. Capturing fixtures: `gnmic ... subscribe --format event`.


---

## A9 — the trap-coverage audit, and the coverage matrix

A9 asked of every syslog symptom the parser types: *does a standard or vendor
trap carry the same symptom, and if so does it produce the same evidence?*
Before it, the trap lane typed three families and swept everything else into the
generic `device_alarm`, so an OSPF adjacency loss reported by
`ospfNbrStateChange` and the same loss reported by `%OSPF-5-ADJCHG` were two
different kinds — the trap could not corroborate the syslog line.

**The contract a promoted trap rule signs.** It emits the SAME `kind`, entity
shape and `state` vocabulary as its syslog counterpart, so the engine sees one
symptom and two observers (the modality stays `control_plane`; only the `Source`
and the observer's collection path differ). It never invents a kind: a kind no
signature template names is inert evidence. `src/correlation/
test_trap_syslog_parity_a9.py` is the pairing table that pins it, driven by
`fixtures/trap_events.jsonl` — each fixture carries the trap AND the syslog line
for the same symptom.

**The anti-fabrication rule.** A guard may test an OID only when that OID
resolves in the vendored MIB index (`make mib-index`, generated by pysmi from
real MIB modules). A symptom whose MIB is not vendored is matched on the
MIB-decoded `event_type` instead, so vendoring the module later makes it
classify with no rule edit. `test_trap_rules_a9.py` enforces both halves.

**The artifact.** `coverage_matrix.py` generates
`docs/design/telemetry-coverage-matrix.md` — symptom × source (syslog / trap /
metric episode) × vendor × fidelity — from these rows plus the metric-episode
lane reconstructed from the collector's RCA allowlist and `metric_identity`.
It is the answer to "what does Correlix recognize?", it is drift-guarded, and
the two Go/engine tables it mirrors are re-derived and compared in
`test_coverage_matrix.py`.


---

## A9b — the config-change symptom, and why a severity hint is a product decision

A9 recorded a finding it would not act on: a **config change is invisible, not
merely untyped**. `gen_index.py SEVERITY_HINT` seeded `ciscoConfigManEvent` and
`entConfigChange` at `notice`; the Go receiver defaults an *unhinted*
notification to `notice` too; and `notice` (5) is BELOW
`producers.ALARM_SEVERITY_FLOOR` (4). A trap under that floor is stored and
searchable and **never reaches the engine — not even as the generic
`device_alarm`**. The syslog half was invisible for the mirror-image reason:
`%SYS-5-CONFIG_I` is severity notice, so it fell through every typed rule and
then below the same floor. A9 left it because typing it needs a `kind`, and a
kind no signature names is inert.

A9b closes it, in the order the change had to happen.

**1. The seed.** Config-change *and* hardware/environment notifications (fan,
PSU, temperature, FRU, entity sensor) are seeded `warning`; their recovery twins
(`jnxFanOK`, `cefcFRUInserted`, `entStateOperEnabled`) `info` — the split
`linkDown`/`linkUp` has always had. The generator's merge was also fixed: it
preserved a node's *existing* hint over the table, so a hint CHANGE could never
propagate to an OID the index already held. That is why `entConfigChange` stayed
pinned below the floor.

**2. The rows, and the V1 versioning rule.** `syslog.config.change` and
`trap.config.change` — one symptom
(`device_config_change`, entity `device`, state `changed`), two observers, the
A9 contract. `user` / `source` / `line` / `destination` are ATTRIBUTES and never
grounding tokens: a username is not an infrastructure identity, and tokening
`admin` would weld every box that operator ever touched into one correlation
object (tracker 168, at estate scale). Fidelity `doc_claimed` on both rows —
the fixtures are built from vendor documentation and MIB definitions, not
captured off a device.

> **THE RULE, and it applies to every future row: a row that would
> re-classify a V1 noise arm ships as `shadow` until the profile is versioned.**
>
> The ratified V1 workload profile (`scripts/scale-miniladder.py`
> `EVENT_MIX_NOISE`) declares specific lines as noise that NEVER classifies —
> `%SYS-5-CONFIG_I` is 35 of its 100 noise slots, a third of the V1 background.
> A rule that emits on one of them does not merely add coverage: it changes what
> the profile MEANS, and every capacity number in
> `CORRELIX_REFERENCE_CAPACITY_V1` was measured against the old meaning. That is
> a profile version, which is the owner's call — not a side effect of a parser
> change. So `syslog.config.change` shipped `shadow: true` from 2026-09-03:
> evaluated, COUNTED as `corr_parser_shadow_hits_total{rule_id}`, emitting
> nothing, its grammar fixtured under a `promoted()` context.
> `trap.config.change` was never shadowed: V1 injects syslog only.
>
> **Applied, 2026-12-02 (owner decision, tracker 220).** The owner promoted the
> row and versioned the profile: `EVENT_MIX_NOISE_V2` moves the CONFIG_I share to
> an inert line, every noise-bearing profile has a `-v2` twin, and
> `docs/scale/CORRELIX_REFERENCE_CAPACITY_V2.md` holds the (pending) numbers.
> V1's bytes are unchanged. Emitting made two grammar edits necessary: the
> mnemonic must END at `CONFIG_I` (word boundary), and the Junos `UI_COMMIT` arms
> went, because the row sits ahead of the Junos pack and would otherwise take
> the completion away from `syslog.junos.config.commit_completed` and type the
> request as a second change.
>
> A shadow row also contributes **no markers or literals to the ingest screen**
> (`producers._SCREEN_RULES`). The screen is what keeps the classifiers off the
> ~95 % of syslog that can never promote, and widening it for a row that emits
> nothing costs the whole estate and buys nothing; a shadow row is observed only
> on lines the screen already admits for another rule, and measuring the shapes
> the screen REJECTS is the `parsercov` mining path, off the ingest hot path.
> Promoted, the row's `CONFIG_I` marker joins the screen (and the generated
> admission VRL), because an emitting row's line must be admitted.

**3. `severity: info`, deliberately.** A change is not a fault; it is context.
`info` keeps it below `EngineConfig.severity_open_floor` (`high`), so a fleet
reconfiguration cannot manufacture RCA objects — a change can only join an object
a real fault already opened. That is what makes a high-rate symptom safe to
admit: in the scale harness's own mix, config-change lines are a third of the
"noise".

**4. Not inert.** The kind reaches production on the trap observer, and five
signature templates name it as an OPTIONAL clause
(BGP/OSPF/IS-IS adjacency, the SD-WAN change-induced family, and the security
hardening-drift story — where it is the only evidence that can DATE a standing
posture failure). Optional and control-plane: it raises coverage, and it can
never supply the independent second plane a confirmation needs.
