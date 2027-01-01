# src/correlation — the correlation engine, as it actually works

**Why this file exists (owner, 2026-10-24):** the correlation engine is the product's
original purpose. Its design is default knowledge for anyone writing code or approving
designs ANYWHERE in this repo. Every feature (a connector, a UI change, an ops fix) is
judged by what it gives the engine: signals, entities, topology, contrast, timing and
ownership. A change to the engine is framed as a change to one named stage below. Never
propose as new something this file says already exists.

Verified against the code on 2026-10-24 (main 646c40e2); singleton rule, clause
fields and ENGINE_SEMVER re-verified 2026-11-09 (tracker 385). **If the code and this file
disagree, the code wins: fix this file in the same change.**
Abbreviations: **E** engine.py · **M** main.py · **S** signals.py · **SC** scoring.py ·
**V** verdicts.py · **C** catalog.py · **CF** confirmability.py · **R** replay.py.
Go paths are under `src/backend/`. `[lead]` = read from the code, not yet proven by a test.

**One sentence.** Kafka lane records become canonical `Signal`s. Signals are grouped
per tenant into an event-time window. Groups of signals are joined ONLY by a ranked
relationship ("grounding"). Connected components become versioned correlation objects.
Each object is scored against a declarative signature catalog (the *rank*: competing
hypotheses) and, separately, graded by an evidence-independence gate (the *verdict*).
Objects are persisted to ClickHouse and are replayable. The core is PURE: no IO, no
clock, no randomness, no dependence on dict order (E:4-19, SC:7-9, V:7-9).

## 1. Inputs — [1] normalize (S), [2] episodes (episodes.py)

**Signal** (S:736-766): `tenant_id`, `ts` (must be timezone-aware), `source`
(S:129-161), `kind`, `observer`, `modality_class` (S:173-196), `entity_type` /
`entity_id`, `severity` (info|warn|high|crit), `native_id`, `entity_tokens`, `site`,
`path_id`, `metric_name`, `value` / `baseline` / `deviation`, `attrs`.
- `observer` carries `observer_id`, `observer_type`, `collection_path` and
  `clock_quality` (S:578-605).
- Parser provenance `{rule_id, parser_rev, rules_hash, fidelity}` rides in **attrs**,
  never in identity. `fidelity` is an attrs key, not a field (S:388-391).
- `signal_id = uuid5(SIGNAL_NS, source|native_id|ts)` (S:35, S:831). SIGNAL_NS is fixed
  forever.

Construction gates send the record to a `DeadLetter` (S:572) when:
- observer / kind / entity is missing;
- `ts` is naive;
- an entity token carries a tenant/org/global/all/ssid/wlan prefix (S:776-791).

Size caps (S:37, S:52-55): strings 256/128/512, tokens ≤32, attrs ≤4 KiB.

| topic | handler | source / modality | observer · collection_path |
|---|---|---|---|
| netops.metrics | handle_metric M:12709 | metric / device_telemetry; CUSUM episodes `if_/bgp_/igp_state_/device_resource_/cloud_resource_anomaly` | device id · `snmp_poll` |
| netops.metrics, `signal_family: overlay_tunnel` | `_handle_polled_tunnel` → `polled_tunnels.py` (`CORR_POLLED_TUNNELS`, default OFF) | metric / control_plane; the kinds, tunnel id and tokens of the SD-WAN BFD trap, read from the edge's own history. Registry-anchored | device id · `snmp_poll` |
| netops.syslog | handle_syslog M:13597 | syslog / control_plane or device_telemetry per rule (parser_rules.py) | event hostname · direct |
| netops.snmptrap | handle_snmptrap M:13088 | trap / control_plane (CPU/memory threshold rows: device_telemetry, the modality of the episode they land beside) | device · direct |
| netops.probes (+DEM) | handle_probe M:13021 | probe / active_probe; authority classified M:12957 | vantage |
| netops.flows | handle_flow M:13759 | flow / passive_flow; CUSUM → `flow_volume_anomaly` | sampler · `flow_export` |
| netops.controller_events | M:13176 → controller_events.py:120 | controller / **management_plane** | `<source_system>:<integration_id>` · `via_controller` (no instance suffix) |
| cloud · app.edge · verification · app identities · wireless | M:13402 · 13495 · 13224 · 13455 · 13248/13327 | cloud (via_cloud_api) · app-edge · active_verification · APP_IDENTITY (enrichment only, never a node, E:471-474) | — |
| netops.bgp | handle_evidence_event | evidence classes (`signals.EVIDENCE_CLASSES`; `bgp` only since 3.12.0 — netops.security is no longer consumed) | platform evaluator |

Line refs in this table were re-verified on 2026-11-19 (`grep -n "def handle_" main.py`). Other `M:` refs in this file are as of when they were written; `main.py` grows, so find the symbol before relying on a line number.

**Security is self-contained (owner decision 2026-12-03, ENGINE_SEMVER 3.12.0, INVARIANTS §48).**
No security VERDICT is correlation evidence: hardening / compliance posture, advisory exposure,
config-drift findings, future device-activity anomalies. Stage [1]: the `security` class is gone
from `signals.EVIDENCE_CLASSES`, so the default `CORR_EVIDENCE_TOPICS` is `netops.bgp` and a
`security_*` record that reaches the generic intake anyway dead-letters as an unknown kind
(never `corr_signals`, never the window). The Go producer (`secbus.Producer`) writes every
security record to `netops.security.audit` only (the findings store; the router indexes it
exactly as before); nothing writes `netops.security` (topic + ACLs removed in a later release).
Stage [5]: `STANDING_SECURITY_KINDS` and its counter are gone. Stage [6]:
`sig.ent.security.exposure-story` / `...hardening-drift-story` are gone (the firewall / NAT /
WAF / proxy `sig.ent.security.*` templates read NETWORK faults and stay). Stage [7]:
`layers.py` / `coverage.py` drop the security kinds; `ModalityClass.SECURITY` stays in
`verdicts.SUPPORT_PLANE_MODALITIES`, fail-closed, and `Source` / `ModalityClass` keep the
`security` enum values stored rows carry. Device-stated network lines
(`device_config_change` from syslog / trap) are untouched. The generic verdict gate below
(`verdict_attr`) stays as registry machinery no class declares today. Proof:
`test_security_decouple_312.py`.
**The controller lane: stored, never windowed (tracker 532 b, 2026-12-06).** The rule above did
not reach `netops.controller_events`, where vManage's failed AAA logins and UTD / IPS /
zone-firewall alarms arrived as `controller_alarm` (a failed login at `high` could open an object
alone). The connectors now type every controller-relayed security record with a closed kind —
`security_login_failure` (vManage `system-aaa-login-fail`, a failed login in its audit log) or
`security_alarm` (the 14 UTD / ZBFW rules and `aaa_Admin_Password_Change`; the generic webhook
accepts both) — and stage [1] `main.handle_controller_event` writes the `corr_signals` row (the
event feed keeps the record) and then returns before `buffer_signal` for any kind in
`controller_events.CONTROLLER_SECURITY_KINDS` (and its `_clear`), counted
`corr_controller_security_withheld_total{kind}`: never a node, never part of an object, at any
severity. Both registry rows are `correlation_eligible=False`, HIDDEN, rca NONE. The same
"kept, not windowed" seam as the lane's BGP never-established rule. No template, gate or constant
moved: ENGINE_SEMVER does not move. Proof: `test_controller_security_kinds_532.py`.

**Security PR0 (owner decisions 2026-12-02, ENGINE_SEMVER 3.11.0, INVARIANTS §42).** The
review found 494 of the lab's 496 CONFIRMED objects were `threat-signal-story`, mostly on
Correlix's own polling traffic; the threat-detection lane (Go `internal/threatlane`) was
removed. Stage [1]: `security_signal` / `security_signal_clear` are no longer registered
kinds (no producer; a stray record dead-letters), and `handle_evidence_event` withholds
from the window any record whose stated verdict is not a fault — the class row declares
`verdict_attr="status"`, `evidence_verdicts={fail, warning}`
(`signals.evidence_verdict_withheld`; a `*_clear` always passes, a class with no
`verdict_attr` (bgp) is unaffected). The row is still written to `corr_signals`; counted
`corr_evidence_not_evidence_total{reason}` (closed `signals.EVIDENCE_WITHHELD_REASONS`) and
`corr_evidence_events_total{outcome="not_evidence"}`. Before it a passing control
("exposure-telnet Pass, telnet is not enabled") became an exposure node: the engine keys on
kind and never read the verdict. The Go producer enforces the same rule at the bus seam
(`secbus.IsEngineEvidence`: Pass/Unknown/NotApplicable/Error go to `netops.security.audit`).
Stage [6] and [7] deltas: §4 and §5. (Its proof file was folded into
`test_security_decouple_312.py` in 3.12.0, when the class itself was removed.)

**SNMP allowlist.** `rcaMetricFamilies` names 20 metrics; everything else stays in
VictoriaMetrics only (`collectors/metric_events.go`). The 19th and 20th (significance PR 5b.1)
are A4 CONTEXT, never scored (`producers.CONTEXT_METRICS`, §1 A4): `device_sysuptime`
(SNMPv2-MIB sysUpTime, TimeTicks, family device_resource, unit timeticks) and
`device_ospf_nbr_adjacency_required` (1 required / 2 not required, RFC 2328 §10.4, decided by the
collector from OSPF-MIB ospfIfTable + ipAdEntNetMask in `collectors/ospf_adjacency.go`, absent
when undecided; same (device, raw ospfNbrTable index) identity as `device_ospf_nbr_state`, sent
ahead of it in a poll). No gnmic subscription produces either (the shaper admits them for parity).
Rollout: engine before collector, collector rolled back first. The 18th, `device_bgp_peer_admin_status`
(significance PR 5c-go, owner D8 2026-12-06), is BGP4-MIB `bgpPeerAdminStatus` stop(1)/start(2);
gNMI maps OpenConfig neighbor `enabled` and SR Linux neighbor `admin-state` onto the same values
(gnmic `canon-bgp-admin-state`). Same (device, peer) identity as `device_bgp_peer_state`, polled
before it. `series_admission.SERIES_SEMANTICS` (bgp / state); since significance PR 5c it is A4
CONTEXT (`producers.CONTEXT_METRICS`, routed after the gates; counted, never scored, feeds no CUSUM
or tracker-495 memory) and its one reader is the admin memory `bgp_peer_admin.py` (§1 A4, PR 5c).

**Vendor packs (tracker 387, 2026-11-09).** `telemetry-catalog/vendor-packs/*.yaml` is
one file per vendor: body and envelope grammars, a severity map, rule rows and fixtures.
`syslog_packs.py` is the engine's executor and names no vendor; the same rows compile into
the aggregator's Stage B (`scripts/gen-syslog-packs.py`), so the two cannot disagree.
`syslog_severity_num` also reads the severity a pack grammar finds in the message.
`syslog_alarm_num` is what the screen and the generic net act on: when a pack grammar
matched and the severity is past its `alarm_floor`, it returns None, so reading a severity
never opens an object by itself (owner D3). A line withheld that way with err or worse in
its own text, that no typed or `known_benign` row took, is counted
(`corr_syslog_high_severity_no_signal_total{path}`, PR 14), since a rise is a fault nobody
has a rule for; the count decides nothing. The hash covers the packs: `rules_hash(RULES,
PACK_DIGEST)`. The VRL's `cx_inventory_vendor` comes from the registry row (PR 12, vendor
from discovery through the vendor profiles); an inventory vendor narrows the grammars in
both executors, and `vendor_source` records `inventory` or `format`. Pack rows sit behind the vendor-neutral
rules and ahead of the generic net. A `known_benign` row counts the line
(`corr_parser_known_benign_total`), emits nothing and ends the walk; unlike a shadow row it
is a decision, not a candidate. Stage [1] only: no template, gate or constant moved, so
ENGINE_SEMVER does not move.

**Syslog framing (tracker 387 PR 10, 2026-11-09).** Until then syslog-ng reset PRI to 13 for
every vendor and read RFC 5424 with its legacy parser, so `ev.severity` was always `notice`
and the generic net was silent by accident. It is now the device's real severity, and the
message is clean, with the `%FAC-N-MNEMONIC` at its start (`syslog-ng/core.conf` p_frame).
Three things changed at stage [1] because of it, nothing else:
- `syslog_severity_num` also reads the mnemonic digit at the START of the message
  (`_BODY_SEV_RE`), where the tag used to carry it. Text later in a line is the sender's and
  states nothing.
- `syslog.generic.device_alarm` opens alone only on emerg/alert/crit: err arrives as `warn`,
  below `severity_open_floor`, and joins a component if one grounds to it (owner D3). The
  trap net keeps err → high: traps were never suppressed, so nothing changed there.
- `syslog.link.state_change`: a `%LINEPROTO-*-UPDOWN` down line from a sender with no process
  tag (`appname` `unknown`, IOS-format) is `warn`, because IOS logs the same line after a
  fault and after a `shutdown`; the first line of the pair says which. `%LINK-3-UPDOWN` opens,
  and `%LINK-5-CHANGED ... administratively down` is a `warn` link change with
  `link_cause=admin` (tracker 388, `vendor-packs/cisco_ios.yaml`). EOS logs a tag and only the
  protocol line, so it stays `high` with no cause. No typed row reads PRI. A port name with
  spaces (IOS-XE `SDWAN System Intf IDB`) is taken whole up to ", changed state" (≤ 8 words);
  before 2026-11-29 it was cut at the first space, so the syslog port never matched the same
  transition's trap ifDescr (tracker 374, INVARIANTS §44, recorded cEDGE-40 fixture).
`.facility` no longer carries the PRI facility (that is `syslog_facility`): `local` is a screen
literal, and a fleet on local7 would have passed every line through the prefilter.
`ev.timestamp` is the device's own time when it can be believed. An RFC 3164 time has no zone
or year: within `SYSLOG_CLOCK_SKEW_TOLERANCE_S` it stands, which keeps sub-second order; past it
the aggregator replaces it with the edge's receive time (`ts_source=edge_receive`, the claim in
`device_timestamp`, `clock_skew_s` stamped), so a device logging local time still correlates. A
frame with `Z` or an offset keeps its timestamp whatever it says, because it can truly be old:
re-stamping would fabricate freshness, as `buffer_signal` already reasons, which clamps the
future and counts the past. So a wrong clock with a stated zone does not correlate, and
`clock_skew_signal` reports it.

**Syslog link cause (tracker 388).** The packs stamp `link_cause` in the trap rows'
vocabulary (admin | fault | unknown) only where the line itself states it: IOS/IOS-XE, IOS XR,
NX-OS, Junos, SR Linux (oper-down-reason) and SONiC (portmgrd). Every such row is `warn`, so
stages [5]/[6] read it exactly as they read the admin trap (test_link_cause_syslog_388.py).
The vManage relay states it too (388c): `interface-admin-state-change` carries
`correlation_hints.link_cause=admin`, which stage [1] lifts into the attr only for link kinds
and only from that vocabulary (`controller_events.controller_link_cause`); the oper-state
event states nothing. EOS and SR OS syslog and the Viptela interface trap carry none;
their shutdowns state the cause through the trap's ifAdminStatus and, since 3.10.0, the
polled ifAdminStatus on the metric lane (§2 singleton rule, `if_admin_cause.py`).

**Config-change syslog (tracker 220, owner 2026-12-02).** `syslog.config.change` left
shadow: IOS/IOS-XE and EOS `%SYS-5-CONFIG_I` and NX-OS `%VSHD-5-VSHD_SYSLOG_CONFIG_I` now
emit `device_config_change` (info, entity the sending host, token the host only), beside the
trap twin `trap.config.change`. The guard requires the mnemonic to END at `CONFIG_I`, and the
row names no Junos arm: it sits ahead of the pack rows, and Junos commits stay with
`syslog.junos.config.commit_completed` (one commit, one change). One symptom, two observers:
both signals are stored, but they share a node (`entity_type:entity_id:kind`) when the device
is spelled alike, so a clause is satisfied once and rank and verdict equal either observer
alone (test_config_change_symptom.py §7); both are control_plane, so neither can be the
other's confirming pair. Stage [1] only: no template, gate or constant moved, so
ENGINE_SEMVER does not move. The capacity workload that used CONFIG_I as noise is versioned
to V2 (`docs/scale/CORRELIX_REFERENCE_CAPACITY_V2.md`).

**Admission gates.**
- Metric lane: an event older than −120 s / +3600 s is dropped (M:925-926, M:12426).
- Other lanes (`buffer_signal`): a ts more than 120 s in the future is clamped; a ts
  more than 1 h old is counted, not dropped (M:1947-1961).
- `debug_only` and `internal_self_probe` probes are persisted but never enter the
  window (M:1910-1920).
- Tenant check: `verified_tenant` (M:660) refuses a claim that contradicts the registry;
  "" becomes "global". On the registry-anchored lanes (syslog, snmptrap, flows) an
  identity the registry does not know is refused (`identity_unattributable`).
  **Cloud metrics (tracker 392, 2026-11-24):** a `signal_family: cloud_resource`
  sample's `device` is the resource NAME, which any tenant can give a device, so its
  identity is `cloud:<index>` (the provider resource id; `main.CLOUD_IDENTITY_PREFIX`)
  and the lane is registry-anchored: a resource the cloud inventory does not list (or
  two tenants list) is refused, never "global". The api writes those rows from the cloud
  inventory into the same registry file (`internal/cloudtenant`; a device identity can
  never enter the namespace), and the aggregator stamps by the same key and keeps a miss
  out of VictoriaMetrics. A cloud key attributes from EXACTLY one row in both readers
  (aggregator `length(crows) == 1`; `_tenant_registry` treats any repeated `cloud:` row as
  a miss, even under one tenant) — defence in depth, the writer never repeats one. Every
  other metric is unchanged (unanchored, by `device`).
  Stage [1] admission only: no template, gate or constant moved.
  The registry (`device_tenant.csv`, `telemetry_enrichment.go`) has one row per
  inventory device **id**, **name** and **address**. `identity` and `tenant_id` are the
  first two columns and are read by position; the inventory facts after them
  (`device_id, vendor, model, site, role`, PR 12) are never read here. The id row matters: traps and
  metrics carry the id, e.g. the SNMP scan id `vedge-20-1e95f00f`. Before
  2026-10-25 the id row was missing and those traps were quarantined. An identity
  claimed by two tenants is left out by the writer and dropped by the reader
  (`_tenant_registry`).
  **Controller-only devices (tracker 371).** A device an integration reports and no
  collector of ours polls used to get no row at all. Now (`internal/devidentity`) every
  such device gets its `ctl-<system>-<hash>` id row under its owner (the id hashes the
  owner); a PLATFORM-owned one also gets its name, management address and interface
  addresses (the shared listener is the platform's channel). A tenant-owned one gets
  nothing derived from an address or a name (owner rule 2026-11-01, tenant = channel;
  tracker 372 carries that stream half). Tiered and additive: an identity any directly
  collected device presents is never claimed, and one more than one device holds names
  nobody, so every direct row is byte-identical. The writer holds the previous file until
  the controller source has answered once, and while platform controller devices exist
  but the interface map is unread. Stage [1] admission inputs only: no engine change.
  The controller lane calls `verified_tenant` too (since 2026-10-24, unanchored: a
  claim the registry contradicts is quarantined; `handle_controller_event`).

**Trap meaning is data (tracker 387, 2026-11-09).** The Go receiver stamps
`event_state` (raise|clear|point), `severity_native_text/_code` and typed values from
`collectors/mibs/packs/*.json`, so no vendor name is in its code. The `trap.sdwan.*`,
`trap.bfd.*` and `trap.resource.*` rows read those fields. Owner rule "ingestion is
not incident creation" and D3: a row emits `crit` only for a raise the vendor calls
critical; everything else is `warn`, below the open floor, and can still join a
component. `controller_*` and resource recoveries arrive as `<kind>_clear`; since
tracker 380 so do interface, BGP, OSPF, IS-IS, routing and VTEP ups (see "Recoveries
are clears", §8). A BFD
trap binds `<tloc pair>` without the controller's `@instance`, and its device token is
its observer, which `Node.tokens()` drops: the bare node shares no token with vManage's
`<pair>@<ci>` node or the endpoint devices, and `adjacency_key()` keys only `@` ids, so
with canonicalisation off it grounds to NOTHING (an island; tracker 430). The canon
`tunnel` axis (§1) makes it the controller's node.

**Resource-threshold dwell and busy-poll CPU (tracker 489, owner 2026-11-24, ENGINE_SEMVER
3.8.0).** Stage [1], at the window entry (`main.buffer_signal`, after the tenant and identity
canonicalisation; `resource_dwell.py`). A device's own CPU / memory THRESHOLD alarm — a trap or
syslog row of kind `device_resource_anomaly` with `attrs.resource` ∈ {cpu, memory}
(`trap.sdwan.cpu_threshold`, `trap.sdwan.memory_threshold`, `trap.resource.cpu_threshold`
(CISCO-PROCESS-MIB), `syslog.sdwan.cpu_high.*`; Juniper and Nokia have no such row) — is held
for `CORR_RESOURCE_DWELL_S` (300 s) per (tenant, tenant-canonical device, resource): a clear
inside it suppresses every held raise (counted `corr_resource_flap_suppressed_total`; the raw
rows are already in `corr_signals`), expiry releases ONE signal (the highest-severity raise,
earliest on a tie, own ts / signal_id) from the engine loop (`main.release_resource_dwell`,
after the proactive sweep). The device key goes through the tenant's resolver
(`canonical_device`), so the trap (`vedge-20-…`) and its syslog twin (`vEdge-20`) are one
condition. While a released condition stands, further raises pass; a clear ends it and always
passes (never a node). Bounded (`CORR_RESOURCE_DWELL_MAX`, 10k groups; overflow releases the
oldest early, counted); per-process and not persisted (a raise pending at a restart is not
released); `CORR_RESOURCE_DWELL_S=0` = 3.7.0. Lab, 7 days: 40,729 trap + syslog raises (10,697
crit) → 13 reach the window (4 crit); the vEdges flap across the line every ~66 s. **Busy-poll:**
a CPU signal (that threshold alarm, or the metric lane's `device_cpu_*` episode) from a model in
`catalog.BUSY_POLL_PLATFORMS` (registry model from `entity_resolver.json` `devices[].model`,
`EntityResolver.model_of`; today `vedge-cloud`) is recast to `device_cpu_context` capped at warn
(kind is not part of signal_id). No template reads it (`coverage.INTENTIONAL_BLIND`); stage [5]
drops a component made only of context kinds with it in (§2). Residual: a CPU that hovers across
a threshold line on an ordinary box never stands 300 s and so never surfaces through the alarm;
the metric lane's CPU episode still sees a sustained level change.
**Controller-relayed thresholds, on event time (owner 2026-11-25, ENGINE_SEMVER 3.9.0).** vManage's
`cpu-usage` / `memory-usage` events and `CPU_Usage` / `Memory_Usage` alarms are canonical
`device_resource_anomaly` ("back to normal" on an event, or the alarm that clears it → `_clear`; an alarm's `active=false` only means it had ended when read, never a clear — tracker 524) with
`correlation_hints.resource` and, on events, `node_role` from `device_type` (vmanage/vsmart/vbond →
controller, vedge/cedge → edge; `nms/vmanage_kinds.go`); stage [1] lifts both into attrs from closed
vocabularies (`controller_events.controller_resource` / `controller_node_role`). `Source.CONTROLLER`
joins the dwell, but on EVENT time, because a 5-minute poll (lab mean lag 280 s) puts a raise and its
clear 4 s later a whole poll apart in arrival: a clear in [first raise, first raise + 300 s]
suppresses the group in either delivery order (recent clears per key are kept, a poll can carry the
clear first); the group is released once its integration's watermark (`ResourceDwell.observe`, every
controller signal at the window entry) passes first raise + 300 s + `CORR_RESOURCE_DWELL_POLL_MARGIN_S`
(120 s = the vManage cursor overlap), or a clear past the dwell proves it stood, or the lane has been
silent 600 s past that (fail-open, counted). The release is stamped at the newest time the lane
proves it still stood (watermark − margin, no later than the clear that ended it, never before first
raise + 300 s), keeping its stored signal_id and naming its onset in `attrs.dwell_onset`: unstamped,
a polled release is ~700 s behind and the 516.5 s horizon prunes it before it correlates. Counted
`corr_resource_dwell_polled_total{outcome}`; kill switch `CORR_RESOURCE_DWELL_POLLED=0` (3.8.0). Lab
week replayed offline: 25,046 relayed raises → 20 releases (arrival clock: 170).

**BGP transition semantics (tracker 387, 2026-11-10).** Owner rule: only an ESTABLISHED
session going down is a session failure. The receiver decodes the peer from the row index
(gen_index.py writes each column's INDEX clause into the OID index; IOS-XE's bare
cbgpPeer2 index is a pack `tables` row), groups one transition's ~6 reports
(`transition_id`, `transition_seq`, `occurrence_count`) and stamps
`bgp.transition_class` (session_lost | session_up | never_established | progressing |
unknown), filling a report's missing prior state from the same transition or the peer's
last state (`bgp.prev_state_basis`). Stage [1] (`trap_control_signal`): a
`bgp_adjacency_change` down whose transition is never_established or progressing (the
trap's own fsm_from/fsm_to first, then the receiver's class) emits NO signal and is counted
(`corr_trap_bgp_not_session_failure_total{class}`); "unknown" or no class leaves the rule's
reading as it was. **Trap intake counters (2026-11-29):** `ingest.traps_dropped` counts only a
REJECTION (tenant refused → quarantine, or dead-lettered); a trap that makes no signal is
`traps_withheld` (that BGP rule), `traps_unclassified` (no row) or `traps_unattributed` (no
inventory device). Before the split the withheld retries of one never-established neighbour
were ~97% of `traps_dropped` (~75% of `traps_received`) and kept `CorrEventsDroppedRising`
lit. Counting only: no signal, hash or constant moved. The lab's idle <-> active neighbour used to open a `high` singleton per
transition. Dedup of the six reports stays `trap_collapse.TransitionCollapser` (main.py).
Both sides pin the classifier to `collectors/testdata/bgp_transition_classes.json`. No
template, gate or constant moved: ENGINE_SEMVER does not move.
**The controller lane obeys the same rule (P-424934, 2026-11-11).** The classifier is
one Go package, `internal/bgpfsm` (the trap receiver's `classifyBGPTransition` delegates to
it; its own test reads the same pinned fixture). vManage's `bgp-peer-state-change` carries
only the new state, so `nms/vmanage_events.go` takes the prior state from the same
device|peer's previous report — in that poll, or remembered ACROSS polls by
`nms/vmanage_bgp_memory.go` (basis `peer_history`). The memory is owned by the
registered transformer (one per Runtime), keyed tenant + integration + device|peer
(§3a), bounded (16384 peers LRU, 32 reports each) with a 24 h TTL on the controller's
event times; a report re-polled in the 2-minute overlap is one report. With no such
report the new state alone decides (`new_state`): session_up, or `unknown`, which reads
as a down (fail-open). `peer-routerid=0.0.0.0` decides NOTHING: IOS / IOS-XE clears the
remote router-id on teardown, so a session up for days drops with one idle report and
0.0.0.0 — the session failure the rule counts (Fable review of P-424934). It is only an
annotation (`correlation_hints.bgp_peer_routerid=unset`). So the lab's idle <-> active
neighbour reads `unknown` once per process start and `never_established` after. It
stamps `correlation_hints.bgp_transition_class` / `bgp_transition_basis`; the event, its
kind and severity are unchanged. Stage [1] (`main.handle_controller_event`): the corr_signals row is written as
before, then a `bgp_adjacency_change` whose class is never_established or progressing
(`controller_events.bgp_not_a_session_failure`) is NOT buffered and is counted
(`corr_controller_bgp_not_session_failure_total{class}`, /healthz
`ingest.controller_bgp_not_session_failure`). No class, "unknown", session_lost or an
out-of-vocabulary value reads as before. Before this, the lab neighbour's idle <-> active
reports reached the window as seven `high` session downs on cEDGE-81 and served as the
exposure story's "network fault". Other connectors (and vManage's `BGP_Router_Down`
alarm) stamp no class yet, so they read as before.
**The metric lane too (tracker 495, 2026-11-29).** `bgp_session_admission.BgpSessionAdmission`
in `main.handle_metric` (after `verified_tenant` and canonicalisation, before the counter-rate
stage and the episode detector): a bgp-family sample (state or counter) of a peer whose
`device_bgp_peer_state` has never shown established (6) in this process is NOT scored and is
counted (`corr_metric_bgp_not_established_total`, /healthz `ingest.metrics_bgp_not_established`);
a peer with no state evidence reads as before (fail-open); once established, always admitted.
Keyed (tenant, entity), LRU-bounded (`CORR_BGP_SESSION_MEMORY_MAX`, 65,536). Before it the lab
neighbour's idle <-> active state series opened 407 `bgp_state_anomaly` episodes in 7 days
(62 objects, 34 topped by `bgp-peer-flap`). vmalert follows the same rule
(`BGPSessionDown` needs an established sample in the last 7 days; `BGPPeerNotEstablished`
warns otherwise). **The trap lane reads the same memory (tracker 495, trap remainder,
2026-11-29):** a `bgp_adjacency_change` down whose transition class the trap cannot state
(`bgp_transition_class` == "": BGP4-MIB `bgpBackwardTransition` carries no state,
`cbgpPeer2BackwardTransition` may carry fsm_to only, no receiver class) is withheld in
`main.handle_snmptrap` when `BGP_SESSION_ADMISSION.never_established(tenant, entity)` — the peer
has state evidence and was never established — counted as `never_established`
(`corr_trap_bgp_not_session_failure_total`), `traps_withheld`, and
`corr_trap_bgp_withheld_by_peer_state_total` (/healthz `ingest.traps_withheld_by_peer_state`).
Any trap reporting the session UP marks the peer established for both lanes
(`observe_established`). The trap's own evidence wins (fsm_from=6 → session_lost stands); no
state evidence → the down stands (fail-open); a restart forgets the memory until the next state
poll (lab: one a minute). Lab: 86 such downs in 7 days on cEdge-81 → 192.168.200.34 → 0. No
template, gate or constant moved: ENGINE_SEMVER does not move.

**A device's interface rows outlive its polls.** `interface_ips` and `ifindex` in
`entity_resolver.json` are each device's LAST-KNOWN rows, so `device_for_ip` still
recovers a trap sent from an interface address by a device that has stopped answering.
The retention is on the collector side (`collectors/if_rows_retention.go`; the wire
format is unchanged): a completed walk replaces the rows, and they go when the device
leaves the inventory or changes tenant, or 7 days after its last completed walk. An
address two devices claimed at once stays claimed by both, so it stays ambiguous.
Gauge: `collector_if_rows_retained_devices`.
**The controller feeds the same rows (tracker 387 PR 13a).** vManage's per-device interface
list (ifindex, addresses, VPN, description) reaches `interface_ips` and `ifindex` through the
api's interface bridge (`if_bridge.go`, `internal/ifbridge`), keyed by the inventory device
the controller's key resolves to OWNER-STRICTLY (never by address). VPN ≥ 65528 and
loopback/link-local addresses are skipped at the source; SNMP and NMS rows for one device
merge (same port canonically → the SNMP spelling; disagreement → the newer reading; one
address on several ports of one device → the walk's port, else the non-tunnel one, tracker
437 — a cEdge's `Tunnel1` never names `GigabitEthernet1`'s address); NMS rows
outlive their polls for the same 7 days. The wire format is unchanged, so stage [1] reads
them like SNMP rows. Gauge: `netops_nms_iface_bridge_rows{source,outcome}`.

**Trap attribution (tracker 387 PR 13c', 2026-11-10).** The Go receiver names the
device by management address, then an interface address exactly one device reports
(`nms.InventoryIndex.DeviceForAddress`; VPN ≥ 65528 loopbacks and shared addresses
name nobody), then sysName, then v1 agent-addr, each rung only with the device's
credential proven, and stamps `attribution_basis` (`mgmt_ip|interface_ip|sysname|
agent_addr|none`). Stage [1]: `handle_snmptrap`'s `device_for_ip(host)` recovery runs
ONLY for a record without that field (an older receiver); a stamped `none` is a refusal
and stays unattributed (`ingest.traps_recanon_declined`). The receiver also stamps
`interface`/`ifindex`/`interface_basis`; `_trap_interface` still reads the varbinds.
**Controller-only devices (tracker 371 R2).** After every direct rung, the receiver
consults RECEIVE-ONLY identity targets: one per profile a controller-only device's OWNER
may use (`snmpcred.ReceiveOnlyTargets`, owner-strict), never polled. They prove strictly —
their own community only (never `SNMP_COMMUNITY`/`public`), v3 only by an HMAC verified
with that device's own candidate (a failed guess keeps the unknown-sender outcome, never
refuses the trap) — and an address any other device holds names nobody. The trap then
carries the `ctl-*` id, whose registry row (R1) gives the owner's tenant.

**Raw evidence is durable.** `corr_signals` is written BEFORE the aggregation plane and
the window filters (e.g. M:8157-8161).
- Aggregation plane: aggregation.py:30. OFF in the image (M:2138), ON in compose.

**Episodes** (episodes.py:37-56).
- Two-sided CUSUM: H=4σ, K=0.5σ, at least 20 baseline samples; clears after 3 samples
  with |z|<1σ.
- Severity from peak z: <5 warn, ≥5 high, ≥8 crit (`producers.severity_for`).
- **Series key (tracker 522).** (tenant, entity, metric), plus the row for a multi-index
  `device_resource` sample (`episodes.series_index`: per-core CPU, per-sensor temperature,
  per-pool memory; `""`/`system` = whole device, printable, ≤64 chars). The entity stays
  the device; only the CUSUM state, the A4 watch, the legacy z-score key, the episode's
  `native_id` and `attrs.series_index` carry the row. Every other family keys as before.
- **σ floor (owner 2026-11-24, ENGINE_SEMVER 3.7.0, kill switch `CORR_SIGMA_FLOOR=0`,
  default ON).** For the counter and resource families the detector divides by
  `σ_eff = max(σ, SIGMA_FLOOR_REL·|mean|, SIGMA_FLOOR_ABS[metric])` and freezes σ_eff at
  onset (octets / `flow_bytes_rate` 12,500 B/s = 100 kbit/s; errors / discards / FCS
  0.1/s, REL 0.10 for both; CPU 2 pts; memory / temperature 1). Before it an idle port's
  12.8 → 13.9 B/s scored z ≈ 2,366 (crit), and σ = 0 swallowed a clean counter's first
  error into the baseline. Every RCA family is floored or listed in `SIGMA_FLOOR_EXEMPT`
  (states, BGP FSM transitions, speed); other metrics keep the legacy z byte for byte.
  The legacy z-score lane (`main.score`, `netops.findings` kind `anomaly`, read by Iris,
  reports and the flows view) divides by the same σ_eff (`main.SCORE_SIGMA_FLOOR`, same
  constants and switch, tracker 488): before it the lab wrote 5,222 critical findings in 7
  days from octet rates at z up to ~20,000. Findings are not objects, so no hash moves.
- **Interface kind split (3.7.0).** `producers.INTERFACE_METRIC_KINDS`: octets →
  `if_metric_anomaly` (traffic VOLUME), errors → `if_errors`, discards → `if_discards`,
  FCS → `if_crc`, oper/admin status → `if_state_anomaly`. `device_if_speed` is collected and
  counted (`corr_metrics_not_scored_total`, /healthz `ingest.metrics_not_scored`), never
  scored (vManage flips loopback speed 10 ↔ 1000) (`producers.UNSCORED_METRICS`;
  `UNSCORED_INTERFACE_METRICS` is the same set under the name main imports).
  `producers.CONTEXT_METRICS` (sysUpTime, the OSPF adjacency role, PR 5b.1; bgpPeerAdminStatus,
  PR 5c) are never scored either, but are read by A4 after the gates (§1). Volume kinds (`producers.VOLUME_KINDS`:
  `if_metric_anomaly`, `flow_volume_anomaly`) are capped at warn in `episode_signal`.
- **Seasonal SHADOW (N-H6 step 4, flag `CORR_SEASONAL_SHADOW`, default OFF, 2026-11-19).**
  Owner ruling: "the correlation engine's truest intention shouldn't be diverted." A side
  channel beside this stage (`seasonal_shadow.py`, hooked in `main.feed_episode_detector`
  right after `DETECTOR.observe`): each metric sample is scored against the tenant's hourly
  roll-up profile (`netops.series_hourly`, read at `tenant_scope=<tenant>` by a background
  task; the Go `internal/nlquery/seasonal` maths, parity-pinned), and each episode the
  detector OPENS is counted as `seasonal_confirms` / `seasonal_quiet` / `no_baseline`
  (`corr_seasonal_shadow_onsets_total`, /healthz `seasonal_shadow`). **Nothing reads it
  back:** no Signal, attrs, corr_signals row, archive slice, hash, template, verdict or
  object changes, ON or OFF — it deliberately writes no attrs, because attrs are persisted,
  replayed and 4 KiB-capped (an added key could truncate a clause key). No decision module
  imports it (test-guarded). Not in the engine hash and no constant moved: ENGINE_SEMVER does
  not move. Acting on it (step 5) needs a fresh owner ruling.
- The other legacy lane, the syslog burst detector (`syslog_burst.py`, tail of
  `handle_syslog` + `main.sweep_syslog_bursts`; kind `correlation`, component `syslog`),
  writes findings only: no Signal, no window, no object. Since 2026-12-12 one episode per
  (tenant, host): opens at max(30 points, 3 × the host's learned usual level) in 60 s
  (usual = its smoothed BUSIEST minute of the last 10, not its mean: a spiky host never
  settles against a mean),
  closes after 10 min below half of that (the sweep closes a silent host too), one row an
  hour between. A pack's `event_category=management_audit` line at info / notice scores 0;
  `security_audit` (every refusal) always counts. ENGINE_SEMVER does not move. Proof:
  `test_syslog_burst_episodes.py`.
- Syslog, trap and controller records are point signals.
- Cumulative counters (octets/errors/discards/fcs, BGP FSM transitions) become a
  per-second rate per (tenant, entity, metric, collection_path) BEFORE the detector
  (tracker 379, counter_rate.py; kill switch `CORR_COUNTER_RATES=0`).
- **Series admission (P6 PR-C2, flag `CORR_SERIES_ADMISSION`, default OFF,
  2026-11-07).** One metric series per device across SNMP + controller (owner,
  NMS_DEVICE_IDENTITY §8); the CUSUM key stays (tenant, entity_id, metric). ON, on the
  metric lane only: (1) one sample per (series, `CORR_SERIES_BUCKET_S`=60 s bucket)
  across DIFFERENT collection paths — first arrival owns the bucket, a later sample
  from another path for that or an earlier bucket is dropped and counted
  (`EpisodeDetector.cross_source_dropped` → ingest `series_cross_source_dropped`,
  `corr_series_cross_source_dropped_total`); a path's own samples always pass; state
  in `_SeriesState` (MAX_SERIES LRU); (2) an RCA-family sample whose declared `unit`
  contradicts `series_admission.SERIES_SEMANTICS` (pinned by parsing Go
  `rcaMetricFamilies`, vManage realtime units and the gNMI shaper) is refused before
  the counter-rate stage and counted (`series_unit_rejected`); (3) `EpisodeEvent.sources`
  → `attrs["series_sources"]`; several sources → observer path =
  `verdicts.conservative_collection_path` and the witness sits in EVERY source's
  authority bucket (§5). OFF byte-identical (test_series_admission_p6.py).
- **Stage [1] identity canonicalisation (P6 PR-D blocks 2026-11-08, PR-E wiring;
  flag `CORR_IDENTITY_CANON`, default OFF, REQUIRES E1 `CORR_ORIGIN_OBSERVER` AND
  `CORR_SERIES_ADMISSION` — requested without both it stays off, logs an error at
  start-up, gauge `corr_identity_canon_enabled 0`; ENGINE_SEMVER unchanged until the
  default-ON PR).** One box / session / port reaches the engine under a different
  spelling per lane (syslog hostname or management IP vs inventory id; `Gi1` vs
  `GigabitEthernet1`; the controller's peer rewritten to an inventory id), so the
  evidence never met. `canon.py` (pure): `canon_iface_key` (table-free port key, a
  superset of Go `canonIface`, drift-tested; digit-only names → an ifIndex marker),
  `canonical_peer`, `canonicalize_detailed(sig, resolver)` (D1 syslog BGP host →
  `<device>:<peer>`, also for the A4 `bgp_session_not_established` check derived from
  it; D2 host → device id; D4 `<device>:<port key>`; D5 controller peer → its
  address), `canonicalize_series` (the metric-lane key; digits are an ifIndex only
  when the source declares `index`), and the `tunnel` axis (tracker 430): a TRAP PATH
  signal with `tunnel_scheme=tloc_pair` and a bare pair becomes `<pair>@<ci>` when
  exactly ONE controller instance's `sdwan_bfd` rows for that pair, in the signal's own
  tenant bucket of topology_links.json (`main.cached_tunnel_scope_for`, never ∪ global,
  mtime-cached, stat-throttled), name the trap's sender as an endpoint; no row →
  `abstain_unknown`, several → `abstain_ambiguous`, a scope for another tenant →
  `abstain_conflict`; the bare token is swapped for the scoped one. Rewrites `entity_id` + the raw device token only,
  never `native_id`/`signal_id`; stamps `attrs["canon"]={raw,basis}` on a rewrite
  only; abstains (keeps the raw spelling) on unknown/ambiguous/generic/conflicting
  identities; refuses a resolver not scoped to the signal's tenant.
  `entity_resolver.identity_resolver_for` is the TENANT-ONLY resolver (never ∪ global;
  collision-dropping (device, key) → ifName index); `main.cached_identity_resolver_for`
  memoizes it per (tenant, file mtime), caching only tenants the file holds.
  **Seams (ON):** event lanes (syslog, trap, controller, proactive) in `buffer_signal`
  AFTER `canon_tenant`, BEFORE the E1 origin stamp, and so AFTER every lane's
  `agg_admit` (the aggregation plane keeps raw keys: INVARIANTS §10a); the metric lane
  in `handle_metric` after `verified_tenant`, before the counter-rate state, the
  episode detector, A4 and the z-score. `corr_signals` keeps the RAW entity (written
  before the window); the window, the archive slice and therefore objects and replay
  carry the canonical one — replay never comes through `buffer_signal`, so it is
  flag-independent. Counted `corr_identity_canon_total{lane,axis,outcome}` (closed
  labels; axis `signal` = one per call) + /healthz `ingest.identity_canon_<outcome>`.
  OFF: canonicalize is never called, byte-identical (test_canon_identity_p6.py,
  test_identity_canon_isolation.py, test_identity_canon_wiring_p6e.py,
  test_source_parity_e7.py `KNOWN_DIVERGENCES` / `_ON`).

**Significance registry (significance PR 3, owner decisions 2026-12-05, tracker 520; SHADOW).**
`significance.py` is the typed per-kind registry of the approved design: one `KindRow` for
every kind any lane can put on the spine (132 rows; a `<kind>_clear` reads its base row as a
derived CLEAR). Protocol truth per row: `cls` (fault | degradation | activity | context |
unknown | clear), `prerequisite`, `lifecycle` (the clear rule), `required_attrs`, `rca`
(anchor | support | context | none — "may anchor", the stage [7] gate still decides).
Policy: the five visibility flags (`visibility`, `correlation_eligible`, `problem`, `rca`,
`notify`), `maintenance`, `dwell`. Provenance: `authority` (Source values), `severity`
source, `scope`, `evidence`, `confidence`, `fixture_status` + `fixture`. Attribute
variants key ONLY on `CLAUSE_ATTR_KEYS` through `clause_attr` (link_cause=admin → activity,
row 2; node_role=controller → support, row 13). No text heuristic: an unregistered kind is
UNKNOWN (opens only at crit). `read(kind, attrs)` is total. `REGISTRY_DIGEST` (sha256 of the
canonical rows) is exported (/healthz `significance`, `corr_significance_registry_info`)
and joins the config hash, with `SIGNIFICANCE_RULES_REV`, ONLY while `CORR_SIGNIFICANCE` is on
(PR 4b, 3.13.0; flag-off hash stays `d92aacb66561`). Totality is CI-enforced by
`test_significance_registry.py`, which computes the receivable kinds from the lanes
themselves (coverage.EMITTED_KINDS, producers.RULES + clear_when, CLOUD_KINDS, the
controller entity table + Go `nms/generic.go genericKinds` + `wireless_events.go` with
clears, A4 checks, wireless onboarding, synthetic / app-edge / app-identity) and fails
naming what to add; it also pins the design's representative rows, the digest, and that
every row declares a fixture (8 owed, listed). D13 (congestion template unanchored and needing
`if_util_high`, which no producer emits, so loss beside drops headlined it at 0.55): with
`CORR_SIGNIFICANCE` on, the catalog anchors that clause (PR 4d, stage [6], §4); off it is
unchanged. D14
(`cloud_bgp_session_up` / `cloud_vpn_tunnel_up` are CLEAR rows under non-`_clear` names):
with `CORR_SIGNIFICANCE` on `build_nodes` skips them (`significance.CLEAR_ROW_KINDS`); off
they are still live nodes; the rename is tracker 528. Stage [5] rule and shadow: §2.

**A4 proactive plane (`proactive.py`, a dwell side-plane beside [2]; its output is a [1]
signal).** Eight checks ask "is it STILL bad, for ≥ 300 s?" of a state the engine otherwise
sees only as a transition: BGP below established, OSPF short of Full, IS-IS not up (each on the
polled metric lane and on the syslog/trap adjacency lane), CPU / memory ≥ 90 %. Watches are
keyed (tenant, entity, check), LRU-bounded, expire after 3600 s of silence, are not persisted,
and the adjacency lane fires only from the engine-loop sweep (`main.proactive_sweep`, every
30 s, anti-skew gate). Fed by `handle_metric` (since significance PR 5a the BGP state metric is
fed BEFORE the tracker-495 admission, so a never-established peer reaches A4 while CUSUM still
does not score it — C14; every other metric after the episode detector), the trap and the
syslog handlers. **Live switch (PR 5a, D1):** a check emits only when its id is in code
`proactive.PROMOTABLE` (each per-check PR 5b–5d adds one; since 5b it holds
`proactive.ospf.nbr_state_not_full`, since 5c also `proactive.bgp.not_established`) AND in env
`CORR_PROACTIVE_LIVE` (closed vocabulary; unknown / not-promotable ids are refused, logged at
start-up, counted on `corr_proactive_live_refused{reason}`) AND `CORR_SIGNIFICANCE` is on —
one gate, `ProactiveMonitor._event`. The live set is NOT in the config hash (run_window and
replay never run A4); gauge `corr_proactive_check_live{check_id}`, /healthz
`proactive.live_switch`. Otherwise a firing is SHADOW: counted
(`corr_proactive_shadow_hits_total`) and named in a bounded log (64, overflow counted) that main
drains after each sweep as `proactive shadow hit: check_id= phase= tenant= entity= held_s=`
(values log-safe) — the evidence a promotion is adjudicated on (C24). A live signal is stamped
at the FIRE time (dwell satisfied; a clear at the clear) with the onset in `attrs.dwell_onset`
(D3, the tracker-489 precedent); `native_id` stays (tenant, entity, check, phase, onset). Its
templates go only into the flag-on catalog (`apply_significance_catalog`), never into
`BUILTIN_TEMPLATES` (that would move `cat-b39951bcad55` and `FIXTURE_GOLDEN`). Proof:
`test_proactive_checks_a4.py`, `test_proactive_promotion_pr5.py` (three-way gate, flag-off at
monitor and process level against a null monitor, fire-time stamp, C14, C24, §3a). Flag-on
objects ⊆ flag-off objects holds for `run_window` over a fixed window; at the process level a
live check adds signals and so can add objects.
**PR 5b (owner D4 / D5, 2026-12-06; rules revision 4).** *D4 standing re-assert:* on the
POLLED lane a fired watch that is still bad emits a `standing` event (same kind, `attrs.phase`)
every `CORR_PROACTIVE_REASSERT_S` (300 s), each on a fresh bad sample taken at least that long
after the previous emission (`_Watch.last_emit`, device clock), and stops at the clear; the
sweep never re-asserts and the adjacency lane never does. Its `native_id` adds its own fire
time (distinct per repeat, idempotent on redelivery). Same kind and severity on the same node,
so `material_hash` does not move and the object keeps its id (continuation adopts it when the
onset ages out); without it the lone onset aged out and the object quiesced while the
condition held (C16). A shadow check's repeat is neither emitted nor counted. Live repeats:
`corr_proactive_reasserts_total{check_id}`. *D5 restart grace:* `ProactiveCheck.restart_grace_s`
(the OSPF polled check since 5b, the BGP polled check since 5c; 600 s,
`CORR_PROACTIVE_RESTART_GRACE_S`) holds the ONSET
until that long after the last `device_restart` seen for (tenant, tenant-canonical device):
`main.buffer_signal` feeds `ProactiveMonitor.note_restart` (after the ts clamp, device resolved
through the signal's own tenant resolver); `handle_metric` resolves the sample's device the same
way only for `proactive.GRACE_TRIGGERS`. Per monitor, LRU-bounded (`CORR_PROACTIVE_MAX_RESTARTS`,
65,536), keeps the latest; a sweep fire is held on both clocks; no engine-start grace. Gauges
`corr_proactive_restarts_held`, `..._restarts_evicted_total`, `corr_proactive_grace_held_total`.
*Promotion:* `proactive.ospf.nbr_state_not_full` is PROMOTABLE (D7: the polled lane owns the
kind; the syslog twin stays shadow) with `ok_values=(4.0,)` — 2-Way never opens or holds a run
(C21, RFC 2328 §10.4) unless its adjacency role says Full is required (PR 5b.1, below). `ospf_adjacency_not_full` (+ `_clear`) is in `producers.EMITTED_KINDS`,
`confirmability.KIND_MODALITY` (device_telemetry) and `coverage.INTENTIONAL_BLIND` (the
flag-off catalog has no reader; flag on it is fully_connected). It is deliberately NOT in
`layers.py`: that table is flag-independent and a layer moves the direction vote of the
off-parity window 03/b. `sig.ent.access.ospf-adjacency-stuck` moved from
`proactive.PROACTIVE_TEMPLATES` to `catalog.SIGNIFICANCE_TEMPLATES` (appended by
`apply_significance_catalog`; flag-on catalog only), `allow_root_cause_confirmed=False` with a
cap reason, `required_modalities` device_telemetry. Stage [5] `decide` reads a sustained row's
`first_fault_at` from `attrs.dwell_onset` (bounded, tz-aware, not after the signal); its
`problem_since` stays the fire time. Proof: `test_proactive_promotion_pr5b.py` (2-Way, EXSTART,
grace hold/release incl. the sweep, re-assert cadence / fresh sample / clear / adjacency lane,
no re-version and one object through `engine_cycle`, the C16 contrast, fixture 3b through the
monitor into `run_window`, the cap, both catalogs, §3a restarts and two tenants' series,
objects and peaks).
**PR 5b.1 (owner spec 2026-12-08, O1–O4; rules revision stays 4).** The OSPF polled check fires
only when the state is not Full AND below Full ≥ 300 s AND the device up ≥ 600 s (timers
concurrent). Two context series, routed in `handle_metric` AFTER the timestamp gate,
`verified_tenant`, canonicalisation and the unit check (`producers.CONTEXT_METRICS`: counted
`corr_metrics_not_scored_total`, no corr_signals row, counter rate, CUSUM or z-score), feed the
monitor: *uptime* — `ProactiveMonitor.observe_uptime` (key: the same tenant-canonical device as
`GRACE_TRIGGERS`) notes `ts − ticks/100` as a restart when below `MAX_RESTART_GRACE_S` (600 s), so
a lost coldStart / warmStart trap or one sent before the engine started still holds the grace;
the trap path is untouched, the latest instant wins; a value outside TimeTicks [0, 2^32), a bool or
non-finite is refused (`corr_proactive_uptime_rejected_total`); `corr_proactive_restarts_noted_total
{basis=signal|uptime}`. O3: an SNMP-agent restart holds ≤ 600 s; O4: the 497-day wrap reads as a
reload (pinned). *Role* — `observe_role` keeps the latest (tenant, metric, entity) → (1|2, poll
ts), LRU `CORR_PROACTIVE_MAX_ROLES` (100k), values ∉ {1, 2} refused; `ProactiveCheck.ok_unless_metric`
(OSPF polled check only) makes a 2-Way `ok_values` sample bad where the role is a fresh
(`CORR_PROACTIVE_ROLE_TTL_S` 900 s, poll clock) "required"; "not required", no role and stale
leave it ok (O1: an older collector or a vendor with no OSPF-MIB is exactly 5b); a run fired on
"required" is latched until Full or an explicit "not required"; EXSTART etc. ignore the role.
Counted `corr_proactive_adjacency_role_total{outcome}` (required | not_required | unknown | stale |
latched), roles held / evicted / rejected, /healthz `proactive.adjacency_*`. The collector decides
"required" for p2p / p2mp, this router DR / BDR, the neighbour DR / BDR (on any local interface),
and (O2) a DROther with no DR elected; unknown on a down / loopback / waiting interface, a failed or
ambiguous join, a missing DR / BDR column. Vendors: Cisco, Juniper, Arista over OSPF-MIB
(doc_claimed); SR OS (TIMETRA-OSPF-NG-MIB not polled), SONiC and gNMI-only devices have no OSPF
neighbour series today, so no role. Only `REGISTRY_DIGEST` (the row note) and the flag-on config
hash moved. Proof: `test_proactive_pr5b1.py`, `collectors/ospf_adjacency_test.go`.
**PR 5c (owner decisions 4 / D5 / D8, 2026-12-06; rules revision 5).** `proactive.bgp.not_established`
is PROMOTABLE: the one place a configured, enabled peer that NEVER came up becomes a case — the
trap / syslog / controller lanes keep the owner rule "only an established session going down is a
session failure" (unchanged). One case per peer, never one per flap: every FSM state below
ESTABLISHED (Idle, Connect, Active, OpenSent, OpenConfirm) is bad, so a peer cycling Idle ↔ Active
is ONE run (one onset, then the D4 re-asserts); only ESTABLISHED clears it. 600 s restart grace (D5,
both bases). *Admin gate (D8):* `bgp_peer_admin.BgpPeerAdmin` keeps the latest polled
`device_bgp_peer_admin_status` per (tenant, peer entity) — routed in `handle_metric` as A4 context
(`producers.CONTEXT_METRICS`, after the timestamp gate, `verified_tenant`, canonicalisation and the
unit check; no corr_signals row), latest by poll time, LRU `CORR_BGP_ADMIN_MEMORY_MAX` (65,536),
values ∉ {1, 2} refused and the peer forgotten. The BGP state sample's A4 call passes
`admin_stopped = stopped(tenant, entity, ts)`: true only for a stop(1) fresh within
`CORR_BGP_ADMIN_TTL_S` (900 s, poll clock); `ProactiveCheck.admin_gated` (this check only) then reads
the sample as healthy — no run opens, a fired run clears. No admin series, start(2), stale or
unreadable → the check reads as before (fail-open). Counted `corr_bgp_peer_admin_reads_total
{outcome=stopped|started|unknown|stale}`, `..._peers`, `..._rejected_total`, `..._evicted_total`,
`corr_proactive_admin_held_total`; /healthz `proactive.admin_held`, `proactive.bgp_peer_admin`. The
admin gate reaches A4 only: CUSUM and the tracker-495 admission read the state series as before.
*Kind:* `bgp_session_not_established` (+ `_clear`) in `producers.EMITTED_KINDS`,
`confirmability.KIND_MODALITY` (device_telemetry, D7: the polled lane owns it; the syslog twin
`proactive.bgp.adjacency_down_persisting` stays shadow) and `coverage.INTENTIONAL_BLIND`
PERMANENTLY: NO template in either catalog (owner decision 4 — a Problem and a configuration ticket,
never an RCA document; `sig.ent.wan-edge.bgp-session-stuck` stays authored in
`proactive.PROACTIVE_TEMPLATES`, uninstalled), so its objects headline undetermined with basis
sustained_degradation. Not in `layers.py` (the 5b reason: off-parity window 01/a). `main._emit_proactive`
stamps `attrs.never_established` on the check's onset / standing signals from
`BGP_SESSION_ADMISSION.never_established` (read-only; not a clause key, not in the rank memo; PR 6's
ticket wording). Only `SIGNIFICANCE_RULES_REV` (5), `REGISTRY_DIGEST` (the row's prerequisite and
note) and the flag-on config hash moved; both catalogs (`cat-b39951bcad55`, flag-on
`cat-6a306702859c`) and the flag-off hash `d92aacb66561` did not. Residual (C16): dwell state is
per process, so an engine restart re-fires a standing peer as a new object (PR 6 keys the ticket on
(tenant, entity, kind)). Proof: `test_proactive_promotion_pr5c.py` (fixture 1a through the monitor
into run_window, Idle ↔ Active = one onset, grace, established-then-lost beside the hard fault, the
admin gate at monitor and process level, fail-open, §3a), `test_bgp_admin_status_5c_go.py`.

**Kafka intake supervisor (stage [1] plumbing; contract since incident 2026-12-09).**
`main.consume()` is the only thing that feeds stage [1]. Its contract:
- Every failure of a round (start, a handler run, commit, the fetch iterator, optional-lane
  resolution) is logged, counted and retried with backoff (1 s → 60 s). Every broker await is
  bounded (`CONSUMER_START_TIMEOUT_S` / `CONSUMER_STOP_TIMEOUT_S`); a hung `stop()` abandons the
  consumer and a fresh one follows.
- **Only a cancellation someone requested ends it.** A `CancelledError` with
  `asyncio.current_task().cancelling() == 0` is a library's, not a shutdown (aiokafka 0.11.0
  `Fetcher.close()` lets a fetch task's backoff-sleep cancel escape into `consumer.stop()`; fixed
  upstream only in 0.16.0). It is a consumer failure: `_note_stray_cancel(site)` →
  `corr_consumer_stray_cancel_total{site=start|commit|handle|round|stop|backoff}`, restart.
  `handle` strays are never quarantined (not the payload's fault) and their offset is replayed.
  The post-round stop + backoff sit in a try, so nothing else can leave the loop.
- Every lifespan task (`consume`, `engine_loop`, `cloud_log_tailer`, `batch_flush_loop`,
  `loop_lag_watchdog`, `health_snapshot_loop`, `diag_snapshot_loop`) has
  `_lifespan_task_done`: ending by exception or cancel while `LIFESPAN_SHUTTING_DOWN` is false
  logs CRITICAL, dumps every thread (faulthandler) and `os._exit(70)`, so the restart policy
  restarts the engine (replay from the last commit; dedup absorbs it). A clean return is not
  fatal (`engine_loop` / `cloud_log_tailer` return when switched off). The flag is set first in
  the lifespan teardown.
- `kill -USR1 <python pid>` dumps every thread's stack (faulthandler, works with the loop
  wedged) and every asyncio task's await chain (`_dump_asyncio_tasks`, once the loop turns).
- /healthz `consumer_down_s` and `corr_consumer_down_seconds`: seconds since the consumer last
  stopped running (0 while running). /healthz stays 200 regardless (tracker 174, owner D2).
- **Progress deadline (owner D1, 2026-12-12; `intake_deadline.py`).** A daemon THREAD
  (`intake-deadline`, so a wedged loop is covered) judges `main.INTAKE`: progress = a record
  handled (`end_record` after `_commit`), a fetch round (the max `last_poll_timestamp` over the
  assignment CHANGED — empty polls count), or a supervision round begun (`note_progress` per
  start() attempt). A record in hand (`begin_record`) anchors the clock however busy other
  partitions are. Past `CORR_INTAKE_DEADLINE_S` (300; 0 disables) with a bootstrap server
  accepting TCP: CRITICAL `event=intake_progress_deadline`, faulthandler + asyncio dump,
  `os._exit(75)`. Broker refusing TCP -> `deferred_broker_unreachable`, never an exit; a failing
  supervision round is bounded by `supervision_round_bound_s()` (195 s) < 300, so an outage's
  restart loop never trips. Not armed for an idle replica (zero partitions after assignment).
  `corr_intake_since_progress_seconds`, `corr_intake_deadline_state{state}`,
  `corr_intake_deadline_deferred_total`, /healthz `intake`.
- **aiokafka stays 0.11.0 (owner D5)**: the pin's reason is in `requirements.in`;
  `test_aiokafka_pin_is_deliberate` fails a blind bump.
No signal, attr, hash or constant moved: ENGINE_SEMVER does not move. Proof:
`test_consumer_supervisor.py` (incl. a pin on the real aiokafka 0.11.0 `Fetcher.close` path),
`test_intake_deadline.py` (fake clock + the real consume() and thread).

**Partitioning.** Producers key by tenant (murmur2); every topic has the same partition
count, so replica k owns partition k of every topic (scale-correlation.md:9-22).

**Derived events (stage [1], 2026-12-24, `derived_events.py`).** Some signatures need an event
no source sends, although its raw data arrives. `main._emit_derived` builds it at intake and it
is an ordinary signal from there on: `bgp_peer_flap` / `tunnel_flap` (three separate losses of
ONE session, keyed by every entity token, in 600 s) and `if_util_high` (counter rate over
`ifSpeed`, 90 % held 300 s, repeated every 300 s so it outlives the horizon). `dns_latency_high`
comes from a web check's lookup time (`synthetic_normalize`), `wireless_channel_util_high` from
the C9800 connector's state change (`nms/wireless_events.go`). Speed is read but still not
scored (owner 2026-11-24). No gate or constant moved: ENGINE_SEMVER does not move.
`signature_readiness.py` answers "can this signature match, and if not what is missing"; its
`contract()` lists what a signature declares (condition, object, required events, relationship, timing,
exclusions, end, most a report may claim, next step), read from the catalogue, the registry and the
producers. `test_signature_contract.py` names the open gaps one by one, so a new signature cannot add
to them. `coverage_areas.py` is the inventory of network parts; `area_state` computes how far each is.
`test_emitted_kinds_drift.py` keeps EMITTED_KINDS equal to what the producers emit.

**The confirming pair is related (3.14.0, owner 2026-12-24).** The gate reads a hypothesis's evidence
as one pool, so `run_window` asks it again over each group that authoritative edges join
(`_confirm_by_related_pair`): one group must confirm alone, else suspected with the reason
`UNRELATED_PAIR`. The on-path attribution has the same rule (`path_attribution._pair_on_path`), and
the report applies it to rows an older engine stored (`rca.SettleConfirmation`). `_owner_part`: the
first word of a cloud id (`vpn:`, `er:`, `arn:`) is never a shared device. Results:
`docs/design/weak-link-confirmation-results.md`.

**Signatures say only what their events show (3.15.0, owner 2026-12-24).** Three template fields:
`requires_related` (required clauses met only by unrelated events count as unmet,
`engine._related_requirements`), `indicative_kinds` (a count satisfies a clause; a required clause met
only by counts never confirms, `scoring._only_counted`), `confirm_kinds` (one of these on the anchor's own
object, or suspected). `Clause.stated_kinds` skips `min_deviation` for kinds that state a measurement. New
clause attributes: `loss_extent`, `loss_basis` (a failed web check is `service`, not path loss),
`tls_error`, `http_denied`, `provider_incident`. New event `dns_failure_rate` on the resolver
(`derived_events.ResolverHealth`: two domains, half the names, 600 s). A check also declares
`path_graph.measured_path_key` (vantage, destination, protocol), so it joins the stored path it measured;
the store's own id is a hash no check knows. **Since 3.17.0 the key holds the port too; see below.** Results: `docs/design/w1-and-signature-corrections-results.md`.

**A failed check can be in doubt (3.16.0, 2026-12-25).** `check_doubt.py`, after the components are built: the link between a
failed check and an event on its path drops to `candidate` when recent traces of that check differ at that hop (ECMP, route change;
only traces from before the fault count if there are any), or when the checking point also fails toward three or more places whose
measured paths cross no reported fault. It only lowers. `grounding_context.check_doubts` is stored when present, replay reads it, and
carried edges keep the confidence they were measured with. Results: `docs/design/confirmation-validation-2026-12-25.md`.

**A check is one service at one moment (3.17.0, 2026-12-25).** Identity = tenant, vantage, canonical destination, protocol, port, forward
direction (`path_graph.measured_path_key`, `producers.check_ref`/`probe_port`; a port is read, never guessed). No port on either side, port 0,
`traceroute_mixed`, or one address in two network contexts → no match, context only. `check_doubt` no longer prefers traces from before the
fault: the path that counts is the one at the failure (`SETTLE_S` 300 s before, `AFTER_S` 120 s after); left before the failure, alternating
(≥ 2 departures) or unknown → `candidate`. A check that failed BEFORE the reroute keeps its link. Check event ids changed once.
Results: `docs/design/path-identity-and-time-2026-12-25.md`.

**A check says when it passed again (3.18.0, 2026-12-26).** Stage [1], `check_recovery.py`: `probe_loss_clear` after
`CORR_CHECK_RECOVERY_INTERVALS` (3) healthy intervals of ONE check (tenant, vantage, kind, target with port, site, schedule, resolver, network).
Results are placed by their own time; a gap restarts the count; a late failure breaks the run. `probe_monitoring_status` (`unavailable` /
`available`) says that a failing check stopped or resumed reporting: it is stored, never enters the window and is never a recovery. State is per
process; replay does not run it. The clear is a clear like any other (no node, INTENTIONAL_BLIND); the REPORT decides what it answers
(`internal/rca/check_run.go`): the same check, never a component whose kind has its own clear. Collectors send `interval_s`.
Same version: a reading names no physical part (`optical_reading.py` lifts lane, value and limit; anchors on inspection, fibre test and
size-dependent failure). Results: `docs/design/physical-cause-claims-2026-12-26.md`.

## 2. Window → objects — [3] window (M), [5] components (E)

**Window.**
- Per-replica deque, maxlen 50k, deduplicated by signal_id (M:1363, M:1975).
- Storm mode evicts the lowest severity first (M:1982-2003).
- Per-tenant horizon = watermark − **516.5 s**: reach 396.5 s (E:157-240) + lateness
  120 s (M:2105-2117).
  **Evidence later than that relative to the tenant stream never correlates.**

**Epoch.** A per-tenant frozen context (M:4045, M:4104-4145).
- Cohorts of 5000 signals (1000 in storm mode).
- `run_window` runs per tenant (M:7570). Only pairs with a cohort endpoint are scored;
  earlier edges are carried forward (E:1441-1462, E:3598).
- A window must be single-tenant; a mixed one raises ValueError (E:1312).

**Nodes and components.**
- Nodes = signals grouped by `entity_type:entity_id:kind`; `*_clear` kinds and
  APP_IDENTITY are skipped (E:466-494). Since tracker 380 every lane's link and
  adjacency recovery is a clear, so a recovery is never a node, evidence or a witness.
- Components = connected by admitted edges (E:3169), plus a tenant-scoped fold across
  grounded seams (E:3305, E:3635).
- **Context attaches, it never joins (3.20.0, 2026-12-27).** `CONTEXT_KINDS` = the registry's
  activity and context kinds (a login, a traffic change, a tunnel address, a neighbour table
  change) minus the possible common causes (`_POSSIBLE_CAUSES`: configuration changes, a peer
  shut on purpose). `_components` joins the other events first; a context event then goes to
  the group it is related to most strongly. It never makes two groups into one, makes a case a
  member of a seam, names a case (`correlation_id`, `trigger_signal`) or continues one
  (`_entity_ids`, `identity_refs`). A link from it to another case is dropped. Before, one
  login on a hub made two outages one case with one cause. `significance=False` (replay of old
  cases) keeps the old grouping.
- **Every admitted edge is carried (3.20.0).** `run_window(edge_sink=)` → `_remember_edges`.
  Before, only the edges of opened cases were kept: two warnings that opened nothing lost
  their link, and the fault that arrived later found one of them.

**Singleton rule** (E:3651-3668).
- A component with no edge and peak severity < `severity_open_floor`="high" (E:104)
  opens NO object.
- Any component with ≥1 edge opens one.
- **Admin link change (tracker 385).** A no-edge `link_state_change` node whose every
  signal at or above the floor is `link_cause=admin` also opens none
  (`_admin_change_only`): an operator's shutdown is a change. Fail-closed: one
  opening-severity signal with fault/unknown/no cause opens. Severity is NOT lowered at
  the parser (storm eviction is severity-ordered). The evidence stays in the window and
  `corr_signals`, so a grounded fault later folds it in. Counted:
  `corr_admin_link_change_singletons_total`.
- **A polled shutdown too (tracker 388, ENGINE_SEMVER 3.10.0).** Stage [1]
  (`if_admin_cause.py`, in `main.handle_metric` after the BGP admission): the last polled
  `ifAdminStatus` per (tenant, interface) — IF-MIB on every vendor, OpenConfig
  `admin-status` via gNMI mapped to the same numbers — stamps `link_cause=admin` on the
  admin sample when it is down(2) and on the port's not-up `ifOperStatus` samples while it
  is; admin up / unknown / unreadable stamps nothing (`corr_metric_if_admin_cause_total`,
  kill switch `CORR_IF_ADMIN_CAUSE=0`; the SNMP generic profile walks admin before oper so
  one poll's admin sample is seen first). Stage [5]: the single-node rule reads
  `if_state_anomaly` as well as `link_state_change` (`engine.ADMIN_LINK_STATE_KINDS`), and
  `_admin_port_change_only` exempts a GROUNDED component that is one entity's link-state
  nodes plus that entity's context-only kinds (traffic volume) when every opening signal
  is admin — the polled node beside the admin trap / syslog line and the port's traffic
  drop. Another entity, a fault kind, or one opening signal without the cause → opens. Same
  counter. Before it every polled `shutdown` opened an object as a fault.
- **Traffic volume is context (owner 2026-11-24, ENGINE_SEMVER 3.7.0).** A component whose
  EVERY node is a traffic-volume kind (`engine.VOLUME_CONTEXT_KINDS`: `if_metric_anomaly`,
  `flow_volume_anomaly`) opens NO object, grounded or not — two port episodes on one box
  ground by containment, and 659 of the lab's 1,186 false "local link fault" objects were
  volume-only. The evidence stays in the window and `corr_signals`, so a real fault on the
  port folds it in. Counted (cohort touch): `corr_volume_context_singletons_total`.
- **Busy-poll CPU is context (owner 2026-11-24, tracker 489, ENGINE_SEMVER 3.8.0).** A
  component made only of context kinds (`engine.CONTEXT_ONLY_KINDS` = volume ∪
  `CPU_CONTEXT_KINDS` {`device_cpu_context`}) with busy-poll CPU in it opens NO object. A real
  fault on the box grounds to it by containment and folds it in; no template reads it, so it is
  never the headline. Counted (cohort touch): `corr_cpu_context_singletons_total`.
- **A CPU increase alone is an observation (owner 2026-12-31, ENGINE_SEMVER 3.23.0).** The same
  rule (`_cpu_context_only`, same counter) holds back a component whose only other content is the
  POLLED CPU rise of one device: a reading above the device's usual value says neither that the
  load is high, nor that it lasts, nor that anything suffers. The device's own alarm that stood
  for the dwell, and `device_resource_saturation` (the check for a high load that lasts: still in
  shadow, so today it opens nothing), are not held back; nor is a rise on several related devices.
- **A flap needs a named session (3.23.0).** `SessionFlaps` counts a loss only when the record says
  which session or tunnel was lost (`_names_session`); before it, one outage of three tunnels, told
  by records that name only the device, read as one flapping tunnel. The rest is counted:
  `corr_session_losses_unnamed_total`.
- **A closing version says why (3.23.0).** `with_closure` writes `closure` {`reason`: `quiet` with
  `quiet_s`, or `limit`} into the hypotheses payload of the closing row. In no hash, not replayed;
  a case closed before 3.23.0 has none, and the report then says that the reason was not recorded.
- **ALWAYS ON since 2026-12-27; `CORR_SIGNIFICANCE` is gone.** Below, and wherever this file
  says "flag on", read "a running engine"; "OFF" is only what `replay` uses for a case the older
  rules wrote (`EngineConfig(significance=False)`; tests ask for it by the `legacy_rules` fixture).
- **A complete fault pattern opens at warn (rules revision 6, owner 2026-12-27).** When `decide`
  finds no eligible node, `engine._pattern_opens` reads the component's own leading signature:
  every required event present, uncontradicted, no context story; and the registry reads the
  events it rests on as impairments (`significance.impairment`) that authoritative edges join and
  that corroborate each other (two kinds; or one impact-bearing kind from two observers or for
  ≥ 120 s). The ranking is computed once and is the one the case is stored with;
  `_may_complete_a_pattern` keeps noise from being ranked at all. It opens `under_watch` (or
  `measured_impact` by the usual 120 s) and changes no verdict or severity. Counted
  `corr_significance_pattern_opened_total`.
- **A routine transition opens nothing alone (`KindRow.transition`, same revision).** Spanning
  tree changes and gateway role changes arrive at HIGH (a takeover, a port moved to discarding);
  a healthy network sends both. They open only within a pattern, unless the device's own message
  is severity 0 to 2 (root guard).
- **What a check must show (rules revision 7, ENGINE_SEMVER 3.20.0, owner review 2026-12-27).**
  *Lasting:* `measured_impact` of a service measurement reads the RUN of results the producer stamped
  (`check_recovery.lasting` → `attrs.sustained_since` / `sustained_results`): results in a row, ≥ 120 s,
  no gap; the span between two window signals proves nothing. *Relative readings* (a departure from
  the baseline) open only at HIGH and only upward (`episodes`: a drop restarts the series; `saw()`
  drops a second copy of one result). *Two sources:* `engine._two_sources_agree` opens at warn when two
  independent witnesses see the same impairment, or a relative HIGH reading stands beside an impairment
  of another kind over an observed relationship. *Shared failure:* `check_recovery.all_failing` (every
  recent check of one checking point, ≥ 3 targets, starts within 300 s) stamps
  `attrs.all_checks_failed`; `sig.ent.access.checking-side` is anchored on it, capped at suspected, and
  the internet and SaaS causes defer to it. A private destination carries `attrs.dst_scope=private` and
  never matches `dia-egress-latency`. Both attributes are in `CLAUSE_ATTR_KEYS`.
- **How large a rise must be (`latency_minimum.py`, ENGINE_SEMVER 3.21.0, owner 2026-12-28).** Rise = measured −
  frozen usual answer, in ms, against `max(rise_ms, rise_share × usual)` of the profile the check states
  (`latency_profile`: lan, wan, internet; none = standard 2 ms / 3 %). It gates ONE thing: which results count for
  `sustained_since`. The detector, its σ, the severity and the clear are untouched, so do not put this number into
  `episodes.sigma_floor`: there it is multiplied by the five σ a case needs. A smaller rise that lasts writes
  `below_minimum_since` with `rise_ms` / `minimum_rise_ms`; it may stand beside another impairment, and two places
  that both see one do not corroborate each other (`_corroborated`). Loss, failed checks and an answer above
  `latency_budget_ms` are exempt. The table's digest joins the config hash.
- **Slow again and again (`intermittent.py`, ENGINE_SEMVER 3.22.0, off by default).** `CORR_INTERMITTENT_RISE=5/10`: K of
  the last N results of a check were slow by the same judgement (`latency_minimum`), at least two minutes apart. Separate
  from `lasting`; a run that `lasting` reported is forgotten here. A missing result is not in the list, and with more than
  one in three missing it gives no finding. Stamps `intermittent_since`, `slow_results`, `results_judged`; the rule joins
  the config hash. `lasting_impairment` accepts a response time at warning only when the check STATES a budget and the
  answer was above it (`over_latency_budget`): that is a limit, while σ only says how unusual the answer was.
- **A symptom alone suggests no cause (3.20.0).** `scoring._symptom_only`: with a required event missing
  and only service measurements matched, a signature is not listed at all → `undetermined`. Every cause
  that stops traffic fits a failed check; its own event has to name it.
- **Significance opening rule (PR 4b, ENGINE_SEMVER 3.13.0, `EngineConfig.significance`).** `significance.decide(comp, has_edge, open_floor)`:
  opens only with an opening-eligible node (fault ≥ warn, degradation ≥ high, unknown at crit;
  debug-only probes skipped) AND the singleton rule; then the Problem basis — hard_fault (fault
  ≥ high, always Problem-eligible) · measured_impact (an impact-bearing kind spanning ≥ 120 s
  (P) on one node) · sustained_degradation (an A4 kind ≥ high) · needs_classification (unknown
  at crit; promotion needs tenant policy, PR 9) · under_watch; plus `first_fault_at`,
  `first_impact_at`, `problem_since` from the window's own signals. **ON:** run_window runs it
  AFTER the four legacy gates (ANDed, never instead: the admin-port rule is not subsumed, so
  flag-on objects ⊆ flag-off objects, tier never higher; the top hypothesis moves only by
  the stage [6] D13 anchor, §4); not opening →
  `continue`, counted `corr_significance_not_opened_total` on cohort touch; a raise is counted
  (`corr_significance_errors_total`) and the object opens with no state (never lose an
  incident). The opened object carries `ObjectSnapshot.significance` (`SignificanceState`:
  current under_watch | needs_classification | problem, basis, three timestamps); `current` +
  `basis` are a top-level `"significance"` block in the hypotheses blob and a
  `"significance"` leaf in the material hash, both PRESENT-ONLY (Under watch → Problem
  re-versions); stage [8] folds it into the seven Problem columns (PR 4c, §6). The storm
  aggregate is under_watch. **OFF:** state is None everywhere, so every object is byte-identical to
  3.12.0 except the semver leaf — proven against a baseline the 3.12.0 engine wrote
  (`fixtures/significance/offparity_baseline.json` via `significance_offparity.py`; catalog
  fixtures warn + high, golden wire, the adversarial windows). Continuation is unchanged
  (`find_continuation` scans OPEN_OBJECTS only). The 20 adversarial fixtures of the design are
  `test_significance_adversarial.py` (3 and 19 are stage [6], PR 4d, §4; C5/C6/C7/C10 are
  `xfail(strict)`). Gauge `corr_significance_enabled`; healthz `significance.in_engine_hash`.
- **Significance shadow (PR 3, decides nothing).** For every cohort-touched component,
  `engine._significance_shadow` counts the live decision (`_opens_live`: the same gates as the
  loop, pinned against run_window's own output) beside `significance.shadow_decide`, which
  since PR 4b is a view of `decide`.
  `corr_significance_shadow_components_total{live,shadow}`,
  `corr_significance_shadow_outcomes_total{outcome}`, `..._errors_total` (a raise is counted,
  never reaches the engine). Flag off it changes nothing: every object is byte-identical with
  the hook removed (test_significance_shadow.py, all catalog fixtures).
  The cEDGE-80 window (login + config write + warn CPU) counts live=open, shadow=none.

**Identity** `cid = uuid5(corrobj|tenant|earliest node key|onset_ms)` (E:3752).
- A cid that overlaps an open object adopts that object's id: entity Jaccard ≥0.4 +
  window overlap, or a seam bridge, same tenant (E:4321-4345).
- A new version is written only when `material_hash` moves (E:2803-2813) or on the
  900 s heartbeat (M:7800-7884).

**Lifecycle**, per epoch (M:7076-7343):
1. merge: stale overlapping objects merge (`merged_into`);
2. quiesce: unseen for 900 s → closed;
3. cap: 5000 open objects (least recently seen force-closed).

States are `open|closed|merged` only; there is no "stable" (init.sql:442).

**Storm mode.**
- Entered at buffer ≥90% or oldest pending ≥120 s; exits at ≤45% (M:1220-1269).
- **Dormant (3.9.0, default OFF until the t-storm-2.5k rerun, tracker 492):** the backlog arm can measure ENGINE backlog (`main.backlog_age_s`): a pending signal on a
  polled path (`via_controller`, `via_cloud_api`) or stamped at an episode onset (`phase=onset`) is
  old on arrival, not behind, and is ignored (counted `corr_storm_backlog_lagging_ignored_total`;
  `CORR_STORM_BACKLOG_EXCLUDE_LAGGING=1` turns it on; the default is the 3.8.0 arm). Today one vManage poll trips the arm:
  storm mode 21 % of a quiet lab day with the window ≤ 167 signals.
- In storm mode: smaller cohorts, severity-ordered persistence, node dedup that leaves
  the verdict unchanged (E:3413-3452), and a single per-tenant noise object for
  below-floor singletons (E:3823-3873).
- Declared in the snapshot and replayed (R:115-120).

## 3. Graph — [4] grounding gate (E:511), [5] graph builder (E:1338)

**Ranked relationship ladder** (E:676-760):
1. same structural identity / device containment
2. seam membership (structural ids)
3. path hop or L2/L3 adjacency (LLDP/CDP/BGP-LS)
4. app→endpoint binding
5. flow/NAT stitch
6. INFERRED route/policy
7. CANDIDATE shared token

- Ranks 1–5 can be authoritative; 6–7 never are (E:528-532).
- A token shared by more than 64 nodes never grounds (E:596).
- **Path-hop hub cap (3.9.0, `path_graph.CORR_PATH_HOP_HUB_CAP` = 3, 0 = off).** A responding
  transit hop on one vantage's paths to more than 3 distinct destinations is a hub; a membership at
  it grounds a pair through that observation only when one node declares the path (§6 rule 5: its
  signal is about it). The lab prober reaches all 7 edges through vEdge-20, which welded every
  edge's events onto vEdge-20's into one rolling object. Counted `corr_path_hop_hub_skipped_total`.
- **An ungrounded pair is a gap hint, never an edge** (E:1513).
- **A common cause joins losses that share nothing the ladder sees** (`CORR_SHARED_CAUSE`, default OFF;
  `common_cause.py`, design `docs/design/shared-dependency-2026-12-29.md`). `common_causes.py` judges a tenant's window
  once per epoch, before `run_window`, because the answer needs the state of the network. `run_window(causes=)` adds
  rank-6 edges (`cause:<object>`), lets the losses open a case, and puts the cause first in the ranking unless a signature
  has a stronger label. Never confirmed. It is stored in `grounding_context.shared_cause`, and `replay.py` hands it back.
  What needs what, and every name and sentence, is data (`dependency_table.json`): never add a rule for one outage.

**Edge weight** = `min(exp(-gap/τ300)·w_topo·w_r, 1)`, admitted at ≥0.3; gap = 0 when
the activity intervals overlap (E:1525-1560).
- `w_topo`: containment .9, path .9, seam .8, adjacency .65, inferred/candidate .5.
- Stale topology caps `w_topo` at .4.
- A cross-modality pair gets ×1.25 (E:86-104).

**Direction** (E:835-870): three votes — onset order, layer prior (layers.py), and
topology up/down (DirectedTopology: traceroute > SPF, M:4122; `test_direction_claims.py`).
- 2 agreeing votes → `direction_conf` 0.8; any conflict → 0 and basis `mixed`.
- Three answers of the oracle, kept apart since 3.20.0: `UNKNOWN` (no source covers the pair), `AMBIGUOUS`
  (the strongest source saw both ways, or a weaker one contradicts it; stored in the case with its sources),
  a direction. Before, an ambiguous trace was replaced by a weaker source's direction.
- Traffic volume has no vote since 3.20.0 (`flow_direction.py` feeds path discovery only).
- A direction is the order on a path plus the order of events. It is never a proven cause: the report draws
  it as "suspected" at most (`internal/rca/topology_context.go`).
- **Direction is stored and replayed but NEVER changes confidence.**

**Topology inputs** are the files the Go API writes under `/data/enrichment/` (M:1313):
`seams`, `topology_links`, `path_graph`, `cloud_dependency`, `routing_direction`,
`probe_paths`, `entity_resolver` (`topology_links_enrichment.go`).
- Scoped to the tenant ∪ global (M:4118). `probe_paths` and `routing_direction` are read
  for the tenant's OWN rows only (`rows_owned_by`): a row without an owner is the
  platform's, never every tenant's (`test_direction_tenant_isolation.py`).
- Stale after 180 s: `w_topo` is capped and the staleness is declared (M:1219, M:6924).

**Another port of the same device does not confirm a link fault (3.20.0, waits for the owner's approval).**
`local-link-fault` uses `confirm_kinds`, as congestion does. `scoring._object_key` compares ports by
`canon.canon_iface_key`, because a log line and a poll spell one port differently. Before, a link down
on one port and errors on another port of the router confirmed it. A port of a related device still
confirms: it can be the far end of the link, and the engine does not know the ports of a link. A bundle
and its member count as two ports: nothing in the evidence joins them. Five port signatures
(`_SPDC_ONE_DEVICE`) are `requires_related` now. The other signatures with two required events may be
seen from the far end or by a check; without topology the rule would hide a warning-level fault there.

**The graph and the direction are no part of the score** (the two parameters, always 1.0, are gone since
3.20.0). The graph decides which events share a case and what may confirm
(`_confirm_on_related_evidence`). Do not add them as multipliers: tune on labelled incidents first.

## 4. Scoring — [6] (SC): competing hypotheses, already built

**Signature text (2026-12-24).** `signature_wording.py` holds the rules and its test applies
them to every signature. The text is part of the catalogue version: after an edit run
`python3 signature_wording.py --write`, update the `cat-…` pins, and check that
`test_rewriting_the_text_changed_no_decision` still passes. Frozen digests are proved with the
old text (`old_wording.py`), never regenerated for a wording change.


**Catalog.** Built-in templates only; PG/tenant overrides are not wired (M:1357,
M:1420). 149 templates, 103 enabled (3.12.0 removed the exposure and hardening-drift stories;
3.11.0 removed `sig.ent.security.threat-signal-story`;
3.9.0 added
`sig.ent.wan-edge.sdwan-controller-resource-sustained`: `device_resource_anomaly` with
`node_role=controller`, anchored; management plane, so suspected at most). The version hash changes on any edit (C:382-397).

**Template** (C:257-303):
- `requires` clauses: kind `a|b`, optional `entity_type` / `min_deviation` /
  `optional`; at least one mandatory.
- Clause `attrs` (every pair equal; absent key fails) and `attrs_not` (no pair equal;
  absent key passes), over the closed `signals.CLAUSE_ATTR_KEYS`, read through
  `clause_attr` by the scorer AND the rank_memo projection (tracker 385). They only make
  a clause stricter, so the kind index, structure gate and confirmability stay kind-only
  supersets. A verification witness goes through the same predicate.
- Clause `anchor` (required clauses only): while no signal satisfies it, `rank` omits the
  template from that ranking altogether. Rows tie-break by id, so even a zero row would
  displace visible competitors and the nearest-template checklist. **Owner option B
  (2026-11-24, 3.7.0):** `local-link-fault`, `lastmile-circuit-flap` (their
  `link_state_change`), `private-interconnect-bgp-down` (its BGP clause) and
  `ap-down-power` (`wireless_ap_down`) are anchored — before it a counter anomaly alone gave
  local-link-fault "suspected 0.5" (1,184 lab objects in 7 days). Every multi-required
  template needs an anchor or a row in the shrinking `test_catalog.ANCHOR_PENDING` ledger.
  `dia-egress-corroborated` anchors BOTH clauses (owner 2026-11-24: the probe symptom AND
  the BGP cause, never either alone).
- Clause `context` (optional clauses only, 3.7.0): its hits raise coverage (the optional
  bonus) but are NEVER a witness at the verdict gate — the E5c rule, declared per clause.
  `local-link-fault` reads its second plane from `if_errors|if_discards|if_crc|if_state_anomaly`
  and traffic volume only as an optional context clause, so a link change beside a traffic
  swing ranks 0.55 and caps at suspected. Storm-type templates (STP, MAC flap, EVPN loop,
  VTEP, FHRP, DIA egress) keep volume as a normal optional clue (a loop IS a volume event)
  plus `if_discards`; change-induced, the IGP flaps and the security stories read the fault
  kinds, not volume.
- `discriminators{absent, else_prefer, attested}`. `attested` (a structure class) narrows
  one: it fires only when the evidence also attests that structure (SD-WAN controller
  fan-in, 2026-11-11).
- `required_modalities`.
- `requires_structure` (device_tier / redundancy_group / overlay_encap / transit_path /
  controller_fan_in).
- `allow_root_cause_confirmed`.
- `context_story` (owner D2, 2026-11-11): co-occurrence on one node, not a cause. No
  template carries it since 3.12.0 (the exposure / hardening-drift stories were the only
  ones); the rule is pinned on a synthetic template (test_owner_decisions_d1_d3.py).
- `verdict{owner, layer, first_steps, step_needs}`. `step_needs` (significance PR 4d):
  `StepNeed{index, needs: Clause}` makes a first step CONDITIONAL — emitted only while some
  signal satisfies `needs` (`scoring.conditional_steps`). Validated: index in range and
  unique, the clause never anchor / optional / context, never every step gated. Its kinds
  are in the tracker-167 kind index, so the analytic score stays exact. Empty on every
  flag-off template, and the version hash drops it when empty.
- Narration: `seams`, `operator_phrase`, `manager_phrase`, `blast_radius`,
  `false_positives`, `causal_chain`.
- Declared but read nowhere: `within_s`, `applies_when`, `direction_expect` [lead].

**`rank()`** (SC:973):
0. An unattested `anchor` removes the template from this ranking.
1. The kind index scores unreachable templates analytically (SC:451-484).
2. The **structure gate** refuses templates whose structure the evidence does not
   attest (SC:736-818).
3. Coverage = satisfied required / required, + 0.05 per optional clause, capped at
   +0.1.
4. A discriminator `absent` hit (or a healthy active-verification refute) multiplies by
   **×0.2** and force-lists the `else_prefer` competitor (SC:300-351).
5. **confidence_rank = coverage × penalty**: a heuristic rank, not a probability.
6. Sort by (context-behind-causal, −confidence, **confirmable-first**, −#satisfied, id).
   Confirmable-first (owner 2026-11-24, 3.7.0): at EXACTLY equal confidence a hypothesis
   whose own verdict gate is CONFIRMED sorts ahead of one capped below it, before the
   specificity key — link down + same-port errors + a BGP drop headlines local-link-fault
   CONFIRMED with lastmile-circuit-flap (1.0 too, 3 clauses, needs a probe) beneath. It
   reorders only exact ties (the below-floor tail included); no number moves. Show **TOP_K=4**
   plus forced and contradicted competitors, plus every MATCHED context story.
   Owner D2: while any causal template is viable (≥ CONFIDENCE_FLOOR), a
   `context_story` sorts after all of them whatever its own confidence, so it never
   takes the headline; with nothing causal viable it sorts as before and may lead,
   capped at suspected (`score_template` applies the same cap as
   `allow_root_cause_confirmed=false`). Confidence numbers are never touched. The
   seam-affinity tie-break re-orders only the leading run of the leader's own class.
6a. **Significance PR 4d (stage [6], `Catalog.significance`, flag `CORR_SIGNIFICANCE`,
   default OFF).** `builtin_catalog()` follows the flag (`significance=` overrides) and ON
   returns `apply_significance_catalog` (pure, targets by id, a missing target raises):
   `ospf-adjacency-flap` step 2 (EXSTART/MTU) needs `ospf_adjacency_not_full` (kind-level:
   no closed attr carries the neighbour state, plan C4), and D13 anchors
   `wan-edge.congestion` on `if_util_high`. ON, after scoring, `rank` drops every
   hypothesis whose `required_met` (required clauses satisfied; set by `score_template`, 0
   on the analytic and structure-refusal rows, never in `to_dict`) is 0 — even a forced
   competitor, and the structure-gate refusal row goes with it (plan decision 0.4). A
   surviving row keeps its place, so the top hypothesis is unchanged except the D13
   delta; with nothing left the result is undetermined, no hypotheses, no
   `evidence_missing`. The catalog flag is a `|significance` marker in the version hash
   only when true (flag-off pin `cat-b39951bcad55`). run_window counts a config/catalog
   flag disagreement (`corr_significance_catalog_mismatch_total`), never raises: refusing
   would drop the window's incidents, and both halves are recorded on the object. The
   rank-memo codec rebuilds `required_met` (len(required) − len(missing)) and a
   dropped-step mask exactly. Proof: `test_significance_stage6.py`, adversarial 3, 19 and
   the D13 window (`10-partial-loss-latency/e`). Rules revision 3; 4 since PR 5b, which
   appends the flag-on-only `catalog.SIGNIFICANCE_TEMPLATES` (the capped OSPF adjacency-stuck
   template of the promoted A4 check, §1); 5 since PR 5c (the BGP polled check, which adds NO
   template: owner decision 4).
7. **Top < CONFIDENCE_FLOOR 0.3 → `undetermined`**, with `evidence_missing` from the 2
   nearest templates. No forced root cause, ever (SC:1050-1086).

After rank:
- ties are broken by seam affinity (E:3254-3302);
- memoized: `rank_memo` L1 across epochs, keyed (tenant, catalog_version, signal
  projections) (rank_memo.py:968); `ComponentMemo` L2 within an epoch (E:3455).

## 5. Verdicts — [7] (V + engine caps). Rank ⟂ verdict.

**The gate runs over the TOP template's matched signals only** (SC:353).

**Witness** = observer_id + modality + authority bucket + probe authority + fate
(V:79-195).
- `direct` / `via_aggregator` = transport, no bucket.
- `via_controller[:i]` / `via_cloud_api[:i]` = authority buckets.
- Any other path → `unknown:<path>` (V:176-186).

**Independent** = different observer AND different authority AND no shared fate (agent
host / egress / seam+target+schedule) (V:105-115).
- **E1 origin observer (flag `CORR_ORIGIN_OBSERVER`, 2026-11-01; default ON since 3.22.0):** two
  witnesses whose `attrs["origin_device"]` is the same device are never independent —
  one box's own state seen through two lanes (its trap + the controller relaying it;
  its syslog by hostname + its SNMP episode by id) is one observation. Downgrade-only.
  `buffer_signal` stamps the origin (metric/trap/syslog/flow observer, or the device a
  controller event reports about) canonicalised through the TENANT's resolver
  (`EntityResolver.canonical_device`: id, name or address → id; ambiguous → kept
  verbatim), so the archive and replay carry it. With `CORR_IDENTITY_CANON` on, the
  origin is resolved by the same TENANT-ONLY resolver that canonicalised the entity
  (P6 OD2): a global row spelled like the tenant's box would otherwise drop the
  name/address from the legacy tenant ∪ global resolver and give one node two
  origins. `Witness.origin` is "" with the flag
  off and the rank_memo projection appends it only under the flag, so OFF is
  byte-identical (test_origin_observer_e1.py). Plan:
  docs/design/NMS_DEVICE_IDENTITY_2026-11-01.md §7a/§7b.
- **What may confirm (ENGINE_SEMVER 3.22.0, owner 2026-12-28; INVARIANTS §65).** The second observation must show the
  SAME condition on the SAME object, or on one the inventory or a measured path ties to it. Four rules, all in
  `scoring.gate_evidence` / `confirm_within`, all downgrade-only: (1) E1, above. (2) `BACKGROUND_KINDS` (traffic volume,
  load of a port, CPU and memory) support a rank and never the gate, unless the signature REQUIRES the kind.
  (3) A port reading confirms only a fault of that port (`_on_the_same_port`), or of the port the inventory names at the
  other end (`TopologyAdjacency.far_end`, from `a_if`/`b_if` of topology_links.json; stored as `adjacency_ports` for
  replay). An event that names no port (a lost routing neighbor) is confirmed by no port reading. (4) Two BGP events are
  one condition only when each device names the other (`_per_session`); a peer known only by its address names none.
  The case, its events and its leading explanation stay; the verdict gives the reason. `confirmability.audit` applies
  the same limits, so a signature that can no longer be confirmed is named there.
- **P6 PR-C2 multi-source series (flag `CORR_SERIES_ADMISSION`, default OFF):** an
  episode fed by several collection paths (`attrs["series_sources"]`) gets
  `Witness.series_authorities` = every source's bucket (incl. `unknown:snmp_poll`);
  sharing ANY bucket blocks independence and joins the fate group. Naming one path
  alone would not be downgrade-only (via_controller would lift it out of the shared
  snmp_poll bucket). Projected into the rank_memo key only under the flag.
- **E5c config-change family (flag `CORR_CONFIG_CHANGE_FAMILY`, default OFF, REQUIRES
  E1, 2026-11-02):** a change reaches the engine as `device_config_change` (the box),
  `controller_policy_change` (a controller) or `config_change`. ON: stage [6]
  `builtin_catalog()` applies `catalog.apply_config_change_family` — change-induced
  requires `[any change kind (device), a fault from any source]` (a lone push is half
  coverage, no longer 1.0), and every optional `device_config_change` clause widens to
  the family; stage [7] `score_template` keeps a family hit from an OPTIONAL clause out
  of `assess` (context, never a confirming plane). Requested without E1 it stays off
  and logs an error; gauge `corr_config_change_family_enabled`. OFF catalog version is
  unchanged (test_config_change_family_e5.py).
  An admin link change (tracker 385) does not need this flag: the unflagged sibling
  `sig.ent.access.admin-link-change-induced` scores `link_cause=admin` as the change half
  (`[admin link change (anchor), a fault that is not itself admin]`), and contradicts
  `local-link-fault` and `lastmile-circuit-flap` (×0.2, tag
  `link_state_change[link_cause=admin]`). `apply_config_change_family` leaves it alone.
  The engine does not order change against fault: a shutdown done as remediation reads the
  same way, so the template discloses that under `false_positives`. It is capped at suspected (`allow_root_cause_confirmed=false`): a shutdown causes its own traffic drop, and the engine does not order change against fault.

**Trusted:**
- non-probe evidence: yes;
- probes: only at HIGH/MEDIUM authority — `CORR_TRUSTED_PROBE_OBSERVERS` is empty by
  default, so probes are LOW and **never confirm** (M:12563, M:12640);
- active_verification: only when the method is ssh or snmp;
- DEBUG_ONLY: excluded.

**Support planes (owner D1, 2026-11-11, ENGINE_SEMVER 3.4.0).** SECURITY (no producer since
3.12.0; kept fail-closed) and MANAGEMENT_PLANE witnesses report ABOUT the network: they count toward modality and
observer coverage and satisfy `required_modalities`, but never anchor the confirming
pair (`Witness.support_plane`; `may_anchor` = trusted AND not support_plane). The pair
must be two measurement-plane witnesses: device_telemetry, control_plane,
passive_flow, active_probe at trusted authority, active_verification via ssh/snmp.
No exception since 3.11.0 (2026-12-02): D1 let a dated `security_signal` (subclass
`signal`) anchor, and that is what confirmed the lab's 494 threat-story objects; the
security plane now never anchors, whatever the kind or subclass. A policy
push reaches the engine as `device_config_change` (control_plane, anchors as before)
or `controller_policy_change` (management_plane, support-only); no security-lane
firewall-drop or ACL-push kind exists yet. Management plane stays support-only until
NMS-first T2. When the cross-plane agreement rests on a support plane the reason says
so ("support plane (…) supports but never anchors"). `support_plane` is in the
rank_memo witness projection (it reads attrs no other projected field carries).
Lab fact behind it: all 193 confirmed objects in a week were
`security:correlix-netrule ⟂ <device/controller>` pairs.

**CONFIRMED** ⇔ ≥2 modalities AND ≥2 observers AND a cross-modality, independent
pair of witnesses that may anchor AND every required modality met by a trusted
witness (V:367-387).
- Otherwise SUSPECTED, with reasons.
- UNDETERMINED only when there is no admissible evidence, or the rank is below the floor.
- management_plane and security are each their own plane: either alone caps at
  suspected, and (D1) neither can be half of the confirming pair.

**Downgrade-only caps** (`_cap_verdict` never upgrades, E:3188-3204):
- `allow_root_cause_confirmed=false` (SC:395), reason from the template's
  `confirm_cap_reason`. Carried by: the 23 physical-layer `sig.ent.spdc.*` families;
  `sig.ent.access.admin-link-change-induced` (tracker 385); and, since P-424934
  (2026-11-11, ENGINE_SEMVER 3.3.1) until 3.12.0 removed them, the exposure and
  hardening-drift stories; the cap applies to any `context_story`;
- A7 fidelity — a doc_claimed signal can't be in the confirming pair; flag
  `CORR_FIDELITY_WEIGHTING`, default OFF (S:441, SC:385);
- non-live `data_class` (E:3722);
- **no authoritative (rank 1–5) edge in the component** (E:3735);
- unknown path hops → `evidence_missing` (E:3745).

`confidence_label` (confirmed / likely / suspected) comes from the gate and the clause
outcomes, never from the number (SC:215-226). `likely` needs a supporting event whose witness is
`independent_of` a required one (3.20.0); a context kind (`scoring.CONTEXT_KINDS`) never gives it.
Observed relationships must join it to the required events (`engine._likely_on_related_evidence`):
a device that shares only a site label is no support. Before,
three readings of one poller were "likely". A context kind can still be a witness at the CONFIRM gate
where a signature names it without `context: true`; seven signatures do (open owner decision).

**confirmability.py is a static CI audit, not a runtime check.** It computes the best
verdict each template can reach with today's producers (CF:314-375). The ratchet
`confirmability_baseline.json` never drops (test_confirmability.py:120). Its `status`
measures producers only and ignores `allow_root_cause_confirmed`: a capped template whose
producers reach two planes still counts as `confirmable_now` (admin-link-change-induced). The row reports the cap beside the status
(`confirm_capped`, P-424934), so a deliberate cap neither moves the ratchet nor hides.
D1 IS in the audit's math (`_kind_may_anchor` mirrors `plane_may_anchor` per kind):
confirmable needs two anchor-eligible modality classes, else status
`support_plane_only`. The baseline went 32 → 29 by owner decision D1 (recorded in the
baseline file): `wan-edge.sdwan-tunnel-controller-corroborated`, `wireless.ap-down-power`,
`wireless.capwap-instability`, each with a `DEMO_CONFIRMABILITY_EXCEPTIONS` entry. It went
33 → 32 in 3.11.0 by owner decision (threat-signal-story removed), and 32 → 30 in 3.12.0 by
owner decision (exposure-story and hardening-drift-story removed). It went
29 → 33 with 3.7.0's kind split (the `if_errors`/`if_discards`/`if_crc` producers exist):
physical-degradation, spine-leaf-path-degradation, dx-optics-degrade, capwap-instability
(the last two exceptions removed). A `context` clause's kinds give no plane in the audit.

## 6. Outputs — [8] persist (M:5792)

**Planes.** Decision plane (`corr_objects` + `corr_current`) first, then the Evidence
plane (`corr_edges`, `corr_evidence`, `corr_signals_archive` slice) through a bounded
priority queue (evidence_plane.py).
- `corr_evidence` rows today: one per edge (`subject_kind=edge`) and one per fused app
  identity (`app`). RCA v3 E6 (2026-12-20) adds `hypothesis` rows behind the OUTPUT switch
  `CORR_HYPOTHESIS_EVIDENCE` (default OFF; not an EngineConfig field, so no hash or semver
  moves): per hypothesis, the signal ids behind each satisfied clause (`supports`; a
  `context` clause is labelled "context — not a witness"), each discriminator hit and
  healthy verification (`contradicts`), and the discriminator hit again on the
  `else_prefer` competitor (`discriminates`). Built at persist by
  `hypothesis_evidence.py` re-running `scoring.explain_template` (same predicates as
  `score_template`, parity pinned over the corpus) on the stored signals; ≤ 8 ids per
  (hypothesis, clause, role), true count in the note; an unresolvable clause writes no row
  and counts `corr_hypothesis_evidence_unresolved_total{role}`; never the nil UUID. Ids
  never enter `HypothesisScore` (the rank memo would carry another window's). One insert,
  token `…:hyp_evidence:0`, after the edge/app stream, which is unchanged.
- `corr_current` = ReplacingMergeTree(created_at) (init.sql:497).
- `corr_signals` TTL 30 d (init.sql:351); the others are profile-driven (default 90 d,
  `corr_retention.go`).

**Row and blob.**
- Row: `to_object_row` (E:2859); `top_confidence` = top hypothesis rank.
- Hypotheses blob = {ranking, grounding_context, seams, gap hints, degradation,
  orientations, adjacency, path_graph, provenance} (E:2653-2762).
- Per hypothesis (`HypothesisScore.to_dict`): `"context_story": true` is present ONLY on
  a context story (owner D2) — the contract the UI / PDF / Iris read to render a
  "Background on this device (not a cause)" band; absent means causal. No built-in
  template sets it since 3.12.0; objects persisted before still carry it until they age
  out, so the readers keep honouring it. Pinned by test_owner_decisions_d1_d3.py.
- Persisted copies are capped at 1 MiB; content_hash is unaffected (E:1771).
- `affected` (blast radius) buckets by entity type; outside every hash. RCA v3 E5:
  a `device`-typed node whose kind is in `engine.SESSION_KINDS` and whose id is
  '{device}:{peer}' goes to `routing_sessions`, its `device_part()` to `devices`; wireless
  buckets `access_points`, `wireless_controllers`, `radios`, `wlans`, `bssids`;
  wireless clients and client sessions are never listed (§8). Projection only: node
  keys and hashes do not move. Seed reconstruction maps `routing_sessions` → DEVICE; the
  wireless client buckets are not seeded (nor stored: personal data). Access points, controllers, radios, WLANs and
  BSSIDs are since 3.22.0. An open case that cannot be taken over is counted by reason
  (`corr_open_cases_not_restored_total`, `/healthz` `ownership_seed.not_restored`) and named in the log.
  So is one that was taken over and got no new evidence: the engine has no verdict of its own to close it with, so
  the row says "open" until the api's sweep (`CORR_ORPHAN_OPEN_CLOSE_HOURS`, 24 h; seen on the lab 2026-12-27).
- **Fault claim (RCA claims C4-2, owner governance policies 2 + 4, 2026-12-22).** Every
  `corr_objects` row and every `corr_current` row (full persist and heartbeat touch) carries
  `fault_claim` (observed | suspected | confirmed): the case's Fault claim, `claims.py`, a
  line-for-line mirror of Go `rca.ClaimsFromMeta(meta).Fault.State` (background stories
  removed, the headline verdict, a confirmed tier is a confirmed fault only with two distinct
  observers in the top's independent pair). The case list reads it because the tier alone is
  not the claim: `_seed_verdict_floor` keeps a published tier at confirmed while this
  replica's hypotheses carry no pair. One fixture, `src/backend/internal/rca/testdata/
  fault_claim_parity.json`, is read by both languages. When the tracker-195 cap shortens the
  stored ranking, `_persist_snapshot` re-reads the claim from the STORED blob (what the report
  reads) and remembers it per version (`reg["fault_claim_bounded"]`) so a touch of that version
  states no more. Outside the blob and every hash: no version, identity or replay pin moves,
  and ENGINE_SEMVER does not move; the significance persist digests are compared with the key
  removed (`test_significance_fold.py`). Proof: `test_fault_claim_c4.py`.
- **Wireless client counts (governance policy 6 W2, owner 2026-12-20).** Devices ≠ clients ≠
  sessions ≠ users. `ObjectSnapshot.counts()` → the corr_objects `counts` column
  (`{"rev":1, "wireless_clients_confirmed":N, "wireless_sessions_unattributed":K}`): a client is
  counted only when a client or session node of the object carries its OWN failure kind
  (`engine.WIRELESS_CLIENT_IMPACT_KINDS` = the onboarding failure kinds), never from association
  to an AP that failed. A session-scoped identity (`identity_method=randomized_mac`, or none
  stated: fail closed) is never a client; it is counted apart, by session. Each count is written
  only when above 0, and the key only when the body is not empty, so every row without a client
  failure is byte-identical ('{}' = not measured). Main passes the history union
  (`AffectedHistory.note_clients` / `counts_with` via `_counts_for`, same entity cap: past it the
  count is a lower bound), so a closing version keeps clients the window aged out. Not seeded on
  adoption (a lower bound after a handoff). Never on corr_current. No hash, template or constant
  moved: ENGINE_SEMVER does not move. Proof: `test_wireless_clients_w2.py`.
- Outside every hash: `layer_coverage`, `app_impact`, `attribution`, `fault_claim`, `counts`. Path attribution
  never touches the verdict (E:2894, E:3539), and the object's caps (non-live data, no
  authoritative edge) bound it: `cap_to_object_caps` downgrades a confirmed attribution
  with the reason (`object_cap`, written only when applied). The on-path lift on live
  data is unchanged (RCA v3 E2).

**Significance columns (PR 4c, `CORR_SIGNIFICANCE` on; `SIGNIFICANCE_RULES_REV` 2, 3 since PR 4d, 4 since PR 5b, 5 since PR 5c).** The
seven Problem columns of PR 4a (`significance.SIGNIFICANCE_COLUMNS`: `significance_current`,
`significance_peak`, `problem_basis`, `reclass_reason`, `problem_since`, `first_fault_at`,
`first_impact_at`) are history, which a frozen snapshot does not hold, so they are folded in
main: `main._significance_fold(reg, snap)` → `significance.fold_significance`, kept on the
REGISTRATION as `reg["sig"]` (a continuation adoption reuses the dict, so it keeps it). The
peak never falls (under_watch < needs_classification < problem); the three timestamps are
minima across versions; `reclass_reason` names the latest change of `current` and stays
until the next one (corr_current is latest-row-wins): `registry_revision` when another engine
version evaluated the previous state, else `evidence_added` (rose) / `evidence_aged` (fell);
`refuted` / `planned_maintenance` are reserved for PR 6. A version whose decision raised
writes an empty current / basis and keeps the history. Folded once per WRITTEN row — new
object, re-version, heartbeat touch, the three terminal persists and the handoff flush, never
a damped cycle — and passed through `to_object_row(significance=)` (keys only when given) and
`_touch_current(significance=)`: `_persist_snapshot` copies them onto corr_current from the
row (`CORR_CURRENT_SIGNIFICANCE_FIELDS`, a separate tuple: `CORR_CURRENT_FIELDS` is pinned),
the touch carries them itself, since a touch row without them would blank the columns. The
ownership seed (tracker 155) also selects them with the flag on (`_SEED_SIGNIFICANCE_COLUMNS`,
validated by `_seed_significance`: closed vocabularies, epoch-ms timestamps, peak ≥ current)
and seeds `reg["sig"]`, so an adopted identity continues its peak and minima. Replay
(`StoredObject.significance()`) compares `current` and `basis`, and replays an object that
carries the block under `EngineConfig(significance=True)` when the caller passes no config.
**OFF:** no snapshot has a state and no registration a fold, so no row carries a key; the
scripted persist sequence (new, re-version, touch, cap close, quiesce close; one and two
tenants) gives the PR 4b rows and dedup tokens byte for byte, and `_seed_sql` is the PR 4b
string (`test_significance_fold.py`, `significance_persist_script.py` run in a fresh
interpreter: the engine's per-tenant state outlives a run).

**Narration** per hypothesis (SC:196-253): phrases, blast radius, false positives,
seams, causal chain, owner, first_steps.
Owner ∈ netops | carrier | cloud_provider | app_team | colo_provider | isp |
sdwan_vendor (C:132).

**Consumers:**
- API: `corr_current FINAL` under `chTenantScope` (correlations.go).
- **RCA auto-promotion needs CONFIRMED** + confirmed impact + ≥2 min; manual promotion
  is audited (internal/rca/rca_promotion_model.go:45-99).
- Iris speaks `operator_phrase`.
- TAC classify weights template ids (internal/tac/classify.go).

## 7. Sacred invariants + how to change the engine safely

**Replay determinism.** Byte-identical snapshots for the same inputs.
- `engine_version = ENGINE_SEMVER + EngineConfig hash` (E:62, E:118-127). Replay reports
  a pin mismatch, never substitutes (R:4-24).
- **The constants in SC:55-59 (floor, TOP_K, penalty), V:74-75 and episodes.py:37-43
  are NOT in the hash: bump ENGINE_SEMVER when you change them.**
- Any blob or hash change re-versions every open object once.

**Rules that never relax:**
- no ungrounded edge;
- no forced root cause;
- tier from the gate, never the rank;
- never relax the structure gate for throughput;
- "still analyzing" over an unsupported cause;
- suppression never drops raw evidence (INVARIANTS.md:389-392).

**New flags** must be byte-identical when OFF (as A7, storm mode and the aggregation
plane are). Prove it with fixtures.

**§3a.** Every in-memory structure is keyed by tenant:
- single-tenant windows;
- tenant-guarded merge and continuation;
- tenant in the rank_memo key;
- tenant-scoped seams, adjacency and paths;
- ClickHouse `tenant_iso_corr_*` row policies.

**Gate.** `cd src/correlation && python -m pytest`, plus `ruff check .`,
`bandit -r main.py -ll`, `mypy main.py` (correlation-ci.yml).

**Must stay green:** test_engine, test_fixtures, test_golden_wire*, test_replay*,
test_engine_complexity, test_confirmability, test_coverage, test_p2_rank_memo,
test_p3_equivalence, test_fidelity_weighting_a7, test_no_module_global_leakage,
test_significance_registry (a new kind on any lane needs a registry row), test_significance_shadow,
test_significance_stage6,
test_significance_adversarial (flag-off byte identity against the 3.12.0 baseline; regenerate
`fixtures/significance/offparity_baseline.json` only by running `significance_offparity.py` on
the PRE-change tree), test_significance_fold (stage [8] columns; its flag-off persist digest was
produced by `significance_persist_script.py` on the PR 4b tree — regenerate only there).

**New lane:** follow data-contract §6, KIND_MODALITY and the coverage gate. If scoring
reads a new attrs key, add it to the rank_memo projection (rank_memo.py:935-965).

**Ranking changes** measure specificity, FP rate, unsupported-cause rate and accuracy.
The rig gate is `scripts/scale-miniladder.py` t-storm-2.5k (INVARIANTS.md §10).

## 8. NMS-only (owner decision 2026-10-24: the NMS integration may be the ONLY source)

- **Every controller of every vendor is ONE authority bucket** (`via_controller`, no
  instance; controller_events.py:158, V:182). So controller-only evidence is suspected at
  most, and thirty different edges' own BFD observations relayed by vManage count as one
  witness.
  Decided direction: count each edge's own observation as its own witness, so structural
  fan-in with contrast (many sites converging on one element while their other sessions
  stay up) can confirm. Two integrations of one controller stay ONE witness.
  Plan: docs/design/NMS_FIRST_PLAN_2026-10-24.md (T2).
- **SD-WAN controller fan-in (2026-11-11, ENGINE_SEMVER 3.4.0).** Stage [6] structure
  class `controller_fan_in`: >=2 DISTINCT edges, counted per lane (`source`: one box is
  spelled three ways across syslog/trap/controller until `CORR_IDENTITY_CANON`), report
  losing their control connection to the SAME controller (`signals.controller_peer`:
  syslog/trap `peer`, else `correlation_hints.controller_peer_id`, else `peer_id`;
  `CONTROL_LOSS_KINDS`). It admits `sig.ent.wan-edge.sdwan-controller-unreachable`
  (anchored, capped at suspected: the fan-in says the sessions died, not that the
  controller rather than a shared path to it failed), whose note names the controller,
  and fires a structure-conditioned discriminator that rules out the edge-local
  `sdwan-control-connection-loss` (now matchable: its mandatory kind was the
  producer-less `sdwan_control_down`). Stage [1]: the syslog control-connection rows emit
  the controller as a token (trap rows already did); vManage events read
  `peer-system-ip` + `peer-type` (nms/vmanage_events.go). vManage reports a lost
  session FROM the controller (peer-type=vedge), so the connector flips it edge-centred —
  ON the edge, the reporting controller as peer, its personality as `peer_type`
  (nms/control_session.go, both the event and the polled-state lane; tracker 397,
  2026-11-28; Go only, ENGINE_SEMVER unchanged). Before it one edge's drill read as two
  controllers "losing" the edge and headlined controller-unreachable. **Fleet-scale limit:** the
  edges meet ONLY on that rank-7 token, and a token on more than `CORR_TOKEN_HUB_CAP` = 64
  NODES never grounds — about 32 edges when each reports through two lanes (one node per
  spelling while `CORR_IDENTITY_CANON` is off). Past it there is no controller verdict at
  all: syslog/trap control-loss rows are `warn`, below the open floor, so control loss
  alone opens NOTHING (measured: 64 nodes → one controller object, 65 → zero); an edge
  whose own BFD loss grounds to it, or a vManage-relayed (`high`) row, opens its OWN
  edge-local object instead — N symptoms again. **Control-session rung (tracker 397,
  ENGINE_SEMVER 3.6.0):** the api exports the controller's own edge↔controller sessions
  as `proto: "sdwan_control"` rows (`sa`/`sb` engine device ids, `sa_key`/`sb_key`
  system-ips, no `a`/`b`). `TopologyAdjacency.sessions` keeps them OUT of `pairs`; stage
  [4] grounds a pair on one at rank 3 ONLY when one side is a control-loss node naming
  the other end's key (`engine._session_grounding`, same predicate in resolve_grounding,
  the fast path and `_CandidateIndex`). So each edge's loss grounds authoritatively to a
  node ON the controller it names (its unreachable alarm, its own loss of that edge) and
  the star holds past the cap. Rank 3 is pair-shaped: with no node on the controller the
  edges still do not ground to each other (pinned, test_control_session_grounding_397).
  Kind-scoped by construction: a controller's own alarms never weld onto an edge's
  unrelated flap. Embedded per object as `grounding_context.session_adjacency` (only the
  rows an edge grounded on) and replayed. **Transport look-alike, fail
  closed:** an edge id that lost controllers of ≥2 distinct peer types (vSmart AND
  vManage/vBond — its own transport failed) is not counted toward any fan-in; when that is
  every edge, nothing is attested and the edge-local reading is not demoted. A catalog
  load refuses a discriminator whose `absent` clause overlaps the template's mandatory
  clause unless it is narrowed (`attested`, `attrs`/`attrs_not`, `min_deviation`). The
  rank-memo projection carries `(source, peer, peer_type)` for control-loss kinds only.
  No exporter-silence signal exists: a fully silent exporter never reaches the CUSUM.
- **Tunnel identity (T0, 2026-10-25).** A BFD transition carries `tunnel_id` =
  the sorted TLOC pair `<ipA>/<colA>|<ipB>/<colB>` (nms/sdwan_tunnel.go) plus `peer_id`;
  controller_events.py binds PATH kinds to `<tunnel_id>@<controller_instance>` when
  the `tunnel_scheme=tloc_pair` hint is present. Both ends of one session are now ONE
  node (rank-1 shared identity). The `@instance` scope keeps two overlays that reuse
  system-ips apart. Older records without the hint bind as before. **The trap lane**
  (`trap.sdwan.bfd`, vEdge only) binds the bare pair; only `CORR_IDENTITY_CANON`'s
  `tunnel` axis scopes it (tracker 430, so dormant until P6-H), from the T4c rows —
  which are exported for sessions seen in the last 24 h (`ctloverlay.LinkWindow`), so
  the trap keeps its scope through a controller outage up to a day long. Total system-ip reuse across two fabrics exports no
  rows (the Go resolver says ambiguous) and the axis abstains, so those traps still
  share one bare node.
- **Recoveries are clears.** An SD-WAN transition back to a good state, and a cleared
  vManage alarm, arrive as `<kind>_clear` at info. They bind to the fault's entity and
  build_nodes skips them. Before T0 they were fault-kind evidence that kept a recovered
  tunnel's node alive. **Device lanes too (tracker 380, 2026-11-22):** the 32 syslog,
  pack and trap rows that emit `link_state_change` or `bgp/ospf/isis/routing_adjacency_change`
  / `vtep_state_change` declare `emit.clear_when` (`$state == up`), so an up is
  `<kind>_clear` at info with the same entity, tokens, native_id and attrs (same
  signal_id). Before it the up was the FAULT kind at warn — a live node — and because
  clauses key on kind only (`CLAUSE_ATTR_KEYS` was `{link_cause}`; `node_role` since 3.9.0) a recovery alone
  CONFIRMED `bgp-peer-flap` beside a CPU episode and headlined `local-link-fault` after
  a reboot (lab, 2026-11-18). No template needs the up: a flap is read from its downs.
  Stage [1] only — no catalog, gate or constant moved; ENGINE_SEMVER stays 3.6.0. The
  wiring that keyed on the kind reads the base kind: the trap BGP transition collapser,
  the A4 dwell watch, and the aggregation plane's K1 identity
  (`aggregation.RECOVERY_CLEAR_BASE`, policy `p3.k3.v2`; one-to-one, so the forwarded
  set is unchanged). The RCA document's never-established reading also counts a BGP
  clear for the peer as established (`rcaNeverEstablishedOnly`). The archive slice keeps
  every loose clear in the object's bounds tenant-wide, so the RCA report's recovery stage
  and the ticket emitter gate read a clear (or a `*_status` up) as recovery only when it is
  on one of the incident's own anomalous entities (tracker 443,
  `rca.RecoveryEvidenceForIncident`; read side, engine unchanged). `up` is a positional
  claim (380 PR 2): rows classify the state a transition goes TO, so `from FULL to
  EXSTART` is a down, not a recovery. 2-Way is neither on BOTH OSPF lanes: the
  syslog row's `to 2WAY` and the trap row's `twoWay(4)` / bare `4` read `unknown`
  (tracker 444; before it the trap read every DROTHER demotion as a `high` loss).
  Not clears, deliberately: STP forwarding (a
  topology change), FHRP roles, LLDP neighbour adds. **Wireless too (tracker 442,
  2026-11-23):** an AP rejoin / radio back up is `wireless_ap_down_clear` /
  `wireless_radio_down_clear` (nms/wireless_events.go); before it the `wireless_*_up`
  kinds were live info nodes that the RCA document and UI listed as anomalous
  evidence. `controller_events` folds the retired `_up` spelling onto the clear for an
  older api. A recovery inside a flap storm stays `wireless_ap_join_flap`. No template
  read either spelling; stage [1] only, ENGINE_SEMVER does not move.
- **Canonical kinds from controllers (E2a, 2026-11-01).** vManage alarms (keyed on the
  release's `rule_name_display`, all 99 rules of 20.6 mapped or explicitly unclassified —
  nms/vmanage_kinds.go) and device events now arrive as the kinds the templates use:
  `link_state_change` (bound `<device>:<ifname>`, INTERFACE), `bgp_adjacency_change` /
  `ospf_adjacency_change` (`<device>:<peer>`), `device_restart`, `transceiver_unsupported`,
  plus the existing BFD / control-connection kinds; `*_Up` rules and recovered states are
  `<kind>_clear`. Until then every BGP / OSPF / interface / reboot alarm was
  `controller_alarm`, a kind no template consumes. Still management_plane (a relayed
  observation names the hypothesis; it does not confirm alone). Real 20.6 alarms carry the
  device in `devices[].system-ip`; before E2a the connector read a top-level field and every
  alarm reached the engine with no device (testdata/vmanage_20.6, recorded on the lab).
- **Keyed, never guessed (significance PR 1, owner 2026-12-05).** Every connector types an
  event ONLY from its keyed table on the vendor's stable identifier (vManage rule / event
  name; Meraki alertTypeId; NDFC / Prime eventType; Versa type; `nms/canonical_alarm_kinds.go`);
  anything else is `controller_alarm`. The text fallbacks are gone: vManage's had made 517
  lab `control-connection-tloc-ip-change` rows control-connection loss and every
  `tunnel-ipsec-rekey` a tunnel fault (coverage audit D1); E2b's guesses for the five other
  controllers were never checked against a payload (their source-equivalence profiles
  dropped accordingly). The generic webhook accepts only a closed kind vocabulary. Typed
  ACTIVITY kinds arrive at info: `login_activity`, `ipsec_rekey`, `tloc_change`,
  `bfd_admin_down` (RFC 5880 AdminDown — vManage event, polled session table, BFD-STD trap
  diag 7, NX-OS reason, and Viptela's trap/syslog only for `new-state:admin-down` or the on-demand
  tunnel idle teardown `ondemand-idle-timeout-delete` — `bfd-deleted` alone stays a fault, tracker 532 d) and `controller_activity` (omp-policy, FIB updates, vManage
  `data-block-create/-delete` housekeeping (tracker 532 c), a session mid-transition, and a
  vManage audit-log entry whose module is not on the keyed change list — only `template` is,
  doc-claimed; `vmanage-root-ca` and every other module were `controller_policy_change` until
  tracker 532 f). They are `producers.EMITTED_KINDS` + `coverage.INTENTIONAL_BLIND`; no
  template reads them, alone they open nothing (below the floor), but they are ordinary
  nodes and can still join a grounded component — the significance registry (PR 3, §1) reads
  them as ACTIVITY in shadow; acting on it is PR 4. `omp-peer-state-change` reads `peer-new-state` (audit D2)
  and binds to the edge named in `peer` — only when that peer is KNOWN to be an edge (tracker
  532 e): its device type comes from what the connector has learnt per tenant + integration
  (the inventory stream's `device-type`, or the peer's own event rows; `nms/vmanage_roles.go`).
  A vSmart peer stays on the reporting vSmart, the other vSmart as peer with its role,
  `session_direction=controller_lost_controller`; a peer of unknown role keeps the edge binding
  but is labelled `peer_lost_controller` (no hint is read by the engine; the entity binding is
  what changes for a vSmart pair). A ciscoConfigManEvent whose destination is not
  running / startup / erase is a config READ: `trap.config.read`, known_benign, counted in
  `traps_withheld`. Stage [1] inputs only: no template, gate or constant moved, so
  ENGINE_SEMVER does not move.
- **Controller metrics on the metric lane (E3, 2026-11-02).** vManage's real-time
  per-device interface and system APIs (nms/vmanage_realtime.go; streams
  `interface_realtime`, `system_realtime`, defaults) emit the SNMP canonical families
  (`device_if_oper_status` … `device_cpu_percent`, `device_mem_percent`, IF-MIB values,
  cumulative counters, Mbps) labelled `device` + `ifName`. They go to VictoriaMetrics AND,
  via the bus bridge, to `netops.metrics` with the integration's `tenant_id` and
  `collection_path: via_controller` (nms_scheduler.go nmsEmitMetricEvents) — the
  aggregator's metrics HTTP lane resets tenant_id from the registry, where a
  controller-only device has no row. The metric lane is not registry-anchored, so the
  claim stands; via_controller puts the episode in the controller authority bucket.
  The aggregation streams (`interfaces`, `system`: 10-min buckets, 30–60 min late)
  remain context only.
- `controller_instance` (`ci-<hash>`, basis `host`) rides in attrs: context for T2's
  witness rule. The observer and the verdict are unchanged.
- **Controller topology (T4b/T4c, 2026-10-25).** The api draws the SD-WAN overlay from
  the integration's stored BFD sessions (internal/ctloverlay), and exports
  tunnel↔endpoint rows (`proto: sdwan_bfd`, `a` = `<tunnel_id>@<controller_instance>`,
  `b` = endpoint inventory id, tenant never `""`) into topology_links.json.
  `Node.adjacency_key()` (E) lets the rank-3 adjacency rung look a tunnel node up by its
  own id, so a tunnel incident grounds to its edge devices AUTHORITATIVELY instead of
  through a rank-7 token (no "no authoritative edge" cap). Device↔device overlay rows are
  deliberately not exported: on a full mesh they would weld the fabric (#99 class).
  The rows are exported for sessions seen in the last 24 h (`ctloverlay.LinkWindow`,
  tracker 430), not the drawing's 30-minute `Window`, so a tunnel keeps its rank-3 rows
  through the outage it is evidence of; a stale row grounds only a node that names it.
  ENGINE_SEMVER 3.2.0 (3.3.0 since tracker 385, 3.3.1 since P-424934, 3.4.0 since the
  controller fan-in, 3.5.0 since owner D1–D3, 3.6.0 since the tracker-397 control-session
  rung, 3.7.0 since the 2026-11-24 traffic-judgement decisions, 3.8.0 since the tracker-489
  resource-threshold dwell and busy-poll CPU context, 3.9.0 since the 2026-11-25 controller
  dwell, path-hop hub cap and controller-resource template, with the storm-arm change dormant,
  3.10.0 since the tracker-388 polled admin change, 3.11.0 since security PR0 — the threat
story, the D1 anchor exception and the `security_signal` kinds retired, non-fault security
verdicts withheld at stage [1]; 3.12.0 since security was made self-contained — the
`security` evidence class and its two context stories removed; 3.13.0 since significance PR
4b — the stage [5] opening rule behind `CORR_SIGNIFICANCE`, default OFF); byte-identical when no
  tunnel rows exist. The verdict tier still
  stays suspected for controller-only evidence until T2 changes the witness rule.
- Controller evidence later than 516.5 s behind the watermark never correlates. vManage
  statistics are 30–60 min late, so they are context only, never live corroboration.
- Observer ids are lane-local strings (SNMP device id, syslog hostname
  producers.py:1388). If they differ for one box, the gate over-counts it as two
  independent witnesses — proven by test_origin_observer_e1.py; closed by the E1
  origin-observer rule (`CORR_ORIGIN_OBSERVER`, on by default since 3.22.0, §5).
- **NMS-only identity (P6 PR-E, `CORR_IDENTITY_CANON`, §1).** The controller's
  device id is the inventory id already (nms/identity.go), so stage [1] leaves
  controller device kinds alone (a `device or site` binding is never read as a
  hostname); it puts a session's peer back to the address nms/identity.go kept in
  `correlation_hints.controller_peer_id` (D5), so the controller's report and the
  router's own trap are ONE node (E7 `controller_peer_is_inventory_id` heals ON), and
  canonicalises controller port spellings (E2a `<device>:<ifname>`, E3 realtime
  `ifName` on the metric lane) onto the SNMP port key. A controller-only device the
  inventory does not know keeps its id verbatim. The witness rule is unchanged: still
  one `via_controller` bucket, and E1 keeps the device's own lanes one witness.
