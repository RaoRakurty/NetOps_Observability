<!--
  Multi-vendor telemetry COVERAGE reference (the foundation program, tracker #73).
  Status 2026-06-13: PARTIAL. Six deep-research passes ran; the session rate
  limit (reset 17:30 UTC) killed the synthesis step on all of them and most
  verification mid-vote. This doc captures ONLY the adversarially-VERIFIED
  primary-source claims (23 across P1-P4) as grounded seed, and honestly lists
  what still needs a re-run. It is NOT the finished master reference.
-->
# Multi-Vendor Telemetry Coverage Reference (Foundation — #73)

**Goal:** extend the source-agnostic single-contract (`device_*{device,vendor,…}`,
proven for `device_mem_percent` via the gnmic canonical lane, commit `8c5e776`)
to EVERY telemetry family across Enterprise + Service-Provider + Data-Center, so
the platform can detect "anything that happens in a network" — especially the
**control-plane / service-plane root-cause events** an RCA/correlation engine
depends on. Two planes: **metric plane** → canonical `device_*` names; **event
plane** → normalized syslog/firewall field schema (separate log pipeline).

Owner per family = SNMP vs gNMI-on-change vs controller-API. Mode = sample vs
**on-change** (preferred for protocol state that flaps).

> ⚠ **The contract extends to `entity_id` (gap G2 — RE-AUDITED 2026-06-23, narrowed).**
> Canonical *metric names* aren't enough: correlation grounds signals by shared identity
> tokens, so the same element must carry the SAME `entity_id` across every producer.
> **Live data shows this is mostly already true:** syslog (`leaf1:Ethernet2`, `spine1`)
> and metric (`leaf1:Ethernet3`) ids are canonical by name and reconcile; no
> `ifIndex`-style ids exist in practice. The ONE non-canonical producer is **SNMP
> traps** → `sourceIP:binding` (e.g. `10.70.245.120:peer`; the lab NATs every device to
> a single gateway IP). The genuine G2 work is therefore narrow: resolve trap
> source-IP → device via the discovery mgmt-IP→device map — and **independence-aware**,
> because an un-resolved trap source currently counts as a distinct observer that can
> (legitimately or spuriously) anchor a `confirmed` verdict. See `correlation-engine.md`
> §4.2 (the re-audit block + the three-layer model).

---

## A. VERIFIED groundings (adversarially confirmed against primary sources)

### Routing control plane — BGP
- **BGP4-MIB (RFC 4273) is IPv4-only** — `bgp4PathAttrIpAddrPrefix` is a 32-bit
  IpAddress; **no IPv6 / VPNv4 / other AFI-SAFI**. Our current SNMP profile uses
  exactly this (`device_bgp_peer_state` = `bgpPeerState`, profiles.go:68) → it is
  **silently v4-only today**. [RFC 4273]
- `bgpPeerState` enumerates the 6 FSM states idle(1)…established(6) → canonical
  `device_bgp_peer_state`. `bgpPeerFsmEstablishedTransitions` = flap counter
  (`device_bgp_fsm_transitions`, already collected). [RFC 4273]
- **BGP4V2-MIB (draft-ietf-idr-bgp4-mibv2)** adds per-peer **per-AFI/SAFI**
  tracking incl. IPv6: `bgp4V2PeerState`, `bgp4V2PeerFsmEstablishedTransitions`,
  and prefix gauges `bgp4V2PrefixInPrefixes` / `…InPrefixesAccepted` /
  `…OutPrefixes` (`bgp4V2PrefixGaugesTable`). **This is the fix for our v4 blind
  spot** → `device_bgp_pfx_in/accepted/out{afi,safi}`. [draft-ietf-idr-bgp4-mibv2-15]

### Service plane — MPLS / LDP
- **MPLS-TE-STD-MIB (RFC 3812)**: `mplsTunnelOperStatus` = canonical LSP oper
  state, enum up(1)…lowerLayerDown(7) → `device_mpls_lsp_state` (same enum shape
  as ifOperStatus — reuse the status-enum mapping). 6 core tables incl.
  `mplsTunnelARHopTable` (actual signalled hops). [RFC 3812]
- **MPLS-LDP-STD-MIB (RFC 3815)**: `mplsLdpSessionTable` = per-peer LDP session →
  `device_ldp_session_state`. [RFC 3815]

### Tunneling / IPsec
- **CISCO-IPSEC-FLOW-MONITOR-MIB** (`1.3.6.1.4.1.9.9.171`): IKE phase-1
  (`cikeTunnelTable` .1.2.3, `cikeTunStatus`) + IPsec phase-2 (`cipSecTunnelTable`
  .1.3.2, `cipSecTunStatus`) → `device_ipsec_tunnel_state`. Discrete failure
  counters: anti-replay (`cipSecTunInReplayDropPkts`), decrypt/auth fails
  (`cipSecTunInDecryptFails`/`…InAuthFails`), encrypt fails. [Observium MIB ref]
- **OpenConfig `openconfig-if-tunnel.yang` is thin**: augments the interface tree,
  exposes only src/dst/ttl/gre-key — **NO tunnel oper-status, NO GRE keepalive
  leaf**. ⇒ GRE/IPsec state must come from vendor MIBs/YANG, not OpenConfig.

### QoS (highly vendor-specific — canonical layer does the most work here)
- **CISCO-CLASS-BASED-QOS-MIB**: per-class drop counters `cbQosCMDropPkt`/
  `cbQosCMDropByte` + pre/post-policy bytes → `device_qos_class_drops` /
  `device_qos_class_tx_bytes`. **Gotcha: two-part runtime index**
  `cbQosPolicyIndex`+`cbQosObjectsIndex` (RED adds `cbQosREDValue`); config vs
  stats keyed separately, hierarchy via `cbQosParentObjectsIndex` — per-class
  polling is index-complex and costly. [CISCO-CLASS-BASED-QOS-MIB]
- **openconfig-qos** organizes around classifiers / forwarding-groups / queues /
  scheduler-policies under `/qos/interfaces` → canonical `device_qos_queue_*`.
- **Nokia TIMETRA-QOS-MIB** exposes DSCP/FC/WRED named tables; the actual
  per-queue stat counters live in other conformance groups (verify on SR OS).

### SD-WAN (controller-API-sourced, NOT box SNMP/gNMI)
- **Cisco Catalyst SD-WAN (vManage) REST**, base `https://{vmanage}/dataservice/`:
  - BFD liveness → `GET /device/bfd/sessions|summary|tloc` → `device_sdwan_tunnel_state`, path loss.
  - Path SLA → `GET /device/app-route/sla-class|statistics` → `device_sdwan_path_{loss,latency,jitter}`.
  - Fabric → `GET /device/control/connections`, `GET /device/omp/peers` → `device_sdwan_control_conn_state`.

### Firewall / NGFW (P5 — two planes; metric + event)
**Metric plane (canonical `device_fw_*`):**
- **FortiGate** (FORTINET-FORTIGATE-MIB, ent 12356.101) — best-grounded:
  - `device_fw_sessions` = `fgSysSesCount` (…101.4.1.8); `device_fw_session_rate` = setup rate `fgSysSesRate1` (**…101.4.1.11** — corrected 2026-06-15; `.9` is `fgSysLowMemUsage`); CPU `fgSysCpuUsage`, mem `fgSysMemUsage`. **Session-util % is DERIVED** (count vs platform max), not a single OID.
  - `device_fw_ha_state` = per-VDOM role `fgVdEntHaState` (…101.3.2.1.1.4: primary/master(1), secondary/backup(2), standalone(3)); mode `fgHaSystemMode`; sync `fgHaStatsSyncStatus` (**0/1**, not 1/2).
  - `device_fw_tunnel_state` = per-tunnel `fgVpnTunEntStatus` (…101.12.2.2.1.20: down1/up2) + aggregate `fgVpnTunnelUpCount`. FortiGate is the **one vendor with a real per-tunnel state enum** via SNMP.
  - `device_fw_ips_detected`/`_blocked` = `fgIps` (…101.9.2.1.1); `device_fw_av_detected`/`_blocked` = `fgAntivirus` (…101.8.2.1.1) — aggregate per-VDOM counters DO exist via SNMP (good for z-score baselining; per-event detail is syslog-only).
  - **`fgFwPolPktCount`/`ByteCount` (…fgFwPolStatsTable) are TOTAL pass-through counters, NOT denies** (corrected 2026-06-15). `device_fw_policy_denies` is **event-derived** (syslog `action=deny`), never an SNMP counter.
  - Authority: `docs/design/research/p5-firewall-telemetry.md` (2026-06-15, ~52 claims verified vs FORTINET-FORTIGATE-MIB).
- **Juniper SRX** — chassis-cluster failover delivered as an **SNMP TRAP** (not pollable) carrying prev/current state + reason → ideal `device_fw_ha_state` transition. SPU-Monitoring MIB for flow sessions. ⚠️ **REFUTED: `jnxJsFlowSofSummary` is NOT the session OID** — do not use.
- **Check Point** — HA `haState` (.1.3.6.1.4.1.2620.1.5.6, known defect: reads "Active" on all members); deny/drop via `fwDropPckts`/`fwReject*`. ⚠️ **REFUTED: `fwNumConn`/`fwConnsRate`/`haWorkMode`/`haClusterXLFailover`** — do not use as-cited.
- **OPEN (unverified):** Cisco ASA/FTD (CISCO-UNIFIED-FIREWALL-MIB/cfwConnectionStat), Palo Alto SNMP (PAN-COMMON-MIB panSession*), Versa, and the "device vs management-plane which-is-canonical" question.

**Event plane (normalized `fw_event` schema — syslog→Vector→OpenSearch, NOT metric store):**
- **Palo Alto PAN-OS** — comma-separated CSV by type (TRAFFIC/THREAT/URL/WILDFIRE/SYSTEM/CONFIG); positional field maps → action, src/dst ip+port, proto, app, rule, zones, user, bytes, session-id. Well-grounded.
- **FortiOS** — `key=value` (default) + CEF; Traffic/Event/UTM-Security split (AV/WebFilter/IPS/DLP/AppCtrl/WAF/DNS/anomaly). Well-grounded.
- Canonical fw-event fields: action(allow/deny/drop/reset), src/dst, proto, app-id, rule, zone, user, threat/signature/category, bytes, session-id, duration.

---

## B. PENDING — needs re-run (rate-limited; NOT yet verified)

These were searched but synthesis/verification died on the session limit. Do not
treat as final until re-run + verified:
- **P1 depth**: OSPF/IS-IS/BFD canonical mappings; Segment Routing (SR-MPLS/SRv6);
  L2VPN/EVPN/VXLAN; L1 optics-DDM/FCS/ENTITY inventory; L2 fabric (VLAN/STP/LACP/MAC);
  per-vendor gNMI/OpenConfig path tables (Cisco/Juniper/Arista/Nokia/Extreme).
- **P2 depth**: CDP (`cdpCacheTable`), BGP-LS (RFC 9552 AFI 16388), ENTITY-STATE-MIB
  (RFC 4268) FRU oper/alarm, per-vendor HW MIBs (jnxBoxAnatomy, CISCO-ENTITY-FRU-CONTROL,
  TIMETRA-CHASSIS), ASIC/NPU/ECC/PSU/fan/optics.
- **P3 depth**: per-vendor QoS OID/path tables, Arista LANZ, Juniper PFE queue stats.
- **P4 depth**: Versa (Director+Analytics), VeloCloud, Fortinet, Aruba, Prisma, SSR.
- **P5 firewall**: ENTIRELY inconclusive (0 verified) — FortiGate/PAN/ASA/SRX/CheckPoint/Versa
  metric OIDs + the per-vendor LOG-parse schemas (event plane). Re-run from scratch.
- **Cisco competitive studies**: study#1 (Networking Cloud / FSO / COP — FMM entity
  model leads only, unverified) and **Cisco Cloud Control / AI Canvas (0 sources —
  total failure)**. The AI-Canvas study is the owner-priority differentiator input;
  must re-run.

---

## C. Build order (by correlation value; validate each on the live clos lab)

1. **BGP all-AFI** — add BGP4V2-MIB (v6/VPNv4) to the SNMP profile + gNMI
   `…/bgp/neighbors/neighbor/state/session-state` **on-change**. Fixes today's
   silent v4-only blind spot. Highest RCA value (peer down = root cause).
2. **OSPF/IS-IS/BFD adjacency state** via gNMI on-change (SNMP fallback).
3. **MPLS LSP + LDP** (`device_mpls_lsp_state`, `device_ldp_session_state`).
4. **Hardware faults** (ENTITY-STATE FRU oper/alarm, optics DDM) — the
   "what hardware failed" layer.
5. **QoS drops** (`device_qos_class_drops`) — congestion RCA.
6. **IPsec/GRE/tunnel state**; then **SD-WAN** (Versa first, real net #70);
   then **firewall** (metric + event planes).

Each family flips under the existing ownership-gate discipline (one transport per
(device,family); prove parity vs raw lane before flipping). Extend
`audit_metric_contract.py` to cover gNMI emissions (critical-review HIGH finding).

## D. SHIPPED 2026-06-14 — L1/inventory baseline-gap closures

Closing the documented SNMP baseline gaps (see netops-snmp-baseline-audit). All
additive to the generic profile; ownership-gate unchanged.

| Metric | OID / MIB | Status | Notes |
|--------|-----------|--------|-------|
| `device_if_fcs_errors` | dot3StatsFCSErrors, EtherLike-MIB RFC 3635 | correct, **not lab-exercised** | cEOS/SRL/FortiGate containers don't implement EtherLike-MIB; works on real gear. On the RCA bus (L1 fault discriminator). |
| `ifAlias` label | ifXTable .18, RFC 2863 | ✅ **live-validated** | operator circuit ID on every interface series + MetricEvent; 21 ifs (`to-dmz-fw`, `DCI-to-spine2`) flowing to correlation as a grounding token. |
| `device_if_last_change` | ifTable .9 | correct, not lab-exercised | flap timestamp; VM-only (step-on-flap, not a CUSUM level). |
| `device_entity_info` | ENTITY-MIB entPhysical* RFC 6933 | ✅ **live-validated** | FRU serial/model/class info series (VM-only metadata); 17 FRUs, real Cisco/Arista serials. Gotcha: entPhysicalClass is INTEGER (valueInt-decode, not raw byte). |

Audit CI greened: `device_bgp_pfx_in` + `device_isis_adj_state` documented as
GNMI_OWNED. Telegraf retired (legacy compose profile; Go collector owns SNMP).

---

## E. SHIPPED 2026-09-02 — A9 trap-parser coverage audit (the tracker-184 exercise, applied to SNMP traps)

The generated, always-current answer to "what does Correlix recognize?" now lives
in **`docs/design/telemetry-coverage-matrix.md`** (symptom × source × vendor ×
fidelity, derived from `telemetry-catalog/events.yaml` by
`telemetry-catalog/coverage_matrix.py`, drift-guarded in CI). This section
records only what the AUDIT established, which the matrix cannot: the verified
trap groundings, and the rule the audit followed.

### E.1 The anti-fabrication rule (adopted)

> A trap rule may match on an **OID only when that OID resolves in the vendored
> MIB index** — `src/backend/collectors/mibs/index/oididx.json`, regenerated by
> `make mib-index` (pysmi) from real MIB modules. An OID written from memory is
> an invented wire contract that fails **silently** on real hardware, which is
> exactly the failure mode this whole catalog exists to prevent.
>
> A symptom whose MIB is **not** vendored is matched on the MIB-decoded
> `event_type` envelope (#32) instead. Adding the module to `gen_index.py`'s
> `DEFAULT_MIBS` and re-running `make mib-index` then makes it classify **with no
> rule edit**.

Enforced by `telemetry-catalog/test_trap_rules_a9.py`
(`test_every_oid_a_promoted_guard_tests_resolves_in_the_vendored_mib_index`,
plus the same gate on every varbind column OID, plus an OID↔name-arm agreement
check so the two halves of a guard cannot classify different notifications).

### E.2 VERIFIED trap groundings (index-resolved, added to the audit's §A set)

| Symptom | Notification | OID | MIB | State varbind |
|---|---|---|---|---|
| OSPF adjacency | `ospfNbrStateChange`, `ospfVirtNbrStateChange` | `1.3.6.1.2.1.14.16.2.2`, `…2.3` | OSPF-TRAP-MIB | `ospfNbrState` `1.3.6.1.2.1.14.10.1.6` (enum 1 down … 8 full) |
| OSPF peer identity | `ospfNbrIpAddr` / `ospfNbrRtrId` | `1.3.6.1.2.1.14.10.1.1` / `…1.3` | OSPF-MIB | IpAddress → renders as the **same dotted quad** the syslog grammar extracts, so trap and syslog ground on one token |
| IS-IS adjacency | `isisAdjacencyChange` | `1.3.6.1.2.1.138.0.17` | ISIS-MIB (RFC 4444) | `isisAdjState` `1.3.6.1.2.1.138.1.10.1.12` (1 down, 2 init, 3 up, 4 failed) |
| STP topology | `topologyChange`, `newRoot` | `1.3.6.1.2.1.17.0.2`, `…0.1` | BRIDGE-MIB | **none** — SMIv1 `TRAP-TYPE` with no `VARIABLES`, so no port and no direction |
| Config change | `ciscoConfigManEvent`, `ccmCLIRunningConfigChanged`, `jnxCmCfgChange`, `entConfigChange` | `1.3.6.1.4.1.9.9.43.2.0.1/.2`, `1.3.6.1.4.1.2636.4.5.0.1`, `1.3.6.1.2.1.47.2.0.1` | CISCO-CONFIG-MAN-MIB, JUNIPER-CFGMGMT-MIB, ENTITY-MIB | n/a |
| Auth failure | `authenticationFailure` | `1.3.6.1.6.3.1.1.5.5` | SNMPv2-MIB | n/a |

**Enum rendering gotcha.** `resolveVarbind` (snmptrap.go) renders a decoded enum
as `label(raw)` — `down(1)`, `full(8)` — and an agent with the MIB unloaded sends
the bare integer. Every A9 state grammar classifies **both** spellings; a rule
that read only the label would silently produce `unknown` on half the fleet.

**MIBs NOT in the vendored index today** (so their OIDs are deliberately absent
from every guard): VRRP-MIB, CISCO-HSRP-MIB, CISCO-STP-EXTENSIONS-MIB, CISCO-MAC-NOTIFICATION-MIB. (CISCO-BGP4-MIB was on
this list until 2026-11-03; it now decodes and its session transitions are typed
by `trap.bgp.cisco_bgp4`, tracker 376; LLDP-MIB, RSTP-MIB, OLD-CISCO-INTERFACES-MIB and TIMETRA-BGP-MIB reach it since 2026-11-07, tracker 377.)

### E.3 Two findings outside the parser — both CLOSED by A9b (2026-09-02)

1. **Config-change traps are invisible, not merely untyped.** `gen_index.py`'s
   `SEVERITY_HINT` seeded `ciscoConfigManEvent` at `notice`, which is *below*
   `producers.ALARM_SEVERITY_FLOOR` (4 = warning) — so a device config change
   did not even become a generic `device_alarm`.
   **CLOSED.** The config-change notifications (`ciscoConfigManEvent`,
   `ccmCLIRunningConfigChanged`, `jnxCmCfgChange`, `jnxCmRescueChange`,
   `entConfigChange`, `tmnxConfig*`) are seeded `warning`, and the symptom is
   now TYPED on both observers as `device_config_change`
   (`syslog.config.change`, `trap.config.change`) — with the five signature
   templates that consume it as an optional clause, so the kind is not inert.
   The SYSLOG row shipped `shadow: true` (counted, emitting nothing) until
   2026-12-02, because `%SYS-5-CONFIG_I` is 35 of the 100 noise slots of the
   ratified V1 workload profile; the owner then promoted it and versioned the
   profile to V2 (tracker 220, `docs/scale/CORRELIX_REFERENCE_CAPACITY_V2.md`).
   Both rows emit.
   A merge bug was fixed in the same file: the generator preserved a node's
   *existing* hint over the table, so a hint CHANGE could never propagate to an
   OID the index already held. That is why this value had stayed at `notice`.
2. **Hardware/environment traps have the same problem**: `cefc*`,
   `ciscoEnvMon*`, `entStateOperDisabled`, `aristaEntSensorAlarm`,
   `jnxFanFailure`, `jnxPowerSupplyFailure`, `tmnxEq*` all carried **no**
   severity hint and defaulted to `notice`.
   **CLOSED.** The FAULTS are seeded `warning` and their recovery twins
   (`jnxFanOK`, `cefcFRUInserted`, `entStateOperEnabled`, …) `info` — the same
   split `linkDown`/`linkUp` has always had. They stay GENERIC `device_alarm`s:
   there is still no typed environmental kind to promote them to, and a sensor
   trap says a threshold moved, not which optic or which lane
   (see § E.4 / the coverage matrix).

### E.4 Audited and deliberately NOT promoted

The full verdict table with reasons is generated into
`docs/design/telemetry-coverage-matrix.md` (§ "Audited and NOT promoted").
The two that most often get asked for:

- **MAC move** (`cmnMacChangedNotification`, `aristaBridgeExtMacMove`) — the MAC
  and VLAN live in the FDB varbind's **OID index**, not its value, and the
  receiver renders a MAC as `AA:BB:…` while the syslog lane grounds on the Cisco
  dotted form. A MAC is a *global* grounding token (tracker 168), so emitting one
  in a second notation would split one moving MAC into two correlation objects —
  strictly worse than the generic alarm, which already carries the decoded
  vlan/mac in `fields` + `message_key`.
- **`linkDown` + `ifAdminStatus`/`ifOperStatus` enrichment** — audited, deferred,
  then **SHIPPED** at `parser_rev 2026-09-06-218` (tracker 218). The deferral's
  claim was that it "re-identifies every link trap already stored"; it does not.
  A signal's identity is a uuid5 over `source`, `native_id` and the event
  millisecond, and the enrichment leaves `state` — the only attr `native_id`
  reads — decided by the trap OID alone. The two keys are `omit_empty`: they
  exist only on the events that actually carried the varbind, and no event in the
  golden corpus carries one, so the frozen parity baseline stayed green with no
  new skips. See the matrix's "…and one the audit got wrong" and
  `src/correlation/test_link_status_enrichment_218.py`.
  Tracker 378 (`parser_rev 2026-11-08-link-cause`) folds that status, plus
  Cisco's `locIfReason` (the IOS Cisco-format trap carries no ifAdminStatus),
  into one canonical `link_cause` (`admin` | `fault` | `unknown`) with the raw
  text as `link_reason` — same `omit_empty` contract, identity untouched. See
  the `trap_link_cause` fragment in `events.yaml` for the sources and
  `src/correlation/test_link_cause_378.py`.
  Tracker 387 (`parser_rev 2026-11-09-trap-packs`) adds the Cisco SD-WAN and
  BFD-STD-MIB rows. What a trap means comes from data (`collectors/mibs/packs/`), so
  a new vendor is a pack, not code. Only the CPU recovery is captured; every other
  row is `doc_claimed`. See `src/correlation/test_trap_packs_387.py`.

---

## F. SHIPPED 2026-09-02 — IGP DEPTH (frontend-wave #11: "OSPF advanced + IS-IS advanced")

Nine new canonical series. They close the four gaps `internal/igpmon` had been
probing for and honestly reporting as absent since it shipped: **LSP/LSA
database size, area membership, SPF-run counters and adjacency/interface
timers**. Before this change no collector emitted any of them on either
transport; `igpmon` answered `lsdb:false` + a note, forever.

These are **monitoring** series, not RCA evidence. None was added to
`rcaMetricFamilies` (`src/backend/collectors/metric_events.go`) or to the gnmic
shaper's allowlist, and `tests/test_gnmi_correlation_lane.py` now asserts that
they stay off the correlation bus — the bus allowlist is a volume/RCA gate and a
database size is not an incident signal.

### F.1 IS-IS over gNMI — Nokia SR Linux native — **live_validated** (2026-09-02 19:18 UTC)

| Canonical series | SR Linux path (native `srl_nokia-isis`) | Fidelity | Promotion step |
|---|---|---|---|
| `device_isis_lsp_count{device,vrf,isis_level}` | `…/isis/instance[name=*]/level[level-number=*]/statistics/total-lsps` | **live_validated** | done 2026-09-02: gnmic restarted on the deployed stack (commit `b59111a0`), series present in VictoriaMetrics |
| `device_isis_spf_runs_total{device,vrf,isis_level}` | `…/isis/instance[name=*]/level[level-number=*]/statistics/spf-runs` | **live_validated** | done 2026-09-02 (as above) |
| `device_isis_area{device,vrf,area} = 1` | `…/isis/instance[name=*]/oper-area-id` (leaf-list) | **live_validated** | done 2026-09-02 (as above) |
| `device_isis_adj_hold_seconds{device,vrf,ifName,isis_level,isis_neighbor}` | `…/isis/instance[name=*]/interface[interface-name=*]/adjacency[neighbor-system-id=*]/remaining-holdtime` | **live_validated** | done 2026-09-02 (as above) |

**Live attestation (2026-09-02 19:18 UTC, after `docker compose up -d gnmic` on the deployed stack):** `count(device_isis_lsp_count)=2`, `count(device_isis_spf_runs_total)=2`, `count(device_isis_area)=2`, `count(device_isis_adj_hold_seconds)=8` (matching `count(device_isis_adj_state)=8`) queried directly from VictoriaMetrics.

**What "lab_validated" meant before that, precisely.** Two independent checks, both
against reality rather than a datasheet:

1. **The paths were read off the device.** A gNMI `Get` of
   `/network-instance[name=default]/protocols/isis/instance[name=*]` on lab
   **spine1** (Nokia SR Linux 24.10, 2026-09-02) returned the four nodes above
   with real values (`total-lsps: 6`, `spf-runs: 10`, `oper-area-id: ["49.0001"]`,
   `remaining-holdtime: 27`). Not one path in this section was transcribed from
   documentation.
2. **The canonical output was produced by the real engine.** The new
   subscriptions were run through gnmic itself against spine1 with the full
   canonical processor chain, and the emitted series/labels were captured and
   pinned as fixtures in
   `tests/test_gnmi_correlation_lane.py::test_isis_depth_families_are_canonicalized_with_their_join_labels`,
   which replays them through the SAME gnmic binary the stack runs.

**What is NOT yet claimed.** The deployed collector has not been restarted with
the new subscriptions, so the series are not yet in VictoriaMetrics on this
host. That single step is what separates `lab_validated` from `live_validated`,
and it is why `igpmon` probes for the series rather than assuming them: the
panel lights up by itself the moment the data arrives, with no code change and
no window in which the UI shows a fabricated count.

**Two mechanisms this needed, both verified live rather than assumed:**

- `device_isis_area` is an **info series**. The area address lives in the VALUE
  (`"49.0001"`), which is not a number and cannot be a Prometheus sample, so the
  identity has to move into a label and the sample becomes the constant 1. No
  declarative gnmic processor can do a per-event value→tag move (`event-value-tag`
  keys on the timestamp and would stamp `area` onto every other series sampled in
  the same instant), so the chain runs one guarded `event-starlark` step,
  `canon-isis-area-info`. It is a no-op for every event that is not this family.
- `isis_level` had to stay **one vocabulary**. The adjacency series already
  speaks `L1`/`L2` (from `adjacency-level`), while the level-scoped statistics
  are keyed by `level-number`, a bare `1`/`2`. Renaming alone would have put two
  vocabularies under one label name and silently broken every join between an
  LSDB count and the adjacency it describes, so `canon-isis-level-tag` normalizes
  the value. Pinned by `test_isis_level_vocabulary_is_single_valued_across_families`.

**Semantics that must not be lost in translation.**
`device_isis_adj_hold_seconds` carries SR Linux's `remaining-holdtime`: a
COUNTDOWN to adjacency expiry, reset by every received IIH — **not** the
configured hold interval. Sampled, it is a sawtooth; the diagnostic content is
the floor (a value trending to zero, or a series that stops updating, means
hellos stopped arriving). The `_seconds` name is kept because the unit is
seconds, and every consumer is told the countdown semantics: `igpmon`'s timers
block note, the API type doc, and the UI's own caveat line under the table.

### F.2 OSPF over SNMP — OSPF-MIB — **doc_claimed**

| Canonical series | OSPF-MIB object | OID | Fidelity | Promotion step |
|---|---|---|---|---|
| `device_ospf_lsdb_count{device,area}` | `ospfAreaLsaCount` | `1.3.6.1.2.1.14.2.1.7` | **doc_claimed** | poll an OSPF-speaking SNMP device that answers `ospfAreaTable`, capture the walk, confirm the canonical series |
| `device_ospf_area{device,area}` | `ospfAreaStatus` | `1.3.6.1.2.1.14.2.1.10` | **doc_claimed** | as above |
| `device_ospf_spf_runs_total{device,area}` | `ospfSpfRuns` | `1.3.6.1.2.1.14.2.1.4` | **doc_claimed** | as above |
| `device_ospf_if_hello_seconds{device,index}` | `ospfIfHelloInterval` | `1.3.6.1.2.1.14.7.1.9` | **doc_claimed** | poll a device that answers `ospfIfTable` |
| `device_ospf_if_dead_seconds{device,index}` | `ospfIfRtrDeadInterval` | `1.3.6.1.2.1.14.7.1.10` | **doc_claimed** | as above |
| `device_ospf_admin_state{device}` (tracker 415) | `ospfAdminStat` (scalar, enabled(1)/disabled(2)) | `1.3.6.1.2.1.14.1.2` | **doc_claimed** | GET it on an OSPF-speaking SNMP device and on one with OSPF unconfigured; record whether the second answers disabled(2) or noSuchObject (the absent rule needs the former) |
| `device_ospfv3_admin_state{device}` (tracker 415) | `ospfv3AdminStatus` (OSPFV3-MIB, enabled(1)/disabled(2)) | `1.3.6.1.2.1.191.1.1.2` | **doc_claimed** | as above, on an OSPFv3 speaker |
| `device_isis_admin_state{device}` (tracker 415) | `isisSysAdminState` (ISIS-MIB, on(1)/off(2)) | `1.3.6.1.2.1.138.1.1.1.8` | **doc_claimed** | as above, on an IS-IS speaker that implements RFC 4444 (many expose a vendor IS-IS MIB instead → unknown) |
| `device_bgp_local_as{device}` (tracker 415) | `bgpLocalAs` (BGP4-MIB) | `1.3.6.1.2.1.15.2` | **doc_claimed** | GET on a BGP speaker (expect its AS) and a non-speaker; non-zero = a BGP process (seen only — 0 = no BGP is vendor convention, never an absence) |

**Why doc_claimed and not lower.** Every OID was **resolved through the vendored
MIB index** (`src/backend/collectors/mibs/index/oididx.json`, which carries
OSPF-MIB), per the § E.1 anti-fabrication rule — none is transcribed from a
vendor page. What is missing is the other half: **this deployment has no
OSPF-speaking SNMP device**, so not one of these nine has ever returned a row.
They are correct-by-index and unproven-by-device, which is exactly what
`doc_claimed` means.

**Three modelling decisions, stated so they are not silently "fixed" later.**

- **LSDB size is `ospfAreaLsaCount`, not a row count of `ospfLsdbTable`.** The
  SNMP collector walks a COLUMN and labels each row by its index; it has no
  aggregate-and-count mode, and counting the LSDB by walking it would pull one
  varbind per LSA on every poll. `ospfAreaLsaCount` is the MIB's own answer to
  the same question, one row per area. **It counts the LSAs IN each area:
  AS-external LSAs (`ospfExternLsaCount`, a scalar) are area-less and are NOT
  included.** The series is labelled `{area}` so the number is never read as a
  router-wide total.
- **SPF runs are per AREA.** OSPF-MIB has no router-wide `ospfSpfRuns` object —
  the counter lives in `ospfAreaTable`. Summing across areas is the consumer's
  decision, not the collector's, so `igpmon` reports both the total and the
  per-area split and names the scope label it used.
- **There is no per-NEIGHBOUR OSPF timer, and there cannot be.**
  `ospfNbrTable` (`1.3.6.1.2.1.14.10.1.x`) is
  addr/index/rtrId/options/priority/state/events/retransQLen/nbmaStatus/
  permanence/helloSuppressed plus the three restart-helper columns — that is the
  whole table. Hello and dead intervals exist only in `ospfIfTable` and are
  therefore per INTERFACE. The API says which shape it returned rather than
  letting a reader assume, and `TestNoPerNeighbourOSPFTimerIsClaimed` fails if
  anyone later invents a neighbour-scoped timer OID under `ospfNbrTable`.

### F.3 Where the definitions live, and what is still open

The runtime definitions are in **`deployment/docker/gnmic/gnmic.yaml`** (+ its
correlation twin) for the gNMI lane and in `src/backend/collectors/profiles.go`
for the SNMP lane. Since audit D3 (2026-12-05) that is the ONLY SNMP source:
`src/config/snmp_profiles.json` (mounted at `/config`, and staged into the Helm
chart) is an EMPTY operator overlay that merges over the built-ins row by row
(`mergeProfiles`), and `TestShippedProfileFileIsAnEmptyOverlay` plus
`tests/test_gnmi_ownership_contract.py` fail if a product row lands there
instead. Before D3 a JSON profile REPLACED the built-in of the same name, and
the shipped JSON's stale copies dropped FCS, ifLastChange and PoE on every
install.

**Open: the code-owned catalog is not yet updated.** `telemetry-catalog/`
(`identity.yaml`, `normalization.yaml`, `collection.yaml`, `normalize.py`) is the
parallel, code-owned expression of these same rules, and it does not yet carry
these nine families. Registering them there needs three things that are a
separate change:

1. an `area` identity entity (`identity.yaml` has no such canonical key today,
   and `catalog.py` rejects a family label that is neither an identity key nor
   structural);
2. a `level_level-number` alias on the `isis_level` entity;
3. two capabilities `normalize.py` does not have — the value→label promotion that
   makes `device_isis_area` an info series, and the level-number → `L1`/`L2`
   value normalization. Without them the replay engine and the gnmic runtime
   would disagree about a label VALUE, which is precisely the drift the catalog
   exists to catch, so adding the rows before the engine can express them would
   be worse than leaving them out.

`docs/design/telemetry-coverage-matrix.md` is GENERATED from that catalog by
`coverage_matrix.py` and is drift-guarded in CI — it was deliberately NOT
hand-edited here. It covers event symptoms and the RCA metric-episode lane, and
since none of these nine series is an RCA family, the matrix is unchanged by
this work (verified with `coverage_matrix.py --check`).
