// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
)

// profiles.go — vendor SNMP metric profiles, the multivendor lever (the same
// idea as leading NMS platforms "profiles"). A profile is a set of OID→metric definitions
// selected by the device's sysObjectID enterprise number. The generic profile
// (Enterprise 0) applies to every device using standard MIBs; vendor profiles
// layer vendor-specific health OIDs on top. Built-ins ship in code and are the
// whole product catalog; an operator can extend or override them with a JSON
// overlay (SNMP_PROFILES_FILE, merged row by row — see mergeProfiles) — no
// recompile, no MIB compiler, exactly the curated OID-catalog approach we
// settled on.

// SNMPMetric is one pollable object. For a scalar the instance ".0" is appended
// at poll time; for a table the column is walked and each row labelled by index.
type SNMPMetric struct {
	Name  string
	OID   []int
	Table bool
	// Owner is the transport that OWNS this canonical metric when the device has
	// it — "gnmi" / "netconf" / "" (=SNMP, the default/universal floor). The SNMP
	// collector withholds an owned metric on a device that actually has that
	// transport (so it never double-emits a richer source's series), but still
	// polls it on devices that DON'T (the agentless fallback). The other transport's
	// canonical lane mirrors the gate (see gnmic ownership-gate). Single-contract:
	// exactly one transport per (device, family).
	//
	// THE MIRROR IS A HARD CONTRACT, not a convention. A family is either
	// SNMP-owned (no Owner here AND listed in the gnmic ownership-gate's delete
	// list) or gNMI-owned (Owner "gnmi" in EVERY profile that defines it AND
	// absent from that delete list). Both-yield leaves a gNMI-only device with
	// nothing — that was tracker 230, where an SR Linux spine that answers no
	// SNMP at all got interfaces, CPU and temperature from neither transport
	// because gnmic deleted them unconditionally while SNMP yielded them on
	// gNMI-capable devices. Both-emit produces the same series twice.
	// tests/test_gnmi_ownership_contract.py fails the build on either state.
	//
	// What Owner "gnmi" asserts, and therefore what the operator asserts by
	// labelling a device `gnmi: "true"`: this device's gnmic subscriptions cover
	// this family, because the SNMP poller stops emitting it there. Ownership is
	// per (device, FAMILY) — the interface families gNMI does NOT map
	// (device_if_speed, device_if_last_change, device_if_fcs_errors) carry no
	// Owner and keep being polled over SNMP on the very same device.
	Owner string
	// IndexLabel renames a table row's index label so an SNMP-owned series matches
	// the canonical contract the richer transport uses (e.g. bgpPeerTable index →
	// "peer", ospfNbrTable → "neighbor"). Empty → "index".
	IndexLabel string
	// Scale multiplies the polled integer into the unit the metric NAME states
	// (Prometheus base units: a "_bytes" series carries bytes). 0 or 1 = the value
	// as the device reports it. Tracker 534: jnxOperatingMemory is MEGABYTES, so
	// device_dram_bytes polls it with Scale 1<<20 rather than lie in its name.
	Scale int64
}

// scaled applies Scale to a polled value. ok=false when the product would
// overflow int64 — the caller then drops and logs the sample, never emitting a
// wrapped or clamped number.
func (m SNMPMetric) scaled(v int64) (int64, bool) {
	if m.Scale <= 1 {
		return v, true
	}
	if v > math.MaxInt64/m.Scale || v < math.MinInt64/m.Scale {
		return 0, false
	}
	return v * m.Scale, true
}

// ownedElsewhere reports whether the SNMP collector should YIELD this metric to
// another transport on `tg` (single-contract ownership). True only when the metric
// declares a non-SNMP Owner AND the device actually has that transport — so a
// gNMI-owned family is withheld on a gNMI device but still emitted on an agentless
// one. Default-closed: no owner / SNMP owner / device lacks the transport ⇒ false.
func (m SNMPMetric) ownedElsewhere(tg Target) bool {
	return m.Owner != "" && !strings.EqualFold(m.Owner, "snmp") && tg.hasTransport(m.Owner)
}

// indexLabel is the table row's index label, defaulting to "index".
func (m SNMPMetric) indexLabel() string {
	if m.IndexLabel == "" {
		return "index"
	}
	return m.IndexLabel
}

// SNMPProfile is a named OID set matched by sysObjectID enterprise number.
type SNMPProfile struct {
	Name       string
	Enterprise int // 0 = generic (matches every device)
	Metrics    []SNMPMetric
}

// builtinProfiles is the shipped catalog. OIDs are numeric (no MIB files
// needed) and follow published standard/vendor MIBs; verify against a given
// platform and extend via the JSON override when needed.
func builtinProfiles() []SNMPProfile {
	return []SNMPProfile{
		{
			Name:       "generic",
			Enterprise: 0,
			Metrics: []SNMPMetric{
				{Name: "device_sysuptime", OID: []int{1, 3, 6, 1, 2, 1, 1, 3}}, // sysUpTime
				// ifAdminStatus BEFORE ifOperStatus, on purpose (tracker 388): the
				// metric events of one poll reach the bus in walk order, and the
				// correlation engine stamps a port's oper-down episode
				// link_cause=admin only when that port's admin status of the same
				// poll is already known (src/correlation/if_admin_cause.py).
				{Name: "device_if_admin_status", OID: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 7}, Table: true, Owner: "gnmi"}, // ifAdminStatus
				{Name: "device_if_oper_status", OID: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 8}, Table: true, Owner: "gnmi"},  // ifOperStatus
				// ifLastChange (sysUpTime when the interface entered its current
				// state) — the interface flap timestamp. A change in this value IS a
				// flap; correlation can pin "this port flapped at T" against other
				// signals. VM-only (its step-on-flap shape is not a CUSUM level).
				{Name: "device_if_last_change", OID: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 9}, Table: true},
				{Name: "device_if_in_octets", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6}, Table: true, Owner: "gnmi"}, // ifHCInOctets
				{Name: "device_if_out_octets", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10}, Table: true, Owner: "gnmi"},
				// ifHighSpeed (Mbps) — denominator for the utilization panels;
				// without it inbound/outbound utilization % is empty.
				{Name: "device_if_speed", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15}, Table: true},
				// ifMtu — the MTU-mismatch panel. No gNMI mapping, so no Owner.
				{Name: "device_if_mtu", OID: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 4}, Table: true},
				// Error/discard counters — the "interfaces with most errors" and
				// the four error/discard graphs read these.
				{Name: "device_if_in_errors", OID: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 14}, Table: true, Owner: "gnmi"},    // ifInErrors
				{Name: "device_if_out_errors", OID: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 20}, Table: true, Owner: "gnmi"},   // ifOutErrors
				{Name: "device_if_in_discards", OID: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 13}, Table: true, Owner: "gnmi"},  // ifInDiscards
				{Name: "device_if_out_discards", OID: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 19}, Table: true, Owner: "gnmi"}, // ifOutDiscards
				// EtherLike-MIB dot3StatsFCSErrors (RFC 3635, dot3StatsTable indexed
				// by ifIndex). The L1 fault discriminator: FCS errors point at a
				// physical-layer fault (bad cable/SFP/CRC) distinct from L2/L3 drops,
				// so correlation can separate a dirty link from a congestion drop.
				{Name: "device_if_fcs_errors", OID: []int{1, 3, 6, 1, 2, 1, 10, 7, 2, 1, 3}, Table: true},
				// HC packet-mix counters (ifXTable) — the unicast/multicast/broadcast panels.
				{Name: "device_if_in_ucast_pkts", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 7}, Table: true, Owner: "gnmi"},
				{Name: "device_if_in_mcast_pkts", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 8}, Table: true, Owner: "gnmi"},
				{Name: "device_if_in_bcast_pkts", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 9}, Table: true, Owner: "gnmi"},
				{Name: "device_if_out_ucast_pkts", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 11}, Table: true, Owner: "gnmi"},
				{Name: "device_if_out_mcast_pkts", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 12}, Table: true, Owner: "gnmi"},
				{Name: "device_if_out_bcast_pkts", OID: []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 13}, Table: true, Owner: "gnmi"},
				{Name: "device_cpu_percent", OID: []int{1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2}, Table: true, Owner: "gnmi"}, // hrProcessorLoad (HOST-RESOURCES-MIB)
				// HOST-RESOURCES memory and storage (hrMemorySize scalar, hrStorageTable
				// size/used in allocation units) — the storage panels and the Arista /
				// Linux RAM view. VM-only (not on the RCA allowlist).
				{Name: "device_mem_total_kb", OID: []int{1, 3, 6, 1, 2, 1, 25, 2, 2}},                    // hrMemorySize
				{Name: "device_storage_size", OID: []int{1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5}, Table: true}, // hrStorageSize
				{Name: "device_storage_used", OID: []int{1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6}, Table: true}, // hrStorageUsed
				{Name: "device_sensor_value", OID: []int{1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 4}, Table: true}, // entPhySensorValue (ENTITY-SENSOR-MIB)
				// BGP4-MIB bgpPeerTable (index = bgpPeerRemoteAddr) — gNMI-OWNED where a
				// device has gNMI (OpenConfig carries richer BGP: per-AFI prefixes, vrf),
				// SNMP is the agentless fallback. IndexLabel "peer" matches gNMI's contract.
				//
				// bgpPeerAdminStatus — stop(1) / start(2) — BEFORE bgpPeerState, on purpose
				// (the tracker-388 order, as ifAdminStatus before ifOperStatus): a
				// poll's events reach the bus in walk order, so the admin status of a
				// peer is known before its state of the same poll. It is what lets the
				// engine tell an operator-stopped peer from a broken one (significance
				// PR 5c-go, owner D8 2026-12-06). gNMI-owned like the state it
				// qualifies: gnmic maps OpenConfig neighbor state/enabled and SR Linux
				// neighbor admin-state onto the same 1/2 (canon-bgp-admin-state).
				// Collected and on the bus, NOT scored (engine producers.UNSCORED_METRICS).
				{Name: "device_bgp_peer_admin_status", OID: []int{1, 3, 6, 1, 2, 1, 15, 3, 1, 3}, Table: true, Owner: "gnmi", IndexLabel: "peer"}, // bgpPeerAdminStatus
				{Name: "device_bgp_peer_state", OID: []int{1, 3, 6, 1, 2, 1, 15, 3, 1, 2}, Table: true, Owner: "gnmi", IndexLabel: "peer"},        // bgpPeerState
				{Name: "device_bgp_fsm_transitions", OID: []int{1, 3, 6, 1, 2, 1, 15, 3, 1, 15}, Table: true, Owner: "gnmi", IndexLabel: "peer"},  // bgpPeerFsmEstablishedTransitions
				// bgpPeerInUpdates has NO gNMI counterpart: neither vendor's subscription
				// carries an UPDATE-message counter and canon-names maps nothing to it,
				// so an Owner here would withhold it on every gNMI-capable device and
				// hand it to nobody. SNMP-owned until a gNMI source exists (found by
				// tests/test_gnmi_ownership_contract.py while fixing tracker 230).
				{Name: "device_bgp_in_updates", OID: []int{1, 3, 6, 1, 2, 1, 15, 3, 1, 10}, Table: true, IndexLabel: "peer"}, // bgpPeerInUpdates
				// bgpPeerRemoteAs — the device detail shows each peer's AS (owner report
				// 2026-10-10: the AS column was always blank over SNMP). SNMP-owned: no
				// gNMI series of this name exists, so an Owner would hand it to nobody.
				{Name: "device_bgp_peer_remote_as", OID: []int{1, 3, 6, 1, 2, 1, 15, 3, 1, 9}, Table: true, IndexLabel: "peer"}, // bgpPeerRemoteAs
				// OSPF-MIB neighbor/interface state — SNMP-owned (gNMI carries IS-IS here,
				// not OSPF). IndexLabel "neighbor" is the canonical adjacency identity.
				{Name: "device_ospf_nbr_state", OID: []int{1, 3, 6, 1, 2, 1, 14, 10, 1, 6}, Table: true, IndexLabel: "neighbor"}, // ospfNbrState
				{Name: "device_ospf_if_state", OID: []int{1, 3, 6, 1, 2, 1, 14, 7, 1, 12}, Table: true},                          // ospfIfState
				// OSPF DEPTH (frontend-wave #11 "OSPF advanced"). Every OID below is
				// resolved against the vendored OSPF-MIB through mibs/index/oididx.json —
				// none is transcribed from a datasheet. NOT lab-attested: this deployment
				// has no OSPF-speaking SNMP device, so these rows are doc_claimed in the
				// ledger and a walk on a device without OSPF simply returns nothing.
				//
				// LSDB size is ospfAreaLsaCount, NOT a row count of ospfLsdbTable. The
				// collector walks a COLUMN and labels each row by its index; it has no
				// aggregate-and-count mode, and counting the LSDB by walking it means
				// pulling one varbind per LSA on every poll. ospfAreaLsaCount is the
				// MIB's own answer to the same question, per area, in one row. It counts
				// the LSAs IN each area: AS-external LSAs (ospfExternLsaCount, a scalar)
				// are area-less and therefore NOT included — the ledger says so, and the
				// series is labelled {area} so the number is never read as a fleet total.
				{Name: "device_ospf_lsdb_count", OID: []int{1, 3, 6, 1, 2, 1, 14, 2, 1, 7}, Table: true, IndexLabel: "area"}, // ospfAreaLsaCount
				// Area membership as the standard info series: one row per area the
				// router participates in, the identity in the `area` label. The VALUE is
				// ospfAreaStatus (RowStatus, active(1) on a read-only implementation) —
				// consumers read the LABEL, never the value.
				{Name: "device_ospf_area", OID: []int{1, 3, 6, 1, 2, 1, 14, 2, 1, 10}, Table: true, IndexLabel: "area"}, // ospfAreaStatus
				// SPF runs are PER AREA in OSPF-MIB (ospfAreaTable), not per router —
				// there is no global ospfSpfRuns object. Summing across areas is the
				// consumer's decision, not the collector's.
				{Name: "device_ospf_spf_runs_total", OID: []int{1, 3, 6, 1, 2, 1, 14, 2, 1, 4}, Table: true, IndexLabel: "area"}, // ospfSpfRuns
				// Hello / dead timers are PER INTERFACE (ospfIfTable). OSPF-MIB
				// ospfNbrTable has NO hello or dead column — 14.10.1.1..14 is
				// addr/index/rtrid/options/priority/state/events/retransQ/nbmaStatus/
				// permanence/helloSuppressed/restart-helper{,Age,ExitReason} — so a
				// per-NEIGHBOUR timer cannot be collected over SNMP at all. These rows
				// keep ospfIfTable's own index (ospfIfIpAddress.ospfAddressLessIf) so they
				// join device_ospf_if_state, which is labelled the same way.
				{Name: "device_ospf_if_hello_seconds", OID: []int{1, 3, 6, 1, 2, 1, 14, 7, 1, 9}, Table: true}, // ospfIfHelloInterval
				{Name: "device_ospf_if_dead_seconds", OID: []int{1, 3, 6, 1, 2, 1, 14, 7, 1, 10}, Table: true}, // ospfIfRtrDeadInterval
				// PROTOCOL ADMIN STATE (tracker 415, Iris device facts). One scalar
				// GET each. Only a GET that ANSWERS proves the MIB is instantiated —
				// a walk of an unimplemented MIB and an empty table both return
				// nothing — so these are what lets "this protocol is off here" be
				// ESTABLISHED instead of guessed. A device that answers
				// noSuchObject emits no series (snmpGet errors → skipped), which
				// reads as unknown. OIDs index-resolved (mibs/index/oididx.json).
				// doc_claimed: no OSPF/IS-IS SNMP speaker on this deployment.
				{Name: "device_ospf_admin_state", OID: []int{1, 3, 6, 1, 2, 1, 14, 1, 2}},        // ospfAdminStat: enabled(1) disabled(2)
				{Name: "device_ospfv3_admin_state", OID: []int{1, 3, 6, 1, 2, 1, 191, 1, 1, 2}},  // ospfv3AdminStatus: enabled(1) disabled(2)
				{Name: "device_isis_admin_state", OID: []int{1, 3, 6, 1, 2, 1, 138, 1, 1, 1, 8}}, // isisSysAdminState: on(1) off(2)
				{Name: "device_bgp_local_as", OID: []int{1, 3, 6, 1, 2, 1, 15, 2}},               // bgpLocalAs (seen only: 0 = "no BGP" is vendor convention)
				// POWER-ETHERNET-MIB (RFC 3621) — PoE port status on the SWITCH side,
				// the port-intelligence lane for powered endpoints (APs, phones,
				// cameras): deliveringPower vs fault/otherFault localizes an AP outage
				// to its feed port. Rows exist only on PSE-capable switches; a walk on
				// anything else returns nothing (a cheap no-op). Index is
				// pethPsePortGroupIndex.pethPsePortIndex (group.port).
				{Name: "device_poe_port_detection_status", OID: []int{1, 3, 6, 1, 2, 1, 105, 1, 1, 1, 6}, Table: true},    // pethPsePortDetectionStatus
				{Name: "device_poe_port_power_class", OID: []int{1, 3, 6, 1, 2, 1, 105, 1, 1, 1, 10}, Table: true},        // pethPsePortPowerClassifications
				{Name: "device_poe_pse_consumption_watts", OID: []int{1, 3, 6, 1, 2, 1, 105, 1, 3, 1, 1, 4}, Table: true}, // pethMainPseConsumptionPower (per PSE group)
			},
		},
		{
			Name:       "cisco",
			Enterprise: 9,
			Metrics: []SNMPMetric{
				{Name: "device_cpu_percent", OID: []int{1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1, 8}, Table: true, Owner: "gnmi"}, // cpmCPUTotal5minRev
				{Name: "device_mem_used_bytes", OID: []int{1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 5}, Table: true},                 // ciscoMemoryPoolUsed
				{Name: "device_mem_free_bytes", OID: []int{1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 6}, Table: true},                 // ciscoMemoryPoolFree
				{Name: "device_temp_celsius", OID: []int{1, 3, 6, 1, 4, 1, 9, 9, 13, 1, 3, 1, 3}, Table: true, Owner: "gnmi"},    // ciscoEnvMonTemperatureValue
				{Name: "device_cpu_1min_percent", OID: []int{1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1, 7}, Table: true},           // cpmCPUTotal1minRev
				{Name: "device_temp_state", OID: []int{1, 3, 6, 1, 4, 1, 9, 9, 13, 1, 3, 1, 6}, Table: true},                     // ciscoEnvMonTemperatureState
				{Name: "device_fan_state", OID: []int{1, 3, 6, 1, 4, 1, 9, 9, 13, 1, 4, 1, 3}, Table: true},                      // ciscoEnvMonFanState
				{Name: "device_psu_state", OID: []int{1, 3, 6, 1, 4, 1, 9, 9, 13, 1, 5, 1, 3}, Table: true},                      // ciscoEnvMonSupplyState
			},
		},
		{
			Name:       "juniper",
			Enterprise: 2636,
			Metrics: []SNMPMetric{
				{Name: "device_cpu_percent", OID: []int{1, 3, 6, 1, 4, 1, 2636, 3, 1, 13, 1, 8}, Table: true, Owner: "gnmi"},  // jnxOperatingCPU
				{Name: "device_temp_celsius", OID: []int{1, 3, 6, 1, 4, 1, 2636, 3, 1, 13, 1, 7}, Table: true, Owner: "gnmi"}, // jnxOperatingTemp
				{Name: "device_mem_percent", OID: []int{1, 3, 6, 1, 4, 1, 2636, 3, 1, 13, 1, 11}, Table: true, Owner: "gnmi"}, // jnxOperatingBuffer
				// Carried over from the retired shipped JSON under its running series
				// name. The column is jnxOperatingMemory, which JUNIPER-MIB defines in
				// MEGABYTES (mibs/index/oididx.json); Scale converts it to the bytes
				// the name states (tracker 534, Prometheus base units).
				{Name: "device_dram_bytes", OID: []int{1, 3, 6, 1, 4, 1, 2636, 3, 1, 13, 1, 15}, Table: true, Scale: 1 << 20}, // jnxOperatingMemory (MB → bytes)
			},
		},
		// F5 BIG-IP (F5-BIGIP-SYSTEM/LOCAL-MIB). Load-balancer health — the
		// pool/VIP/member availability that directly feeds the lb-target-health
		// signatures (#94), plus connection + resource load. OIDs transcribed from
		// the published MIBs; verify against a live BIG-IP before production trust
		// (no F5 in the lab — known-gap policy). Scalars unless Table:true.
		{
			Name:       "f5",
			Enterprise: 3375,
			Metrics: []SNMPMetric{
				{Name: "device_lb_client_conns", OID: []int{1, 3, 6, 1, 4, 1, 3375, 2, 1, 1, 2, 1, 8}},                                                 // sysStatClientCurConns (scalar)
				{Name: "device_lb_mem_used_bytes", OID: []int{1, 3, 6, 1, 4, 1, 3375, 2, 1, 1, 2, 1, 45}},                                              // sysStatMemoryUsed (scalar)
				{Name: "device_lb_pool_member_avail", OID: []int{1, 3, 6, 1, 4, 1, 3375, 2, 2, 5, 5, 2, 1, 5}, Table: true, IndexLabel: "pool_member"}, // ltmPoolMbrStatusAvailState
				{Name: "device_lb_pool_cur_conns", OID: []int{1, 3, 6, 1, 4, 1, 3375, 2, 2, 5, 2, 3, 1, 8}, Table: true, IndexLabel: "pool"},           // ltmPoolStatServerCurConns
				{Name: "device_lb_vs_avail", OID: []int{1, 3, 6, 1, 4, 1, 3375, 2, 2, 10, 13, 2, 1, 2}, Table: true, IndexLabel: "virtual_server"},     // ltmVsStatusAvailState
				// Trunk (LAG) membership — the Port-Intelligence lane (#94): a trunk
				// whose working-member count drops below its configured count is a
				// degraded port bundle even while the trunk stays "up". sysTrunkTable
				// (F5-BIGIP-SYSTEM-MIB, sysTrunks .12.1.2, indexed by trunk name).
				// Member-count column indices transcribed from the published MIB —
				// verify against a live BIG-IP MIB dump before production trust.
				{Name: "device_lb_trunk_status", OID: []int{1, 3, 6, 1, 4, 1, 3375, 2, 1, 2, 12, 1, 2, 1, 2}, Table: true, IndexLabel: "trunk"},          // sysTrunkStatus
				{Name: "device_lb_trunk_cfg_members", OID: []int{1, 3, 6, 1, 4, 1, 3375, 2, 1, 2, 12, 1, 2, 1, 4}, Table: true, IndexLabel: "trunk"},     // sysTrunkCfgMbrCount
				{Name: "device_lb_trunk_working_members", OID: []int{1, 3, 6, 1, 4, 1, 3375, 2, 1, 2, 12, 1, 2, 1, 5}, Table: true, IndexLabel: "trunk"}, // sysTrunkWorkingMbrCount
			},
		},
		// Palo Alto (PAN-COMMON-MIB). NGFW health — the session table + dataplane
		// utilization + HA state that make a firewall's own health observable
		// (complements the FortiGate onboarding + firewall signatures). CPU rides
		// the generic HOST-RESOURCES floor. Verify against a live PAN-OS device.
		{
			Name:       "paloalto",
			Enterprise: 25461,
			Metrics: []SNMPMetric{
				{Name: "device_fw_gp_tunnels", OID: []int{1, 3, 6, 1, 4, 1, 25461, 2, 1, 2, 5, 1, 3}}, // panGPGWUtilizationActiveTunnels (scalar)
				// Session + HA scalars under the vendor-neutral names FortiGate shares
				// and src/config/rules.yaml alerts on (device_session_count). Tracker
				// 534 retired the duplicate device_fw_session_active / _util_pct / _max
				// and device_fw_ha_state rows: they polled these SAME OIDs a second time
				// under names nothing read (TestNoProfilePollsOneOIDUnderTwoNames).
				{Name: "device_session_count", OID: []int{1, 3, 6, 1, 4, 1, 25461, 2, 1, 2, 3, 3}},        // panSessionActive (scalar)
				{Name: "device_session_max", OID: []int{1, 3, 6, 1, 4, 1, 25461, 2, 1, 2, 3, 2}},          // panSessionMax (scalar)
				{Name: "device_session_util_percent", OID: []int{1, 3, 6, 1, 4, 1, 25461, 2, 1, 2, 3, 1}}, // panSessionUtilization (scalar %)
				{Name: "device_ha_state", OID: []int{1, 3, 6, 1, 4, 1, 25461, 2, 1, 2, 1, 11}},            // panSysHAState (scalar enum)
			},
		},
		// FortiGate (FORTINET-FORTIGATE-MIB fgSystemInfo scalars). VERIFIED against
		// FortiOS 6.2.2 (sysObjectID 12356.101.1.60): .3 CPU %, .4 memory %, .5
		// memory KB, .6/.7 disk MB used/total (MB, not %), .8 sessions. The
		// fgHwSensors temperature table is absent on VMs, so no temperature row.
		// These are the rows every install has actually run (from the retired
		// shipped JSON, which replaced the old doc-claimed device_fw_* rows) and the
		// names src/config/rules.yaml alerts on (device_disk_*, device_session_count).
		{
			Name:       "fortinet",
			Enterprise: 12356,
			Metrics: []SNMPMetric{
				{Name: "device_cpu_percent", OID: []int{1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, 3}, Owner: "gnmi"}, // fgSysCpuUsage (scalar %)
				{Name: "device_mem_percent", OID: []int{1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, 4}, Owner: "gnmi"}, // fgSysMemUsage (scalar %)
				{Name: "device_mem_total_kb", OID: []int{1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, 5}},               // fgSysMemCapacity (scalar KB)
				{Name: "device_disk_used_mb", OID: []int{1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, 6}},               // fgSysDiskUsage (scalar MB)
				{Name: "device_disk_capacity_mb", OID: []int{1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, 7}},           // fgSysDiskCapacity (scalar MB)
				{Name: "device_session_count", OID: []int{1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, 8}},              // fgSysSesCount (scalar)
			},
		},
		// Check Point (CHECKPOINT-MIB). Gateway health — connections + CPU + memory.
		// Verify against a live Gaia gateway.
		{
			Name:       "checkpoint",
			Enterprise: 2620,
			Metrics: []SNMPMetric{
				{Name: "device_fw_conns", OID: []int{1, 3, 6, 1, 4, 1, 2620, 1, 1, 25, 3}},              // fwNumConn (scalar)
				{Name: "device_fw_cpu_pct", OID: []int{1, 3, 6, 1, 4, 1, 2620, 1, 6, 7, 2, 7}},          // procUsage (scalar %)
				{Name: "device_fw_mem_active_bytes", OID: []int{1, 3, 6, 1, 4, 1, 2620, 1, 6, 7, 4, 6}}, // memActiveReal64 (scalar)
			},
		},
		// MikroTik RouterOS (MIKROTIK-MIB, mtxrHealth). RouterOS exposes CPU/mem via
		// the generic HOST-RESOURCES floor; the vendor niche is hardware health —
		// temperature + voltage. Verify against a live RouterOS device.
		{
			Name:       "mikrotik",
			Enterprise: 14988,
			Metrics: []SNMPMetric{
				{Name: "device_temp_celsius", OID: []int{1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 10}, Owner: "gnmi"}, // mtxrHlTemperature (scalar, deci-C on some models)
				{Name: "device_cpu_temp_celsius", OID: []int{1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 11}},            // mtxrHlProcessorTemperature (scalar)
				{Name: "device_voltage_dv", OID: []int{1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 8}},                   // mtxrHlVoltage (scalar, deci-V)
			},
		},
		// Sophos SFOS / XG firewall. SFOS SNMP is sparse — most health rides the
		// generic IF-MIB/HOST-RESOURCES floor; the identifiable vendor scalars are
		// service/HA-oriented. Registered so Sophos devices are LABELLED (not
		// "unknown") and pick up the floor; extend with SFOS OIDs once verified on
		// a live device (their MIB coverage varies by SFOS version).
		{
			Name:       "sophos",
			Enterprise: 21067,
			Metrics:    []SNMPMetric{
				// SFOS exposes little beyond standard MIBs; the generic profile
				// (also selected) supplies interfaces/CPU/inventory. Left minimal on
				// purpose rather than guessing OIDs that may not exist.
			},
		},
		// Ubiquiti (EdgeRouter/EdgeSwitch/UniFi). EdgeOS is Vyatta-derived and
		// speaks mostly standard MIBs; UniFi health lives in the controller, not
		// device SNMP. Registered for LABELLING + the generic floor; a rich profile
		// would target the controller API, not device OIDs (a separate connector).
		{
			Name:       "ubiquiti",
			Enterprise: 41112,
			Metrics:    []SNMPMetric{},
		},
		// Aruba Networks (wireless: IAP/campus APs + mobility controllers, ent
		// 14823). Registered for LABELLING + the generic IF-MIB/HOST-RESOURCES
		// floor (port intelligence #94: an AP's wired uplink port renders like
		// any other port). Wireless-side metrics (clients, RF/radio health,
		// roaming) are a SEPARATE metric family under owner design — do not add
		// them here.
		{
			Name:       "aruba",
			Enterprise: 14823,
			Metrics:    []SNMPMetric{},
		},
		// Ruckus Wireless (APs + ZoneDirector/SmartZone, ent 25053). Registered
		// for LABELLING + the generic floor, same rationale as Aruba: port-level
		// visibility now, wireless metric family deferred to the owner's design.
		{
			Name:       "ruckus",
			Enterprise: 25053,
			Metrics:    []SNMPMetric{},
		},
		// Huawei VRP (HUAWEI-ENTITY-EXTENT-MIB, hwEntityStateTable). Per-entity
		// CPU / memory / temperature indexed by entPhysicalIndex. Verify against a
		// live VRP device (CE/NE/AR lines vary).
		{
			Name:       "huawei",
			Enterprise: 2011,
			Metrics: []SNMPMetric{
				{Name: "device_cpu_percent", OID: []int{1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 5}, Table: true, Owner: "gnmi"},   // hwEntityCpuUsage
				{Name: "device_mem_percent", OID: []int{1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 7}, Table: true, Owner: "gnmi"},   // hwEntityMemUsage
				{Name: "device_temp_celsius", OID: []int{1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 11}, Table: true, Owner: "gnmi"}, // hwEntityTemperature
			},
		},
		// Extreme EXOS (EXTREME-SYSTEM-MIB). CPU / free memory / temperature.
		// Verify against a live EXOS switch.
		{
			Name:       "extreme",
			Enterprise: 1916,
			Metrics: []SNMPMetric{
				{Name: "device_cpu_percent", OID: []int{1, 3, 6, 1, 4, 1, 1916, 1, 32, 1, 4, 1, 4}, Table: true, Owner: "gnmi"}, // extremeCpuMonitorTotalUtilization
				{Name: "device_mem_free_kb", OID: []int{1, 3, 6, 1, 4, 1, 1916, 1, 32, 2, 2, 1, 3}, Table: true},                // extremeMemoryMonitorSystemFree
				{Name: "device_temp_celsius", OID: []int{1, 3, 6, 1, 4, 1, 1916, 1, 1, 1, 8}, Owner: "gnmi"},                    // extremeCurrentTemperature (scalar)
			},
		},
		// Arista EOS — standard-MIB native: CPU/memory via HOST-RESOURCES and
		// temperature via ENTITY-SENSOR are ALL supplied by the generic floor
		// (hrProcessorLoad, hrMemorySize, hrStorage, entPhySensorValue). A
		// dedicated profile would only duplicate the floor, so this stays
		// registered-only for labelling.
		//
		// The retired shipped JSON (audit D3) ran an "arista" profile that
		// duplicated those generic rows and re-labelled entPhySensorValue as
		// device_temp_celsius. That row is deliberately NOT carried over: it
		// covered every ENTITY-SENSOR row (fan rpm, volts, amps — not only
		// celsius sensors), so the engine's temperature detector was fed mixed
		// units, and it cannot be gNMI-owned because the Arista gnmic
		// subscriptions stream no temperature path
		// (tests/test_gnmi_ownership_contract.py). A celsius-filtered Arista
		// temperature row is a separate change.
		{
			Name:       "arista",
			Enterprise: 30065,
			Metrics:    []SNMPMetric{},
		},
		// Nokia SR Linux / SR OS (TIMETRA-SYSTEM-MIB sgi* + TIMETRA-CHASSIS-MIB
		// tmnxHwTemperature). SR Linux does NOT implement HOST-RESOURCES, so the
		// generic hrProcessorLoad returns nothing there and these native OIDs are
		// required. VERIFIED against SR Linux v26.3.2 on a 7220 IXR-D3L (sysObjectID
		// 6527.1.20.27): sgiCpuUsage=45, tmnxHwTemperature=50C. CPU and temperature
		// are gNMI-owned families (an SR Linux labelled gnmi:"true" streams both).
		{
			Name:       "nokia",
			Enterprise: 6527,
			Metrics: []SNMPMetric{
				{Name: "device_cpu_percent", OID: []int{1, 3, 6, 1, 4, 1, 6527, 3, 1, 2, 1, 1, 1}, Owner: "gnmi"},                      // sgiCpuUsage (scalar %)
				{Name: "device_mem_used_kb", OID: []int{1, 3, 6, 1, 4, 1, 6527, 3, 1, 2, 1, 1, 9}},                                     // sgiKbMemoryUsed (scalar)
				{Name: "device_mem_available_kb", OID: []int{1, 3, 6, 1, 4, 1, 6527, 3, 1, 2, 1, 1, 10}},                               // sgiKbMemoryAvailable (scalar)
				{Name: "device_temp_celsius", OID: []int{1, 3, 6, 1, 4, 1, 6527, 3, 1, 2, 2, 1, 8, 1, 18}, Table: true, Owner: "gnmi"}, // tmnxHwTemperature
			},
		},
		// Dell — networking OS is fragmented (OS10 / OS9-Force10 / PowerConnect,
		// each a different enterprise sub-tree, and 674 also covers iDRAC servers).
		// Registered for labelling + the generic floor; a real profile must target
		// the specific Dell OS once identified (do not guess a shared OID tree).
		{
			Name:       "dell",
			Enterprise: 674,
			Metrics:    []SNMPMetric{},
		},
	}
}

// loadProfiles returns the built-in catalog with the optional operator overlay
// file (SNMP_PROFILES_FILE, default /config/snmp_profiles.json) merged over it
// (mergeProfiles). Missing file → built-ins only; an unreadable or invalid file
// → built-ins only, and the reason is logged (never a silent fallback).
func loadProfiles() []SNMPProfile {
	path := os.Getenv("SNMP_PROFILES_FILE")
	if path == "" {
		path = "/config/snmp_profiles.json"
	}
	// #nosec G304 G703 -- path is the operator-configured SNMP_PROFILES_FILE, not user input
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("snmpmetrics: SNMP profile overlay %s unreadable, using built-in profiles only: %v", path, err)
		}
		return builtinProfiles()
	}
	var ext []profileJSON
	if err := json.Unmarshal(b, &ext); err != nil {
		log.Printf("snmpmetrics: SNMP profile overlay %s is not valid JSON, using built-in profiles only: %v", path, err)
		return builtinProfiles()
	}
	profs, notes := mergeProfiles(builtinProfiles(), ext)
	for _, n := range notes {
		log.Printf("snmpmetrics: SNMP profile overlay %s: %s", path, n)
	}
	return profs
}

// mergeProfiles layers the overlay file over the built-in catalog (audit D3,
// 2026-12-05). The built-in catalog is the floor: a row is never lost because a
// file happens to name the same profile.
//
//   - A file profile with a NEW name is appended whole.
//   - A file profile with a built-in's name MERGES into it row by row: a file
//     metric with the same Name replaces that built-in row IN PLACE (walk order
//     is part of the contract — ifAdminStatus before ifOperStatus, tracker 388);
//     a file metric with a new Name is appended; every built-in row the file
//     does not mention is kept.
//   - `"disabled": true` on a file metric removes the built-in row of that Name
//     — the explicit way to stop polling one.
//   - `"replace": true` on a file profile restores the pre-D3 behaviour: the
//     file profile replaces the built-in of that name entirely.
//
// Until D3 every same-named file profile replaced its built-in wholesale, and
// the shipped src/config/snmp_profiles.json carried stale copies of five of
// them. That silently dropped every built-in row a copy lacked (EtherLike FCS
// errors, ifLastChange, PoE: if_crc had no SNMP source on any install), the
// gNMI ownership the contract tests assert, and the admin-before-oper walk
// order — while every test read profiles.go and passed. The shipped file is now
// an empty overlay (TestShippedProfileFileIsAnEmptyOverlay), so profiles.go is
// what runs. An operator file written against the old semantics keeps working:
// its rows still win where it names them, and it now also gets the built-in
// rows it never mentioned. Each override is returned in notes (logged at load)
// so a stale override of a built-in row stays visible.
func mergeProfiles(builtin []SNMPProfile, ext []profileJSON) ([]SNMPProfile, []string) {
	profs := append([]SNMPProfile(nil), builtin...)
	var notes []string
	idxByName := make(map[string]int, len(profs))
	for i, p := range profs {
		idxByName[p.Name] = i
	}
	for _, pj := range ext {
		conv := SNMPProfile{Name: pj.Name, Enterprise: pj.Enterprise}
		var disabled []string
		for _, m := range pj.Metrics {
			if m.Disabled {
				disabled = append(disabled, m.Name)
				continue
			}
			oid := parseDottedOID(m.OID)
			if oid == nil {
				notes = append(notes, fmt.Sprintf("profile %q metric %q: malformed oid %q skipped", pj.Name, m.Name, m.OID))
				continue
			}
			if m.Scale < 0 {
				notes = append(notes, fmt.Sprintf("profile %q metric %q: negative scale %d skipped", pj.Name, m.Name, m.Scale))
				continue
			}
			conv.Metrics = append(conv.Metrics, SNMPMetric{
				Name: m.Name, OID: oid, Table: m.Table, Owner: m.Owner, IndexLabel: m.IndexLabel, Scale: m.Scale})
		}
		i, ok := idxByName[conv.Name]
		if !ok {
			idxByName[conv.Name] = len(profs)
			profs = append(profs, conv)
			continue
		}
		if pj.Replace {
			notes = append(notes, fmt.Sprintf("profile %q replaces the built-in profile of that name (replace: true)", conv.Name))
			profs[i] = conv
			continue
		}
		merged, mnotes := mergeProfileMetrics(profs[i], conv.Metrics, disabled)
		if pj.Enterprise != profs[i].Enterprise {
			mnotes = append(mnotes, fmt.Sprintf("profile %q: enterprise %d ignored, the built-in's %d is kept",
				conv.Name, pj.Enterprise, profs[i].Enterprise))
		}
		profs[i] = merged
		notes = append(notes, mnotes...)
	}
	return profs, notes
}

// mergeProfileMetrics merges one file profile's rows into its built-in
// namesake (see mergeProfiles). The built-in profile is not mutated.
func mergeProfileMetrics(base SNMPProfile, rows []SNMPMetric, disabled []string) (SNMPProfile, []string) {
	var notes []string
	off := make(map[string]bool, len(disabled))
	for _, n := range disabled {
		off[n] = true
	}
	fileByName := make(map[string]SNMPMetric, len(rows))
	for _, m := range rows {
		if _, dup := fileByName[m.Name]; !dup {
			fileByName[m.Name] = m // first row of a name wins, as the walk would
		}
	}
	out := SNMPProfile{Name: base.Name, Enterprise: base.Enterprise}
	used := make(map[string]bool, len(rows))
	for _, m := range base.Metrics {
		if off[m.Name] {
			notes = append(notes, fmt.Sprintf("profile %q: built-in metric %q disabled", base.Name, m.Name))
			continue
		}
		if fm, ok := fileByName[m.Name]; ok {
			if !used[m.Name] {
				used[m.Name] = true
				if !sameMetric(fm, m) {
					notes = append(notes, fmt.Sprintf("profile %q: metric %q overrides the built-in row (oid %s owner %q -> oid %s owner %q)",
						base.Name, m.Name, oidString(m.OID), m.Owner, oidString(fm.OID), fm.Owner))
				}
				out.Metrics = append(out.Metrics, fm)
			}
			continue
		}
		out.Metrics = append(out.Metrics, m)
	}
	for _, m := range rows {
		if used[m.Name] {
			continue
		}
		used[m.Name] = true
		out.Metrics = append(out.Metrics, m)
	}
	return out, notes
}

// sameMetric reports whether two rows poll and label identically.
func sameMetric(a, b SNMPMetric) bool {
	if a.Name != b.Name || a.Table != b.Table || a.Owner != b.Owner || a.IndexLabel != b.IndexLabel ||
		a.Scale != b.Scale || len(a.OID) != len(b.OID) {
		return false
	}
	for i := range a.OID {
		if a.OID[i] != b.OID[i] {
			return false
		}
	}
	return true
}

type profileJSON struct {
	Name       string `json:"name"`
	Enterprise int    `json:"enterprise"`
	// Replace: the file profile replaces the built-in of the same name entirely
	// (the pre-D3 semantics). Default false: the file merges over it.
	Replace bool `json:"replace"`
	Metrics []struct {
		Name       string `json:"name"`
		OID        string `json:"oid"`
		Table      bool   `json:"table"`
		Owner      string `json:"owner"`
		IndexLabel string `json:"index_label"`
		// Scale: see SNMPMetric.Scale (0/1 = as reported; negative is refused).
		Scale int64 `json:"scale"`
		// Disabled removes the built-in row of this Name (no oid needed).
		Disabled bool `json:"disabled"`
	} `json:"metrics"`
}

// selectProfiles returns every profile that applies to a device: the generic
// profile always, plus the vendor profile matching the enterprise number.
func selectProfiles(profiles []SNMPProfile, enterprise int, ok bool) []SNMPProfile {
	var out []SNMPProfile
	for _, p := range profiles {
		if p.Enterprise == 0 || (ok && p.Enterprise == enterprise) {
			out = append(out, p)
		}
	}
	return out
}

// parseDottedOID converts "1.3.6.1.2.1.1.3" to arcs, or nil if malformed.
func parseDottedOID(s string) []int {
	parts := strings.Split(strings.TrimSpace(s), ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	if len(out) < 2 {
		return nil
	}
	return out
}
