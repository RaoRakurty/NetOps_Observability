// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import "strings"

// vmanage_kinds.go — vManage alarms and device events → the correlation
// engine's CANONICAL kinds (source-equivalence E2a, plan of record
// docs/design/NMS_DEVICE_IDENTITY_2026-11-01.md §7a/§7b).
//
// Until E2a the connector guessed a kind from substrings of type + component +
// eventname and sent every BGP, OSPF, interface, reboot and transceiver alarm
// as `controller_alarm` — a kind no template, producer registry or modality
// table names, so the engine received the alarm and could do nothing with it.
// The RCA templates key on canonical kinds (`link_state_change`,
// `bgp_adjacency_change`, …) that the device's own traps and syslog already
// produce; a vManage-only customer could not match them.
//
// Alarms are keyed on `rule_name_display` — the release's stable rule key (the
// 20.6 vocabulary, 99 rules, is recorded in testdata/vmanage_20.6/
// alarm_rules.json). Every rule is either mapped below or listed in
// vmanageUnclassifiedAlarms with the reason it is not state evidence; the test
// over the recorded vocabulary fails on a rule that is neither, so a new
// release's new rule is noticed instead of falling silently to
// `controller_alarm`. The vocabulary endpoint is not complete: a rule seen only
// in recorded alarm rows (OMP_Vsmart_Down/Up) is mapped too, and the test
// accepts it from those recordings. Modality is unchanged (management_plane): a relayed
// observation names the right hypothesis, it does not by itself confirm one.

// vmAlarmKind is one rule's canonical mapping. Recovery marks a rule that
// reports a return to a good state (the *_Up rules): it is emitted under the
// engine's clear convention (`<kind>_clear`), never as fault evidence.
//
// The direction of an alarm comes from this table ALONE — its rule, or for a
// rule that covers both directions the alarm's own new-state value — never from
// the alarm's `active` flag (tracker 524). vManage 20.x clears an alarm by
// raising ANOTHER alarm (`cleared_by` = the *_Up rule, the new-state=up change,
// or the next threshold alarm: every one of the 198 cleared alarms recorded on
// the lab, 2026-09-28 to 11-07) and then flips the first alarm's `active` in
// place, leaving its entry_time unchanged. The poller reads each alarm on
// entry_time, so `active=false` only ever meant "this fault had already ended
// when it was read" — and it used to turn that fault into a clear of an object
// never opened, while the clearing alarm's own clear arrived beside it.
type vmAlarmKind struct {
	Kind      string
	StateKind string // the ControllerState kind it also feeds ("" = none)
	Recovery  bool
	// Up / Down: the rule covers both directions and the alarm's own new-state
	// value says which (Interface_State_Change, Control_vBond_State_Change,
	// OMP_State_Change). A value in Up is the recovery. When Down is set only
	// its values are the fault, and any other value (or none) is a session still
	// changing — controller_activity, never a loss: the events lane's rule
	// (vmEventKind.Down). Without Down every value not in Up is the fault (the
	// interface reading).
	Up   []string
	Down []string
	// Security marks a rule that reports a security signal (UTD / IPS / file
	// reputation, zone-firewall session limits, an AAA admin password change).
	// Owner rule (2026-12-02, reaffirmed 2026-12-05): no security signal feeds
	// the correlation engine. It is emitted as kindSecurityAlarm with no state
	// fact; the engine keeps it in corr_signals and never windows it (tracker
	// 532 b).
	Security bool
	// Resource names the resource a THRESHOLD alarm is about ("cpu" | "memory"),
	// riding to the engine as correlation_hints.resource: stage [1]
	// (controller_events.py) lifts it into the signal's `resource` attr, so the
	// resource dwell (resource_dwell.py, tracker 489 / ENGINE_SEMVER 3.9.0) holds
	// a controller-relayed raise exactly like the device's own trap or syslog.
	Resource string
}

func down(kind, state string) vmAlarmKind { return vmAlarmKind{Kind: kind, StateKind: state} }
func up(kind, state string) vmAlarmKind {
	return vmAlarmKind{Kind: kind, StateKind: state, Recovery: true}
}

// changed is a rule that reports both directions in its new-state value.
func changed(kind, state string, downVals ...string) vmAlarmKind {
	return vmAlarmKind{Kind: kind, StateKind: state, Up: []string{"up"}, Down: downVals}
}

// resourceThreshold is a CPU / memory threshold alarm: canonical
// device_resource_anomaly evidence (owner 2026-11-25). vManage clears it by
// raising the next threshold alarm (recorded: a Critical CPU_Usage cleared by a
// Minor one), so every CPU_Usage / Memory_Usage alarm is a raise; the return to
// normal is the cpu-usage / memory-usage EVENT ("back to normal",
// vmanageEventKinds) — the same canonical kind and resource.
func resourceThreshold(res string) vmAlarmKind {
	return vmAlarmKind{Kind: "device_resource_anomaly", Resource: res}
}

// securityAlarm is a rule that reports a security signal (vmAlarmKind.Security).
func securityAlarm() vmAlarmKind { return vmAlarmKind{Kind: kindSecurityAlarm, Security: true} }

// vmanageAlarmKinds maps a vManage alarm rule to its canonical kind.
var vmanageAlarmKinds = map[string]vmAlarmKind{
	// Overlay tunnels (BFD) — PATH kinds; both ends share the TLOC-pair id.
	"BFD_Node_Down":          down("controller_bfd_down", "bfd"),
	"BFD_Node_Up":            up("controller_bfd_down", "bfd"),
	"BFD_Site_Down":          down("controller_bfd_down", "bfd"),
	"BFD_Site_Up":            up("controller_bfd_down", "bfd"),
	"BFD_TLOC_Down":          down("controller_bfd_down", "bfd"),
	"BFD_TLOC_Up":            up("controller_bfd_down", "bfd"),
	"BFD_Between_Sites_Down": down("controller_bfd_down", "bfd"),
	"BFD_Between_Sites_Up":   up("controller_bfd_down", "bfd"),
	// Control plane (DTLS/TLS control connections to vSmart/vManage/vBond).
	// "Control_Node_Down" fell through to controller_alarm under the substring
	// guess ("control" without "conn"): a node that lost its control
	// connections is exactly control-connection loss.
	"Control_Node_Down":        down("controller_control_connection_loss", "control_conn"),
	"Control_Node_Up":          up("controller_control_connection_loss", "control_conn"),
	"Control_Site_Down":        down("controller_control_connection_loss", "control_conn"),
	"Control_Site_Up":          up("controller_control_connection_loss", "control_conn"),
	"Control_TLOC_Down":        down("controller_control_connection_loss", "control_conn"),
	"Control_TLOC_Up":          up("controller_control_connection_loss", "control_conn"),
	"Control_Vsmart_Down":      down("controller_control_connection_loss", "control_conn"),
	"Control_Vsmart_Up":        up("controller_control_connection_loss", "control_conn"),
	"Control_Vsmarts_Up":       up("controller_control_connection_loss", "control_conn"),
	"Control_All_Vsmarts_Down": down("controller_control_connection_loss", "control_conn"),
	"Control_Vmanage_Down":     down("controller_control_connection_loss", "control_conn"),
	"Control_Vmanage_Up":       up("controller_control_connection_loss", "control_conn"),
	"Control_No_Active_vBond":  down("controller_control_connection_loss", "control_conn"),
	// Recorded: values[].new-state=up, and it is the alarm that clears
	// Control_No_Active_vBond (cleared_by). It used to be a loss either way.
	"Control_vBond_State_Change": changed("controller_control_connection_loss", "control_conn", "down"),
	// OMP — the overlay's control-plane routing protocol.
	"OMP_Node_Down":        down("controller_control_connection_loss", "omp"),
	"OMP_Node_Up":          up("controller_control_connection_loss", "omp"),
	"OMP_Site_Down":        down("controller_control_connection_loss", "omp"),
	"OMP_Site_Up":          up("controller_control_connection_loss", "omp"),
	"OMP_All_Vsmarts_Down": down("controller_control_connection_loss", "omp"),
	"OMP_Vsmarts_Up":       up("controller_control_connection_loss", "omp"),
	// Recorded: values[].new-state=up — the edge's own OMP state.
	"OMP_State_Change": changed("controller_control_connection_loss", "omp", "down"),
	// RECORDED in /dataservice/alarms rows on the lab 20.6.1 (the vSmart's OMP
	// sessions, testdata/vmanage_20.6/alarms_cleared.json) although the
	// release's vocabulary endpoint (alarm_rules.json) does not list them: they
	// fell to controller_alarm until 2026-12-06.
	"OMP_Vsmart_Down": down("controller_control_connection_loss", "omp"),
	"OMP_Vsmart_Up":   up("controller_control_connection_loss", "omp"),
	// Routing adjacencies — the same canonical kinds the device's own traps and
	// syslog produce (events.yaml), bound to the same entity shape.
	"BGP_Router_Down":  down("bgp_adjacency_change", "bgp"),
	"BGP_Router_Up":    up("bgp_adjacency_change", "bgp"),
	"OSPF_Router_Down": down("ospf_adjacency_change", "ospf"),
	"OSPF_Router_Up":   up("ospf_adjacency_change", "ospf"),
	// Interfaces: direction comes from the alarm's new-state value, not the
	// rule name (one rule covers both directions).
	"Interface_State_Change":       changed("link_state_change", "interface"),
	"Interface_Admin_State_Change": changed("link_state_change", "interface"),
	// Device lifecycle and configuration.
	"System_Reboot_Issued": down("device_restart", ""),
	"Template_Rollback":    down("controller_policy_change", ""),
	"Pseudo_Commit_Status": down("controller_policy_change", ""),
	"System-IP_Change":     down("controller_policy_change", ""),
	"Site-ID_Change":       down("controller_policy_change", ""),
	"Domain-ID_Change":     down("controller_policy_change", ""),
	"Org_Name_Change":      down("controller_policy_change", ""),
	// Physical layer.
	"Unsupported_SFP_Detected": down("transceiver_unsupported", ""),
	// Resource thresholds (owner 2026-11-25, ENGINE_SEMVER 3.9.0): canonical
	// device_resource_anomaly evidence, held by the engine's resource dwell like
	// the device's own threshold trap / syslog. Until then they stayed
	// controller_alarm and a 4-second flap opened its own case.
	"CPU_Usage":    resourceThreshold("cpu"),
	"Memory_Usage": resourceThreshold("memory"),
	// Security signals (tracker 532 b, owner rule 2026-12-02 / 12-05: no security
	// signal feeds the engine). Until 2026-12-06 they were controller_alarm — a
	// node like any other, which at vManage's severity could open an object
	// alone. Each rule is in the recorded 20.6 vocabulary (alarm_rules.json); no
	// alarm row of any of them has been recorded on the lab.
	"aaa_Admin_Password_Change":                 securityAlarm(),
	"UTD signature package installation failed": securityAlarm(),
	"UTD_File_Analysis_Status_Event":            securityAlarm(),
	"UTD_File_Analysis_Upload_Status":           securityAlarm(),
	"UTD_File_Reputation_Alert":                 securityAlarm(),
	"UTD_File_Reputation_Retrospective_Alert":   securityAlarm(),
	"UTD_File_Reputation_Status_Event":          securityAlarm(),
	"UTD_IPS_Alert":                             securityAlarm(),
	"UTD_Notification":                          securityAlarm(),
	"UTD_Update":                                securityAlarm(),
	"UTD_Version_Mismatch":                      securityAlarm(),
	"ZBFW_Half_Open_Limit_Hit":                  securityAlarm(),
	"ZBFW_Session_Maximum":                      securityAlarm(),
	"ZBFW_Session_Rate_Alert_Off":               securityAlarm(),
	"ZBFW_Session_Rate_Alert_On":                securityAlarm(),
}

// vmanageUnclassifiedAlarms are the rules that stay `controller_alarm` on
// purpose, each with the reason it is not (yet) canonical state evidence.
var vmanageUnclassifiedAlarms = map[string]string{
	"Disk_Usage":                               "resource threshold — canonical resource evidence is the metric episode (E3)",
	"Vmanage_Critical_Space_Usage":             "the controller's own disk, not the managed network",
	"vManage_Queue_State":                      "the controller's own processing queue",
	"SLA_Violation":                            "app-route SLA — tunnel_degraded is a NORMALIZATION_PENDING kind with no engine binding yet",
	"SLA_Violation_Packet_Drop":                "app-route SLA — tunnel_degraded is a NORMALIZATION_PENDING kind with no engine binding yet",
	"Tracker_State_Change":                     "endpoint/interface tracker: the tracked object is not identified in the alarm",
	"Pim_Interface_State_Change":               "multicast PIM interface state — no canonical multicast kind",
	"DHCP_Server_State_Change":                 "DHCP server state — no canonical kind",
	"Process_Restart":                          "a process restarted, not the device (device_restart would be wrong)",
	"System_IP_Reuse":                          "identity conflict — a fabric configuration fault, no canonical kind",
	"Cloned_Vedge_Detected":                    "identity conflict — a fabric configuration fault, no canonical kind",
	"Geo_Fence_Alert_Status":                   "location policy — not network state",
	"Cloud On Ramp":                            "cloud on-ramp orchestration status — no canonical kind",
	"Multicloud":                               "multicloud orchestration status — no canonical kind",
	"APPQOE_ALARM":                             "AppQoE service — no canonical kind",
	"AppQoe service node state":                "AppQoE service — no canonical kind",
	"AppQoe site id mismatch":                  "AppQoE configuration — no canonical kind",
	"Default App List Update":                  "application catalogue update — not network state",
	"Renamed_Apps_Detected_Notification":       "application catalogue — not network state",
	"Unsupported_Apps_Detected_Notification":   "application catalogue — not network state",
	"SD-AVC Cloud Connector Credentials Error": "controller credential — not network state",
	"Container App installation failed":        "software lifecycle — not network state",
	"Container activate failed":                "software lifecycle — not network state",
	"Container reload failed":                  "software lifecycle — not network state",
	"Container reset failed":                   "software lifecycle — not network state",
	"Container upgrade failed":                 "software lifecycle — not network state",
	"Device Activation Failed":                 "software lifecycle — not network state",
	"Device Upgrade Failed":                    "software lifecycle — not network state",
	"ZTP Upgrade Failed":                       "software lifecycle — not network state",
	"Clear_Installed_Certificate":              "certificate lifecycle — not network state",
	"New_CSR_Generated":                        "certificate lifecycle — not network state",
	"Root_Cert_Chain_Installed":                "certificate lifecycle — not network state",
	"Root_Cert_Chain_Uninstalled":              "certificate lifecycle — not network state",
	"Acknowledgement file not uploaded":        "licensing / serial-file administration — not network state",
	"Devices Have No License Associated":       "licensing — not network state",
	"System_License_Mismatch":                  "licensing — not network state",
	"license-is-out-of-compliance":             "licensing — not network state",
	"vEdge_Serial_File_Uploaded":               "licensing / serial-file administration — not network state",
	"vSmart/vManage_Serial_File_Uploaded":      "licensing / serial-file administration — not network state",
}

// vmanageAlarmKind returns the canonical mapping for a vManage alarm rule.
func vmanageAlarmKind(rule string) (vmAlarmKind, bool) {
	k, ok := vmanageAlarmKinds[strings.TrimSpace(rule)]
	return k, ok
}

// vmanageAlarmNewStateKeys are where an alarm's values carry its new state.
var vmanageAlarmNewStateKeys = []string{"new-state", "if-oper-status", "if-admin-status"}

// vmanageAlarmDirection resolves one alarm against the keyed table: its mapping,
// whether it reports a recovery, and whether it is activity (a both-ways rule
// whose new state is neither up nor down). ok=false when the rule is not in the
// table (the caller emits controller_alarm). The alarm's `active` flag is not an
// input (vmAlarmKind).
func vmanageAlarmDirection(rule string, values []map[string]any) (k vmAlarmKind, recovery, activity, ok bool) {
	k, ok = vmanageAlarmKind(rule)
	if !ok {
		return vmAlarmKind{}, false, false, false
	}
	if len(k.Up) == 0 {
		return k, k.Recovery, false, true
	}
	st := vmValue(values, vmanageAlarmNewStateKeys...)
	switch {
	case containsFold(k.Up, st):
		return k, true, false, true
	case len(k.Down) > 0 && !containsFold(k.Down, st):
		return k, false, true, true
	}
	return k, false, false, true
}

// vmEventKind maps one vManage device-event name to its canonical kind. The
// direction comes from a detail key: a value in Up is a recovery.
type vmEventKind struct {
	Kind      string
	StateKind string
	StateKey  string   // the details key carrying the new state ("" = no direction)
	Up        []string // new-state values that mean "recovered"
	// Down, when set, names the ONLY new-state values that are the fault. A value
	// in neither Up, Down nor Admin is a session still being set up or torn down
	// (OMP init / handshake / handshake-in-gr, BFD init), or no state at all: it
	// is reported as controller_activity, never as a loss. Unset keeps the older
	// reading (every value that is not Up is the fault), which the
	// control-connection and routing events still use.
	Down []string
	// Admin names new-state values that report a DELIBERATE administrative state:
	// BFD AdminDown (RFC 5880 §4.1 / §6.2, the session was taken down on purpose,
	// not a failure). Such an event is emitted as AdminKind, as activity.
	Admin     []string
	AdminKind string
	// Rest names values of the details key RestKey that make a loss a deliberate one too: the
	// session ended by design. Such an event is an Admin state, whatever its new state says.
	RestKey string
	Rest    []string
	// Activity marks a typed event that reports activity, not a fault: a login,
	// an IPsec rekey, a TLOC address/port change, a FIB update (significance
	// PR 1, owner 2026-12-05). It is emitted at info, supporting, with no state
	// fact, whatever severity vManage gave it.
	Activity bool
	// Security marks a typed event that reports a security signal (an AAA login
	// failure). Owner rule (2026-12-02, reaffirmed 2026-12-05): no security
	// signal feeds the correlation engine. It keeps vManage's severity for the
	// record, carries no state fact, and the engine keeps it in corr_signals and
	// never windows it (tracker 532 b).
	Security bool
	// LinkCause is what the event NAME says caused a link transition: "admin"
	// for an operator's shutdown. It rides to the engine as
	// correlation_hints.link_cause, which stage [1] (controller_events.py) lifts
	// into the signal's `link_cause` attr, so stages [5]/[6] treat it like the
	// syslog lane's admin-down (tracker 385/388c). "" = the name does not say.
	LinkCause string
	// Resource: see vmAlarmKind.Resource ("cpu" | "memory").
	Resource string
	// RecoveryText marks a recovery for an event with no state key: a details
	// VALUE containing it (case-insensitive) is the recovery. vManage's
	// cpu-usage event says "warning=System cpu usage back to normal level"
	// (recorded: testdata/vmanage_20.6/events.json).
	RecoveryText string
}

// The kinds a vManage event may take besides the fault kinds (significance PR 1,
// owner 2026-12-05). None is a fault kind and no template reads one: the engine
// registers each as emitted and intentionally blind (src/correlation/producers.py
// EMITTED_KINDS, coverage.py INTENTIONAL_BLIND), and emits it at info.
const (
	kindLoginActivity      = "login_activity"      // system-login-change / system-logout-change
	kindIPsecRekey         = "ipsec_rekey"         // tunnel-ipsec-rekey: a scheduled SA rekey
	kindTLOCChange         = "tloc_change"         // control-connection-tloc-ip-change: NAT address/port moved
	kindControllerActivity = "controller_activity" // other typed activity, and a session mid-transition
	kindBFDAdminDown       = "bfd_admin_down"      // RFC 5880 AdminDown: deliberate, not a failure
	// The SECURITY kinds (tracker 532 b). Owner rule (2026-12-02, reaffirmed
	// 2026-12-05): no security signal feeds the correlation engine. They ride
	// netops.controller_events so the record stays in corr_signals (the event
	// feed, where it was read before), and the engine's controller lane never
	// puts one in a window (src/correlation/controller_events.py
	// CONTROLLER_SECURITY_KINDS): never a fault, never part of an object.
	kindSecurityLoginFailure = "security_login_failure" // a failed AAA login (event or audit log)
	kindSecurityAlarm        = "security_alarm"         // a UTD / IPS / zone-firewall / AAA-admin alarm
	// kindControllerAlarm is the ONLY kind an event or alarm missing from a
	// connector's keyed table may take: the generic, unclassified controller alarm.
	kindControllerAlarm = "controller_alarm"
)

func activity(kind string) vmEventKind { return vmEventKind{Kind: kind, Activity: true} }

func securityEvent(kind string) vmEventKind { return vmEventKind{Kind: kind, Security: true} }

// vmanageEventKinds maps /dataservice/event names to canonical kinds. It is the
// ONLY place a vManage event gets a specific kind: a name it does not list is
// controller_alarm (significance PR 1, coverage audit D1). Until 2026-12-05 a
// substring guess over the name ran for every unlisted event, and on the lab it
// turned 517 control-connection-tloc-ip-change rows into control-connection loss
// and every tunnel-ipsec-rekey into a tunnel fault.
//
// RECORDED on the lab's vManage 20.6.1 (netops.corr_signals, 2026-11-13 to
// 12-05): bgp-peer-state-change, bfd-state-change (new-state=up|down),
// control-connection-state-change, omp-peer-state-change (reported by the
// vSmart: `peer=<edge>; peer-new-state=up|down|init|handshake|handshake-in-gr`),
// omp-state-change, omp-policy, omp-number-of-vsmarts-change,
// ospf-neighbor-state-change, cpu-usage, memory-usage, system-login-change,
// system-logout-change, tunnel-ipsec-rekey, control-connection-tloc-ip-change,
// fib-update, fib-updates. The others follow the same documented grammar and are
// doc_claimed until a lab capture shows each one; so is BFD's admin-down value.
var vmanageEventKinds = map[string]vmEventKind{
	"bgp-peer-state-change":           {Kind: "bgp_adjacency_change", StateKind: "bgp", StateKey: "bgp-new-state", Up: []string{"established"}},
	"ospf-neighbor-state-change":      {Kind: "ospf_adjacency_change", StateKind: "ospf", StateKey: "new-state", Up: []string{"full"}},
	"interface-state-change":          {Kind: "link_state_change", StateKind: "interface", StateKey: "new-state", Up: []string{"up"}},
	"interface-admin-state-change":    {Kind: "link_state_change", StateKind: "interface", StateKey: "new-state", Up: []string{"up"}, LinkCause: "admin"},
	"control-connection-state-change": {Kind: "controller_control_connection_loss", StateKind: "control_conn", StateKey: "new-state", Up: []string{"up"}},
	// BFD. AdminDown is RFC 5880's deliberate state; the other spellings are
	// accepted because the field is untrusted controller text.
	"bfd-state-change": {Kind: "controller_bfd_down", StateKind: "bfd", StateKey: "new-state", Up: []string{"up"},
		Down: []string{"down"}, Admin: []string{"admin-down", "admindown", "admin_down", "admin down"}, AdminKind: kindBFDAdminDown,
		// A tunnel built on demand that ended for want of traffic, as the syslog and trap rules read it.
		RestKey: "flap-reason", Rest: []string{"ondemand-idle-timeout-delete"}},
	// OMP. The wire key is `peer-new-state`, not `new-state` (coverage audit D2):
	// reading the wrong key made every report, the ups included, a "high" loss.
	"omp-peer-state-change": {Kind: "controller_control_connection_loss", StateKind: "omp", StateKey: "peer-new-state",
		Up: []string{"up"}, Down: []string{"down"}},
	// The edge's own OMP state (recorded: new-state=up).
	"omp-state-change": {Kind: "controller_control_connection_loss", StateKind: "omp", StateKey: "new-state",
		Up: []string{"up"}, Down: []string{"down"}},
	"system-reboot-complete": {Kind: "device_restart"},
	"system-reboot-issued":   {Kind: "device_restart"},
	// Resource thresholds (owner 2026-11-25, ENGINE_SEMVER 3.9.0). cpu-usage is
	// lab-recorded (above N% / critically high / back to normal); memory-usage
	// follows the same grammar (3 lab rows in 7 days, "is above N%").
	"cpu-usage":    {Kind: "device_resource_anomaly", Resource: "cpu", RecoveryText: "back to normal"},
	"memory-usage": {Kind: "device_resource_anomaly", Resource: "memory", RecoveryText: "back to normal"},
	// Activity, not faults (significance PR 1, owner 2026-12-05).
	"system-login-change":  activity(kindLoginActivity), // `user-name=…`: often Correlix's own Sync session
	"system-logout-change": activity(kindLoginActivity),
	// A scheduled IPsec SA rekey (`color=<tloc color>`). A rekey that FAILS and
	// loses the tunnel shows as the BFD / tunnel transition, never as this event.
	"tunnel-ipsec-rekey": activity(kindIPsecRekey),
	// The edge's public (NAT) address or port moved (`old-public-ip/-port`,
	// `new-public-ip/-port`): port hopping. The control connection is NOT lost.
	"control-connection-tloc-ip-change": activity(kindTLOCChange),
	// The vSmart added or removed a centralized policy on the edge (`policy=add|
	// delete; vsmart-peer=…`), recorded at OMP re-establishment.
	"omp-policy": activity(kindControllerActivity),
	// How many vSmarts the edge peers with (`number-of-vsmarts=N`).
	"omp-number-of-vsmarts-change": activity(kindControllerActivity),
	// A forwarding-table refresh (`vpn-id`, `address-family-type`, last update).
	"fib-update":  activity(kindControllerActivity),
	"fib-updates": activity(kindControllerActivity),
	// Tracker 532 c: vManage's own data-block housekeeping (the names were seen
	// on the lab's corr_signals in the significance PR 1 sweep as
	// controller_alarm warn; no payload is recorded under testdata). Activity:
	// it states no condition of the managed network.
	"data-block-create": activity(kindControllerActivity),
	"data-block-delete": activity(kindControllerActivity),
	// Tracker 532 b: a failed AAA login is a SECURITY signal, not a fault (owner
	// rule 2026-12-02 / 12-05). Seen on the lab's corr_signals as
	// controller_alarm high (significance PR 1 sweep); no payload recorded.
	"system-aaa-login-fail": securityEvent(kindSecurityLoginFailure),
}

// vmanageEventKind returns the kind a device event takes and whether it reports a
// recovery; ok=false when the name is not in the table (the caller emits
// controller_alarm). The entry comes back RESOLVED against the event's own
// details: an Admin state or a mid-transition state returns an activity entry (no
// state kind, no state key), so the caller can never read it as the fault.
func vmanageEventKind(name string, det map[string]string) (vmEventKind, bool, bool) {
	k, ok := vmanageEventKinds[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return vmEventKind{}, false, false
	}
	recovery := false
	if k.StateKey != "" {
		st := strings.TrimSpace(det[k.StateKey])
		switch {
		case containsFold(k.Up, st):
			recovery = true
		case containsFold(k.Admin, st), k.RestKey != "" && containsFold(k.Rest, strings.TrimSpace(det[k.RestKey])):
			return activity(k.AdminKind), false, true
		case len(k.Down) > 0 && !containsFold(k.Down, st):
			return activity(kindControllerActivity), false, true
		}
	}
	if k.StateKey == "" && k.RecoveryText != "" {
		needle := strings.ToLower(k.RecoveryText)
		for _, v := range det {
			if strings.Contains(strings.ToLower(v), needle) {
				recovery = true
				break
			}
		}
	}
	return k, recovery, true
}

// vmanageEventFamily is the state kind an event NAME belongs to ("" = none),
// whatever one report resolved to: an OMP session mid-handshake is still an OMP
// session, bound to the same edge as its loss.
func vmanageEventFamily(name string) string {
	return vmanageEventKinds[strings.ToLower(strings.TrimSpace(name))].StateKind
}

func containsFold(vals []string, s string) bool {
	for _, v := range vals {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// vmNodeRole is the SD-WAN role of the device an event concerns, from its
// `device_type` (recorded: vedge | vmanage; documented: vsmart | vbond). A
// controller node's own resource is the controller's health, not an edge's —
// the engine's sustained-controller-resource template reads it (stage [1]
// lifts correlation_hints.node_role into the signal's `node_role` attr). ""
// when the type names neither.
func vmNodeRole(deviceType string) string {
	switch strings.ToLower(strings.TrimSpace(deviceType)) {
	case "vmanage", "vsmart", "vbond":
		return "controller"
	case "vedge", "cedge":
		return "edge"
	}
	return ""
}

// vmValue returns the first non-empty string value for any of keys across a
// vManage alarm's `values` objects.
func vmValue(values []map[string]any, keys ...string) string {
	for _, v := range values {
		for _, k := range keys {
			if s, ok := v[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}
