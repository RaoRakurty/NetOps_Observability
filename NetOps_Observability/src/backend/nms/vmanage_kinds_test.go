// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// E2a — vManage alarms and events reach the engine as canonical kinds, proven
// against payloads recorded from a real vManage 20.6.1 (testdata/vmanage_20.6).

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "vmanage_20.6", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

// TestEveryRecordedAlarmRuleIsMappedOrExplained: the release's full alarm-rule
// vocabulary must each be mapped to a canonical kind or listed as unclassified
// with a reason. A new release adding a rule fails here instead of the rule
// falling silently to controller_alarm.
func TestEveryRecordedAlarmRuleIsMappedOrExplained(t *testing.T) {
	var rules []string
	if err := json.Unmarshal(readFixture(t, "alarm_rules.json"), &rules); err != nil {
		t.Fatal(err)
	}
	if len(rules) < 90 {
		t.Fatalf("recorded vocabulary has %d rules — the fixture looks truncated", len(rules))
	}
	for _, r := range rules {
		_, mapped := vmanageAlarmKinds[r]
		reason, listed := vmanageUnclassifiedAlarms[r]
		switch {
		case mapped && listed:
			t.Errorf("rule %q is both mapped and listed unclassified", r)
		case !mapped && !listed:
			t.Errorf("rule %q is neither mapped nor explained — map it or list it with a reason", r)
		case listed && strings.TrimSpace(reason) == "":
			t.Errorf("unclassified rule %q has no reason", r)
		}
	}
	// The vocabulary endpoint is not complete: a rule may be mapped from a
	// RECORDED alarm row instead (OMP_Vsmart_Down/Up, tracker 524).
	live := recordedAlarmRules(t)
	for r := range vmanageAlarmKinds {
		if !contains(rules, r) && !live[r] {
			t.Errorf("mapped rule %q is in neither the recorded 20.6 vocabulary nor a recorded alarm — a typo maps nothing", r)
		}
	}
	for r := range vmanageUnclassifiedAlarms {
		if !contains(rules, r) {
			t.Errorf("unclassified rule %q is not in the recorded 20.6 vocabulary", r)
		}
	}
}

// recordedAlarmRules is every rule_name_display in the recorded alarm payloads.
func recordedAlarmRules(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, f := range []string{"alarms.json", "alarms_cleared.json"} {
		var doc struct {
			Data []struct {
				Rule string `json:"rule_name_display"`
			} `json:"data"`
		}
		if err := json.Unmarshal(readFixture(t, f), &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, r := range doc.Data {
			out[r.Rule] = true
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// TestRecordedAlarmsCarryTheirDevice is the regression for the shape bug the
// lab capture exposed: a real alarm names its device in devices[].system-ip,
// not a top-level system_ip, so every vManage alarm used to reach the engine
// with no device.
func TestRecordedAlarmsCarryTheirDevice(t *testing.T) {
	b, err := VManageTransformer{}.Transform("t1", "i1", readFixture(t, "alarms.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 20 {
		t.Fatalf("want the 20 recorded alarms, got %d", len(b.Events))
	}
	for _, e := range b.Events {
		if e.DeviceID == "" {
			t.Errorf("alarm %s (%s) has no device", e.EventID, e.CorrelationHints["rule"])
		}
		if e.SiteID == "" {
			t.Errorf("alarm %s (%s) has no site", e.EventID, e.CorrelationHints["rule"])
		}
	}
}

// TestRecordedAlarmsTakeCanonicalKinds: every recorded alarm is a BFD, control
// or OMP rule; none may fall to the orphan controller_alarm, and an *_Up rule
// is a recovery (the engine's _clear convention). Every recorded alarm is
// `active=false` — read after it ended — and a *_Down rule is still the fault
// (tracker 524: `active` used to turn all twenty into clears).
func TestRecordedAlarmsTakeCanonicalKinds(t *testing.T) {
	b, err := VManageTransformer{}.Transform("t1", "i1", readFixture(t, "alarms.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range b.Events {
		rule := e.CorrelationHints["rule"]
		base := strings.TrimSuffix(e.NormalizedEventType, "_clear")
		if base == "controller_alarm" {
			t.Errorf("alarm %s (rule %s) fell to the orphan controller_alarm", e.EventID, rule)
		}
		want := vmanageAlarmKinds[rule]
		if base != want.Kind {
			t.Errorf("rule %s → %s, want %s", rule, base, want.Kind)
		}
		isClear := strings.HasSuffix(e.NormalizedEventType, "_clear")
		if strings.HasSuffix(rule, "_Up") && !isClear {
			t.Errorf("rule %s is a recovery but was emitted as fault %s", rule, e.NormalizedEventType)
		}
		if strings.HasSuffix(rule, "_Down") && isClear {
			t.Errorf("rule %s is a fault but was emitted as %s", rule, e.NormalizedEventType)
		}
		if isClear && e.Severity != "info" {
			t.Errorf("recovery %s carries severity %s, want info", rule, e.Severity)
		}
	}
}

// TestRecordedBGPEventsAreBGPAdjacencyChanges: the lab week's 1,941 BGP peer
// changes (cEDGE-81 ↔ 192.168.200.34 flapping in "active") reached the engine as
// controller_alarm. They are bgp_adjacency_change with the peer, and a session
// that is not established is a fault.
func TestRecordedBGPEventsAreBGPAdjacencyChanges(t *testing.T) {
	b, err := vmanageEventsTransform("t1", "i1", readFixture(t, "events.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range b.Events {
		if e.EventType != "bgp-peer-state-change" {
			continue
		}
		n++
		if e.NormalizedEventType != "bgp_adjacency_change" {
			t.Errorf("BGP event %s → %s, want bgp_adjacency_change (a non-established state is a fault)", e.EventID, e.NormalizedEventType)
		}
		if e.PeerID == "" || e.DeviceID == "" {
			t.Errorf("BGP event %s lost its device (%q) or peer (%q)", e.EventID, e.DeviceID, e.PeerID)
		}
		if e.Severity != "high" {
			t.Errorf("BGP session down carries severity %s, want high", e.Severity)
		}
	}
	if n == 0 {
		t.Fatal("the recorded events contain no BGP peer change — fixture regressed")
	}
	// cpu-usage stays unclassified until E3 (metric episodes).
	for _, e := range b.Events {
		if e.EventType == "cpu-usage" && e.NormalizedEventType == "bgp_adjacency_change" {
			t.Fatalf("cpu-usage mis-mapped")
		}
	}
}

// TestBGPEstablishedIsARecovery covers the direction the lab week did not
// record (CONSTRUCTED row in the recorded grammar: the same details format).
func TestBGPEstablishedIsARecovery(t *testing.T) {
	raw := `{"data":[{"id":"x1","eventname":"bgp-peer-state-change","component":"VPN","severity_level":"major",
	 "entry_time":1793500000000,"system_ip":"10.255.255.81","host_name":"cEDGE-81",
	 "details":"host-name=cEDGE-81; peer=192.168.200.34; bgp-new-state=established; vpn-id=200"}]}`
	b, err := vmanageEventsTransform("t1", "i1", []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 1 || b.Events[0].NormalizedEventType != "bgp_adjacency_change_clear" || b.Events[0].Severity != "info" {
		t.Fatalf("established must be a recovery: %+v", b.Events)
	}
}

// TestInterfaceStateDirectionComesFromNewState: one rule covers both
// directions; up is a recovery, down a fault, and the interface is carried.
func TestInterfaceStateDirectionComesFromNewState(t *testing.T) {
	for _, tc := range []struct{ state, kind string }{
		{"down", "link_state_change"}, {"up", "link_state_change_clear"},
	} {
		raw := `{"data":[{"uuid":"u-` + tc.state + `","rule_name_display":"Interface_State_Change","type":"interface_state_change",
		 "component":"VPN","severity":"Critical","active":true,"entry_time":1793500000000,
		 "devices":[{"system-ip":"10.255.255.40"}],
		 "values":[{"host-name":"cEDGE-40","if-name":"GigabitEthernet2","new-state":"` + tc.state + `","site-id":"40"}]}]}`
		b, err := VManageTransformer{}.Transform("t1", "i1", []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		e := b.Events[0]
		if e.NormalizedEventType != tc.kind || e.InterfaceName != "GigabitEthernet2" || e.DeviceID != "10.255.255.40" {
			t.Errorf("new-state %s → kind %s iface %q device %q, want %s on GigabitEthernet2 of 10.255.255.40",
				tc.state, e.NormalizedEventType, e.InterfaceName, e.DeviceID, tc.kind)
		}
	}
}

// TestBGPStateNoLongerEmitsADuplicateTransition: a BGP change arrives as its
// own vendor event; the derived state transition must not emit it again.
func TestBGPStateNoLongerEmitsADuplicateTransition(t *testing.T) {
	if _, ok := sdwanStateEventType["bgp"]; ok {
		t.Fatal(`sdwanStateEventType["bgp"] would emit every BGP change a second time`)
	}
}

// TestNoMappedKindIsAnOrphan: every kind the table emits must be one the
// engine consumes — mapping an alarm to a kind the engine has never heard of
// just moves the orphan problem. The engine's vocabulary is pinned in E0
// (telemetry-catalog/source_equivalence.py); here the set is the kinds the
// table may legitimately use.
func TestNoMappedKindIsAnOrphan(t *testing.T) {
	allowed := map[string]bool{
		"controller_bfd_down": true, "controller_control_connection_loss": true,
		"bgp_adjacency_change": true, "ospf_adjacency_change": true, "link_state_change": true,
		"device_restart": true, "controller_policy_change": true, "transceiver_unsupported": true,
		// Owner 2026-11-25 (ENGINE_SEMVER 3.9.0): CPU / memory thresholds — the
		// kind the trap and syslog lanes already emit, held by the resource dwell.
		"device_resource_anomaly": true,
		// Significance PR 1: the activity kinds — registered with the engine as
		// emitted and intentionally blind (producers.py, coverage.py).
		kindLoginActivity: true, kindIPsecRekey: true, kindTLOCChange: true,
		kindControllerActivity: true, kindBFDAdminDown: true,
		// Tracker 532 b: the security kinds — received by the controller lane and
		// kept in corr_signals, never windowed (controller_events.py
		// CONTROLLER_SECURITY_KINDS).
		kindSecurityLoginFailure: true, kindSecurityAlarm: true,
	}
	securityKinds := map[string]bool{kindSecurityLoginFailure: true, kindSecurityAlarm: true}
	for n, k := range vmanageEventKinds {
		if securityKinds[k.Kind] != k.Security || (k.Security && (k.Activity || k.StateKind != "" || k.StateKey != "")) {
			t.Errorf("event %s: kind %s with Security=%v — a security kind must be marked Security, carry no state and not be activity", n, k.Kind, k.Security)
		}
	}
	for r, k := range vmanageAlarmKinds {
		if securityKinds[k.Kind] != k.Security || (k.Security && (k.StateKind != "" || k.Recovery || len(k.Up) > 0)) {
			t.Errorf("rule %s: kind %s with Security=%v — a security kind must be marked Security and carry no state or direction", r, k.Kind, k.Security)
		}
	}
	activityKinds := map[string]bool{kindLoginActivity: true, kindIPsecRekey: true, kindTLOCChange: true,
		kindControllerActivity: true, kindBFDAdminDown: true}
	for n, k := range vmanageEventKinds {
		if activityKinds[k.Kind] != k.Activity {
			t.Errorf("event %s: kind %s with Activity=%v — an activity kind must be marked Activity, and only one", n, k.Kind, k.Activity)
		}
		if k.AdminKind != "" && !activityKinds[k.AdminKind] {
			t.Errorf("event %s: admin kind %s is not an activity kind", n, k.AdminKind)
		}
	}
	for r, k := range vmanageAlarmKinds {
		if !allowed[k.Kind] {
			t.Errorf("rule %s maps to %s — not a kind the engine consumes", r, k.Kind)
		}
	}
	for n, k := range vmanageEventKinds {
		if !allowed[k.Kind] {
			t.Errorf("event %s maps to %s — not a kind the engine consumes", n, k.Kind)
		}
	}
}

// TestControlConnectionEventNamesTheLostController: a control-connection
// transition names its far end as `peer-system-ip` (BGP uses `peer`), and the
// engine's controller fan-in needs it to tell which session was lost.
//
// RECORDED (tracker 399, drill 2026-11-25 23:23:32Z: `clear sdwan control
// connections` on cEDGE-80): testdata/vmanage_20.6/events_control_connection.json.
// The real shape is the reverse of the constructed row this test used before:
// vManage 20.6.1 reports the transition FROM THE CONTROLLER that lost the session
// (system_ip = vSmart 10.255.255.2 / vManage 10.255.255.1, personality=vsmart|
// vmanage, peer-type=vedge — even for a cEdge) and names the EDGE as
// peer-system-ip. The edge reported no control-connection event of its own.
func TestControlConnectionEventNamesTheLostController(t *testing.T) {
	raw, err := os.ReadFile("testdata/vmanage_20.6/events_control_connection.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := vmanageEventsTransform("t1", "i1", raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 4 {
		t.Fatalf("want the 4 recorded transitions (vSmart + vManage, down + up), got %d", len(b.Events))
	}
	// Tracker 397 (owner decision 2026-11-28): the connector flips that shape
	// edge-centred — the event is ON the edge and names the controller it lost
	// (the reporter), with the controller's role as peer_type.
	reporters := map[string]string{"10.255.255.2": "vsmart", "10.255.255.1": "vmanage"}
	downs, ups := 0, 0
	lost := map[string]bool{}
	for _, e := range b.Events {
		if e.DeviceID != "10.255.255.80" {
			t.Errorf("event on %s: the session loss is the EDGE's (cEDGE-80, 10.255.255.80)", e.DeviceID)
		}
		role, ok := reporters[e.PeerID]
		if !ok {
			t.Errorf("PeerID = %q, want the controller that reported the lost session", e.PeerID)
		}
		lost[e.PeerID] = true
		if got := e.CorrelationHints["peer_type"]; got != role {
			t.Errorf("peer_type hint = %q, want the lost controller's role %q (its personality)", got, role)
		}
		if got := e.CorrelationHints["reported_by"]; got != e.PeerID {
			t.Errorf("reported_by = %q, want the reporting controller %q", got, e.PeerID)
		}
		if got := e.CorrelationHints["session_direction"]; got != "edge_lost_controller" {
			t.Errorf("session_direction = %q, want edge_lost_controller", got)
		}
		if e.DeviceName != "" {
			t.Errorf("DeviceName = %q: the recorded host-name is the controller's, it must not label the edge", e.DeviceName)
		}
		switch e.NormalizedEventType {
		case "controller_control_connection_loss":
			downs++
			if e.Severity != "high" {
				t.Errorf("a session going down is high, got %q", e.Severity)
			}
		case "controller_control_connection_loss_clear":
			ups++
			if e.CorrelationHints["transition"] != "recovery" {
				t.Errorf("new-state=up must be a recovery: %+v", e.CorrelationHints)
			}
		default:
			t.Errorf("kind %q, want the control-connection loss or its clear", e.NormalizedEventType)
		}
	}
	if downs != 2 || ups != 2 {
		t.Errorf("downs/ups = %d/%d, want 2/2", downs, ups)
	}
	if len(lost) != 2 {
		t.Errorf("the edge lost %d distinct controllers, want 2 (vSmart + vManage): %v", len(lost), lost)
	}
}

// TestEdgeReportedControlConnectionIsNotFlipped (tracker 397): an edge's own
// report (system_ip = the edge, peer-type = a controller role) is already
// edge-centred and keeps its shape; a controller↔controller session (vSmart
// losing vBond) is not an edge's loss and is not flipped either.
func TestEdgeReportedControlConnectionIsNotFlipped(t *testing.T) {
	raw := `{"data":[
	 {"id":"e1","eventname":"control-connection-state-change","component":"Control","entry_time":1795649018000,
	  "system_ip":"10.255.255.80","host_name":"cEDGE-80",
	  "details":"host-name=cEDGE-80; personality=vedge; peer-type=vsmart; peer-system-ip=10.255.255.2; new-state=down"},
	 {"id":"e2","eventname":"control-connection-state-change","component":"Control","entry_time":1795649018000,
	  "system_ip":"10.255.255.2","host_name":"vSmart",
	  "details":"host-name=vSmart; personality=vsmart; peer-type=vbond; peer-system-ip=10.255.255.3; new-state=down"}]}`
	b, err := vmanageEventsTransform("t1", "i1", []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 2 {
		t.Fatalf("want 2 events, got %d", len(b.Events))
	}
	for i, want := range []struct{ dev, peer, ptype string }{
		{"10.255.255.80", "10.255.255.2", "vsmart"},
		{"10.255.255.2", "10.255.255.3", "vbond"},
	} {
		e := b.Events[i]
		if e.DeviceID != want.dev || e.PeerID != want.peer || e.CorrelationHints["peer_type"] != want.ptype {
			t.Errorf("event %d = (%s, %s, %s), want unchanged (%s, %s, %s)", i, e.DeviceID, e.PeerID,
				e.CorrelationHints["peer_type"], want.dev, want.peer, want.ptype)
		}
		if _, ok := e.CorrelationHints["session_direction"]; ok {
			t.Errorf("event %d was flipped: %+v", i, e.CorrelationHints)
		}
	}
	if b.Events[0].DeviceName != "cEDGE-80" {
		t.Errorf("an edge's own report keeps its host name, got %q", b.Events[0].DeviceName)
	}
}

// TestControllerReportedSessionWithoutAValidEdgeIsNotFlipped: the flip needs a
// real edge address — a garbage peer-system-ip names nobody, so the event keeps
// its reported shape (untrusted controller output never invents an entity).
func TestControllerReportedSessionWithoutAValidEdgeIsNotFlipped(t *testing.T) {
	raw := `{"data":[{"id":"g1","eventname":"control-connection-state-change","component":"Control",
	  "entry_time":1795649018000,"system_ip":"10.255.255.2","host_name":"vSmart",
	  "details":"personality=vsmart; peer-type=vedge; peer-system-ip=not-an-ip; new-state=down"}]}`
	b, err := vmanageEventsTransform("t1", "i1", []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if e := b.Events[0]; e.DeviceID != "10.255.255.2" || e.CorrelationHints["session_direction"] != "" {
		t.Errorf("flipped on an invalid edge address: %+v", e)
	}
}

// TestControllerReportedOMPSessionIsFlipped (coverage audit D2): the RECORDED
// omp-peer-state-change shape (lab vManage 20.6.1, netops.corr_signals
// 2026-11-23..12-02): reported by the vSmart, the far end in `peer`, the new
// state in `peer-new-state`, no peer-type. The test this replaces encoded a
// constructed payload (`peer-system-ip`, `new-state`) the controller never sent,
// so every recorded report — ups included — was a "high" loss bound to the vSmart.
//
// Tracker 532 e: the flip is to the EDGE only when the peer is known to be an
// edge — here from the inventory stream (/dataservice/device row of the lab's
// vEdge-20, 10.255.255.20, device-type vedge).
const ompRecordedRows = `{"data":[
	 {"id":"o1","eventname":"omp-peer-state-change","component":"OMP","severity_level":"major","device_type":"vsmart",
	  "entry_time":1796342718000,"system_ip":"10.255.255.2","host_name":"vSmart",
	  "details":"host-name=vSmart; peer=%[1]s; peer-new-state=down"},
	 {"id":"o2","eventname":"omp-peer-state-change","component":"OMP","severity_level":"major","device_type":"vsmart",
	  "entry_time":1796342728000,"system_ip":"10.255.255.2","host_name":"vSmart",
	  "details":"host-name=vSmart; peer=%[1]s; peer-new-state=handshake-in-gr"},
	 {"id":"o3","eventname":"omp-peer-state-change","component":"OMP","severity_level":"major","device_type":"vsmart",
	  "entry_time":1796342738000,"system_ip":"10.255.255.2","host_name":"vSmart",
	  "details":"host-name=vSmart; peer=%[1]s; peer-new-state=up"}]}`

var ompWantKinds = []struct{ kind, sev string }{
	{"controller_control_connection_loss", "high"},
	{"controller_activity", "info"}, // mid-handshake: neither a loss nor a recovery
	{"controller_control_connection_loss_clear", "info"},
}

// inventoryRow is one /dataservice/device row in the shape the inventory stream
// reads (vmanageInventoryTransform).
func inventoryRow(systemIP, host, deviceType string) string {
	return fmt.Sprintf(`{"system-ip":%q,"host-name":%q,"device-type":%q,"reachability":"reachable","site-id":"1"}`,
		systemIP, host, deviceType)
}

func TestControllerReportedOMPSessionIsFlipped(t *testing.T) {
	tr := NewVManageAutoTransformer()
	inv := `{"data":[` + inventoryRow("10.255.255.20", "vEdge-20", "vedge") + `]}`
	if _, err := tr.TransformStream("t1", "i1", "inventory", []byte(inv)); err != nil {
		t.Fatal(err)
	}
	b, err := tr.TransformStream("t1", "i1", "events", []byte(fmt.Sprintf(ompRecordedRows, "10.255.255.20")))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 3 {
		t.Fatalf("want 3 events, got %d", len(b.Events))
	}
	for i, w := range ompWantKinds {
		e := b.Events[i]
		if e.NormalizedEventType != w.kind || e.Severity != w.sev {
			t.Errorf("event %d → %s/%s, want %s/%s", i, e.NormalizedEventType, e.Severity, w.kind, w.sev)
		}
		// Bound to the EDGE that lost the vSmart, not to the vSmart.
		if e.DeviceID != "10.255.255.20" || e.PeerID != "10.255.255.2" ||
			e.CorrelationHints["peer_type"] != "vsmart" || e.CorrelationHints["reported_by"] != "10.255.255.2" ||
			e.CorrelationHints["session_direction"] != "edge_lost_controller" {
			t.Errorf("event %d not edge-centred: dev=%s peer=%s hints=%v", i, e.DeviceID, e.PeerID, e.CorrelationHints)
		}
	}
	// An OMP report with no usable peer address names nobody: unflipped.
	raw := `{"data":[{"id":"o4","eventname":"omp-peer-state-change","component":"OMP","device_type":"vsmart",
	  "entry_time":1796342738000,"system_ip":"10.255.255.2","details":"peer=not-an-ip; peer-new-state=down"}]}`
	b, err = vmanageEventsTransform("t1", "i1", []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if e := b.Events[0]; e.DeviceID != "10.255.255.2" || e.CorrelationHints["session_direction"] != "" {
		t.Errorf("flipped on an invalid peer: %+v", e)
	}
}

// TestVSmartToVSmartOMPLossIsNotAnEdgeLoss (tracker 532 e): a vSmart also peers
// OMP with the overlay's other vSmarts. The same recorded report shape naming a
// peer the connector knows to be a vSmart is a controller↔controller session:
// it stays on the reporting vSmart, names the other vSmart as its peer with that
// vSmart's own role, and is never labelled edge_lost_controller. The peer's type
// comes from what the connector already learnt — the inventory stream, or the
// peer's own event rows in the same poll.
func TestVSmartToVSmartOMPLossIsNotAnEdgeLoss(t *testing.T) {
	check := func(t *testing.T, b Batch) {
		t.Helper()
		var omp []ControllerEvent
		for _, e := range b.Events {
			if e.EventType == "omp-peer-state-change" {
				omp = append(omp, e)
			}
		}
		if len(omp) != 3 {
			t.Fatalf("want 3 OMP events, got %d", len(omp))
		}
		for i, w := range ompWantKinds {
			e := omp[i]
			if e.NormalizedEventType != w.kind || e.Severity != w.sev {
				t.Errorf("event %d → %s/%s, want %s/%s", i, e.NormalizedEventType, e.Severity, w.kind, w.sev)
			}
			if e.DeviceID != "10.255.255.2" || e.PeerID != "10.255.255.3" ||
				e.CorrelationHints["peer_type"] != "vsmart" ||
				e.CorrelationHints["session_direction"] != "controller_lost_controller" ||
				e.CorrelationHints["reported_by"] != "" || e.CorrelationHints["system_ip"] != "10.255.255.2" {
				t.Errorf("event %d: dev=%s peer=%s hints=%v — want it on the reporting vSmart, peer the other vSmart",
					i, e.DeviceID, e.PeerID, e.CorrelationHints)
			}
		}
	}
	t.Run("type from the inventory stream", func(t *testing.T) {
		tr := NewVManageAutoTransformer()
		inv := `{"data":[` + inventoryRow("10.255.255.2", "vSmart", "vsmart") + "," +
			inventoryRow("10.255.255.3", "vSmart-2", "vsmart") + `]}`
		if _, err := tr.TransformStream("t1", "i1", "inventory", []byte(inv)); err != nil {
			t.Fatal(err)
		}
		b, err := tr.TransformStream("t1", "i1", "events", []byte(fmt.Sprintf(ompRecordedRows, "10.255.255.3")))
		if err != nil {
			t.Fatal(err)
		}
		check(t, b)
	})
	t.Run("type from the peer's own event in the same poll", func(t *testing.T) {
		rows := strings.TrimSuffix(fmt.Sprintf(ompRecordedRows, "10.255.255.3"), "]}") +
			`,{"id":"p1","eventname":"cpu-usage","component":"System","device_type":"vsmart","entry_time":1796342700000,` +
			`"system_ip":"10.255.255.3","details":"host-name=vSmart-2; warning=System cpu usage back to normal level"}]}`
		b, err := vmanageEventsTransform("t1", "i1", []byte(rows), nil)
		if err != nil {
			t.Fatal(err)
		}
		check(t, b)
	})
	t.Run("another tenant's inventory is not this tenant's", func(t *testing.T) {
		// §3a: the type memory is keyed by tenant AND integration.
		tr := NewVManageAutoTransformer()
		inv := `{"data":[` + inventoryRow("10.255.255.3", "vSmart-2", "vsmart") + `]}`
		for _, ti := range [][2]string{{"t2", "i1"}, {"t1", "i2"}} {
			if _, err := tr.TransformStream(ti[0], ti[1], "inventory", []byte(inv)); err != nil {
				t.Fatal(err)
			}
		}
		b, err := tr.TransformStream("t1", "i1", "events", []byte(fmt.Sprintf(ompRecordedRows, "10.255.255.3")))
		if err != nil {
			t.Fatal(err)
		}
		if got := b.Events[0].CorrelationHints["session_direction"]; got != "peer_lost_controller" {
			t.Errorf("session_direction = %q: another tenant's / integration's inventory must not type this peer", got)
		}
	})
}

// TestOMPPeerOfUnknownRoleIsNotClaimedAnEdge (tracker 532 e): with no inventory
// and no event of the peer, the role is unknown. The binding stays as before
// (the recorded shape is an edge peer, and moving it on an unknown would split
// one session's reports), but the label claims only what is known.
func TestOMPPeerOfUnknownRoleIsNotClaimedAnEdge(t *testing.T) {
	b, err := vmanageEventsTransform("t1", "i1", []byte(fmt.Sprintf(ompRecordedRows, "10.255.255.20")), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range b.Events {
		if e.DeviceID != "10.255.255.20" || e.PeerID != "10.255.255.2" ||
			e.CorrelationHints["session_direction"] != "peer_lost_controller" {
			t.Errorf("event %d: dev=%s peer=%s hints=%v", i, e.DeviceID, e.PeerID, e.CorrelationHints)
		}
	}
}

func TestRoleMemoryIsBounded(t *testing.T) {
	m := newVMRoleMemory(2)
	m.learn("t", "i", "10.0.0.1", "vedge")
	m.learn("t", "i", "10.0.0.2", "vsmart")
	m.learn("t", "i", "10.0.0.3", "vsmart") // past the cap: not learnt
	m.learn("t", "i", "10.0.0.1", "vsmart") // a known address still updates
	m.learn("t", "i", "10.0.0.4", "not one word!")
	if m.deviceType("t", "i", "10.0.0.3") != "" || m.deviceType("t", "i", "10.0.0.1") != "vsmart" ||
		m.deviceType("t", "i", "10.0.0.2") != "vsmart" {
		t.Errorf("memory = %v", m.m)
	}
	var nilMem *vmRoleMemory
	nilMem.learn("t", "i", "10.0.0.1", "vedge")
	if nilMem.deviceType("t", "i", "10.0.0.1") != "" {
		t.Error("a nil memory knows nothing")
	}
}

// TestSecurityEventsAndAlarmsNeverReachTheEngineAsFaults (tracker 532 b; owner
// rule 2026-12-02, reaffirmed 2026-12-05: no security signal feeds the
// correlation engine). A failed AAA login (event), a UTD / zone-firewall / AAA
// admin alarm, and a failed login in the audit log each take a closed security
// kind with no state fact and a supporting role; the engine's controller lane
// keeps them in corr_signals and out of every window (controller_events.py
// CONTROLLER_SECURITY_KINDS, test_controller_security_kinds_532.py). Before it
// `system-aaa-login-fail` was controller_alarm at high and could open an object
// alone. The event names were seen on the lab (significance PR 1 sweep); the
// details here are constructed — no payload is recorded under testdata.
func TestSecurityEventsAndAlarmsNeverReachTheEngineAsFaults(t *testing.T) {
	ev := `{"data":[{"id":"s1","eventname":"system-aaa-login-fail","component":"System","severity_level":"major",
	  "device_type":"vedge","entry_time":1796342718000,"system_ip":"10.255.255.20","details":"host-name=vEdge-20; user-name=bob"}]}`
	b, err := vmanageEventsTransform("t1", "i1", []byte(ev), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 1 || len(b.States) != 0 {
		t.Fatalf("events/states = %d/%d, want 1/0", len(b.Events), len(b.States))
	}
	if e := b.Events[0]; e.NormalizedEventType != kindSecurityLoginFailure || e.EvidenceRole != RoleSupporting ||
		e.CorrelationHints["significance"] != "security" || e.Severity != "high" || e.DeviceID != "10.255.255.20" {
		t.Errorf("aaa login failure → %+v", e)
	}
	// Every security rule of the recorded vocabulary, as an alarm row.
	var rules []string
	for r, k := range vmanageAlarmKinds {
		if k.Security {
			rules = append(rules, r)
		}
	}
	if len(rules) != 15 {
		t.Fatalf("want the 15 security rules (14 UTD / ZBFW + aaa_Admin_Password_Change), got %d", len(rules))
	}
	for _, r := range rules {
		raw := fmt.Sprintf(`{"data":[{"uuid":"u-%[1]s","rule_name_display":%[1]q,"component":"Security","severity":"Critical",
		  "entry_time":1796342718000,"active":true,"devices":[{"system-ip":"10.255.255.20"}]}]}`, r)
		b, err := VManageTransformer{}.Transform("t1", "i1", []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Events) != 1 || len(b.States) != 0 {
			t.Fatalf("%s: events/states = %d/%d, want 1/0", r, len(b.Events), len(b.States))
		}
		if e := b.Events[0]; e.NormalizedEventType != kindSecurityAlarm || e.EvidenceRole != RoleSupporting ||
			e.CorrelationHints["significance"] != "security" || e.Severity != "crit" {
			t.Errorf("%s → %s/%s/%s hints=%v", r, e.NormalizedEventType, e.Severity, e.EvidenceRole, e.CorrelationHints)
		}
	}
	// A generic sender may state a security kind; it is kept, not refused.
	if genericKind("security_alarm") != kindSecurityAlarm || genericKind("security_login_failure") != kindSecurityLoginFailure {
		t.Error("the generic vocabulary must accept the security kinds")
	}
}

// TestDataBlockHousekeepingIsActivity (tracker 532 c): vManage's own data-block
// create / delete events state no condition of the managed network. They were
// controller_alarm warn; they are controller_activity at info, never a fault.
// The names were seen on the lab (significance PR 1 sweep); the details here are
// constructed — no payload is recorded under testdata.
func TestDataBlockHousekeepingIsActivity(t *testing.T) {
	raw := `{"data":[
	 {"id":"d1","eventname":"data-block-create","component":"System","severity_level":"medium","device_type":"vmanage",
	  "entry_time":1796342718000,"system_ip":"10.255.255.1","details":"host-name=vManage"},
	 {"id":"d2","eventname":"data-block-delete","component":"System","severity_level":"medium","device_type":"vmanage",
	  "entry_time":1796342719000,"system_ip":"10.255.255.1","details":"host-name=vManage"}]}`
	b, err := vmanageEventsTransform("t1", "i1", []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 2 || len(b.States) != 0 {
		t.Fatalf("events/states = %d/%d, want 2/0", len(b.Events), len(b.States))
	}
	for _, e := range b.Events {
		if e.NormalizedEventType != kindControllerActivity || e.Severity != "info" || e.EvidenceRole != RoleSupporting ||
			e.CorrelationHints["significance"] != "activity" {
			t.Errorf("%s → %s/%s/%s", e.EventType, e.NormalizedEventType, e.Severity, e.EvidenceRole)
		}
	}
}

// TestRecordedActivityEventsAreNotFaults (significance PR 1, coverage audit D1):
// each event below is RECORDED on the lab (netops.corr_signals, details copied
// verbatim). Before PR 1 the substring fallback made the TLOC change a
// control-connection loss, the rekey a tunnel fault, omp-policy and
// omp-number-of-vsmarts-change control-connection losses, and the rest
// controller_alarm at vManage's severity. Each is now its activity kind at info.
func TestRecordedActivityEventsAreNotFaults(t *testing.T) {
	rows := []struct{ name, comp, sev, details, kind string }{
		{"control-connection-tloc-ip-change", "Control", "medium", "host-name=vEdge-20; personality=vedge; old-public-ip=200.20.2.20; old-public-port=12386; new-public-ip=200.20.2.20; new-public-port=12406", kindTLOCChange},
		{"tunnel-ipsec-rekey", "Control", "medium", "host-name=vEdge-20; personality=vedge; color=mpls", kindIPsecRekey},
		{"system-login-change", "System", "medium", "host-name=vEdge-100; user-name=admin; user-id=-12044", kindLoginActivity},
		{"system-logout-change", "System", "medium", "host-name=vEdge-100; user-name=admin; user-id=-12044", kindLoginActivity},
		{"omp-policy", "OMP", "major", "host-name=vEdge-20; policy=add; vsmart-peer=10.255.255.2", kindControllerActivity},
		{"omp-number-of-vsmarts-change", "OMP", "major", "host-name=cEDGE-80; number-of-vsmarts=1", kindControllerActivity},
		{"fib-update", "VPN", "medium", "host-name=vEdge-52; vpn-id=0; address-family-type=ipv4; fib-last-update-time=2026-12-04T20:10:48+00:00", kindControllerActivity},
		{"fib-updates", "VPN", "medium", "host-name=cEDGE-80; address-family-type=fib-updates-af-ipv4; fib-last-update-time=2026-12-01T22:35:32.625+00:00", kindControllerActivity},
	}
	type row struct {
		ID         string `json:"id"`
		EventName  string `json:"eventname"`
		Component  string `json:"component"`
		Severity   string `json:"severity_level"`
		EntryTime  string `json:"entry_time"`
		SystemIP   string `json:"system_ip"`
		Details    string `json:"details"`
		DeviceType string `json:"device_type"`
	}
	var data []row
	for i, r := range rows {
		data = append(data, row{ID: "a" + strings.Repeat("x", i+1), EventName: r.name, Component: r.comp, Severity: r.sev,
			EntryTime: "1796342718000", SystemIP: "10.255.255.20", Details: r.details, DeviceType: "vedge"})
	}
	raw, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		t.Fatal(err)
	}
	b, err := vmanageEventsTransform("t1", "i1", raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != len(rows) || len(b.States) != 0 {
		t.Fatalf("events/states = %d/%d, want %d/0", len(b.Events), len(b.States), len(rows))
	}
	for i, r := range rows {
		e := b.Events[i]
		if e.NormalizedEventType != r.kind || e.Severity != "info" || e.EvidenceRole != RoleSupporting ||
			e.CorrelationHints["significance"] != "activity" {
			t.Errorf("%s → %s/%s/%s hints=%v, want %s/info/supporting activity", r.name, e.NormalizedEventType,
				e.Severity, e.EvidenceRole, e.CorrelationHints, r.kind)
		}
		if e.DeviceID != "10.255.255.20" || e.CorrelationHints["session_direction"] != "" {
			t.Errorf("%s: activity is bound to its own device, unflipped: %+v", r.name, e)
		}
	}
}

// TestBFDAdminDownIsNotAFailure: RFC 5880 §4.1 / §6.2 — AdminDown is a session
// an operator took down. The recorded bfd-state-change shape (lab cEDGE-60)
// with new-state=admin-down is activity; down stays the fault, up its clear,
// and a state in between (init) is neither.
func TestBFDAdminDownIsNotAFailure(t *testing.T) {
	const det = "host-name=cEDGE-60; src-ip=200.60.1.60; dst-ip=200.40.1.40; proto=ipsec; src-port=12346; dst-port=12346; local-system-ip=10.255.255.60; local-color=biz-internet; remote-system-ip=10.255.255.40; remote-color=biz-internet; new-state=%s; deleted=false; flap-reason=na"
	for state, want := range map[string]struct{ kind, sev string }{
		"down":       {"controller_bfd_down", "high"},
		"up":         {"controller_bfd_down_clear", "info"},
		"admin-down": {kindBFDAdminDown, "info"},
		"AdminDown":  {kindBFDAdminDown, "info"},
		"init":       {kindControllerActivity, "info"},
	} {
		raw, err := json.Marshal(map[string]any{"data": []map[string]string{{
			"id": "b-" + state, "eventname": "bfd-state-change", "component": "BFD", "severity_level": "major",
			"entry_time": "1796342718000", "system_ip": "10.255.255.60", "device_type": "vedge",
			"details": strings.ReplaceAll(det, "%s", state),
		}}})
		if err != nil {
			t.Fatal(err)
		}
		b, err := vmanageEventsTransform("t1", "i1", raw, nil)
		if err != nil || len(b.Events) != 1 {
			t.Fatalf("%s: %v %+v", state, err, b)
		}
		if e := b.Events[0]; e.NormalizedEventType != want.kind || e.Severity != want.sev {
			t.Errorf("new-state=%s → %s/%s, want %s/%s", state, e.NormalizedEventType, e.Severity, want.kind, want.sev)
		}
	}
}

// TestPolledBFDAdminDownIsActivity: the polled BFD session table reads an
// admin-down session as admin-down (not down), and its transitions are
// activity, never controller_bfd_down.
func TestPolledBFDAdminDownIsActivity(t *testing.T) {
	if got := vmBFDState("admin-down"); got != bfdStateAdminDown {
		t.Errorf("vmBFDState(admin-down) = %q", got)
	}
	if got := vmBFDState("inactive"); got != bfdStateAdminDown { // an idle tunnel built on demand
		t.Errorf("vmBFDState(inactive) = %q", got)
	}
	if got := vmBFDState("down"); got != "down" {
		t.Errorf("vmBFDState(down) = %q", got)
	}
	if got := vmBFDState("up"); got != "up" {
		t.Errorf("vmBFDState(up) = %q", got)
	}
	rec := StateRecord{StateKind: "bfd", EntityKey: "k", DeviceID: "10.255.255.60"}
	spec := ConnectorSpec{SourceSystem: "vmanage"}
	for _, c := range []struct{ from, to, kind, sev string }{
		{"up", bfdStateAdminDown, kindBFDAdminDown, "info"},
		{bfdStateAdminDown, "down", kindBFDAdminDown, "info"}, // released: the first step back up
		{bfdStateAdminDown, "up", "controller_bfd_down_clear", "info"},
		{"up", "down", "controller_bfd_down", "high"},
	} {
		evs := SDWANStateChangeEvents(spec, "t1", "i1", []StateChange{{Record: rec, From: c.from, To: c.to}})
		if len(evs) != 1 || evs[0].NormalizedEventType != c.kind || evs[0].Severity != c.sev {
			t.Errorf("%s → %s: %+v, want %s/%s", c.from, c.to, evs, c.kind, c.sev)
		}
	}
}

// TestBGPPeerStillWinsOverPeerSystemIP: the fallback is a fallback — a BGP
// event's own `peer` keeps naming the session.
func TestBGPPeerStillWinsOverPeerSystemIP(t *testing.T) {
	raw := `{"data":[{"id":"x2","eventname":"bgp-peer-state-change","component":"VPN","severity_level":"major",
	 "entry_time":1793500000000,"system_ip":"10.255.255.81","host_name":"cEDGE-81",
	 "details":"peer=192.168.200.34; peer-system-ip=10.9.9.9; bgp-new-state=idle"}]}`
	b, err := vmanageEventsTransform("t1", "i1", []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Events[0].PeerID; got != "192.168.200.34" {
		t.Errorf("PeerID = %q, want the BGP peer", got)
	}
	if _, ok := b.Events[0].CorrelationHints["peer_type"]; ok {
		t.Errorf("no peer-type in the details must leave no hint")
	}
}

func TestVmPeerTypeIsOneShortWord(t *testing.T) {
	for in, want := range map[string]string{
		"vsmart": "vsmart", " VBond ": "vbond", "vmanage": "vmanage", "": "",
		"v smart": "", "<script>": "", strings.Repeat("a", 25): "", "3": "3",
	} {
		if got := vmPeerType(in); got != want {
			t.Errorf("vmPeerType(%q) = %q, want %q", in, got, want)
		}
	}
}
