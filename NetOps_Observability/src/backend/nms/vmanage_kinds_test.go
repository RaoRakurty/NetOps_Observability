// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"encoding/json"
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
	for r := range vmanageAlarmKinds {
		if !contains(rules, r) {
			t.Errorf("mapped rule %q is not in the recorded 20.6 vocabulary — a typo maps nothing", r)
		}
	}
	for r := range vmanageUnclassifiedAlarms {
		if !contains(rules, r) {
			t.Errorf("unclassified rule %q is not in the recorded 20.6 vocabulary", r)
		}
	}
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
// or a cleared alarm is a recovery (the engine's _clear convention).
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

// TestControllerReportedOMPSessionIsFlipped: omp-peer-state-change from the
// vSmart names the edge the same way and is flipped the same way.
func TestControllerReportedOMPSessionIsFlipped(t *testing.T) {
	raw := `{"data":[{"id":"o1","eventname":"omp-peer-state-change","component":"OMP",
	  "entry_time":1795649018000,"system_ip":"10.255.255.2","host_name":"vSmart",
	  "details":"personality=vsmart; peer-type=vedge; peer-system-ip=10.255.255.80; new-state=down"}]}`
	b, err := vmanageEventsTransform("t1", "i1", []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	e := b.Events[0]
	if e.DeviceID != "10.255.255.80" || e.PeerID != "10.255.255.2" || e.CorrelationHints["peer_type"] != "vsmart" {
		t.Errorf("OMP session not flipped edge-centred: dev=%s peer=%s hints=%v", e.DeviceID, e.PeerID, e.CorrelationHints)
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
