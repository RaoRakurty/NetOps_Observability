// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"encoding/json"
	"testing"
)

// Significance PR 1 (owner 2026-12-05): Catalyst Center, Meraki, NDFC, Prime and
// Versa give an alarm a specific kind only from their keyed tables, on the
// vendor's stable type identifier. Text — the alarm's name, message or an
// unlisted identifier — yields only controller_alarm. Doc-claimed: no payload
// from these controllers has been recorded; the keyed rows are the identifiers
// their documented fixtures carry.

// faultWords is alarm text that the retired substring guess turned into a fault
// kind (E2b): each phrase below used to become a BGP / OSPF / IS-IS / link /
// reachability / restart / tunnel / optic / policy kind.
var faultWords = []string{
	"BGP peer 10.0.0.1 went down", "bgp_down", "OSPF neighbor 10.1.1.2 lost",
	"IS-IS adjacency down on Eth1/1", "EIGRP neighbor 10.2.2.2 down",
	"Device rebooted", "Switch reloaded unexpectedly", "Interface GigabitEthernet1/0/1 down",
	"Uplink port 49 down", "Unsupported SFP inserted on port 3", "Device went down",
	"device unreachable", "tunnel down", "sdwan tunnel down", "SLA violation",
	"Configuration archive changed", "settings changed", "provisioning", "policy push",
	"control connection tloc change", "omp peer down", "bfd session down",
	"wan_connectivity_lost", "uplink_status_changed", "gateway_down", "LINK DOWN",
	"link_down_on_port", "device_unreachable_now", "sdwanTunnelDownAlarm",
}

// TestTextNeverYieldsAFaultKind: for every connector, alarm text and unlisted
// identifiers yield controller_alarm, never a specific kind, and no state fact.
func TestTextNeverYieldsAFaultKind(t *testing.T) {
	for _, text := range faultWords {
		if k := merakiNormType(text); k != "controller_alarm" {
			t.Errorf("Meraki %q → %s, want controller_alarm", text, k)
		}
		if k, st := ndfcNormType(text, false); k != "controller_alarm" || st != "" {
			t.Errorf("NDFC %q → %s/%s, want controller_alarm", text, k, st)
		}
		if k, st := primeNormType(text); k != "controller_alarm" || st != "" {
			t.Errorf("Prime %q → %s/%s, want controller_alarm", text, k, st)
		}
		if k, st := versaNormType(text); k != "controller_alarm" || st != "" {
			t.Errorf("Versa %q → %s/%s, want controller_alarm", text, k, st)
		}
		if k := genericKind(text); k != "controller_alarm" {
			t.Errorf("generic %q → %s, want controller_alarm", text, k)
		}
		if k, ok := vmanageAlarmKind(text); ok {
			t.Errorf("vManage alarm rule %q → %s, want unkeyed", text, k.Kind)
		}
		if k, _, ok := vmanageEventKind(text, map[string]string{"new-state": "down"}); ok {
			t.Errorf("vManage event %q → %s, want unkeyed", text, k.Kind)
		}
	}
	if k, st := vmanageUnkeyed(); k != "controller_alarm" || st != "" {
		t.Errorf("vManage unkeyed → %s/%s", k, st)
	}
}

// TestKeyedRowsMatchExactIdentifiers: a keyed row matches its identifier
// exactly (case and surrounding space aside), not as a substring.
func TestKeyedRowsMatchExactIdentifiers(t *testing.T) {
	cases := []struct {
		name, kind, state string
		got               func() (string, string)
	}{
		{"Meraki wan_1_down", "link_state_change", "", func() (string, string) { return merakiNormType(" WAN_1_DOWN "), "" }},
		{"NDFC LINK_DOWN", "link_state_change", "intf_oper", func() (string, string) { return ndfcNormType("LINK_DOWN", false) }},
		{"Prime DEVICE_UNREACHABLE", "controller_device_unreachable", "reachability", func() (string, string) { return primeNormType("DEVICE_UNREACHABLE") }},
		{"Versa sdwan-datapath-down", "controller_tunnel_state", "tunnel", func() (string, string) { return versaNormType("SDWAN-datapath-down ") }},
		// The structured policyChange flag still decides, whatever the type.
		{"NDFC policyChange", "controller_policy_change", "", func() (string, string) { return ndfcNormType("anything", true) }},
	}
	for _, c := range cases {
		k, st := c.got()
		if k != c.kind || st != c.state {
			t.Errorf("%s → %s/%s, want %s/%s", c.name, k, st, c.kind, c.state)
		}
	}
	// A keyed identifier inside a longer one is not that identifier.
	for _, id := range []string{"wan_1_down_again", "x_link_down", "device_unreachable_2", "sdwan-datapath-down-cleared"} {
		if k := merakiNormType(id); k != "controller_alarm" {
			t.Errorf("Meraki %q → %s", id, k)
		}
		if k, _ := ndfcNormType(id, false); k != "controller_alarm" {
			t.Errorf("NDFC %q → %s", id, k)
		}
		if k, _ := primeNormType(id); k != "controller_alarm" {
			t.Errorf("Prime %q → %s", id, k)
		}
		if k, _ := versaNormType(id); k != "controller_alarm" {
			t.Errorf("Versa %q → %s", id, k)
		}
	}
}

// TestKeyedTablesUseOnlyKnownKinds: every keyed row emits a kind the engine
// binds (src/correlation/controller_events.py) — mapping to a kind it has never
// heard of just moves the orphan problem.
func TestKeyedTablesUseOnlyKnownKinds(t *testing.T) {
	for name, table := range map[string]map[string]alarmKind{
		"meraki": merakiAlertKinds, "ndfc": ndfcEventKinds, "prime": primeEventKinds, "versa": versaDirectorAlarmKinds, "prisma": prismaAlarmKinds,
	} {
		for id, k := range table {
			if !genericKinds[k.Kind] || k.Kind == "controller_alarm" {
				t.Errorf("%s row %q → %s: not a specific kind the engine binds", name, id, k.Kind)
			}
			if got, ok := keyedAlarmKind(table, id); !ok || got != k {
				t.Errorf("%s row %q is not reachable by its own key (keys must be lower-case)", name, id)
			}
		}
	}
}

func TestAlarmTextIsRecovery(t *testing.T) {
	for text, want := range map[string]bool{
		"WAN 1 connectivity restored": true,
		"Interface Gi1 up":            true,
		"BGP session established":     true,
		"Device came online":          true,
		"WAN 1 connectivity lost":     false,
		"Uplink went down":            false,
		"Uplink status changed":       false, // "uplink" is not "up"
		"Port came up then went down": false, // a fault wins
		"Configuration changed":       false,
	} {
		if got := alarmTextIsRecovery(text); got != want {
			t.Errorf("alarmTextIsRecovery(%q) = %v, want %v", text, got, want)
		}
	}
}

func merakiAlert(t *testing.T, typeID, typeText string) ControllerEvent {
	t.Helper()
	raw, err := json.Marshal(map[string]string{
		"alertId": "a-" + typeID, "alertType": typeText, "alertTypeId": typeID,
		"deviceSerial": "Q234-ABCD-5678", "networkId": "N_1", "alertLevel": "critical",
		"occurredAt": "2026-11-02T10:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := MerakiTransformer{}.Transform("t1", "i1", raw)
	if err != nil || len(b.Events) != 1 {
		t.Fatalf("transform %s: %v %+v", typeID, err, b)
	}
	return b.Events[0]
}

// TestMerakiAlertKinds: the keyed uplink loss is a LINK fault (not a dead
// device, E2b); text-shaped identifiers the table does not list are generic.
func TestMerakiAlertKinds(t *testing.T) {
	cases := []struct{ id, text, kind, sev string }{
		{"wan_1_down", "WAN 1 connectivity lost", "link_state_change", "crit"},
		// Unlisted: once a link fault, a dead device and a policy change by guess.
		{"uplink_status_changed", "Uplink status changed", "controller_alarm", "crit"},
		{"gateway_down", "Device went down", "controller_alarm", "crit"},
		{"settings_changed", "Settings changed", "controller_alarm", "crit"},
		{"bgp_down", "BGP peer down", "controller_alarm", "crit"},
	}
	for _, c := range cases {
		e := merakiAlert(t, c.id, c.text)
		if e.NormalizedEventType != c.kind || e.Severity != c.sev {
			t.Errorf("%q → %s/%s, want %s/%s", c.id, e.NormalizedEventType, e.Severity, c.kind, c.sev)
		}
	}
}

// TestGenericKindIsAClosedVocabulary: a generic sender's stated kind is kept
// only when the engine binds it (or its clear); anything else is generic.
func TestGenericKindIsAClosedVocabulary(t *testing.T) {
	for stated, want := range map[string]string{
		"link_state_change":          "link_state_change",
		" BGP_Adjacency_Change ":     "bgp_adjacency_change",
		"controller_bfd_down_clear":  "controller_bfd_down_clear",
		"ipsec_rekey":                "ipsec_rekey",
		"":                           "controller_alarm",
		"probe_loss":                 "controller_alarm", // another lane's kind
		"link_state_changes":         "controller_alarm",
		"my_custom_outage":           "controller_alarm",
		"controller_alarm":           "controller_alarm",
		"security_signal":            "controller_alarm",
		"link_state_change_clear_up": "controller_alarm",
	} {
		if got := genericKind(stated); got != want {
			t.Errorf("genericKind(%q) = %q, want %q", stated, got, want)
		}
	}
}
