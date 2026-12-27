// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package portalarm

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var (
	t0   = time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	port = Port{"t1", "leaf-9", "Ethernet1/12"}
	good = Facts{Monitored: Yes, AdminUp: Yes, Redundant: No}
)

func at(min float64) time.Time { return t0.Add(time.Duration(min * float64(time.Minute))) }
func ev(kind string, min float64) Event {
	return Event{Port: port, ID: fmt.Sprintf("%s-%v", kind, min), Kind: kind, At: at(min), Clear: kind == "clear"}
}

func with(f Facts, change func(*Facts)) Facts { change(&f); return f }

func TestDecide(t *testing.T) {
	light := "link_down_no_light"
	for _, tc := range []struct {
		name   string
		events []Event
		facts  Facts
		now    float64
		want   Action
		reason string
	}{
		{"one loss of light is enough", []Event{ev(light, 0)}, good, 3, Raise, "without a recorded recovery"},
		{"a PCS fault too", []Event{ev("pcs_local_fault", 0)}, good, 3, Raise, ""},
		{"not before two minutes", []Event{ev(light, 0)}, good, 1, Wait, "two minutes"},
		{"recovered in time", []Event{ev(light, 0), ev("clear", 1)}, good, 5, None, "recovered"},
		{"silence is no recovery", []Event{ev(light, 0)}, good, 24 * 60, Raise, ""},
		{"three short faults", []Event{ev(light, 0), ev("clear", .5), ev(light, 2), ev("clear", 2.5), ev(light, 4), ev("clear", 4.5)}, good, 5, Raise, "repeatedly"},
		{"two short faults", []Event{ev(light, 0), ev("clear", .5), ev(light, 2), ev("clear", 2.5)}, good, 5, None, "recovered"},
		{"administratively down", []Event{ev(light, 0)}, with(good, func(f *Facts) { f.AdminUp = No }), 5, None, "administratively"},
		{"not monitored", []Event{ev(light, 0)}, with(good, func(f *Facts) { f.Monitored = No }), 5, None, "not monitored"},
		{"unknown facts never silence", []Event{ev(light, 0)}, Facts{}, 5, Raise, ""},
		{"redundancy never silences", []Event{ev(light, 0)}, with(good, func(f *Facts) { f.Redundant = Yes }), 5, Raise, ""},
		{"maintenance holds the notification", []Event{ev(light, 0)}, with(good, func(f *Facts) { f.Maintenance = true }), 5, Hold, "still there"},
		{"an open alert gets the evidence", []Event{ev(light, 0)}, with(good, func(f *Facts) { f.OpenAlert = "InterfaceDown|x" }), 5, Link, "already open"},
		{"a drifting reading is no port fault", []Event{ev("dom_rx_power_low", 0)}, good, 5, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.events, func(Port) Facts { return tc.facts }, at(tc.now))
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("%+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Action != tc.want || !strings.Contains(got[0].Reason, tc.reason) || got[0].Reason == "" {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestOneAlarmPerPortWhateverTheCount(t *testing.T) {
	var evs []Event
	for i := 0; i < 200; i++ {
		evs = append(evs, ev("link_down_no_light", float64(i)/60))
	}
	evs = append(evs, evs...) // every event delivered twice
	got := Decide(evs, func(Port) Facts { return good }, at(30))
	if len(got) != 1 || got[0].Faults != 1 || len(got[0].Evidence) != maxEvidence {
		t.Fatalf("%d decisions, %+v", len(got), got[0])
	}
}

func TestAFaultAfterARecoveryContinuesOrStartsAnew(t *testing.T) {
	for gap, faults := range map[float64]int{10: 2, 20: 1} {
		got := Decide([]Event{ev("link_down_no_light", 0), ev("clear", 5), ev("link_down_no_light", 5+gap)}, func(Port) Facts { return good }, at(60))
		if got[0].Action != Raise || got[0].Faults != faults {
			t.Errorf("gap %v: %+v", gap, got[0])
		}
	}
}

func TestPortsAndTenantsStayApart(t *testing.T) {
	other, tenant := ev("clear", 1), ev("clear", 1)
	other.Interface, tenant.Tenant = "Ethernet1/13", "t2"
	got := Decide([]Event{ev("link_down_no_light", 0), other, tenant}, func(Port) Facts { return good }, at(5))
	n := 0
	for _, d := range got {
		if d.Action == Raise {
			n++
			if d.Port != port {
				t.Errorf("raised for %+v", d.Port)
			}
		}
	}
	if n != 1 {
		t.Fatalf("a recovery elsewhere closed this port: %+v", got)
	}
}

func TestTheAlarmClaimsNoCauseAndNoPriority(t *testing.T) {
	got := Decide([]Event{ev("link_down_no_light", 0)}, func(Port) Facts { return Facts{} }, at(5))[0]
	if want := "leaf-9 Ethernet1/12: the device logged no light received. Cause not determined. Whether the port is enabled is not known. Whether another link carries the traffic is not known."; got.Summary != want {
		t.Errorf("%q", got.Summary)
	}
	for _, w := range []string{"P1", "fiber", "transceiver", "because"} {
		if strings.Contains(got.Summary, w) {
			t.Errorf("the alarm says %q", w)
		}
	}
}
