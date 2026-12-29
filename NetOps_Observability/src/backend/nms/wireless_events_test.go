// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func wchange(kind, from, to string, flaps int64) StateChange {
	return StateChange{
		Record: StateRecord{
			EntityKey: "ap-abc123", StateKind: kind, CurrentState: to,
			PreviousState: from, LastSeen: time.Unix(1753500000, 0).UTC(),
			FlapCount: flaps, DeviceID: "a8:66:7f:04:00:01",
		},
		From: from, To: to,
	}
}

func TestWirelessStateChangeEvents(t *testing.T) {
	evs := WirelessStateChangeEvents(Specs()["catalyst_9800"], "t1", "int-1", []StateChange{
		wchange("ap_join", "up", "down", 1),
		wchange("ap_join", "down", "up", 1),
		wchange("radio_oper", "up", "down", 1),
		wchange("bfd", "up", "down", 1), // NOT a wireless kind — must be ignored
	})
	if len(evs) != 3 {
		t.Fatalf("want 3 wireless events (bfd ignored), got %d", len(evs))
	}
	if evs[0].NormalizedEventType != "wireless_ap_down" || evs[0].Severity != "high" {
		t.Fatalf("ap down: %+v", evs[0])
	}
	if evs[1].NormalizedEventType != "wireless_ap_down_clear" || evs[1].Severity != "info" {
		t.Fatalf("ap up: %+v", evs[1])
	}
	if evs[1].EvidenceRole != RoleSupporting {
		t.Fatal("a recovery supports; it is not a fault")
	}
	if evs[2].NormalizedEventType != "wireless_radio_down" {
		t.Fatalf("radio down: %+v", evs[2])
	}
	// DeviceID must carry the CANONICAL entity id — the consumer binds to it.
	if evs[0].DeviceID != "ap-abc123" {
		t.Fatalf("DeviceID must be the canonical entity id, got %q", evs[0].DeviceID)
	}
	// Deterministic ids: same transition → same event id + dedupe key.
	again := WirelessStateChangeEvents(Specs()["catalyst_9800"], "t1", "int-1", []StateChange{
		wchange("ap_join", "up", "down", 1),
	})
	if again[0].EventID != evs[0].EventID || again[0].DedupeKey != evs[0].DedupeKey {
		t.Fatal("event identity must be deterministic across cycles")
	}
}

func TestWirelessFlapEscalation(t *testing.T) {
	evs := WirelessStateChangeEvents(Specs()["catalyst_9800"], "t1", "int-1", []StateChange{
		wchange("ap_join", "up", "down", wirelessFlapThreshold),
		wchange("ap_join", "down", "up", wirelessFlapThreshold+1),
	})
	if evs[0].NormalizedEventType != "wireless_ap_join_flap" {
		t.Fatalf("at threshold the down must escalate to flap: %+v", evs[0])
	}
	// Recovery during a flap storm is part of the flap, not a clean clear.
	if evs[1].NormalizedEventType != "wireless_ap_join_flap" || evs[1].Severity != "warn" {
		t.Fatalf("flap-storm recovery: %+v", evs[1])
	}
}

// An unmappable transition must not fabricate a fault.
func TestWirelessUnknownTransitionSilent(t *testing.T) {
	evs := WirelessStateChangeEvents(Specs()["catalyst_9800"], "t1", "int-1", []StateChange{
		wchange("ap_join", "up", "degraded", 1),
	})
	if len(evs) != 0 {
		t.Fatalf("unknown target state must emit nothing, got %+v", evs)
	}
}

// Tracker 442: a wireless recovery is `<fault kind>_clear` — the convention every
// other lane uses and the only spelling build_nodes, the RCA document and the UI
// read as a recovery. The synthesis is vendor-neutral (it keys on the state kind,
// never the connector), so every registered spec must produce the same kinds.
func TestWirelessRecoveriesAreClearsForEverySpec(t *testing.T) {
	specs := Specs()
	if len(specs) == 0 {
		t.Fatal("no connector specs registered")
	}
	for name, spec := range specs {
		evs := WirelessStateChangeEvents(spec, "t1", "int-1", []StateChange{
			wchange("ap_join", "up", "down", 1),
			wchange("ap_join", "down", "up", 1),
			wchange("radio_oper", "up", "down", 1),
			wchange("radio_oper", "down", "up", 1),
		})
		if len(evs) != 4 {
			t.Fatalf("%s: want 4 events, got %d", name, len(evs))
		}
		want := []struct{ kind, sev string }{
			{"wireless_ap_down", "high"},
			{"wireless_ap_down_clear", "info"},
			{"wireless_radio_down", "warn"},
			{"wireless_radio_down_clear", "info"},
		}
		for i, w := range want {
			if evs[i].NormalizedEventType != w.kind || evs[i].Severity != w.sev {
				t.Fatalf("%s[%d]: got %s/%s, want %s/%s", name, i,
					evs[i].NormalizedEventType, evs[i].Severity, w.kind, w.sev)
			}
		}
		// The clear binds to its fault's entity: same canonical id.
		if evs[1].DeviceID != evs[0].DeviceID || evs[3].DeviceID != evs[2].DeviceID {
			t.Fatalf("%s: a clear must bind to its fault's entity", name)
		}
		for _, i := range []int{1, 3} {
			if evs[i].EvidenceRole != RoleSupporting {
				t.Fatalf("%s[%d]: a recovery supports; it is not a fault", name, i)
			}
		}
		for _, ev := range evs {
			if strings.HasSuffix(ev.NormalizedEventType, "_up") {
				t.Fatalf("%s: retired recovery spelling %q emitted", name, ev.NormalizedEventType)
			}
		}
	}
}

// Airtime: busy from 80 %, normal below 70 %, nothing in between or for a value that
// is not a percentage; only the change is an event, on the radio itself.
func TestBusyChannelBecomesAnEvent(t *testing.T) {
	for pct, want := range map[float64]string{100: "busy", 80: "busy", 79.9: "", 70: "", 69.9: "normal", 0: "normal", -1: "", 250: ""} {
		if got := radioAirtimeState(pct); got != want {
			t.Errorf("radioAirtimeState(%v) = %q, want %q", pct, got, want)
		}
	}
	tr := NewStateTracker()
	var got []string
	for i, pct := range []float64{40, 85, 92, 75, 84, 60} {
		body := []byte(fmt.Sprintf(`{"Cisco-IOS-XE-wireless-rrm-oper:rrm-measurement":[{"wtp-mac":"a8:66:7f:04:00:01","radio-slot-id":1,"load":{"cca-util-percentage":%v}}]}`, pct))
		b, err := Catalyst9800Transformer{}.Transform("t1", "int-1", body)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range b.States {
			s.Time = time.Unix(1753500000+int64(i)*60, 0).UTC()
			if _, ch := tr.Apply(s); ch != nil {
				for _, ev := range WirelessStateChangeEvents(Specs()["catalyst_9800"], "t1", "int-1", []StateChange{*ch}) {
					if !strings.HasSuffix(ev.DeviceID, ":radio1") {
						t.Errorf("the event must name the radio, got %q", ev.DeviceID)
					}
					got = append(got, ev.NormalizedEventType+"/"+ev.Severity)
				}
			}
		}
	}
	if want := "wireless_channel_util_high/warn wireless_channel_util_high_clear/info"; strings.Join(got, " ") != want {
		t.Fatalf("events = %v, want %s", got, want)
	}
}
