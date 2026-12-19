// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"context"
	"errors"
	"strings"
	"testing"

	cp "netops/backend/internal/casepriority"
)

func wanDown(entity string) []map[string]any {
	return []map[string]any{linkSig(entity, "2026-12-19 12:00:00", true, "")}
}

func canonTest(s string) string {
	return strings.Replace(strings.ToLower(s), "gigabitethernet", "gi", 1)
}

func TestWANFactsNeedAConfirmedWANInterface(t *testing.T) {
	ports := []WANPort{{Device: "edge1", DeviceID: "edge1-ab12", Interface: "gi1", Site: "nyc", HasOper: true}}
	if a := wanFacts("link_state_change", wanDown("edge1:GigabitEthernet1"), ports, canonTest); !a[cp.WANLink] {
		t.Fatalf("a confirmed WAN interface (other spelling) is not a WAN link: %v", a)
	}
	if a := wanFacts("link_state_change", wanDown("edge1-ab12:Gi1"), ports, canonTest); !a[cp.WANLink] {
		t.Fatalf("the device's inventory id did not match: %v", a)
	}
	if a := wanFacts("link_state_change", wanDown("edge1:Gi2"), ports, canonTest); a != nil {
		t.Fatalf("an unlisted port was answered (it may still be WAN): %v", a)
	}
	if a := wanFacts("bgp_peer_down", wanDown("edge1:Gi1"), ports, canonTest); a != nil {
		t.Fatalf("a BGP fault was answered with link facts: %v", a)
	}
}

func TestAnotherPathIsUpOnlyWhenOneReadsUp(t *testing.T) {
	me := WANPort{Device: "edge1", Interface: "gi1", Site: "nyc", HasOper: true}
	for _, tc := range []struct {
		name   string
		others []WANPort
		want   *bool
	}{
		{"second link on the same device up", []WANPort{{Device: "edge1", Interface: "gi2", HasOper: true, OperUp: true}}, ptr(true)},
		{"second edge at the site up", []WANPort{{Device: "edge2", Interface: "gi1", Site: "NYC", HasOper: true, OperUp: true}}, ptr(true)},
		{"every other link at the site down", []WANPort{{Device: "edge2", Interface: "gi1", Site: "nyc", HasOper: true}}, ptr(false)},
		{"another link's state unread", []WANPort{{Device: "edge2", Interface: "gi1", Site: "nyc"}}, nil},
		{"no other WAN link known", nil, nil},
		{"another site's link up", []WANPort{{Device: "edge9", Interface: "gi1", Site: "lon", HasOper: true, OperUp: true}}, nil},
	} {
		a := wanFacts("link_state_change", wanDown("edge1:gi1"), append([]WANPort{me}, tc.others...), canonTest)
		got, set := a[cp.OtherPathUp]
		switch {
		case tc.want == nil && set:
			t.Errorf("%s: answered %v, want open", tc.name, got)
		case tc.want != nil && (!set || got != *tc.want):
			t.Errorf("%s: %v (set %v), want %v", tc.name, got, set, *tc.want)
		}
	}
	// Without a site, "none is up" cannot be known even with every device link down.
	noSite := []WANPort{{Device: "edge1", Interface: "gi1", HasOper: true}, {Device: "edge1", Interface: "gi2", HasOper: true}}
	if _, set := wanFacts("link_state_change", wanDown("edge1:gi1"), noSite, canonTest)[cp.OtherPathUp]; set {
		t.Error("another path answered 'none' with the site unknown")
	}
}

func ptr(b bool) *bool { return &b }

func TestTheLastWANLinkAtASiteIsTheMostUrgent(t *testing.T) {
	assess := func(others ...WANPort) cp.Result {
		ports := append([]WANPort{{Device: "edge1", Interface: "gi1", Site: "nyc", HasOper: true}}, others...)
		return cp.Assess([]cp.Fault{{Kind: "link_state_change", Where: "edge1:gi1",
			Answers: wanFacts("link_state_change", wanDown("edge1:gi1"), ports, canonTest)}})
	}
	last := assess(WANPort{Device: "edge2", Interface: "gi1", Site: "nyc", HasOper: true})
	backup := assess(WANPort{Device: "edge2", Interface: "gi1", Site: "nyc", HasOper: true, OperUp: true})
	if !(last.Level < backup.Level) {
		t.Fatalf("last WAN link down (%v: %s) is not more urgent than one with a backup up (%v: %s)",
			last.Level, last.Reason, backup.Level, backup.Reason)
	}
}

func TestAFailedWANReadIsCountedAndAnswersNothing(t *testing.T) {
	f := &caseFixture{slices: map[string][]map[string]any{caseID: wanDown("edge1:gi1")}}
	r := f.reads()
	r.WAN = func(context.Context, string) ([]WANPort, error) { return nil, errors.New("victoria down") }
	c, _ := NewCases(r, 0)
	got, err := c.Faults(context.Background(), caseSubject("acme", caseID))
	if err != nil || len(got[0].Answers) != 0 {
		t.Fatalf("a failed WAN read answered: %+v %v", got, err)
	}
	var b strings.Builder
	if err := c.WriteMetrics(&b); err != nil || !strings.Contains(b.String(), `source="wan"} 1`) {
		t.Fatalf("WAN read failure not counted: %s", b.String())
	}
}
