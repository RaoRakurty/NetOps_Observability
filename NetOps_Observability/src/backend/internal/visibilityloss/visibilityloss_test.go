// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package visibilityloss

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	t0   = time.Date(2026, 7, 12, 6, 0, 0, 0, time.UTC)
	lab  = Scope{Tenant: "t1", Domain: "device polling"}
	ctrl = Scope{Tenant: "t1", Domain: "controller integration"}
)

func at(min float64) time.Time { return t0.Add(time.Duration(min * float64(time.Minute))) }

// alarm fires from minute `from` to minute `to`; to < 0 means it still fires.
func alarm(s Scope, rule, dev string, from, to float64) Alarm {
	a := Alarm{Scope: s, ID: fmt.Sprintf("%s|%s|%s|%v", rule, dev, s.Domain, from), Rule: rule, Began: at(from)}
	if dev != "" {
		a.Devices = []string{dev}
	}
	if to >= 0 {
		a.Ended = at(to)
	}
	return a
}

func silent(s Scope, n int, from, to float64) (out []Alarm) {
	for i := range n {
		out = append(out, alarm(s, "DeviceUnreachable", fmt.Sprintf("r-%d", i+1), from, to))
	}
	return out
}

func assemble(now float64, alarms ...Alarm) []Case {
	return Assemble(Input{Alarms: alarms, Now: at(now), Monitored: func(Scope) int { return 8 }})
}

func one(t *testing.T, cs []Case) Case {
	t.Helper()
	if len(cs) != 1 {
		t.Fatalf("%d cases, want one: %+v", len(cs), cs)
	}
	return cs[0]
}

func TestACompleteLossIsOneCase(t *testing.T) {
	alarms := append(silent(lab, 8, 0, -1), alarm(lab, "CollectorDown", "", 0, -1), alarm(lab, "CollectorAllTargetsUnreachable", "", 3, -1))
	c := one(t, assemble(60, append(alarms, alarms...)...)) // every alarm delivered twice
	want := "Monitoring visibility was lost across eight devices. Device and customer-service availability could not be determined during the gap."
	if c.Headline != want || c.State != Open || !c.Notify || c.Sources != 1 || len(c.Alarms) != 10 {
		t.Errorf("%+v", c)
	}
	for _, s := range c.Statement {
		if strings.Contains(s, "outage") || strings.Contains(s, "were down") {
			t.Errorf("claims the devices were down: %s", s)
		}
	}
}

func TestWhatIsAndIsNotALoss(t *testing.T) {
	short := silent(lab, 8, 0, 1)
	measured := alarm(lab, "TunnelLossHigh", "r-1", 0, -1) // a value, not an absence
	zero := alarm(lab, "InterfaceDown", "r-1", 0, -1)
	unowned := alarm(Scope{Domain: "x"}, "CollectorDown", "", 0, -1)
	for _, tc := range []struct {
		name   string
		alarms []Alarm
		want   int
	}{
		{"one silent device", silent(lab, 1, 0, -1), 0}, {"two silent devices", silent(lab, 2, 0, -1), 1},
		{"shorter than the alarm waits", short, 0}, {"measured values, zero included", []Alarm{measured, zero}, 0},
		{"a source that delivers nothing", []Alarm{alarm(ctrl, "NMSIntegrationDown", "", 0, -1)}, 1},
		{"no tenant", []Alarm{unowned, unowned}, 0},
	} {
		if got := assemble(60, tc.alarms...); len(got) != tc.want {
			t.Errorf("%s: %d cases, want %d", tc.name, len(got), tc.want)
		}
	}
	if c := one(t, assemble(60, silent(lab, 3, 0, -1)...)); !strings.Contains(c.Headline, "for three devices of 8") {
		t.Errorf("a partial loss: %s", c.Headline)
	}
	if c := one(t, assemble(60, alarm(ctrl, "NMSIntegrationDown", "", 0, -1))); !strings.Contains(c.Headline, "for controller integration") {
		t.Errorf("a lost source: %s", c.Headline)
	}
}

// §3a: a tenant, a site and a collection domain each have their own case.
func TestScopesNeverShareACase(t *testing.T) {
	other, site := Scope{Tenant: "t2", Domain: lab.Domain}, Scope{Tenant: "t1", Site: "s1", Domain: lab.Domain}
	in := Input{Now: at(60), Alarms: slices.Concat(silent(lab, 2, 0, -1), silent(other, 3, 0, -1), silent(site, 4, 0, -1), silent(ctrl, 5, 0, -1)),
		Restarts: []Restart{{Scope: other, ID: "x", Device: "r-1", At: at(5)}}}
	ids := map[string]bool{}
	for _, c := range Assemble(in) {
		ids[c.ID] = true
		if c.Tenant != "t2" && len(c.Restarts) != 0 {
			t.Errorf("%+v holds a restart of t2", c.Scope)
		}
	}
	if len(ids) != 4 {
		t.Errorf("%d cases, want 4", len(ids))
	}
}

func TestRestoration(t *testing.T) {
	step := func(back int, now float64) Case {
		alarms := silent(lab, 8, 0, -1)
		for i := range back {
			alarms[i].Ended = at(30 + float64(i))
		}
		return one(t, assemble(now, alarms...))
	}
	first, half, all := step(0, 20), step(4, 35), step(8, 40)
	if first.State != Open || half.State != Restoring || all.State != Restored || !all.Ended.Equal(at(37)) || !half.Ended.IsZero() {
		t.Errorf("%s, %s, %s ended %v", first.State, half.State, all.State, all.Ended)
	}
	if first.ID != half.ID || half.ID != all.ID {
		t.Error("the case changed its id while it was restored")
	}
	// Silence never ends a case: an alarm without an end still fires a week later.
	if c := one(t, assemble(7*24*60, silent(lab, 8, 0, -1)...)); c.State != Open {
		t.Errorf("a week of silence: %s", c.State)
	}
	// Back within minutes is the same loss; hours later is another.
	if n := len(assemble(400, append(silent(lab, 8, 0, 30), silent(lab, 8, 40, 60)...)...)); n != 1 {
		t.Errorf("a pause of 10 minutes gave %d cases", n)
	}
	if n := len(assemble(400, append(silent(lab, 8, 0, 30), silent(lab, 8, 200, 260)...)...)); n != 2 {
		t.Errorf("a pause of 170 minutes gave %d cases", n)
	}
}

func TestPlannedWork(t *testing.T) {
	alarms := silent(lab, 3, 0, -1)
	for i := range alarms {
		alarms[i].Planned = true
	}
	if c := one(t, assemble(30, alarms...)); c.State != Planned || c.Notify || !strings.HasPrefix(c.Headline, "Planned work") {
		t.Errorf("%+v", c)
	}
	alarms[2].Planned = false // one device is outside the window
	if c := one(t, assemble(30, alarms...)); c.State == Planned || !c.Notify {
		t.Errorf("a device outside the window was silenced: %+v", c)
	}
}

func TestRestartsAndLateRecords(t *testing.T) {
	in := Input{Now: at(60), Alarms: silent(lab, 3, 0, 40),
		Restarts: []Restart{{Scope: lab, ID: "a", Device: "r-1", At: at(38), Uptime: 90 * time.Second}, {Scope: lab, ID: "b", Device: "r-9", At: at(38)}, {Scope: lab, ID: "c", Device: "r-2", At: at(-5)}},
		Readings: []Reading{{Scope: lab, Device: "r-2", Taken: at(10), Received: at(41)}, {Scope: lab, Device: "r-3", Taken: at(45), Received: at(45)}}}
	c := one(t, Assemble(in))
	if len(c.Restarts) != 1 || c.Restarts[0].ID != "a" || !slices.Equal(c.DuringLoss, []string{"r-2"}) {
		t.Errorf("restarts %+v, late %v", c.Restarts, c.DuringLoss)
	}
	text := strings.Join(c.Statement, " ")
	for _, want := range []string{"reported a cold start at 12 Jul 06:38 UTC", "running for 1m30s", "does not show when it went down", "their records were late", "The reason is not known"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in: %s", want, text)
		}
	}
	slices.Reverse(in.Alarms)
	if !reflect.DeepEqual(Assemble(in), []Case{c}) {
		t.Error("the order of the alarms changed the case")
	}
}
