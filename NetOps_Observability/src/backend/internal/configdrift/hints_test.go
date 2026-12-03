// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"testing"
	"time"

	"netops/backend/internal/configstore"
)

// hintFixture slots two tenants' devices that share a hostname and an address,
// which is exactly the case where a careless lookup would cross tenants.
func hintFixture(t *testing.T) *syncFixture {
	t.Helper()
	sf := newSyncFixture(t, nil)
	sf.devices["acme"] = []configstore.Device{
		{ID: "edge-1-aa11", Name: "EDGE-1", Address: "10.0.0.1", TenantID: "acme"},
		{ID: "edge-2-bb22", Name: "edge-2", Address: "10.0.0.2", TenantID: "acme"},
		{ID: "twin-a", Name: "twin", Address: "10.0.0.9", TenantID: "acme"},
		{ID: "twin-b", Name: "twin", Address: "10.0.0.9", TenantID: "acme"},
	}
	sf.devices["globex"] = []configstore.Device{
		{ID: "edge-1-cc33", Name: "EDGE-1", Address: "10.0.0.1", TenantID: "globex"},
	}
	sf.syncer.tickOnce(context.Background(), func(job) bool { return true }) // slot every device
	return sf
}

func (sf *syncFixture) hintsRun(t *testing.T) []job {
	t.Helper()
	sf.now = sf.now.Add(DefaultHintDebounce + time.Second)
	var got []job
	sf.syncer.tickOnce(context.Background(), func(j job) bool { got = append(got, j); return true })
	return got
}

// A reported change resolves its entity — inventory id, hostname or address —
// to ONE device of the row's own tenant, and a burst of change rows for one
// device costs exactly one check per debounce window.
func TestHintChangeOneCheckPerDevicePerDebounceWindow(t *testing.T) {
	sf := hintFixture(t)
	at := sf.now
	// Five rows for the same device under three spellings, plus one for another.
	for _, entity := range []string{"edge-1-aa11", "edge-1", "EDGE-1", "10.0.0.1", "edge-1-aa11"} {
		sf.syncer.HintChange("acme", entity, "syslog", at)
	}
	sf.syncer.HintChange("acme", "edge-2-bb22", "trap", at)
	got := sf.hintsRun(t)
	if len(got) != 2 {
		t.Fatalf("checks = %+v, want one per device", got)
	}
	ran := map[string]string{}
	for _, j := range got {
		if j.tenant != "acme" {
			t.Fatalf("a hint ran in tenant %q", j.tenant)
		}
		ran[j.dev.ID] = j.trigger
	}
	if ran["edge-1-aa11"] != "hint:syslog" || ran["edge-2-bb22"] != "hint:trap" {
		t.Fatalf("checks = %v", ran)
	}
	snap := sf.syncer.Metrics().Snapshot()
	if snap["hints:syslog:accepted"] != 1 || snap["hints:syslog:coalesced"] != 4 || snap["hints:trap:accepted"] != 1 {
		t.Fatalf("hint counters = %v", snap)
	}
	// The window is per check: once the hinted check has been dispatched, a NEW
	// change earns a new one.
	for _, j := range got {
		sf.syncer.finish(j.key, State{}, nil)
	}
	if !sf.syncer.HintChange("acme", "edge-1-aa11", "syslog", sf.now) {
		t.Fatal("a change after the hinted check ran did not schedule another")
	}
}

// §3a: a row of one tenant can only hint that tenant's devices. globex's change
// to "EDGE-1" never checks acme's EDGE-1 (same hostname, same address), and a
// row naming another tenant's inventory id resolves to nothing.
func TestHintChangeNeverCrossesTenants(t *testing.T) {
	sf := hintFixture(t)
	at := sf.now
	sf.syncer.HintChange("globex", "EDGE-1", "syslog", at)
	sf.syncer.HintChange("globex", "edge-1-aa11", "syslog", at) // acme's id, globex's row
	sf.syncer.HintChange("acme", "edge-1-cc33", "syslog", at)   // globex's id, acme's row
	got := sf.hintsRun(t)
	if len(got) != 1 || got[0].tenant != "globex" || got[0].dev.ID != "edge-1-cc33" {
		t.Fatalf("checks = %+v, want only globex's own EDGE-1", got)
	}
	if n := sf.syncer.Metrics().Snapshot()["hints:syslog:unknown_device"]; n != 2 {
		t.Fatalf("cross-tenant ids counted as unknown = %v, want 2", n)
	}
}

// A mis-scoped device lister must still not route a hint across tenants: the
// owner check inside the resolver is defence in depth.
func TestHintChangeRefusesAMisScopedLister(t *testing.T) {
	sf := newSyncFixture(t, func(d *SyncDeps) {
		d.Devices = func(string) []configstore.Device {
			return []configstore.Device{{ID: "edge-1-cc33", Name: "EDGE-1", TenantID: "globex"}}
		}
	})
	if sf.syncer.HintChange("acme", "EDGE-1", "syslog", sf.now) {
		t.Fatal("a hint was scheduled for another tenant's device")
	}
	if sf.syncer.Metrics().Snapshot()["hints:syslog:unknown_device"] != 1 {
		t.Fatalf("counters = %v", sf.syncer.Metrics().Snapshot())
	}
}

func TestHintChangeOutcomes(t *testing.T) {
	sf := hintFixture(t)
	now := sf.now
	cases := []struct {
		name, tenant, entity string
		at                   time.Time
		want                 string
	}{
		{"unknown device", "acme", "not-in-inventory", now, HintOutcomeUnknown},
		{"unknown address", "acme", "192.0.2.77", now, HintOutcomeUnknown},
		{"ambiguous name", "acme", "twin", now, HintOutcomeAmbiguous},
		{"ambiguous address", "acme", "10.0.0.9", now, HintOutcomeAmbiguous},
		{"stale change", "acme", "edge-2-bb22", now.Add(-DefaultHintMaxAge - time.Minute), HintOutcomeStale},
		{"platform realm", "global", "edge-1-aa11", now, HintOutcomeIgnored},
		{"blank tenant", "", "edge-1-aa11", now, HintOutcomeIgnored},
		{"wildcard", "*", "edge-1-aa11", now, HintOutcomeIgnored},
		{"blank entity", "acme", " ", now, HintOutcomeIgnored},
	}
	for _, tc := range cases {
		before := sf.syncer.Metrics().Snapshot()["hints:trap:"+tc.want]
		if sf.syncer.HintChange(tc.tenant, tc.entity, "trap", tc.at) {
			t.Errorf("%s: a check was scheduled", tc.name)
		}
		if after := sf.syncer.Metrics().Snapshot()["hints:trap:"+tc.want]; after != before+1 {
			t.Errorf("%s: %s counter %v → %v", tc.name, tc.want, before, after)
		}
	}
	if got := sf.hintsRun(t); len(got) != 0 {
		t.Fatalf("refused hints still ran: %+v", got)
	}
	// An exact id wins over a hostname that happens to equal another device's id.
	if id, out := canonicalDevice(sf.devices["acme"], "acme", "twin-a"); id != "twin-a" || out != "" {
		t.Fatalf("exact id = %q/%q", id, out)
	}
}

// With sync switched off a change row dials nothing and says so.
func TestHintChangeObeysTheFeatureSwitch(t *testing.T) {
	sf := hintFixture(t)
	sf.enabled.Store(false)
	if sf.syncer.HintChange("acme", "edge-1-aa11", "syslog", sf.now) {
		t.Fatal("a hint was accepted with sync off")
	}
	if sf.syncer.Metrics().Snapshot()["hints:syslog:ignored"] != 1 {
		t.Fatalf("counters = %v", sf.syncer.Metrics().Snapshot())
	}
}
