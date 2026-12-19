// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type kvFake struct {
	mu      sync.Mutex
	m       map[string][]byte
	failSet error
}

func (k *kvFake) load(key string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	b, ok := k.m[key]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return b, nil
}

func (k *kvFake) save(key string, b []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.failSet != nil {
		return k.failSet
	}
	k.m[key] = b
	return nil
}

func newDefaultsFixture(t *testing.T) (*FileStore, *kvFake, *DefaultsMarker) {
	t.Helper()
	st := NewFileStore(filepath.Join(t.TempDir(), "processors.json"))
	kv := &kvFake{m: map[string][]byte{}}
	m, err := NewDefaultsMarker(kv.load, kv.save, "processor_defaults.json")
	if err != nil {
		t.Fatal(err)
	}
	return st, kv, m
}

func lanesOf(t *testing.T, st Store, tenant string) map[string]int {
	t.Helper()
	rules, err := st.List(context.Background(), tenant, false)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, r := range rules {
		out[r.Lane]++
	}
	return out
}

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func TestEveryWorkspaceGetsTheSecretDetectorsOnce(t *testing.T) {
	st, _, m := newDefaultsFixture(t)
	ctx := context.Background()
	done, err := m.SeedAll(ctx, st, []string{"acme", "global"}, "global", t0)
	if err != nil {
		t.Fatal(err)
	}
	n := len(DefaultDetectorIDs())
	if done["acme"].Added != 4*n || done["global"].Added != 5*n {
		t.Fatalf("seeded %+v, want %d for a tenant (4 lanes) and %d for the platform (with applogs)", done, 4*n, 5*n)
	}
	if l := lanesOf(t, st, "acme"); l["applogs"] != 0 || l["flows"] != 0 || l["syslog"] != n {
		t.Fatalf("acme lanes %v: a tenant has no applogs and flows carry no text", l)
	}
	rules, _ := st.List(ctx, "acme", false)
	for _, r := range rules {
		if !r.Enabled || r.CreatedBy != DefaultsActor || r.TenantID != "acme" || r.ManagedRuleID == "" {
			t.Fatalf("seeded rule %+v", r)
		}
	}
	// A second run adds nothing.
	if again, err := m.SeedAll(ctx, st, []string{"acme", "global"}, "global", t0); err != nil || len(again) != 0 {
		t.Fatalf("second run seeded %v (%v)", again, err)
	}
}

func TestADeletedOrDisabledDefaultNeverComesBack(t *testing.T) {
	st, _, m := newDefaultsFixture(t)
	ctx := context.Background()
	// The tenant already runs JWT on syslog, switched off: that is a choice.
	off, _ := CloneManagedRule("jwt", "syslog", "")
	off.Enabled = false
	if _, err := st.Create(ctx, "acme", false, off); err != nil {
		t.Fatal(err)
	}
	done, err := m.SeedAll(ctx, st, []string{"acme"}, "global", t0)
	if err != nil || done["acme"].Present != 1 {
		t.Fatalf("an existing disabled detector was not counted present: %+v %v", done, err)
	}
	rules, _ := st.List(ctx, "acme", false)
	for _, r := range rules {
		if r.Lane == "syslog" && r.ManagedRuleID == "jwt" && r.Enabled {
			t.Fatal("a detector the tenant switched off was switched back on")
		}
	}
	// The administrator deletes one; a restart must not bring it back.
	for _, r := range rules {
		if r.ManagedRuleID == "private_key" && r.Lane == "snmptrap" {
			if ok, err := st.Delete(ctx, "acme", false, r.ID); !ok || err != nil {
				t.Fatal(err)
			}
		}
	}
	before := lanesOf(t, st, "acme")["snmptrap"]
	if _, err := m.SeedAll(ctx, st, []string{"acme"}, "global", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if lanesOf(t, st, "acme")["snmptrap"] != before {
		t.Fatal("a deleted default came back")
	}
}

func TestAnUnreadableMarkerSeedsNothing(t *testing.T) {
	st, kv, m := newDefaultsFixture(t)
	kv.m["processor_defaults.json"] = []byte("{not json")
	if _, err := m.SeedAll(context.Background(), st, []string{"acme"}, "global", t0); err == nil {
		t.Fatal("an unreadable marker was read as empty")
	}
	if len(lanesOf(t, st, "acme")) != 0 {
		t.Fatal("rules seeded past an unreadable marker: deleted defaults could come back")
	}
}

func TestSeedingStopsAtTheRuleCapAndSaysSo(t *testing.T) {
	st, _, m := newDefaultsFixture(t)
	ctx := context.Background()
	for i := 0; i < MaxPerTenant-3; i++ {
		r := Rule{Lane: "syslog", Type: TypeDropField, Field: fmt.Sprintf("f%d", i), Enabled: true}
		if _, err := st.Create(ctx, "acme", false, r); err != nil {
			t.Fatal(err)
		}
	}
	done, err := m.SeedAll(ctx, st, []string{"acme"}, "global", t0)
	if err != nil {
		t.Fatal(err)
	}
	rep := done["acme"]
	if rep.Added != 3 || len(rep.Capped) != 4*len(DefaultDetectorIDs())-3 {
		t.Fatalf("report %+v", rep)
	}
	if !strings.Contains(strings.Join(rep.Capped, ","), "security/") {
		t.Fatalf("capped list does not name what was left out: %v", rep.Capped)
	}
}

func TestAWorkspaceThatFailsIsTriedAgain(t *testing.T) {
	st, kv, m := newDefaultsFixture(t)
	kv.failSet = errors.New("disk full")
	if _, err := m.SeedAll(context.Background(), st, []string{"acme"}, "global", t0); err == nil {
		t.Fatal("a marker that could not be saved was not reported")
	}
	kv.failSet = nil
	done, err := m.SeedAll(context.Background(), st, []string{"acme"}, "global", t0)
	if err != nil || done["acme"].Added != 0 || done["acme"].Present != 4*len(DefaultDetectorIDs()) {
		t.Fatalf("retry after a lost marker: %+v %v (want everything present, nothing added)", done, err)
	}
}

func TestSeededDefaultsStayInTheirWorkspace(t *testing.T) {
	st, _, m := newDefaultsFixture(t)
	if _, err := m.SeedAll(context.Background(), st, []string{"acme", "beta"}, "global", t0); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"acme", "beta"} {
		rules, _ := st.List(context.Background(), tenant, false)
		for _, r := range rules {
			if r.TenantID != tenant {
				t.Fatalf("%s lists a rule of %s", tenant, r.TenantID)
			}
		}
	}
	if len(lanesOf(t, st, "global")) != 0 {
		t.Fatal("the platform was seeded without being named")
	}
}

func TestTheDefaultsCompileAndHideASecret(t *testing.T) {
	st, _, m := newDefaultsFixture(t)
	if _, err := m.SeedAll(context.Background(), st, []string{"acme"}, "global", t0); err != nil {
		t.Fatal(err)
	}
	rules, _ := st.List(context.Background(), "acme", false)
	if _, err := GenerateRouterConfig(rules); err != nil {
		t.Fatalf("the defaults do not compile: %v", err)
	}
	ev := map[string]any{"tenant_id": "acme", "message": "login ok, password=Hunter2Secret! from 10.1.1.1"}
	res := SimulateChain(rules, "syslog", "acme", ev)
	if strings.Contains(fmt.Sprint(res.Event), "Hunter2Secret!") {
		t.Fatalf("a password survived the defaults: %v", res.Event)
	}
	if !strings.Contains(fmt.Sprint(res.Event), "10.1.1.1") {
		t.Fatalf("the defaults hid more than secrets: %v", res.Event)
	}
}
