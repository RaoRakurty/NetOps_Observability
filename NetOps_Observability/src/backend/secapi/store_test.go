// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secapi

// store_test.go — the CLAUDE.md §3a rule 4 proof for the file backend: the
// tenant filter lives IN the store, so a handler bug cannot turn a scoped read
// into a cross-tenant one. (The Postgres backend's equivalent proof is the
// FORCE-RLS test in package backend, gated on DATABASE_URL_TEST.)

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFileStoreRuleStatesAreOwnOnly(t *testing.T) {
	s := NewFileStore("")
	ctx := context.Background()
	cat := Catalog()
	if len(cat) < 2 {
		t.Fatalf("catalog is too small to test with (%d rules)", len(cat))
	}
	a, b := cat[0].RuleID, cat[1].RuleID

	if err := s.SetRuleStates(ctx, "acme", false, "acme", []RuleState{{RuleID: a, Enabled: false}}); err != nil {
		t.Fatalf("acme write: %v", err)
	}
	if err := s.SetRuleStates(ctx, "globex", false, "globex", []RuleState{{RuleID: b, Enabled: false}}); err != nil {
		t.Fatalf("globex write: %v", err)
	}

	states, err := s.RuleStates(ctx, Principal{Tenant: "acme"})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(states) != 1 {
		t.Fatalf("acme saw %d overrides %v — want only its own", len(states), states)
	}
	if _, leaked := states[b]; leaked {
		t.Fatal("TENANT LEAK: acme saw globex's rule override")
	}
	// Overlaying acme's state must not disable globex's rule for acme.
	applied := Apply(cat, states)
	for _, r := range applied {
		switch r.RuleID {
		case a:
			if r.Enabled {
				t.Errorf("rule %s should be disabled for acme", a)
			}
		case b:
			if !r.Enabled {
				t.Errorf("rule %s must stay enabled for acme (it is globex's override)", b)
			}
		}
	}
}

// TestFileStoreDefaultsRulesOn is the §5g honesty rule: an empty override table
// means the full shipped catalog runs. If "no row" ever came to mean "off", a
// tenant that never opened the page would see a clean security surface produced
// by running nothing at all.
func TestFileStoreDefaultsRulesOn(t *testing.T) {
	s := NewFileStore("")
	states, err := s.RuleStates(context.Background(), Principal{Tenant: "acme"})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(states) != 0 {
		t.Fatalf("a fresh tenant should hold no overrides, got %v", states)
	}
	for _, r := range Apply(Catalog(), states) {
		if !r.Enabled {
			t.Fatalf("rule %s defaulted to DISABLED — an unassessed tenant would read as clean", r.RuleID)
		}
	}
}

func TestFileStorePersistsAndReloads(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security_control_plane.json")
	s := NewFileStore(path)
	rule := Catalog()[0].RuleID
	if err := s.SetRuleStates(context.Background(), "acme", false, "acme", []RuleState{{RuleID: rule, Enabled: false}}); err != nil {
		t.Fatalf("write rule: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("state file was not written: %v", err)
	}

	// A fresh store over the same file must see the same rows — under the same
	// tenant, never widened.
	reloaded := NewFileStore(path)
	states, err := reloaded.RuleStates(context.Background(), Principal{Tenant: "acme"})
	if err != nil || states[rule] {
		t.Fatalf("reload lost the rule override: %v %v", err, states)
	}
	if other, _ := reloaded.RuleStates(context.Background(), Principal{Tenant: "globex"}); len(other) != 0 {
		t.Fatalf("RELOAD LEAK: globex saw %d of acme's overrides", len(other))
	}
}

// TestFileStoreIgnoresARetiredViewsRegister: a state file written before the
// Saved Views page was removed (2026-12-02) still carries a `views` array. It
// loads without error, keeps its rule overrides, and the next write drops it.
func TestFileStoreIgnoresARetiredViewsRegister(t *testing.T) {
	path := filepath.Join(t.TempDir(), "security_control_plane.json")
	rule := Catalog()[0].RuleID
	old := `{"rules":[{"tenant_id":"acme","rule_id":"` + rule + `","enabled":false}],` +
		`"views":[{"tenant_id":"acme","id":"22222222-2222-4222-8222-222222222222","name":"mine","filters":{}}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewFileStore(path)
	if err := s.LoadErr(); err != nil {
		t.Fatalf("an old file with a views array failed to load: %v", err)
	}
	if st, _ := s.RuleStates(context.Background(), Principal{Tenant: "acme"}); st[rule] {
		t.Fatal("the rule override in an old file was lost")
	}
	if err := s.SetRuleStates(context.Background(), "acme", false, "acme", []RuleState{{RuleID: rule, Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]json.RawMessage
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if _, ok := back["views"]; ok {
		t.Fatalf("the rewritten file still carries the retired views register: %s", raw)
	}
}

// TestFileStoreDistinguishesMissingFromBroken is §10 as a test: a store file
// that has never been written is "nothing configured" and must be SILENT,
// while one that cannot be read is a FAILURE the caller can surface. Folding
// the two together is how a tenant whose disabled rules failed to load ends up
// looking at the full shipped catalog with no indication anything went wrong.
func TestFileStoreDistinguishesMissingFromBroken(t *testing.T) {
	fresh := NewFileStore(filepath.Join(t.TempDir(), "never-written.json"))
	if err := fresh.LoadErr(); err != nil {
		t.Fatalf("a never-written state file must not be reported as a failure: %v", err)
	}

	// A file that exists but is not the expected JSON IS a failure.
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{this is not json"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	bs := NewFileStore(broken)
	if bs.LoadErr() == nil {
		t.Fatal("a corrupt state file was silently treated as an empty store")
	}
	// …and it still SERVES: refusing to boot over a preferences file would be
	// worse than serving the shipped defaults, as long as the fact is reported.
	states, err := bs.RuleStates(context.Background(), Principal{Tenant: "acme"})
	if err != nil || len(states) != 0 {
		t.Fatalf("a store that failed to load must still serve empty state: %v %v", states, err)
	}

	// An unreadable file is likewise a failure, not an empty store.
	unreadable := filepath.Join(dir, "unreadable.json")
	if err := os.WriteFile(unreadable, []byte(`{"rules":[],"views":[]}`), 0o000); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root: mode 0000 is still readable, so the unreadable case cannot be exercised")
	}
	if us := NewFileStore(unreadable); us.LoadErr() == nil {
		t.Fatal("an unreadable state file was silently treated as an empty store")
	}
}
