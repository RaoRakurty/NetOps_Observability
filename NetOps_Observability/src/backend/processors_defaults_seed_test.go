// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// processors_defaults_seed_test.go — owner decision 13: every workspace (the
// platform and each tenant, existing or new) gets the secret detectors once, as
// its own rules, with an audit row naming the system as the actor (§3a: each
// workspace's rules stay its own).

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"netops/backend/internal/audit"
	"netops/backend/processors"
)

func TestEveryWorkspaceIsSeededOnceWithAnAuditRow(t *testing.T) {
	dir := t.TempDir()
	ts, err := newTenantStore(filepath.Join(dir, "tenants.json"))
	if err != nil {
		t.Fatal(err)
	}
	acme, err := ts.Create("Acme", "acme", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	au, err := newAuditStore(filepath.Join(dir, "audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &server{tenants: ts, audit: au, processors: processors.NewFileStore(filepath.Join(dir, "processors.json"))}
	markerPath := filepath.Join(dir, "processor_defaults.json")
	marker, err := processors.NewDefaultsMarker(func(string) ([]byte, error) {
		b, err := os.ReadFile(markerPath)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fs.ErrNotExist
		}
		return b, err
	}, func(_ string, b []byte) error { return os.WriteFile(markerPath, b, 0o600) }, "k")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s.seedProcessorDefaultsWith(ctx, marker)

	n := len(processors.DefaultDetectorIDs())
	own := func(tenant string) []processors.Rule {
		rules, err := s.processors.List(ctx, tenant, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.TenantID != tenant {
				t.Fatalf("%s lists %s's rule", tenant, r.TenantID)
			}
		}
		return rules
	}
	if got := len(own(acme.ID)); got != 4*n {
		t.Fatalf("existing tenant got %d defaults, want %d", got, 4*n)
	}
	if got := len(own(TenantGlobal)); got != 5*n {
		t.Fatalf("platform got %d defaults, want %d (with its app logs)", got, 5*n)
	}

	// A tenant created later is covered on the next pass; nobody is seeded twice.
	beta, err := ts.Create("Beta", "beta", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	s.seedProcessorDefaultsWith(ctx, marker)
	if len(own(beta.ID)) != 4*n || len(own(acme.ID)) != 4*n || len(own(TenantGlobal)) != 5*n {
		t.Fatal("a later pass did not cover the new tenant, or seeded someone twice")
	}

	events, err := au.List(TenantGlobal, true, audit.Query{})
	if err != nil {
		t.Fatal(err)
	}
	seeded := map[string]int{}
	for _, e := range events {
		if e.Method == "SEED" && e.Actor == processors.DefaultsActor && e.Detail["action"] == "processor_defaults_seed" {
			seeded[e.Tenant]++
		}
	}
	for _, tenant := range []string{TenantGlobal, acme.ID, beta.ID} {
		if seeded[tenant] != 1 {
			t.Errorf("%s has %d seed audit rows, want 1 (all: %v)", tenant, seeded[tenant], seeded)
		}
	}
}

// Seeding runs under its own budget, not the config write's 15 s (lab,
// 2026-12-19: a shared budget cut the first pass short and failed the write).
func TestSeedingHasItsOwnTimeBudget(t *testing.T) {
	dir := t.TempDir()
	ts, err := newTenantStore(filepath.Join(dir, "tenants.json"))
	if err != nil {
		t.Fatal(err)
	}
	rec := &deadlineStore{Store: processors.NewFileStore(filepath.Join(dir, "p.json"))}
	s := &server{tenants: ts, processors: rec}
	marker, err := processors.NewDefaultsMarker(func(string) ([]byte, error) { return nil, fs.ErrNotExist },
		func(string, []byte) error { return nil }, "k")
	if err != nil {
		t.Fatal(err)
	}
	s.seedProcessorDefaultsWith(context.Background(), marker)
	if rec.left < time.Minute {
		t.Fatalf("seeding saw %v of budget, want its own %v", rec.left, processorsSeedBudget)
	}
}

type deadlineStore struct {
	processors.Store
	left time.Duration
}

func (d *deadlineStore) List(ctx context.Context, tenant string, cross bool) ([]processors.Rule, error) {
	if dl, ok := ctx.Deadline(); ok {
		d.left = time.Until(dl)
	}
	return d.Store.List(ctx, tenant, cross)
}
