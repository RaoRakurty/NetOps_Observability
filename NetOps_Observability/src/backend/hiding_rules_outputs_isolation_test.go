// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// hiding_rules_outputs_isolation_test.go — owner decision 12 revised
// (2026-12-19), PR 4: a workspace's hiding rules apply to text that never passed
// the ingest router — the change ledger's author and summary, Iris's change
// rows, and every model call — and (§3a) only the data owner's rules apply, so a
// rule of one workspace neither hides nor confirms anything in another's.

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/dem/experience"
	"netops/backend/internal/nlquery/plan"
	"netops/backend/processors"
)

const (
	hideEmailA = "jo@acme.example"
	hideCodeA  = "Project Bluebird"
	hideCodeB  = "Project Kestrel"
)

func hidingRules(t *testing.T, s *server, tenantA, tenantB string) {
	t.Helper()
	s.processors = processors.NewFileStore(filepath.Join(t.TempDir(), "processors.json"))
	email, ok := processors.CloneManagedRule("email", "syslog", "")
	if !ok {
		t.Fatal("no email detector")
	}
	literal := func(text string) processors.Rule {
		return processors.Rule{Lane: "cloudlogs", Type: processors.TypeRedactPattern, Field: "message",
			PatternKind: processors.PatternLiteral, Pattern: text, Enabled: true}
	}
	for tenant, rules := range map[string][]processors.Rule{tenantA: {email, literal(hideCodeA)}, tenantB: {literal(hideCodeB)}} {
		for _, r := range rules {
			if _, err := s.processors.Create(context.Background(), tenant, false, r); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestTheChangeLedgerShowsWhatTheOwnerHides(t *testing.T) {
	s, a, b := nlqAPIFixture(t)
	hidingRules(t, s, a.Tenant, b.Tenant)
	s.experienceStore = experience.NewFileStore("")
	now := time.Now().UTC()
	for _, c := range []experience.ChangeEvent{
		{TenantID: a.Tenant, ID: "chg-a", Type: experience.ChangeConfig, Object: "dev-a", ObjectKind: "device",
			Actor: hideEmailA, ActorType: experience.ChangeActorUser, Summary: "dev-a changed by " + hideEmailA + " for " + hideCodeA + " and " + hideCodeB},
		{TenantID: b.Tenant, ID: "chg-b", Type: experience.ChangeConfig, Object: "dev-b", ObjectKind: "device",
			Actor: hideEmailA, ActorType: experience.ChangeActorUser, Summary: "dev-b for " + hideCodeA + " and " + hideCodeB},
	} {
		c.Provenance = experience.Provenance{Source: experience.SourceConfigDrift, Producer: "test", EventAt: now.Add(-time.Minute),
			ObservedAt: now.Add(-time.Minute), Observation: experience.ObservationObserved, DataClass: experience.DataClassCustomerMetadata}
		if _, err := s.experienceStore.RecordChange(context.Background(), c); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/api/changes", "/api/changes/chg-a"} {
		code, out := changeAPICall(t, s, a, path)
		body := nlqJSON(out)
		if code != 200 || strings.Contains(body, hideEmailA) || strings.Contains(body, hideCodeA) {
			t.Errorf("A %s: its own hidden text shown: %d %s", path, code, body)
		}
		if !strings.Contains(body, hideCodeB) {
			t.Errorf("A %s: B's rule hid text in A's ledger (an oracle on B's rule): %s", path, body)
		}
	}
	code, out := changeAPICall(t, s, b, "/api/changes/chg-b")
	body := nlqJSON(out)
	if code != 200 || strings.Contains(body, hideCodeB) || !strings.Contains(body, hideCodeA) || !strings.Contains(body, hideEmailA) {
		t.Errorf("B: only B's rules apply to B's ledger: %d %s", code, body)
	}

	// Iris's change rows: the same owner rules.
	rows, _, err := s.nlqScopeFor(nil, a).Changes(context.Background(), plan.ChangeQuery{From: now.Add(-time.Hour), To: now.Add(time.Minute), Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("Iris read no change rows for A")
	}
	for _, r := range rows {
		if strings.Contains(r.Actor+r.Summary, hideEmailA) || strings.Contains(r.Summary, hideCodeA) {
			t.Errorf("Iris row shows A's hidden text: %+v", r)
		}
	}

	// Fail closed: rules that cannot be read show nothing.
	s.processors = failingProcessorStore{s.processors}
	if code, _ := changeAPICall(t, s, a, "/api/changes"); code != http.StatusServiceUnavailable {
		t.Errorf("unreadable rules: %d, want 503", code)
	}
}

func TestPlatformRulesAreReadUnderBothOfTheirKeys(t *testing.T) {
	s := &server{processors: processors.NewFileStore(filepath.Join(t.TempDir(), "p.json"))}
	for i, key := range []string{"", TenantGlobal} {
		r := processors.Rule{Lane: "applogs", Type: processors.TypeRedactPattern, Field: "message",
			PatternKind: processors.PatternLiteral, Pattern: []string{"alpha-secret", "beta-secret"}[i], Enabled: true}
		if _, err := s.processors.Create(context.Background(), key, true, func() processors.Rule { r.TenantID = key; return r }()); err != nil {
			t.Fatal(err)
		}
	}
	hide, err := s.workspaceHider(context.Background(), TenantGlobal)
	if err != nil || hide == nil {
		t.Fatalf("no platform hider: %v", err)
	}
	if got := hide("alpha-secret beta-secret"); strings.Contains(got, "secret") {
		t.Fatalf("platform rules under one key were missed: %q", got)
	}
	if h, err := s.workspaceHider(context.Background(), "acme"); h != nil || err != nil {
		t.Fatalf("a tenant with no rules got the platform's: %v", err)
	}
}

func TestModelCallsCarryOnlyTheCallersHiddenTextHidden(t *testing.T) {
	s := groundingTestServer(t)
	hidingRules(t, s, "t-a", "t-b")
	cap := &capturingTransport{}
	restore := ai.SwapProviderHTTPForTest(&http.Client{Transport: cap})
	defer restore()
	send := func(c jwtClaims) string {
		t.Helper()
		cap.body = nil
		body := `{"m":"` + hideEmailA + " " + hideCodeA + " " + hideCodeB + `"}`
		if _, err := ai.ProviderDo(s.egressCtx(context.Background(), c), "https://api.openai.com/v1/chat/completions", nil, []byte(body), "openai"); err != nil {
			t.Fatal(err)
		}
		return string(cap.body)
	}
	sent := send(jwtClaims{Tenant: "t-a", Sub: "u", Role: "viewer"})
	if strings.Contains(sent, hideEmailA) || strings.Contains(sent, hideCodeA) {
		t.Errorf("t-a's hidden text left for the provider: %s", sent)
	}
	if !strings.Contains(sent, hideCodeB) {
		t.Errorf("t-b's rule masked t-a's payload (an oracle on t-b's exact text): %s", sent)
	}
	cross := jwtClaims{Sub: "root", Role: "admin", Tenant: TenantGlobal}
	if _, c := principalTenant(cross); !c {
		t.Skip("fixture: platform admin is not cross-tenant here")
	}
	if sent := send(cross); strings.Contains(sent, hideCodeA) || strings.Contains(sent, hideCodeB) || strings.Contains(sent, hideEmailA) {
		t.Errorf("a cross-tenant caller's model call kept a workspace's hidden text: %s", sent)
	}
	s.processors = failingProcessorStore{s.processors}
	if sent := send(jwtClaims{Tenant: "t-a", Sub: "u", Role: "viewer"}); sent != "{}" {
		t.Errorf("unreadable rules: the provider got %s, want {}", sent)
	}
}

type failingProcessorStore struct{ processors.Store }

func (failingProcessorStore) List(context.Context, string, bool) ([]processors.Rule, error) {
	return nil, errors.New("store down")
}

func (failingProcessorStore) AllEnabled(context.Context) ([]processors.Rule, error) {
	return nil, errors.New("store down")
}
