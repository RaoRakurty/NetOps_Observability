// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// processors_data_handling_test.go — the console path of sensitive data
// handling: what a tenant admin can save, what the history says, and that a
// sealed value stays readable to the right person for as long as it is stored.
// What the rules DO to a record is proven by processors/testdata/
// sensitive_corpus.json, in the preview and in the real pipeline.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"netops/backend/processors"
	"netops/backend/sealing"
)

func createRule(t *testing.T, do func(method, path string, body any) (int, []byte), body map[string]any) processors.Rule {
	t.Helper()
	st, b := do("POST", "/api/pipeline/processors", body)
	if st != http.StatusCreated {
		t.Fatalf("create %v: %d %s", body["type"], st, b)
	}
	var r processors.Rule
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// A tenant admin could not save a seal rule at all: it was validated before it
// had an owner. An edit must not move it, and the body never names the owner.
func TestTenantAdminSavesASealRule(t *testing.T) {
	ts, _, _ := sealTestServer(t)
	admin := login(t, ts, "admin", "Passw0rd!2345").Token
	tenantID := createTenantFor(t, ts, admin, "acme")
	tok := createUserFor(t, ts, admin, "acme-admin", "admin", tenantID)
	call := func(m, p string, b any) (int, []byte) { return do(t, ts, m, p, tok, b) }

	r := createRule(t, call, map[string]any{
		"lane": "applogs", "type": "seal", "field": "card", "data_type": "card", "tenant_id": "someone-else",
	})
	if r.TenantID != tenantID {
		t.Fatalf("owner = %q, want the caller's tenant %q", r.TenantID, tenantID)
	}
	st, b := call("PUT", "/api/pipeline/processors/"+r.ID, map[string]any{
		"lane": "applogs", "type": "seal", "field": "card", "data_type": "pan", "tenant_id": "someone-else",
	})
	if st != http.StatusOK {
		t.Fatalf("edit a seal rule: %d %s", st, b)
	}
	var edited processors.Rule
	if err := json.Unmarshal(b, &edited); err != nil || edited.TenantID != tenantID || edited.DataType != "pan" {
		t.Fatalf("edited rule = %+v (%v)", edited, err)
	}
}

func TestRuleHistoryNamesTheEditor(t *testing.T) {
	ts, s, _ := sealTestServer(t)
	admin := login(t, ts, "admin", "Passw0rd!2345").Token
	tenantID := createTenantFor(t, ts, admin, "acme")
	alice := createUserFor(t, ts, admin, "alice", "admin", tenantID)
	bob := createUserFor(t, ts, admin, "bob", "admin", tenantID)

	body := map[string]any{"lane": "syslog", "type": "mask", "field": "user", "keep_last": 0}
	r := createRule(t, func(m, p string, b any) (int, []byte) { return do(t, ts, m, p, alice, b) }, body)
	// "Keep nothing" is a choice, not a missing value.
	if r.KeepLast == nil || *r.KeepLast != 0 {
		t.Fatalf("keep_last 0 was not kept: %+v", r.KeepLast)
	}
	if st, b := do(t, ts, "PUT", "/api/pipeline/processors/"+r.ID, bob, body); st != 200 {
		t.Fatalf("edit: %d %s", st, b)
	}
	st, b := do(t, ts, "GET", "/api/pipeline/processors/"+r.ID+"/versions", alice, nil)
	if st != 200 {
		t.Fatalf("versions: %d %s", st, b)
	}
	var got struct {
		Versions []processorVersionRow `json:"versions"`
	}
	if err := json.Unmarshal(b, &got); err != nil || len(got.Versions) != 2 {
		t.Fatalf("versions = %s (%v)", b, err)
	}
	// Switching a rule off, and deleting it, say what was lost.
	if st, b := do(t, ts, "DELETE", "/api/pipeline/processors/"+r.ID, bob, nil); st != 200 {
		t.Fatalf("delete: %d %s", st, b)
	}
	events, err := s.audit.List(TenantGlobal, true, auditQuery{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[any]bool{}
	for _, e := range events {
		if e.Detail["target"] == r.ID {
			seen[e.Detail["action"]] = true
		}
	}
	if !seen["processor.created"] || !seen["processor.updated"] || !seen["processor.deleted"] {
		t.Fatalf("the audit trail does not say what changed: %v", seen)
	}
	if got.Versions[0].ChangedByName != "bob" || got.Versions[1].ChangedByName != "alice" {
		t.Fatalf("history blames the wrong person: newest %q, first %q", got.Versions[0].ChangedByName, got.Versions[1].ChangedByName)
	}
}

// A value sealed last month must open after its rule is edited or deleted, and
// the trail must name what was really read, whatever the request claimed.
func TestRevealSurvivesRuleChangesAndAuditsTheRealValue(t *testing.T) {
	ts, s, provider := sealTestServer(t)
	admin := login(t, ts, "admin", "Passw0rd!2345").Token
	tenantID := createTenantFor(t, ts, admin, "acme")
	tok := createUserFor(t, ts, admin, "acme-admin", "admin", tenantID)
	call := func(m, p string, b any) (int, []byte) { return do(t, ts, m, p, tok, b) }

	r := createRule(t, call, map[string]any{"lane": "applogs", "type": "seal", "field": "card", "data_type": "card"})
	sealed, err := provider.Seal(context.Background(), sealing.Context{
		Tenant: tenantID, ProcessorID: r.ID, Field: "card", DataType: "card"}, "4111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	reveal := func(when string) {
		t.Helper()
		st, b := call("POST", unsealPath, map[string]any{
			"value": sealed, "reason": when, "field": "hostname", "data_type": "harmless", "processor_id": "made-up"})
		var out unsealResponse
		if err := json.Unmarshal(b, &out); st != 200 || err != nil || out.Value != "4111111111111111" {
			t.Fatalf("%s: %d %s", when, st, b)
		}
		events, err := s.audit.List(TenantGlobal, true, auditQuery{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.Detail["reason"] != when {
				continue
			}
			if e.Detail["field"] != "card" || e.Detail["data_type"] != "card" || e.Detail["processor_id"] != r.ID {
				t.Fatalf("%s: the trail recorded the caller's claim: %v", when, e.Detail)
			}
			return
		}
		t.Fatalf("%s: no audit record", when)
	}
	reveal("rule live")
	if st, b := call("PUT", "/api/pipeline/processors/"+r.ID, map[string]any{
		"lane": "applogs", "type": "seal", "field": "card", "data_type": "pan"}); st != 200 {
		t.Fatalf("edit: %d %s", st, b)
	}
	reveal("after edit")
	if st, b := call("DELETE", "/api/pipeline/processors/"+r.ID, nil); st/100 != 2 {
		t.Fatalf("delete: %d %s", st, b)
	}
	reveal("after delete")

	// The compliance page names the person, not an account id.
	st, b := call("GET", unsealPath+"/audit", nil)
	var trail []auditRow
	if err := json.Unmarshal(b, &trail); st != 200 || err != nil || len(trail) != 3 || trail[0].ActorName != "acme-admin" {
		t.Fatalf("access trail: %d %s", st, b)
	}

	// Another tenant's admin learns nothing, including that the value exists.
	otherID := createTenantFor(t, ts, admin, "globex")
	other := createUserFor(t, ts, admin, "globex-admin", "admin", otherID)
	if st, b := do(t, ts, "POST", unsealPath, other, map[string]any{"value": sealed, "reason": "support case 1"}); st != http.StatusNotFound {
		t.Fatalf("cross-tenant reveal: %d %s", st, b)
	}
	if got, err := s.processors.SealContexts(context.Background(), otherID); err != nil || len(got) != 0 {
		t.Fatalf("TENANT LEAK: globex sees acme's seal history: %+v (%v)", got, err)
	}
}

// A pattern the pipeline cannot run is refused at save: the generated file
// holds every tenant's rules, and Vector refuses the file whole.
func TestUnsafePatternsAreRefusedAtSave(t *testing.T) {
	ts, _, _ := sealTestServer(t)
	admin := login(t, ts, "admin", "Passw0rd!2345").Token
	tenantID := createTenantFor(t, ts, admin, "acme")
	tok := createUserFor(t, ts, admin, "acme-admin", "admin", tenantID)
	for name, body := range map[string]map[string]any{
		"look-ahead":      {"type": "redact_pattern", "field": "message", "pattern_kind": "regex", "pattern": `a(?=b)`},
		"not a boundary":  {"type": "redact_pattern", "field": "message", "pattern_kind": "regex", "pattern": `a\Bb`},
		"huge repetition": {"type": "redact_pattern", "field": "message", "pattern_kind": "regex", "pattern": `(?:\pL{900}x){30}`},
		"bad condition":   {"type": "drop_event", "match": map[string]any{"field": "message", "op": "regex", "value": `a\Bb`}},
		"flow number":     {"lane": "flows", "type": "mask", "field": "bytes"},
		"flow number key": {"lane": "flows", "type": "redact_keys", "keys": []string{"dst_port"}},
		"owned field":     {"type": "drop_field", "field": "cx_quarantine"},
		"owned key":       {"type": "redact_keys", "keys": []string{"cx_event_id"}},
	} {
		if body["lane"] == nil {
			body["lane"] = "syslog"
		}
		if st, b := do(t, ts, "POST", "/api/pipeline/processors", tok, body); st != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, st, b)
		}
	}
}

// A tenant never owns application logs, so it is not offered a rule for them.
func TestCatalogOffersOnlyLanesThatCanAct(t *testing.T) {
	ts, _, _ := sealTestServer(t)
	admin := login(t, ts, "admin", "Passw0rd!2345").Token
	tok := createUserFor(t, ts, admin, "acme-admin", "admin", createTenantFor(t, ts, admin, "acme"))
	lanes := func(token string) (out string) {
		st, b := do(t, ts, "GET", "/api/pipeline/processors/catalog", token, nil)
		var c struct {
			Lanes []string `json:"lanes"`
		}
		if err := json.Unmarshal(b, &c); st != 200 || err != nil {
			t.Fatalf("catalog: %d %s", st, b)
		}
		return strings.Join(c.Lanes, " ")
	}
	if got := lanes(tok); got != "syslog snmptrap cloudlogs security flows" {
		t.Errorf("tenant lanes = %q", got)
	}
	if got := lanes(admin); got != strings.Join(processors.LaneOrder, " ") {
		t.Errorf("platform lanes = %q", got)
	}
}

// A rule the pipeline cannot run says so in the list. Saving one is refused;
// this one is planted as an earlier release could have left it.
func TestListNamesARuleThatIsNotRunning(t *testing.T) {
	ts, s, _ := sealTestServer(t)
	admin := login(t, ts, "admin", "Passw0rd!2345").Token
	for _, pattern := range []string{"card-[0-9]+", `a\Bb`} {
		if _, err := s.processors.Create(context.Background(), "", true, processors.Rule{
			Lane: "syslog", Type: processors.TypeRedactPattern, Enabled: true,
			Field: "message", PatternKind: processors.PatternRegex, Pattern: pattern}); err != nil {
			t.Fatal(err)
		}
	}
	st, b := do(t, ts, "GET", "/api/pipeline/processors", admin, nil)
	var got struct {
		Rules []processorRow `json:"rules"`
	}
	if err := json.Unmarshal(b, &got); st != 200 || err != nil || len(got.Rules) != 2 {
		t.Fatalf("list: %d %s", st, b)
	}
	for _, r := range got.Rules {
		if broken := r.Pattern == `a\Bb`; broken != (r.Problem != "") {
			t.Errorf("%s: problem = %q", r.Pattern, r.Problem)
		}
	}
}
