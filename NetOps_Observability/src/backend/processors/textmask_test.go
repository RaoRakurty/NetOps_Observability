// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

import (
	"encoding/json"
	"strings"
	"testing"
)

func detector(t *testing.T, id, lane string) Rule {
	t.Helper()
	r, ok := CloneManagedRule(id, lane, "")
	if !ok {
		t.Fatalf("no detector %s", id)
	}
	return r
}

func TestTheMaskerHidesWhatTheWorkspaceHidesInAnyText(t *testing.T) {
	email := detector(t, "email", "syslog")
	exact := Rule{Lane: "cloudlogs", Type: TypeRedactPattern, Field: "message", PatternKind: PatternLiteral, Pattern: "Project Bluebird", Enabled: true}
	off := detector(t, "ipv4", "syslog")
	off.Enabled = false
	keys := detector(t, "password_field", "syslog") // a field rule: names a place, not a value
	m := NewMasker([]Rule{email, exact, off, keys, detector(t, "email", "security")})
	if m.Empty() || len(m.passes) != 2 {
		t.Fatalf("want 2 passes (email once, exact text), got %d", len(m.passes))
	}
	got, hit := m.String("jo@acme.example asked about Project Bluebird from 10.1.1.1")
	if !hit || strings.Contains(got, "jo@acme.example") || strings.Contains(got, "Bluebird") || !strings.Contains(got, "10.1.1.1") {
		t.Fatalf("masked %q (a disabled rule must not apply)", got)
	}
}

func TestTheMaskerKeepsJSONWellFormedAndFailsOnGarbage(t *testing.T) {
	m := NewMasker([]Rule{detector(t, "email", "syslog")})
	body := []byte(`{"model":"m","temperature":0.2,"messages":[{"role":"user","content":"who is jo@acme.example? <b>"}]}`)
	out, err := m.JSON(body)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("masked body is not JSON: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "jo@acme.example") || !strings.Contains(string(out), "<b>") || doc["temperature"] != 0.2 {
		t.Fatalf("masked body %s", out)
	}
	clean := []byte(`{"m":"nothing here"}`)
	if out, err := m.JSON(clean); err != nil || string(out) != string(clean) {
		t.Fatalf("a body with nothing to hide changed: %s %v", out, err)
	}
	if _, err := m.JSON([]byte("not json jo@acme.example")); err == nil {
		t.Fatal("a body that is not JSON was returned")
	}
	var none *Masker
	if s, hit := none.String("jo@acme.example"); hit || s != "jo@acme.example" || !none.Empty() {
		t.Fatal("a nil masker hid something")
	}
}
