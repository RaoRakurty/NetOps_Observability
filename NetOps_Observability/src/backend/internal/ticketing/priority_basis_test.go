// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

// priority_basis_test.go — governance policy 3 at the destinations: the basis
// reaches the ticket text, business impact is never re-sent on an update, and
// the basis text does not by itself count as a change.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPriorityBasisReachesTheTicketText(t *testing.T) {
	p := Payload{CorrObjectID: "11111111-2222-4333-8444-555555555555", Title: "t", Verdict: "confirmed",
		Impact: 2, Urgency: 1, PriorityBasis: "Urgency high: the fault is confirmed and critical. Customer impact was not measured."}
	if d := snowDescription(p); !strings.Contains(d, "Priority basis: Urgency high") {
		t.Errorf("ServiceNow description lacks the basis:\n%s", d)
	}
	if d := snowDescription(Payload{Title: "t"}); strings.Contains(d, "Priority basis") {
		t.Errorf("an empty basis must render nothing:\n%s", d)
	}
}

func TestUpdateNeverSendsBusinessImpact(t *testing.T) {
	t.Setenv("SSRF_ALLOW_PRIVATE", "true")
	m := newMockServiceNow()
	defer m.Close()
	a, cfg := m.adapter(), m.cfg()
	p := samplePayload("obj-p3")
	p.Impact, p.Urgency = 2, 2
	ref, err := a.CreateIncident(t.Context(), cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	// A person raised the business impact in ServiceNow; then the verdict moved.
	m.mu.Lock()
	m.incidents[ref.SysID]["impact"] = "1"
	m.mu.Unlock()
	p.Impact, p.Urgency = 3, 1
	if err := a.UpdateIncident(t.Context(), cfg, ref, p); err != nil {
		t.Fatal(err)
	}
	inc, _ := m.incidentByCorr("obj-p3")
	if inc["impact"] != "1" {
		t.Errorf("impact = %v after an update: a person's business impact was overwritten", inc["impact"])
	}
	if inc["urgency"] != "1" {
		t.Errorf("urgency = %v: technical urgency must still follow the evidence", inc["urgency"])
	}
	if _, ok := snowIncidentFields(cfg, p)["impact"]; !ok {
		t.Error("creation must still set impact")
	}
}

func TestPayloadHashIgnoresTheBasisText(t *testing.T) {
	p := Payload{CorrObjectID: "x", Title: "t", Impact: 2, Urgency: 1}
	q := p
	q.PriorityBasis = "Urgency high: the fault is confirmed."
	if PayloadHash(p) != PayloadHash(q) {
		t.Error("the basis text alone changed the payload hash: every open ticket would update once")
	}
	q.RCAURL = "https://new.example/#/investigate/rca?id=x"
	if PayloadHash(p) != PayloadHash(q) {
		t.Error("a new public address alone changed the hash: every open ticket would update once")
	}
	r := p
	r.Urgency = 2
	if PayloadHash(p) == PayloadHash(r) {
		t.Error("an urgency change must change the hash")
	}
	b, _ := json.Marshal(q)
	if !strings.Contains(string(b), `"priority_basis"`) {
		t.Error("the basis must still travel in the outbox payload")
	}
}

func TestPagerDutyCarriesTheBasisAndKeepsTechnicalSeverity(t *testing.T) {
	t.Setenv("SSRF_ALLOW_PRIVATE", "true")
	f := newFakePD()
	defer f.srv.Close()
	p := pdPayload("11111111-1111-4111-8111-111111111111")
	p.Impact, p.Urgency, p.PriorityBasis = 2, 1, "Urgency high: the fault is confirmed and critical. Customer impact was not measured."
	if _, err := f.adapter().CreateIncident(t.Context(), f.cfg("t_a"), p); err != nil {
		t.Fatal(err)
	}
	ev := f.all()
	if len(ev) != 1 {
		t.Fatalf("events = %d", len(ev))
	}
	pl, _ := ev[0]["payload"].(map[string]any)
	if pl["severity"] != "critical" {
		t.Errorf("severity = %v: urgent technical alerts are never suppressed", pl["severity"])
	}
	det, _ := pl["custom_details"].(map[string]any)
	if det["priority_basis"] != p.PriorityBasis {
		t.Errorf("custom_details.priority_basis = %v", det["priority_basis"])
	}
}
