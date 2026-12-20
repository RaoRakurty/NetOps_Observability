// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"testing"
)

const e6Tpl = "sig.ent.access.local-link-fault"

func e6Row(tenant, subj, role, sid, note string) map[string]any {
	return map[string]any{"tenant_id": tenant, "subject_kind": "hypothesis", "subject_id": subj,
		"role": role, "signal_id": sid, "note": note}
}

func TestParseHypEvidenceNote(t *testing.T) {
	cases := []struct {
		note, clause, weight string
		of                   int
	}{
		{"clause=link_state_change required n=3 shown=3", "link_state_change", "required", 3},
		{"clause=if_metric_anomaly context — not a witness n=12 shown=8", "if_metric_anomaly", "context — not a witness", 12},
		{"clause=bgp_session_down discriminator n=1 shown=1 — prefer sig.x.y", "bgp_session_down", "discriminator", 1},
		{"grounded topo:shared:a w=0.9", "", "", 0},
		{"clause=broken", "", "", 0},
		{"clause=if_errors required n=x shown=1", "if_errors", "required", 0},
		{"clause=if_errors required n=-3 shown=1", "if_errors", "required", 0},
	}
	for _, c := range cases {
		cl, w, of := parseHypEvidenceNote(c.note)
		if cl != c.clause || w != c.weight || of != c.of {
			t.Errorf("parse(%q) = %q %q %d, want %q %q %d", c.note, cl, w, of, c.clause, c.weight, c.of)
		}
	}
}

func TestHypothesisEvidenceResolvesOwnRowsOnly(t *testing.T) {
	sigs := []map[string]any{
		{"signal_id": "s1", "kind": "link_state_change", "entity_id": "sw1:Gi0/1", "ts": "2026-12-20 01:00:02"},
		{"signal_id": "s2", "kind": "if_errors", "entity_id": "sw1:Gi0/1", "ts": "2026-12-20 01:00:01"},
		{"signal_id": "s3", "kind": "bgp_session_down", "entity_id": "r1", "ts": "2026-12-20 01:00:03"},
	}
	ev := []map[string]any{
		e6Row("A", e6Tpl, "supports", "s1", "clause=link_state_change required n=1 shown=1"),
		e6Row("A", e6Tpl, "supports", "s2", "clause=if_errors required n=1 shown=1"),
		e6Row("A", e6Tpl, "supports", "s2", "clause=if_errors required n=1 shown=1"), // duplicate
		e6Row("A", e6Tpl, "contradicts", "s3", "clause=bgp_session_down discriminator n=1 shown=1 — prefer sig.x"),
		e6Row("A", "sig.x", "discriminates", "s3", "clause=bgp_session_down discriminator n=1 shown=1 — rules out "+e6Tpl),
		e6Row("A", e6Tpl, "supports", "gone", "clause=if_errors required n=2 shown=2"),                            // aged out
		e6Row("B", e6Tpl, "supports", "s3", "clause=link_state_change required n=1 shown=1"),                      // foreign tenant
		{"subject_kind": "edge", "subject_id": "a->b", "role": "supports", "signal_id": "s1", "note": "grounded"}, // not a hypothesis row
	}
	by := hypothesisEvidenceBySubject(ev, sigs, "A")
	he := by[e6Tpl]
	if he == nil || len(he.Supporting) != 2 || len(he.Contradicting) != 1 || he.OutsideWindow != 1 {
		t.Fatalf("evidence = %+v", he)
	}
	if he.Supporting[0].SignalID != "s2" || he.Supporting[1].SignalID != "s1" {
		t.Fatalf("supporting must be ordered by time: %+v", he.Supporting)
	}
	if he.Supporting[1].Kind != "link_state_change" || he.Supporting[1].Entity != "sw1:Gi0/1" || he.Supporting[1].Weight != "required" {
		t.Fatalf("ref = %+v", he.Supporting[1])
	}
	for _, r := range append(he.Supporting, he.Contradicting...) {
		if r.SignalID == "s3" && r.Clause == "link_state_change" {
			t.Fatal("a row stamped with another tenant must be dropped")
		}
	}
	if x := by["sig.x"]; x == nil || len(x.RulesOut) != 1 || x.RulesOut[0].SignalID != "s3" {
		t.Fatalf("discriminates → rules_out on the competitor: %+v", x)
	}
}

func TestNoHypothesisRowsLeavesTheFieldAbsent(t *testing.T) {
	hyps := []rcaHypothesis{{ID: e6Tpl}}
	attachHypothesisEvidence(hyps, []map[string]any{{"subject_kind": "edge", "signal_id": "s1"}}, nil, "A")
	if hyps[0].Evidence != nil {
		t.Fatalf("no hypothesis rows → no evidence field, got %+v", hyps[0].Evidence)
	}
	b, err := json.Marshal(hyps[0])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["evidence"]; ok {
		t.Fatalf("absent stream must not serialize as evidence: %s", b)
	}
}

func TestTimelineIgnoresHypothesisRows(t *testing.T) {
	sigs := func() []map[string]any {
		return []map[string]any{{"signal_id": "s1", "kind": "link_state_change", "entity_type": "interface", "entity_id": "sw1:Gi0/1", "modality_class": "device_telemetry"}}
	}
	edge := map[string]any{"subject_kind": "edge", "subject_id": "a->b", "role": "supports", "signal_id": "s1", "note": "g"}
	without := sigs()
	base := MergeTimelineEvidence(without, []map[string]any{edge}, nil, "s1")
	with := sigs()
	got := MergeTimelineEvidence(with, []map[string]any{edge, e6Row("A", e6Tpl, "contradicts", "s1", "clause=x discriminator n=1 shown=1")}, nil, "s1")
	bj, _ := json.Marshal(base)
	gj, _ := json.Marshal(got)
	if string(bj) != string(gj) {
		t.Fatalf("timeline counts moved with hypothesis rows:\n%s\n%s", bj, gj)
	}
	wj, _ := json.Marshal(without[0]["evidence"])
	hj, _ := json.Marshal(with[0]["evidence"])
	if string(wj) != string(hj) {
		t.Fatalf("a signal's timeline evidence moved: %s vs %s", wj, hj)
	}
}

func TestReportCarriesHypothesisEvidence(t *testing.T) {
	meta := testMeta("open", "suspected", e6Tpl,
		testHyp(e6Tpl, 0.6, "suspected", []string{"link_state_change"}, nil, nil, "netops", false))
	meta["tenant_id"] = "A"
	sigs := []map[string]any{
		testSig("link_state_change", "device_telemetry", "sw1", "interface", "sw1:Gi0/1", "high", "2026-07-12 18:12:00", true, nil),
	}
	sid := sigs[0]["signal_id"].(string)
	rep := BuildReport(ReportInput{ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Meta: meta, Signals: sigs, Now: rcaTestNow,
		Evidence: []map[string]any{
			e6Row("A", e6Tpl, "supports", sid, "clause=link_state_change required n=1 shown=1"),
			e6Row("B", e6Tpl, "supports", sid, "clause=if_errors required n=1 shown=1"),
		}})
	var h *rcaHypothesis
	for i := range rep.Hypotheses {
		if rep.Hypotheses[i].ID == e6Tpl {
			h = &rep.Hypotheses[i]
		}
	}
	if h == nil || h.Evidence == nil || len(h.Evidence.Supporting) != 1 || h.Evidence.Supporting[0].Clause != "link_state_change" {
		t.Fatalf("hypothesis evidence = %+v", h)
	}
}
