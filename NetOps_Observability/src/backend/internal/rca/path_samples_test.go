// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netops/backend/internal/casebrief"
)

// pathSampleReports are the three states of the approved design, produced by
// the code from invented signals and traces.
func pathSampleReports(t *testing.T) map[string]Report {
	t.Helper()
	check := func(hms string) map[string]any {
		s := failedCheck(hms, nil)
		s["value"], s["probe_scope"] = 100.0, "customer_path"
		return s
	}
	meta := func() map[string]any {
		return testMeta("open", "suspected", "undetermined", nil)
	}
	topo := TopologyContext{State: "context", Nodes: []TopoCtxNode{{ID: "a", Label: "cedge-60", Anchor: true, Managed: true}, {ID: "b", Label: "cedge-20", Managed: true}, {ID: "c", Label: "mpls", Managed: false}},
		Edges:    []TopoCtxEdge{{ID: "e1", A: "a", B: "b", APort: "Tu1", BPort: "Tu1", Relationship: "overlay", Freshness: "current"}, {ID: "e2", A: "a", B: "c", Relationship: "membership", Freshness: "current"}},
		Unmapped: []string{"10.9.9.9"}}
	seen := trace("obs-1", "18:05:30", false, "10.1.0.1", "10.2.0.1", "10.9.0.7", "10.60.0.2")
	seen.Hops[0].Name, seen.Hops[1].Name, seen.Hops[3].Name = "dal-core-01", "dal-edge-01", "fw-dc-02"
	build := func(sigs []map[string]any, cands []PathCandidate, tc TopologyContext) Report {
		in := testReportInput(meta(), sigs)
		if tc.State != "" { // the engine records the interface of the BFD session as affected
			in.Meta["affected"] = `{"interfaces":["cedge-60:Tu1"]}`
		}
		in.PathFinding = BuildPathFinding(sigs, cands, false, tc)
		rep := BuildReport(in)
		rep.TopologyContext = tc
		return rep
	}
	base := []map[string]any{check("18:00:00"), check("18:05:00")}
	old := portTrace("obs-3", "17:59:00", "tcp", 443, true, "10.1.0.1", "10.9.0.7", "10.60.10.10")
	moved := portTrace("obs-4", "18:05:30", "tcp", 443, false, "10.1.0.1", "10.9.0.8", "")
	flap := portTrace("obs-5", "18:02:00", "tcp", 443, false, "10.1.0.1", "10.9.0.7", "")
	return map[string]Report{
		"4-path-changed":     build(base, []PathCandidate{old, moved}, TopologyContext{}),
		"5-several-paths":    build(base, []PathCandidate{old, portTrace("obs-6", "18:00:20", "tcp", 443, false, "10.1.0.1", "10.9.0.8", ""), flap, moved}, TopologyContext{}),
		"6-other-service":    build(base, []PathCandidate{portTrace("obs-7", "18:05:30", "tcp", 8443, true, "10.1.0.1", "10.9.0.7", "10.60.10.10")}, TopologyContext{}),
		"1-block-verified":   build(append(append([]map[string]any{}, base...), denial("17:59:59", nil)), []PathCandidate{seen}, TopologyContext{}),
		"2-location-unknown": build(base, []PathCandidate{trace("obs-2", "18:05:30", false, "10.1.0.1", "10.2.0.1", "10.9.0.7", "", "", "")}, TopologyContext{}),
		"3-topology-only":    build([]map[string]any{testSig("bfd_down", "control_plane", "cedge-60", "interface", "cedge-60:Tu1", "high", pathDay+"18:00:00", true, nil)}, nil, topo),
	}
}

func TestPathFindingInTheDocument(t *testing.T) {
	for name, rep := range pathSampleReports(t) {
		if len(rep.Quality.Errors) > 0 {
			t.Errorf("%s: the report is held as a draft: %+v", name, rep.Quality.Errors)
		}
		html, err := RenderReportHTML(rep)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if dir := os.Getenv("RCA_SAMPLE_DIR"); dir != "" {
			if err := os.WriteFile(filepath.Join(dir, name+".html"), html, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		doc := string(html)
		sec := doc[strings.Index(doc, "6 · Where the break is"):strings.Index(doc, "7 · Background on this device")]
		if !strings.Contains(sec, rep.PathFinding.Headline) || !strings.Contains(sec, rep.PathFinding.Badge) {
			t.Errorf("%s: section 6 does not print the finding", name)
		}
		if rep.PathFinding.State == PathBlockVerified {
			// One document, one story: nothing may still call the block unrelated or unmeasured.
			for _, bad := range []string{"Separately: ", "No shared device", "Trace the path from", "No measured path", "does not concentrate", "Default triage owner", "the engine", "vantage independence", "failed check transaction"} {
				if strings.Contains(doc, bad) {
					t.Errorf("%s: the document contradicts the verified block: %q", name, bad)
				}
			}
			if rep.Brief.Next.Owner != "Security" || rep.Document.Owner.Owner != "Security" {
				t.Errorf("%s: owners disagree: %q and %q", name, rep.Brief.Next.Owner, rep.Document.Owner.Owner)
			}
			if rep.RootCause.Identified {
				t.Errorf("%s: a denial is not a root cause", name)
			}
		}
		if rep.PathFinding.Path != nil && rep.Brief.Next.Text != rep.PathFinding.Next.Text {
			t.Errorf("%s: two next checks: %q and %q", name, rep.Brief.Next.Text, rep.PathFinding.Next.Text)
		}
		red := strings.Contains(sec, `class="dot denied"`)
		if red != (rep.PathFinding.State == PathBlockVerified) {
			t.Errorf("%s: a red mark is drawn = %v with state %s", name, red, rep.PathFinding.State)
		}
		if rep.PathFinding.Path == nil && strings.Contains(sec, `class="chain"`) {
			t.Errorf("%s: a path is drawn without a trace", name)
		}
		if strings.HasPrefix(name, "2") && !strings.Contains(sec, "3 probe positions") {
			t.Errorf("%s: silent hops are not shown as one gap", name)
		}
	}
}

// TestPathSamplesGolden pins the exact JSON the browser test renders
// (src/frontend/e2e/rcaPathFinding.spec.ts), so the page is tested against what
// the server really sends.
func TestPathSamplesGolden(t *testing.T) {
	type slice struct {
		Title       string          `json:"title"`
		Brief       casebrief.Brief `json:"brief"`
		PathFinding PathFinding     `json:"path_finding"`
		Claims      Claims          `json:"claims"`
		States      ReportStates    `json:"states"`
		Times       rcaReportTimes  `json:"times"`
		Promotion   PromotionStatus `json:"promotion"`
		Decision    rcaDecision     `json:"decision"`
		Actions     []rcaAction     `json:"next_actions"`
	}
	out := map[string]slice{}
	for name, rep := range pathSampleReports(t) {
		out[name] = slice{rep.Title, rep.Brief, rep.PathFinding, rep.Claims, rep.States, rep.Times, rep.Promotion, rep.Decision, rep.Actions}
	}
	got, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	const file = "testdata/path_samples.golden.json"
	if os.Getenv("RCA_UPDATE_SNAPSHOTS") == "1" {
		if err := os.WriteFile(file, append(got, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(want)) != string(got) {
		t.Fatalf("report output drifted from %s; regenerate with RCA_UPDATE_SNAPSHOTS=1 and rerun the browser test", file)
	}
}

// TestSurfacesNameOneFirstStepAndOneTeam: the first view, the action list, the
// owner section and the at-a-glance block give one first step and one team.
func TestSurfacesNameOneFirstStepAndOneTeam(t *testing.T) {
	for name, rep := range pathSampleReports(t) {
		if rep.Brief.Next.Check == "" || len(rep.Actions) == 0 {
			t.Fatalf("%s: no first step", name)
		}
		if a := rep.Actions[0]; a.Action != rep.Brief.Next.Check || a.Owner != rep.Brief.Next.Owner {
			t.Errorf("%s: first action %q (%s), brief says %q (%s)", name, a.Action, a.Owner, rep.Brief.Next.Check, rep.Brief.Next.Owner)
		}
		if rep.PathFinding.Next.Check != rep.Brief.Next.Check {
			t.Errorf("%s: section 6 asks for %q first, the first view for %q", name, rep.PathFinding.Next.Check, rep.Brief.Next.Check)
		}
		if rep.PathFinding.Denial == nil {
			continue
		}
		if len(rep.AtAGlance.Owners) != 1 || rep.AtAGlance.Owners[0] != rep.Brief.Next.Owner || rep.Document.Owner.Owner != rep.Brief.Next.Owner {
			t.Errorf("%s: owners disagree: glance %v, section 9 %q, brief %q", name, rep.AtAGlance.Owners, rep.Document.Owner.Owner, rep.Brief.Next.Owner)
		}
	}
}
