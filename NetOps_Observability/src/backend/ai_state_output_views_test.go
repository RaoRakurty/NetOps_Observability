// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ai_state_output_views_test.go — Iris reads the tenant's OUTPUT VIEW of a
// device-state gap, not the raw lines (Iris AI design §5.3).
//
//   - a value the tenant hides never reaches the model;
//   - picked-out fields replace the raw lines when the view has them;
//   - another tenant's views never apply;
//   - a view that cannot be applied withholds the lines (LLM06, fail closed);
//   - no view, or no store, leaves the report exactly as it was.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"netops/backend/ai"
	"netops/backend/internal/outputshape"
	"netops/backend/internal/protocoldiag"
)

const gapOutput = "Neighbor 10.0.0.2 state Full serial SN4KX99ZQ1\nNeighbor 10.0.0.3 state Init serial SN4KX99ZQ2"

func gapReport() (ai.DeviceStateReport, protocoldiag.DeviceState) {
	rep := ai.DeviceStateReport{Gaps: []ai.StateGap{{
		Command: "show ip ospf neighbor detail",
		Reason:  "no parser is established for this output",
		Lines:   aiStateRawLines(gapOutput, aiStateGapLines),
	}}}
	st := protocoldiag.DeviceState{Commands: []protocoldiag.CollectedCommand{{
		Command: "show ip ospf neighbor detail", Output: gapOutput,
	}}}
	return rep, st
}

func storeWith(t *testing.T, tenant string, v outputshape.View) outputshape.Store {
	t.Helper()
	st := outputshape.NewFileStore("")
	v, res := outputshape.NewValidator(nil).Validate(v)
	if !res.OK {
		t.Fatal(res.First())
	}
	v.TenantID = tenant
	if _, err := st.Create(context.Background(), v); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestIrisGapLinesGoThroughTheTenantsHideOverlay(t *testing.T) {
	s := &server{tacOutputViewStore: storeWith(t, "t-a", outputshape.View{
		Name: "Hide serials", Redact: []outputshape.Redaction{{Pattern: `SN[0-9A-Z]{8}`}},
	})}
	rep, st := gapReport()
	s.aiShapeStateGaps(context.Background(), "t-a", "Cisco IOS-XE", &rep, st)
	joined := strings.Join(rep.Gaps[0].Lines, "\n")
	if strings.Contains(joined, "SN4KX99ZQ") || !strings.Contains(joined, outputshape.Mask) {
		t.Fatalf("a hidden value reached Iris:\n%s", joined)
	}
	if !strings.Contains(joined, "10.0.0.2") {
		t.Fatal("the overlay hid more than it was asked to")
	}

	// Another tenant's device: the view does not apply.
	rep, st = gapReport()
	s.aiShapeStateGaps(context.Background(), "t-b", "Cisco IOS-XE", &rep, st)
	if !strings.Contains(strings.Join(rep.Gaps[0].Lines, "\n"), "SN4KX99ZQ1") {
		t.Fatal("another tenant's view shaped this tenant's evidence")
	}
}

func TestIrisGapLinesUseThePickedOutFields(t *testing.T) {
	s := &server{tacOutputViewStore: storeWith(t, "t-a", outputshape.View{
		Name: "Neighbours", Command: "show ip ospf neighbor",
		Extract: &outputshape.Extract{
			Pattern: `Neighbor (?P<peer>\S+) state (?P<state>\w+)`,
			Fields:  []outputshape.Field{{Group: "peer", Label: "Peer"}, {Group: "state", Label: "State"}},
		},
	})}
	rep, st := gapReport()
	s.aiShapeStateGaps(context.Background(), "t-a", "Cisco IOS-XE", &rep, st)
	got := rep.Gaps[0].Lines
	if len(got) != 2 || got[0] != "Peer: 10.0.0.2 · State: Full" || got[1] != "Peer: 10.0.0.3 · State: Init" {
		t.Fatalf("lines = %q", got)
	}
}

type brokenViewStore struct{ outputshape.Store }

func (brokenViewStore) List(context.Context, string) ([]outputshape.View, error) {
	return nil, errors.New("db down")
}

func TestIrisGapLinesAreWithheldWhenTheViewCannotRun(t *testing.T) {
	s := &server{tacOutputViewStore: brokenViewStore{}}
	rep, st := gapReport()
	s.aiShapeStateGaps(context.Background(), "t-a", "Cisco IOS-XE", &rep, st)
	if len(rep.Gaps[0].Lines) != 0 {
		t.Fatalf("lines reached Iris without the overlay: %q", rep.Gaps[0].Lines)
	}
	if !strings.Contains(rep.Gaps[0].Reason, "withheld") {
		t.Fatalf("the gap does not say why its lines are missing: %q", rep.Gaps[0].Reason)
	}
}

func TestIrisGapLinesUnchangedWithoutAView(t *testing.T) {
	for name, s := range map[string]*server{
		"no store": {},
		"no applicable view": {tacOutputViewStore: storeWith(t, "t-a", outputshape.View{
			Name: "Other command", Command: "show version", Redact: []outputshape.Redaction{{Pattern: `SN[0-9A-Z]{8}`}},
		})},
	} {
		rep, st := gapReport()
		want := strings.Join(rep.Gaps[0].Lines, "\n")
		s.aiShapeStateGaps(context.Background(), "t-a", "Cisco IOS-XE", &rep, st)
		if got := strings.Join(rep.Gaps[0].Lines, "\n"); got != want {
			t.Fatalf("%s: lines changed:\n%s", name, got)
		}
	}
}
