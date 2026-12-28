// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"netops/backend/internal/casebrief"
)

// olderConditionElsewhere is an SD-WAN edge that loses its control connections and BFD
// sessions while another router has had a BGP session down since before the case.
func olderConditionElsewhere() []map[string]any {
	at := func(hms string) string { return "2026-07-12 " + hms }
	sigs := []map[string]any{testSig("bgp_session_not_established", "device_telemetry", "cedge-80", "device", "cedge-80:192.0.2.100", "high", at("18:16:00"), true,
		map[string]any{"signal_id": "bgp", "source": "metric", "phase": "standing", // as the standing check records it
			"attrs": `{"peer":"192.0.2.100","dwell_onset":"2026-07-12T16:30:00+00:00","held_s":6360,"never_established":true,"phase":"standing"}`})}
	for i, peer := range []string{"192.0.2.1", "192.0.2.2"} {
		sigs = append(sigs, testSig("controller_control_connection_loss", "control_plane", "vedge-51", "device", "vedge-51", "warn", at(fmt.Sprintf("18:12:0%d", i)), true,
			map[string]any{"signal_id": "ctl" + peer, "source": "trap", "attrs": `{"origin_device":"vedge-51","peer":"` + peer + `"}`}))
	}
	for i, far := range []string{"vedge-20", "vedge-100"} {
		sigs = append(sigs, testSig("controller_bfd_down", "control_plane", "vedge-51", "path", "vedge-51/biz-internet|"+far+"/biz-internet", "warn", at(fmt.Sprintf("18:12:1%d", i)), true,
			map[string]any{"signal_id": "bfd" + far, "source": "trap", "attrs": `{"origin_device":"vedge-51","transition":"raise"}`}))
	}
	return sigs
}

// TestOneLocationOnEverySurface: the report, the ticket text and the exported document name one
// primary failure and make one claim about its place. The golden file carries the same case to the
// browser test of the troubleshooting path and the side panel (locationSurfaces.test.tsx).
func TestOneLocationOnEverySurface(t *testing.T) {
	sigs := olderConditionElsewhere()
	in := testReportInput(testMeta("open", "suspected", "undetermined", nil), sigs)
	for _, far := range []string{"vedge-20", "vedge-100"} {
		in.Edges = append(in.Edges, map[string]any{"from_node": "device:vedge-51:controller_control_connection_loss",
			"to_node": "path:vedge-51/biz-internet|" + far + "/biz-internet:controller_bfd_down", "grounding_ref": "topo:shared:vedge-51"})
	}
	in.PathFinding = BuildPathFinding(sigs, nil, false, TopologyContext{})
	rep := BuildReport(in)
	b := rep.Brief
	if !strings.Contains(b.Headline.Text, "vedge-51") || strings.Contains(b.Headline.Text, "BGP") {
		t.Errorf("the older BGP condition displaced the failure: %q", b.Headline.Text)
	}
	if !strings.Contains(b.Finding.Text, "Separate finding: ") || !strings.Contains(b.Finding.Text, "That condition began at 16:30:00 UTC, before this failure.") {
		t.Errorf("the older condition is not kept as a separate one: %q", b.Finding.Text)
	}
	if b.Incident.Location != casebrief.LocationUnknown || !strings.Contains(b.Location.Text, "vedge-51") {
		t.Errorf("location %q: %q", b.Incident.Location, b.Location.Text)
	}
	page, err := RenderReportHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(page)
	for _, w := range []string{b.Headline.Text, b.Location.Text} {
		if !strings.Contains(doc, w) {
			t.Errorf("the exported document does not print %q", w)
		}
	}
	for _, w := range []string{"localizes to", "Localized to", "Break here", "broke at"} {
		if strings.Contains(doc, w) {
			t.Errorf("the exported document claims a place: %q", w)
		}
	}
	got, err := json.MarshalIndent(map[string]any{"report": rep, "signals": sigs}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	const file = "testdata/location_surfaces.golden.json"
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
