// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"netops/backend/internal/casebrief"
)

// roleCase is one case as the browser reads it: the report, the events and the devices the engine
// lists for the object. caseRoles.test.tsx shows the same cases on every page.
type roleCase struct {
	Report   Report           `json:"report"`
	Signals  []map[string]any `json:"signals"`
	Affected []string         `json:"affected"`
}

// knownLinks is the topology around the devices: what the inventory and the neighbor tables say,
// not what a check measured. Three of its devices have no event of their own.
func knownLinks(anchors ...string) TopologyContext {
	tc := TopologyContext{State: TopoStateTopologyOnly, Reason: "Known connections around the devices of this case. They are context, not the measured path.", Anchors: anchors}
	for _, id := range []string{"vedge-51", "vedge-20", "cedge-80", "sw-9", "core-r1", "vedge-100"} {
		tc.Nodes = append(tc.Nodes, TopoCtxNode{ID: id, Label: id, Role: "wan_edge", Source: "inventory", Managed: true, Anchor: slices.Contains(anchors, id)})
	}
	for _, far := range []string{"vedge-20", "cedge-80", "core-r1", "vedge-100"} {
		tc.Edges = append(tc.Edges, TopoCtxEdge{ID: "vedge-51--" + far, A: "vedge-51", B: far, Relationship: "overlay", Freshness: "current", Sources: []string{TopoSrcLLDP}})
	}
	return tc
}

func roleCases(t *testing.T) map[string]roleCase {
	build := func(meta map[string]any, sigs []map[string]any, traces []PathCandidate, tc TopologyContext, edges ...map[string]any) roleCase {
		in := testReportInput(meta, sigs)
		in.Edges, in.PathFinding = edges, BuildPathFinding(sigs, traces, false, tc)
		rep := BuildReport(in)
		rep.TopologyContext = tc
		c := roleCase{Report: rep, Signals: sigs}
		var aff struct{ Devices []string }
		if err := json.Unmarshal([]byte(asString(meta["affected"])), &aff); err != nil {
			t.Fatal(err)
		}
		c.Affected = aff.Devices
		return c
	}
	open := func(affected string) map[string]any {
		m := testMeta("open", "suspected", "undetermined", nil)
		m["affected"] = affected
		return m
	}

	// One edge fails. The manager reports it, two controllers and a far edge are the other ends of
	// its sessions, a router has an older BGP condition and a switch a CPU reading.
	roles := olderConditionElsewhere()
	for _, s := range roles {
		if s["entity_id"] != "cedge-80:192.0.2.100" {
			s["observer_id"], s["observer_type"], s["source"] = "vmanage:nmsi-0011223344556677", "controller", "controller"
		}
	}
	roles = append(roles, testSig("device_resource_anomaly", "device_telemetry", "sw-9", "device", "sw-9", "warn", "2026-07-12 18:13:00", true,
		map[string]any{"signal_id": "cpu", "metric_name": "device_cpu_percent", "value": 71.0, "baseline": 40.0}))
	var linked []map[string]any
	for _, far := range []string{"vedge-20", "vedge-100"} {
		linked = append(linked, map[string]any{"from_node": "device:vedge-51:controller_control_connection_loss",
			"to_node": "path:vedge-51/biz-internet|" + far + "/biz-internet:controller_bfd_down", "grounding_ref": "topo:shared:vedge-51"})
	}
	all := `{"devices":["vedge-51","vedge-20","vedge-100","cedge-80","cedge-80:192.0.2.100","sw-9"]}`

	check := []map[string]any{failedCheck("18:12:00", map[string]any{"signal_id": "check", "value": 100.0, "probe_scope": "customer_path"})}
	stopped := trace("obs-1", "18:12:20", false, "10.1.0.1", "10.9.0.7", "", "")
	// The object has a trace of its own, but no trace belongs to the failed check of this case.
	other := knownLinks("vedge-51")
	other.State, other.Reason = TopoStateWithPath, "A measured path is attached."
	other.Spine = &TopologyView{Available: true, VantageID: "v1", ObservedAt: "2026-07-12 16:00:00", Hops: []SpineHopView{{Index: 1, Label: "core-r1", State: "responding"}}}

	count := testMeta("closed", "undetermined", "undetermined", nil)
	count["hypotheses"] = `{"grounding_context":{"degradation":{"storm_mode":true,"storm_aggregate":{"occurrences":48,"distinct_entities":12,"window_span_s":152}}}}`
	count["affected"] = `{"devices":["vedge-51","vedge-20","sw-9"]}`
	low := []map[string]any{testSig("login_activity", "management_plane", "ctl-1", "device", "vedge-51", "info", "2026-07-12 18:10:00", true, map[string]any{"signal_id": "login"}),
		testSig("device_resource_anomaly", "device_telemetry", "sw-9", "device", "sw-9", "info", "2026-07-12 18:11:00", true, map[string]any{"signal_id": "cpu", "metric_name": "device_cpu_percent", "value": 45.0, "baseline": 42.0})}

	return map[string]roleCase{
		"roles":    build(open(all), roles, nil, knownLinks("vedge-51", "vedge-20", "vedge-100", "cedge-80", "sw-9"), linked...),
		"measured": build(open(`{}`), check, []PathCandidate{stopped}, TopologyContext{State: TopoStateNoAssetMapping}),
		"inferred": build(open(`{}`), check, nil, knownLinks("vedge-51")),
		"absent":   build(open(`{}`), check, nil, TopologyContext{State: TopoStateNoAssetMapping}),
		"foreign":  build(open(`{}`), check, nil, other),
		"count":    build(count, low, nil, knownLinks("vedge-51", "sw-9")),
	}
}

func rolesDocument(t *testing.T, c roleCase) string {
	t.Helper()
	page, err := RenderReportHTML(c.Report)
	if err != nil {
		t.Fatal(err)
	}
	return string(page)
}

// Only the object that failed is the failure. The device that reported it, the other ends of its
// sessions, devices with an event of their own and devices the topology knows are not, and none of
// them raises the number of failed devices.
func TestOnlyTheFailedObjectIsTheFailure(t *testing.T) {
	c := roleCases(t)["roles"]
	b := c.Report.Brief
	if len(c.Affected) != 6 || len(c.Report.TopologyContext.Nodes) != 6 {
		t.Fatalf("the case must hold more devices than failed: %v", c.Affected)
	}
	if b.Primary == nil || !slices.Equal(b.Primary.Devices, []string{"vedge-51"}) || len(b.Primary.EvidenceIDs) != 4 {
		t.Fatalf("the failure is one edge with four events: %+v", b.Primary)
	}
	others := []string{"vManage", "vmanage", "192.0.2.1", "vedge-20", "vedge-100", "cedge-80", "sw-9", "core-r1", "BGP", "CPU"}
	for name, text := range map[string]string{"headline": b.Headline.Text, "subject": b.Subject, "location": b.Location.Text} {
		if !strings.Contains(text, "vedge-51") {
			t.Errorf("%s does not name the failed edge: %q", name, text)
		}
		for _, o := range others {
			if strings.Contains(text, o) {
				t.Errorf("%s names %s, which did not fail: %q", name, o, text)
			}
		}
	}
	doc := rolesDocument(t, c)
	if !strings.Contains(b.Finding.Text, "Separate finding: BGP session to 192.0.2.100 on cedge-80") || !strings.Contains(doc, "Reported by vManage only.") {
		t.Errorf("the older condition or the reporter is not named as what it is: %q", b.Finding.Text)
	}
	for _, bad := range []string{"affected devices", "Affected devices", "six devices", "6 devices affected", "five devices"} {
		if strings.Contains(doc, bad) {
			t.Errorf("the document counts devices that did not fail: %q", bad)
		}
	}
}

// A path is a trace of the failed check. Links from the inventory or the neighbor tables are
// relationships, and without a trace nothing is called measured.
func TestAPathIsOnlyWhatACheckMeasured(t *testing.T) {
	cases := roleCases(t)
	for name, want := range map[string]struct {
		state string
		path  bool
		links bool
	}{
		"measured": {PathLocationUnknown, true, false},
		"inferred": {PathTopologyOnly, false, true},
		"absent":   {PathNone, false, false},
		"foreign":  {PathTopologyOnly, false, true},
	} {
		f, doc := cases[name].Report.PathFinding, rolesDocument(t, cases[name])
		if f.State != want.state || (f.Path != nil) != want.path || (len(f.Membership) > 0) != want.links {
			t.Errorf("%s: state %s, path %v, %d links", name, f.State, f.Path != nil, len(f.Membership))
		}
		if drawn := strings.Contains(doc, `class="chain"`); drawn != want.path {
			t.Errorf("%s: a path is drawn = %v", name, drawn)
		}
		if strings.Contains(doc, "A measured path is attached") {
			t.Errorf("%s: the document attaches a path the case does not have", name)
		}
		assertNoLocation(t, f)
	}
}

// A count of low-severity records is not an incident: it has no failure, no place and no work.
func TestACountHasNoFailedDevice(t *testing.T) {
	c := roleCases(t)["count"]
	b := c.Report.Brief
	if b.Headline.Form != casebrief.FormCounter || b.Primary != nil || b.Location.Text != "" || len(c.Report.Actions) != 0 {
		t.Errorf("headline %+v, primary %+v, location %q, %d actions", b.Headline, b.Primary, b.Location.Text, len(c.Report.Actions))
	}
	if !strings.Contains(b.Finding.Text, "48 low-severity records on 12 objects") || !strings.Contains(rolesDocument(t, c), b.Headline.Text) {
		t.Errorf("finding: %q", b.Finding.Text)
	}
}

func TestCaseRolesGolden(t *testing.T) {
	got, err := json.MarshalIndent(roleCases(t), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	const file = "testdata/case_roles.golden.json"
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
		t.Fatalf("report output drifted from %s; read the change, then regenerate with RCA_UPDATE_SNAPSHOTS=1", file)
	}
}
