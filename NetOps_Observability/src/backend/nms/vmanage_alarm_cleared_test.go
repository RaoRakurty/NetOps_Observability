// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Tracker 524 — the vManage alarm stream, against payloads RECORDED read-only
// from the lab's 20.6.1 on 2026-12-06 (testdata/vmanage_20.6/README.md):
//
//   - alarms_cleared.json: 16 real alarms (90-day window). vManage clears an
//     alarm by raising another one (`cleared_by`) and flips the first alarm's
//     `active` in place; every row the poller reads after that is
//     `active=false`. The transform used to read `!active` as a recovery, so all
//     578 alarms of the window replayed as `_clear` and not one fault reached
//     the engine.
//   - alarms_empty_window.json: what the controller answered for the
//     connector's own cursor query — and for 24 h, 7 d and 168 h windows — on
//     2026-12-06: no row. Its last alarm was raised 2026-11-07 04:58:14Z and its
//     alarm engine reported zero added events, while /dataservice/event kept
//     delivering BFD and control-connection transitions. The cursor is not the
//     cause: the same query returned the 24 alarms raised since 2026-11-06.

func clearedFixture(t *testing.T) Batch {
	t.Helper()
	b, err := VManageTransformer{}.Transform("t-lab", "nmsi-lab", readFixture(t, "alarms_cleared.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRecordedClearedAlarmsKeepTheirFault: an alarm read after it ended is the
// fault it reported; only a recovery rule or an up new-state is a clear.
func TestRecordedClearedAlarmsKeepTheirFault(t *testing.T) {
	b := clearedFixture(t)
	// Oldest first (the controller answers newest first): a fault before the
	// alarm that cleared it.
	want := []struct{ rule, kind, sev string }{
		{"OMP_Vsmart_Down", "controller_control_connection_loss", "crit"},
		{"OMP_Vsmart_Up", "controller_control_connection_loss_clear", "info"},
		{"Interface_State_Change", "link_state_change", "crit"}, // new-state=down
		{"New_CSR_Generated", "controller_alarm", "info"},       // unclassified, already ended
		{"Interface_State_Change", "link_state_change_clear", "info"},
		{"Control_No_Active_vBond", "controller_control_connection_loss", "crit"},
		{"Control_vBond_State_Change", "controller_control_connection_loss_clear", "info"}, // new-state=up
		{"OMP_State_Change", "controller_control_connection_loss_clear", "info"},           // new-state=up
		{"Pseudo_Commit_Status", "controller_policy_change", "warn"},
		{"BFD_TLOC_Down", "controller_bfd_down", "warn"}, // vManage: Medium
		{"BFD_TLOC_Up", "controller_bfd_down_clear", "info"},
		{"Control_Node_Down", "controller_control_connection_loss", "crit"},
		{"Control_Node_Up", "controller_control_connection_loss_clear", "info"},
		{"CPU_Usage", "device_resource_anomaly", "crit"},
		{"CPU_Usage", "device_resource_anomaly", "warn"}, // the Minor alarm that cleared the Critical
		{"OSPF_Router_Down", "ospf_adjacency_change", "crit"},
	}
	if len(b.Events) != len(want) {
		t.Fatalf("events = %d, want %d", len(b.Events), len(want))
	}
	for i, w := range want {
		e := b.Events[i]
		if e.CorrelationHints["rule"] != w.rule || e.NormalizedEventType != w.kind || e.Severity != w.sev {
			t.Errorf("event %d = %s → %s @%s, want %s → %s @%s", i,
				e.CorrelationHints["rule"], e.NormalizedEventType, e.Severity, w.rule, w.kind, w.sev)
		}
		if i > 0 && e.EventTime.Before(b.Events[i-1].EventTime) {
			t.Errorf("event %d is older than event %d: the batch must be oldest first", i, i-1)
		}
		if e.CorrelationHints["alarm_state"] != "cleared" {
			t.Errorf("event %d (%s): alarm_state = %q, want cleared", i, w.rule, e.CorrelationHints["alarm_state"])
		}
		if strings.HasSuffix(e.EventID, ":clear") || e.NormalizedEventType == "controller_alarm_clear" {
			t.Errorf("event %d (%s): a clear synthesized from active=false: %s %s", i, w.rule, e.EventID, e.NormalizedEventType)
		}
		if e.DeviceID == "" {
			t.Errorf("event %d (%s) has no device", i, w.rule)
		}
	}
}

// TestClearingAlarmIsTheRecovery: every recorded `cleared_by` names an alarm of
// the same stream, raised at or after the fault, that the transform emits under
// the fault's own canonical kind — its clear, or (a threshold re-raise) the
// same kind. The recovery therefore arrives without reading `active`.
func TestClearingAlarmIsTheRecovery(t *testing.T) {
	var doc struct {
		Data []struct {
			UUID      string `json:"uuid"`
			ClearedBy string `json:"cleared_by"`
			Entry     int64  `json:"entry_time"`
		} `json:"data"`
	}
	if err := json.Unmarshal(readFixture(t, "alarms_cleared.json"), &doc); err != nil {
		t.Fatal(err)
	}
	ev := map[string]ControllerEvent{}
	for _, e := range clearedFixture(t).Events {
		ev[e.EventID] = e
	}
	pairs := 0
	for _, r := range doc.Data {
		if r.ClearedBy == "" {
			continue
		}
		fault, clr := ev[r.UUID], ev[r.ClearedBy]
		if clr.EventID == "" {
			t.Errorf("alarm %s is cleared by %s, which is not in the recording", r.UUID, r.ClearedBy)
			continue
		}
		pairs++
		if clr.EventTime.Before(fault.EventTime) {
			t.Errorf("%s cleared by an older alarm", fault.CorrelationHints["rule"])
		}
		if strings.HasSuffix(fault.NormalizedEventType, "_clear") {
			t.Errorf("%s was cleared, so it was a fault — emitted as %s", fault.CorrelationHints["rule"], fault.NormalizedEventType)
		}
		if strings.TrimSuffix(clr.NormalizedEventType, "_clear") != fault.NormalizedEventType {
			t.Errorf("%s (%s) cleared by %s (%s): not the same canonical kind",
				fault.CorrelationHints["rule"], fault.NormalizedEventType, clr.CorrelationHints["rule"], clr.NormalizedEventType)
		}
	}
	if pairs != 6 {
		t.Fatalf("recorded fault/clearer pairs = %d, want 6", pairs)
	}
}

// TestAlarmFaultAndItsClearFoldInTimeOrder: the state tracker folds facts in
// arrival order; the controller answers newest first. Fed oldest first, each
// overlay object ends up, with one down→up transition.
func TestAlarmFaultAndItsClearFoldInTimeOrder(t *testing.T) {
	p := NewPipeline(1000)
	r := p.Route(clearedFixture(t))
	for _, c := range []struct{ kind, entity string }{
		{"control_conn", "10.255.255.60"}, // Control_Node_Down → Control_Node_Up
		{"bfd", "10.255.255.20"},          // BFD_TLOC_Down → BFD_TLOC_Up
		{"omp", "10.255.255.2"},           // OMP_Vsmart_Down → OMP_Vsmart_Up
		{"interface", "10.255.255.80"},    // Tunnel2 down → up
		{"control_conn", "10.255.255.1"},  // No active vBond → vBond state up
	} {
		key := StateEntityKey(ControllerState{IntegrationID: "nmsi-lab", StateKind: c.kind, EntityKey: c.entity})
		rec, ok := p.State.Get(key)
		if !ok || rec.CurrentState != "up" {
			t.Errorf("%s %s: final state %q (tracked %v), want up", c.kind, c.entity, rec.CurrentState, ok)
		}
		found := false
		for _, sc := range r.StateChanges {
			if sc.Record.StateKind == c.kind && sc.Record.EntityKey == c.entity && sc.From == "down" && sc.To == "up" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s %s: no down→up transition", c.kind, c.entity)
		}
	}
}

// TestOverlapReReadEmitsNothingNew: the cursor re-reads two minutes behind
// itself, so the same alarms come back — now ended. They must add nothing.
func TestOverlapReReadEmitsNothingNew(t *testing.T) {
	p := NewPipeline(1000)
	first := p.Route(clearedFixture(t))
	again := p.Route(clearedFixture(t))
	if len(first.Events) != 16 || len(again.Events) != 0 || len(again.StateChanges) != 0 {
		t.Fatalf("first read %d events; re-read %d events, %d state changes — want 16, 0, 0",
			len(first.Events), len(again.Events), len(again.StateChanges))
	}
}

// TestBothWaysAlarmRulesReadTheirNewState: a rule that reports both directions
// takes its direction from values[].new-state. For the session rules a value
// that is neither up nor down (or none) is a session still changing:
// controller_activity, never a loss — the events lane's rule.
func TestBothWaysAlarmRulesReadTheirNewState(t *testing.T) {
	row := func(rule, state string) string {
		v := `{"system-ip":"10.255.255.1"}`
		if state != "" {
			v = `{"system-ip":"10.255.255.1","new-state":"` + state + `"}`
		}
		return `{"data":[{"uuid":"u","rule_name_display":"` + rule + `","severity":"Major","active":true,` +
			`"entry_time":1791563368747,"devices":[{"system-ip":"10.255.255.1"}],"values":[` + v + `]}]}`
	}
	for _, c := range []struct {
		rule, state, kind string
		states            int
	}{
		{"Control_vBond_State_Change", "up", "controller_control_connection_loss_clear", 1},
		{"Control_vBond_State_Change", "down", "controller_control_connection_loss", 1},
		{"Control_vBond_State_Change", "init", kindControllerActivity, 0},
		{"Control_vBond_State_Change", "", kindControllerActivity, 0},
		{"OMP_State_Change", "UP", "controller_control_connection_loss_clear", 1},
		{"OMP_State_Change", "down", "controller_control_connection_loss", 1},
		{"OMP_State_Change", "handshake", kindControllerActivity, 0},
		{"Interface_State_Change", "down", "link_state_change", 1},
		{"Interface_State_Change", "lowerlayerdown", "link_state_change", 1}, // interface: every non-up is down
		{"Interface_State_Change", "up", "link_state_change_clear", 1},
	} {
		b, err := VManageTransformer{}.Transform("t1", "i1", []byte(row(c.rule, c.state)))
		if err != nil {
			t.Fatal(err)
		}
		e := b.Events[0]
		if e.NormalizedEventType != c.kind || len(b.States) != c.states {
			t.Errorf("%s new-state=%q → %s with %d state facts, want %s with %d", c.rule, c.state, e.NormalizedEventType, len(b.States), c.kind, c.states)
		}
		if c.kind == kindControllerActivity && (e.Severity != "info" || e.EvidenceRole != RoleSupporting || e.CorrelationHints["significance"] != "activity") {
			t.Errorf("%s new-state=%q: activity must be info/supporting: %s %s %v", c.rule, c.state, e.Severity, e.EvidenceRole, e.CorrelationHints)
		}
	}
}

// TestUnclassifiedAlarmKeepsItsSeverityWhileActive: the info downgrade is for
// an unclassified alarm that had already ended, nothing else.
func TestUnclassifiedAlarmKeepsItsSeverityWhileActive(t *testing.T) {
	raw := `{"data":[{"uuid":"c1","rule_name_display":"Cloned_Vedge_Detected","severity":"Critical","active":true,"entry_time":1,"devices":[{"system-ip":"10.255.255.1"}]}]}`
	b, err := VManageTransformer{}.Transform("t1", "i1", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if e := b.Events[0]; e.NormalizedEventType != "controller_alarm" || e.Severity != "crit" || e.CorrelationHints["alarm_state"] != "" {
		t.Fatalf("active unclassified alarm: %s @%s %v", e.NormalizedEventType, e.Severity, e.CorrelationHints)
	}
}

// TestEmptyAlarmWindowIsNoRows: the controller's real answer for every window
// since 2026-11-07 parses to nothing, without an error.
func TestEmptyAlarmWindowIsNoRows(t *testing.T) {
	b, err := VManageAutoTransformer{}.TransformStream("t1", "i1", "alarms", readFixture(t, "alarms_empty_window.json"))
	if err != nil || len(b.Events) != 0 || len(b.States) != 0 {
		t.Fatalf("empty window: %d events, %d states, err %v", len(b.Events), len(b.States), err)
	}
}

// TestVManageAlarmCursorQuery pins the alarms stream's query: entry_time
// greater than the checkpoint minus the overlap, epoch-ms, as a date rule.
// VERIFIED read-only on the lab 20.6.1 (2026-12-06): it returned exactly what a
// last_n_hours window returned over the same span (24 alarms since 2026-11-06).
// Releases other than 20.6.1 are doc-claimed (the 20.x query grammar).
func TestVManageAlarmCursorQuery(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.Query().Get("query")
		_, _ = w.Write(readFixture(t, "alarms_empty_window.json"))
	}))
	defer srv.Close()
	cp := Checkpoint{LastEventTime: time.UnixMilli(1796518800000).UTC(), LastSeq: 7}
	raws, next, err := vmanagePoller().Poll(context.Background(), PollInput{Base: srv.URL, Stream: "alarms", Do: srv.Client(), Checkpoint: cp})
	if err != nil || len(raws) != 1 {
		t.Fatalf("poll: %v (%d payloads)", err, len(raws))
	}
	if gotPath != "/dataservice/alarms" {
		t.Fatalf("path %s", gotPath)
	}
	var q struct {
		Query struct {
			Condition string `json:"condition"`
			Rules     []struct {
				Value    []string `json:"value"`
				Field    string   `json:"field"`
				Type     string   `json:"type"`
				Operator string   `json:"operator"`
			} `json:"rules"`
		} `json:"query"`
	}
	if err := json.Unmarshal([]byte(gotQuery), &q); err != nil || len(q.Query.Rules) != 1 {
		t.Fatalf("query %q: %v", gotQuery, err)
	}
	r := q.Query.Rules[0]
	wantMs := strconv.FormatInt(cp.LastEventTime.Add(-vmanageCursorOverlap).UnixMilli(), 10)
	if q.Query.Condition != "AND" || r.Field != "entry_time" || r.Type != "date" || r.Operator != "greater" || len(r.Value) != 1 || r.Value[0] != wantMs {
		t.Fatalf("query %+v, want AND entry_time date greater %s", q.Query, wantMs)
	}
	if next.LastSeq != cp.LastSeq+1 || !next.LastEventTime.After(cp.LastEventTime) {
		t.Fatalf("cursor did not advance: %+v", next)
	}
}

// TestAlarmsAreStampedWithTheIntegrationTenant (§3a): the tenant comes from the
// integration, never from the payload's own `tenant` field (vManage's tenancy).
func TestAlarmsAreStampedWithTheIntegrationTenant(t *testing.T) {
	raw := `{"data":[{"uuid":"x","tenant":"t-other","tenantId":"t-other","rule_name_display":"BFD_TLOC_Down","severity":"Major","active":false,` +
		`"entry_time":1,"devices":[{"system-ip":"10.255.255.20"}],"values":[{"host-name":"vEdge-20"}]}]}`
	for _, tenant := range []string{"t-a", "t-b"} {
		b, err := VManageAutoTransformer{}.TransformStream(tenant, "i-"+tenant, "alarms", []byte(raw))
		if err != nil || len(b.Events) != 1 || len(b.States) != 1 {
			t.Fatalf("%s: %v %+v", tenant, err, b)
		}
		if b.Events[0].TenantID != tenant || b.States[0].TenantID != tenant {
			t.Fatalf("stamped %q / %q, want %q", b.Events[0].TenantID, b.States[0].TenantID, tenant)
		}
	}
}
