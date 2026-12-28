// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func lostSession(observer, device, peer, at string) map[string]any {
	return testSig("controller_control_connection_loss", "control_plane", observer, "device", device, "crit", at, true,
		map[string]any{"signal_id": observer + peer + at, "attrs": `{"peer":"` + peer + `","peer_type":"vsmart(3)"}`})
}

func cleared(sig map[string]any, at string) map[string]any {
	out := map[string]any{}
	for k, v := range sig {
		out[k] = v
	}
	out["kind"], out["severity"], out["ts"], out["signal_id"] = asString(sig["kind"])+"_clear", "info", at, asString(sig["signal_id"])+"-back"
	return out
}

func closedCase(ids map[string]string, sigs, later []map[string]any) Report {
	return BuildReport(ReportInput{ID: "00000000-0000-4000-8000-000000000001", Meta: testMeta("closed", "suspected", "sig.ent.wan-edge.sdwan-control-connection-loss", nil),
		Signals: sigs, LaterRecoveries: later, DeviceIDs: ids, Now: time.Date(2026, 7, 13, 0, 0, 0, 0, time.UTC)})
}

// One router that writes its log under its hostname and is polled under its inventory id is one
// source. Counted twice it looked like independent evidence.
func TestOneDeviceIsOneReporter(t *testing.T) {
	ids := map[string]string{"edge-1": "edge-1-aaaa", "edge-1-aaaa": "edge-1-aaaa", "edge-2": "edge-2-bbbb", "10.0.0.2": "edge-2-bbbb"}
	const at = "2026-07-12 18:10:00"
	sigs := []map[string]any{lostSession("edge-1", "edge-1", "10.9.0.1", at), lostSession("edge-1-aaaa", "edge-1-aaaa", "10.9.0.1", at),
		lostSession("edge-2", "edge-2", "10.9.0.1", at), lostSession("10.0.0.2", "edge-2", "10.9.0.1", at), lostSession("edge-3", "edge-3", "10.9.0.1", at)}
	joined, raw := closedCase(ids, sigs, nil), closedCase(nil, sigs, nil)
	if n := joined.Brief.Incident.ReportingDevices; n != 3 {
		t.Errorf("%d devices reported, want 3", n)
	}
	if n := raw.Brief.Incident.ReportingDevices; n != 5 {
		t.Errorf("without an inventory the names stay apart: %d, want 5", n)
	}
	if n, src := joined.Accounting.IndependentConfirmingSources, joined.Accounting.IndependentSourceIDs; n != 3 || strings.Join(src, " ") != "edge-1 edge-2 edge-3" {
		t.Errorf("sources that can confirm: %d %v", n, src)
	}
	if got := asString(sigs[1]["observer_id"]); got != "edge-1-aaaa" {
		t.Errorf("the recorded evidence was changed: %q", got)
	}
}

var spaces = regexp.MustCompile(`\s+`)

func documentText(t *testing.T, rep Report) string {
	t.Helper()
	page, err := RenderReportHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	return spaces.ReplaceAllString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(string(page), " "), " ")
}

// The first page and the sections behind it are about one state and one place.
func TestSectionsAgreeWithTheFirstPage(t *testing.T) {
	const at, back = "2026-07-12 18:10:00", "2026-07-12 18:12:00"
	a, b := lostSession("edge-1", "edge-1", "10.9.0.1", at), lostSession("edge-2", "edge-2", "10.9.0.1", at)
	drops := testSig("if_discards", "device_telemetry", "edge-9", "interface", "edge-9:ge0/0", "warn", "2026-07-12 18:11:00", true, nil)
	ids := map[string]string{"edge-1": "e1", "edge-2": "e2", "edge-9": "e9"}
	const none = "no recovery was recorded"
	for _, c := range []struct {
		name         string
		sigs, later  []map[string]any
		state, first string
		never        string
	}{
		{"nothing came back", []map[string]any{a, b}, nil, "open", "No longer observed — no recovery was recorded", "Partly recovered"},
		{"one of two came back", []map[string]any{a, b}, []map[string]any{cleared(a, back)}, "partial", "Partly recovered — no longer observed", none},
		{"both came back, another event did not", []map[string]any{a, b, drops}, []map[string]any{cleared(a, back), cleared(b, back)}, "recovered", "Recovered — other events of the case have no recorded recovery", none},
		{"all came back", []map[string]any{a, b}, []map[string]any{cleared(a, back), cleared(b, back)}, "recovered", "Recovered", none},
	} {
		rep := closedCase(ids, c.sigs, c.later)
		if rep.Brief.Incident.State != c.state {
			t.Fatalf("%s: the case state is %q, want %q", c.name, rep.Brief.Incident.State, c.state)
		}
		if got := rep.Document.When.Status; got != c.first {
			t.Errorf("%s: section 3 says %q, want %q", c.name, got, c.first)
		}
		text := documentText(t, rep)
		if strings.Contains(text, c.never) {
			t.Errorf("%s: the document also says %q", c.name, c.never)
		}
		places := regexp.MustCompile(`Observed at .*? is not verified\.`).FindAllString(text, -1)
		if len(places) == 0 {
			t.Errorf("%s: the document names no place", c.name)
		}
		for _, p := range append(places, rep.AtAGlance.Where, rep.FaultLocalization.Statement) {
			if p != rep.Brief.Location.Text {
				t.Errorf("%s: the first page says %q, the document also says %q", c.name, rep.Brief.Location.Text, p)
			}
		}
	}
}
