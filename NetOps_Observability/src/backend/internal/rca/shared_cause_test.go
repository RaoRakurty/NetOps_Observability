// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"netops/backend/internal/noclabel"
	"netops/backend/internal/ticketing"
)

// sharedCases are what the engine writes for losses with one cause. test_common_cause.py keeps
// the file equal to the engine's own output.
func sharedCases(t *testing.T) map[string]ReportInput {
	t.Helper()
	raw, err := os.ReadFile("testdata/shared_cause.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]struct {
		Meta                       map[string]any
		Signals, Edges, Recoveries []map[string]any
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	out := map[string]ReportInput{}
	for name, c := range stored {
		ids := map[string]string{}
		for _, s := range c.Signals {
			ids[asString(s["entity_id"])] = asString(s["entity_id"])
		}
		in := ReportInput{DeviceIDs: ids, ID: asString(c.Meta["correlation_id"]), Meta: c.Meta, Signals: c.Signals, Edges: c.Edges,
			Policy: ticketing.DefaultIncidentPolicy("t1"), Now: rcaTestNow}
		out[name] = in
		if len(c.Recoveries) > 0 {
			in.Signals = append(append([]map[string]any{}, c.Signals...), c.Recoveries...)
			out[name+", recovered"] = in
			in.Signals = append(append([]map[string]any{}, c.Signals...), c.Recoveries[0])
			out[name+", one tunnel back"] = in
		}
	}
	return out
}

func TestSharedCauseIsTheTitleEverywhere(t *testing.T) {
	for name, want := range map[string]struct{ list, title, now string }{
		"one transport":                  {"WAN transport one is down", "WAN transport one is down (likely)", ""},
		"one transport, recovered":       {"WAN transport one is down", "WAN transport one was down (likely)", "Recovered"},
		"one transport, one tunnel back": {"WAN transport one is down", "WAN transport one is down (likely)", "Partly recovered"},
		"two transports":                 {"WAN transports one and two are down", "WAN transports one and two are down (suspected)", ""},
		"either":                         {"Several losses at about the same time", "6 connections to controllers were lost at about the same time", ""},
	} {
		t.Run(name, func(t *testing.T) {
			in, ok := sharedCases(t)[name]
			if !ok {
				t.Fatal("no such case")
			}
			rep := BuildReport(in)
			t.Logf("\n%s\n%s\nexec: %v\nclaims: %s\nloc: %s\nactions: %+v", rep.Title, rep.Brief.Text(), rep.Brief.Executive, rep.Claims.CauseLine(), rep.Brief.Location.Text, rep.Actions)
			if got := noclabel.SignatureTitle(asString(in.Meta["top_hypothesis"])); got != want.list {
				t.Errorf("list: %q", got)
			}
			if rep.Title != want.title || rep.Brief.Headline.Text != want.title {
				t.Errorf("title %q, headline %q", rep.Title, rep.Brief.Headline.Text)
			}
			if !strings.HasPrefix(rep.Brief.Now.Text, want.now) {
				t.Errorf("now: %q", rep.Brief.Now.Text)
			}
			if name == "one transport, one tunnel back" && !strings.Contains(rep.Brief.Now.Text, "Some sessions of 10.0.0.1, 10.0.0.2, 10.0.0.3 and 10.0.0.4 have") {
				t.Errorf("an edge with one tunnel back and two down is not told as down: %q", rep.Brief.Now.Text)
			}
		})
	}
}
