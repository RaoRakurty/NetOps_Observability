// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reading_test_cases_test.go: the fifteen cases of the ten-second reading test
// (docs/design/rca-comprehension-test.md). The events are written in
// src/correlation/reading_cases.py and correlated by the engine; no verdict, cause or
// link is written by hand. The expected answers are not in the repository, because the
// test is taken by people who may read it: RCA_READING_KEY names the private file, and
// RCA_READING_CASES the private copy of the cases. Without them this test checks that every case
// makes a complete report and that the cases differ enough; with them, every answer.

// readingKey is what a report says about one case, and what the private file expects.
type readingKey struct {
	Happened string // words the headline must contain
	Users    string // failed | loss | slow | passing | not_measured | users
	State    string // open | partial | recovered | unknown
	Fault    string // confirmed | suspected | observed (events, no fault established)
	Cause    string // possible | not_determined
	Verified bool   // a record of the failing point itself matches the failed check
}

type readingCase struct {
	topic string
	in    ReportInput
	key   *readingKey // nil without the private file
}

// laterUnread: the cases whose records after the last event could not be read.
var laterUnread = map[string]bool{"r06": true, "r12": true}

// readingCases reads the engine's rows and prepares them the way the product does.
func readingCases(t *testing.T) []readingCase {
	t.Helper()
	file, unread := "testdata/reading_cases.golden.json", laterUnread
	if p := os.Getenv("RCA_READING_CASES"); p != "" {
		file, unread = p, map[string]bool{}
		for _, id := range strings.Split(os.Getenv("RCA_READING_UNREAD"), ",") {
			unread[id] = true
		}
	}
	raw, err := os.ReadFile(file) // #nosec G304 -- a test fixture named by the person who runs the test
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]struct {
		Topic string
		Key   *readingKey
	}, 15)
	if p := os.Getenv("RCA_READING_KEY"); p != "" {
		b, err := os.ReadFile(p) // #nosec G304 -- as above
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &keys); err != nil {
			t.Fatal(err)
		}
	}
	var doc map[string]struct {
		Cases []struct {
			Object         map[string]any
			Edges, Signals []map[string]any
		}
		Traces []struct {
			ID, Vantage, Destination, Source, Protocol, At string
			Port                                           int
			Reached                                        bool
			Hops                                           []struct{ Address, Name string }
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc) != len(keys) {
		t.Fatalf("%d cases for %d keys", len(doc), len(keys))
	}
	var out []readingCase
	for i, k := range keys {
		id := fmt.Sprintf("r%02d", i+1)
		d := doc[id]
		if k.Topic == "" {
			k.Topic = id
		}
		if len(d.Cases) != 1 {
			t.Fatalf("%s: the engine made %d cases of these events", k.Topic, len(d.Cases))
		}
		c := d.Cases[0]
		MergeTimelineEvidence(c.Signals, nil, c.Edges, asString(c.Object["trigger_signal"]))
		in := ReportInput{ID: fmt.Sprintf("rd%04d-reading-case", i+1), Meta: SettleConfirmation(c.Object, c.Signals, c.Edges),
			Signals: c.Signals, Edges: c.Edges, Now: time.Date(2026, 7, 12, 20, 0, 0, 0, time.UTC), LaterRecoveriesUnread: unread[id]}
		var paths []PathCandidate
		for _, tr := range d.Traces {
			at, err := time.Parse(time.RFC3339, tr.At)
			if err != nil {
				t.Fatal(err)
			}
			p := PathCandidate{ObservationID: tr.ID, VantageID: tr.Vantage, Destination: tr.Destination, SourceAddress: tr.Source,
				Method: "traceroute_" + tr.Protocol, Protocol: tr.Protocol, Port: tr.Port, ObservedAt: at, Reached: tr.Reached}
			for n, h := range tr.Hops {
				p.Hops = append(p.Hops, MeasuredHop{TTL: n + 1, Address: h.Address, Name: h.Name, Replied: true})
			}
			if tr.Reached {
				p.Hops = append(p.Hops, MeasuredHop{TTL: len(p.Hops) + 1, Address: tr.Destination, Replied: true})
			}
			paths = append(paths, p)
		}
		in.PathFinding = BuildPathFinding(in.Signals, paths, false, TopologyContext{})
		out = append(out, readingCase{k.Topic, in, k.Key})
	}
	return out
}

func TestReadingTestCases(t *testing.T) {
	cases := readingCases(t)
	balance := map[string]int{}
	states := map[string]bool{}
	for i, c := range cases {
		rep := BuildReport(c.in)
		if len(rep.Quality.Errors) > 0 {
			t.Errorf("%s: the report is held as a draft: %+v", c.topic, rep.Quality.Errors)
		}
		n := rep.Brief.Incident
		got := readingKey{Users: n.SyntheticImpact, State: n.State, Fault: rep.Claims.Fault.State, Cause: rep.Claims.RootCause.State, Verified: n.LocationVerified}
		if n.CustomerImpact == "detected" || n.CustomerImpact == "confirmed" {
			got.Users = "users"
		}
		if c.key != nil {
			want := *c.key
			want.Happened = ""
			if got != want {
				t.Errorf("%s: the report says %+v, the key says %+v", c.topic, got, want)
			}
			if !strings.Contains(rep.Brief.Headline.Text, c.key.Happened) {
				t.Errorf("%s: the headline %q does not name %s", c.topic, rep.Brief.Headline.Text, c.key.Happened)
			}
		}
		balance[got.Fault+" "+got.Cause]++
		states[got.State] = true
		if dir := os.Getenv("RCA_READING_DIR"); dir != "" {
			exportReadingCase(t, dir, i+1, c, rep)
		}
	}
	// One answer given to every question must not score well.
	for combo, n := range balance {
		if n > len(cases)/3 {
			t.Errorf("%s: %d of %d cases have this answer", combo, n, len(cases))
		}
	}
	if len(states) != 4 || len(balance) < 5 {
		t.Errorf("states covered: %v; answers covered: %v", states, balance)
	}
}

// exportReadingCase writes the page, the key, and the events alone (what the
// validating engineer reads).
func exportReadingCase(t *testing.T, dir string, n int, c readingCase, rep Report) {
	t.Helper()
	page, err := RenderReportHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	for _, s := range c.in.Signals {
		events = append(events, map[string]any{"time": asString(s["ts"]), "reported_by": asString(s["observer_id"]),
			"event": asString(s["kind"]), "object": asString(s["entity_id"]), "details": asString(s["attrs"]),
			"object_type": s["entity_type"], "source_type": s["modality_class"], "severity": s["severity"],
			"metric": s["metric_name"], "value": s["value"], "baseline": s["baseline"]})
	}
	raw, err := json.MarshalIndent(map[string]any{"id": n, "topic": c.topic, "key": c.key, "headline": rep.Brief.Headline.Text,
		"next": rep.Brief.Next.Check, "events": events, "joined": c.in.Edges, "later_unreadable": c.in.LaterRecoveriesUnread}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	for ext, data := range map[string][]byte{"html": page, "json": raw} {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("r%02d.%s", n, ext)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
