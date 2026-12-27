// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestForwardProbeEvents pins the wire contract with src/correlation
// handle_probe: one JSON object per POST, snake_case field names.
func TestForwardProbeEvents(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev map[string]any
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			t.Errorf("body not a JSON object: %v", err)
		}
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("PROBE_EVENT_SINK_URL", srv.URL)

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	forwardProbeEvents(context.Background(), []ProbeEvent{
		{Kind: "stamp", Prober: "prober-1", Target: "10.0.0.1:8620",
			OK: true, RTTms: 4.2, JitterMs: 0.3, LossPct: 0, TS: ts},
		{Kind: "icmp", Prober: "prober-1", Target: "10.0.0.2",
			OK: false, LossPct: 100, TS: ts},
	})

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("expected 2 POSTs, got %d", len(got))
	}
	first := got[0]
	for _, k := range []string{"kind", "prober", "target", "ok", "rtt_ms", "loss_pct", "ts"} {
		if _, present := first[k]; !present {
			t.Errorf("event missing wire field %q: %v", k, first)
		}
	}
	if first["kind"] != "stamp" || first["prober"] != "prober-1" {
		t.Errorf("unexpected first event: %v", first)
	}
	if got[1]["loss_pct"].(float64) != 100 {
		t.Errorf("loss_pct not preserved: %v", got[1])
	}
}

// TestProbeEventSinkDisabled: the operator can turn the lane off without
// breaking the measurement loop.
func TestProbeEventSinkDisabled(t *testing.T) {
	t.Setenv("PROBE_EVENT_SINK_URL", "off")
	if probeEventSink() != "" {
		t.Fatal("'off' must disable the sink")
	}
	// Must be a no-op, not a hang or panic.
	forwardProbeEvents(context.Background(), []ProbeEvent{{Kind: "tcp", Prober: "x", Target: "y"}})
}

// probeSink answers each POST with the next status; 0 drops the connection unanswered.
func probeSink(t *testing.T, answers ...int) (posts func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev map[string]any
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		n := len(got)
		got = append(got, fmt.Sprint(ev["target"]))
		mu.Unlock()
		status := http.StatusOK
		if n < len(answers) {
			status = answers[n]
		}
		if status == 0 {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("PROBE_EVENT_SINK_URL", srv.URL)
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// A result that the ingest source missed for a moment is delivered a moment later.
func TestProbeEventIsTriedAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		answers  []int
		posts    int
		failed   int64
		rejected int64
	}{
		"no answer, then accepted":      {[]int{0, 200}, 2, 0, 0},
		"busy twice, then accepted":     {[]int{503, 429, 200}, 3, 0, 0},
		"never answers":                 {[]int{0, 0, 0, 0, 0}, 3, 1, 0},
		"a wrong token is not repeated": {[]int{401}, 1, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			posts := probeSink(t, tc.answers...)
			failed, rejected := IngestDeliveryErrors("probes"), IngestRejections("probes")
			forwardProbeEvents(t.Context(), []ProbeEvent{{Kind: "icmp", Prober: "p", Target: "a"}})
			if got := len(posts()); got != tc.posts {
				t.Errorf("POSTs = %d, want %d", got, tc.posts)
			}
			if got := IngestDeliveryErrors("probes") - failed; got != tc.failed {
				t.Errorf("counted failures = %d, want %d", got, tc.failed)
			}
			if got := IngestRejections("probes") - rejected; got != tc.rejected {
				t.Errorf("counted rejections = %d, want %d", got, tc.rejected)
			}
		})
	}
}

// While the source is down only the first event is tried again, so a long outage does not
// hold the next round of checks. Every lost event is still counted.
func TestProbeDeliveryDuringAnOutageIsBounded(t *testing.T) {
	posts := probeSink(t, 0, 0, 0, 0, 0, 0, 200)
	failed := IngestDeliveryErrors("probes")
	forwardProbeEvents(t.Context(), []ProbeEvent{{Target: "a"}, {Target: "b"}, {Target: "c"}, {Target: "d"}, {Target: "e"}})
	if got := strings.Join(posts(), ""); got != "aaabcde" {
		t.Errorf("POSTs in order = %q, want %q", got, "aaabcde")
	}
	if got := IngestDeliveryErrors("probes") - failed; got != 4 {
		t.Errorf("counted failures = %d, want 4", got)
	}
}

func TestProberIDPrecedence(t *testing.T) {
	t.Setenv("PROBER_ID", "vantage-dallas-1")
	if id := proberID(); id != "vantage-dallas-1" {
		t.Fatalf("PROBER_ID not honored: %s", id)
	}
}
