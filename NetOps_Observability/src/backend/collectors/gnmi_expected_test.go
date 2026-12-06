// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Tracker 526: the gNMI collector checks each PUBLISHED target (inventory
// device ids) against what VictoriaMetrics actually holds, and exports the
// silent ones as collector_target_up{collector="gnmi",device=<id>} 0.

type fakeVM struct {
	mu       sync.Mutex
	queryOK  bool
	sources  []string
	imported []string
	queries  []string
}

func (f *fakeVM) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/query":
		f.queries = append(f.queries, r.URL.Query().Get("query"))
		if !f.queryOK {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		var rows []string
		for _, s := range f.sources {
			rows = append(rows, `{"metric":{"source":"`+s+`"},"value":[1,"3"]}`)
		}
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[`+strings.Join(rows, ",")+`]}}`)
	case "/api/v1/import/prometheus":
		b, _ := io.ReadAll(r.Body)
		f.imported = append(f.imported, string(b))
	default:
		http.NotFound(w, r)
	}
}

func newFakeVM(t *testing.T, ok bool, sources ...string) *fakeVM {
	t.Helper()
	f := &fakeVM{queryOK: ok, sources: sources}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	t.Setenv("VICTORIA_URL", srv.URL)
	t.Setenv("METRICS_URL", "")
	return f
}

func gnmiFor(expected []string) *gnmiCollector {
	g := NewGNMI(nil).(*gnmiCollector)
	g.SetExpected(func() []string { return expected })
	return g
}

func TestGNMIReportsEachSilentPublishedTarget(t *testing.T) {
	// dev-b streams; dev-a and dev-c do not. A stray source (a device no longer
	// in the list) is not counted as one of ours.
	vm := newFakeVM(t, true, "dev-b", "old-lab-spine")
	g := gnmiFor([]string{"dev-a", "dev-b", "dev-c"})
	g.pollOnce(context.Background())

	st := g.Status()
	if st.Targets != 3 || st.Reachable != 1 || st.Healthy {
		t.Fatalf("status = %+v, want 3 targets, 1 streaming, unhealthy", st)
	}
	if !strings.Contains(st.LastError, "2/3") || !strings.Contains(st.LastError, "dev-a, dev-c") {
		t.Fatalf("LastError = %q, want the silent ids named", st.LastError)
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if len(vm.queries) != 1 || !strings.Contains(vm.queries[0], "count by (source)") {
		t.Fatalf("queries = %v", vm.queries)
	}
	body := strings.Join(vm.imported, "\n")
	for _, want := range []string{
		`collector_target_up{collector="gnmi",device="dev-a"} 0 `,
		`collector_target_up{collector="gnmi",device="dev-b"} 1 `,
		`collector_target_up{collector="gnmi",device="dev-c"} 0 `,
		`collector_targets{collector="gnmi"} 3 `,
		`collector_targets_reachable{collector="gnmi"} 1 `,
		`collector_up{collector="gnmi"} 0 `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("pushed samples lack %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "old-lab-spine") {
		t.Error("a source that is not a published target was exported")
	}
}

func TestGNMIAllStreamingIsHealthy(t *testing.T) {
	newFakeVM(t, true, "dev-a", "dev-b")
	g := gnmiFor([]string{"dev-a", "dev-b"})
	g.pollOnce(context.Background())
	if st := g.Status(); !st.Healthy || st.Reachable != 2 || st.LastError != "" {
		t.Fatalf("status = %+v", st)
	}
}

func TestGNMIMetricStoreDownWritesNoTargetVerdict(t *testing.T) {
	vm := newFakeVM(t, false)
	g := gnmiFor([]string{"dev-a"})
	g.pollOnce(context.Background())
	if st := g.Status(); st.Healthy || st.LastError == "" {
		t.Fatalf("a blind collector must say so: %+v", st)
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	body := strings.Join(vm.imported, "\n")
	if strings.Contains(body, "collector_target_up") {
		t.Fatalf("not knowing is not 'silent': no per-target sample may be written:\n%s", body)
	}
	if !strings.Contains(body, `collector_up{collector="gnmi"} 0 `) {
		t.Fatalf("the collector must report itself down:\n%s", body)
	}
}

func TestGNMIWithoutAPublishedListCountsAsBefore(t *testing.T) {
	vm := newFakeVM(t, true)
	g := gnmiFor(nil) // nothing published yet
	g.pollOnce(context.Background())
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if len(vm.queries) != 1 || !strings.HasPrefix(vm.queries[0], "count(count by (source)") {
		t.Fatalf("legacy count query expected, got %v", vm.queries)
	}
}

func TestGNMISilentListIsBounded(t *testing.T) {
	ids := make([]string, 0, 30)
	for i := 0; i < 30; i++ {
		ids = append(ids, "d"+strings.Repeat("x", i%3)+string(rune('a'+i%26)))
	}
	msg := silentError(ids, 30)
	if !strings.Contains(msg, "and 20 more") {
		t.Fatalf("message = %q", msg)
	}
}

func TestPoolInstallsTheExpectedList(t *testing.T) {
	p := NewPool(func() []Target { return nil })
	p.SetGNMIExpectedTargets(func() []string { return []string{"x"} })
	g, ok := p.collectors["gnmi"].(*gnmiCollector)
	if !ok {
		t.Fatal("the pool has no gnmi collector")
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.expected == nil || len(g.expected()) != 1 {
		t.Fatal("SetGNMIExpectedTargets did not reach the collector")
	}
}
