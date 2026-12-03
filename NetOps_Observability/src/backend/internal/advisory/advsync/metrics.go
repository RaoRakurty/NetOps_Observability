// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

// metrics.go — netops_advisory_sync_* (§10). Labels come from closed sets:
// `source` is a profile/global source id (bounded by the profile loader at
// 32 per vendor), `outcome` success|failure, `class` the Class* values. No
// tenant label: the corpus is platform-global.

// Metrics holds the sync series.
type Metrics struct {
	mu          sync.Mutex
	lastSuccess map[string]float64
	docs        map[string]int64
	written     map[string]int64
	runs        map[[2]string]int64 // source, outcome
	failures    map[[2]string]int64 // source, class
}

// NewMetrics builds an empty set.
func NewMetrics() *Metrics {
	return &Metrics{lastSuccess: map[string]float64{}, docs: map[string]int64{}, written: map[string]int64{},
		runs: map[[2]string]int64{}, failures: map[[2]string]int64{}}
}

// Run counts one source run.
func (m *Metrics) Run(source, outcome, class string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runs[[2]string{source, outcome}]++
	if outcome == "failure" {
		if class == "" {
			class = ClassInvalid
		}
		m.failures[[2]string{source, class}]++
	}
}

// Success stamps a source's last successful run.
func (m *Metrics) Success(source string, at time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSuccess[source] = float64(at.Unix())
}

// Docs sets the corpus record count of a source.
func (m *Metrics) Docs(source string, n int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.docs[source] = int64(n)
}

// Written counts corpus records written by a run.
func (m *Metrics) Written(source string, n int) {
	if m == nil || n <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.written[source] += int64(n)
}

// Write renders the Prometheus text exposition.
func (m *Metrics) Write(w io.Writer) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	fmt.Fprint(w, "# HELP netops_advisory_sync_last_success_timestamp_seconds Unix time of the last successful sync of a vendor advisory source.\n")
	fmt.Fprint(w, "# TYPE netops_advisory_sync_last_success_timestamp_seconds gauge\n")
	for _, k := range sortedKeys(m.lastSuccess) {
		fmt.Fprintf(w, "netops_advisory_sync_last_success_timestamp_seconds{source=%q} %g\n", k, m.lastSuccess[k])
	}
	fmt.Fprint(w, "# HELP netops_advisory_sync_documents Advisory records held in the local corpus, by source.\n")
	fmt.Fprint(w, "# TYPE netops_advisory_sync_documents gauge\n")
	for _, k := range sortedKeys(m.docs) {
		fmt.Fprintf(w, "netops_advisory_sync_documents{source=%q} %d\n", k, m.docs[k])
	}
	fmt.Fprint(w, "# HELP netops_advisory_sync_documents_written_total Advisory records written to the local corpus, by source.\n")
	fmt.Fprint(w, "# TYPE netops_advisory_sync_documents_written_total counter\n")
	for _, k := range sortedKeys(m.written) {
		fmt.Fprintf(w, "netops_advisory_sync_documents_written_total{source=%q} %d\n", k, m.written[k])
	}
	fmt.Fprint(w, "# HELP netops_advisory_sync_runs_total Advisory source sync runs, by outcome.\n")
	fmt.Fprint(w, "# TYPE netops_advisory_sync_runs_total counter\n")
	for _, k := range sortedPairs(m.runs) {
		fmt.Fprintf(w, "netops_advisory_sync_runs_total{source=%q,outcome=%q} %d\n", k[0], k[1], m.runs[k])
	}
	fmt.Fprint(w, "# HELP netops_advisory_sync_failures_total Failed advisory source sync runs, by error class (unreachable = the vendor could not be read; never reported as no advisories).\n")
	fmt.Fprint(w, "# TYPE netops_advisory_sync_failures_total counter\n")
	for _, k := range sortedPairs(m.failures) {
		fmt.Fprintf(w, "netops_advisory_sync_failures_total{source=%q,class=%q} %d\n", k[0], k[1], m.failures[k])
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedPairs(m map[[2]string]int64) [][2]string {
	out := make([][2]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i][0] != out[j][0] {
			return out[i][0] < out[j][0]
		}
		return out[i][1] < out[j][1]
	})
	return out
}
