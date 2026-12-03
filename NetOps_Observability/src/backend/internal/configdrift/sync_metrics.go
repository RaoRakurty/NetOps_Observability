// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// sync_metrics.go — the sync check's Prometheus series (§10).
//
// Owner decision 2026-12-02 (4): an UNCHANGED scheduled check is a metric only,
// never an audit row — so these counters are where a healthy, quiet fleet's
// checks are visible. Every label is from a closed set (or bounded below), and
// none is a tenant: a per-tenant breakdown on /metrics would be a tenant-roster
// disclosure (§3a) for no operational gain.

// maxHintSources bounds the hint `source` label. Sources are named by code (the
// syslog bridge, a future NMS webhook), so a handful is expected; anything past
// the bound is counted as "other" rather than growing the series set.
const maxHintSources = 16

// SyncMetrics holds the sync-check counters and gauges.
type SyncMetrics struct {
	mu         sync.Mutex
	checks     map[[2]string]int64 // method, outcome
	hints      map[[2]string]int64 // source, outcome
	skipped    map[string]int64    // reason
	queueDepth int64
	oldestAge  float64
}

// NewSyncMetrics builds the counter set.
func NewSyncMetrics() *SyncMetrics {
	return &SyncMetrics{checks: map[[2]string]int64{}, hints: map[[2]string]int64{}, skipped: map[string]int64{}}
}

// Check counts one computed verdict by how it was reached and what it was.
func (m *SyncMetrics) Check(method, outcome string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checks[[2]string{method, outcome}]++
}

// Hint counts one hint by its (bounded) source and what happened to it.
func (m *SyncMetrics) Hint(source, outcome string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{source, outcome}
	if _, seen := m.hints[k]; !seen && m.distinctSourcesLocked(source) >= maxHintSources {
		k[0] = "other"
	}
	m.hints[k]++
}

func (m *SyncMetrics) distinctSourcesLocked(candidate string) int {
	seen := map[string]bool{}
	for k := range m.hints {
		seen[k[0]] = true
	}
	if seen[candidate] {
		return 0
	}
	return len(seen)
}

// Skip counts a check that was due but did not run, by reason (in_flight,
// budget, queue_full), and the writer's own refusals.
func (m *SyncMetrics) Skip(reason string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.skipped[reason]++
}

// SetQueue records the due-but-not-running backlog and the oldest verdict's
// age, both computed by the scheduler each tick.
func (m *SyncMetrics) SetQueue(depth int, oldestAgeSeconds float64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queueDepth, m.oldestAge = int64(depth), oldestAgeSeconds
}

// Snapshot is a flat read for tests and status surfaces.
func (m *SyncMetrics) Snapshot() map[string]float64 {
	out := map[string]float64{}
	if m == nil {
		return out
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.checks {
		out["checks:"+k[0]+":"+k[1]] = float64(v)
	}
	for k, v := range m.hints {
		out["hints:"+k[0]+":"+k[1]] = float64(v)
	}
	for k, v := range m.skipped {
		out["skipped:"+k] = float64(v)
	}
	out["queue_depth"] = float64(m.queueDepth)
	out["oldest_verdict_age_seconds"] = m.oldestAge
	return out
}

// Write emits the series in Prometheus text format, in a stable order.
func (m *SyncMetrics) Write(w io.Writer) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	fmt.Fprint(w, "# HELP netops_config_sync_checks_total Configuration sync verdicts computed, by method (check = read-only pull, backup = stored capture) and outcome.\n")
	fmt.Fprint(w, "# TYPE netops_config_sync_checks_total counter\n")
	for _, k := range sortedPairs(m.checks) {
		fmt.Fprintf(w, "netops_config_sync_checks_total{method=%q,outcome=%q} %d\n", k[0], k[1], m.checks[k])
	}

	fmt.Fprint(w, "# HELP netops_config_sync_oldest_verdict_age_seconds Age of the oldest sync verdict among the devices the scheduler covers.\n")
	fmt.Fprint(w, "# TYPE netops_config_sync_oldest_verdict_age_seconds gauge\n")
	fmt.Fprintf(w, "netops_config_sync_oldest_verdict_age_seconds %g\n", m.oldestAge)

	fmt.Fprint(w, "# HELP netops_config_sync_hints_total Change hints received by the sync scheduler, by source and outcome (accepted, coalesced, ignored, dropped, stale, unknown_device, ambiguous_device).\n")
	fmt.Fprint(w, "# TYPE netops_config_sync_hints_total counter\n")
	for _, k := range sortedPairs(m.hints) {
		fmt.Fprintf(w, "netops_config_sync_hints_total{source=%q,outcome=%q} %d\n", k[0], k[1], m.hints[k])
	}

	fmt.Fprint(w, "# HELP netops_config_sync_skipped_total Sync checks that were due but did not run (counted, never queued), by reason.\n")
	fmt.Fprint(w, "# TYPE netops_config_sync_skipped_total counter\n")
	reasons := make([]string, 0, len(m.skipped))
	for r := range m.skipped {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		fmt.Fprintf(w, "netops_config_sync_skipped_total{reason=%q} %d\n", r, m.skipped[r])
	}

	fmt.Fprint(w, "# HELP netops_config_sync_queue_depth Sync checks due but not yet running at the last scheduler tick.\n")
	fmt.Fprint(w, "# TYPE netops_config_sync_queue_depth gauge\n")
	fmt.Fprintf(w, "netops_config_sync_queue_depth %d\n", m.queueDepth)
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

// boundSource folds a hint source to a label-safe token: lowercase
// [a-z0-9_], at most 32 bytes, "unknown" when empty.
func boundSource(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if b.Len() >= 32 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		case r == '-' || r == '.' || r == ' ':
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}
