// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Metrics counts what the notifier decided (§10). Label values are closed sets
// (kinds, severities, suppression reasons), so cardinality never grows with
// tenants or devices.
type Metrics struct {
	mu         sync.Mutex
	messages   map[[2]string]uint64 // kind, severity
	suppressed map[string]uint64    // reason
	observed   map[string]uint64    // severity
	storeErr   atomic.Uint64
	tickErr    atomic.Uint64
	lastTick   atomic.Int64
}

func newMetrics() *Metrics {
	return &Metrics{messages: map[[2]string]uint64{}, suppressed: map[string]uint64{}, observed: map[string]uint64{}}
}

func (m *Metrics) message(kind, sev string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages[[2]string{kind, sev}]++
}

func (m *Metrics) suppress(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.suppressed[reason]++
}

func (m *Metrics) observe(sev string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.observed[sev]++
}

func (m *Metrics) storeError()          { m.storeErr.Add(1) }
func (m *Metrics) tickFailed()          { m.tickErr.Add(1) }
func (m *Metrics) ticked(now time.Time) { m.lastTick.Store(now.Unix()) }

// Snapshot returns the counters as "messages:<kind>:<sev>",
// "suppressed:<reason>" and "observed:<sev>" keys (tests, the policy view).
func (m *Metrics) Snapshot() map[string]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]uint64{}
	for k, v := range m.messages {
		out["messages:"+k[0]+":"+k[1]] = v
	}
	for k, v := range m.suppressed {
		out["suppressed:"+k] = v
	}
	for k, v := range m.observed {
		out["observed:"+k] = v
	}
	out["store_errors"] = m.storeErr.Load()
	out["tick_errors"] = m.tickErr.Load()
	return out
}

// Write emits the Prometheus exposition. Every series is present from boot (a
// zero is visible, a silent notifier is alertable).
func (m *Metrics) Write(w io.Writer) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	fmt.Fprint(w, "# HELP netops_security_notify_messages_total Security notifications handed to the tenant's destinations, by kind and severity.\n")
	fmt.Fprint(w, "# TYPE netops_security_notify_messages_total counter\n")
	for _, kind := range []string{KindSingle, KindChange, KindAdvisory, KindAdvisoryUpdate, KindFleet, KindFlapping, KindLeftBehind, KindDigest, KindResolve} {
		for _, sev := range []string{SevCritical, SevWarning, SevInfo} {
			fmt.Fprintf(w, "netops_security_notify_messages_total{kind=%q,severity=%q} %d\n", kind, sev, m.messages[[2]string{kind, sev}])
		}
	}
	fmt.Fprint(w, "# HELP netops_security_notify_suppressed_total Security observations that did not become an immediate message, by reason.\n")
	fmt.Fprint(w, "# TYPE netops_security_notify_suppressed_total counter\n")
	reasons := []string{"duplicate", "maintenance", "quiet_hours", "hourly_cap", "fleet_folded", "flapping", "shown", "no_tenant", "unknown_type", "no_subject"}
	for k := range m.suppressed {
		known := false
		for _, r := range reasons {
			known = known || r == k
		}
		if !known {
			reasons = append(reasons, k)
		}
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		fmt.Fprintf(w, "netops_security_notify_suppressed_total{reason=%q} %d\n", r, m.suppressed[r])
	}
	fmt.Fprint(w, "# HELP netops_security_notify_observations_total Security observations received, by assigned severity.\n")
	fmt.Fprint(w, "# TYPE netops_security_notify_observations_total counter\n")
	for _, sev := range []string{SevCritical, SevWarning, SevInfo} {
		fmt.Fprintf(w, "netops_security_notify_observations_total{severity=%q} %d\n", sev, m.observed[sev])
	}
	fmt.Fprint(w, "# HELP netops_security_notify_errors_total Security notifier failures: store reads/writes and failed tenant sweeps.\n")
	fmt.Fprint(w, "# TYPE netops_security_notify_errors_total counter\n")
	fmt.Fprintf(w, "netops_security_notify_errors_total{stage=\"store\"} %d\n", m.storeErr.Load())
	fmt.Fprintf(w, "netops_security_notify_errors_total{stage=\"sweep\"} %d\n", m.tickErr.Load())
	fmt.Fprint(w, "# HELP netops_security_notify_last_sweep_timestamp_seconds When the security notifier last finished a sweep (0 = never).\n")
	fmt.Fprint(w, "# TYPE netops_security_notify_last_sweep_timestamp_seconds gauge\n")
	fmt.Fprintf(w, "netops_security_notify_last_sweep_timestamp_seconds %d\n", m.lastTick.Load())
}
