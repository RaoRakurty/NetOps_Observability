// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package gnmitargets

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// Published is the last target list the api wrote, shared with the gNMI
// collector (which checks each target is actually streaming) and the /metrics
// exposition. The zero value is ready: nothing published yet.
//
// It is platform-global plumbing (§3a rule 3): one gnmic serves the install,
// and the target names are inventory ids, never tenant-chosen names.
type Published struct {
	mu      sync.RWMutex
	ids     []string
	skipped map[string]int
	at      time.Time
	errors  uint64
}

// Set records a written (or confirmed unchanged) list.
func (p *Published) Set(r Result, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ids = r.IDs()
	p.skipped = make(map[string]int, len(r.Skipped))
	for k, v := range r.Skipped {
		p.skipped[k] = v
	}
	p.at = at
}

// Failed counts a write that did not happen (the previous file stands).
func (p *Published) Failed() {
	p.mu.Lock()
	p.errors++
	p.mu.Unlock()
}

// IDs returns the published target names (sorted; a copy). nil before the
// first publish — the collector then knows nothing it could check.
func (p *Published) IDs() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.at.IsZero() {
		return nil
	}
	return append([]string{}, p.ids...)
}

// WriteProm writes the api's gnmic-target gauges (Prometheus text format).
//
//	netops_gnmi_targets                       targets in the file gnmic reads
//	netops_gnmi_targets_skipped{reason}       labelled devices that are not targets
//	netops_gnmi_targets_published_timestamp_seconds  last publish (0 = never)
//	netops_gnmi_targets_write_errors_total    publishes that failed (file kept)
//
// Whether each target actually streams is the gNMI collector's
// collector_target_up{collector="gnmi",device=<id>}.
func (p *Published) WriteProm(w io.Writer) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ts := 0.0
	if !p.at.IsZero() {
		ts = float64(p.at.Unix())
	}
	lines := []string{
		"# HELP netops_gnmi_targets gNMI targets in the list gnmic loads (inventory devices labelled gnmi=true).",
		"# TYPE netops_gnmi_targets gauge",
		fmt.Sprintf("netops_gnmi_targets %d", len(p.ids)),
		"# HELP netops_gnmi_targets_skipped Devices labelled gnmi=true that are not gNMI targets, by reason.",
		"# TYPE netops_gnmi_targets_skipped gauge",
	}
	for _, reason := range SkipReasons {
		lines = append(lines, fmt.Sprintf("netops_gnmi_targets_skipped{reason=%q} %d", reason, p.skipped[reason]))
	}
	lines = append(lines,
		"# HELP netops_gnmi_targets_published_timestamp_seconds When the gNMI target list was last published (0 = never).",
		"# TYPE netops_gnmi_targets_published_timestamp_seconds gauge",
		fmt.Sprintf("netops_gnmi_targets_published_timestamp_seconds %.0f", ts),
		"# HELP netops_gnmi_targets_write_errors_total gNMI target-list publishes that failed (the previous file stands).",
		"# TYPE netops_gnmi_targets_write_errors_total counter",
		fmt.Sprintf("netops_gnmi_targets_write_errors_total %d", p.errors),
	)
	for _, l := range lines {
		if _, err := io.WriteString(w, l+"\n"); err != nil {
			return err
		}
	}
	return nil
}
