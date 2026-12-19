// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"netops/backend/internal/casepriority"
	"netops/backend/internal/prioritystore"
	"netops/backend/internal/rca"
)

// OpenCase is one open correlation case as the platform lists it.
type OpenCase struct {
	Tenant  string
	ID      string
	Version string
}

// CaseReads are the platform reads the case source uses. The caller owns their
// scope: OpenCases reads across tenants (it only names cases), and Slice must
// read with the OWNING tenant's claims, never the platform's (§3a).
type CaseReads struct {
	// OpenCases returns the open, unmerged, non-fixture cases, at most limit+1.
	OpenCases func(ctx context.Context, limit int) ([]OpenCase, error)
	// Slice returns one case's signals with the timeline merge applied
	// (rca.MergeTimelineEvidence) and the recoveries read after its window
	// (rca.LaterRecoveries). An error means the facts are unknown.
	Slice func(ctx context.Context, tenant, id string) (signals, later []map[string]any, err error)
	// Planned returns, for one case, whether a maintenance window covers a device
	// at an instant; the returned func may cache reads for the case. Nil, or a
	// failed read, means no window is known, which never makes a case quieter.
	Planned func(ctx context.Context) func(tenant, device string, at time.Time) bool
}

// Cases lists open correlation cases and reads their faults.
type Cases struct {
	reads CaseReads
	limit int
}

// NewCases returns the case source; limit caps one listing (default 2000).
func NewCases(r CaseReads, limit int) (*Cases, error) {
	if r.OpenCases == nil || r.Slice == nil {
		return nil, errors.New("priorityeval: OpenCases and Slice are required")
	}
	if limit <= 0 {
		limit = 2000
	}
	return &Cases{reads: r, limit: limit}, nil
}

// Open lists the open cases.
func (c *Cases) Open(ctx context.Context) ([]Subject, bool, error) {
	rows, err := c.reads.OpenCases(ctx, c.limit)
	if err != nil {
		return nil, false, err
	}
	truncated := len(rows) > c.limit
	if truncated {
		rows = rows[:c.limit]
	}
	out := make([]Subject, 0, len(rows))
	for _, r := range rows {
		out = append(out, Subject{Tenant: r.Tenant, Ref: prioritystore.Subject{Kind: prioritystore.KindCase, ID: r.ID}, Version: r.Version})
	}
	return out, truncated, nil
}

// Faults reads one case's faults.
func (c *Cases) Faults(ctx context.Context, s Subject) ([]casepriority.Fault, error) {
	if s.Ref.Kind != prioritystore.KindCase {
		return nil, fmt.Errorf("priorityeval: %q is not a case", s.Ref.Kind)
	}
	signals, later, err := c.reads.Slice(ctx, s.Tenant, s.Ref.ID)
	if err != nil {
		return nil, err
	}
	var planned func(string, string, time.Time) bool
	if c.reads.Planned != nil {
		planned = c.reads.Planned(ctx)
	}
	return caseFaults(s.Tenant, rca.FaultStates(signals, later), planned), nil
}

// caseFaults turns the report's faults into the rules' faults. Only what the
// evidence establishes is set: a fault is operator-shut only when every one of
// its observations says the port was shut by an operator, and planned only when
// a window covers every observation's device.
func caseFaults(tenant string, states []rca.FaultState, planned func(string, string, time.Time) bool) []casepriority.Fault {
	out := make([]casepriority.Fault, 0, len(states))
	for _, st := range states {
		out = append(out, casepriority.Fault{
			Kind:         st.Kind,
			Where:        st.Label,
			Recovered:    st.Recovered,
			OperatorShut: allSignals(st.Signals, operatorShut),
			Planned: planned != nil && allSignals(st.Signals, func(sig map[string]any) bool {
				dev, at, ok := deviceAndTime(sig)
				return ok && planned(tenant, dev, at)
			}),
		})
	}
	return out
}

func allSignals(sigs []map[string]any, ok func(map[string]any) bool) bool {
	if len(sigs) == 0 {
		return false
	}
	for _, s := range sigs {
		if !ok(s) {
			return false
		}
	}
	return true
}

// operatorShut: the observation states link_cause=admin (trap ifAdminStatus,
// the polled admin status, or a syslog line that says so; tracker 385/388).
func operatorShut(sig map[string]any) bool {
	return attr(sig, "link_cause") == "admin"
}

func attr(sig map[string]any, key string) string {
	var m map[string]any
	switch a := sig["attrs"].(type) {
	case map[string]any:
		m = a
	case string:
		if a == "" || json.Unmarshal([]byte(a), &m) != nil {
			return ""
		}
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// deviceAndTime names the device an observation is about and when: the entity
// itself for a device, the part before the port for an interface
// ("<device>:<port>"). Anything else names no device.
func deviceAndTime(sig map[string]any) (string, time.Time, bool) {
	id := strings.TrimSpace(fmt.Sprintf("%v", sig["entity_id"]))
	dev := ""
	switch fmt.Sprintf("%v", sig["entity_type"]) {
	case "device":
		dev = id
	case "interface":
		if i := strings.Index(id, ":"); i > 0 {
			dev = id[:i]
		}
	}
	if dev == "" {
		return "", time.Time{}, false
	}
	at, ok := parseTS(fmt.Sprintf("%v", sig["ts"]))
	return dev, at, ok
}

func parseTS(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.000", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
