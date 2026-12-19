// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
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
	// Roles classifies the tenant's devices, keyed by lowercased name, id and
	// management address. Nil, or an error, leaves every role question open.
	Roles func(ctx context.Context, tenant string) (map[string]DeviceRole, error)
}

// DeviceRole is one device's classified role (topology.ClassifyDeviceRole).
type DeviceRole struct {
	Role       string
	Confidence string // strong | medium | weak
}

// roleTTL bounds how long one tenant's role index is reused: about one tick.
const roleTTL = 55 * time.Second

type roleEntry struct {
	at    time.Time
	roles map[string]DeviceRole
}

// Cases lists open correlation cases and reads their faults.
type Cases struct {
	reads CaseReads
	limit int
	now   func() time.Time
	mu    sync.Mutex
	roles map[string]roleEntry
	// roleFailures counts role-index reads that failed (their questions stay open).
	roleFailures uint64
}

// NewCases returns the case source; limit caps one listing (default 2000).
func NewCases(r CaseReads, limit int) (*Cases, error) {
	if r.OpenCases == nil || r.Slice == nil {
		return nil, errors.New("priorityeval: OpenCases and Slice are required")
	}
	if limit <= 0 {
		limit = 2000
	}
	return &Cases{reads: r, limit: limit, now: time.Now, roles: map[string]roleEntry{}}, nil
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
	return caseFaults(s.Tenant, rca.FaultStates(signals, later), planned, c.rolesFor(ctx, s.Tenant)), nil
}

// rolesFor returns the tenant's role index, read at most once per roleTTL. A
// failed read is remembered for the same time, so one tick does not retry it per
// case; the questions it would answer stay open.
func (c *Cases) rolesFor(ctx context.Context, tenant string) map[string]DeviceRole {
	if c.reads.Roles == nil {
		return nil
	}
	c.mu.Lock()
	e, ok := c.roles[tenant]
	c.mu.Unlock()
	if ok && c.now().Sub(e.at) < roleTTL {
		return e.roles
	}
	roles, err := c.reads.Roles(ctx, tenant)
	c.mu.Lock()
	if err != nil {
		roles = nil
		c.roleFailures++
	}
	c.roles[tenant] = roleEntry{at: c.now(), roles: roles}
	c.mu.Unlock()
	return roles
}

// caseFaults turns the report's faults into the rules' faults. Only what the
// evidence establishes is set: a fault is operator-shut only when every one of
// its observations says the port was shut by an operator, and planned only when
// a window covers every observation's device.
func caseFaults(tenant string, states []rca.FaultState, planned func(string, string, time.Time) bool, roles map[string]DeviceRole) []casepriority.Fault {
	out := make([]casepriority.Fault, 0, len(states))
	for _, st := range states {
		role, answers := roleFacts(st.Signals, roles)
		out = append(out, casepriority.Fault{
			Role:         role,
			Answers:      answers,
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

// roleFacts answers the role questions for a fault whose observations all name
// one device that the index classified with at least medium confidence. Each
// answer is given only where the role settles it: a WAN edge may be a hub's or a
// branch's, so whether it is a hub stays open.
func roleFacts(sigs []map[string]any, roles map[string]DeviceRole) (string, casepriority.Answers) {
	if len(roles) == 0 || len(sigs) == 0 {
		return "", nil
	}
	device := ""
	for _, sig := range sigs {
		d, _, ok := deviceAndTime(sig)
		if !ok || (device != "" && !strings.EqualFold(d, device)) {
			return "", nil
		}
		device = d
	}
	r, ok := roles[strings.ToLower(device)]
	if !ok || (r.Confidence != "strong" && r.Confidence != "medium") {
		return "", nil
	}
	a := casepriority.Answers{}
	set := func(q casepriority.Question, yes, no []string) {
		switch {
		case contains(yes, r.Role):
			a[q] = true
		case contains(no, r.Role):
			a[q] = false
		}
	}
	dc := []string{"core_router", "dc_spine", "dc_leaf", "dc_wan_edge"}
	switches := []string{"access_switch", "distribution_switch"}
	set(casepriority.CoreOrHub, dc, switches)
	set(casepriority.DistributionDevice, []string{"distribution_switch"},
		[]string{"access_switch", "core_router", "wan_edge", "dc_wan_edge", "dc_leaf", "dc_spine", "firewall", "load_balancer", "cloud_edge", "carrier_hop"})
	set(casepriority.WANEdgeDevice, []string{"wan_edge", "dc_wan_edge"}, append(switches, "dc_leaf", "dc_spine"))
	if len(a) == 0 {
		return r.Role, nil
	}
	return r.Role, a
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// WriteMetrics emits the case source's own counters.
func (c *Cases) WriteMetrics(w io.Writer) error {
	c.mu.Lock()
	n := c.roleFailures
	c.mu.Unlock()
	_, err := fmt.Fprintf(w, "# HELP netops_case_priority_eval_fact_read_failures_total Fact reads for case priority that failed; their questions stay open.\n"+
		"# TYPE netops_case_priority_eval_fact_read_failures_total counter\n"+
		"netops_case_priority_eval_fact_read_failures_total{source=\"roles\"} %d\n", n)
	return err
}
