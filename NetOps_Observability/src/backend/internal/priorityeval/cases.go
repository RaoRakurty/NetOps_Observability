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
	// Slice returns one case's evidence. An error means the facts are unknown.
	Slice func(ctx context.Context, tenant, id string) (CaseSlice, error)
	// Planned returns, for one case, whether a maintenance window covers a device
	// at an instant; the returned func may cache reads for the case. Nil, or a
	// failed read, means no window is known, which never makes a case quieter.
	Planned func(ctx context.Context) func(tenant, device string, at time.Time) bool
	// Roles classifies the tenant's devices, keyed by lowercased name, id and
	// management address. Nil, or an error, leaves every role question open.
	Roles func(ctx context.Context, tenant string) (map[string]DeviceRole, error)
	// WAN lists the tenant's CONFIRMED WAN interfaces with their oper state. Nil,
	// or an error, leaves the WAN questions open.
	WAN func(ctx context.Context, tenant string) ([]WANPort, error)
	// Sessions reads each device's BGP, SD-WAN tunnel and controller sessions,
	// keyed by the lowercased device label the metrics carry. Nil, or an error,
	// leaves the session questions open.
	Sessions func(ctx context.Context, tenant string) (map[string]Sessions, error)
	// CanonIface spells an interface name one way ("Gi1" = "GigabitEthernet1").
	// Nil compares names case-insensitively only.
	CanonIface func(string) string
}

// CaseSlice is one case's evidence as the RCA report reads it.
type CaseSlice struct {
	Meta    map[string]any   // the case object
	Signals []map[string]any // with the timeline merge applied (rca.MergeTimelineEvidence)
	Later   []map[string]any // the recoveries read after its window (rca.LaterRecoveries)
}

// DeviceRole is one device's classified role (topology.ClassifyDeviceRole).
type DeviceRole struct {
	Role       string
	Confidence string // strong | medium | weak
}

// Cases lists open correlation cases and reads their faults.
type Cases struct {
	reads CaseReads
	limit int
	now   func() time.Time
	roles *tenantCache[map[string]DeviceRole]
	wan   *tenantCache[[]WANPort]
	sess  *tenantCache[map[string]Sessions]
}

// NewCases returns the case source; limit caps one listing (default 2000).
func NewCases(r CaseReads, limit int) (*Cases, error) {
	if r.OpenCases == nil || r.Slice == nil {
		return nil, errors.New("priorityeval: OpenCases and Slice are required")
	}
	if limit <= 0 {
		limit = 2000
	}
	c := &Cases{reads: r, limit: limit, now: time.Now}
	c.roles = newTenantCache(func() time.Time { return c.now() }, r.Roles)
	c.wan = newTenantCache(func() time.Time { return c.now() }, r.WAN)
	c.sess = newTenantCache(func() time.Time { return c.now() }, r.Sessions)
	return c, nil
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

// Facts reads one case's faults and impact.
func (c *Cases) Facts(ctx context.Context, s Subject) (Facts, error) {
	if s.Ref.Kind != prioritystore.KindCase {
		return Facts{}, fmt.Errorf("priorityeval: %q is not a case", s.Ref.Kind)
	}
	slice, err := c.reads.Slice(ctx, s.Tenant, s.Ref.ID)
	if err != nil {
		return Facts{}, err
	}
	var planned func(string, string, time.Time) bool
	if c.reads.Planned != nil {
		planned = c.reads.Planned(ctx)
	}
	facts := caseFacts{
		roles:    c.roles.get(ctx, s.Tenant),
		wan:      c.wan.get(ctx, s.Tenant),
		sessions: c.sess.get(ctx, s.Tenant),
		canon:    c.reads.CanonIface,
	}
	return Facts{
		Faults: caseFaults(s.Tenant, rca.FaultStates(slice.Signals, slice.Later), planned, facts),
		Impact: rca.CaseImpactOf(slice.Meta, slice.Signals, c.now().UTC()),
	}, nil
}

// caseFaults turns the report's faults into the rules' faults. Only what the
// evidence establishes is set: a fault is operator-shut only when every one of
// its observations says the port was shut by an operator, and planned only when
// a window covers every observation's device.
func caseFaults(tenant string, states []rca.FaultState, planned func(string, string, time.Time) bool, facts caseFacts) []casepriority.Fault {
	out := make([]casepriority.Fault, 0, len(states))
	for _, st := range states {
		role, answers := roleFacts(st.Signals, facts.roles)
		for _, more := range []casepriority.Answers{
			wanFacts(st.Kind, st.Signals, facts.wan, facts.canon),
			sessionFacts(st.Kind, st.Signals, facts.sessions),
		} {
			for q, v := range more {
				if answers == nil {
					answers = casepriority.Answers{}
				}
				answers[q] = v
			}
		}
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
	dev := deviceOf(sig)
	if dev == "" {
		return "", time.Time{}, false
	}
	at, ok := parseTS(fmt.Sprintf("%v", sig["ts"]))
	return dev, at, ok
}

// deviceOf is deviceAndTime's device alone: a role does not depend on when.
func deviceOf(sig map[string]any) string {
	id := strings.TrimSpace(fmt.Sprintf("%v", sig["entity_id"]))
	switch fmt.Sprintf("%v", sig["entity_type"]) {
	case "device":
		return id
	case "interface":
		if i := strings.Index(id, ":"); i > 0 {
			return id[:i]
		}
	}
	return ""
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
		d := deviceOf(sig)
		if d == "" || (device != "" && !strings.EqualFold(d, device)) {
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
	_, err := fmt.Fprintf(w, "# HELP netops_case_priority_eval_fact_read_failures_total Fact reads for case priority that failed; their questions stay open.\n"+
		"# TYPE netops_case_priority_eval_fact_read_failures_total counter\n"+
		"netops_case_priority_eval_fact_read_failures_total{source=\"roles\"} %d\n"+
		"netops_case_priority_eval_fact_read_failures_total{source=\"wan\"} %d\n"+
		"netops_case_priority_eval_fact_read_failures_total{source=\"sessions\"} %d\n", c.roles.failed(), c.wan.failed(), c.sess.failed())
	return err
}
