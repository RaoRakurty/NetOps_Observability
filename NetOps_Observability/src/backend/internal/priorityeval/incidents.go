// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

// incidents.go — the incidents no correlation case stands behind: an alert that
// says a device stopped answering (DeviceUnreachable) or that a whole site did
// (SiteCollectionLost). Each is assessed on its own, with the facts the platform
// has about its device.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/casepriority"
	"netops/backend/internal/prioritystore"
)

// AlertRules returns the alert rules whose incidents are assessed here.
func AlertRules() []string { return []string{"DeviceUnreachable", "SiteCollectionLost"} }

// AlertIncident is one active incident an alert opened.
type AlertIncident struct {
	Tenant  string
	ID      string
	Rule    string // the alert rule, a casepriority kind
	Device  string // the device the alert named, "" for a site
	Title   string
	Updated time.Time
}

// IncidentReads are the platform reads the incident source uses.
type IncidentReads struct {
	// Active lists active incidents opened by the named alert rules, across
	// tenants, at most limit+1.
	Active func(ctx context.Context, rules []string, limit int) ([]AlertIncident, error)
	// Answering reads, in the tenant's own scope, which devices answer their
	// collector now, keyed by the lowercased device id. A device the read does
	// not list is unknown. Nil, or an error, leaves recovery unknown.
	Answering func(ctx context.Context, tenant string) (map[string]bool, error)
	// Roles is CaseReads.Roles.
	Roles func(ctx context.Context, tenant string) (map[string]DeviceRole, error)
}

// Incidents lists alert-born incidents and reads their faults.
type Incidents struct {
	reads IncidentReads
	limit int
	now   func() time.Time
	mu    sync.Mutex
	seen  map[string]AlertIncident // the last listing, by tenant and id
	ans   *tenantCache[map[string]bool]
	roles *tenantCache[map[string]DeviceRole]
}

// NewIncidents returns the incident source; limit caps one listing (default 500).
func NewIncidents(r IncidentReads, limit int) (*Incidents, error) {
	if r.Active == nil {
		return nil, errors.New("priorityeval: Active is required")
	}
	if limit <= 0 {
		limit = 500
	}
	in := &Incidents{reads: r, limit: limit, now: time.Now, seen: map[string]AlertIncident{}}
	in.ans = newTenantCache(func() time.Time { return in.now() }, r.Answering)
	in.roles = newTenantCache(func() time.Time { return in.now() }, r.Roles)
	return in, nil
}

// Open lists the active alert-born incidents.
func (in *Incidents) Open(ctx context.Context) ([]Subject, bool, error) {
	rows, err := in.reads.Active(ctx, AlertRules(), in.limit)
	if err != nil {
		return nil, false, err
	}
	truncated := len(rows) > in.limit
	if truncated {
		rows = rows[:in.limit]
	}
	seen := make(map[string]AlertIncident, len(rows))
	out := make([]Subject, 0, len(rows))
	for _, r := range rows {
		if _, ok := casepriority.ClassOf(r.Rule); !ok || r.ID == "" {
			continue
		}
		seen[r.Tenant+"\x00"+r.ID] = r
		out = append(out, Subject{Tenant: r.Tenant, Ref: prioritystore.Subject{Kind: prioritystore.KindIncident, ID: r.ID},
			Version: r.Updated.UTC().Format(time.RFC3339Nano)})
	}
	in.mu.Lock()
	in.seen = seen
	in.mu.Unlock()
	return out, truncated, nil
}

// Facts returns the one fault an alert-born incident states. No case stands
// behind it, so nothing measured its impact.
func (in *Incidents) Facts(ctx context.Context, s Subject) (Facts, error) {
	if s.Ref.Kind != prioritystore.KindIncident {
		return Facts{}, fmt.Errorf("priorityeval: %q is not an incident", s.Ref.Kind)
	}
	in.mu.Lock()
	inc, ok := in.seen[s.Tenant+"\x00"+s.Ref.ID]
	in.mu.Unlock()
	if !ok {
		return Facts{}, fmt.Errorf("priorityeval: incident %s was not listed", s.Ref.ID)
	}
	f := casepriority.Fault{Kind: inc.Rule, Where: firstNonEmpty(inc.Device, inc.Title, inc.Rule)}
	if inc.Device != "" {
		sig := map[string]any{"entity_type": "device", "entity_id": inc.Device}
		f.Role, f.Answers = roleFacts([]map[string]any{sig}, in.roles.get(ctx, s.Tenant))
		// Recovered only when the collector reads the device answering now; an
		// alert that stopped firing is not evidence (it may have stopped for
		// any reason).
		f.Recovered = in.ans.get(ctx, s.Tenant)[strings.ToLower(inc.Device)]
	}
	return Facts{Faults: []casepriority.Fault{f}}, nil
}

// WriteMetrics emits the incident source's fact-read failures.
func (in *Incidents) WriteMetrics(w io.Writer) error {
	_, err := fmt.Fprintf(w, "# HELP netops_case_priority_eval_incident_fact_read_failures_total Fact reads for alert-born incident priority that failed; their questions stay open.\n"+
		"# TYPE netops_case_priority_eval_incident_fact_read_failures_total counter\n"+
		"netops_case_priority_eval_incident_fact_read_failures_total{source=\"answering\"} %d\n"+
		"netops_case_priority_eval_incident_fact_read_failures_total{source=\"roles\"} %d\n", in.ans.failed(), in.roles.failed())
	return err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// Source is one kind of subject: it lists them and reads their faults.
type Source interface {
	Lister
	Gatherer
}

// Sources combines subject sources into one Lister and Gatherer, routing each
// subject back to the source of its kind. A source that cannot list is counted
// and left out of the tick; the others are still assessed (a subject is never
// dropped from the store for being missing, so nothing is lost). Only when every
// source fails does the listing fail.
type Sources struct {
	byKind   map[string]Source
	order    []string
	mu       sync.Mutex
	failures map[string]uint64
}

// NewSources maps each subject kind to its source.
func NewSources(byKind map[string]Source) (*Sources, error) {
	if len(byKind) == 0 {
		return nil, errors.New("priorityeval: no subject source")
	}
	s := &Sources{byKind: map[string]Source{}, failures: map[string]uint64{}}
	for _, k := range []string{prioritystore.KindCase, prioritystore.KindIncident} {
		if src, ok := byKind[k]; ok && src != nil {
			s.byKind[k] = src
			s.order = append(s.order, k)
		}
	}
	if len(s.order) != len(byKind) {
		return nil, errors.New("priorityeval: unknown or nil subject source")
	}
	return s, nil
}

// Open lists every source's subjects.
func (s *Sources) Open(ctx context.Context) ([]Subject, bool, error) {
	var out []Subject
	truncated := false
	var errs []error
	for _, k := range s.order {
		subs, tr, err := s.byKind[k].Open(ctx)
		if err != nil {
			s.mu.Lock()
			s.failures[k]++
			s.mu.Unlock()
			errs = append(errs, fmt.Errorf("%s: %w", k, err))
			continue
		}
		out = append(out, subs...)
		truncated = truncated || tr
	}
	if len(errs) == len(s.order) {
		return nil, false, errors.Join(errs...)
	}
	return out, truncated, nil
}

// Facts routes a subject to its kind's source.
func (s *Sources) Facts(ctx context.Context, sub Subject) (Facts, error) {
	src, ok := s.byKind[sub.Ref.Kind]
	if !ok {
		return Facts{}, fmt.Errorf("priorityeval: no source for %q", sub.Ref.Kind)
	}
	return src.Facts(ctx, sub)
}

// WriteMetrics emits how often each source failed to list.
func (s *Sources) WriteMetrics(w io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := io.WriteString(w, "# HELP netops_case_priority_eval_source_failures_total Listings of one subject source that failed; the other sources were still assessed.\n"+
		"# TYPE netops_case_priority_eval_source_failures_total counter\n"); err != nil {
		return err
	}
	for _, k := range s.order {
		if _, err := fmt.Fprintf(w, "netops_case_priority_eval_source_failures_total{source=%q} %d\n", k, s.failures[k]); err != nil {
			return err
		}
	}
	return nil
}
