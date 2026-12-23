// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package priorityeval runs the incident-priority rules (internal/casepriority)
// over every open case and incident, on a timer, and records the automatic
// level in the priority store (internal/prioritystore). Tracker 551 step 3.
//
// It is the seam between the pure rules and the platform. It reads nothing
// itself: a Lister names the open subjects and a Gatherer turns one subject
// into the faults the rules read. Both are supplied by the caller, which owns
// every tenant-scoped read (§3a). This package only orders, bounds, damps and
// records.
//
// Rules the evaluator keeps:
//
//   - A subject whose facts could not be read is not written. A failed read
//     never becomes a quieter level.
//   - A level only falls after it has stayed lower for the damping window
//     (default 10 minutes): one quiet poll in the middle of an outage does not
//     page anyone down and back up.
//   - It writes the automatic columns only (Store.Record). A person's choice
//     is never touched.
//   - A row is rewritten only when the level or the reasoning changed, or when
//     it is older than the refresh interval (default 15 minutes), so a quiet
//     case costs one read and no write.
//   - Work is bounded per tick: subjects in all, subjects per tenant, and a
//     time budget. What is left over is counted, not silently dropped.
package priorityeval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"netops/backend/internal/casepriority"
	"netops/backend/internal/prioritypolicy"
	"netops/backend/internal/prioritystore"
	"netops/backend/internal/rca"
)

// Subject is one open case or incident to assess.
type Subject struct {
	// Tenant owns the subject; "" is the platform realm.
	Tenant string
	Ref    prioritystore.Subject
	// Version changes whenever the subject's evidence may have changed (a case
	// version, an incident's update time). The evaluator does not interpret it;
	// it is passed back to the Gatherer.
	Version string
}

func (s Subject) key() string { return s.Tenant + "\x00" + s.Ref.Kind + "/" + s.Ref.ID }

// Lister names the open subjects. truncated is true when more exist than it
// returned.
type Lister interface {
	Open(ctx context.Context) (subjects []Subject, truncated bool, err error)
}

// Facts are what one subject's evidence says: its faults, and the impact the RCA
// report states for it. The zero Impact means it was not measured.
type Facts struct {
	Faults []casepriority.Fault
	Impact rca.ImpactStates
}

// Gatherer returns the facts of one subject, read in the subject's own tenant
// scope. An error means the facts are unknown, and nothing is written.
type Gatherer interface {
	Facts(ctx context.Context, s Subject) (Facts, error)
}

// Store is the part of the priority store the evaluator uses.
type Store interface {
	Record(ctx context.Context, tenant string, s prioritystore.Subject, a prioritystore.Auto) (prioritystore.Row, bool, error)
	List(ctx context.Context, tenant string, cross bool, subjects []prioritystore.Subject) ([]prioritystore.Row, error)
}

// Config bounds the evaluator. Zero values take the defaults.
type Config struct {
	// RulesRev names the rules version written with each level.
	RulesRev string
	// Window is how long a level must stay lower before the stored level falls.
	Window time.Duration
	// Refresh rewrites an unchanged row this often, so its time stays current.
	Refresh time.Duration
	// Budget is the most one tick may spend.
	Budget time.Duration
	// MaxSubjects and MaxPerTenant cap the subjects assessed in one tick.
	MaxSubjects  int
	MaxPerTenant int
	// Now is the clock; tests replace it.
	Now func() time.Time
}

const (
	defaultWindow       = 10 * time.Minute
	defaultRefresh      = 15 * time.Minute
	defaultBudget       = 45 * time.Second
	defaultMaxSubjects  = 500
	defaultMaxPerTenant = 100
	listChunk           = 500 // prioritystore.List takes at most 500 subjects
)

func (c Config) withDefaults() Config {
	if c.Window <= 0 {
		c.Window = defaultWindow
	}
	if c.Refresh <= 0 {
		c.Refresh = defaultRefresh
	}
	if c.Budget <= 0 {
		c.Budget = defaultBudget
	}
	if c.MaxSubjects <= 0 {
		c.MaxSubjects = defaultMaxSubjects
	}
	if c.MaxPerTenant <= 0 {
		c.MaxPerTenant = defaultMaxPerTenant
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// Skip reasons, a closed set (metric label).
const (
	SkipListTruncated = "list_truncated" // the lister had more than it returned
	SkipSubjectCap    = "subject_cap"
	SkipTenantCap     = "tenant_cap"
	SkipBudget        = "budget"
	SkipGatherFailed  = "gather_failed"
	SkipWriteFailed   = "write_failed"
	SkipInvalid       = "invalid_subject"
)

var skipReasons = []string{SkipListTruncated, SkipSubjectCap, SkipTenantCap, SkipBudget, SkipGatherFailed, SkipWriteFailed, SkipInvalid}

// Write outcomes, a closed set (metric label).
const (
	WriteChanged   = "level_changed"
	WriteReasoning = "reasoning_changed"
	WriteRefresh   = "refresh"
	WriteNone      = "unchanged"
)

var writeOutcomes = []string{WriteChanged, WriteReasoning, WriteRefresh, WriteNone}

// Report is what one tick did.
type Report struct {
	Listed    int
	Assessed  int
	Written   map[string]int // by write outcome
	Skipped   map[string]int // by skip reason
	ListError error
	Duration  time.Duration
}

// observation is one assessment kept for damping.
type observation struct {
	at  time.Time
	res casepriority.Result
}

// state is what the evaluator remembers per subject.
type state struct {
	tenant  string
	ref     prioritystore.Subject
	history []observation // within Window, oldest first
	// written is what the store holds, as far as this process knows.
	writtenLevel casepriority.Level
	business     prioritypolicy.Decision
	writtenHash  string
	writtenAt    time.Time
	known        bool // written* came from the store or a write
	seen         time.Time
}

// Evaluator assesses the open subjects on each Tick.
type Evaluator struct {
	lister   Lister
	gatherer Gatherer
	store    Store
	cfg      Config

	mu       sync.Mutex
	subjects map[string]*state
	seeded   map[string]bool // tenants whose rows were read back from the store

	// counters (monotonic) and gauges, for WriteMetrics
	lastSuccess time.Time
	lastDur     time.Duration
	lastListed  map[string]int // by subject kind
	levels      map[casepriority.Level]int
	business    map[casepriority.Level]int
	held        map[prioritypolicy.Basis]int
	skipped     map[string]uint64
	writes      map[string]uint64
	unknowns    map[casepriority.Question]uint64
	listErrors  uint64
}

// New returns an evaluator. lister, gatherer and store are required.
func New(lister Lister, gatherer Gatherer, store Store, cfg Config) (*Evaluator, error) {
	if lister == nil || gatherer == nil || store == nil {
		return nil, errors.New("priorityeval: lister, gatherer and store are required")
	}
	return &Evaluator{
		lister: lister, gatherer: gatherer, store: store, cfg: cfg.withDefaults(),
		subjects: map[string]*state{}, seeded: map[string]bool{},
		lastListed: map[string]int{}, levels: map[casepriority.Level]int{},
		skipped: map[string]uint64{}, writes: map[string]uint64{}, unknowns: map[casepriority.Question]uint64{},
	}, nil
}

// Run ticks every interval until ctx ends.
func (e *Evaluator) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		e.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick assesses the open subjects once.
func (e *Evaluator) Tick(parent context.Context) Report {
	start := e.cfg.Now()
	ctx, cancel := context.WithTimeout(parent, e.cfg.Budget)
	defer cancel()
	rep := Report{Written: map[string]int{}, Skipped: map[string]int{}}

	subjects, truncated, err := e.lister.Open(ctx)
	if err != nil {
		rep.ListError = err
		e.mu.Lock()
		e.listErrors++
		e.mu.Unlock()
		return rep
	}
	if truncated {
		rep.Skipped[SkipListTruncated]++
	}
	rep.Listed = len(subjects)
	chosen := e.choose(subjects, &rep)
	e.seed(ctx, chosen)

	for i, s := range chosen {
		if ctx.Err() != nil {
			rep.Skipped[SkipBudget] += len(chosen) - i
			break
		}
		e.assess(ctx, s, &rep)
	}
	rep.Duration = e.cfg.Now().Sub(start)
	e.finish(subjects, rep)
	return rep
}

// choose orders the subjects so the same ones are assessed first every tick
// (tenant, kind, id), drops invalid ones, and applies both caps.
func (e *Evaluator) choose(subjects []Subject, rep *Report) []Subject {
	valid := make([]Subject, 0, len(subjects))
	for _, s := range subjects {
		t, err := prioritystore.Tenant(s.Tenant)
		if err != nil || s.Ref.Validate() != nil {
			rep.Skipped[SkipInvalid]++
			continue
		}
		s.Tenant = t
		valid = append(valid, s)
	}
	sort.SliceStable(valid, func(i, j int) bool {
		a, b := valid[i], valid[j]
		if a.Tenant != b.Tenant {
			return a.Tenant < b.Tenant
		}
		if a.Ref.Kind != b.Ref.Kind {
			return a.Ref.Kind < b.Ref.Kind
		}
		return a.Ref.ID < b.Ref.ID
	})
	perTenant := map[string]int{}
	out := make([]Subject, 0, len(valid))
	seen := map[string]bool{}
	for _, s := range valid {
		if seen[s.key()] {
			continue
		}
		seen[s.key()] = true
		switch {
		case len(out) >= e.cfg.MaxSubjects:
			rep.Skipped[SkipSubjectCap]++
			continue
		case perTenant[s.Tenant] >= e.cfg.MaxPerTenant:
			rep.Skipped[SkipTenantCap]++
			continue
		}
		perTenant[s.Tenant]++
		out = append(out, s)
	}
	return out
}

// seed reads back what the store already holds for tenants this process has
// not seen, so a restart neither rewrites every row nor forgets a recent level.
func (e *Evaluator) seed(ctx context.Context, subjects []Subject) {
	byTenant := map[string][]prioritystore.Subject{}
	e.mu.Lock()
	for _, s := range subjects {
		if !e.seeded[s.Tenant] {
			byTenant[s.Tenant] = append(byTenant[s.Tenant], s.Ref)
		}
	}
	e.mu.Unlock()
	for tenant, refs := range byTenant {
		ok := true
		for i := 0; i < len(refs); i += listChunk {
			end := min(i+listChunk, len(refs))
			rows, err := e.store.List(ctx, tenant, false, refs[i:end])
			if err != nil {
				ok = false // try again next tick; writes still happen meanwhile
				break
			}
			e.adopt(tenant, rows)
		}
		if ok {
			e.mu.Lock()
			e.seeded[tenant] = true
			e.mu.Unlock()
		}
	}
}

func (e *Evaluator) adopt(tenant string, rows []prioritystore.Row) {
	now := e.cfg.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range rows {
		if r.Auto.ComputedAt.IsZero() {
			continue
		}
		key := Subject{Tenant: tenant, Ref: r.Subject}.key()
		st := e.subjects[key]
		if st == nil {
			st = &state{tenant: tenant, ref: r.Subject}
			e.subjects[key] = st
		}
		if st.known {
			continue
		}
		st.writtenLevel, st.business, st.writtenHash, st.writtenAt, st.known = r.Auto.Level, r.Auto.Business, hashResult(r.Auto.Result, r.Auto.Business), r.Auto.ComputedAt, true
		// A stored level from inside the window still damps a fall.
		if now.Sub(r.Auto.ComputedAt) < e.cfg.Window {
			st.history = append([]observation{{at: r.Auto.ComputedAt, res: r.Auto.Result}}, st.history...)
		}
	}
}

func (e *Evaluator) assess(ctx context.Context, s Subject, rep *Report) {
	facts, err := e.gatherer.Facts(ctx, s)
	if err != nil {
		rep.Skipped[SkipGatherFailed]++
		return
	}
	now := e.cfg.Now()
	res := casepriority.Assess(facts.Faults)
	rep.Assessed++

	e.mu.Lock()
	st := e.subjects[s.key()]
	if st == nil {
		st = &state{tenant: s.Tenant, ref: s.Ref}
		e.subjects[s.key()] = st
	}
	st.seen = now
	st.history = append(prune(st.history, now, e.cfg.Window), observation{at: now, res: res})
	keep := damped(st.history)
	// The policy reads the damped level, so both levels rise and fall together.
	business := prioritypolicy.Decide(keep, facts.Impact)
	h := hashResult(keep, business)
	outcome := WriteNone
	switch {
	case !st.known || keep.Level != st.writtenLevel:
		outcome = WriteChanged
	case h != st.writtenHash:
		outcome = WriteReasoning
	case now.Sub(st.writtenAt) >= e.cfg.Refresh:
		outcome = WriteRefresh
	}
	for _, u := range keep.Unknowns {
		e.unknowns[u.Question]++
	}
	e.mu.Unlock()

	if outcome == WriteNone {
		rep.Written[WriteNone]++
		return
	}
	if _, _, err := e.store.Record(ctx, s.Tenant, s.Ref, prioritystore.FromResult(keep, business, e.cfg.RulesRev, now)); err != nil {
		rep.Skipped[SkipWriteFailed]++
		return
	}
	e.mu.Lock()
	st.writtenLevel, st.business, st.writtenHash, st.writtenAt, st.known = keep.Level, business, h, now, true
	e.mu.Unlock()
	rep.Written[outcome]++
}

// finish updates the gauges and counters, and forgets subjects that are no
// longer open once nothing about them could damp a level.
func (e *Evaluator) finish(listed []Subject, rep Report) {
	now := e.cfg.Now()
	open := make(map[string]bool, len(listed))
	kinds := map[string]int{}
	for _, s := range listed {
		t, err := prioritystore.Tenant(s.Tenant)
		if err != nil {
			continue
		}
		s.Tenant = t
		open[s.key()] = true
		kinds[s.Ref.Kind]++
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	levels, business := map[casepriority.Level]int{}, map[casepriority.Level]int{}
	held := map[prioritypolicy.Basis]int{}
	for k, st := range e.subjects {
		if !open[k] && now.Sub(st.seen) >= e.cfg.Window {
			delete(e.subjects, k)
			continue
		}
		if open[k] && st.known {
			levels[st.writtenLevel]++
			if st.business.Rev != "" {
				business[st.business.Level]++
			}
			if st.business.Held {
				held[st.business.Basis]++
			}
		}
	}
	e.levels, e.business, e.held, e.lastListed = levels, business, held, kinds
	for r, n := range rep.Skipped {
		e.skipped[r] += uint64(n)
	}
	for o, n := range rep.Written {
		e.writes[o] += uint64(n)
	}
	e.lastDur = rep.Duration
	if rep.ListError == nil && rep.Skipped[SkipBudget] == 0 {
		e.lastSuccess = now
	}
}

// prune keeps the observations inside the window.
func prune(h []observation, now time.Time, window time.Duration) []observation {
	i := 0
	for i < len(h) && now.Sub(h[i].at) >= window {
		i++
	}
	return append([]observation(nil), h[i:]...)
}

// damped is the most urgent observation in the window, the latest of equals: a
// level falls only once every observation in the window is lower. "Not
// assessed" is the least urgent, so it never hides a level seen in the window.
func damped(h []observation) casepriority.Result {
	best := h[len(h)-1].res
	for i := len(h) - 2; i >= 0; i-- {
		if urgency(h[i].res.Level) > urgency(best.Level) {
			best = h[i].res
		}
	}
	return best
}

func urgency(l casepriority.Level) int {
	if l < casepriority.P1 || l > casepriority.P4 {
		return 0
	}
	return 5 - int(l)
}

// hashResult fingerprints what a person reads: both levels and the reasoning.
func hashResult(r casepriority.Result, d prioritypolicy.Decision) string {
	b, err := json.Marshal(struct {
		R casepriority.Result
		D prioritypolicy.Decision
	}{r, d})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// WriteMetrics writes the evaluator's metrics in Prometheus text format.
func (e *Evaluator) WriteMetrics(w io.Writer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var err error
	p := func(format string, a ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, a...)
		}
	}
	p("# HELP netops_case_priority_eval_last_success_timestamp_seconds When the priority evaluator last finished a full tick.\n")
	p("# TYPE netops_case_priority_eval_last_success_timestamp_seconds gauge\n")
	last := 0.0
	if !e.lastSuccess.IsZero() {
		last = float64(e.lastSuccess.UnixNano()) / 1e9
	}
	p("netops_case_priority_eval_last_success_timestamp_seconds %g\n", last)
	p("# HELP netops_case_priority_eval_duration_seconds How long the last tick took.\n")
	p("# TYPE netops_case_priority_eval_duration_seconds gauge\n")
	p("netops_case_priority_eval_duration_seconds %g\n", e.lastDur.Seconds())
	p("# HELP netops_case_priority_eval_subjects Open subjects the last tick listed, by kind.\n")
	p("# TYPE netops_case_priority_eval_subjects gauge\n")
	for _, k := range []string{prioritystore.KindCase, prioritystore.KindIncident} {
		p("netops_case_priority_eval_subjects{kind=%q} %d\n", k, e.lastListed[k])
	}
	p("# HELP netops_case_priority_eval_level Open subjects by recorded automatic level.\n")
	p("# TYPE netops_case_priority_eval_level gauge\n")
	for _, l := range []casepriority.Level{casepriority.P1, casepriority.P2, casepriority.P3, casepriority.P4, casepriority.NotAssessed} {
		label := l.String()
		if l == casepriority.NotAssessed {
			label = "none"
		}
		p("netops_case_priority_eval_level{level=%q} %d\n", label, e.levels[l])
	}
	p("# HELP netops_case_priority_eval_business_level Open subjects by recorded business priority (shadow: no surface reads it yet).\n")
	p("# TYPE netops_case_priority_eval_business_level gauge\n")
	for _, l := range []casepriority.Level{casepriority.P1, casepriority.P2, casepriority.P3, casepriority.P4, casepriority.NotAssessed} {
		label := l.String()
		if l == casepriority.NotAssessed {
			label = "none"
		}
		p("netops_case_priority_eval_business_level{level=%q} %d\n", label, e.business[l])
	}
	p("# HELP netops_case_priority_eval_held Open subjects whose technical level is P1 and whose business priority is not, by what is known about impact.\n")
	p("# TYPE netops_case_priority_eval_held gauge\n")
	for _, b := range prioritypolicy.Bases() {
		if !b.Measured() {
			p("netops_case_priority_eval_held{impact_basis=%q} %d\n", string(b), e.held[b])
		}
	}
	p("# HELP netops_case_priority_eval_skipped_total Subjects not assessed or not written, by reason.\n")
	p("# TYPE netops_case_priority_eval_skipped_total counter\n")
	for _, r := range skipReasons {
		p("netops_case_priority_eval_skipped_total{reason=%q} %d\n", r, e.skipped[r])
	}
	p("# HELP netops_case_priority_eval_writes_total Assessments by what was written.\n")
	p("# TYPE netops_case_priority_eval_writes_total counter\n")
	for _, o := range writeOutcomes {
		p("netops_case_priority_eval_writes_total{outcome=%q} %d\n", o, e.writes[o])
	}
	p("# HELP netops_case_priority_eval_list_errors_total Ticks whose list of open subjects failed.\n")
	p("# TYPE netops_case_priority_eval_list_errors_total counter\n")
	p("netops_case_priority_eval_list_errors_total %d\n", e.listErrors)
	p("# HELP netops_case_priority_eval_unknown_total Assessments that left a question open, by question.\n")
	p("# TYPE netops_case_priority_eval_unknown_total counter\n")
	qs := make([]string, 0, len(e.unknowns))
	for q := range e.unknowns {
		qs = append(qs, string(q))
	}
	sort.Strings(qs)
	for _, q := range qs {
		p("netops_case_priority_eval_unknown_total{question=%q} %d\n", q, e.unknowns[casepriority.Question(q)])
	}
	return err
}
