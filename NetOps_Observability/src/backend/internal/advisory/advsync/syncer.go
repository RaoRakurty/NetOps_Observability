// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package advsync is the vendor-PSIRT ADVISORY SYNC: it pulls each vendor's
// public, credential-free advisory feed (the vendor profiles'
// advisory_sources) plus the CVE program and CISA KEV into the local corpus
// (internal/advisory/corpus), which LocalProvider then matches offline.
//
// Owner decisions (2026-12-02): public feeds only, no credentials; each
// install pulls for itself (no mirroring through aggregators); outbound fetch
// is ON by default behind one Features switch (FEATURE_ADVISORY_SYNC) and a
// fixed host allowlist (the profiles' fetch_prefixes); no OpenPGP library —
// sha512 sidecars where published plus TLS, signatures recorded "not
// verified"; fixes are never applied.
//
// RCA framing: the sync is the INPUT of the exposure-evidence stage. A
// source that cannot be read is reported UNREACHABLE and leaves the corpus
// exactly as it was — it never empties it, so a vendor outage can never turn
// into a fleet of false "not affected" verdicts.
package advsync

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/egress"
	"netops/backend/internal/vendorprofile"
)

// EnvFeatureFlag is the live Features switch. ON unless set to "false"
// (owner 2026-12-02: outbound fetch on by default, one switch to turn off).
const EnvFeatureFlag = "FEATURE_ADVISORY_SYNC"

// EnvCadence overrides the default 4 h poll period (a Go duration, ≥ 1h).
const EnvCadence = "ADVISORY_SYNC_CADENCE"

// EnvCorpusDir names the corpus directory (default DefaultCorpusDir).
const EnvCorpusDir = "ADVISORY_CORPUS_DIR"

// DefaultCorpusDir sits under the api's writable data volume.
const DefaultCorpusDir = "/data/advisory"

// Scheduling bounds.
const (
	defaultMaxDocsPerRun = 300
	defaultBackfillYears = 2
	tickInterval         = time.Minute
	recentContinuation   = time.Minute      // backlog inside the recent window
	oldContinuation      = 15 * time.Minute // lazy backfill of older documents
	failureBase          = 5 * time.Minute
	requestTimeout       = 60 * time.Second
)

// Options configure a Syncer. Registry and Dir are required.
type Options struct {
	Dir      string
	Registry *vendorprofile.Registry
	// Doer is the HTTP transport; nil = NewHTTPClient(requestTimeout).
	Doer Doer
	// Enabled is the live switch (nil = always on).
	Enabled func() bool
	Now     func() time.Time
	Logf    func(msg string, fields map[string]any)
	// MaxDocsPerRun bounds documents per source per run (default 300).
	MaxDocsPerRun int
	// BackfillYears is the recent window, by CSAF year folder, fetched before
	// older documents (default 2: the current year and the two before it).
	BackfillYears int
	// Cadence is the poll period of every vendor source and KEV (default 4 h,
	// ADVISORY_SYNC_CADENCE; floor 1 h). The CVE delta keeps its own short
	// period.
	Cadence time.Duration
	// Fetcher overrides the politeness options (tests).
	Fetcher FetcherOptions
	Metrics *Metrics
	// Sources replaces the registry-derived list (tests and one-off tooling
	// point the sync at a local server). Registry is still required.
	Sources []Source
}

// Syncer runs the sources on their cadences.
type Syncer struct {
	opt     Options
	env     *pollEnv
	state   *StateStore
	sources []Source

	kick chan struct{}

	mu      sync.Mutex
	running map[string]bool
	forced  map[string]bool
	onSync  []func()
}

// New opens the corpus and state under opt.Dir and derives the sources.
func New(opt Options) (*Syncer, error) {
	if opt.Registry == nil {
		return nil, errors.New("advsync: a vendor-profile registry is required")
	}
	if opt.Dir == "" {
		return nil, errors.New("advsync: a corpus directory is required")
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Logf == nil {
		opt.Logf = func(string, map[string]any) {}
	}
	if opt.MaxDocsPerRun <= 0 {
		opt.MaxDocsPerRun = defaultMaxDocsPerRun
	}
	if opt.BackfillYears <= 0 {
		opt.BackfillYears = defaultBackfillYears
	}
	if opt.Doer == nil {
		opt.Doer = NewHTTPClient(requestTimeout)
	}
	if opt.Metrics == nil {
		opt.Metrics = NewMetrics()
	}
	store, err := corpus.NewFileStore(opt.Dir, corpus.FileStoreOptions{})
	if err != nil {
		return nil, err
	}
	state, err := OpenState(opt.Dir)
	if err != nil {
		return nil, err
	}
	srcs, err := Sources(opt.Registry)
	if err != nil {
		return nil, err
	}
	if opt.Sources != nil {
		srcs = append([]Source(nil), opt.Sources...)
	}
	if opt.Cadence > 0 {
		opt.Cadence = max(opt.Cadence, time.Hour)
		for i := range srcs {
			if srcs[i].Kind != KindCVE5 {
				srcs[i].Cadence = opt.Cadence
			}
		}
	}
	fo := opt.Fetcher
	if fo.Now == nil {
		fo.Now = opt.Now
	}
	env := &pollEnv{
		f:             NewFetcher(opt.Doer, fo),
		store:         store,
		now:           opt.Now,
		maxDocs:       opt.MaxDocsPerRun,
		backfillYears: opt.BackfillYears,
	}
	env.checkpoint = func(id string, st SourceState) {
		if err := state.Put(id, st); err != nil {
			opt.Logf("advisory sync checkpoint could not be saved", map[string]any{"source": id, "error": err.Error()})
		}
	}
	if err := env.LoadStoredKEV(state); err != nil {
		// A stored catalog that cannot be read is re-fetched on the next run;
		// logged, not fatal (KEV only ever adds a flag).
		opt.Logf("stored KEV catalog unreadable; it will be re-fetched", map[string]any{"error": err.Error()})
	}
	return &Syncer{opt: opt, env: env, state: state, sources: srcs,
		kick: make(chan struct{}, 1), running: map[string]bool{}, forced: map[string]bool{}}, nil
}

// Store is the corpus the sync fills (LocalProvider reads it).
func (s *Syncer) Store() *corpus.FileStore { return s.env.store }

// Sources returns the derived source list.
func (s *Syncer) Sources() []Source { return append([]Source(nil), s.sources...) }

// Metrics returns the metric set.
func (s *Syncer) Metrics() *Metrics { return s.opt.Metrics }

// OnSync registers a callback run after any run that wrote to the corpus
// (the matcher re-evaluates on corpus change).
func (s *Syncer) OnSync(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onSync = append(s.onSync, fn)
}

func (s *Syncer) enabled() bool { return s.opt.Enabled == nil || s.opt.Enabled() }

// Run drives the schedule until ctx ends. Sources run one at a time in their
// fixed order (KEV, enrich, primaries, CVE), which also bounds outbound
// concurrency to one request at a time.
func (s *Syncer) Run(ctx context.Context) {
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	s.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
		s.tick(ctx)
	}
}

func (s *Syncer) tick(ctx context.Context) {
	if !s.enabled() {
		return
	}
	now := s.opt.Now()
	for _, src := range s.sources {
		if ctx.Err() != nil {
			return
		}
		st := s.state.Get(src.ID)
		s.mu.Lock()
		forced := s.forced[src.ID]
		delete(s.forced, src.ID)
		s.mu.Unlock()
		if !forced && !st.NextDue.IsZero() && now.Before(st.NextDue) {
			continue
		}
		if !s.enabled() { // the switch is live: re-read between sources
			return
		}
		// The outcome (error class, backoff, metrics, log) is recorded by
		// runSource itself; one failing source must not stop the others.
		if err := s.runSource(ctx, src); err != nil && ctx.Err() != nil {
			return
		}
	}
}

// SyncNow forces every source to run on the next tick and wakes the loop.
func (s *Syncer) SyncNow() {
	s.mu.Lock()
	for _, src := range s.sources {
		s.forced[src.ID] = true
	}
	s.mu.Unlock()
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// RunOnce runs every source (or the named ones) once, now, in order,
// regardless of schedule or switch — the one-off path (tests, operator
// tooling). It returns the first source error.
func (s *Syncer) RunOnce(ctx context.Context, ids ...string) error {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var first error
	for _, src := range s.sources {
		if len(want) > 0 && !want[src.ID] {
			continue
		}
		if err := s.runSource(ctx, src); err != nil && first == nil {
			first = fmt.Errorf("%s: %w", src.ID, err)
		}
	}
	return first
}

// runSource runs one source and records the outcome.
func (s *Syncer) runSource(ctx context.Context, src Source) error {
	s.mu.Lock()
	if s.running[src.ID] {
		s.mu.Unlock()
		return nil
	}
	s.running[src.ID] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.running, src.ID)
		s.mu.Unlock()
	}()

	st := s.state.Get(src.ID)
	start := s.opt.Now()
	st.LastAttempt = start
	var (
		stats RunStats
		err   error
	)
	switch src.Kind {
	case KindKEV:
		stats, err = s.env.runKEV(ctx, src, &st, s.state)
	case KindCiscoListing:
		stats, err = s.env.runListing(ctx, src, &st)
	case KindCSAF:
		stats, err = s.env.runCSAFDir(ctx, src, &st)
	case KindRSSCSAF:
		stats, err = s.env.runRSSCSAF(ctx, src, &st)
	case KindCVE5:
		stats, err = s.env.runCVE5(ctx, src, &st)
	default:
		err = fmt.Errorf("advsync: kind %q is not synced", src.Kind)
	}
	st.LastRun = stats
	st.Backlog = stats.Deferred
	now := s.opt.Now()
	if err != nil {
		st.ConsecutiveFailures++
		st.ErrorClass = ClassOf(err)
		st.LastError = err.Error()
		st.NextDue = now.Add(failureBackoff(st.ConsecutiveFailures, src.Cadence))
		s.opt.Metrics.Run(src.ID, "failure", st.ErrorClass)
		s.opt.Logf("advisory source sync failed", map[string]any{
			"source": src.ID, "class": st.ErrorClass, "error": st.LastError,
			"consecutive_failures": st.ConsecutiveFailures, "written": stats.Written,
		})
	} else {
		st.ConsecutiveFailures, st.ErrorClass, st.LastError = 0, "", ""
		st.LastSuccess = now
		st.NextDue = now.Add(s.nextAfterSuccess(src, st))
		s.opt.Metrics.Run(src.ID, "success", "")
		s.opt.Metrics.Success(src.ID, now)
	}
	s.opt.Metrics.Written(src.ID, stats.Written)
	if src.Corpus != "" {
		if n, cerr := s.env.store.Count(ctx, src.Corpus); cerr == nil {
			s.opt.Metrics.Docs(src.ID, n)
		}
	}
	if perr := s.state.Put(src.ID, st); perr != nil {
		s.opt.Logf("advisory sync state could not be saved; the next run repeats work", map[string]any{"source": src.ID, "error": perr.Error()})
		if err == nil {
			err = perr
		}
	}
	if stats.Written > 0 {
		s.mu.Lock()
		cbs := append([]func(){}, s.onSync...)
		s.mu.Unlock()
		for _, cb := range cbs {
			cb()
		}
	}
	return err
}

// nextAfterSuccess: a backlog continues soon (recent work in a minute, the
// lazy older backfill every 15 minutes); otherwise the cadence, with up to 5%
// jitter so installs do not hit a vendor in lockstep.
func (s *Syncer) nextAfterSuccess(src Source, st SourceState) time.Duration {
	if st.Backlog > 0 {
		if src.Kind == KindCSAF && st.LastRun.DeferredRecent == 0 {
			return oldContinuation
		}
		return recentContinuation
	}
	j := time.Duration(rand.Int64N(int64(src.Cadence/20) + 1)) // #nosec G404 -- schedule jitter, not a secret
	return src.Cadence + j
}

// failureBackoff: 5 min · 2^(n-1), capped at the cadence, full jitter.
func failureBackoff(n int, cadence time.Duration) time.Duration {
	d := failureBase << min(n-1, 10)
	if d > cadence || d <= 0 {
		d = cadence
	}
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1)) // #nosec G404 -- schedule jitter, not a secret
}

// ── status ───────────────────────────────────────────────────────────────────

// Source states on the status page.
const (
	StatusNeverSynced = "never_synced"
	StatusOK          = "ok"
	StatusUnreachable = "unreachable"
	StatusError       = "error"
	StatusSyncing     = "syncing"
	StatusDisabled    = "disabled"
)

// SourceStatus is one row of the platform-admin "Advisory sources" page.
type SourceStatus struct {
	ID          string     `json:"id"`
	Vendors     []string   `json:"vendors"`
	Kind        string     `json:"kind"`
	Role        string     `json:"role"`
	URL         string     `json:"url"`
	Corpus      string     `json:"corpus,omitempty"`
	State       string     `json:"state"`
	LastAttempt *time.Time `json:"last_attempt"`
	LastSuccess *time.Time `json:"last_success"`
	NextDue     *time.Time `json:"next_due"`
	LastError   string     `json:"last_error,omitempty"`
	ErrorClass  string     `json:"error_class,omitempty"`
	// Hint is the shared Outbound network sentence when LastError is an
	// egress failure the administrator fixes there (an untrusted TLS
	// inspection certificate, a proxy refusal); HintDoc links its docs page.
	Hint    string `json:"hint,omitempty"`
	HintDoc string `json:"hint_doc,omitempty"`
	Docs    int    `json:"docs"`
	// FreshnessSeconds is the age of the last success (-1 = never).
	FreshnessSeconds int64    `json:"freshness_seconds"`
	Backlog          int      `json:"backlog"`
	LastRun          RunStats `json:"last_run"`
	Cadence          string   `json:"cadence"`
	Coverage         string   `json:"coverage,omitempty"`
	Gap              string   `json:"gap,omitempty"`
}

// Status reports every source.
func (s *Syncer) Status(ctx context.Context) []SourceStatus {
	now := s.opt.Now()
	on := s.enabled()
	out := make([]SourceStatus, 0, len(s.sources))
	for _, src := range s.sources {
		st := s.state.Get(src.ID)
		row := SourceStatus{ID: src.ID, Vendors: src.Vendors, Kind: src.Kind, Role: src.Role, URL: redactURL(src.URL),
			Corpus: src.Corpus, LastError: st.LastError, ErrorClass: st.ErrorClass, Backlog: st.Backlog,
			LastRun: st.LastRun, Cadence: src.Cadence.String(), Gap: st.Gap, FreshnessSeconds: -1,
			LastAttempt: tptr(st.LastAttempt), LastSuccess: tptr(st.LastSuccess), NextDue: tptr(st.NextDue)}
		if !st.LastSuccess.IsZero() {
			row.FreshnessSeconds = int64(now.Sub(st.LastSuccess).Seconds())
		}
		if h := egress.ExplainText(st.LastError); h != "" {
			row.Hint, row.HintDoc = h, egress.DocPath
		}
		switch src.Kind {
		case KindKEV:
			if c := s.env.kevCatalog(); c != nil {
				row.Docs = len(c.Entries)
			}
		case KindCiscoListing:
			row.Docs = len(s.env.listingFor(src.Enriches))
		default:
			if n, err := s.env.store.Count(ctx, src.Corpus); err == nil {
				row.Docs = n
			}
		}
		switch src.Kind {
		case KindCVE5:
			row.Coverage = "recent changes only: records published or updated since the first sync"
		case KindCSAF:
			if st.Backlog > 0 {
				row.Coverage = fmt.Sprintf("backfilling: %d documents still to fetch", st.Backlog)
			}
		}
		s.mu.Lock()
		running := s.running[src.ID]
		s.mu.Unlock()
		switch {
		case running:
			row.State = StatusSyncing
		case !on:
			row.State = StatusDisabled
		case st.ErrorClass == ClassUnreachable || st.ErrorClass == ClassRefused:
			row.State = StatusUnreachable
		case st.ErrorClass != "":
			row.State = StatusError
		case st.LastSuccess.IsZero():
			row.State = StatusNeverSynced
		default:
			row.State = StatusOK
		}
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func tptr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// corpusSourceIDs is every corpus source id (KEV re-join walks them all).
func corpusSourceIDs() []string { return advisory.CorpusSources() }
