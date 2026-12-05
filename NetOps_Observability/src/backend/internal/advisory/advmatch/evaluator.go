// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"netops/backend/internal/advisory"
)

// evaluator.go — keeps the register in step with the corpus and the
// inventory.
//
// TRIGGERS. A pass runs every PassInterval and on Kick (the sync calls it
// after any run that wrote to the corpus). A pass is cheap when nothing
// changed: it compares each assessor's Stamp and each device's
// (vendor, product, version) fingerprint with what the last successful pass
// saw, and evaluates only the devices whose fingerprint — or whose
// assessors' data — changed. After a restart every device is evaluated once,
// against the stored rows, and only differences are written.
//
// WRITES. Only on change: a row is upserted when its facts differ from the
// stored row (state, version, severity, CVEs, …); rows of a re-evaluated
// device that did not change get one batched last_evaluated stamp per tenant.
//
// THE STATE MACHINE (per device, per assessor, over that assessor's rows):
//
//	assessor error ...................... nothing changes
//	unassessed (no version, no coverage)  affected_* → unassessed (never cleared)
//	not affected ........................ affected_* / unassessed → not_affected
//	affected ............................ each candidate → its exposure verdict:
//	                                      exposed → affected_exposed,
//	                                      not configured → affected_feature_not_configured,
//	                                      no predicate / nothing to read →
//	                                      affected_exposure_not_checked,
//	                                      check failed now → previous exposed /
//	                                      not-configured verdict kept, marked stale;
//	                                      a stored affected/unassessed row the
//	                                      device no longer matches → not_affected
//	any verdict carrying Applicable ..... a stored row whose advisory does not
//	                                      name the device's vendor + platform
//	                                      at all is REMOVED (it never applied:
//	                                      a re-identified product, or a row an
//	                                      earlier looser match wrote)
//
// New not_affected rows are never CREATED, and an unassessed row is created
// only for an advisory that names the device's product WITHOUT versions (the
// version could not be checked — shown, never counted as affected). A row
// keeps first_seen across every transition.

// PassInterval is the evaluator's poll period.
const PassInterval = 2 * time.Minute

// Deps are the evaluator's collaborators. Store, Assessors and Devices are
// required.
type Deps struct {
	Store     Store
	Assessors []Assessor
	// Devices returns EVERY inventory device of every tenant: the evaluator is
	// a platform worker, and each row is written under its device's own
	// tenant (never a caller's).
	Devices func() []Device
	// Exposure answers the feature-presence question for version-matched
	// candidates (internal/advisory/exposure). Optional: nil keeps every
	// affected row affected_exposure_not_checked.
	Exposure ExposureChecker
	Now      func() time.Time
	Logf     func(msg string, fields map[string]any)
	// Observer is told each tenant's committed changes (optional; observer.go).
	Observer Observer
}

// Evaluator maintains the register.
type Evaluator struct {
	deps Deps
	kick chan struct{}

	mu   sync.Mutex
	seen map[Key]string // device key (TenantID, DeviceID) → fingerprint+stamps last evaluated
	// verdicts is each device's latest answer per assessor (memory only; the
	// first pass after a restart refills it). The page reads it to say WHY a
	// device has no rows (version unknown, platform not covered, …).
	verdicts map[Key]map[string]DeviceVerdict
	// failures aggregates assessor errors within one pass (logged once per
	// assessor per pass, not once per device).
	failures map[string]failureNote
	last     PassResult
	metrics  evalMetrics
}

// PassResult summarizes one pass.
type PassResult struct {
	At        time.Time `json:"at"`
	Devices   int       `json:"devices"`
	Evaluated int       `json:"evaluated"`
	Written   int       `json:"written"`
	Removed   int       `json:"removed"`
	Touched   int       `json:"touched"`
	Errors    int       `json:"errors"`
}

// NewEvaluator builds an evaluator.
func NewEvaluator(deps Deps) (*Evaluator, error) {
	if deps.Store == nil || len(deps.Assessors) == 0 || deps.Devices == nil {
		return nil, errors.New("advmatch: store, assessors and devices are required")
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Logf == nil {
		deps.Logf = func(string, map[string]any) {}
	}
	return &Evaluator{deps: deps, kick: make(chan struct{}, 1), seen: map[Key]string{},
		verdicts: map[Key]map[string]DeviceVerdict{}}, nil
}

// Kick requests a pass now (non-blocking).
func (e *Evaluator) Kick() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// Run drives passes until ctx ends.
func (e *Evaluator) Run(ctx context.Context) {
	t := time.NewTicker(PassInterval)
	defer t.Stop()
	for {
		if _, err := e.Pass(ctx); err != nil && ctx.Err() == nil {
			e.deps.Logf("advisory match pass failed", map[string]any{"error": err.Error()})
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.kick:
		}
	}
}

// DeviceVerdict is one assessor's latest answer for one device.
type DeviceVerdict struct {
	Assessor  string    `json:"assessor"`
	State     string    `json:"state"` // affected | not_affected | unassessed | error
	Reason    string    `json:"reason,omitempty"`
	Evaluated time.Time `json:"evaluated"`
	Version   string    `json:"version,omitempty"`
}

// Verdicts returns a device's latest per-assessor answers (nil when the
// device has not been evaluated since start). The caller has already
// established that the device is visible to it.
func (e *Evaluator) Verdicts(tenant, deviceID string) []DeviceVerdict {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.verdicts[Key{TenantID: NormTenant(tenant), DeviceID: deviceID}]
	if len(m) == 0 {
		return nil
	}
	out := make([]DeviceVerdict, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Assessor < out[j].Assessor })
	return out
}

type failureNote struct {
	count int
	last  string
}

func (e *Evaluator) noteFailure(assessor string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failures == nil {
		e.failures = map[string]failureNote{}
	}
	n := e.failures[assessor]
	n.count++
	n.last = err.Error()
	e.failures[assessor] = n
}

func (e *Evaluator) flushFailures() {
	e.mu.Lock()
	f := e.failures
	e.failures = nil
	e.mu.Unlock()
	for name, n := range f {
		e.deps.Logf("advisory assessment failed; the affected devices' rows are left as they were",
			map[string]any{"assessor": name, "devices": n.count, "error": n.last})
	}
}

func (e *Evaluator) recordVerdict(d Device, v DeviceVerdict) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k := Key{TenantID: NormTenant(d.TenantID), DeviceID: d.ID}
	if e.verdicts[k] == nil {
		e.verdicts[k] = map[string]DeviceVerdict{}
	}
	e.verdicts[k][v.Assessor] = v
}

// Last returns the most recent pass summary.
func (e *Evaluator) Last() PassResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.last
}

// Pass runs one evaluation pass.
func (e *Evaluator) Pass(ctx context.Context) (PassResult, error) {
	now := e.deps.Now().UTC()
	res := PassResult{At: now}
	stamps := make([]string, len(e.deps.Assessors))
	for i, a := range e.deps.Assessors {
		st, err := a.Stamp(ctx)
		if err != nil {
			// An unreadable assessor still lets the others run; its devices are
			// re-evaluated once it reads again (its stamp is part of the key).
			stamps[i] = "error"
			res.Errors++
			continue
		}
		stamps[i] = st
	}
	devs := e.deps.Devices()
	res.Devices = len(devs)
	byTenant := map[string][]Device{}
	for _, d := range devs {
		if d.ID == "" {
			continue
		}
		d.TenantID = NormTenant(d.TenantID)
		byTenant[d.TenantID] = append(byTenant[d.TenantID], d)
	}
	tenants := make([]string, 0, len(byTenant))
	for t := range byTenant {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)
	var firstErr error
	for _, t := range tenants {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		n, w, rm, tc, err := e.passTenant(ctx, t, byTenant[t], stamps, now)
		res.Evaluated += n
		res.Written += w
		res.Removed += rm
		res.Touched += tc
		if err != nil {
			res.Errors++
			if firstErr == nil {
				firstErr = fmt.Errorf("tenant %q: %w", t, err)
			}
		}
	}
	e.flushFailures()
	e.mu.Lock()
	e.last = res
	e.metrics.pass(res)
	e.mu.Unlock()
	return res, firstErr
}

func (e *Evaluator) passTenant(ctx context.Context, tenant string, devs []Device, stamps []string, now time.Time) (int, int, int, int, error) {
	type job struct {
		d  Device
		fp string
	}
	var jobs []job
	expStamp := ""
	if e.deps.Exposure != nil {
		expStamp = e.deps.Exposure.Stamp()
	}
	e.mu.Lock()
	for _, d := range devs {
		fp := d.fingerprint()
		for _, s := range stamps {
			fp += "\x00" + s
		}
		if e.deps.Exposure != nil {
			fp += "\x00" + expStamp + "\x00" + e.deps.Exposure.DeviceStamp(d)
		}
		if e.seen[Key{TenantID: tenant, DeviceID: d.ID}] != fp {
			jobs = append(jobs, job{d: d, fp: fp})
		}
	}
	e.mu.Unlock()
	if len(jobs) == 0 {
		return 0, 0, 0, 0, nil
	}
	stored, err := e.deps.Store.TenantRows(ctx, tenant)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	byDevice := map[string][]Match{}
	for _, m := range stored {
		byDevice[m.DeviceID] = append(byDevice[m.DeviceID], m)
	}
	var (
		writes  []Match
		removes []Key
		touches []Key
		done    []job
	)
	for _, j := range jobs {
		w, rm, tc, ok := e.evaluateDevice(ctx, j.d, byDevice[j.d.ID], now)
		writes = append(writes, w...)
		removes = append(removes, rm...)
		touches = append(touches, tc...)
		if ok {
			done = append(done, j)
		}
	}
	if err := e.deps.Store.Apply(ctx, tenant, writes); err != nil {
		return len(jobs), 0, 0, 0, err
	}
	// Removal after the upserts: the two sets are disjoint (a removed row is
	// never also written), and a failed removal leaves the devices unmarked so
	// the next pass retries it.
	if err := e.deps.Store.Remove(ctx, tenant, removes); err != nil {
		return len(jobs), len(writes), 0, 0, err
	}
	if e.deps.Observer != nil {
		if ch := changesFor(byDevice, writes, removes); len(ch) > 0 {
			e.deps.Observer(ctx, tenant, ch)
		}
	}
	if err := e.deps.Store.Touch(ctx, tenant, touches, now); err != nil {
		// The verdicts are written; only the confirmation stamp is late.
		e.deps.Logf("advisory match last_evaluated stamp failed", map[string]any{"error": err.Error()})
	}
	e.mu.Lock()
	for _, j := range done {
		e.seen[Key{TenantID: tenant, DeviceID: j.d.ID}] = j.fp
	}
	e.mu.Unlock()
	return len(jobs), len(writes), len(removes), len(touches), nil
}

// evaluateDevice reconciles one device against every assessor. ok is false
// when an assessor failed for a reason other than "not provisioned" (the
// device is then retried on the next pass).
func (e *Evaluator) evaluateDevice(ctx context.Context, d Device, stored []Match, now time.Time) ([]Match, []Key, []Key, bool) {
	var (
		writes  []Match
		removes []Key
		touches []Key
		ok      = true
	)
	for _, a := range e.deps.Assessors {
		var mine []Match
		for _, m := range stored {
			if a.Owns(m.Source) {
				mine = append(mine, m)
			}
		}
		v, err := a.Assess(ctx, d)
		if err != nil {
			if errors.Is(err, advisory.ErrNotProvisioned) {
				e.recordVerdict(d, DeviceVerdict{Assessor: a.Name(), State: VerdictUnassessed,
					Reason: "this advisory source is not provisioned", Evaluated: now, Version: d.Version})
			} else {
				e.recordVerdict(d, DeviceVerdict{Assessor: a.Name(), State: "error",
					Reason: "the advisory data could not be read", Evaluated: now, Version: d.Version})
				ok = false
				e.noteFailure(a.Name(), err)
			}
			continue
		}
		e.recordVerdict(d, DeviceVerdict{Assessor: a.Name(), State: v.State, Reason: v.Reason, Evaluated: now, Version: d.Version})
		if !e.attachExposure(ctx, d, &v) {
			ok = false
		}
		w, rm, t := Reconcile(d, v, mine, now)
		writes = append(writes, w...)
		removes = append(removes, rm...)
		touches = append(touches, t...)
	}
	return writes, removes, touches, ok
}

// attachExposure asks the checker about the version-verified candidates of an
// affected verdict and attaches each answer. It returns false when any check
// was deferred or failed transiently (the device is then retried next pass).
func (e *Evaluator) attachExposure(ctx context.Context, d Device, v *Verdict) bool {
	if e.deps.Exposure == nil || v.State != VerdictAffected || len(v.Candidates) == 0 {
		return true
	}
	ask := make([]Candidate, 0, len(v.Candidates))
	for _, c := range v.Candidates {
		if !c.VersionUnverified {
			ask = append(ask, c)
		}
	}
	if len(ask) == 0 {
		return true
	}
	res := e.deps.Exposure.Check(ctx, d, ask)
	ok := true
	for i := range v.Candidates {
		c := &v.Candidates[i]
		if c.VersionUnverified {
			continue
		}
		r, found := res[c.Source+"\x00"+c.AdvisoryID]
		if !found {
			r = ExposureResult{Outcome: ExposureNotAssessed, Reason: ReasonNoPredicate}
		}
		if r.Outcome == ExposureDeferred || r.Outcome == ExposureTransient {
			ok = false
		}
		rr := r
		c.Exposure = &rr
	}
	return ok
}

// exposureState maps a candidate's exposure answer (and the stored row) to the
// row's state, reason, exposure and stale flag. The rules are the package's
// honesty rules: nothing to read is "not checked", never "not configured"; a
// check that could not run now keeps the previous verdict, marked stale.
func exposureState(c Candidate, prev Match, exists bool, now time.Time) (string, string, Exposure, bool) {
	if c.Exposure == nil {
		return StateAffectedExposureNotChecked, "", Exposure{}, false
	}
	r := *c.Exposure
	exp := r.Exposure
	keepChecked := func() *time.Time {
		// A verdict reached again with the same evidence keeps its first
		// CheckedAt (the comparison ignores it; this keeps the stored value).
		if exists && prev.Exposure.CheckedAt != nil && sameExposure(normalizeExposure(prev.Exposure), normalizeExposure(exp)) {
			t := *prev.Exposure.CheckedAt
			return &t
		}
		t := now
		return &t
	}
	switch r.Outcome {
	case ExposureExposed:
		reason := r.Reason
		if reason == "" {
			reason = ReasonExposedDefault
		}
		exp.CheckedAt = keepChecked()
		return StateAffectedExposed, reason, exp, false
	case ExposureNotConfigured:
		reason := r.Reason
		if reason == "" {
			reason = ReasonNotConfigDefault
		}
		exp.CheckedAt = keepChecked()
		return StateAffectedFeatureNotConfigured, reason, exp, false
	case ExposureTransient, ExposureDeferred:
		if exists && (prev.State == StateAffectedExposed || prev.State == StateAffectedFeatureNotConfigured) {
			// Never downgrade on a failure: the previous verdict stands. A
			// failed re-check marks it stale; a merely deferred one changes
			// nothing.
			stale := prev.ExposureStale || r.Outcome == ExposureTransient
			return prev.State, prev.Reason, prev.Exposure, stale
		}
		if exists && prev.State == StateAffectedExposureNotChecked && r.Outcome == ExposureDeferred {
			return prev.State, prev.Reason, prev.Exposure, prev.ExposureStale
		}
		reason := r.Reason
		if reason == "" {
			reason = ReasonCheckPending
		}
		return StateAffectedExposureNotChecked, reason, Exposure{PredicateID: exp.PredicateID,
			PredicateVersion: exp.PredicateVersion, Confidence: exp.Confidence}, false
	default: // ExposureNotAssessed and anything unknown
		reason := r.Reason
		if reason == "" {
			reason = ReasonNoPredicate
		}
		exp.Evidence = nil
		exp.CheckedAt = nil
		return StateAffectedExposureNotChecked, reason, exp, false
	}
}

// Reconcile is the pure state machine: given a verdict and the device's
// stored rows of the same assessor, it returns the rows to write (only
// changed ones), the keys of rows to remove (advisories that do not name the
// device's vendor + platform at all, when the verdict says so) and the keys of
// unchanged rows to stamp.
func Reconcile(d Device, v Verdict, stored []Match, now time.Time) ([]Match, []Key, []Key) {
	var writes []Match
	var removes []Key
	var touches []Key
	tenant := NormTenant(d.TenantID)
	if v.Applicable != nil {
		kept := stored[:0:0]
		for _, m := range stored {
			if v.Applicable[m.Source+"\x00"+m.AdvisoryID] {
				kept = append(kept, m)
				continue
			}
			removes = append(removes, m.Key())
		}
		stored = kept
	}
	byKey := map[string]Match{}
	for _, m := range stored {
		byKey[m.Source+"\x00"+m.AdvisoryID] = m
	}
	emit := func(prev Match, exists bool, next Match) {
		next = normalize(next)
		if exists && sameContent(normalize(prev), next) {
			touches = append(touches, prev.Key())
			return
		}
		if exists {
			next.FirstSeen = prev.FirstSeen
		} else {
			next.FirstSeen = now
		}
		next.LastEvaluated, next.UpdatedAt = now, now
		writes = append(writes, next)
	}
	switch v.State {
	case VerdictUnassessed:
		for _, m := range stored {
			next := m
			if Affected(m.State) {
				next.State, next.Reason = StateUnassessed, v.Reason
				next.Exposure, next.ExposureStale = Exposure{}, false
			}
			emit(m, true, next)
		}
	case VerdictNotAffected:
		for _, m := range stored {
			next := m
			if m.State != StateNotAffected {
				next.State, next.Reason = StateNotAffected, "the device's version is no longer affected"
			}
			next.Exposure, next.ExposureStale = Exposure{}, false
			next.MatchedVersion = d.Version
			emit(m, true, next)
		}
	case VerdictAffected:
		matched := map[string]bool{}
		for _, c := range v.Candidates {
			// The owner's critical rule is applied here too, whatever the
			// assessor did: vendor rating Critical, CVSS ≥ 9.0 or CISA KEV.
			finishSeverity(&c)
			k := c.Source + "\x00" + c.AdvisoryID
			matched[k] = true
			prev, exists := byKey[k]
			state, reason := StateUnassessed, ReasonVersionNotListed
			var exp Exposure
			stale := false
			if !c.VersionUnverified {
				state, reason, exp, stale = exposureState(c, prev, exists, now)
			}
			next := Match{TenantID: tenant, DeviceID: d.ID, Source: c.Source, AdvisoryID: c.AdvisoryID,
				CVEs: c.CVEs, State: state, Reason: reason, MatchedVersion: c.MatchedVersion,
				Platform: c.Platform, Severity: c.Severity, CVSS: c.CVSS, KEV: c.KEV, Critical: c.Critical,
				Title: c.Title, URL: c.URL, Exposure: exp, ExposureStale: stale}
			emit(prev, exists, next)
		}
		for _, m := range stored {
			if matched[m.Source+"\x00"+m.AdvisoryID] {
				continue
			}
			next := m
			if m.State != StateNotAffected {
				next.State, next.Reason = StateNotAffected, "the device's version is no longer affected"
			}
			next.Exposure, next.ExposureStale = Exposure{}, false
			next.MatchedVersion = d.Version
			emit(m, true, next)
		}
	}
	return writes, removes, touches
}

// ── metrics ──────────────────────────────────────────────────────────────────

type evalMetrics struct {
	passes    int64
	evaluated int64
	written   int64
	removed   int64
	errors    int64
	lastPass  float64
}

func (m *evalMetrics) pass(r PassResult) {
	m.passes++
	m.evaluated += int64(r.Evaluated)
	m.written += int64(r.Written)
	m.removed += int64(r.Removed)
	m.errors += int64(r.Errors)
	m.lastPass = float64(r.At.Unix())
}

// WriteMetrics renders netops_advisory_match_* (no tenant label: a per-tenant
// breakdown on /metrics would disclose the tenant roster, §3a).
func (e *Evaluator) WriteMetrics(w io.Writer) {
	e.mu.Lock()
	m := e.metrics
	e.mu.Unlock()
	fmt.Fprint(w, "# HELP netops_advisory_match_passes_total Advisory match evaluation passes.\n# TYPE netops_advisory_match_passes_total counter\n")
	fmt.Fprintf(w, "netops_advisory_match_passes_total %d\n", m.passes)
	fmt.Fprint(w, "# HELP netops_advisory_match_devices_evaluated_total Devices re-evaluated because the corpus or their version changed.\n# TYPE netops_advisory_match_devices_evaluated_total counter\n")
	fmt.Fprintf(w, "netops_advisory_match_devices_evaluated_total %d\n", m.evaluated)
	fmt.Fprint(w, "# HELP netops_advisory_match_rows_written_total Advisory match rows written (only on change).\n# TYPE netops_advisory_match_rows_written_total counter\n")
	fmt.Fprintf(w, "netops_advisory_match_rows_written_total %d\n", m.written)
	fmt.Fprint(w, "# HELP netops_advisory_match_rows_removed_total Advisory match rows removed because the advisory does not name the device's vendor and platform.\n# TYPE netops_advisory_match_rows_removed_total counter\n")
	fmt.Fprintf(w, "netops_advisory_match_rows_removed_total %d\n", m.removed)
	fmt.Fprint(w, "# HELP netops_advisory_match_errors_total Advisory match pass errors (a tenant or assessor that could not be evaluated).\n# TYPE netops_advisory_match_errors_total counter\n")
	fmt.Fprintf(w, "netops_advisory_match_errors_total %d\n", m.errors)
	fmt.Fprint(w, "# HELP netops_advisory_match_last_pass_timestamp_seconds Unix time of the last advisory match pass.\n# TYPE netops_advisory_match_last_pass_timestamp_seconds gauge\n")
	fmt.Fprintf(w, "netops_advisory_match_last_pass_timestamp_seconds %g\n", m.lastPass)
}
