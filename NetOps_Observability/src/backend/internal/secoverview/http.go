// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secoverview

// http.go — GET /api/security/overview.
//
// §3a: the overview has no tenant logic of its own to get wrong. It reads each
// source through Fetcher under the caller's own request, so every count is
// scoped by that source's own gate (principalTenant + the source's storage
// scope); a non-cross caller can never receive another tenant's row, and a
// platform owner's "All tenants" view is whatever each source already serves
// that view. The one thing it adds is the USERNAME GATE on notification
// acknowledgements (owner 2026-12-03): a caller who may not see usernames
// reads "a user", and the episode text is redacted the same way.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Viewer is the authorised caller as the overview needs it.
type Viewer struct {
	// CanSeeUsernames: an administrator or the security/compliance role.
	CanSeeUsernames bool
}

// Deps are the API's seams. Every field is required unless noted.
type Deps struct {
	Fetch Fetcher
	// Authz gates the route (it writes the refusal itself).
	Authz func(w http.ResponseWriter, r *http.Request) (Viewer, bool)
	// ActorName resolves an acknowledger's principal id to the name an
	// allowed viewer reads, or "" when that person is outside the caller's
	// scope or no longer exists (optional; nil reads "a user"). A raw
	// principal id is never shown.
	ActorName func(r *http.Request, id string) string
	// Redact masks the accounts in a free-text line for a viewer behind the
	// username gate.
	Redact     func(string) string
	WriteJSON  func(w http.ResponseWriter, status int, v any)
	WriteError func(w http.ResponseWriter, status int, err error)
	LogError   func(msg string, fields map[string]any)
	Now        func() time.Time // optional; time.Now
}

// API serves the route.
type API struct {
	d       Deps
	metrics *Metrics
}

// NewAPI validates the deps.
func NewAPI(d Deps) (*API, error) {
	if d.Fetch == nil || d.Authz == nil || d.Redact == nil || d.WriteJSON == nil || d.WriteError == nil || d.LogError == nil {
		return nil, errors.New("secoverview: Fetch, Authz, Redact, WriteJSON, WriteError and LogError are required")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	return &API{d: d, metrics: &Metrics{}}, nil
}

// Metrics exposes the API's counters.
func (a *API) Metrics() *Metrics {
	if a == nil {
		return nil
	}
	return a.metrics
}

// detailConcurrency bounds the parallel remediation reads.
const detailConcurrency = 4

// ServeHTTP implements GET /api/security/overview.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		a.d.WriteError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	v, ok := a.d.Authz(w, r)
	if !ok {
		return
	}
	// as_tenant is applied upstream by the auth middleware (it can only
	// narrow the platform owner's view); anything else is a typo, refused.
	for k := range r.URL.Query() {
		if k != "as_tenant" {
			a.d.WriteError(w, http.StatusBadRequest, errors.New("unknown query parameter: "+k))
			return
		}
	}
	a.metrics.requests.Add(1)
	in := a.read(r)
	ov, refs := Build(in, a.d.Now())
	ApplyRemediations(&ov.Fixes, a.details(r, refs))
	ov.Notifications.Items = a.notificationRows(r, in.Episodes, v)
	if !ov.Notifications.OK() {
		ov.Notifications.Items = []NotificationRow{}
	}
	a.d.WriteJSON(w, http.StatusOK, ov)
}

// get reads one source, logging and counting a failure (not a refusal or a
// feature that is off — those are states the page names, not faults).
func (a *API) get(r *http.Request, source, path string, out any) string {
	status, err := a.d.Fetch.Get(r, path, out)
	st := stateOf(status, err)
	if st == SourceUnavailable {
		a.metrics.failure(source)
		f := map[string]any{"source": source, "status": status}
		if err != nil {
			f["error"] = err.Error()
		}
		a.d.LogError("security overview source unreadable", f)
	}
	return st
}

// read fetches every source concurrently (each bounded by the fetcher).
func (a *API) read(r *http.Request) Inputs {
	var in Inputs
	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}
	run(func() {
		var src AdvSource
		in.AdvState = a.get(r, "advisories", fmt.Sprintf("%s?view=device&limit=%d", PathAdvisories, AdvisoryDeviceLimit), &src)
		if in.AdvState == SourceOK {
			in.Adv = &src
		}
	})
	run(func() {
		cursor := ""
		for i := 0; i < DriftMaxPages; i++ {
			var p DriftPage
			path := fmt.Sprintf("%s?limit=%d", PathDrift, DriftPageLimit)
			if cursor != "" {
				path += "&cursor=" + url.QueryEscape(cursor)
			}
			st := a.get(r, "drift", path, &p)
			if st != SourceOK {
				in.Drift, in.DriftState = nil, st
				return
			}
			in.Drift = append(in.Drift, p)
			in.DriftState = SourceOK
			if p.NextCursor == nil || *p.NextCursor == "" {
				return
			}
			cursor = *p.NextCursor
		}
	})
	run(func() {
		var l LoginView
		in.LoginState = a.get(r, "backup_login", PathBackupLogin, &l)
		if in.LoginState == SourceOK {
			in.Login = &l
		}
	})
	run(func() {
		cursor := ""
		for i := 0; i < FindingsMaxPages; i++ {
			var p FindingsPage
			path := fmt.Sprintf("%s?current=true&evidence_class=posture&status=fail&limit=%d", PathFindings, FindingsPageLimit)
			if cursor != "" {
				path += "&cursor=" + url.QueryEscape(cursor)
			}
			st := a.get(r, "hardening", path, &p)
			if st != SourceOK {
				in.Failing, in.FailingState = nil, st
				return
			}
			in.Failing = append(in.Failing, p.Items...)
			in.FailingState = SourceOK
			if p.NextCursor == nil || *p.NextCursor == "" {
				return
			}
			cursor = *p.NextCursor
			in.FailingPartial = i == FindingsMaxPages-1
		}
	})
	run(func() {
		var p FindingsPage
		path := fmt.Sprintf("%s?current=true&evidence_class=posture&status=unknown,not_applicable,error&limit=%d", PathFindings, FindingsPageLimit)
		in.NonVerdictsState = a.get(r, "hardening_coverage", path, &p)
		if in.NonVerdictsState == SourceOK {
			in.NonVerdicts = p.Items
		}
	})
	run(func() {
		var p PostureView
		in.PostureState = a.get(r, "posture", PathPosture, &p)
		if in.PostureState == SourceOK {
			in.Posture = &p
		}
	})
	run(func() {
		var l EpisodeList
		in.EpisodesState = a.get(r, "notifications", fmt.Sprintf("%s?limit=%d", PathEpisodes, EpisodeLimit), &l)
		if in.EpisodesState == SourceOK {
			in.Episodes = l.Episodes
		}
	})
	wg.Wait()
	return in
}

// details reads the vendor remediation of each advisory in the fix list. A
// failed read leaves that row's fix as "see the vendor advisory".
func (a *API) details(r *http.Request, refs []AdvisoryRef) map[AdvisoryRef]AdvDetail {
	out := map[AdvisoryRef]AdvDetail{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, detailConcurrency)
	for _, ref := range refs {
		wg.Add(1)
		go func(ref AdvisoryRef) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-r.Context().Done():
				return
			}
			defer func() { <-sem }()
			var d AdvDetail
			q := url.Values{"source": {ref.Source}, "id": {ref.ID}}
			if a.get(r, "advisory_detail", PathAdvisoryDetail+"?"+q.Encode(), &d) == SourceOK {
				mu.Lock()
				out[ref] = d
				mu.Unlock()
			}
		}(ref)
	}
	wg.Wait()
	return out
}

var knownDelivered = map[string]bool{
	DeliveredSent: true, DeliveredDigest: true, DeliveredDigested: true, DeliveredShown: true,
	DeliveredHeld: true, DeliveredPending: true, DeliveredFlapping: true, DeliveredDropped: true,
}

// notificationRows renders the newest episodes for this viewer.
func (a *API) notificationRows(r *http.Request, eps []Episode, v Viewer) []NotificationRow {
	sorted := append([]Episode(nil), eps...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if !sorted[i].OpenedAt.Equal(sorted[j].OpenedAt) {
			return sorted[i].OpenedAt.After(sorted[j].OpenedAt)
		}
		return sorted[i].ID < sorted[j].ID
	})
	if len(sorted) > MaxNotifications {
		sorted = sorted[:MaxNotifications]
	}
	out := make([]NotificationRow, 0, len(sorted))
	for _, e := range sorted {
		what := firstNonEmpty(e.Summary, humanize(e.Type))
		if !v.CanSeeUsernames {
			what = a.d.Redact(what)
		}
		row := NotificationRow{ID: e.ID, When: e.OpenedAt.UTC(), What: clip(what, 200), Device: clip(e.DeviceName, 120),
			Severity: e.Severity, State: e.State}
		if knownDelivered[e.Notified] {
			row.Delivered = e.Notified
		}
		if !e.AckedAt.IsZero() {
			at := e.AckedAt.UTC()
			row.AckedAt = &at
			row.AckedBy = a.actor(r, e.AckedBy, v)
		}
		out = append(out, row)
	}
	return out
}

// actor is the acknowledger as this viewer may read it.
func (a *API) actor(r *http.Request, id string, v Viewer) string {
	if !v.CanSeeUsernames || a.d.ActorName == nil || strings.TrimSpace(id) == "" {
		return MaskedActor
	}
	if n := strings.TrimSpace(a.d.ActorName(r, id)); n != "" {
		return clip(n, 128)
	}
	return MaskedActor
}

// humanize turns a type id ("cert_expiring_7d") into words.
func humanize(id string) string {
	s := strings.TrimSpace(strings.ReplaceAll(id, "_", " "))
	if s == "" {
		return "Security notification"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ── metrics ──────────────────────────────────────────────────────────────────

// Metrics are the overview's counters.
type Metrics struct {
	requests atomic.Int64
	mu       sync.Mutex
	failures map[string]int64
}

// sourceNames is the closed label set (a bounded series count).
var sourceNames = []string{"advisories", "advisory_detail", "drift", "backup_login", "hardening", "hardening_coverage", "posture", "notifications"}

func (m *Metrics) failure(source string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failures == nil {
		m.failures = map[string]int64{}
	}
	m.failures[source]++
}

// Write renders the counters in the exposition format.
func (m *Metrics) Write(w io.Writer) {
	if m == nil {
		return
	}
	fmt.Fprint(w, "# HELP netops_security_overview_requests_total Security Overview reads served.\n")
	fmt.Fprint(w, "# TYPE netops_security_overview_requests_total counter\n")
	fmt.Fprintf(w, "netops_security_overview_requests_total %d\n", m.requests.Load())
	fmt.Fprint(w, "# HELP netops_security_overview_source_failures_total Security Overview sources that could not be read (the section is shown as unavailable), by source.\n")
	fmt.Fprint(w, "# TYPE netops_security_overview_source_failures_total counter\n")
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range sourceNames {
		fmt.Fprintf(w, "netops_security_overview_source_failures_total{source=%q} %d\n", s, m.failures[s])
	}
}
