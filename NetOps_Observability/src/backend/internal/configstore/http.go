// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// http.go — the operator surface, under /api/devices/{id}/config/*.
//
// Every handler follows the same order, and the order IS the isolation
// guarantee (the secapi precedent):
//
//	1. AUTHORIZE at the right gate (read vs write) → Principal.
//	2. RESOLVE the device and check the caller may SEE it. A device owned by
//	   another tenant answers 404, never 403 — revealing that an id exists
//	   elsewhere is itself the leak (§3a rule 1). The same check applies the
//	   OPERATOR-VISIBILITY restriction: a tenant that has switched it on has no
//	   devices here as far as the platform owner is concerned.
//	3. VALIDATE every path/query value (a version id is 64 hex characters or it
//	   is not a version id).
//	4. READ through the tenant-scoped store, so the store's own filter/RLS is
//	   the second, independent line.
//	5. REDACT before the body is written, and AUDIT the read with a `sensitive`
//	   tag when the body carries configuration text.
//
// The tenant is NEVER taken from a query string or a body: a `?tenant=` or a
// `{"tenant_id": …}` is not read by any handler here.

// maxRequestBody bounds a control-plane write body (§9).
const maxRequestBody = 8 << 10

// DriftStatus is the per-device sync status the badge renders. It is produced by
// the drift consumer and injected — this package owns the ROUTE (it already owns
// the device subtree) but not the verdict.
//
// State is the SYNC verdict — is the device's running configuration the golden
// one — in the closed vocabulary in_sync | drifted | no_baseline | unknown
// (owner requirement 2026-12-02). `changed` is NOT a sync state: "differs from
// the previous backup" is the version timeline's word, on the version rows.
type DriftStatus struct {
	State       string     `json:"state"`
	LastSHA     *string    `json:"last_sha"`
	GoldenSHA   *string    `json:"golden_sha"`
	LastCapture *time.Time `json:"last_capture_at"`
	LastError   string     `json:"last_error,omitempty"`

	// LastChecked is when the verdict was last computed (a sync check or a
	// backup); LastVerified is the last time a FULL comparison found the device
	// in sync. Nil when it never happened.
	LastChecked  *time.Time `json:"last_checked_at"`
	LastVerified *time.Time `json:"last_verified_at"`
	// CheckedBy is what produced the verdict: "scheduled", "manual:<principal>",
	// "hint:<source>" or "backup". CheckMethod is "check" (a read-only pull
	// compared with golden, nothing stored) or "backup" (a stored capture).
	CheckedBy   string `json:"checked_by,omitempty"`
	CheckMethod string `json:"check_method,omitempty"`
	// DriftSince is when the device entered `drifted`; nil in any other state.
	DriftSince *time.Time `json:"drift_since"`
	// DiffAvailable is true when a golden-vs-observed diff can be rendered
	// (GET /api/devices/{id}/config/sync/diff).
	DiffAvailable bool `json:"diff_available"`
}

// SyncDiff is the golden-vs-observed comparison of a drifted device. Unified is
// RENDERED THROUGH THE REDACTION RULES (Diff does that); the counts are made on
// the unredacted text so a rotated secret still counts as a change.
type SyncDiff struct {
	GoldenSHA   string
	ObservedSHA string
	ObservedAt  time.Time
	Added       int
	Removed     int
	Unified     string
	Truncated   bool
}

// SyncService is the injected sync-check seam (internal/configdrift implements
// it). This package owns the ROUTES under the device subtree — it already owns
// /api/devices/{id}/config/* and its isolation order — but never imports the
// drift module (§4: consumers subscribe, the foundation never imports one).
type SyncService interface {
	// StartCheck runs ONE read-only sync check of dev in the background and
	// returns its job id. The device's owner is passed (never a body field) and
	// trigger names the principal. ErrInFlight when the device is busy;
	// ErrSyncDisabled when the sync switch is off.
	StartCheck(ctx context.Context, dev Device, owner, trigger string) (string, error)
	// ObservedDiff renders golden vs the observed running configuration for a
	// device the caller has ALREADY been authorized to see. ErrNotFound when
	// the device is not drifted or no observed copy is kept.
	ObservedDiff(ctx context.Context, tenant string, cross bool, dev Device) (SyncDiff, error)
}

// ErrSyncDisabled is the "sync switch is off" refusal (409 on Sync now).
var ErrSyncDisabled = errors.New("configuration sync is turned off")

// StatusSource yields one device's drift status. ok=false means "no status on
// file", which renders as the honest `unknown`.
type StatusSource func(ctx context.Context, tenant string, cross bool, deviceID string) (DriftStatus, bool, error)

// API is the handler set for the device config subtree.
type API struct {
	m      *Manager
	status StatusSource
	sync   SyncService
}

// NewAPI builds the HTTP surface. `status` may be nil (no drift consumer wired):
// the status route then reports `unknown`, which is the truthful answer.
func NewAPI(m *Manager, status StatusSource) *API { return &API{m: m, status: status} }

// WithSync wires the sync-check routes (POST …/config/sync, GET …/config/sync/diff).
// Without it those paths are not claimed, so the device router answers 404 —
// the same "not running" a flag-off module gives.
func (a *API) WithSync(s SyncService) *API {
	if a != nil {
		a.sync = s
	}
	return a
}

// ServeDeviceSubroute dispatches the /api/devices/{id}/config/* subtree. It
// returns false when the path is NOT ours, so the caller's device router keeps
// its existing behaviour untouched.
func (a *API) ServeDeviceSubroute(w http.ResponseWriter, r *http.Request) bool {
	if a == nil || a.m == nil {
		return false
	}
	const prefix = "/api/devices/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	rest := r.URL.Path[len(prefix):]
	id, tail, found := strings.Cut(rest, "/config")
	if !found || id == "" || strings.Contains(id, "/") {
		return false
	}
	switch {
	case tail == "/versions":
		a.handleVersions(w, r, id)
	case tail == "/diff":
		a.handleDiff(w, r, id)
	case tail == "/backup":
		a.handleBackup(w, r, id)
	case tail == "/golden":
		a.handleGolden(w, r, id)
	case tail == "/status":
		a.handleStatus(w, r, id)
	case tail == "/sync" && a.sync != nil:
		a.handleSync(w, r, id)
	case tail == "/sync/diff" && a.sync != nil:
		a.handleSyncDiff(w, r, id)
	case strings.HasPrefix(tail, "/versions/"):
		a.handleVersionText(w, r, id, strings.TrimPrefix(tail, "/versions/"))
	default:
		return false
	}
	return true
}

// resolve authorizes the caller and the device together. It writes the response
// and returns ok=false on any refusal.
func (a *API) resolve(w http.ResponseWriter, r *http.Request, gate Gate, deviceID string) (Principal, Device, bool) {
	p, ok := a.m.deps.Authz(w, r, gate)
	if !ok {
		return Principal{}, Device{}, false
	}
	dev, found := a.m.deps.LookupDevice(deviceID)
	if !found || !p.Admits(dev.TenantID) {
		// Absent, foreign and operator-restricted are deliberately
		// indistinguishable. p.Admits is the ONE place this subtree applies both
		// the tenant boundary and the operator-visibility restriction, and every
		// route — versions, version text, diff, status, backup and golden —
		// comes through here.
		a.m.deps.WriteError(w, http.StatusNotFound, ErrNotFound)
		return Principal{}, Device{}, false
	}
	return p, dev, true
}

func methodOK(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method == want {
		return true
	}
	w.Header().Set("Allow", want)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

// ── GET /api/devices/{id}/config/versions ───────────────────────────────────

type versionItem struct {
	SHA        string    `json:"sha"`
	CapturedAt time.Time `json:"captured_at"`
	SizeBytes  int64     `json:"size_bytes"`
	Status     string    `json:"status"`
	Error      string    `json:"error,omitempty"`
	Golden     bool      `json:"golden"`
	GoldenAuto bool      `json:"golden_auto"` // set from the first backup, not by an operator; false off golden
	Drift      string    `json:"drift"`
	Added      int       `json:"added,omitempty"`
	Removed    int       `json:"removed,omitempty"`
}

func (a *API) handleVersions(w http.ResponseWriter, r *http.Request, deviceID string) {
	if !methodOK(w, r, http.MethodGet) {
		return
	}
	p, dev, ok := a.resolve(w, r, GateRead, deviceID)
	if !ok {
		return
	}
	rows, err := a.m.deps.Store.List(r.Context(), p.Tenant, p.Cross, dev.ID)
	if err != nil {
		a.m.deps.WriteError(w, http.StatusInternalServerError, errors.New("configuration versions are unavailable"))
		return
	}
	items := make([]versionItem, 0, len(rows))
	var goldenSHA *string
	goldenAuto := false
	for _, v := range rows {
		drift := v.Drift
		if drift == "" {
			drift = DriftUnknown
		}
		items = append(items, versionItem{
			SHA: v.SHA, CapturedAt: v.CapturedAt.UTC(), SizeBytes: v.SizeBytes,
			Status: v.Status, Error: v.Error, Golden: v.Golden, GoldenAuto: v.Golden && v.GoldenAuto,
			Drift: drift, Added: v.Added, Removed: v.Removed,
		})
		if v.Golden {
			sha := v.SHA
			goldenSHA = &sha
			goldenAuto = v.GoldenAuto
		}
	}
	a.m.deps.WriteJSON(w, http.StatusOK, map[string]any{
		"device_id": dev.ID, "items": items,
		"golden_sha": goldenSHA, "golden_auto": goldenAuto, "next_cursor": nil,
	})
}

// ── GET /api/devices/{id}/config/versions/{sha} ─────────────────────────────

func (a *API) handleVersionText(w http.ResponseWriter, r *http.Request, deviceID, sha string) {
	if !methodOK(w, r, http.MethodGet) {
		return
	}
	if !validSHA(sha) {
		a.m.deps.WriteError(w, http.StatusNotFound, ErrNotFound)
		return
	}
	p, dev, ok := a.resolve(w, r, GateRead, deviceID)
	if !ok {
		return
	}
	v, err := a.m.deps.Store.Get(r.Context(), p.Tenant, p.Cross, dev.ID, sha)
	if err != nil || v.Status != StatusOK {
		a.m.deps.WriteError(w, http.StatusNotFound, ErrNotFound)
		return
	}
	text, err := a.m.Open(v)
	if err != nil {
		a.m.deps.LogError("stored configuration could not be unsealed", map[string]any{
			"device": dev.ID, "sha": sha, "error": a.m.deps.Scrub(err.Error())})
		a.m.deps.WriteError(w, http.StatusInternalServerError, errors.New("stored configuration could not be read"))
		return
	}
	redacted := Redact(Vendor(v.Vendor), text)
	a.m.deps.Metrics.RecordRedaction()
	// A configuration read is a SENSITIVE operation even redacted: it is the
	// device's operational blueprint. Audited with the `sensitive` tag so it is
	// findable in the trail (§8/§10) — reads of ordinary data are not.
	a.audit(r, p.Tenant, "config_backup_version_read", map[string]any{
		"device": dev.ID, "sha": sha, "sensitive": true, "redacted": true,
	})
	a.m.deps.WriteJSON(w, http.StatusOK, map[string]any{
		"device_id": dev.ID, "sha": v.SHA, "captured_at": v.CapturedAt.UTC(),
		"size_bytes": v.SizeBytes, "golden": v.Golden, "golden_auto": v.Golden && v.GoldenAuto,
		"text": redacted,
	})
}

// ── GET /api/devices/{id}/config/diff?from=&to= ─────────────────────────────

func (a *API) handleDiff(w http.ResponseWriter, r *http.Request, deviceID string) {
	if !methodOK(w, r, http.MethodGet) {
		return
	}
	from, to := r.URL.Query().Get("from"), r.URL.Query().Get("to")
	if !validSHA(from) || !validSHA(to) {
		a.m.deps.WriteError(w, http.StatusBadRequest, errors.New("from and to must be configuration version ids"))
		return
	}
	p, dev, ok := a.resolve(w, r, GateRead, deviceID)
	if !ok {
		return
	}
	fromV, err1 := a.m.deps.Store.Get(r.Context(), p.Tenant, p.Cross, dev.ID, from)
	toV, err2 := a.m.deps.Store.Get(r.Context(), p.Tenant, p.Cross, dev.ID, to)
	if err1 != nil || err2 != nil || fromV.Status != StatusOK || toV.Status != StatusOK {
		a.m.deps.WriteError(w, http.StatusNotFound, ErrNotFound)
		return
	}
	fromText, err1 := a.m.Open(fromV)
	toText, err2 := a.m.Open(toV)
	if err1 != nil || err2 != nil {
		a.m.deps.WriteError(w, http.StatusInternalServerError, errors.New("stored configuration could not be read"))
		return
	}
	// The diff is computed on the UNREDACTED text (so a rotated secret counts as
	// a real change) and RENDERED through the redaction rules.
	res := Diff(Vendor(toV.Vendor), fromText, toText)
	a.m.deps.Metrics.RecordRedaction()
	a.audit(r, p.Tenant, "config_backup_diff_read", map[string]any{
		"device": dev.ID, "from": from, "to": to, "sensitive": true, "redacted": true,
	})
	a.m.deps.WriteJSON(w, http.StatusOK, map[string]any{
		"device_id": dev.ID, "from": from, "to": to,
		"added": res.Added, "removed": res.Removed,
		"unified": res.Unified, "truncated": res.Truncated,
	})
}

// ── POST /api/devices/{id}/config/backup ────────────────────────────────────

func (a *API) handleBackup(w http.ResponseWriter, r *http.Request, deviceID string) {
	if !methodOK(w, r, http.MethodPost) {
		return
	}
	p, dev, ok := a.resolve(w, r, GateWrite, deviceID)
	if !ok {
		return
	}
	// §3a rule 2: the OWNER is the device row's tenant, never the caller's
	// scope and never a body field. A cross-tenant operator triggering a
	// capture still stamps the device's own tenant on the version.
	owner := NormTenant(dev.TenantID)
	// Refuse, AT THE CLICK, a capture that cannot start: no backup command for
	// the platform, no address, no backup login. Before this the request was
	// accepted (202), the capture failed in the background and the operator saw
	// nothing at all. Nothing is dialled here and no failure row is written —
	// the scheduled sweep already records the same verdict on the timeline.
	if err := a.m.Preflight(r.Context(), dev); err != nil {
		reason, known := FailureReason(err)
		if !known {
			reason = "This device cannot be backed up: " + a.m.deps.Scrub(err.Error())
		}
		body := map[string]any{"error": reason}
		if errors.Is(err, ErrNoCredential) {
			body["code"] = CodeBackupLoginMissing
		}
		a.m.deps.WriteJSON(w, http.StatusConflict, body)
		return
	}
	job, claimed := a.m.ClaimFor(dev.ID)
	if !claimed {
		a.m.deps.Metrics.RecordRun(OutcomeSkipped)
		busy := ErrInFlight
		if a.m.Checking(dev.ID) {
			busy = ErrCheckInFlight
		}
		a.m.deps.WriteError(w, http.StatusTooManyRequests, busy)
		return
	}
	a.audit(r, p.Tenant, "config_backup_trigger", map[string]any{
		"device": dev.ID, "job_id": job, "owner_tenant": Seg(owner),
	})
	// The capture runs detached from the request: it dials a device and must not
	// hold an HTTP goroutine for its whole timeout. WithoutCancel keeps it alive
	// past the 202 (the response ends the request context); its own timeout
	// bounds it (§9).
	detached := context.WithoutCancel(r.Context())
	go func() {
		defer a.m.Release(dev.ID)
		ctx, cancel := context.WithTimeout(detached, a.m.timeout+10*time.Second)
		defer cancel()
		// The trigger names the authenticated principal (never a body field),
		// so the version row — and the change the ledger derives from it —
		// records who asked for this capture.
		if _, err := a.m.CaptureClaimed(ctx, dev, owner, ManualTrigger(p.Subject), job); err != nil {
			a.m.deps.LogWarn("manual configuration capture failed", map[string]any{
				"device": dev.ID, "job_id": job, "error": a.m.deps.Scrub(err.Error())})
		}
	}()
	a.m.deps.WriteJSON(w, http.StatusAccepted, map[string]any{
		"job_id": job, "status": "queued",
	})
}

// ── POST /api/devices/{id}/config/golden ────────────────────────────────────

func (a *API) handleGolden(w http.ResponseWriter, r *http.Request, deviceID string) {
	if !methodOK(w, r, http.MethodPost) {
		return
	}
	p, dev, ok := a.resolve(w, r, GateWrite, deviceID)
	if !ok {
		return
	}
	var body struct {
		SHA string `json:"sha"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequestBody))
	dec.DisallowUnknownFields() // a `tenant_id` in the body is a 400, not a silent ignore
	if err := dec.Decode(&body); err != nil {
		a.m.deps.WriteError(w, http.StatusBadRequest, errors.New("body must be {\"sha\": \"<version id>\"}"))
		return
	}
	if !validSHA(body.SHA) {
		a.m.deps.WriteError(w, http.StatusBadRequest, errors.New("sha must be a configuration version id"))
		return
	}
	if err := a.m.deps.Store.SetGolden(r.Context(), p.Tenant, p.Cross, dev.ID, body.SHA); err != nil {
		if errors.Is(err, ErrNotFound) {
			a.m.deps.WriteError(w, http.StatusNotFound, ErrNotFound)
			return
		}
		a.m.deps.WriteError(w, http.StatusInternalServerError, errors.New("golden baseline was not set"))
		return
	}
	a.audit(r, p.Tenant, "config_backup_set_golden", map[string]any{
		"device": dev.ID, "sha": body.SHA,
	})
	// A manual choice is never automatic — it replaces an auto baseline, and no
	// later capture overwrites it.
	a.m.deps.WriteJSON(w, http.StatusOK, map[string]any{
		"device_id": dev.ID, "golden_sha": body.SHA, "golden_auto": false,
	})
}

// ── GET /api/devices/{id}/config/status ─────────────────────────────────────

func (a *API) handleStatus(w http.ResponseWriter, r *http.Request, deviceID string) {
	if !methodOK(w, r, http.MethodGet) {
		return
	}
	p, dev, ok := a.resolve(w, r, GateRead, deviceID)
	if !ok {
		return
	}
	st := DriftStatus{State: DriftUnknown}
	if a.status != nil {
		got, found, err := a.status(r.Context(), p.Tenant, p.Cross, dev.ID)
		if err != nil {
			a.m.deps.WriteError(w, http.StatusInternalServerError, errors.New("configuration status is unavailable"))
			return
		}
		if found {
			st = got
		}
	}
	body := map[string]any{
		"device_id": dev.ID, "state": st.State,
		"last_capture_at": st.LastCapture, "last_sha": st.LastSHA,
		"golden_sha":      st.GoldenSHA,
		"last_checked_at": st.LastChecked, "last_verified_at": st.LastVerified,
		"drift_since": st.DriftSince, "diff_available": st.DiffAvailable,
	}
	if st.LastError != "" {
		body["last_error"] = st.LastError
	}
	if st.CheckedBy != "" {
		body["checked_by"] = st.CheckedBy
	}
	if st.CheckMethod != "" {
		body["check_method"] = st.CheckMethod
	}
	// capturing is true while a BACKUP of this device is in flight (manual or
	// scheduled). "Back up now" polls it, so the result of the click — the new
	// version, or the reason it failed — reaches the operator instead of a
	// "queued" that never resolves. checking is the same for a sync check
	// ("Sync now" polls it).
	body["capturing"] = a.m.Capturing(dev.ID)
	body["checking"] = a.m.Checking(dev.ID)
	if st.LastCapture != nil {
		next := st.LastCapture.Add(a.m.interval).UTC()
		body["next_scheduled_at"] = next
	}
	a.m.deps.WriteJSON(w, http.StatusOK, body)
}

// ── POST /api/devices/{id}/config/sync ──────────────────────────────────────

// handleSync is "Sync now": one read-only comparison of the running
// configuration with the golden baseline. It follows handleBackup's order —
// resolve (404 for a foreign device), preflight at the click, claim, 202 — but
// it STORES NO VERSION: a sync check only ever writes a verdict.
func (a *API) handleSync(w http.ResponseWriter, r *http.Request, deviceID string) {
	if !methodOK(w, r, http.MethodPost) {
		return
	}
	p, dev, ok := a.resolve(w, r, GateWrite, deviceID)
	if !ok {
		return
	}
	// §3a rule 2: the owner is the DEVICE row's tenant, never a body field.
	owner := NormTenant(dev.TenantID)
	if err := a.m.Preflight(r.Context(), dev); err != nil {
		reason, known := FailureReason(err)
		if !known {
			reason = "This device cannot be checked: " + a.m.deps.Scrub(err.Error())
		}
		body := map[string]any{"error": reason}
		if errors.Is(err, ErrNoCredential) {
			body["code"] = CodeBackupLoginMissing
		}
		a.m.deps.WriteJSON(w, http.StatusConflict, body)
		return
	}
	job, err := a.sync.StartCheck(context.WithoutCancel(r.Context()), dev, owner, ManualTrigger(p.Subject))
	switch {
	case errors.Is(err, ErrSyncDisabled):
		a.m.deps.WriteJSON(w, http.StatusConflict, map[string]any{"error": "Configuration sync is turned off. A platform administrator can turn it on under Platform → Features."})
		return
	case errors.Is(err, ErrInFlight):
		busy := ErrCheckInFlight
		if a.m.Capturing(dev.ID) {
			busy = ErrInFlight
		}
		a.m.deps.WriteError(w, http.StatusTooManyRequests, busy)
		return
	case err != nil:
		a.m.deps.LogWarn("manual sync check could not start", map[string]any{
			"device": dev.ID, "error": a.m.deps.Scrub(err.Error())})
		a.m.deps.WriteError(w, http.StatusInternalServerError, errors.New("the sync check could not be started"))
		return
	}
	// Owner decision 2026-12-02 (4): a MANUAL sync is audited; a scheduled one
	// that changes nothing is a metric only.
	a.audit(r, p.Tenant, "config_sync_trigger", map[string]any{
		"device": dev.ID, "job_id": job, "owner_tenant": Seg(owner),
	})
	a.m.deps.WriteJSON(w, http.StatusAccepted, map[string]any{"job_id": job, "status": "queued"})
}

// ── GET /api/devices/{id}/config/sync/diff ──────────────────────────────────

// handleSyncDiff renders golden vs the observed running configuration of a
// drifted device. Same order as handleDiff: resolve, read through the scoped
// seam, render REDACTED, audit as a sensitive read.
func (a *API) handleSyncDiff(w http.ResponseWriter, r *http.Request, deviceID string) {
	if !methodOK(w, r, http.MethodGet) {
		return
	}
	p, dev, ok := a.resolve(w, r, GateRead, deviceID)
	if !ok {
		return
	}
	d, err := a.sync.ObservedDiff(r.Context(), p.Tenant, p.Cross, dev)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			a.m.deps.WriteError(w, http.StatusNotFound, ErrNotFound)
			return
		}
		a.m.deps.LogError("sync diff could not be rendered", map[string]any{
			"device": dev.ID, "error": a.m.deps.Scrub(err.Error())})
		a.m.deps.WriteError(w, http.StatusInternalServerError, errors.New("the drift could not be read"))
		return
	}
	a.m.deps.Metrics.RecordRedaction()
	a.audit(r, p.Tenant, "config_sync_diff_read", map[string]any{
		"device": dev.ID, "from": d.GoldenSHA, "to": d.ObservedSHA, "sensitive": true, "redacted": true,
	})
	a.m.deps.WriteJSON(w, http.StatusOK, map[string]any{
		"device_id": dev.ID, "from": d.GoldenSHA, "to": d.ObservedSHA,
		"observed_at": d.ObservedAt.UTC(),
		"added":       d.Added, "removed": d.Removed,
		"unified": d.Unified, "truncated": d.Truncated,
	})
}

func (a *API) audit(r *http.Request, tenant, action string, detail map[string]any) {
	if a.m.deps.Audit == nil {
		return
	}
	a.m.deps.Audit(r, tenant, action, detail)
}
