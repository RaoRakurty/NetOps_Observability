// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"netops/backend/internal/configstore"
)

// http.go — the bulk drift list: GET /api/config/drift?state=&cursor=&limit=.
//
// The per-device status route lives in internal/configstore (it already owns the
// /api/devices/{id}/config subtree); this package supplies the verdict behind it
// through StatusFor. The bulk list is here because it is a DRIFT query, not a
// device query: the caller is asking "which of my devices are out of sync",
// which is this package's model.
//
// §3a: own-only. The list is paged with a keyset cursor INSIDE the tenant scope,
// so no cursor value a caller can invent pages into another tenant's devices.
// The same Principal also carries the OPERATOR-VISIBILITY restriction, and the
// store applies both halves through Principal.Admits — the one read rule this
// package has.

// StatusFor is the configstore.StatusSource: one device's badge status. It is
// wired into the device subtree handler, which has ALREADY authorized the caller
// and confirmed the device is visible — this function only reads the row.
func (e *Evaluator) StatusFor(ctx context.Context, tenant string, cross bool, deviceID string) (configstore.DriftStatus, bool, error) {
	st, ok, err := e.deps.Store.Get(ctx, tenant, cross, deviceID)
	if err != nil || !ok {
		return configstore.DriftStatus{}, false, err
	}
	return toStatus(e.overlay(st)), true, nil
}

// toStatus projects a stored row onto the API shape. Optional fields are real
// nulls, never zero values dressed as data: a device with no golden baseline
// reports golden_sha: null, not "".
func toStatus(st State) configstore.DriftStatus {
	st = legacyState(st)
	out := configstore.DriftStatus{State: st.State, LastError: st.LastError,
		CheckedBy: st.CheckedBy, CheckMethod: st.CheckMethod}
	if !ValidState(out.State) {
		// An unrecognised stored value is not dressed up as anything: unknown.
		out.State = StateUnknown
	}
	out.LastChecked = timePtr(st.LastCheckedAt)
	out.LastVerified = timePtr(st.LastVerifiedAt)
	if out.State == StateDrifted {
		out.DriftSince = timePtr(st.DriftSince)
		out.DiffAvailable = st.ObservedSHA != ""
	}
	if st.LastSHA != "" {
		sha := st.LastSHA
		out.LastSHA = &sha
	}
	if st.GoldenSHA != "" {
		sha := st.GoldenSHA
		out.GoldenSHA = &sha
	}
	if !st.LastCapture.IsZero() {
		at := st.LastCapture.UTC()
		out.LastCapture = &at
	}
	return out
}

// timePtr renders a zero time as a JSON null, never as year 1.
func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// driftItem is one row of the bulk list: the per-device status object plus the
// device name the inventory badge renders next to it.
type driftItem struct {
	DeviceID    string     `json:"device_id"`
	DeviceName  string     `json:"device_name"`
	State       string     `json:"state"`
	LastSHA     *string    `json:"last_sha"`
	GoldenSHA   *string    `json:"golden_sha"`
	LastCapture *time.Time `json:"last_capture_at"`
	LastError   string     `json:"last_error,omitempty"`
	Added       int        `json:"added,omitempty"`
	Removed     int        `json:"removed,omitempty"`

	LastChecked   *time.Time `json:"last_checked_at"`
	LastVerified  *time.Time `json:"last_verified_at"`
	CheckedBy     string     `json:"checked_by,omitempty"`
	CheckMethod   string     `json:"check_method,omitempty"`
	DriftSince    *time.Time `json:"drift_since"`
	DiffAvailable bool       `json:"diff_available"`
	Checking      bool       `json:"checking"`
}

// HandleDriftList serves GET /api/config/drift.
func (e *Evaluator) HandleDriftList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, ok := e.deps.Authz(w, r, GateRead)
	if !ok {
		return
	}
	q := r.URL.Query()
	// Reject unknown query parameters rather than ignoring them: a typo'd
	// ?states= that silently returns everything reads as "nothing is drifted".
	//
	// as_tenant is the ONE exception, and it is the platform-wide convention
	// (httppage.alwaysAllowedQuery, parsercov, secapi): the acting-tenant
	// switcher is applied UPSTREAM of this handler by the auth middleware, which
	// folds it into the claims Deps.Authz resolves — so by the time we run it has
	// already become p.Tenant/p.Cross and there is nothing here to do with it but
	// let it through. It can only ever NARROW (principalTenant honours it for the
	// platform owner; a non-owner's selection is applied only to a tenant it
	// actually reaches, and is otherwise IGNORED), so accepting it cannot widen
	// this list. Refusing it with a 400 — the previous behaviour — did not make
	// the endpoint safer, it just made the drift page the one surface the
	// selector could not reach.
	for k := range q {
		switch k {
		case "state", "cursor", "limit", "as_tenant":
		default:
			e.deps.WriteError(w, http.StatusBadRequest, errors.New("unknown query parameter: "+k))
			return
		}
	}
	state := q.Get("state")
	if state != "" && !ValidState(state) {
		e.deps.WriteError(w, http.StatusBadRequest,
			errors.New("state must be one of in_sync, drifted, no_baseline, unknown"))
		return
	}
	limit := 0
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			e.deps.WriteError(w, http.StatusBadRequest, errors.New("limit must be a positive integer"))
			return
		}
		limit = n
	}
	// The WHOLE principal goes to the store, not just (tenant, cross): the read
	// rule is Principal.Admits, which is the tenant boundary AND the
	// operator-visibility restriction, and `total` has to obey it as well — a
	// count of a restricted tenant's drifted devices is itself a disclosure.
	rows, next, total, err := e.deps.Store.List(r.Context(), p, state, q.Get("cursor"), limit)
	if err != nil {
		e.deps.LogError("drift list failed", map[string]any{"error": e.deps.Scrub(err.Error())})
		e.deps.WriteError(w, http.StatusInternalServerError, errors.New("configuration drift is unavailable"))
		return
	}
	names := e.deviceNames(p)
	items := make([]driftItem, 0, len(rows))
	for _, st := range rows {
		s := toStatus(e.overlay(st))
		checking := e.deps.Checking != nil && e.deps.Checking(st.DeviceID)
		items = append(items, driftItem{
			DeviceID: st.DeviceID, DeviceName: names[st.DeviceID],
			State: s.State, LastSHA: s.LastSHA, GoldenSHA: s.GoldenSHA,
			LastCapture: s.LastCapture, LastError: s.LastError,
			Added: st.Added, Removed: st.Removed,
			LastChecked: s.LastChecked, LastVerified: s.LastVerified,
			CheckedBy: s.CheckedBy, CheckMethod: s.CheckMethod,
			DriftSince: s.DriftSince, DiffAvailable: s.DiffAvailable, Checking: checking,
		})
	}
	var cursor any
	if next != "" {
		cursor = next
	}
	e.deps.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items, "next_cursor": cursor, "total": total,
	})
}

// deviceNames resolves the caller's device id → name map. A cross-tenant caller
// gets no names rather than a fleet-wide enumeration built here — the inventory
// API is where a platform admin lists every device.
func (e *Evaluator) deviceNames(p Principal) map[string]string {
	out := map[string]string{}
	if e.deps.Devices == nil || p.Cross {
		return out
	}
	for _, d := range e.deps.Devices(p.Tenant) {
		out[d.ID] = d.Name
	}
	return out
}

// States pages the drift rows the principal may see, for a consumer outside
// this package (today: the assistant's change-history seam). It is a thin
// pass-through on purpose: the store IS the read rule (Principal.Admits — the
// tenant boundary and the operator-visibility restriction), so this adds no
// rule of its own and cannot forget one. state "" means every state.
func (e *Evaluator) States(ctx context.Context, p Principal, cursor string, limit int) ([]State, string, error) {
	if e == nil {
		return nil, "", errors.New("configuration drift is not enabled")
	}
	rows, next, _, err := e.deps.Store.List(ctx, p, "", cursor, limit)
	for i := range rows {
		rows[i] = e.overlay(rows[i])
	}
	return rows, next, err
}
