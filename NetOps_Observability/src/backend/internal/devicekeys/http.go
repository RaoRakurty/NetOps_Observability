// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicekeys

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Bounds on one request.
const (
	maxBody    = 256 << 10
	maxConfirm = 1000
	maxRows    = 500
)

// Principal is the caller as the composition root resolved it.
type Principal struct {
	// Tenant is the caller's workspace. Empty in the platform owner's "All
	// tenants" and Provider views, which have no devices of their own to confirm.
	Tenant  string
	Subject string
	// CanWrite: administration:admin.
	CanWrite bool
}

// Device is one inventory row of the caller's workspace, with the key saved for
// its address ("" when it was never reached over SSH).
type Device struct {
	ID, Name, Address, Fingerprint string
}

// APIDeps are the HTTP surface's injected collaborators. All are required.
type APIDeps struct {
	Store *Store
	// Authz authorizes a read and resolves the caller. It writes the refusal
	// itself and returns ok=false.
	Authz func(w http.ResponseWriter, r *http.Request) (Principal, bool)
	// Elevated is the step-up a change needs, under the same contract.
	Elevated func(w http.ResponseWriter, r *http.Request) bool
	// Devices lists ONE workspace's own devices. An error means the saved keys
	// could not be read.
	Devices    func(tenant string) ([]Device, error)
	Audit      func(r *http.Request, tenant, action string, detail map[string]any)
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	LogError   func(msg string, fields map[string]any)
}

// API serves GET and POST /api/config/device-keys.
type API struct{ d APIDeps }

// NewAPI validates the deps.
func NewAPI(d APIDeps) (*API, error) {
	if d.Store == nil || d.Authz == nil || d.Elevated == nil || d.Devices == nil || d.Audit == nil || d.WriteJSON == nil || d.WriteError == nil || d.LogError == nil {
		return nil, errors.New("devicekeys: API deps incomplete")
	}
	return &API{d: d}, nil
}

// The states a device's key can be in.
const (
	StateNone        = "none"        // no key saved yet
	StateUnconfirmed = "unconfirmed" // saved, nobody vouched for it
	StateChanged     = "changed"     // confirmed once, and the saved key is another one now
	StateConfirmed   = "confirmed"
)

type row struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Address     string     `json:"address"`
	Fingerprint string     `json:"fingerprint"`
	State       string     `json:"state"`
	ConfirmedBy string     `json:"confirmed_by,omitempty"`
	ConfirmedAt *time.Time `json:"confirmed_at,omitempty"`
}

type view struct {
	// Workspace is false where there is no workspace to confirm devices for.
	Workspace bool           `json:"workspace"`
	CanEdit   bool           `json:"can_edit"`
	Counts    map[string]int `json:"counts"`
	// Matching is how many devices fit the filter; Devices holds the first of
	// them, those needing attention first.
	Matching int   `json:"matching"`
	Devices  []row `json:"devices"`
}

// State says where a saved key stands against a confirmation.
func State(fingerprint string, c Confirmation) string {
	switch {
	case fingerprint == "":
		return StateNone
	case c.Fingerprint == "":
		return StateUnconfirmed
	case c.Fingerprint != fingerprint:
		return StateChanged
	}
	return StateConfirmed
}

// ServeHTTP implements the route.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, ok := a.d.Authz(w, r)
	if !ok {
		return
	}
	workspace := workspaceKey(p.Tenant) != ""
	if r.Method == http.MethodPost {
		switch {
		case !workspace:
			a.d.WriteError(w, http.StatusBadRequest, errors.New("open one workspace first: each workspace confirms its own devices"))
			return
		case !p.CanWrite:
			a.d.WriteError(w, http.StatusForbidden, errors.New("confirming a device's fingerprint needs the workspace administrator"))
			return
		case !a.d.Elevated(w, r):
			return
		}
	}
	if !workspace {
		a.d.WriteJSON(w, http.StatusOK, view{Counts: map[string]int{}, Devices: []row{}})
		return
	}
	devices, err := a.d.Devices(p.Tenant)
	if err != nil {
		a.fail(w, "the saved device keys could not be read", err)
		return
	}
	if r.Method == http.MethodPost && !a.confirm(w, r, p, devices) {
		return
	}
	confirmed, err := a.d.Store.All(p.Tenant)
	if err != nil {
		a.fail(w, "the confirmed device keys could not be read", err)
		return
	}
	out := list(devices, confirmed, r.URL.Query().Get("q"), r.URL.Query().Get("state"))
	out.Workspace, out.CanEdit = true, p.CanWrite
	a.d.WriteJSON(w, http.StatusOK, out)
}

// confirm records what the administrator vouched for. The request repeats the
// fingerprints they saw: a key that changed since is refused, and then nothing
// in the request is confirmed. It reports whether the caller goes on.
func (a *API) confirm(w http.ResponseWriter, r *http.Request, p Principal, devices []Device) bool {
	var in struct {
		Devices []struct {
			ID          string `json:"id"`
			Fingerprint string `json:"fingerprint"`
		} `json:"devices"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || len(in.Devices) == 0 || len(in.Devices) > maxConfirm {
		a.d.WriteError(w, http.StatusBadRequest, errors.New("send between 1 and 1000 devices, each with its id and fingerprint"))
		return false
	}
	own := make(map[string]Device, len(devices))
	for _, d := range devices {
		own[d.ID] = d
	}
	keys := make(map[string]string, len(in.Devices))
	for _, c := range in.Devices {
		d, ok := own[c.ID]
		if !ok { // another workspace's device reads the same as none
			a.d.WriteError(w, http.StatusNotFound, errors.New("one of these devices was not found"))
			return false
		}
		if d.Fingerprint == "" || d.Fingerprint != c.Fingerprint {
			a.d.WriteError(w, http.StatusConflict, errors.New("the saved key of "+d.Name+" is not the one you were shown; nothing was confirmed"))
			return false
		}
		keys[d.Address] = d.Fingerprint
	}
	if err := a.d.Store.Confirm(p.Tenant, p.Subject, keys); err != nil {
		a.fail(w, "the confirmation was not saved", err)
		return false
	}
	done := make(map[string]bool, len(in.Devices))
	for _, c := range in.Devices { // one audit row for each device: each is its own statement
		if d := own[c.ID]; !done[d.ID] {
			done[d.ID] = true
			a.d.Audit(r, p.Tenant, "ssh_host_key_confirmed", map[string]any{
				"device": d.ID, "address": d.Address, "fingerprint": d.Fingerprint,
			})
		}
	}
	return true
}

func list(devices []Device, confirmed map[string]Confirmation, q, state string) view {
	v := view{Counts: map[string]int{StateNone: 0, StateUnconfirmed: 0, StateChanged: 0, StateConfirmed: 0}, Devices: []row{}}
	q = strings.ToLower(strings.TrimSpace(q))
	for _, d := range devices {
		c := confirmed[d.Address]
		e := row{ID: d.ID, Name: d.Name, Address: d.Address, Fingerprint: d.Fingerprint, State: State(d.Fingerprint, c)}
		if e.State == StateConfirmed {
			at := c.At
			e.ConfirmedBy, e.ConfirmedAt = c.By, &at
		}
		v.Counts[e.State]++
		if (state == "" || state == e.State) && (q == "" || strings.Contains(strings.ToLower(d.Name+"\n"+d.Address), q)) {
			v.Devices = append(v.Devices, e)
		}
	}
	first := map[string]int{StateChanged: 0, StateUnconfirmed: 1, StateNone: 2, StateConfirmed: 3}
	sort.Slice(v.Devices, func(i, j int) bool {
		a, b := v.Devices[i], v.Devices[j]
		if first[a.State] != first[b.State] {
			return first[a.State] < first[b.State]
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
	v.Matching = len(v.Devices)
	if len(v.Devices) > maxRows {
		v.Devices = v.Devices[:maxRows]
	}
	return v
}

// fail logs the cause and answers without it (§8).
func (a *API) fail(w http.ResponseWriter, msg string, err error) {
	a.d.LogError(msg, map[string]any{"error": err.Error()})
	a.d.WriteError(w, http.StatusInternalServerError, errors.New(msg))
}
