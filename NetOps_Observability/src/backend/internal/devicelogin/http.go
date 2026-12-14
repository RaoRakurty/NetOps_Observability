// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicelogin

import (
	"encoding/json"
	"errors"
	"net/http"

	"netops/backend/internal/audit"
)

// ErrNeedsHTTPS: a login is held only for browsers that use HTTPS.
var ErrNeedsHTTPS = errors.New("this needs HTTPS: turn on TLS for Correlix first")

// ErrNoDirectory: only a directory password can be valid on a device too.
var ErrNoDirectory = errors.New("people must sign in to Correlix with Active Directory, LDAP or TACACS+ for this; none is set up")

// maxBody bounds the PUT body.
const maxBody = 1 << 10

// Principal is the caller as the composition root resolved it.
type Principal struct {
	// Tenant is the caller's workspace. Empty in the platform owner's "All
	// tenants" and Provider views, where there is no workspace to set this for.
	Tenant  string
	Subject string
	// CanWrite: administration:admin. A saved account lets others capture traffic.
	CanWrite bool
}

// APIDeps are the HTTP surface's injected collaborators. All are required.
type APIDeps struct {
	Store *Store
	// Authz authorizes a read and resolves the caller. It writes the refusal
	// itself and returns ok=false.
	Authz func(w http.ResponseWriter, r *http.Request) (Principal, bool)
	// Encrypted reports whether the browser reached Correlix over HTTPS. Holding
	// a login is refused without it: whoever reads the session token off the wire
	// could otherwise sign in to devices with it.
	Encrypted func(r *http.Request) bool
	// Directory reports whether people can sign in with LDAP or TACACS+.
	Directory func() bool
	// Elevated is the step-up that sending people's Correlix passwords to devices
	// needs. It writes the refusal itself.
	Elevated   func(w http.ResponseWriter, r *http.Request) bool
	Audit      func(r *http.Request, tenant, action string, detail map[string]any)
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	LogError   func(msg string, fields map[string]any)
}

// API serves GET and PUT /api/config/device-signin.
type API struct{ d APIDeps }

// NewAPI validates the deps.
func NewAPI(d APIDeps) (*API, error) {
	if d.Store == nil || d.Authz == nil || d.Encrypted == nil || d.Directory == nil || d.Elevated == nil || d.Audit == nil || d.WriteJSON == nil || d.WriteError == nil || d.LogError == nil {
		return nil, errors.New("devicelogin: API deps incomplete")
	}
	return &API{d: d}, nil
}

type view struct {
	Settings
	// Workspace is false where there is no workspace to set this for.
	Workspace bool `json:"workspace"`
	CanEdit   bool `json:"can_edit"`
	// Directory is false where nobody signs in with LDAP or TACACS+, so the
	// Correlix sign-in cannot be chosen.
	Directory bool `json:"directory"`
}

// ServeHTTP implements the route.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, ok := a.d.Authz(w, r)
	if !ok {
		return
	}
	workspace := workspaceKey(p.Tenant) != ""
	if r.Method == http.MethodPut {
		switch {
		case !workspace:
			a.d.WriteError(w, http.StatusBadRequest, errors.New("open one workspace first: this is set for each workspace"))
			return
		case !p.CanWrite:
			a.d.WriteError(w, http.StatusForbidden, errors.New("changing how people sign in to devices needs the workspace administrator"))
			return
		}
	}
	set := defaults()
	if workspace {
		var err error
		if set, err = a.d.Store.Get(p.Tenant); err != nil {
			a.fail(w, "the device sign-in setting could not be read", err)
			return
		}
	}
	if r.Method == http.MethodPut {
		before := set
		var in struct {
			Mode           Mode    `json:"mode"`
			CaptureAccount Account `json:"capture_account"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			a.d.WriteError(w, http.StatusBadRequest, ErrInvalid)
			return
		}
		if (in.Mode == ModeSession || in.Mode == ModeCorrelix) && !a.d.Encrypted(r) {
			a.d.WriteError(w, http.StatusBadRequest, ErrNeedsHTTPS)
			return
		}
		if in.Mode == ModeCorrelix {
			if !a.d.Directory() {
				a.d.WriteError(w, http.StatusBadRequest, ErrNoDirectory)
				return
			}
			if !a.d.Elevated(w, r) {
				return
			}
		}
		var err error
		set, err = a.d.Store.Set(p.Tenant, in.Mode, in.CaptureAccount, p.Subject)
		if errors.Is(err, ErrInvalid) {
			a.d.WriteError(w, http.StatusBadRequest, err)
			return
		}
		if err != nil {
			a.fail(w, "the device sign-in setting was not saved", err)
			return
		}
		changes := []audit.Change{}
		if before.Mode != set.Mode {
			changes = append(changes, audit.Change{Field: "mode", Old: string(before.Mode), New: string(set.Mode)})
		}
		if before.CaptureAccount != set.CaptureAccount {
			changes = append(changes, audit.Change{Field: "capture_account", Old: string(before.CaptureAccount), New: string(set.CaptureAccount)})
		}
		a.d.Audit(r, p.Tenant, "device_signin_set", map[string]any{"changes": changes})
	}
	a.d.WriteJSON(w, http.StatusOK, view{Settings: set, Workspace: workspace, CanEdit: workspace && p.CanWrite, Directory: a.d.Directory()})
}

// fail logs the cause and answers without it (§8).
func (a *API) fail(w http.ResponseWriter, msg string, err error) {
	a.d.LogError(msg, map[string]any{"error": err.Error()})
	a.d.WriteError(w, http.StatusInternalServerError, errors.New(msg))
}
