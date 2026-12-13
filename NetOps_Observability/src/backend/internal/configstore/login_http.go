// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"encoding/json"
	"errors"
	"net/http"

	"netops/backend/internal/audit"
)

// login_http.go — GET / PUT / DELETE /api/config/backup-login.
//
// The caller's SCOPE is decided by the composition root from the principal,
// never from the request: a tenant user reads and writes its own tenant's
// login; the platform owner in the "All tenants" or Provider view reads and
// writes the platform default. There is no tenant parameter to pass, so there
// is none to forge (§3a rules 1–2). A body field naming a tenant is a 400
// (unknown fields are refused).
//
// The response never carries a secret: username, method, who set it and when,
// plus which source a backup in this scope would actually use.

// LoginPrincipal is the caller as the composition root resolved it.
type LoginPrincipal struct {
	// Scope is the login scope this caller sees: its own tenant, or
	// PlatformLoginScope for the platform owner's cross-tenant/Provider view.
	Scope string
	// Subject is the authenticated principal, recorded as "updated by".
	Subject string
	// CanWrite is whether this caller may change the login of Scope. Writing
	// the PLATFORM scope must be platform-owner only (§3a rule 3) — the
	// composition root folds that rule in here.
	CanWrite bool
}

// LoginAPIDeps are the HTTP surface's injected collaborators (§5).
type LoginAPIDeps struct {
	Store *LoginStore
	// Authz authorizes a READ (infrastructure:read) and resolves the scope.
	// It writes the refusal itself and returns ok=false.
	Authz func(w http.ResponseWriter, r *http.Request) (LoginPrincipal, bool)
	// InstallConfigured reports whether the install-time default login exists.
	// Optional (nil = none).
	InstallConfigured func() bool
	// AuditPrefix names the account in the audit actions <prefix>_set and
	// <prefix>_cleared, and WriteRefusal says who may change it. Empty values are
	// those of the device login.
	AuditPrefix, WriteRefusal string
	// Audit records a write. Optional but expected.
	Audit      func(r *http.Request, tenant, action string, detail map[string]any)
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	LogError   func(msg string, fields map[string]any)
}

// LoginAPI serves the backup-login route.
type LoginAPI struct{ d LoginAPIDeps }

// NewLoginAPI validates the deps.
func NewLoginAPI(d LoginAPIDeps) (*LoginAPI, error) {
	if d.Store == nil || d.Authz == nil || d.WriteJSON == nil || d.WriteError == nil || d.LogError == nil {
		return nil, errors.New("configstore: login API deps incomplete")
	}
	if d.AuditPrefix == "" {
		d.AuditPrefix = "config_backup_login"
	}
	if d.WriteRefusal == "" {
		d.WriteRefusal = "changing the backup login needs infrastructure write access (the platform default needs the platform administrator)"
	}
	return &LoginAPI{d: d}, nil
}

type loginView struct {
	// Scope is "tenant" (this workspace's own login) or "platform" (the
	// platform default, which every tenant without its own login uses).
	Scope     string      `json:"scope"`
	Login     LoginInfo   `json:"login"`
	Effective LoginSource `json:"effective"`
	CanEdit   bool        `json:"can_edit"`
	// Where is the plain-language place this is set, for messages.
	Where string `json:"where"`
}

func (a *LoginAPI) view(p LoginPrincipal) (loginView, error) {
	info, err := a.d.Store.Info(p.Scope)
	if err != nil {
		return loginView{}, err
	}
	install := a.d.InstallConfigured != nil && a.d.InstallConfigured()
	eff, err := a.d.Store.EffectiveSource(p.Scope, install)
	if err != nil {
		return loginView{}, err
	}
	scope := "tenant"
	if NormTenant(p.Scope) == PlatformLoginScope {
		scope = "platform"
	}
	return loginView{Scope: scope, Login: info, Effective: eff, CanEdit: p.CanWrite, Where: LoginPlaceHint}, nil
}

// ServeHTTP implements the route.
func (a *LoginAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodPut, http.MethodDelete:
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, ok := a.d.Authz(w, r)
	if !ok {
		return
	}
	if NormTenant(p.Scope) == "" {
		a.d.WriteError(w, http.StatusForbidden, errors.New("no workspace scope for a device login"))
		return
	}
	if r.Method != http.MethodGet && !p.CanWrite {
		a.d.WriteError(w, http.StatusForbidden, errors.New(a.d.WriteRefusal))
		return
	}
	// For the record of a write: what it replaced. Never the secrets, which
	// LoginInfo does not carry.
	var before LoginInfo
	if r.Method != http.MethodGet {
		var err error
		if before, err = a.d.Store.Info(p.Scope); err != nil {
			a.writeStoreError(w, err)
			return
		}
	}
	switch r.Method {
	case http.MethodPut:
		var in LoginInput
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxLoginBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			a.d.WriteError(w, http.StatusBadRequest, errors.New(
				`body must be {"username": "...", "password": "..."} or with "private_key" (and optional "passphrase")`))
			return
		}
		info, err := a.d.Store.Set(p.Scope, in, p.Subject)
		if err != nil {
			a.writeStoreError(w, err)
			return
		}
		a.audit(r, p.Scope, a.d.AuditPrefix+"_set", map[string]any{
			"scope": Seg(p.Scope), "method": info.Method,
			"changes": append(loginChanges(before, info), audit.Secret("secret")),
		})
	case http.MethodDelete:
		removed, err := a.d.Store.Clear(p.Scope)
		if err != nil {
			a.writeStoreError(w, err)
			return
		}
		if removed {
			a.audit(r, p.Scope, a.d.AuditPrefix+"_cleared", map[string]any{
				"scope": Seg(p.Scope), "changes": loginChanges(before, LoginInfo{})})
		}
	}
	v, err := a.view(p)
	if err != nil {
		a.d.LogError("backup login could not be read", map[string]any{"error": err.Error()})
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the backup login could not be read"))
		return
	}
	a.d.WriteJSON(w, http.StatusOK, v)
}

// loginChanges is what a write did to the part of a login anyone may see.
func loginChanges(before, after LoginInfo) []audit.Change {
	out := []audit.Change{}
	if before.Username != after.Username {
		out = append(out, audit.Change{Field: "username", Old: before.Username, New: after.Username})
	}
	if before.Method != after.Method {
		out = append(out, audit.Change{Field: "method", Old: before.Method, New: after.Method})
	}
	return out
}

func (a *LoginAPI) writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrLoginUsername), errors.Is(err, ErrLoginIncomplete),
		errors.Is(err, ErrLoginPassword), errors.Is(err, ErrLoginKey):
		a.d.WriteError(w, http.StatusBadRequest, err)
	case errors.Is(err, ErrSealingDormant):
		a.d.WriteError(w, http.StatusServiceUnavailable, err)
	default:
		a.d.LogError("backup login write failed", map[string]any{"error": err.Error()})
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the backup login was not saved"))
	}
}

func (a *LoginAPI) audit(r *http.Request, scope, action string, detail map[string]any) {
	if a.d.Audit == nil {
		return
	}
	a.d.Audit(r, NormTenant(scope), action, detail)
}
