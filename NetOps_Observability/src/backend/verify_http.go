// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// verify_http.go — Active Verification HTTP surface (RCA spec item 8):
//
//   GET  /api/correlations/{id}/verify — latest run + per-check results
//        (infrastructure:read; cross-tenant case → 404)
//   POST /api/correlations/{id}/verify — manual "Verify now"
//        (infrastructure:write; rate-limited per tenant; audited; cross-tenant
//        case → 404; tenant opt-in + FEATURE_ACTIVE_VERIFICATION required)
//   GET/PUT /api/settings/verification — tenant opt-in flag + read-only SSH
//        credential (PUT admin-only + audited; secrets write-only)
//
// Dormant posture: with FEATURE_ACTIVE_VERIFICATION unset the correlation
// subresource is a 404 (capability not disclosed), matching device_ssh.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"netops/backend/internal/configstore"
	"netops/backend/internal/devicelogin"
	"netops/backend/internal/verify"
)

// handleCorrelationVerify serves GET/POST /api/correlations/{id}/verify.
// The id was already shape-validated by handleCorrelationByID.
func (s *server) handleCorrelationVerify(w http.ResponseWriter, r *http.Request, id string) {
	if !s.verifyFeatureOn() {
		http.NotFound(w, r) // dormant: don't disclose the capability
		return
	}
	switch r.Method {
	case http.MethodGet:
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
		if !ok {
			return
		}
		tenant, _ := principalTenant(claims)
		// The scope comes from s.chTenantScopeFor, the ONE derivation, and not
		// from the same rule written out again here. Hand-rolling it is how the
		// manual ticket path missed the operator-visibility restriction (the
		// c09aea52 class): the chokepoint hands an operator that scoped INTO a
		// restricted tenant the read-nothing scope, and a local copy of the
		// tenant/cross rule silently opts out of that. The exclusion is the
		// Global half the scope cannot express — '__all__' means all, and the
		// row-policy grammar has no "all except" — so it rides in the SQL as the
		// same tenant_id predicate every other correlation read carries.
		row, found := s.verifyCaseLookup(r.Context(), s.chTenantScopeFor(claims),
			s.tenantIDExcludeCondFor(claims, "tenant_id"), id)
		if !found {
			http.NotFound(w, r) // out-of-tenant: never reveal the id exists
			return
		}
		caseTenant := row.TenantID
		if caseTenant == "" {
			caseTenant = tenant
		}
		resp := map[string]any{
			"enabled": s.verifyEnabledFor(caseTenant),
			"run":     nil,
		}
		if rec, ok := s.verifyRuns.Latest(caseTenant, id); ok {
			resp["run"] = rec
		}
		writeJSON(w, http.StatusOK, resp)

	case http.MethodPost:
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelWrite)
		if !ok {
			return
		}
		tenant, _ := principalTenant(claims)
		// Same two halves as the GET above: the one derivation for the scope,
		// the one producer for the Global-view exclusion. A restricted tenant's
		// case must not be verifiable by the operator either — a verification run
		// reaches that tenant's DEVICES over SSH.
		scope := s.chTenantScopeFor(claims)
		exclude := s.tenantIDExcludeCondFor(claims, "tenant_id")
		// Rate limit keyed by the AUTHENTICATED tenant (never client IP).
		if !s.verifyLimiter.AllowN("verify:"+tenant, envInt("VERIFY_RATE_PER_MIN", 6)) {
			writeError(w, http.StatusTooManyRequests, errors.New("verification rate limit reached — try again shortly"))
			return
		}
		row, found := s.verifyCaseLookup(r.Context(), scope, exclude, id)
		if !found {
			http.NotFound(w, r) // cross-tenant write refused as not-found (§3a)
			return
		}
		if row.State != "open" {
			writeError(w, http.StatusConflict, fmt.Errorf("case is %s — verification runs only against open cases", row.State))
			return
		}
		caseTenant := row.TenantID
		if caseTenant == "" {
			caseTenant = tenant
		}
		var body devicelogin.Request
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, fmt.Errorf("bad body: %w", err))
			return
		}
		ask := func(owner, device string) (*devicelogin.Lease, error) {
			lease, ok := s.jobLogin(w, r, owner, device, configstore.ErrNoCredential, body)
			if !ok {
				return nil, errVerifyAnswered
			}
			return lease, nil
		}
		why := fmt.Sprintf("manual verify (case verdict %s)", row.Verdict)
		rec, err := s.startVerificationRun(caseTenant, id, "manual", claims.Sub, why, row.Devices, row.caseContext(), ask)
		switch {
		case errors.Is(err, errVerifyAnswered):
		case errors.Is(err, verify.ErrDisabled):
			writeError(w, http.StatusForbidden, errors.New("active verification is not enabled for this tenant — opt in under Settings"))
		case errors.Is(err, errVerifyRunning):
			writeError(w, http.StatusConflict, err)
		case errors.Is(err, errVerifyNoTargets):
			writeError(w, http.StatusUnprocessableEntity, err)
		case err != nil:
			writeError(w, http.StatusInternalServerError, err)
		default:
			writeJSON(w, http.StatusAccepted, map[string]any{
				"run_id": rec.RunID, "status": rec.Status, "devices": rec.Devices,
			})
		}

	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET or POST"))
	}
}

// verifySettingsView is the settings projection plus whether a device login
// resolves for the tenant — the login verification signs in with.
func (s *server) verifySettingsView(tenant string) map[string]any {
	v := s.verifyCfg.PublicView(tenant, s.verifyFeatureOn())
	v["device_login"] = s.verifyDeviceLogin(tenant) != nil
	return v
}

// handleVerificationSettings serves GET/PUT /api/settings/verification.
func (s *server) handleVerificationSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		claims, ok := userFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
			return
		}
		tenant, _ := principalTenant(claims)
		writeJSON(w, http.StatusOK, s.verifySettingsView(tenant))

	case http.MethodPut:
		// Tenant-scoped opt-in → scope-aware admin gate (§3a rule
		// 3): a tenant admin configures its OWN tenant, never another's by id.
		claims, ok := s.requireAdmin(w, r)
		if !ok {
			return
		}
		var body struct {
			verifySettingsPatch
			// The login fields this API took before 2026-12-13. Ignoring them would
			// answer 200 to a caller whose login was not saved.
			User       json.RawMessage `json:"ssh_user"`
			Password   json.RawMessage `json:"ssh_password"`
			Key        json.RawMessage `json:"ssh_private_key"`
			Passphrase json.RawMessage `json:"ssh_passphrase"`
			Port       json.RawMessage `json:"ssh_port"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid body: %w", err))
			return
		}
		if body.User != nil || body.Password != nil || body.Key != nil || body.Passphrase != nil || body.Port != nil {
			writeError(w, http.StatusBadRequest, errors.New("verification uses the device login. Set it under "+configstore.LoginPlaceHint))
			return
		}
		patch := body.verifySettingsPatch
		tenant, cross := principalTenant(claims)
		before := s.verifySettingsView(tenant)
		cfg, err := s.verifyCfg.Set(tenant, patch)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if s.audit != nil {
			s.audit.Record(AuditEvent{
				Actor: claims.Sub, Tenant: tenant, Cross: cross,
				Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow",
				Remote: auditClientIP(r),
				Detail: map[string]any{
					// No secret material — booleans about what changed only.
					"action":      "set_verification_config",
					"enabled":     cfg.Enabled,
					"cleared_ssh": patch.ClearSSH,
					"changes":     auditChanges(before, s.verifySettingsView(tenant)),
				},
			})
		}
		writeJSON(w, http.StatusOK, s.verifySettingsView(tenant))

	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET or PUT"))
	}
}
