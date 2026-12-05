// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertcontacts

// http.go — the tenant's notification contacts API.
//
//	GET    /api/notify/alert-contacts             the caller's OWN contacts + what the platform can carry
//	POST   /api/notify/alert-contacts             add one (owner = the caller's token tenant)
//	GET    /api/notify/alert-contacts/{id}        one; another tenant's id answers 404
//	PUT    /api/notify/alert-contacts/{id}        change label / address / enabled; foreign id → 404
//	DELETE /api/notify/alert-contacts/{id}        remove; foreign id → 404
//	POST   /api/notify/alert-contacts/{id}/test   send a test message to that one contact
//
// §3a: the tenant is the PRINCIPAL's, never a body or query value (the input
// type has no tenant field, so a body tenant is ignored by construction). A
// platform caller with no workspace selected reads every tenant's contacts but
// cannot write: there is no tenant to stamp. Audit lines carry the contact id
// and kind, never the address.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Principal is the authorised caller, resolved by the composition root.
type Principal struct {
	Tenant  string
	Cross   bool
	Subject string
}

// Providers is what the platform owner's providers can carry right now.
type Providers struct {
	Email bool   `json:"email"`
	SMS   string `json:"sms"` // "twilio" | "sns" | "" (none)
}

// APIDeps are the API's seams.
type APIDeps struct {
	Store Store
	// Authz resolves the caller; write=true for a change or a test send. It
	// writes the refusal itself and returns false.
	Authz func(w http.ResponseWriter, r *http.Request, write bool) (Principal, bool)
	// Providers reports what the platform can deliver (optional).
	Providers func() Providers
	// Routing is the static "what reaches which kind" table shown with the
	// list (optional; the security notifier's routes).
	Routing any
	// Test sends one test message to one contact of tenant. Required for the
	// test route (nil answers 503).
	Test func(ctx context.Context, tenant string, c Contact) error
	// Audit records a change (optional). detail never carries the address.
	Audit func(r *http.Request, action string, detail map[string]any)
	// LogError records an internal failure (optional; never an address).
	LogError   func(msg string, fields map[string]any)
	Now        func() time.Time
	WriteJSON  func(w http.ResponseWriter, status int, v any)
	WriteError func(w http.ResponseWriter, status int, err error)
}

// API serves the routes above.
type API struct {
	d APIDeps

	mu       sync.Mutex
	lastTest map[string]time.Time   // contact id → last test send
	tenantTx map[string][]time.Time // tenant → test sends inside the hour
}

// Test-send bounds (§9: a test is a real, possibly billable message).
const (
	testPerContactEvery = 30 * time.Second
	testPerTenantHour   = 10
	testMapMax          = 10000
	maxBody             = 4 << 10
	opTimeout           = 15 * time.Second
	testTimeout         = 75 * time.Second
	PathBase            = "/api/notify/alert-contacts"
)

// NewAPI validates the deps.
func NewAPI(d APIDeps) (*API, error) {
	if d.Store == nil || d.Authz == nil || d.WriteJSON == nil || d.WriteError == nil {
		return nil, errors.New("alertcontacts: Store, Authz, WriteJSON and WriteError are required")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	return &API{d: d, lastTest: map[string]time.Time{}, tenantTx: map[string][]time.Time{}}, nil
}

var errNoContact = errors.New("no such contact")

// HandleCollection serves GET/POST on the collection.
func (a *API) HandleCollection(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.list(w, r)
	case http.MethodPost:
		a.create(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		a.d.WriteError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

// HandleItem serves one contact and its test.
func (a *API) HandleItem(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, PathBase+"/")
	id, verb, _ := strings.Cut(rest, "/")
	switch {
	case verb == "" && r.Method == http.MethodGet:
		a.get(w, r, id)
	case verb == "" && r.Method == http.MethodPut:
		a.update(w, r, id)
	case verb == "" && r.Method == http.MethodDelete:
		a.remove(w, r, id)
	case verb == "test" && r.Method == http.MethodPost:
		a.test(w, r, id)
	case verb == "" || verb == "test":
		a.d.WriteError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	default:
		a.d.WriteError(w, http.StatusNotFound, errNoContact)
	}
}

// ListView is the collection payload.
type ListView struct {
	Contacts  []Contact      `json:"contacts"`
	Providers Providers      `json:"providers"`
	Limits    map[string]int `json:"limits"`
	Routing   any            `json:"routing,omitempty"`
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	p, ok := a.d.Authz(w, r, false)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	cs, err := a.d.Store.List(ctx, p.Tenant, p.Cross)
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the contacts could not be read"))
		return
	}
	v := ListView{Contacts: cs, Limits: map[string]int{KindEmail: MaxEmail, KindSMS: MaxSMS}, Routing: a.d.Routing}
	if a.d.Providers != nil {
		v.Providers = a.d.Providers()
	}
	a.d.WriteJSON(w, http.StatusOK, v)
}

// writeTenant is the tenant a write is stamped with: the caller's own, never a
// cross (all-tenants) scope.
func writeTenant(p Principal) (string, bool) {
	if p.Cross {
		return "", false
	}
	return CustomerTenant(p.Tenant)
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	if r.Body == nil {
		return errors.New("a JSON body is required")
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(v); err != nil {
		return errors.New("the body is not valid JSON")
	}
	return nil
}

func (a *API) writeStoreError(w http.ResponseWriter, err error) {
	var ve *ValidationError
	switch {
	case errors.As(err, &ve):
		a.d.WriteError(w, http.StatusBadRequest, ve)
	case errors.Is(err, ErrLimit), errors.Is(err, ErrDuplicate):
		a.d.WriteError(w, http.StatusConflict, err)
	case errors.Is(err, ErrTenant):
		a.d.WriteError(w, http.StatusBadRequest, err)
	default:
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the contact could not be saved"))
	}
}

func (a *API) audit(r *http.Request, action string, c Contact) {
	if a.d.Audit != nil {
		a.d.Audit(r, action, map[string]any{"contact_id": c.ID, "kind": c.Kind, "tenant": c.TenantID})
	}
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	p, ok := a.d.Authz(w, r, true)
	if !ok {
		return
	}
	tenant, ok := writeTenant(p)
	if !ok {
		a.d.WriteError(w, http.StatusBadRequest, ErrTenant)
		return
	}
	var in Input
	if err := decode(w, r, &in); err != nil {
		a.d.WriteError(w, http.StatusBadRequest, err)
		return
	}
	c, err := FromInput(in)
	if err != nil {
		a.writeStoreError(w, err)
		return
	}
	id, err := NewID()
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the contact could not be saved"))
		return
	}
	now := a.d.Now().UTC()
	c.ID, c.TenantID, c.CreatedAt, c.UpdatedAt = id, tenant, now, now
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	if err := a.d.Store.Create(ctx, tenant, c); err != nil {
		a.writeStoreError(w, err)
		return
	}
	a.audit(r, "alert_contact.create", c)
	a.d.WriteJSON(w, http.StatusCreated, c)
}

// own loads a contact the caller may WRITE: its own tenant's, else not found.
func (a *API) own(ctx context.Context, p Principal, id string) (string, Contact, bool, error) {
	tenant, ok := writeTenant(p)
	if !ok || !ValidID(id) {
		return "", Contact{}, false, nil
	}
	c, found, err := a.d.Store.Get(ctx, tenant, false, id)
	if err != nil || !found || c.TenantID != tenant {
		return "", Contact{}, false, err
	}
	return tenant, c, true, nil
}

func (a *API) get(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := a.d.Authz(w, r, false)
	if !ok {
		return
	}
	if !ValidID(id) {
		a.d.WriteError(w, http.StatusNotFound, errNoContact)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	c, found, err := a.d.Store.Get(ctx, p.Tenant, p.Cross, id)
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the contact could not be read"))
		return
	}
	if !found {
		a.d.WriteError(w, http.StatusNotFound, errNoContact)
		return
	}
	a.d.WriteJSON(w, http.StatusOK, c)
}

func (a *API) update(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := a.d.Authz(w, r, true)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	tenant, cur, found, err := a.own(ctx, p, id)
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the contact could not be read"))
		return
	}
	if !found {
		a.d.WriteError(w, http.StatusNotFound, errNoContact)
		return
	}
	var in Input
	if err := decode(w, r, &in); err != nil {
		a.d.WriteError(w, http.StatusBadRequest, err)
		return
	}
	next, err := ApplyInput(cur, in)
	if err != nil {
		a.writeStoreError(w, err)
		return
	}
	next.UpdatedAt = a.d.Now().UTC()
	ok, err = a.d.Store.Update(ctx, tenant, next)
	if err != nil {
		a.writeStoreError(w, err)
		return
	}
	if !ok {
		a.d.WriteError(w, http.StatusNotFound, errNoContact)
		return
	}
	a.audit(r, "alert_contact.update", next)
	a.d.WriteJSON(w, http.StatusOK, next)
}

func (a *API) remove(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := a.d.Authz(w, r, true)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	tenant, cur, found, err := a.own(ctx, p, id)
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the contact could not be read"))
		return
	}
	if !found {
		a.d.WriteError(w, http.StatusNotFound, errNoContact)
		return
	}
	deleted, err := a.d.Store.Delete(ctx, tenant, id)
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the contact could not be removed"))
		return
	}
	if !deleted {
		a.d.WriteError(w, http.StatusNotFound, errNoContact)
		return
	}
	a.audit(r, "alert_contact.delete", cur)
	a.d.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// allowTest applies the test-send bounds.
func (a *API) allowTest(tenant, id string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if last, ok := a.lastTest[id]; ok && now.Sub(last) < testPerContactEvery {
		return false
	}
	kept := a.tenantTx[tenant][:0]
	for _, t := range a.tenantTx[tenant] {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	if len(kept) >= testPerTenantHour {
		a.tenantTx[tenant] = kept
		return false
	}
	if len(a.lastTest) >= testMapMax {
		a.lastTest = map[string]time.Time{}
	}
	if len(a.tenantTx) >= testMapMax {
		a.tenantTx = map[string][]time.Time{}
	}
	a.lastTest[id] = now
	a.tenantTx[tenant] = append(kept, now)
	return true
}

func (a *API) test(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := a.d.Authz(w, r, true)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), testTimeout)
	defer cancel()
	tenant, c, found, err := a.own(ctx, p, id)
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the contact could not be read"))
		return
	}
	if !found {
		a.d.WriteError(w, http.StatusNotFound, errNoContact)
		return
	}
	if a.d.Test == nil {
		a.d.WriteError(w, http.StatusServiceUnavailable, errors.New("test sends are not available"))
		return
	}
	now := a.d.Now().UTC()
	if !a.allowTest(tenant, c.ID, now) {
		w.Header().Set("Retry-After", "30")
		a.d.WriteError(w, http.StatusTooManyRequests, errors.New("too many test messages — wait a moment and try again"))
		return
	}
	sendErr := a.d.Test(ctx, tenant, c)
	if err := a.d.Store.RecordTest(ctx, tenant, c.ID, now, sendErr == nil); err != nil && a.d.LogError != nil {
		// The send outcome is what the caller asked for; the stamp is a nicety.
		a.d.LogError("the test-send stamp could not be saved", map[string]any{"contact_id": c.ID, "error": err.Error()})
	}
	a.audit(r, "alert_contact.test", c)
	if sendErr != nil {
		var ve *ValidationError
		if errors.As(sendErr, &ve) {
			a.d.WriteError(w, http.StatusConflict, ve)
			return
		}
		// Never the provider's text: it can echo the address or account detail.
		a.d.WriteError(w, http.StatusBadGateway, errors.New("the test message could not be sent — check Platform → Notifications, or ask your platform administrator"))
		return
	}
	a.d.WriteJSON(w, http.StatusOK, map[string]any{"status": "sent"})
}
