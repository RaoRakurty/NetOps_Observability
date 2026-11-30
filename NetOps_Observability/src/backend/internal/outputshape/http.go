// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

// http.go — the output-view HTTP surface.
//
//	GET    /api/tac/output-views          — this tenant's views + the limits
//	POST   /api/tac/output-views          — save a view (owner from the token)
//	POST   /api/tac/output-views/preview  — try an UNSAVED view on sample text
//	GET    /api/tac/output-views/{id}     — one view
//	PUT    /api/tac/output-views/{id}     — replace its content
//	DELETE /api/tac/output-views/{id}     — remove it
//
// §3a: views are per-tenant DATA. Every read and write resolves to ONE concrete
// tenant; a cross-tenant principal must scope into a tenant first. The owner is
// stamped from the TOKEN — the wire type has no tenant field, so a tenant in the
// body is a 400 from DisallowUnknownFields. Another tenant's id answers the same
// 404 an absent or malformed id does.
//
// §3 fail-closed at the boundary: unknown query parameters are refused, every
// body is bounded before it is decoded, unknown fields are rejected.
//
// THE PREVIEW STORES NOTHING and reads no stored view: it applies the CANDIDATE
// the operator is editing to text the operator pasted, through the same
// validator and the same engine a saved view goes through — so what "Try it"
// shows is what the saved view will do.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Gate is the abstract authorization gate the integrator maps onto RBAC.
type Gate int

const (
	// GateRead — listing and reading views, and previewing one.
	GateRead Gate = iota
	// GateWrite — saving, editing or deleting a view.
	GateWrite
)

// Principal is the resolved caller.
type Principal struct {
	Tenant  string
	Cross   bool
	Subject string
}

// Dialect is one platform a view may be narrowed to.
type Dialect struct {
	Slug    string `json:"dialect"`
	Display string `json:"display"`
}

// APIDeps are the surface's injected collaborators. Every one is required: a
// surface built from incomplete deps could read unscoped, so the constructor
// fails closed rather than filling a gap with a default.
type APIDeps struct {
	// Authz authorizes the caller and returns the resolved principal, having
	// written the error response itself when ok is false.
	Authz func(w http.ResponseWriter, r *http.Request, gate Gate) (Principal, bool)
	// Store is the per-tenant view store.
	Store Store
	// Dialects lists the platforms this deployment knows.
	Dialects func() []Dialect
	// Audit records a write. A view changes what an operator — and Iris —
	// reads of a device's output, so no change to one is silent (§10).
	Audit func(r *http.Request, p Principal, action string, fields map[string]any)
	// WriteJSON / WriteError are the platform's response writers.
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	// Now is the clock (the preview's budget is measured on it).
	Now func() time.Time
}

func (d APIDeps) validate() error {
	missing := []string{}
	for name, ok := range map[string]bool{
		"Authz": d.Authz != nil, "Store": d.Store != nil, "Dialects": d.Dialects != nil,
		"Audit": d.Audit != nil, "WriteJSON": d.WriteJSON != nil, "WriteError": d.WriteError != nil,
		"Now": d.Now != nil,
	} {
		if !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("outputshape: APIDeps missing required fields: %s", strings.Join(missing, ", "))
	}
	return nil
}

// API is the HTTP surface.
type API struct{ deps APIDeps }

// NewAPI builds the surface, failing CLOSED on incomplete deps.
func NewAPI(d APIDeps) (*API, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	return &API{deps: d}, nil
}

// The registered route strings.
const (
	CollectionPath = "/api/tac/output-views"
	ItemPath       = "/api/tac/output-views/"
	previewLeaf    = "preview"
	// PreviewPath is the preview route as the OpenAPI surface names it.
	PreviewPath = ItemPath + previewLeaf
)

// maxBody bounds a create/update/preview body before it is decoded: a view is a
// few KB, and the preview's sample is at most MaxSampleBytes.
const maxBody = MaxSampleBytes + 32<<10

// note is the standing rule, printed wherever views are listed.
const note = "A view changes how output reads on screen and in Iris. It never changes what was " +
	"collected: the TAC bundle always carries the output exactly as collected."

// ── plumbing ────────────────────────────────────────────────────────────────

func rejectUnknownQuery(r *http.Request) error {
	for k := range r.URL.Query() {
		if k != "as_tenant" {
			return fmt.Errorf("unknown query parameter %q (accepted: as_tenant)", clip(k, 32))
		}
	}
	return nil
}

// scoped resolves the caller to ONE concrete tenant (§3a) or writes the refusal.
func (a *API) scoped(w http.ResponseWriter, r *http.Request, gate Gate) (string, Principal, bool) {
	p, ok := a.deps.Authz(w, r, gate)
	if !ok {
		return "", Principal{}, false
	}
	t, err := concreteTenant(p.Tenant)
	if err != nil || p.Cross {
		a.deps.WriteError(w, http.StatusBadRequest, errors.New(
			"select a workspace to manage its output views (they are per-workspace data; cross-workspace access is refused)"))
		return "", Principal{}, false
	}
	return t, p, true
}

func (a *API) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		a.deps.WriteError(w, http.StatusBadRequest, errors.New("invalid output view payload"))
		return false
	}
	return true
}

func (a *API) validator() *Validator {
	slugs := []string{}
	for _, d := range a.deps.Dialects() {
		slugs = append(slugs, d.Slug)
	}
	return NewValidator(slugs)
}

// viewWire is the POST/PUT body. There is deliberately NO tenant, id, version
// or author field: identity is stamped by the store.
type viewWire struct {
	Name    string `json:"name"`
	Dialect string `json:"dialect"`
	Command string `json:"command"`
	Extract *struct {
		Pattern string `json:"pattern"`
		Fields  []struct {
			Group string `json:"group"`
			Label string `json:"label"`
		} `json:"fields"`
	} `json:"extract"`
	Redact []struct {
		Pattern string `json:"pattern"`
		Label   string `json:"label"`
	} `json:"redact"`
}

func (in viewWire) toView() View {
	v := View{Name: in.Name, Dialect: in.Dialect, Command: in.Command}
	if in.Extract != nil {
		ex := &Extract{Pattern: in.Extract.Pattern}
		for _, f := range in.Extract.Fields {
			ex.Fields = append(ex.Fields, Field{Group: f.Group, Label: f.Label})
		}
		v.Extract = ex
	}
	for _, r := range in.Redact {
		v.Redact = append(v.Redact, Redaction{Pattern: r.Pattern, Label: r.Label})
	}
	return v
}

func (a *API) writeInvalid(w http.ResponseWriter, res Validation) {
	a.deps.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": res.First(), "validation": res})
}

func (a *API) writeStoreErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, ErrFull), errors.Is(err, ErrDuplicate):
		a.deps.WriteError(w, http.StatusConflict, err)
	default:
		a.deps.WriteError(w, http.StatusInternalServerError, err)
	}
}

// ── GET|POST /api/tac/output-views ──────────────────────────────────────────

// HandleCollection serves the collection route.
func (a *API) HandleCollection(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	if err := rejectUnknownQuery(r); err != nil {
		a.deps.WriteError(w, http.StatusBadRequest, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.list(w, r)
	case http.MethodPost:
		a.create(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		a.deps.WriteError(w, http.StatusMethodNotAllowed, errors.New("GET or POST"))
	}
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	tenant, _, ok := a.scoped(w, r, GateRead)
	if !ok {
		return
	}
	views, err := a.deps.Store.List(r.Context(), tenant)
	if err != nil {
		a.deps.WriteError(w, http.StatusInternalServerError, err)
		return
	}
	a.deps.WriteJSON(w, http.StatusOK, map[string]any{
		"views":    views,
		"count":    len(views),
		"dialects": a.deps.Dialects(),
		"note":     note,
		"mask":     Mask,
		"limits": map[string]int{
			"views": MaxViewsPerTenant, "redactions": MaxRedactions, "fields": MaxFields,
			"pattern_bytes": MaxPatternBytes, "name_bytes": MaxNameBytes, "command_bytes": MaxCommandBytes,
			"label_bytes": MaxLabelBytes, "sample_bytes": MaxSampleBytes, "rows": MaxRows,
		},
	})
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	tenant, p, ok := a.scoped(w, r, GateWrite)
	if !ok {
		return
	}
	var in viewWire
	if !a.decode(w, r, &in) {
		return
	}
	v, res := a.validator().Validate(in.toView())
	if !res.OK {
		a.writeInvalid(w, res)
		return
	}
	v.TenantID = tenant // from the TOKEN, never the body
	v.CreatedBy = p.Subject
	out, err := a.deps.Store.Create(r.Context(), v)
	if err != nil {
		a.writeStoreErr(w, r, err)
		return
	}
	a.deps.Audit(r, p, "tac.output_view.create", map[string]any{
		"view_id": out.ID, "dialect": out.Dialect, "command": out.Command,
		"extracts": out.Extract != nil, "hides": len(out.Redact),
	})
	a.deps.WriteJSON(w, http.StatusCreated, map[string]any{"view": out, "validation": res})
}

// ── /api/tac/output-views/{id} and /preview ─────────────────────────────────

// HandleItem serves one view by id, and the preview verb.
func (a *API) HandleItem(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	if err := rejectUnknownQuery(r); err != nil {
		a.deps.WriteError(w, http.StatusBadRequest, err)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, ItemPath)
	if rest == previewLeaf {
		a.preview(w, r)
		return
	}
	if !ValidID(rest) {
		// A malformed id is a 404, not a 400: a 400 would confirm that a
		// well-formed id from another tenant is "the right shape".
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		tenant, _, ok := a.scoped(w, r, GateRead)
		if !ok {
			return
		}
		v, err := a.deps.Store.Get(r.Context(), tenant, rest)
		if err != nil {
			a.writeStoreErr(w, r, err)
			return
		}
		a.deps.WriteJSON(w, http.StatusOK, map[string]any{"view": v})
	case http.MethodPut:
		a.update(w, r, rest)
	case http.MethodDelete:
		a.remove(w, r, rest)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		a.deps.WriteError(w, http.StatusMethodNotAllowed, errors.New("GET, PUT or DELETE"))
	}
}

func (a *API) update(w http.ResponseWriter, r *http.Request, id string) {
	tenant, p, ok := a.scoped(w, r, GateWrite)
	if !ok {
		return
	}
	var in viewWire
	if !a.decode(w, r, &in) {
		return
	}
	v, res := a.validator().Validate(in.toView())
	if !res.OK {
		a.writeInvalid(w, res)
		return
	}
	v.TenantID = tenant
	out, err := a.deps.Store.Update(r.Context(), tenant, id, v)
	if err != nil {
		a.writeStoreErr(w, r, err)
		return
	}
	a.deps.Audit(r, p, "tac.output_view.update", map[string]any{
		"view_id": out.ID, "dialect": out.Dialect, "command": out.Command, "version": out.Version,
		"extracts": out.Extract != nil, "hides": len(out.Redact),
	})
	a.deps.WriteJSON(w, http.StatusOK, map[string]any{"view": out, "validation": res})
}

func (a *API) remove(w http.ResponseWriter, r *http.Request, id string) {
	tenant, p, ok := a.scoped(w, r, GateWrite)
	if !ok {
		return
	}
	if err := a.deps.Store.Delete(r.Context(), tenant, id); err != nil {
		a.writeStoreErr(w, r, err)
		return
	}
	a.deps.Audit(r, p, "tac.output_view.delete", map[string]any{"view_id": id})
	a.deps.WriteJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// previewWire is the "Try it" body: the candidate view, the text to try it on,
// and optionally the command the text came from (defaults to the view's own).
type previewWire struct {
	View    viewWire `json:"view"`
	Sample  string   `json:"sample"`
	Command string   `json:"command"`
}

func (a *API) preview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		a.deps.WriteError(w, http.StatusMethodNotAllowed, errors.New("POST only"))
		return
	}
	// The preview is a pure computation over the caller's own text: it reads
	// and stores nothing, so it needs authorization but not a tenant scope.
	if _, ok := a.deps.Authz(w, r, GateRead); !ok {
		return
	}
	var in previewWire
	if !a.decode(w, r, &in) {
		return
	}
	if len(in.Sample) > MaxSampleBytes {
		a.deps.WriteError(w, http.StatusBadRequest, fmt.Errorf("the sample is longer than %d KB", MaxSampleBytes>>10))
		return
	}
	v, res := a.validator().Validate(in.View.toView())
	if !res.OK {
		a.writeInvalid(w, res)
		return
	}
	v.ID, v.Version = "preview", 0
	cmd := strings.TrimSpace(in.Command)
	if cmd == "" {
		cmd = v.Command
	}
	out, err := Engine{Now: a.deps.Now}.Shape([]View{v}, v.Dialect, cmd, in.Sample)
	if err != nil {
		a.deps.WriteJSON(w, http.StatusOK, map[string]any{
			"validation": res, "withheld": true, "reason": WithheldReason(err),
		})
		return
	}
	a.deps.WriteJSON(w, http.StatusOK, map[string]any{"validation": res, "result": out, "applies": len(out.Applied) > 0})
}

// WithheldReason is the operator sentence for ErrWithheld.
func WithheldReason(err error) string {
	if errors.Is(err, ErrWithheld) {
		return "The view could not be applied in full, so nothing shaped is shown. " +
			"The output itself is unchanged."
	}
	return err.Error()
}
