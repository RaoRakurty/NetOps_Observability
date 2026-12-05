// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

// http.go — the Security → Notifications API.
//
//	GET  /api/security/notifications/policy              the class × delivery matrix and the policy numbers
//	GET  /api/security/notifications/episodes             the caller's OWN tenant's episodes (?state=open|resolved)
//	GET  /api/security/notifications/episodes/{id}        one episode; another tenant's id answers 404
//	POST /api/security/notifications/episodes/{id}/ack    acknowledge, with an optional {"note": "…"}; another tenant's id answers 404
//
// §3a: the tenant is the PRINCIPAL's, never a body or query value; a non-cross
// caller is answered from its own tenant only (the PG store additionally runs
// under the tenant_iso FORCE policy). The ack body is read for its note only
// (bounded, control characters stripped); any tenant in it is ignored.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Principal is the authorised caller, resolved by the composition root.
type Principal struct {
	Tenant  string
	Cross   bool
	Subject string
	// Deny is the operator-visibility restriction: a denied read answers empty,
	// a denied write is refused. ExcludeTenants are the restricted tenants a
	// cross (operator) caller never sees.
	Deny           bool
	ExcludeTenants []string
	// CanSeeUsernames is the username gate (owner decision 2026-12-03): an
	// administrator or the Auditor reads an acknowledger's name; everyone else
	// reads MaskedActor. Resolved by the composition root (canSeeUsernames).
	CanSeeUsernames bool
}

// MaskedActor is how an acknowledger reads for a caller behind the username
// gate, and for a person the caller may not see (another workspace's account,
// a removed one). A raw principal id is never returned.
const MaskedActor = "a user"

// visible applies the operator restriction to a row a scope returned.
func (p Principal) visible(e Episode) bool {
	for _, t := range p.ExcludeTenants {
		if strings.EqualFold(strings.TrimSpace(t), e.TenantID) {
			return false
		}
	}
	return true
}

// APIDeps are the API's seams.
type APIDeps struct {
	Notifier *Notifier
	// Authz resolves the caller; write=true for the ack. It writes the refusal
	// itself and returns false.
	Authz      func(w http.ResponseWriter, r *http.Request, write bool) (Principal, bool)
	WriteJSON  func(w http.ResponseWriter, status int, v any)
	WriteError func(w http.ResponseWriter, status int, err error)
	// ActorName resolves an acknowledger's principal id to the name an allowed
	// caller reads, or "" when that person is outside the caller's scope or no
	// longer exists (optional; nil reads MaskedActor for everyone).
	ActorName func(r *http.Request, id string) string
	// ConfiguredLanes reports which lanes (LaneChat, LanePaging, LaneEmail,
	// LaneSMS) ONE tenant has configured right now, for the policy view
	// (optional; nil shows none). Called with the caller's own tenant only.
	ConfiguredLanes func(tenant string) []string
}

// API serves the routes above.
type API struct{ d APIDeps }

// NewAPI validates the deps.
func NewAPI(d APIDeps) (*API, error) {
	if d.Notifier == nil || d.Authz == nil || d.WriteJSON == nil || d.WriteError == nil {
		return nil, errors.New("secnotify: Notifier, Authz, WriteJSON and WriteError are required")
	}
	return &API{d: d}, nil
}

const (
	pathPolicy   = "/api/security/notifications/policy"
	pathEpisodes = "/api/security/notifications/episodes"
	apiMaxList   = 500
)

var errNoEpisode = errors.New("no such notification episode")

// PolicyView is the policy page's payload.
type PolicyView struct {
	Types  []ObservationType              `json:"types"`
	Matrix map[string]map[string][]string `json:"matrix"` // severity → delivery → type ids
	Config Config                         `json:"config"`
	Timing map[string]int                 `json:"timing_seconds"`
	Notes  []string                       `json:"notes"`
	// Routes is which destinations each message reaches; Configured is which
	// of those lanes the CALLER's workspace has set up (empty for the
	// all-workspaces view).
	Routes     []Route  `json:"routes"`
	Configured []string `json:"configured_lanes"`
}

// HandlePolicy serves GET …/policy.
func (a *API) HandlePolicy(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		a.d.WriteError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	p, ok := a.d.Authz(w, r, false)
	if !ok {
		return
	}
	configured := []string{}
	if t, scoped := scopeOf(p); scoped && !p.Cross && a.d.ConfiguredLanes != nil {
		configured = append(configured, a.d.ConfiguredLanes(t)...)
	}
	cfg := a.d.Notifier.Config()
	types := Registry()
	matrix := map[string]map[string][]string{}
	for _, t := range types {
		add := func(c Class, id string) {
			if matrix[c.Severity] == nil {
				matrix[c.Severity] = map[string][]string{}
			}
			matrix[c.Severity][c.Delivery] = append(matrix[c.Severity][c.Delivery], id)
		}
		add(t.Class, t.ID)
	}
	a.d.WriteJSON(w, http.StatusOK, PolicyView{
		Types: types, Matrix: matrix, Config: cfg, Routes: Routes(), Configured: configured,
		Timing: map[string]int{
			"gather": int(cfg.Gather / time.Second), "fleet_window": int(cfg.FleetWindow / time.Second),
			"flap_window": int(cfg.FlapWindow / time.Second), "event_close_after": int(cfg.EventCloseAfter / time.Second),
		},
		Notes: []string{
			"Critical goes out immediately on every configured destination — Slack, Teams, PagerDuty, email and SMS contacts; warning goes to chat and email immediately or to the daily digest; info is shown in Correlix and reaches the digest only when it persists or spans many devices.",
			"Changes are held while the device is in a maintenance window; what is still failing when the window closes is sent as left behind after the window.",
			"A critical advisory (vendor Critical, CVSS 9 or more, or known exploited) that matches the software version of one of your devices is a critical alert; the feature check adds evidence, and only a check that proves the vulnerable feature absent keeps it to the digest.",
			"Usernames are never sent: a change by a device account says it was made by a device user.",
			"Per-tenant overrides are not available yet.",
		},
	})
}

// HandleEpisodes serves the collection.
func (a *API) HandleEpisodes(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		a.d.WriteError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	p, ok := a.d.Authz(w, r, false)
	if !ok {
		return
	}
	state := r.URL.Query().Get("state")
	if state != "" && state != StateOpen && state != StateResolved {
		a.d.WriteError(w, http.StatusBadRequest, errors.New("state must be open or resolved"))
		return
	}
	limit := apiMaxList
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			a.d.WriteError(w, http.StatusBadRequest, errors.New("limit must be a positive integer"))
			return
		}
		limit = min(n, apiMaxList)
	}
	tenant, scoped := scopeOf(p)
	if !scoped {
		a.d.WriteJSON(w, http.StatusOK, map[string]any{"episodes": []Episode{}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	eps, err := a.d.Notifier.d.Store.List(ctx, tenant, p.Cross, Filter{State: state, Limit: limit})
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the notification state could not be read"))
		return
	}
	out := make([]Episode, 0, len(eps))
	for _, e := range eps {
		if p.visible(e) {
			out = append(out, a.present(r, p, e))
		}
	}
	a.d.WriteJSON(w, http.StatusOK, map[string]any{"episodes": out})
}

// HandleEpisode serves one episode and its ack.
func (a *API) HandleEpisode(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, pathEpisodes+"/")
	id, verb, _ := strings.Cut(rest, "/")
	switch {
	case verb == "" && r.Method == http.MethodGet:
		a.getEpisode(w, r, id)
	case verb == "ack" && r.Method == http.MethodPost:
		a.ackEpisode(w, r, id)
	case verb == "" || verb == "ack":
		a.d.WriteError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	default:
		a.d.WriteError(w, http.StatusNotFound, errNoEpisode)
	}
}

// scopeOf maps a principal to its store scope; false means answer nothing.
func scopeOf(p Principal) (string, bool) {
	if p.Deny {
		return "", false
	}
	if p.Cross {
		return "", true
	}
	t, ok := customerTenant(p.Tenant)
	return t, ok
}

func (a *API) getEpisode(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := a.d.Authz(w, r, false)
	if !ok {
		return
	}
	tenant, scoped := scopeOf(p)
	if !scoped || !validEpisodeID(id) {
		a.d.WriteError(w, http.StatusNotFound, errNoEpisode)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	ep, found, err := a.d.Notifier.d.Store.Get(ctx, tenant, p.Cross, id)
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the notification state could not be read"))
		return
	}
	if !found || !p.visible(ep) {
		a.d.WriteError(w, http.StatusNotFound, errNoEpisode)
		return
	}
	a.d.WriteJSON(w, http.StatusOK, a.present(r, p, ep))
}

func (a *API) ackEpisode(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := a.d.Authz(w, r, true)
	if !ok {
		return
	}
	if p.Deny {
		a.d.WriteError(w, http.StatusForbidden, errors.New("this workspace's security notifications are not visible to the platform operator"))
		return
	}
	tenant, scoped := scopeOf(p)
	if !scoped || !validEpisodeID(id) {
		a.d.WriteError(w, http.StatusNotFound, errNoEpisode)
		return
	}
	note, err := readAckNote(w, r)
	if err != nil {
		a.d.WriteError(w, http.StatusBadRequest, err)
		return
	}
	ep, found, err := a.d.Notifier.Ack(r.Context(), tenant, p.Cross, id, p.Subject, note, p.visible)
	if err != nil {
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the acknowledgement could not be saved"))
		return
	}
	if !found {
		a.d.WriteError(w, http.StatusNotFound, errNoEpisode)
		return
	}
	a.d.WriteJSON(w, http.StatusOK, a.present(r, p, ep))
}

// Ack records who acknowledged an episode. The write goes to the episode's OWN
// tenant (read back from a scope the caller can see), never to a tenant the
// request names.
func (n *Notifier) Ack(ctx context.Context, tenant string, cross bool, id, by, note string, visible func(Episode) bool) (Episode, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	n.mu.Lock()
	defer n.mu.Unlock()
	ep, found, err := n.d.Store.Get(ctx, tenant, cross, id)
	if err != nil || !found {
		return Episode{}, found, err
	}
	if visible != nil && !visible(ep) {
		return Episode{}, false, nil
	}
	owner, ok := customerTenant(ep.TenantID)
	if !ok {
		return Episode{}, false, nil
	}
	ep.AckedBy, ep.AckedAt, ep.AckNote = clean(by, 128), n.now(), clean(note, maxAckNote)
	if err := n.put(ctx, owner, ep); err != nil {
		return Episode{}, false, err
	}
	return ep, true, nil
}

// maxAckNote bounds an acknowledgement note.
const maxAckNote = 500

// readAckNote reads the optional {"note": "…"} body (bounded). An empty body
// is a plain acknowledgement.
func readAckNote(w http.ResponseWriter, r *http.Request) (string, error) {
	if r.Body == nil {
		return "", nil
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err != nil {
		return "", errors.New("the acknowledgement body is too large")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return "", nil
	}
	var in struct {
		Note string `json:"note"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", errors.New("the acknowledgement body is not valid JSON")
	}
	return in.Note, nil
}

// present applies the username gate to an episode on its way out: the stored
// acknowledger is a principal id, and it leaves as a name (an allowed caller,
// a person inside the caller's scope) or as MaskedActor — never as the id.
func (a *API) present(r *http.Request, p Principal, e Episode) Episode {
	id := strings.TrimSpace(e.AckedBy)
	if id == "" {
		e.AckedBy = ""
		return e
	}
	e.AckedBy = MaskedActor
	if p.CanSeeUsernames && a.d.ActorName != nil {
		if n := clean(a.d.ActorName(r, id), 128); n != "" && n != id {
			e.AckedBy = n
		}
	}
	return e
}
