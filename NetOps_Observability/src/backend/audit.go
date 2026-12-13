// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC-4122 v5 name-based UUIDs (identity, not cryptography)
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"netops/backend/internal/audit"
	"netops/backend/internal/changeledger"
	"netops/backend/internal/platformdb"
	"netops/backend/internal/rbac"
	"netops/backend/internal/tenantlocator"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"netops/backend/internal/httppage"
)

// randHex mints a crypto-random lowercase-hex id of nBytes entropy. Used across
// the root package for event/record ids (it lived in refresh.go until the
// refresh store moved to internal/session, which keeps its own copy).
// randID is a 32-hex (16-byte) crypto-random object id — re-homed from
// saved.go when that store moved; the package keeps its own copy.
func randID() string { return randHex(16) }

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b) // crypto/rand.Read cannot fail (Go 1.24+ aborts instead)
	return hex.EncodeToString(b)
}

// audit.go — a tamper-evident-ish append-only audit trail (Phase 3).
//
// Rather than instrument every handler, the trail is captured at ONE chokepoint:
// a middleware that runs after withAuth (so the principal is known) and records
// every mutating request and every authorization denial — who, what, when,
// tenant, and the decision (derived from the response status). This guarantees a
// new endpoint is audited automatically, the same way the central Authorize()
// guarantees it's access-controlled.
//
// /api/audit is itself tenant-scoped: the platform owner sees all events; a
// tenant admin sees only its own tenant's. before/after field-level diffs are a
// future enhancement (would need per-handler hooks); this records the action and
// outcome, which is the who/what/when/tenant/decision enterprises require.

// normTenant lowercases/trims a tenant id — main's copy (the audit store moved
// to internal/audit, which keeps its own strict-compare helper).
func normTenant(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

// internal/audit wiring: source-compat shims + the backend selector.
type (
	AuditEvent = audit.Event
	auditQuery = audit.Query
	auditRepo  = audit.Repo
)

const auditMergeCeiling = audit.MergeCeiling

func clampAuditLimit(n int) int { return audit.ClampLimit(n) }

// newAuditStore selects the audit backend: per-row RLS pg under
// STORE_BACKEND=postgres, else the bounded file ring.
func newAuditStore(path string) (auditRepo, error) {
	if ps, ok := platformdb.ActivePG(); ok {
		return audit.NewPGStore(ps.DB(), logError), nil
	}
	// Tracker 235: the file ring is shared by every authenticated request and
	// spans hours, so platform-global config changes get their own separately
	// bounded trail beside it. The env READ stays here (the ParseRetentionDays
	// precedent); the package owns the defaults and the ceiling.
	policy := audit.ParseTrailPolicy(os.Getenv(audit.EnvTrailDays), os.Getenv(audit.EnvTrailMaxEvents))
	store, err := audit.NewFileStore(path, platformKV{}, audit.WithTrailPolicy(policy))
	if err != nil {
		return nil, err
	}
	// The horizon is stated at boot. A retention bound nobody can read is
	// indistinguishable from no bound at all — and the whole point of this
	// trail is that an operator can rely on how far back it reaches.
	st := store.TrailStats()
	logInfo("audit", "platform config-change trail", map[string]any{
		"retention_days": policy.Days, "max_events": policy.MaxEvents,
		"retained": st.Kept, "oldest": st.Oldest.Format(time.RFC3339),
		"request_ring_events": audit.MaxEvents,
	})
	return store, nil
}

// Audit methods for reads that carry their own record. They are not HTTP verbs:
// the POST behind a log search is a read, and the correlation spine must not see
// it as a change (auditSignalWorthy).
const (
	auditMethodLogRead = "LOG_READ"
	auditMethodConsole = "CONSOLE"
)

func auditDecision(status int) string {
	switch {
	case status == http.StatusUnauthorized, status == http.StatusForbidden, status == http.StatusNotFound:
		return "deny"
	case status >= 400:
		return "error"
	default:
		return "allow"
	}
}

// auditAttachment returns the file name of a response sent as an attachment.
func auditAttachment(h http.Header) (string, bool) {
	disposition, params, err := mime.ParseMediaType(h.Get("Content-Disposition"))
	if err != nil || disposition != "attachment" {
		return "", false
	}
	return params["filename"], true
}

// auditedPath: the API, plus the per-tenant SSO doors, which live outside /api/.
func auditedPath(p string) bool {
	if strings.HasPrefix(p, "/api/") {
		return true
	}
	_, _, _, _, ok := tenantlocator.ParseCallbackPath(p)
	return ok
}

// withAudit records every mutating API request, every denial and every document
// handed out (owner 2026-12-13: the trail covers what a signed-in person does).
// Reads must run AFTER withAuth so the principal is in context. A GET that only
// feeds a page is not recorded (too noisy); GET denials are (probing). A
// download is recognised by its attachment header, so a new one is recorded
// without anyone remembering to; a handler whose own record says more calls
// audit.MarkRecorded, and one that serves a document inline sets Note.Document.
func (s *server) withAudit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		// The handler names the object it changed into this slot
		// (changeledger.SetTarget); the change ledger records only mutations
		// whose target is known.
		slotCtx, slot := changeledger.WithTargetSlot(r.Context())
		slotCtx, noteSlot := audit.WithNoteSlot(slotCtx)
		next.ServeHTTP(rec, r.WithContext(slotCtx))

		if s.audit == nil || !auditedPath(r.URL.Path) {
			return
		}
		note, recorded := noteSlot.Read()
		mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		denied := auditDecision(rec.status) == "deny"
		method, detail := r.Method, note.Detail
		if !mutating && !denied {
			file, attached := auditAttachment(rec.Header())
			if recorded || rec.status >= http.StatusMultipleChoices || (!attached && !note.Document) {
				return // page data, or a download its handler already recorded
			}
			method = audit.MethodDownload
			if detail == nil {
				detail = map[string]any{"action": "download", "file": file}
			}
		}
		// Log search is a read that happens to POST, and its handler writes the
		// record that matters, with the query and the row count (auditLogSearch).
		// A second path-only row per search would only bury it. Anything the
		// handler did not get to record, a refusal or a failure, still lands here.
		if r.URL.Path == "/api/logs/search" && rec.status < http.StatusBadRequest {
			return
		}
		// Don't recurse on reads of the trail itself.
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/audit") {
			return
		}
		claims, _ := userFrom(r.Context())
		tenant, cross := principalTenant(claims)
		if claims.Sub == "" && note.Tenant != "" {
			tenant, cross = normTenant(note.Tenant), false
		}
		// The ELEVATED grant in force, if any (elevation providers, 2026-09-07).
		// Recorded on every row so the trail answers "what did that JIT grant
		// actually do" by filtering on one id, instead of correlating
		// timestamps by hand. Read-only lookup of an in-memory store; nil
		// bindings / no elevation configured leave both fields blank, which is
		// exactly what every deployment that has not opted in records.
		bindingID := ""
		if claims.Sub != "" {
			if b, held := s.activeElevation(r, claims.Sub, claims.Tenant); held {
				bindingID = b.ID
			}
		}
		s.audit.Record(AuditEvent{
			Actor:     claims.Sub,
			Tenant:    tenant,
			Cross:     cross,
			BindingID: bindingID,
			SessionID: claims.Sid,
			Method:    method,
			// Masked: a DENIED request on a capability-link route still carries
			// the token in its path, and this trail is persisted to Postgres and
			// readable by admins. A forged-or-expired token is exactly what an
			// attacker probes with — recording it verbatim hands a reader the
			// candidate. Same helper the request log uses.
			Path:     maskCapabilityTokenPath(r.URL.Path),
			Status:   rec.status,
			Decision: auditDecision(rec.status),
			Remote:   auditClientIP(r),
			Detail:   detail,
		})
		s.auditToChangeLedger(r, claims.Sub, tenant, cross, rec.status, slot)
	})
}

// auditToChangeLedger hands an audited request whose handler named its target
// to the change ledger (Iris N-D2, correlix_audit). Non-blocking: the producer
// queues it, and skips — counted — anything that is not a tenant's change.
func (s *server) auditToChangeLedger(r *http.Request, actor, tenant string, cross bool, status int, slot *changeledger.TargetSlot) {
	target, ok := slot.Get()
	if !ok || s.changeLedger == nil {
		return
	}
	site := ""
	if target.Kind == "device" && !cross {
		if b, found := s.deviceSites.Get(tenant, false, target.ID); found {
			site = b.Site
		}
	}
	s.changeLedger.EnqueueAudit(changeledger.AuditMutation{
		Tenant: tenant, Cross: cross, Actor: actor, Method: r.Method,
		Path: maskCapabilityTokenPath(r.URL.Path), Status: status, At: time.Now().UTC(),
		Target: target, Site: site,
	})
}

func auditClientIP(r *http.Request) string {
	if trustProxy() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if i := strings.IndexByte(xff, ','); i >= 0 {
				return strings.TrimSpace(xff[:i])
			}
			return strings.TrimSpace(xff)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// auditScopedList returns the audit trail visible to the caller (PBAC Phase E,
// scoped audit visibility):
//   - platform owner → every event (cross);
//   - org-admin → events for ALL tenants in the org(s) it administers (queried
//     per-tenant and merged, so each read stays under its tenant's RLS — no
//     bypass, works for the file and Postgres backends alike);
//   - tenant admin → only its own tenant's events.
//
// Break-glass sessions are recorded like any other mutation, so they surface here.
func (s *server) auditScopedList(claims jwtClaims, q auditQuery) ([]AuditEvent, error) {
	tenant, cross := principalTenant(claims)
	if cross {
		return s.audit.List(tenant, true, q)
	}
	// Org-admin: union of the tenants in the orgs it administers, plus its own.
	if tids := s.auditOrgTenants(claims, tenant); len(tids) > 0 {
		// Each per-tenant read must cover the caller's whole window
		// (Offset+Limit) before the merge-sort can pick the right slice —
		// asking each tenant for only Limit rows and then slicing would drop
		// rows that belong on the page. auditMergeCeiling bounds that, and
		// handleAudit refuses (400) rather than serving a short page beyond it.
		sub := q
		sub.Offset = 0
		sub.Limit = clampAuditLimit(q.Limit) + q.Offset
		if sub.Limit > auditMergeCeiling {
			sub.Limit = auditMergeCeiling
		}
		var merged []AuditEvent
		for _, tid := range tids {
			part, err := s.audit.List(tid, false, sub)
			if err != nil {
				// F-73: one tenant's read failing used to contribute zero rows
				// and vanish into the merge — an org-admin got a SHORT page that
				// looked complete. A partial audit answer is a wrong audit
				// answer; refuse the whole request.
				return nil, fmt.Errorf("audit read failed for tenant %s: %w", tid, err)
			}
			merged = append(merged, part...)
		}
		sort.Slice(merged, func(i, j int) bool { return merged[i].Time.After(merged[j].Time) })
		limit := clampAuditLimit(q.Limit)
		if q.Offset >= len(merged) {
			return nil, nil
		}
		end := q.Offset + limit
		if end > len(merged) {
			end = len(merged)
		}
		return merged[q.Offset:end], nil
	}
	return s.audit.List(tenant, false, q)
}

// auditScopedCount is auditScopedList's TRUE total under the same scope and
// window. Per-tenant rows are disjoint, so the org-admin total is the sum.
// Returns -1 when a backend could not answer — never 0, which on this surface
// would read as "no privileged actions occurred".
func (s *server) auditScopedCount(claims jwtClaims, q auditQuery) int {
	tenant, cross := principalTenant(claims)
	if cross {
		return s.audit.Count(tenant, true, q)
	}
	if tids := s.auditOrgTenants(claims, tenant); len(tids) > 0 {
		total := 0
		for _, tid := range tids {
			n := s.audit.Count(tid, false, q)
			if n < 0 {
				return -1
			}
			total += n
		}
		return total
	}
	return s.audit.Count(tenant, false, q)
}

// auditOrgTenants is the de-duplicated tenant set an org-admin may read, or nil
// when the caller is not an org-admin. Shared by the list and count paths so
// the two can never disagree about scope.
func (s *server) auditOrgTenants(claims jwtClaims, tenant string) []string {
	orgs := s.orgAdminOrgs(claims.Sub)
	if len(orgs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(tid string) {
		if tid == "" || seen[tid] {
			return
		}
		seen[tid] = true
		out = append(out, tid)
	}
	for _, org := range orgs {
		for _, t := range s.tenants.ListByOrg(org) {
			add(t.ID)
		}
	}
	add(tenant) // its own tenant, in case it's outside the administered orgs
	return out
}

// handleAudit serves the audit trail, scoped to the caller (Phase E). Admin-gated.
func (s *server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	claims, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	// F-57: `limit` used to be parsed with a discarded error and then silently
	// clamped, and a malformed `before`/`since` was silently dropped — so a SIEM
	// asking for a window it mistyped got the FULL newest page and read it as
	// the window. Every parameter is now applied as written or refused by name.
	if err := httppage.RejectUnknownQuery(r, "before", "since", "binding_id", "system"); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	page, err := httppage.Parse(r, audit.DefaultLimit, audit.MaxQueryLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	q := auditQuery{Limit: page.Limit, Offset: page.Offset}
	// before/since accept RFC3339 timestamps for keyset pagination + range
	// filtering ("?before=<ts of the last row you saw>" walks older pages).
	if v := r.URL.Query().Get("before"); v != "" {
		t, perr := time.Parse(time.RFC3339, v)
		if perr != nil {
			writeError(w, http.StatusBadRequest, errors.New("before must be an RFC3339 timestamp"))
			return
		}
		q.Before = t
	}
	if v := r.URL.Query().Get("since"); v != "" {
		t, perr := time.Parse(time.RFC3339, v)
		if perr != nil {
			writeError(w, http.StatusBadRequest, errors.New("since must be an RFC3339 timestamp"))
			return
		}
		q.Since = t
	}
	// binding_id narrows the trail to the actions taken under ONE elevated
	// grant. The tenant scope above is unchanged and still applies on top: a
	// tenant admin filtering by a binding id from another tenant gets its own
	// tenant's rows for that id, which is none (§3a — the filter narrows, it
	// never widens).
	if v := strings.TrimSpace(r.URL.Query().Get("binding_id")); v != "" {
		if len(v) > 256 {
			writeError(w, http.StatusBadRequest, errors.New("binding_id is too long"))
			return
		}
		q.BindingID = v
	}
	// system=hide leaves out accepted calls between Correlix's own services. The
	// default is the complete trail: a SIEM must get everything without asking.
	switch r.URL.Query().Get("system") {
	case "", "show":
	case "hide":
		q.HideSystem = true
	default:
		writeError(w, http.StatusBadRequest, errors.New("system must be show or hide"))
		return
	}
	// The org-admin merge path must materialise Offset+Limit rows per
	// administered tenant. Past the ceiling, say so — a short page here would
	// be indistinguishable from the end of the trail.
	if _, cross := principalTenant(claims); !cross && len(s.auditOrgTenants(claims, "")) > 0 &&
		q.Offset+q.Limit > auditMergeCeiling {
		writeError(w, http.StatusBadRequest, fmt.Errorf(
			"offset+limit must be <= %d for an org-scoped trail; walk older pages with ?before=<ts of the last row you saw>",
			auditMergeCeiling))
		return
	}
	// F-73: a failed query must NOT render as an empty trail. This is the one
	// endpoint where "no rows" is itself a security assertion — a SIEM reads it
	// as "no privileged actions occurred". 503 (not 500): the trail exists, we
	// just could not read it right now, and the caller should retry rather than
	// record a clean bill of health.
	events, err := s.auditScopedList(claims, q)
	if err != nil {
		logError("audit", "scoped list failed", map[string]any{"error": err.Error(), "user": claims.Sub})
		writeError(w, http.StatusServiceUnavailable,
			errors.New("audit trail is temporarily unreadable; this is NOT an empty trail — retry"))
		return
	}
	if events == nil {
		events = []AuditEvent{}
	}
	total := s.auditScopedCount(claims, q)
	httppage.LogTruncated("/api/audit", page, len(events), total)
	httppage.Write(w, "audit", s.auditNamed(claims, events), page, len(events), total)
}

// ── audit → signal-spine bridge (item 121: audit as an event-feed source) ────
//
// The unified event feed answers "what is the network doing"; the first NOC
// question during an incident is "what did a HUMAN change". Those records exist
// (this trail) but in a different substrate (file/PG) than the feed
// (ClickHouse corr_signals) — so the bridge mirrors every successfully-ALLOWED
// mutating action onto the spine as source='audit', kind='audit_change'
// (visible under class=changes next to config/adjacency/cloud changes).
// Denials and errors are NOT mirrored: they are recorded in the trail but they
// are not changes, and the feed's "what changed" answer must stay honest.
//
// The mirror is best-effort and asynchronous behind a BOUNDED queue (§9): the
// audit trail itself is the durable record — a full queue or a ClickHouse
// outage drops the MIRROR (counted + logged, §10), never blocks the request
// path and never loses the audit row. Tenant mapping: a scoped principal's
// action lands under its tenant (visible in that tenant's feed); a
// platform-owner/unauthenticated event lands untagged (tenant_id ''), which
// the strict row policy shows to the platform owner only — an owner action is
// never leaked into a tenant's feed.

// auditSignalQueueCap bounds the mirror queue (audit events are low-rate;
// hundreds of buffered events means ClickHouse is down, not that we're busy).
const auditSignalQueueCap = 512

type auditSignalBridge struct {
	inner   auditRepo
	queue   chan AuditEvent
	dropped int64 // updated atomically
}

// newAuditSignalBridge wraps the real store. No-op passthrough when ClickHouse
// is not configured (file-only deployments keep exactly the old behavior).
func newAuditSignalBridge(inner auditRepo) auditRepo {
	if envOr("CLICKHOUSE_URL", "") == "" {
		return inner
	}
	b := &auditSignalBridge{inner: inner, queue: make(chan AuditEvent, auditSignalQueueCap)}
	go b.run()
	return b
}

func (b *auditSignalBridge) List(tenant string, cross bool, q auditQuery) ([]AuditEvent, error) {
	return b.inner.List(tenant, cross, q)
}
func (b *auditSignalBridge) Count(tenant string, cross bool, q auditQuery) int {
	return b.inner.Count(tenant, cross, q)
}

func (b *auditSignalBridge) Record(e AuditEvent) {
	b.inner.Record(e) // the durable trail ALWAYS gets the event first
	b.mirror(e)
}

// RecordStrict propagates the durable trail's error (M19): the mirror is
// attempted only once the durable write succeeded — an event the trail refused
// must not surface in ClickHouse as if it were recorded.
func (b *auditSignalBridge) RecordStrict(e AuditEvent) error {
	if err := b.inner.RecordStrict(e); err != nil {
		return err
	}
	b.mirror(e)
	return nil
}

func (b *auditSignalBridge) mirror(e AuditEvent) {
	if !auditSignalWorthy(e) {
		return
	}
	select {
	case b.queue <- e:
	default:
		if n := atomic.AddInt64(&b.dropped, 1); n == 1 || n%100 == 0 {
			logWarn("audit.bridge", "signal mirror queue full — mirror dropped, audit trail unaffected",
				map[string]any{"dropped_total": n})
		}
	}
}

// auditInternalPrefix is the machine-to-machine surface: shared-secret,
// platform-global receivers that no person or tenant client calls (today the
// vmalert Alertmanager-v2 webhook, alertwebhook.Path). A delivery there is
// plumbing, not a change anyone made.
const auditInternalPrefix = audit.SystemPrefix

// auditSignalWorthy: only successfully-allowed mutations are changes. The
// synthetic methods some call sites use (e.g. "TRIAGE") count as mutating.
//
// Tracker 493 (2026-11-28): the /api/internal/ receivers are NOT mirrored.
// vmalert POSTs every evaluation's alerts (the always-firing AlertingHeartbeat
// included), ≈ 25k audit rows a day on the lab against ≈ 20 real changes, and
// every one landed in the platform owner's "What changed" feed (class=changes)
// under an empty tenant. The durable audit trail still records each request —
// only the change-feed mirror skips them (owner 2026-10-18: audit logs stay
// complete). The correlation engine never read these rows: the bridge writes
// corr_signals directly, not the bus the engine consumes.
func auditSignalWorthy(e AuditEvent) bool {
	if e.Decision != "allow" {
		return false
	}
	switch e.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, auditMethodLogRead, auditMethodConsole, audit.MethodDownload, audit.MethodLogin:
		return false
	}
	return !strings.HasPrefix(e.Path, auditInternalPrefix)
}

func (b *auditSignalBridge) run() {
	for e := range b.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		row, scope := auditSignalRow(e)
		if err := chInsertJSON(ctx, "netops.corr_signals", scope, []map[string]any{row}); err != nil {
			logWarn("audit.bridge", "signal mirror insert failed — audit trail unaffected", errf(err))
		}
		cancel()
	}
}

// auditSignalArea extracts the API area for the entity field: "/api/alerts/…"
// → "alerts". Bounded and shape-safe (path segments only).
func auditSignalArea(path string) string {
	p := strings.TrimPrefix(path, "/api/")
	if i := strings.IndexByte(p, '/'); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "api"
	}
	if len(p) > 64 {
		p = p[:64]
	}
	return p
}

// auditSignalRow maps one audit event to a corr_signals row. Deterministic
// signal_id (UUIDv5 over the event identity) keeps a retried insert idempotent
// — the same rule the Python producers follow.
func auditSignalRow(e AuditEvent) (row map[string]any, scope string) {
	ts := e.Time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tenant := ""
	if !e.Cross {
		tenant = normTenant(e.Tenant)
	}
	if tenant == TenantGlobal {
		tenant = "" // platform-owned, never a tenant literal on the spine
	}
	attrs := map[string]any{
		"actor":  e.Actor,
		"method": e.Method,
		"path":   e.Path,
		"status": e.Status,
	}
	attrsJSON, err := json.Marshal(attrs)
	if err != nil || len(attrsJSON) > 2048 {
		attrsJSON = []byte("{}")
	}
	scope = tenant
	if scope == "" {
		scope = "__all__" // deliberately platform-scoped write (visible choice)
	}
	return map[string]any{
		"tenant_id":      tenant,
		"signal_id":      uuidV5("audit|" + e.ID + "|" + e.Actor + "|" + e.Method + "|" + e.Path + "|" + strconv.FormatInt(ts.UnixNano(), 10)),
		"ts":             ts.UTC().Format("2006-01-02 15:04:05.000"),
		"source":         "audit",
		"kind":           "audit_change",
		"observer_id":    "platform-api",
		"observer_type":  "platform",
		"modality_class": "management_plane",
		"entity_type":    "service",
		"entity_id":      auditSignalArea(e.Path),
		"severity":       "info",
		"attrs":          string(attrsJSON),
	}, scope
}

// uuidV5 is RFC-4122 v5 (SHA-1, name-based) over a fixed platform namespace —
// minted by hand because the tree deliberately has no uuid dependency (§6).
func uuidV5(name string) string {
	// Namespace: a fixed random UUID minted for the audit bridge.
	ns := [16]byte{0x8e, 0x1f, 0x42, 0xb7, 0x5d, 0x0a, 0x4c, 0x39, 0x9b, 0x21, 0xd6, 0x44, 0x7a, 0x03, 0x5e, 0xc2}
	h := sha1.New() // #nosec G401 -- v5 UUID identity hashing per RFC 4122, not a security control
	h.Write(ns[:])
	h.Write([]byte(name))
	sum := h.Sum(nil)
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50 // version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// auditRow is an audit event as the API serves it: the stored event plus the
// names of the accounts it mentions. Newer local accounts and every SSO account
// are recorded by an opaque principal id, which names nobody to a reader. The
// stored row keeps only the id, which never changes; the name is resolved here.
type auditRow struct {
	AuditEvent
	ActorName string `json:"actor_name,omitempty"`
	// Account is the person a record is about when that is not the actor: the
	// account a refused sign-in was for, or who asked for a background capture.
	Account     string `json:"account,omitempty"`
	AccountName string `json:"account_name,omitempty"`
}

// auditNamed resolves names inside the event's own tenant only: an event never
// teaches a reader the name of an account of another tenant (§3a). The platform
// owner's cross view names everyone. The caller is an administrator already
// (requireAdmin), which is the role the username gate lets see names.
func (s *server) auditNamed(claims jwtClaims, events []AuditEvent) []auditRow {
	_, cross := principalTenant(claims)
	type key struct{ id, tenant string }
	seen := map[key]string{}
	name := func(id, tenant string) string {
		if id == "" || s.users == nil {
			return ""
		}
		k := key{id, normTenant(tenant)}
		if n, ok := seen[k]; ok {
			return n
		}
		n := ""
		if u, ok := s.users.Get(id); ok && (cross || normTenant(u.TenantID) == k.tenant) {
			n = accountDisplayName(u)
		}
		seen[k] = n
		return n
	}
	out := make([]auditRow, 0, len(events))
	for _, e := range events {
		row := auditRow{AuditEvent: e, ActorName: name(e.Actor, e.Tenant)}
		for _, k := range []string{"account", "actor"} {
			if id := asStr(e.Detail[k]); id != "" && id != e.Actor {
				row.Account, row.AccountName = id, name(id, e.Tenant)
				break
			}
		}
		out = append(out, row)
	}
	return out
}

// accountDisplayName is the name a person recognises, or "" when the account
// has none. A federated account's username is its opaque id and is never shown.
func accountDisplayName(u User) string {
	if n := strings.TrimSpace(u.DisplayName); n != "" {
		return n
	}
	if u.Username != "" && u.Username != u.ID {
		return u.Username
	}
	return strings.TrimSpace(u.Email)
}

// noteSignIn tells the trail which ACCOUNT a sign-in attempt was for. Only an
// account that exists is ever named: people type passwords into the name box,
// so an unknown name is recorded as exactly that and its text is dropped.
// The response is unchanged, so the trail (administrators only, in the
// account's own tenant) is not an account-existence oracle.
func noteSignIn(r *http.Request, u User, found bool, reason string) {
	detail := map[string]any{"action": "login"}
	if reason != "" {
		detail["action"], detail["reason"] = "login.refused", reason
	}
	n := audit.Note{Detail: detail}
	if found {
		detail["account"] = u.ID
		n.Tenant = u.TenantID
		if n.Tenant == "" {
			n.Tenant = TenantGlobal
		}
	}
	audit.SetNote(r.Context(), n)
}

// ssoRefusalReason maps a refusal to one of a closed set of words. The message
// itself can carry text the identity provider, or anyone who can open the
// callback URL, chose; that text is never stored.
func ssoRefusalReason(msg string) string {
	for _, k := range []struct{ prefix, reason string }{
		{"invalid SSO state", "invalid_state"},
		{"missing authorization code", "missing_code"},
		{"token exchange failed", "token_exchange_failed"},
		{"id token", "id_token_rejected"},
		{"multi-factor authentication is required", "mfa_required"},
		{"account disabled", "account_disabled"},
		{"this account is managed locally", "local_account"},
	} {
		if strings.HasPrefix(msg, k.prefix) {
			return k.reason
		}
	}
	return "refused"
}

// auditSSORefusal records a refused single sign-on. The browser is redirected,
// not answered with a 401, so the middleware cannot tell it from a success.
func (s *server) auditSSORefusal(r *http.Request, msg string) {
	if s.audit == nil {
		return
	}
	note := audit.NoteFrom(r.Context())
	detail := map[string]any{"action": "login.refused", "source": "sso", "reason": ssoRefusalReason(msg)}
	if id := asStr(note.Detail["account"]); id != "" {
		detail["account"] = id
	}
	s.audit.Record(AuditEvent{
		Tenant: normTenant(note.Tenant), Method: audit.MethodLogin, Path: "/login.sso",
		Status: http.StatusUnauthorized, Decision: "deny", Remote: auditClientIP(r), Detail: detail,
	})
}

// auditConsoleOpened records that the platform owner opened an embedded tool
// that the Correlix API cannot see into. The gate runs for every file such a
// page loads, so only a page load counts (Sec-Fetch-Dest, sent by every current
// browser), at most once a minute per person and tool.
func (s *server) auditConsoleOpened(r *http.Request, claims jwtClaims, path, action string) {
	if s.audit == nil || s.exportLimiter == nil {
		return
	}
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "", "document", "iframe":
	default:
		return
	}
	if !s.exportLimiter.AllowN("console:"+path+":"+claims.Sub, 1) {
		return
	}
	s.audit.Record(AuditEvent{
		Actor: claims.Sub, Tenant: TenantGlobal, Cross: true, SessionID: claims.Sid,
		Method: auditMethodConsole, Path: path, Status: http.StatusOK, Decision: "allow",
		Remote: auditClientIP(r), Detail: map[string]any{"action": action},
	})
}

// auditedConsole names the embedded tool a gate check is for. nginx sets the
// header from the request line of the page being opened; only these two values
// mean anything, so nothing a caller sends is ever stored.
func auditedConsole(originalURI string) (path, action string, ok bool) {
	switch {
	case strings.HasPrefix(originalURI, "/grafana/"):
		return "/grafana", "grafana.opened", true
	case strings.HasPrefix(originalURI, "/netbox/"):
		return "/netbox", "netbox.opened", true
	}
	return "", "", false
}

// auditChanges describes a change for the trail: each field's old and new value,
// secrets hidden. `before`/`after` are views built for the trail, nil for an
// object that was created / deleted. A change that cannot be described is still
// recorded, and says so.
func auditChanges(before, after any, secrets ...audit.Change) []audit.Change {
	out, err := audit.Changes(before, after)
	if err != nil {
		logWarn("audit", "a change could not be described", map[string]any{"error": err.Error()})
		out = []audit.Change{{Field: "details", New: "could not be described"}}
	}
	return append(out, secrets...)
}

// noteChange puts what a request changed on its audit record.
func noteChange(r *http.Request, action, target, name string, changes []audit.Change) {
	audit.SetNote(r.Context(), audit.Note{Detail: map[string]any{
		"action": action, "target": target, "target_name": name, "changes": changes}})
}

// auditUserView is the part of an account the trail may show.
func auditUserView(u User) map[string]any {
	return map[string]any{"username": u.Username, "role": u.Role, "email": u.Email,
		"display_name": u.DisplayName, "tenant_id": u.TenantID, "status": u.Status}
}

// auditRoleView is the part of a role the trail shows, levels in words.
func auditRoleView(r Role) map[string]any {
	perms := make(map[string]any, len(r.Permissions))
	for module, level := range r.Permissions {
		perms[module] = rbac.LevelName(level)
	}
	return map[string]any{"name": r.Name, "description": r.Description, "permissions": perms}
}

// auditRoleChange records a saved role against what it replaced.
func auditRoleChange(r *http.Request, before Role, existed bool, saved Role) {
	if !existed {
		noteChange(r, "role.created", saved.ID, saved.Name, auditChanges(nil, auditRoleView(saved)))
		return
	}
	noteChange(r, "role.updated", saved.ID, saved.Name, auditChanges(auditRoleView(before), auditRoleView(saved)))
}
