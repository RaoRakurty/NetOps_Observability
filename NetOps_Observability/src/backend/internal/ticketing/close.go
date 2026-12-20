// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

// close.go — what happens to a filed ticket when its correlation object closes.
//
// An object closes when its evidence goes QUIET (the 900 s quiesce window) or
// when the engine's object cap evicts it. Neither is recovery (owner governance
// policy 1, 2026-12-20, superseding the page half of O11): silence, telemetry
// gaps and window expiry are never read as the fault having cleared.
//
//   - ServiceNow, Jira: ONE work note / comment saying the case is no longer
//     observed and that recovery was NOT verified. The ticket is never
//     resolved or closed by Correlix: a person closes it with a resolution code.
//   - PagerDuty: NOTHING. A closed object never resolves a page; the page stays
//     open until recovery is validated or a person resolves it. (The Events API
//     carries no notes, so there is no honest message to send instead.)
//   - Slack, Microsoft Teams: one "no longer observed" follow-up naming the
//     original problem. Incoming webhooks cannot thread or edit, so it is a
//     follow-up that carries the Problem ID of the original, never a new alert.
//
// WHEN. The engine closes an object after it went unseen for its quiesce
// window (CORR_QUIESCE_S, 900 s): a cause that flaps inside that window keeps
// the SAME object open, so it never reaches here. The close action waits a
// further settle window (DefaultCloseSettle, the same 900 s) measured from the
// closed version's write time, and re-reads the object's CURRENT state each
// sweep: an object that is not still closed when the window ends gets nothing.
//
// WHAT IT NEVER DOES. It never acts on a merged-away object (the survivor
// carries the problem forward and closes on its own), never acts on a link
// that is not live (only a ticket that was actually filed gets a close
// action), never retries a close that was already attempted (one close action
// per ticket, deduped by the outbox idempotency key and the audit ledger), and
// never opens anything: a closed object also never creates or updates a ticket
// (DecideSweepAction), which is what keeps a close note from starting a
// resolve → re-create cycle when a person resolves the ticket afterwards.
//
// §3a: the live-link scan runs at platform scope like the outbox claim, but
// every object read is checked against the link's OWN tenant — a state row
// owned by another tenant is an invariant violation and is never acted on —
// and every enqueue is stamped with the link's tenant.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"netops/backend/internal/noclabel"
)

// Close outbox actions. "resolve" is the existing worker action (PagerDuty
// resolve); "close_note" is the one cleared note / follow-up.
const (
	ActionCloseNote = "close_note"
	ActionResolve   = "resolve"
)

// LinkStatusCleared is the link state after the close note was delivered: the
// object closed and Correlix said so — "no longer observed", never "recovered".
// The stored token keeps its historical name; the ticket itself stays open at
// the destination until a person closes it.
const LinkStatusCleared = "cleared"

// DefaultCloseSettle is how long an object must stay closed before its close
// action is sent — the engine's quiesce window (CORR_QUIESCE_S = 900 s).
const DefaultCloseSettle = 15 * time.Minute

// MaxCloseSettle bounds an operator override of the settle window.
const MaxCloseSettle = 24 * time.Hour

// ObjectState is a correlation object's current lifecycle state as the engine
// last wrote it (netops.corr_current).
type ObjectState struct {
	Found      bool
	Tenant     string    // the owning tenant as stored ("" = platform)
	State      string    // open | closed | merged
	MergedInto string    // the survivor, for a merged object
	ChangedAt  time.Time // when the current version was written
}

// ObjectStateReader reads the current state of a batch of correlation
// objects at platform scope. Absent ids are simply missing from the map.
type ObjectStateReader func(ctx context.Context, ids []string) (map[string]ObjectState, error)

// CloseDecision is the pure outcome for one live link: an action to enqueue
// ("" = nothing yet) and why.
type CloseDecision struct {
	Action string
	Reason string
}

// Close decision reasons (stable tokens: logged and counted, never shown raw).
const (
	CloseReasonNotLive        = "link_not_live"
	CloseReasonUnknown        = "object_not_found"
	CloseReasonTenantMismatch = "tenant_mismatch"
	CloseReasonMerged         = "merged_survivor_carries_it"
	CloseReasonOpen           = "still_open"
	CloseReasonNoCloseTime    = "close_time_unknown"
	CloseReasonSettling       = "settling"
	CloseReasonClosed         = "closed_and_settled"
	// CloseReasonRecoveryNotVerified: closed and settled, but the destination
	// would RESOLVE — and a quiet object is not a recovered one (policy 1).
	CloseReasonRecoveryNotVerified = "closed_recovery_not_verified"
)

// CloseActionFor maps a destination to its close action: every destination
// that can carry a note gets the one "no longer observed" note; PagerDuty gets
// nothing ("") — a closed object never resolves a page (policy 1).
func CloseActionFor(system string) string {
	if orDefaultStr(system, "servicenow") == "pagerduty" {
		return ""
	}
	return ActionCloseNote
}

// closeEligibleLink reports whether a link is a live, externally-filed ticket
// that has not had its close action yet.
func closeEligibleLink(l Link) bool {
	return (l.Status == "open" || l.Status == "updated") && strings.TrimSpace(l.SysID) != ""
}

// DecideCloseAction is the I/O-free close decision for one link given its
// object's current state. Deterministic; every non-action carries a reason.
func DecideCloseAction(l Link, st ObjectState, now time.Time, settle time.Duration) CloseDecision {
	none := func(reason string) CloseDecision { return CloseDecision{Reason: reason} }
	if !closeEligibleLink(l) {
		return none(CloseReasonNotLive)
	}
	if !st.Found {
		return none(CloseReasonUnknown)
	}
	if CanonicalCorrTenant(st.Tenant) != CanonicalCorrTenant(l.TenantID) {
		return none(CloseReasonTenantMismatch)
	}
	switch st.State {
	case "merged":
		return none(CloseReasonMerged)
	case "closed":
	default:
		return none(CloseReasonOpen)
	}
	if st.ChangedAt.IsZero() {
		return none(CloseReasonNoCloseTime)
	}
	if settle < 0 {
		settle = 0
	}
	if now.Sub(st.ChangedAt) < settle {
		return none(CloseReasonSettling)
	}
	action := CloseActionFor(l.ExternalSystem)
	if action == "" {
		return none(CloseReasonRecoveryNotVerified)
	}
	return CloseDecision{Action: action, Reason: CloseReasonClosed}
}

// CloseNote is what a close action says.
type CloseNote struct {
	// ClosedAt is when the object closed — when its evidence had gone quiet,
	// not when anything recovered. (Outbox payload key "cleared_at", kept for
	// rows already queued.)
	ClosedAt    time.Time
	EvidenceURL string
	ProblemID   string // P-XXXXXX, so a follow-up names the original
}

// Text is the note: "No longer observed: Correlix closed this case at <time>
// because its evidence went quiet. Recovery was not verified; ... evidence".
// It never says "cleared" or "recovered": silence is not recovery (policy 1).
func (n CloseNote) Text() string {
	at := "an unrecorded time"
	if !n.ClosedAt.IsZero() {
		at = n.ClosedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	s := "No longer observed: Correlix closed this case at " + at +
		" because its evidence went quiet. Recovery was not verified, so this is not a resolution"
	if u := strings.TrimSpace(n.EvidenceURL); u != "" {
		s += "; Correlix evidence: " + u
	}
	return s
}

// payload is the outbox payload of a close action (the worker reads it back
// with closeNoteFrom).
func (n CloseNote) payload(corrID string) map[string]any {
	m := map[string]any{"corr_object_id": corrID, "note": n.Text(), "rca_url": n.EvidenceURL, "problem_id": n.ProblemID}
	if !n.ClosedAt.IsZero() {
		m["cleared_at"] = n.ClosedAt.UTC().Format(time.RFC3339)
	}
	return m
}

// closeNoteFrom rebuilds the note from a claimed outbox item.
func closeNoteFrom(it OutboxItem) CloseNote {
	n := CloseNote{}
	if s, ok := it.Payload["cleared_at"].(string); ok {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			n.ClosedAt = t
		}
	}
	if s, ok := it.Payload["rca_url"].(string); ok {
		n.EvidenceURL = s
	}
	if s, ok := it.Payload["problem_id"].(string); ok {
		n.ProblemID = s
	}
	if n.ProblemID == "" {
		n.ProblemID = noclabel.ProblemDisplayID(it.CorrObjectID)
	}
	return n
}

// ClearedPoster is the optional capability of a chat destination (Slack,
// Teams) that cannot thread: it posts the one cleared follow-up naming the
// original problem. A destination without it gets AddWorkNote.
type ClearedPoster interface {
	PostCleared(ctx context.Context, cfg SystemConfig, ref Ref, n CloseNote) error
}

// closeIdempotencyKey: one close action per ticket. The ticket's own id (the
// link's SysID, hashed — a chat link's SysID is a long dedupe key) is part of
// the key, so a ticket filed for a later life of the object would get its own.
func closeIdempotencyKey(l Link, action string) string {
	sum := sha256.Sum256([]byte(l.SysID))
	return fmt.Sprintf("%s:%s:%s:%s:%s", orDefaultStr(l.ExternalSystem, "servicenow"), action,
		normTenant(l.TenantID), l.CorrObjectID, hex.EncodeToString(sum[:])[:16])
}

// EnqueueClose enqueues the close action for one live link, stamped with the
// link's own tenant. enqueued=false means an equivalent row already exists.
func EnqueueClose(ctx context.Context, store Store, l Link, action string, n CloseNote) (bool, error) {
	if action != ActionCloseNote && action != ActionResolve {
		return false, fmt.Errorf("unknown close action %q", action)
	}
	return store.EnqueueOutbox(ctx, OutboxItem{
		TenantID:       l.TenantID,
		ID:             randHexID(),
		CorrObjectID:   l.CorrObjectID,
		ExternalSystem: orDefaultStr(l.ExternalSystem, "servicenow"),
		Action:         action,
		IdempotencyKey: closeIdempotencyKey(l, action),
		Payload:        n.payload(l.CorrObjectID),
		Status:         "pending",
	})
}

// CloseCounters are the close sweep's metrics (rendered on /metrics by the
// integrator). Never carries a tenant.
type CloseCounters struct {
	Enqueued       atomic.Int64 // close actions enqueued
	AlreadyTried   atomic.Int64 // closed + settled, but a close was already attempted (dead letter stays visible)
	TenantMismatch atomic.Int64 // INVARIANT: an object row owned by another tenant than its link
	Failures       atomic.Int64 // sweep passes or enqueues that failed
	// RecoveryNotVerified: closed + settled pages the resolution gate held
	// (recovery or monitoring not validated) — counted per gate read, so it is
	// a rate of held pages, not a number of them (policy 1).
	RecoveryNotVerified atomic.Int64
	// ResolveValidated: resolves enqueued because recovery was validated.
	ResolveValidated atomic.Int64
}

// CloseSweeper drives close actions: a bounded page of live links per tick,
// their objects' current states in one batched read, the pure decision, and
// an enqueue. It never calls a destination itself (the worker does).
type CloseSweeper struct {
	store   Store
	read    ObjectStateReader
	settle  time.Duration
	page    int
	offset  int
	evidURL func(corrID string) string
	hasConn func(tenant, system string) bool
	warnf   func(msg string, fields map[string]any)
	m       *CloseCounters

	// The resolution gate (resolution_gate.go). recovery nil = pages never
	// resolve on their own. gateNext bounds how often one held page is re-read.
	recovery RecoveryReader
	gateNext map[string]time.Time
}

// CloseSweeperConfig wires a CloseSweeper. EvidenceURL builds the RCA deep
// link; HasConn (nil = always) skips a destination with no connection, like
// the create path, so an unconnected tenant never manufactures dead letters.
type CloseSweeperConfig struct {
	Store       Store
	Read        ObjectStateReader
	Settle      time.Duration
	Page        int
	EvidenceURL func(corrID string) string
	HasConn     func(tenant, system string) bool
	Warnf       func(msg string, fields map[string]any)
	Counters    *CloseCounters
	// Recovery reads a closed page's recovery verdict (nil = never resolve).
	Recovery RecoveryReader
}

// Resolution gate bounds: at most gateReadsPerTick verdict reads per tick, one
// held page re-read at most every gateRecheck (a verdict needs the monitoring
// window to end, so nothing is lost by waiting), and the recheck map is reset
// past gateMapCap entries so it can never grow without bound.
const (
	gateReadsPerTick = 25
	gateRecheck      = 5 * time.Minute
	gateMapCap       = 10000
)

// closeSweepPage bounds one tick's links (and so its state read).
const closeSweepPage = 500

// closeStateChunk bounds one state read's id list.
const closeStateChunk = 200

// NewCloseSweeper builds a sweeper; zero values take the defaults.
func NewCloseSweeper(c CloseSweeperConfig) *CloseSweeper {
	cs := &CloseSweeper{store: c.Store, read: c.Read, settle: c.Settle, page: c.Page,
		evidURL: c.EvidenceURL, hasConn: c.HasConn, warnf: c.Warnf, m: c.Counters,
		recovery: c.Recovery, gateNext: map[string]time.Time{}}
	if cs.page <= 0 || cs.page > MaxPage {
		cs.page = closeSweepPage
	}
	if cs.settle < 0 || cs.settle > MaxCloseSettle {
		cs.settle = DefaultCloseSettle
	}
	if cs.warnf == nil {
		cs.warnf = func(string, map[string]any) {}
	}
	if cs.m == nil {
		cs.m = &CloseCounters{}
	}
	return cs
}

// Tick runs one close pass and returns how many close actions it enqueued.
func (cs *CloseSweeper) Tick(ctx context.Context, now time.Time) (int, error) {
	if cs.store == nil || cs.read == nil {
		return 0, nil
	}
	links, err := cs.store.ListLiveLinks(ctx, cs.page, cs.offset)
	if err != nil {
		cs.m.Failures.Add(1)
		return 0, fmt.Errorf("list live ticket links: %w", err)
	}
	// Rotate through the live set a page at a time so no link starves; a short
	// page means the end was reached and the next tick starts over.
	if len(links) < cs.page {
		cs.offset = 0
	} else {
		cs.offset += len(links)
	}
	states, err := cs.readStates(ctx, links)
	if err != nil {
		cs.m.Failures.Add(1)
		return 0, fmt.Errorf("read object states: %w", err)
	}
	n, gateReads := 0, 0
	for _, l := range links {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		if cs.hasConn != nil && !cs.hasConn(l.TenantID, l.ExternalSystem) {
			continue
		}
		st := states[l.CorrObjectID]
		dec := DecideCloseAction(l, st, now, cs.settle)
		switch dec.Reason {
		case CloseReasonRecoveryNotVerified:
			if gateReads < gateReadsPerTick && cs.gateDue(l, now) {
				gateReads++
				if cs.gate(ctx, l, now) {
					n++
				}
			}
			continue
		case CloseReasonTenantMismatch:
			cs.m.TenantMismatch.Add(1)
			cs.warnf("INVARIANT VIOLATION: ticket link and correlation object owned by different tenants — close refused",
				map[string]any{"corr_object_id": l.CorrObjectID, "system": l.ExternalSystem})
		}
		if dec.Action == "" {
			continue
		}
		tried, err := cs.alreadyTried(ctx, l)
		if err != nil {
			cs.m.Failures.Add(1)
			cs.warnf("close sweep audit read failed", map[string]any{
				"corr_object_id": l.CorrObjectID, "system": l.ExternalSystem, "error": err.Error()})
			continue
		}
		if tried {
			cs.m.AlreadyTried.Add(1)
			continue
		}
		note := CloseNote{ClosedAt: st.ChangedAt, ProblemID: noclabel.ProblemDisplayID(l.CorrObjectID)}
		if cs.evidURL != nil {
			note.EvidenceURL = cs.evidURL(l.CorrObjectID)
		}
		ok, err := EnqueueClose(ctx, cs.store, l, dec.Action, note)
		if err != nil {
			cs.m.Failures.Add(1)
			cs.warnf("close sweep enqueue failed", map[string]any{
				"corr_object_id": l.CorrObjectID, "system": l.ExternalSystem, "action": dec.Action, "error": err.Error()})
			continue
		}
		if ok {
			cs.m.Enqueued.Add(1)
			n++
		}
	}
	return n, nil
}

// gateKey identifies one page for the recheck bound.
func gateKey(l Link) string {
	return normTenant(l.TenantID) + "|" + orDefaultStr(l.ExternalSystem, "servicenow") + "|" + l.CorrObjectID + "|" + l.SysID
}

// gateDue reports whether a held page may be re-read now.
func (cs *CloseSweeper) gateDue(l Link, now time.Time) bool {
	next, ok := cs.gateNext[gateKey(l)]
	return !ok || !now.Before(next)
}

// gate reads one closed, settled page's recovery verdict and enqueues a
// validated resolve, or holds it with a counted reason. True = enqueued.
func (cs *CloseSweeper) gate(ctx context.Context, l Link, now time.Time) bool {
	if len(cs.gateNext) >= gateMapCap {
		cs.gateNext = map[string]time.Time{}
	}
	cs.gateNext[gateKey(l)] = now.Add(gateRecheck)
	if cs.recovery == nil {
		cs.m.RecoveryNotVerified.Add(1)
		return false
	}
	v, err := cs.recovery(ctx, l.TenantID, l.CorrObjectID, now)
	if err != nil {
		cs.m.Failures.Add(1)
		cs.warnf("resolution gate: recovery read failed; page held", map[string]any{
			"corr_object_id": l.CorrObjectID, "system": l.ExternalSystem, "error": err.Error()})
		v = RecoveryVerdict{}
	}
	dec := DecideResolve(l, v)
	if dec.Action != ActionResolve {
		cs.m.RecoveryNotVerified.Add(1)
		return false
	}
	tried, err := cs.alreadyTried(ctx, l)
	if err != nil {
		cs.m.Failures.Add(1)
		cs.warnf("resolution gate audit read failed", map[string]any{
			"corr_object_id": l.CorrObjectID, "system": l.ExternalSystem, "error": err.Error()})
		return false
	}
	if tried {
		cs.m.AlreadyTried.Add(1)
		return false
	}
	evid := ""
	if cs.evidURL != nil {
		evid = cs.evidURL(l.CorrObjectID)
	}
	ok, err := EnqueueValidatedResolve(ctx, cs.store, l, v, evid)
	if err != nil {
		cs.m.Failures.Add(1)
		cs.warnf("resolution gate enqueue failed", map[string]any{
			"corr_object_id": l.CorrObjectID, "system": l.ExternalSystem, "error": err.Error()})
		return false
	}
	if !ok {
		return false
	}
	cs.m.ResolveValidated.Add(1)
	cs.m.Enqueued.Add(1)
	return true
}

// readStates reads every distinct object of the page in bounded chunks.
func (cs *CloseSweeper) readStates(ctx context.Context, links []Link) (map[string]ObjectState, error) {
	out := map[string]ObjectState{}
	seen := map[string]bool{}
	var ids []string
	for _, l := range links {
		if !closeEligibleLink(l) || seen[l.CorrObjectID] {
			continue
		}
		seen[l.CorrObjectID] = true
		ids = append(ids, l.CorrObjectID)
	}
	for i := 0; i < len(ids); i += closeStateChunk {
		j := i + closeStateChunk
		if j > len(ids) {
			j = len(ids)
		}
		got, err := cs.read(ctx, ids[i:j])
		if err != nil {
			return nil, err
		}
		for id, st := range got {
			if seen[id] { // never adopt a row the reader was not asked for
				out[id] = st
			}
		}
	}
	return out, nil
}

// alreadyTried reports whether this ticket already had a close action that
// was delivered or gave up. A dead-lettered close is NOT re-sent: the outbox
// would revive it every sweep and re-ask a destination that refused it; the
// dead letter stays visible under Deliveries instead.
func (cs *CloseSweeper) alreadyTried(ctx context.Context, l Link) (bool, error) {
	rows, total, err := cs.store.ListAudit(ctx, l.TenantID, false, l.CorrObjectID, MaxPage, 0)
	if err != nil {
		return false, err
	}
	if total > len(rows) {
		// Oldest-first pages: the close, if any, is among the newest rows.
		rows, _, err = cs.store.ListAudit(ctx, l.TenantID, false, l.CorrObjectID, MaxPage, total-MaxPage)
		if err != nil {
			return false, err
		}
	}
	for _, e := range rows {
		if orDefaultStr(e.ExternalSystem, "servicenow") != orDefaultStr(l.ExternalSystem, "servicenow") {
			continue
		}
		a := strings.ToLower(strings.TrimSpace(e.Action))
		if a != ActionCloseNote && !(a == ActionResolve && e.Actor == "system") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(e.Result)) {
		case "ok", "dead_letter", "noop_duplicate":
			return true, nil
		}
	}
	return false, nil
}
