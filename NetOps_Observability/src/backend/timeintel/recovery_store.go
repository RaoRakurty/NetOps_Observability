// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

// recovery_store.go — each finished case's reconciled recovery (governance
// policy 5, P5-3; migration 0092). The value is what rca.CaseRecoveryOf (the
// RCA report's own computation) returned for the case's evidence. The backfill
// folds it into the case's snapshot, so the fleet rollups can count telemetry
// service restorations without reading every case's evidence on each request.
//
// Two backends like every store (§3a): in-memory (tenant-filtered in the
// store) and Postgres (tenant_iso FORCE-RLS via WithTenant).

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/platformdb"
)

// ReconVersion is the current reconciliation version. A new algorithm gets a
// new version; the old rows stay as history (as calculation_version does).
const ReconVersion = "rr-1"

// RecoveryOutcome is a stored case's state.
type RecoveryOutcome string

const (
	// OutcomePending: not reconciled yet (not final, or retrying after a
	// read failure). Never a final answer.
	OutcomePending RecoveryOutcome = "pending"
	// OutcomeReconciled: the recovery fields hold CaseRecoveryOf's answer.
	OutcomeReconciled RecoveryOutcome = "reconciled"
	// OutcomeEvidenceExpired: the evidence is gone; ExpiredReason says which.
	OutcomeEvidenceExpired RecoveryOutcome = "evidence_expired"
	// OutcomeMerged: a merged or superseded case; it recovers only in its
	// survivor and has no recovery of its own.
	OutcomeMerged RecoveryOutcome = "merged"
)

// ExpiredReason names which evidence expired.
type ExpiredReason string

const (
	ExpiredObjectGone         ExpiredReason = "object_gone"          // the corr object no longer reads
	ExpiredArchiveGone        ExpiredReason = "archive_gone"         // the signal archive was dropped
	ExpiredLaterHorizonPassed ExpiredReason = "later_horizon_passed" // recoveries after the window are past their TTL
)

// RecoveryKey names one case.
type RecoveryKey struct {
	TenantID      string
	CorrelationID string
}

// PendingRecovery is what the fold knows about a case it has just derived.
type PendingRecovery struct {
	TenantID      string
	CorrelationID string
	CaseVersion   int64
	// CaseWritten is the corr object's created_at for this version.
	CaseWritten time.Time
	CaseState   string
	WindowEnd   time.Time
}

// StoredRecovery is one case's stored row.
type StoredRecovery struct {
	TenantID      string
	CorrelationID string
	ReconVersion  string
	CaseVersion   int64
	CaseWritten   time.Time
	CaseState     string
	WindowEnd     time.Time
	Outcome       RecoveryOutcome
	ExpiredReason ExpiredReason
	// The CaseRecoveryOf answer (zero unless Outcome is reconciled).
	FirstObserved        time.Time
	LastAnomalous        time.Time
	RecoveredAt          time.Time
	ComponentRecoveredAt time.Time
	ServiceVerified      bool
	ComponentState       string
	ServiceState         string
	IncidentState        string
	RecoveryState        string
	RecoveryBasis        string
	// LaterUnread: the later-recovery read failed when this was computed.
	// A reconciled row never carries it (a failed read stays pending).
	LaterUnread  bool
	SliceVersion int64
	// Retry bookkeeping for pending rows.
	Attempts      int
	NextAttemptAt time.Time
	LastError     string
	ReconciledAt  time.Time
	UpdatedAt     time.Time
}

// Facts is the recovery the lifecycle derivation reads, or nil when the row
// holds no reconciled answer.
func (r StoredRecovery) Facts() *RecoveryFacts {
	if r.Outcome != OutcomeReconciled {
		return nil
	}
	return &RecoveryFacts{
		FirstObserved:        r.FirstObserved,
		RecoveredAt:          r.RecoveredAt,
		ServiceVerified:      r.ServiceVerified,
		ComponentRecoveredAt: r.ComponentRecoveredAt,
		ComponentConfirmed:   r.ComponentState == "explicitly_confirmed",
		Incident:             r.IncidentState,
		State:                r.RecoveryState,
		Basis:                r.RecoveryBasis,
	}
}

// Current reports whether the row was computed for the case as written at
// caseWritten. A row for an older persist is stale and is re-marked pending.
func (r StoredRecovery) Current(caseWritten time.Time) bool {
	return r.CaseWritten.Equal(caseWritten)
}

// PendingStats summarises the worklist (for the gauges).
type PendingStats struct {
	Pending int
	// OldestFinalWindowEnd is the oldest window_end among pending cases that
	// are already final; zero when there are none.
	OldestFinalWindowEnd time.Time
}

// RecoveryStore stores reconciled recoveries.
type RecoveryStore interface {
	// GetMany returns the rows for keys under reconVer, tenant-scoped
	// (default-closed unless cross: keys of another tenant are not read).
	GetMany(ctx context.Context, tenant string, cross bool, keys []RecoveryKey, reconVer string) (map[RecoveryKey]StoredRecovery, error)
	// MarkPending records cases the fold derived. A new case is inserted as
	// pending (merged/superseded ones straight away as merged); an existing
	// row is reset only when the case was persisted again (CaseWritten moved
	// forward). Writes are under each row's own tenant. Returns rows changed.
	MarkPending(ctx context.Context, rows []PendingRecovery, reconVer string) (int, error)
	// DuePending is the platform worker's worklist: closed pending cases whose
	// window ended before finalBefore and whose next attempt is due at now,
	// oldest window first, bounded by limit. Cross-tenant by design; every
	// write back goes through Save under the row's own tenant.
	DuePending(ctx context.Context, finalBefore, now time.Time, reconVer string, limit int) ([]StoredRecovery, error)
	// Save writes a computed outcome (or a retry) for rec, only if the row
	// still describes the same persist (CaseWritten). applied=false means the
	// case was persisted again meanwhile, and the result was discarded.
	Save(ctx context.Context, rec StoredRecovery) (applied bool, err error)
	// PendingStats summarises the worklist across tenants.
	PendingStats(ctx context.Context, finalBefore time.Time, reconVer string) (PendingStats, error)
}

// ErrRecoveryInvalid is a row that cannot be stored.
var ErrRecoveryInvalid = errors.New("incident recovery: invalid row")

func mergedState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "merged", "superseded":
		return true
	}
	return false
}

func normCaseState(state string) string {
	switch s := strings.ToLower(strings.TrimSpace(state)); s {
	case "open", "closed", "merged", "superseded":
		return s
	}
	return ""
}

// validCorrID mirrors the table's CHECK (^[0-9a-f-]{36}$).
func validCorrID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && c != '-' {
			return false
		}
	}
	return true
}

func validateStored(r StoredRecovery) error {
	if !validCorrID(r.CorrelationID) || r.ReconVersion == "" || len(r.ReconVersion) > 16 || r.CaseWritten.IsZero() || len(r.TenantID) > 128 {
		return ErrRecoveryInvalid
	}
	switch r.Outcome {
	case OutcomePending, OutcomeReconciled, OutcomeMerged:
		if r.ExpiredReason != "" {
			return ErrRecoveryInvalid
		}
	case OutcomeEvidenceExpired:
		switch r.ExpiredReason {
		case ExpiredObjectGone, ExpiredArchiveGone, ExpiredLaterHorizonPassed:
		default:
			return ErrRecoveryInvalid
		}
	default:
		return ErrRecoveryInvalid
	}
	if r.Outcome == OutcomeReconciled && r.LaterUnread {
		return ErrRecoveryInvalid // a failed read is retried, never stored as final
	}
	return nil
}

// pendingRow is the row MarkPending writes for p.
func pendingRow(p PendingRecovery, reconVer string, now time.Time) StoredRecovery {
	r := StoredRecovery{
		TenantID: normTenant(p.TenantID), CorrelationID: strings.ToLower(strings.TrimSpace(p.CorrelationID)),
		ReconVersion: reconVer, CaseVersion: p.CaseVersion, CaseWritten: p.CaseWritten.UTC(),
		CaseState: normCaseState(p.CaseState), WindowEnd: p.WindowEnd.UTC(),
		Outcome: OutcomePending, NextAttemptAt: now, UpdatedAt: now,
	}
	if p.WindowEnd.IsZero() {
		r.WindowEnd = time.Time{}
	}
	if mergedState(p.CaseState) {
		r.Outcome, r.ReconciledAt = OutcomeMerged, now
	}
	return r
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ── in-memory backend ─────────────────────────────────────────────────────────

// MemRecoveryStore is bounded per tenant like MemMetricsStore: the oldest
// case_written rows go first past MemRowCapPerTenant+memCompactSlack.
type MemRecoveryStore struct {
	mu     sync.Mutex
	by     map[string]StoredRecovery // tenant\x1fcorr\x1fversion
	rowCap int
	now    func() time.Time
}

// NewMemRecoveryStore builds the in-memory backend.
func NewMemRecoveryStore() *MemRecoveryStore {
	return &MemRecoveryStore{by: map[string]StoredRecovery{}, rowCap: MemRowCapPerTenant, now: time.Now}
}

func recKey(tenant, corr, ver string) string {
	return normTenant(tenant) + "\x1f" + corr + "\x1f" + ver
}

func (m *MemRecoveryStore) GetMany(_ context.Context, tenant string, cross bool, keys []RecoveryKey, reconVer string) (map[RecoveryKey]StoredRecovery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := normTenant(tenant)
	out := map[RecoveryKey]StoredRecovery{}
	for _, k := range keys {
		kt := normTenant(k.TenantID)
		if !cross && kt != t { // default-closed (§3a)
			continue
		}
		if r, ok := m.by[recKey(kt, k.CorrelationID, reconVer)]; ok {
			out[RecoveryKey{TenantID: kt, CorrelationID: k.CorrelationID}] = r
		}
	}
	return out, nil
}

func (m *MemRecoveryStore) MarkPending(_ context.Context, rows []PendingRecovery, reconVer string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	changed := 0
	touched := map[string]bool{}
	for _, p := range rows {
		r := pendingRow(p, reconVer, now)
		if err := validateStored(r); err != nil {
			return changed, err
		}
		k := recKey(r.TenantID, r.CorrelationID, reconVer)
		if cur, ok := m.by[k]; ok && !r.CaseWritten.After(cur.CaseWritten) {
			continue // same or older persist: the stored outcome stands
		}
		m.by[k] = r
		touched[r.TenantID] = true
		changed++
	}
	for t := range touched {
		m.compactLocked(t)
	}
	return changed, nil
}

func (m *MemRecoveryStore) compactLocked(tenant string) {
	if m.rowCap <= 0 {
		return
	}
	var keys []string
	for k, r := range m.by {
		if r.TenantID == tenant {
			keys = append(keys, k)
		}
	}
	if len(keys) <= m.rowCap+memCompactSlack {
		return
	}
	sort.Slice(keys, func(i, j int) bool { return m.by[keys[i]].CaseWritten.Before(m.by[keys[j]].CaseWritten) })
	for _, k := range keys[:len(keys)-m.rowCap] {
		delete(m.by, k)
	}
}

func (m *MemRecoveryStore) DuePending(_ context.Context, finalBefore, now time.Time, reconVer string, limit int) ([]StoredRecovery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []StoredRecovery{}
	for _, r := range m.by {
		if r.ReconVersion == reconVer && r.Outcome == OutcomePending && r.CaseState == "closed" &&
			!r.WindowEnd.IsZero() && r.WindowEnd.Before(finalBefore) && !r.NextAttemptAt.After(now) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].WindowEnd.Equal(out[j].WindowEnd) {
			return out[i].WindowEnd.Before(out[j].WindowEnd)
		}
		return out[i].CorrelationID < out[j].CorrelationID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemRecoveryStore) Save(_ context.Context, rec StoredRecovery) (bool, error) {
	rec.TenantID = normTenant(rec.TenantID)
	if err := validateStored(rec); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := recKey(rec.TenantID, rec.CorrelationID, rec.ReconVersion)
	cur, ok := m.by[k]
	if !ok || !cur.CaseWritten.Equal(rec.CaseWritten) {
		return false, nil
	}
	rec.UpdatedAt = m.now().UTC()
	rec.LastError = truncate(rec.LastError, 200)
	m.by[k] = rec
	return true, nil
}

func (m *MemRecoveryStore) PendingStats(_ context.Context, finalBefore time.Time, reconVer string) (PendingStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var st PendingStats
	for _, r := range m.by {
		if r.ReconVersion != reconVer || r.Outcome != OutcomePending {
			continue
		}
		st.Pending++
		if r.CaseState == "closed" && !r.WindowEnd.IsZero() && r.WindowEnd.Before(finalBefore) &&
			(st.OldestFinalWindowEnd.IsZero() || r.WindowEnd.Before(st.OldestFinalWindowEnd)) {
			st.OldestFinalWindowEnd = r.WindowEnd
		}
	}
	return st, nil
}

// ── Postgres backend (tenant_iso FORCE-RLS via WithTenant) ────────────────────

// PGRecoveryStore is the Postgres backend.
type PGRecoveryStore struct{ db *platformdb.DB }

// NewPGRecoveryStore wraps the platform DB pool.
func NewPGRecoveryStore(db *platformdb.DB) *PGRecoveryStore { return &PGRecoveryStore{db: db} }

const recoveryColumns = `tenant_id, correlation_id, recon_version, case_version, case_written, case_state,
       window_end, outcome, expired_reason, first_observed, last_anomalous, recovered_at,
       component_recovered_at, service_verified, component_state, service_state, incident_state,
       recovery_state, recovery_basis, later_unread, slice_version, attempts, next_attempt_at,
       last_error, reconciled_at, updated_at`

func scanRecoveries(rows pgx.Rows) ([]StoredRecovery, error) {
	out := []StoredRecovery{}
	for rows.Next() {
		var r StoredRecovery
		var windowEnd, first, last, rec, comp, reconciled *time.Time
		var outcome, expired string
		var attempts int16
		if err := rows.Scan(&r.TenantID, &r.CorrelationID, &r.ReconVersion, &r.CaseVersion, &r.CaseWritten, &r.CaseState,
			&windowEnd, &outcome, &expired, &first, &last, &rec,
			&comp, &r.ServiceVerified, &r.ComponentState, &r.ServiceState, &r.IncidentState,
			&r.RecoveryState, &r.RecoveryBasis, &r.LaterUnread, &r.SliceVersion, &attempts, &r.NextAttemptAt,
			&r.LastError, &reconciled, &r.UpdatedAt); err != nil {
			return out, err
		}
		r.Outcome, r.ExpiredReason, r.Attempts = RecoveryOutcome(outcome), ExpiredReason(expired), int(attempts)
		for _, p := range []struct {
			src *time.Time
			dst *time.Time
		}{{windowEnd, &r.WindowEnd}, {first, &r.FirstObserved}, {last, &r.LastAnomalous}, {rec, &r.RecoveredAt}, {comp, &r.ComponentRecoveredAt}, {reconciled, &r.ReconciledAt}} {
			if p.src != nil {
				*p.dst = p.src.UTC()
			}
		}
		r.CaseWritten, r.NextAttemptAt, r.UpdatedAt = r.CaseWritten.UTC(), r.NextAttemptAt.UTC(), r.UpdatedAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGRecoveryStore) GetMany(ctx context.Context, tenant string, cross bool, keys []RecoveryKey, reconVer string) (map[RecoveryKey]StoredRecovery, error) {
	out := map[RecoveryKey]StoredRecovery{}
	if len(keys) == 0 {
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t := normTenant(tenant)
	tenants, ids := make([]string, 0, len(keys)), make([]string, 0, len(keys))
	for _, k := range keys {
		kt := normTenant(k.TenantID)
		if !cross && kt != t { // default-closed in the caller too, not only in RLS
			continue
		}
		tenants, ids = append(tenants, kt), append(ids, k.CorrelationID)
	}
	if len(ids) == 0 {
		return out, nil
	}
	err := s.db.WithTenant(ctx, t, cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+recoveryColumns+`
  FROM incident_recovery
 WHERE recon_version = $1
   AND (tenant_id, correlation_id) IN (SELECT * FROM unnest($2::text[], $3::text[]))`, reconVer, tenants, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		recs, err := scanRecoveries(rows)
		for _, r := range recs {
			out[RecoveryKey{TenantID: r.TenantID, CorrelationID: r.CorrelationID}] = r
		}
		return err
	})
	return out, err
}

func (s *PGRecoveryStore) MarkPending(ctx context.Context, rows []PendingRecovery, reconVer string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	now := time.Now().UTC()
	byTenant := map[string][]StoredRecovery{}
	for _, p := range rows {
		r := pendingRow(p, reconVer, now)
		if err := validateStored(r); err != nil {
			return 0, err
		}
		byTenant[r.TenantID] = append(byTenant[r.TenantID], r)
	}
	changed := 0
	for tenant, recs := range byTenant {
		// Each tenant's rows are written under that tenant's scope, so
		// WITH CHECK proves the owner of every row.
		err := s.db.WithTenant(ctx, tenant, false, func(tx pgx.Tx) error {
			for _, r := range recs {
				tag, err := tx.Exec(ctx, `
INSERT INTO incident_recovery
  (tenant_id, correlation_id, recon_version, case_version, case_written, case_state, window_end,
   outcome, next_attempt_at, reconciled_at, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$9)
ON CONFLICT (tenant_id, correlation_id, recon_version) DO UPDATE SET
   case_version = EXCLUDED.case_version, case_written = EXCLUDED.case_written,
   case_state = EXCLUDED.case_state, window_end = EXCLUDED.window_end,
   outcome = EXCLUDED.outcome, expired_reason = '',
   first_observed = NULL, last_anomalous = NULL, recovered_at = NULL, component_recovered_at = NULL,
   service_verified = FALSE, component_state = '', service_state = '', incident_state = '',
   recovery_state = '', recovery_basis = '', later_unread = FALSE, slice_version = 0,
   attempts = 0, next_attempt_at = EXCLUDED.next_attempt_at, last_error = '',
   reconciled_at = EXCLUDED.reconciled_at, updated_at = EXCLUDED.updated_at
 WHERE incident_recovery.case_written < EXCLUDED.case_written`,
					r.TenantID, r.CorrelationID, r.ReconVersion, r.CaseVersion, r.CaseWritten, r.CaseState,
					nullableTime(r.WindowEnd), string(r.Outcome), r.NextAttemptAt, nullableTime(r.ReconciledAt))
				if err != nil {
					return err
				}
				changed += int(tag.RowsAffected())
			}
			return nil
		})
		if err != nil {
			return changed, err
		}
	}
	return changed, nil
}

func (s *PGRecoveryStore) DuePending(ctx context.Context, finalBefore, now time.Time, reconVer string, limit int) ([]StoredRecovery, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	var out []StoredRecovery
	err := s.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+recoveryColumns+`
  FROM incident_recovery
 WHERE outcome = 'pending' AND recon_version = $1 AND case_state = 'closed'
   AND window_end IS NOT NULL AND window_end < $2 AND next_attempt_at <= $3
 ORDER BY window_end, correlation_id
 LIMIT $4`, reconVer, finalBefore, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		out, err = scanRecoveries(rows)
		return err
	})
	return out, err
}

func (s *PGRecoveryStore) Save(ctx context.Context, rec StoredRecovery) (bool, error) {
	rec.TenantID = normTenant(rec.TenantID)
	if err := validateStored(rec); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	applied := false
	err := s.db.WithTenant(ctx, rec.TenantID, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
UPDATE incident_recovery SET
   outcome = $4, expired_reason = $5, first_observed = $6, last_anomalous = $7, recovered_at = $8,
   component_recovered_at = $9, service_verified = $10, component_state = $11, service_state = $12,
   incident_state = $13, recovery_state = $14, recovery_basis = $15, later_unread = $16,
   slice_version = $17, attempts = $18, next_attempt_at = $19, last_error = $20,
   reconciled_at = $21, updated_at = now()
 WHERE tenant_id = $1 AND correlation_id = $2 AND recon_version = $3 AND case_written = $22`,
			rec.TenantID, rec.CorrelationID, rec.ReconVersion,
			string(rec.Outcome), string(rec.ExpiredReason), nullableTime(rec.FirstObserved), nullableTime(rec.LastAnomalous),
			nullableTime(rec.RecoveredAt), nullableTime(rec.ComponentRecoveredAt), rec.ServiceVerified,
			truncate(rec.ComponentState, 32), truncate(rec.ServiceState, 32), truncate(rec.IncidentState, 32),
			truncate(rec.RecoveryState, 32), truncate(rec.RecoveryBasis, 1000), rec.LaterUnread,
			rec.SliceVersion, int16(min(rec.Attempts, 32767)), rec.NextAttemptAt, truncate(rec.LastError, 200),
			nullableTime(rec.ReconciledAt), rec.CaseWritten)
		if err != nil {
			return err
		}
		applied = tag.RowsAffected() == 1
		return nil
	})
	return applied, err
}

func (s *PGRecoveryStore) PendingStats(ctx context.Context, finalBefore time.Time, reconVer string) (PendingStats, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var st PendingStats
	err := s.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		var oldest *time.Time
		if err := tx.QueryRow(ctx, `
SELECT count(*),
       min(window_end) FILTER (WHERE case_state = 'closed' AND window_end < $2)
  FROM incident_recovery
 WHERE outcome = 'pending' AND recon_version = $1`, reconVer, finalBefore).Scan(&st.Pending, &oldest); err != nil {
			return err
		}
		if oldest != nil {
			st.OldestFinalWindowEnd = oldest.UTC()
		}
		return nil
	})
	return st, err
}

// NormTenant is the tenant spelling every timeintel store keys by, for
// callers that match store rows against their own keys.
func NormTenant(t string) string { return normTenant(t) }
