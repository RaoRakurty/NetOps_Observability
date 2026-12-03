// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/platformdb"
)

// store.go — the match register. Two backends behind ONE interface (the
// configdrift convention): FileStore for the file build and tests, pgStore
// for STORE_BACKEND=postgres (migrations 0084 + 0086, advisory_matches, tenant_iso
// FORCE-RLS through the injected WithTenant seam).
//
// §3a rule 4: the store itself is the filter. Every write names ONE tenant
// and runs inside that tenant's RLS scope (cross=false), so a batch can never
// write another tenant's row whatever it carries; every read takes the
// caller's Principal and applies Principal.Admits on every row either backend
// returns.

// MaxListRows bounds one read (§9).
const MaxListRows = 50_000

// ErrTooMany is returned when a read would exceed MaxListRows.
var ErrTooMany = errors.New("advmatch: more rows than one read returns")

// Filter narrows a read.
type Filter struct {
	DeviceID   string
	Source     string
	AdvisoryID string
}

// Store is the match register.
type Store interface {
	// TenantRows returns every row of one tenant (the evaluator's reconcile read).
	TenantRows(ctx context.Context, tenant string) ([]Match, error)
	// Apply upserts rows of ONE tenant in one transaction. Each row's
	// TenantID must equal tenant (the evaluator stamps it from the device).
	Apply(ctx context.Context, tenant string, rows []Match) error
	// Touch stamps last_evaluated on existing rows of one tenant.
	Touch(ctx context.Context, tenant string, keys []Key, at time.Time) error
	// Remove deletes rows of ONE tenant in one transaction (rows whose
	// advisory does not apply to the device at all). Each key is confined to
	// tenant whatever TenantID it carries; a key with no row is not an error.
	Remove(ctx context.Context, tenant string, keys []Key) error
	// List returns the rows the principal may see, filtered.
	List(ctx context.Context, p Principal, f Filter) ([]Match, error)
}

func checkTenantRows(tenant string, rows []Match) error {
	t := NormTenant(tenant)
	for _, r := range rows {
		if NormTenant(r.TenantID) != t {
			return fmt.Errorf("advmatch: a row of tenant %q in a batch for %q", r.TenantID, tenant)
		}
		if r.DeviceID == "" || r.Source == "" || r.AdvisoryID == "" || !ValidState(r.State) {
			return fmt.Errorf("advmatch: invalid row %s/%s/%s state %q", r.DeviceID, r.Source, r.AdvisoryID, r.State)
		}
	}
	return nil
}

// ── file backend ─────────────────────────────────────────────────────────────

// FileStore is the non-Postgres backend. Path "" keeps it in memory.
//
// The register is DERIVED data (every row is recomputed from the corpus and
// the inventory), so a file that exists but cannot be read is logged and
// replaced on the next write rather than blocking matching — the same
// recover-rather-than-refuse rule internal/configdrift documents. What is
// lost is only first_seen history; LoadErr reports it.
type FileStore struct {
	mu      sync.RWMutex
	path    string
	rows    map[Key]Match
	loadErr error
}

type fileDoc struct {
	Version int         `json:"version"`
	Rows    []fileMatch `json:"rows"`
}

type fileMatch struct {
	Match
	Tenant string `json:"tenant_id"`
}

// NewFileStore loads the register.
func NewFileStore(path string) *FileStore {
	s := &FileStore{path: path, rows: map[Key]Match{}}
	if path == "" {
		return s
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured data path
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s
	case err != nil:
		s.loadErr = err
		return s
	}
	var doc fileDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		s.loadErr = err
		return s
	}
	for _, fm := range doc.Rows {
		m := fm.Match
		m.TenantID = fm.Tenant
		m = normalize(m)
		if !ValidState(m.State) {
			continue
		}
		s.rows[m.Key()] = m
	}
	return s
}

// LoadErr reports a register file that existed but could not be read.
func (s *FileStore) LoadErr() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
}

func (s *FileStore) flushLocked() error {
	if s.path == "" {
		return nil
	}
	doc := fileDoc{Version: 1, Rows: make([]fileMatch, 0, len(s.rows))}
	for _, m := range s.rows {
		doc.Rows = append(doc.Rows, fileMatch{Match: m, Tenant: m.TenantID})
	}
	sort.Slice(doc.Rows, func(i, j int) bool { return lessKey(doc.Rows[i].Key(), doc.Rows[j].Key()) })
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	if err := platformdb.WriteFileAtomic(s.path, b, 0o600); err != nil {
		return err
	}
	s.loadErr = nil
	return nil
}

func lessKey(a, b Key) bool {
	if a.TenantID != b.TenantID {
		return a.TenantID < b.TenantID
	}
	if a.DeviceID != b.DeviceID {
		return a.DeviceID < b.DeviceID
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	return a.AdvisoryID < b.AdvisoryID
}

// TenantRows implements Store.
func (s *FileStore) TenantRows(_ context.Context, tenant string) ([]Match, error) {
	t := NormTenant(tenant)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Match{}
	for k, m := range s.rows {
		if k.TenantID == t {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return lessKey(out[i].Key(), out[j].Key()) })
	return out, nil
}

// Apply implements Store.
func (s *FileStore) Apply(_ context.Context, tenant string, rows []Match) error {
	if len(rows) == 0 {
		return nil
	}
	norm := make([]Match, 0, len(rows))
	for _, r := range rows {
		norm = append(norm, normalize(r))
	}
	if err := checkTenantRows(tenant, norm); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := make(map[Key]Match, len(norm))
	for _, r := range norm {
		if old, ok := s.rows[r.Key()]; ok {
			prev[r.Key()] = old
		}
		s.rows[r.Key()] = r
	}
	if err := s.flushLocked(); err != nil {
		for _, r := range norm { // roll back: memory never runs ahead of disk
			if old, ok := prev[r.Key()]; ok {
				s.rows[r.Key()] = old
			} else {
				delete(s.rows, r.Key())
			}
		}
		return fmt.Errorf("advmatch: persist: %w", err)
	}
	return nil
}

// Touch implements Store.
func (s *FileStore) Touch(_ context.Context, tenant string, keys []Key, at time.Time) error {
	if len(keys) == 0 {
		return nil
	}
	t := NormTenant(tenant)
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, k := range keys {
		k.TenantID = t // a touch can only ever name the batch's own tenant
		if m, ok := s.rows[k]; ok && at.After(m.LastEvaluated) {
			m.LastEvaluated = at.UTC()
			s.rows[k] = m
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.flushLocked()
}

// Remove implements Store.
func (s *FileStore) Remove(_ context.Context, tenant string, keys []Key) error {
	if len(keys) == 0 {
		return nil
	}
	t := NormTenant(tenant)
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := make(map[Key]Match, len(keys))
	for _, k := range keys {
		k.TenantID = t // a removal can only ever name the batch's own tenant
		if old, ok := s.rows[k]; ok {
			prev[k] = old
			delete(s.rows, k)
		}
	}
	if len(prev) == 0 {
		return nil
	}
	if err := s.flushLocked(); err != nil {
		for k, old := range prev { // roll back: memory never runs ahead of disk
			s.rows[k] = old
		}
		return fmt.Errorf("advmatch: persist: %w", err)
	}
	return nil
}

// List implements Store.
func (s *FileStore) List(_ context.Context, p Principal, f Filter) ([]Match, error) {
	out := []Match{}
	if p.Deny {
		return out, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for k, m := range s.rows {
		if !p.Admits(k.TenantID) || !filterOK(m, f) {
			continue
		}
		out = append(out, m)
		if len(out) > MaxListRows {
			return nil, ErrTooMany
		}
	}
	sort.Slice(out, func(i, j int) bool { return lessKey(out[i].Key(), out[j].Key()) })
	return out, nil
}

func filterOK(m Match, f Filter) bool {
	return (f.DeviceID == "" || m.DeviceID == f.DeviceID) &&
		(f.Source == "" || m.Source == f.Source) &&
		(f.AdvisoryID == "" || m.AdvisoryID == f.AdvisoryID)
}

// ── Postgres backend (migrations 0084 + 0086) ────────────────────────────────────────

// DB is the injected relational seam.
type DB interface {
	WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error
}

type pgStore struct{ db DB }

// NewPGStore builds the Postgres-backed register.
func NewPGStore(db DB) Store { return &pgStore{db: db} }

const pgCols = `tenant_id, device_id, source, advisory_id, cves, state, reason, matched_version,
	platform, severity, cvss, kev, critical, title, url, first_seen, last_evaluated, updated_at,
	exposure, exposure_stale`

func scanMatch(rows pgx.Rows) (Match, error) {
	var m Match
	var exp []byte
	if err := rows.Scan(&m.TenantID, &m.DeviceID, &m.Source, &m.AdvisoryID, &m.CVEs, &m.State, &m.Reason,
		&m.MatchedVersion, &m.Platform, &m.Severity, &m.CVSS, &m.KEV, &m.Critical, &m.Title, &m.URL,
		&m.FirstSeen, &m.LastEvaluated, &m.UpdatedAt, &exp, &m.ExposureStale); err != nil {
		return Match{}, err
	}
	if len(exp) > 0 {
		// The column is written only by this package (bounded, normalized);
		// an unreadable value is dropped rather than failing the whole read.
		var e Exposure
		if json.Unmarshal(exp, &e) == nil {
			m.Exposure = normalizeExposure(e)
		}
	}
	m.FirstSeen, m.LastEvaluated, m.UpdatedAt = m.FirstSeen.UTC(), m.LastEvaluated.UTC(), m.UpdatedAt.UTC()
	if m.CVEs == nil {
		m.CVEs = []string{}
	}
	return m, nil
}

func (p *pgStore) TenantRows(ctx context.Context, tenant string) ([]Match, error) {
	out := []Match{}
	t := NormTenant(tenant)
	err := p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+pgCols+` FROM advisory_matches
		    WHERE tenant_id = $1 ORDER BY device_id, source, advisory_id LIMIT $2`, t, MaxListRows+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanMatch(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(out) > MaxListRows {
		return nil, ErrTooMany
	}
	return out, nil
}

func (p *pgStore) Apply(ctx context.Context, tenant string, rows []Match) error {
	if len(rows) == 0 {
		return nil
	}
	norm := make([]Match, 0, len(rows))
	for _, r := range rows {
		norm = append(norm, normalize(r))
	}
	if err := checkTenantRows(tenant, norm); err != nil {
		return err
	}
	exps := make([][]byte, len(norm))
	for i, m := range norm {
		b, err := json.Marshal(m.Exposure)
		if err != nil {
			return fmt.Errorf("advmatch: encode exposure: %w", err)
		}
		exps[i] = b
	}
	return p.db.WithTenant(ctx, NormTenant(tenant), false, func(tx pgx.Tx) error {
		for i, m := range norm {
			if _, err := tx.Exec(ctx, `INSERT INTO advisory_matches (`+pgCols+`)
			    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::jsonb,$20)
			    ON CONFLICT (tenant_id, device_id, source, advisory_id) DO UPDATE SET
			        cves = EXCLUDED.cves, state = EXCLUDED.state, reason = EXCLUDED.reason,
			        matched_version = EXCLUDED.matched_version, platform = EXCLUDED.platform,
			        severity = EXCLUDED.severity, cvss = EXCLUDED.cvss, kev = EXCLUDED.kev,
			        critical = EXCLUDED.critical, title = EXCLUDED.title, url = EXCLUDED.url,
			        last_evaluated = EXCLUDED.last_evaluated, updated_at = EXCLUDED.updated_at,
			        exposure = EXCLUDED.exposure, exposure_stale = EXCLUDED.exposure_stale`,
				m.TenantID, m.DeviceID, m.Source, m.AdvisoryID, m.CVEs, m.State, m.Reason, m.MatchedVersion,
				m.Platform, m.Severity, m.CVSS, m.KEV, m.Critical, m.Title, m.URL,
				m.FirstSeen.UTC(), m.LastEvaluated.UTC(), m.UpdatedAt.UTC(), string(exps[i]), m.ExposureStale); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *pgStore) Touch(ctx context.Context, tenant string, keys []Key, at time.Time) error {
	if len(keys) == 0 {
		return nil
	}
	t := NormTenant(tenant)
	devs := make([]string, 0, len(keys))
	srcs := make([]string, 0, len(keys))
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		devs, srcs, ids = append(devs, k.DeviceID), append(srcs, k.Source), append(ids, k.AdvisoryID)
	}
	return p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE advisory_matches AS m SET last_evaluated = GREATEST(m.last_evaluated, $5)
		    FROM unnest($1::text[], $2::text[], $3::text[]) AS k(device_id, source, advisory_id)
		    WHERE m.tenant_id = $4 AND m.device_id = k.device_id AND m.source = k.source
		      AND m.advisory_id = k.advisory_id`, devs, srcs, ids, t, at.UTC())
		return err
	})
}

func (p *pgStore) Remove(ctx context.Context, tenant string, keys []Key) error {
	if len(keys) == 0 {
		return nil
	}
	t := NormTenant(tenant)
	devs := make([]string, 0, len(keys))
	srcs := make([]string, 0, len(keys))
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		devs, srcs, ids = append(devs, k.DeviceID), append(srcs, k.Source), append(ids, k.AdvisoryID)
	}
	// One tenant's RLS scope (cross=false) AND an explicit tenant predicate:
	// a removal can never reach another tenant's row.
	return p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM advisory_matches AS m
		    USING unnest($1::text[], $2::text[], $3::text[]) AS k(device_id, source, advisory_id)
		    WHERE m.tenant_id = $4 AND m.device_id = k.device_id AND m.source = k.source
		      AND m.advisory_id = k.advisory_id`, devs, srcs, ids, t)
		return err
	})
}

func (p *pgStore) List(ctx context.Context, pr Principal, f Filter) ([]Match, error) {
	out := []Match{}
	if pr.Deny {
		return out, nil
	}
	err := p.db.WithTenant(ctx, NormTenant(pr.Tenant), pr.Cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+pgCols+` FROM advisory_matches
		    WHERE ($1 = '' OR device_id = $1) AND ($2 = '' OR source = $2) AND ($3 = '' OR advisory_id = $3)
		      AND NOT (tenant_id = ANY($4::text[]))
		    ORDER BY tenant_id, device_id, source, advisory_id LIMIT $5`,
			f.DeviceID, f.Source, f.AdvisoryID, pr.hiddenTenants(), MaxListRows+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanMatch(rows)
			if err != nil {
				return err
			}
			// Belt and braces: the Go rule runs on every row, so a predicate
			// dropped from the SQL still cannot put a hidden row on the wire.
			if !pr.Admits(m.TenantID) {
				continue
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(out) > MaxListRows {
		return nil, ErrTooMany
	}
	return out, nil
}
