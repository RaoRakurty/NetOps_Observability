// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// audit_pg.go — the Postgres-backed audit repository (#32).
//
// Unlike the file backend's bounded in-memory ring (load-all + rewrite the whole
// blob on every event), this appends ONE row per event and serves queries
// straight from SQL: newest-first, time-windowed, paginated. It is the first
// store to use PER-REQUEST tenant-scoped reads (the #33 pattern): a scoped
// admin's List runs inside withTenant(tenant) so Row-Level Security filters at
// the database — the platform owner runs '*' and sees all. No app-side tenant
// filtering, no full-table scan into memory.
// DB is the injected relational seam (the portintel.DB idiom).
type DB interface {
	WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error
}

// NewPGStore builds the per-row RLS-backed trail over the injected seam.
func NewPGStore(db DB, errf func(component, msg string, fields map[string]any)) *PGStore {
	if errf == nil {
		errf = func(string, string, map[string]any) {}
	}
	return &PGStore{db: db, errf: errf, queueCap: retryQueueCap, pause: time.Sleep}
}

type PGStore struct {
	errf func(component, msg string, fields map[string]any)
	db   DB

	// Entries whose first write was not confirmed (retry.go).
	mu                          sync.Mutex
	pending                     []pendingEvent
	writing                     bool // one writeAgain is running
	closed                      bool // Drain is over: nothing is queued any more
	queueCap                    int
	pause                       func(time.Duration)
	written, alreadyThere, lost atomic.Uint64
}

// normTenant matches withTenant's GUC normalization (lower+trim) so the stored
// tenant_id column compares equal to the RLS session tenant regardless of the
// casing the caller's claim happened to carry. The verbatim event (original
// casing) is preserved in the JSONB data column.
func normTenant(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

func (s *PGStore) Record(e Event) {
	p, err := prepare(e)
	if err == nil {
		err = s.first(p)
	}
	switch {
	case err == nil:
	case p.data == nil || permanent(err) || errors.Is(err, errSameID):
		s.lose(p.e, "the entry cannot be stored", err)
	default:
		// An audit write must never break the request, and must not be given up
		// either: it is written again in the background (retry.go).
		s.later(p, err)
	}
}

// RecordStrict propagates the persistence error (see Repo): a failed INSERT is
// returned to the caller so a high-value action can refuse to complete rather
// than complete unwitnessed (M19).
//
// It is not written again on its own: the caller has been told that it failed and
// must not find the entry in the trail later as if it had been accepted.
func (s *PGStore) RecordStrict(e Event) error {
	p, err := prepare(e)
	if err != nil {
		return err
	}
	return s.first(p)
}

// errSameID: another entry holds this id. On a first attempt that is not "already
// written": taking it for that would drop this entry without a word.
var errSameID = errors.New("another audit entry has this id")

// first is the first attempt to write an entry.
func (s *PGStore) first(p pendingEvent) error {
	inserted, err := s.insert(p)
	if err == nil && !inserted {
		return errSameID
	}
	return err
}

// prepare gives the entry the time and the id it keeps through every attempt.
func prepare(e Event) (pendingEvent, error) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.ID == "" {
		e.ID = randHex8()
	}
	data, err := json.Marshal(e)
	if err != nil {
		return pendingEvent{e: e}, fmt.Errorf("marshal event: %w", err)
	}
	return pendingEvent{e: e, data: data}, nil
}

// insert writes one entry, once. inserted=false without an error: it was there.
func (s *PGStore) insert(p pendingEvent) (inserted bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	// Record as platform owner ('*'): the middleware logs events across many
	// tenants and the RLS WITH CHECK would reject any tenant_id != the scoped GUC.
	err = s.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`INSERT INTO audit_events (id, tenant_id, ts, data) VALUES ($1, $2, $3, $4)
			 ON CONFLICT (id) DO NOTHING`,
			p.e.ID, normTenant(p.e.Tenant), p.e.Time, p.data)
		inserted = err == nil && tag.RowsAffected() == 1
		return err
	})
	return inserted, err
}

// notSystemDelivery is IsSystemDelivery, negated, as SQL. It must stay the exact
// predicate of audit_events_people_ts_idx (migration 0088): written any other
// way Postgres cannot use that index and reads the whole table per page.
const notSystemDelivery = `NOT (data->>'path' LIKE '/api/internal/%' AND data->>'decision' = 'allow')`

// pgWhere builds the shared time-window fragment for List and Count so a
// page and its reported total are always computed under identical filters.
// Fragments are constant (no user input) — only the parameterized values vary.
func pgWhere(q Query) (string, []any) {
	args := []any{}
	var conds []string
	if !q.Before.IsZero() {
		args = append(args, q.Before)
		conds = append(conds, fmt.Sprintf("ts < $%d", len(args)))
	}
	if !q.Since.IsZero() {
		args = append(args, q.Since)
		conds = append(conds, fmt.Sprintf("ts >= $%d", len(args)))
	}
	if q.Path != "" {
		// data->>'path' rather than a LIKE: an exact match on the JSON field,
		// so a caller cannot turn this into a scan or a prefix probe.
		args = append(args, q.Path)
		conds = append(conds, fmt.Sprintf("data->>'path' = $%d", len(args)))
	}
	if q.BindingID != "" {
		// Same exact-match discipline as Path. The binding id is an opaque
		// server-minted string; it is parameterized, never interpolated, and
		// the RLS tenant scope still applies on top of it.
		args = append(args, q.BindingID)
		conds = append(conds, fmt.Sprintf("data->>'binding_id' = $%d", len(args)))
	}
	if q.HideSystem {
		conds = append(conds, notSystemDelivery)
	}
	conds = q.where(conds, func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	})
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// Count is the TRUE number of audit rows visible to this principal in the
// window — the number that makes unbounded growth of an unbounded table
// observable at all (F-57). RLS scopes it exactly like List.
func (s *PGStore) Count(tenant string, cross bool, q Query) int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	where, args := pgWhere(q)
	var n int
	if err := s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM audit_events"+where, args...).Scan(&n)
	}); err != nil {
		// -1 is "unknown", never 0: on the audit surface, a failed count must
		// not be able to render as "no privileged actions occurred" (F-73's
		// lesson applied to the total).
		s.errf("audit", "count trail", map[string]any{"error": err.Error()})
		return -1
	}
	return n
}

func (s *PGStore) List(tenant string, cross bool, q Query) ([]Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	where, args := pgWhere(q)
	sql := "SELECT data FROM audit_events" + where
	args = append(args, ClampLimit(q.Limit))
	sql += fmt.Sprintf(" ORDER BY ts DESC, id DESC LIMIT $%d", len(args))
	if q.Offset > 0 {
		args = append(args, q.Offset)
		sql += fmt.Sprintf(" OFFSET $%d", len(args))
	}

	var out []Event
	// RLS scopes the read: a scoped tenant sees only its own rows; '*' sees all.
	if err := s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var data []byte
			if err := rows.Scan(&data); err != nil {
				return err
			}
			var e Event
			if err := json.Unmarshal(data, &e); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	}); err != nil {
		// F-73: `return nil` here rendered as `{"events":[],"count":0}` with a
		// 200 — a SIEM polling through a PG blip or an RLS regression recorded
		// "no privileged actions occurred". The error must reach the caller.
		s.errf("audit", "query trail", map[string]any{"error": err.Error()})
		return nil, err
	}
	return out, nil
}
