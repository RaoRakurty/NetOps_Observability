// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

// storepg.go — the Postgres episode store (migration 0085:
// security_notify_episodes + security_notify_tenants, tenant_iso FORCE RLS).
//
// Every statement runs inside WithTenant so the policy always has its GUC. The
// scoped reads carry no `WHERE tenant_id = …`: that is RLS's job, and a
// redundant predicate would let a future edit remove the real enforcement while
// the tests stayed green. Writes stamp tenant_id from the argument (the
// observing tenant), never from the episode body.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// DB is the injected relational seam.
type DB interface {
	WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error
}

// PGStore is the Postgres-backed store.
type PGStore struct{ db DB }

var _ Store = (*PGStore)(nil)

// NewPGStore wraps the relational seam.
func NewPGStore(db DB) *PGStore { return &PGStore{db: db} }

// pgTimeout bounds every statement (§9).
const pgTimeout = 10 * time.Second

func scanEpisode(raw []byte, tenant string) (Episode, error) {
	var e Episode
	if err := json.Unmarshal(raw, &e); err != nil {
		return Episode{}, fmt.Errorf("secnotify: decode episode: %w", err)
	}
	e.TenantID = tenant
	return e, nil
}

// Get returns one episode the scope can see.
func (p *PGStore) Get(ctx context.Context, tenant string, cross bool, id string) (Episode, bool, error) {
	if !validEpisodeID(id) {
		return Episode{}, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var (
		ep    Episode
		found bool
	)
	err := p.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		var owner string
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT tenant_id, data FROM security_notify_episodes WHERE episode_id = $1`, id).Scan(&owner, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		e, derr := scanEpisode(raw, owner)
		if derr != nil {
			return derr
		}
		ep, found = e, true
		return nil
	})
	if err != nil {
		return Episode{}, false, err
	}
	return ep, found, nil
}

// Put upserts one episode of tenant.
func (p *PGStore) Put(ctx context.Context, tenant string, ep Episode) error {
	if !validEpisodeID(ep.ID) {
		return fmt.Errorf("secnotify: malformed episode id %q", ep.ID)
	}
	ep.TenantID = tenant
	raw, err := json.Marshal(ep)
	if err != nil {
		return fmt.Errorf("secnotify: encode episode: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	return p.db.WithTenant(ctx, tenant, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
INSERT INTO security_notify_episodes
       (tenant_id, episode_id, obs_type, state, notified, pending_digest, opened_at, last_seen_at, updated_at, data)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), $9)
ON CONFLICT (tenant_id, episode_id) DO UPDATE SET
       obs_type = EXCLUDED.obs_type, state = EXCLUDED.state, notified = EXCLUDED.notified,
       pending_digest = EXCLUDED.pending_digest, opened_at = EXCLUDED.opened_at,
       last_seen_at = EXCLUDED.last_seen_at, updated_at = now(), data = EXCLUDED.data`,
			tenant, ep.ID, ep.Type, ep.State, ep.Notified, ep.PendingDigest, ep.OpenedAt.UTC(), ep.LastSeenAt.UTC(), raw)
		return err
	})
}

// List returns the scope's episodes matching f, newest first.
func (p *PGStore) List(ctx context.Context, tenant string, cross bool, f Filter) ([]Episode, error) {
	limit := f.Limit
	if limit <= 0 || limit > listLimit {
		limit = listLimit
	}
	var notified []string
	if len(f.Notified) > 0 {
		notified = f.Notified
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	out := []Episode{}
	err := p.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
SELECT tenant_id, data FROM security_notify_episodes
 WHERE ($1 = '' OR state = $1)
   AND ($2::text[] IS NULL OR notified = ANY($2))
   AND (NOT $3 OR pending_digest)
 ORDER BY last_seen_at DESC, episode_id
 LIMIT $4`, f.State, notified, f.PendingDigest, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var owner string
			var raw []byte
			if err := rows.Scan(&owner, &raw); err != nil {
				return err
			}
			e, derr := scanEpisode(raw, owner)
			if derr != nil {
				return derr
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// PruneResolved deletes the tenant's resolved episodes last seen before cutoff.
func (p *PGStore) PruneResolved(ctx context.Context, tenant string, before time.Time) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	n := 0
	err := p.db.WithTenant(ctx, tenant, false, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `DELETE FROM security_notify_episodes WHERE state = 'resolved' AND last_seen_at < $1`, before.UTC())
		if err != nil {
			return err
		}
		n = int(ct.RowsAffected())
		return nil
	})
	return n, err
}

// TenantState reads the tenant's digest bookkeeping (zero when absent).
func (p *PGStore) TenantState(ctx context.Context, tenant string) (TenantState, error) {
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var st TenantState
	err := p.db.WithTenant(ctx, tenant, false, func(tx pgx.Tx) error {
		var last *time.Time
		err := tx.QueryRow(ctx, `SELECT last_digest_at FROM security_notify_tenants`).Scan(&last)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if last != nil {
			st.LastDigestAt = last.UTC()
		}
		return nil
	})
	return st, err
}

// PutTenantState upserts it.
func (p *PGStore) PutTenantState(ctx context.Context, tenant string, st TenantState) error {
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	return p.db.WithTenant(ctx, tenant, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
INSERT INTO security_notify_tenants (tenant_id, last_digest_at, updated_at) VALUES ($1, $2, now())
ON CONFLICT (tenant_id) DO UPDATE SET last_digest_at = EXCLUDED.last_digest_at, updated_at = now()`,
			tenant, st.LastDigestAt.UTC())
		return err
	})
}
