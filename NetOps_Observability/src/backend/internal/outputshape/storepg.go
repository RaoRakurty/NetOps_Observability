// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

// storepg.go — the Postgres view store (migration 0081, `tac_output_views` with
// the tenant_iso FORCE-RLS policy).
//
// Every statement runs inside WithTenant so the policy always has its GUC. The
// scoped reads carry no `WHERE tenant_id = …`: that is RLS's job, and a
// redundant predicate would let a future edit remove the real enforcement while
// the tests stayed green. There is no platform-scoped read at all.
//
// The one-view-per-(platform, command) rule is a UNIQUE index, so two concurrent
// creates cannot both land; the per-tenant ceiling is counted inside the insert's
// own transaction for the same reason.

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DB is the injected relational seam: run fn in a transaction whose row-level
// security is scoped to tenant.
type DB interface {
	WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error
}

// PGStore is the Postgres-backed view store.
type PGStore struct {
	db  DB
	now func() time.Time
}

var _ Store = (*PGStore)(nil)

// NewPGStore wraps the relational seam.
func NewPGStore(db DB) *PGStore {
	return &PGStore{db: db, now: func() time.Time { return time.Now().UTC() }}
}

// pgTimeout bounds every statement (§9: all IO has a timeout).
const pgTimeout = 10 * time.Second

// isUniqueViolation reports the one-view-per-command index refusing a row.
func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func scanView(raw []byte, tenant string) (View, error) {
	var v View
	if err := json.Unmarshal(raw, &v); err != nil {
		return View{}, err
	}
	v.TenantID = tenant
	return v, nil
}

// List returns one tenant's views.
func (s *PGStore) List(ctx context.Context, tenant string) ([]View, error) {
	t, err := concreteTenant(tenant)
	if err != nil {
		return []View{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	out := []View{}
	err = s.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		rows, qerr := tx.Query(ctx, `SELECT data FROM tac_output_views ORDER BY dialect, command_key, view_id`)
		if qerr != nil {
			return qerr
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if serr := rows.Scan(&raw); serr != nil {
				return serr
			}
			v, jerr := scanView(raw, t)
			if jerr != nil {
				return jerr
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	SortViews(out)
	return out, nil
}

// Get returns one view; another tenant's id is hidden by RLS and answers
// ErrNotFound exactly like an absent one.
func (s *PGStore) Get(ctx context.Context, tenant, id string) (View, error) {
	t, err := concreteTenant(tenant)
	if err != nil {
		return View{}, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var out View
	err = s.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		var raw []byte
		qerr := tx.QueryRow(ctx, `SELECT data FROM tac_output_views WHERE view_id=$1`, id).Scan(&raw)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if qerr != nil {
			return qerr
		}
		v, jerr := scanView(raw, t)
		out = v
		return jerr
	})
	if err != nil {
		return View{}, err
	}
	return out, nil
}

// Create stores a new view.
func (s *PGStore) Create(ctx context.Context, in View) (View, error) {
	t, err := concreteTenant(in.TenantID)
	if err != nil {
		return View{}, err
	}
	in, err = stamp(in, t, s.now())
	if err != nil {
		return View{}, err
	}
	data, merr := json.Marshal(in)
	if merr != nil {
		return View{}, merr
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	err = s.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		var n int
		if cerr := tx.QueryRow(ctx, `SELECT count(*) FROM tac_output_views`).Scan(&n); cerr != nil {
			return cerr
		}
		if n >= MaxViewsPerTenant {
			return ErrFull
		}
		_, ierr := tx.Exec(ctx,
			`INSERT INTO tac_output_views (tenant_id, view_id, dialect, command_key, name, version, data, created_by, created_at, updated_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			in.TenantID, in.ID, in.Dialect, NormCommand(in.Command), in.Name, in.Version, data, in.CreatedBy, in.CreatedAt, in.UpdatedAt)
		if isUniqueViolation(ierr) {
			return ErrDuplicate
		}
		return ierr
	})
	if err != nil {
		return View{}, err
	}
	return in, nil
}

// Update replaces a view's content; identity is kept and the version bumps.
func (s *PGStore) Update(ctx context.Context, tenant, id string, next View) (View, error) {
	t, err := concreteTenant(tenant)
	if err != nil {
		return View{}, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var out View
	err = s.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		var raw []byte
		qerr := tx.QueryRow(ctx, `SELECT data FROM tac_output_views WHERE view_id=$1 FOR UPDATE`, id).Scan(&raw)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if qerr != nil {
			return qerr
		}
		prev, jerr := scanView(raw, t)
		if jerr != nil {
			return jerr
		}
		prev.ID = id
		merged := merge(prev, next, s.now())
		data, merr := json.Marshal(merged)
		if merr != nil {
			return merr
		}
		_, uerr := tx.Exec(ctx,
			`UPDATE tac_output_views SET dialect=$2, command_key=$3, name=$4, version=$5, data=$6, updated_at=$7 WHERE view_id=$1`,
			id, merged.Dialect, NormCommand(merged.Command), merged.Name, merged.Version, data, merged.UpdatedAt)
		if isUniqueViolation(uerr) {
			return ErrDuplicate
		}
		out = merged
		return uerr
	})
	if err != nil {
		return View{}, err
	}
	return out, nil
}

// Delete removes a view.
func (s *PGStore) Delete(ctx context.Context, tenant, id string) error {
	t, err := concreteTenant(tenant)
	if err != nil {
		return ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	return s.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		tag, derr := tx.Exec(ctx, `DELETE FROM tac_output_views WHERE view_id=$1`, id)
		if derr != nil {
			return derr
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}
