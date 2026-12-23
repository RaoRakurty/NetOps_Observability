// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package prioritystore

// store_pg.go — the Postgres store (migration 0090, tenant_iso FORCE RLS).
//
// Every statement runs inside WithTenant, so the policy always has its GUC.
// Scoped reads carry no `WHERE tenant_id = …`: that is RLS's job, and a
// redundant predicate would let an edit remove the real enforcement while the
// tests stayed green. Writes stamp tenant_id from the argument (the caller's
// token tenant), never from a body.
//
// Record's UPDATE names only the auto_* and policy columns (plus revision and
// updated_at). That is what makes "a later evaluation cannot overwrite a
// person" structural.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/casepriority"
	"netops/backend/internal/prioritypolicy"
)

// DB is the injected relational seam (platformdb.DB).
type DB interface {
	WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error
}

// PGStore is the Postgres-backed store.
type PGStore struct{ db DB }

var _ Store = (*PGStore)(nil)

// NewPGStore wraps the relational seam.
func NewPGStore(db DB) *PGStore { return &PGStore{db: db} }

const pgTimeout = 10 * time.Second

const rowCols = `tenant_id, subject_kind, subject_id, auto_level, auto_reason, inputs, rules_rev, computed_at,
	set_level, set_by, set_at, set_reason, auto_when_set, revision, updated_at,
	business_level, impact_basis, policy_reason, policy_rev`

func scanRow(row pgx.Row) (Row, error) {
	var (
		r        Row
		inputs   []byte
		computed *time.Time
		setLevel *int16
		setBy    string
		setAt    *time.Time
		setWhy   string
		autoLvl  int16
		whenSet  int16
		bizLvl   int16
		basis    string
	)
	if err := row.Scan(&r.TenantID, &r.Subject.Kind, &r.Subject.ID, &autoLvl, &r.Auto.Reason, &inputs, &r.Auto.RulesRev, &computed,
		&setLevel, &setBy, &setAt, &setWhy, &whenSet, &r.Revision, &r.Updated,
		&bizLvl, &basis, &r.Auto.Business.Reason, &r.Auto.Business.Rev); err != nil {
		return Row{}, err
	}
	r.Auto.Level = casepriority.Level(autoLvl)
	r.Auto.Business.Level, r.Auto.Business.Basis = casepriority.Level(bizLvl), prioritypolicy.Basis(basis)
	// Held is not a column: it is what the two levels say.
	r.Auto.Business.Held = r.Auto.Business.Rev != "" && r.Auto.Level == casepriority.P1 && r.Auto.Business.Level != casepriority.P1
	if len(inputs) > 0 && string(inputs) != "{}" {
		if err := json.Unmarshal(inputs, &r.Auto.Result); err != nil {
			return Row{}, fmt.Errorf("prioritystore: stored inputs: %w", err)
		}
	}
	if computed != nil {
		r.Auto.ComputedAt = computed.UTC()
	}
	if setLevel != nil && setAt != nil {
		r.Set = &Choice{Level: casepriority.Level(*setLevel), By: setBy, Reason: setWhy, At: setAt.UTC()}
	}
	r.AutoWhenSet = casepriority.Level(whenSet)
	r.Updated = r.Updated.UTC()
	return r, nil
}

func (p *PGStore) lockRow(ctx context.Context, tx pgx.Tx, s Subject) (Row, bool, error) {
	r, err := scanRow(tx.QueryRow(ctx, `SELECT `+rowCols+` FROM case_priorities
		WHERE subject_kind = $1 AND subject_id = $2 FOR UPDATE`, s.Kind, s.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Row{}, false, nil
	}
	if err != nil {
		return Row{}, false, err
	}
	return r, true, nil
}

func insertChange(ctx context.Context, tx pgx.Tx, c Change) error {
	_, err := tx.Exec(ctx, `INSERT INTO priority_changes
		(tenant_id, subject_kind, subject_id, source, from_level, to_level, auto_level, fault_class, role, scope, actor, reason, at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		c.TenantID, c.Subject.Kind, c.Subject.ID, c.Source, int16(c.From), int16(c.To), int16(c.Auto),
		c.Class, c.Role, c.Width, c.Actor, c.Reason, c.At)
	return err
}

// Record implements Store.
func (p *PGStore) Record(ctx context.Context, tenant string, s Subject, a Auto) (Row, bool, error) {
	t, err := Tenant(tenant)
	if err != nil {
		return Row{}, false, err
	}
	if err := s.Validate(); err != nil {
		return Row{}, false, err
	}
	a.ComputedAt = a.ComputedAt.UTC()
	if err := a.validate(); err != nil {
		return Row{}, false, err
	}
	inputs, err := json.Marshal(a.Result)
	if err != nil {
		return Row{}, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var (
		out     Row
		changed bool
	)
	err = p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		// Create the row if it is new; ON CONFLICT DO NOTHING leaves an
		// existing row (and a person's choice on it) alone.
		if _, err := tx.Exec(ctx, `INSERT INTO case_priorities (tenant_id, subject_kind, subject_id)
			VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, t, s.Kind, s.ID); err != nil {
			return err
		}
		before, _, err := p.lockRow(ctx, tx, s)
		if err != nil {
			return err
		}
		changed = before.Auto.ComputedAt.IsZero() || before.Auto.Level != a.Level
		bump := 0
		if changed {
			bump = 1
			if err := insertChange(ctx, tx, autoChange(t, s, before.Auto, a)); err != nil {
				return err
			}
		}
		// Only the automatic columns. Never set_*.
		out, err = scanRow(tx.QueryRow(ctx, `UPDATE case_priorities SET
			auto_level = $3, auto_reason = $4, inputs = $5, fault_class = $6, role = $7, scope = $8,
			rules_rev = $9, computed_at = $10, revision = revision + $11, updated_at = $10,
			business_level = $12, impact_basis = $13, policy_reason = $14, policy_rev = $15
			WHERE subject_kind = $1 AND subject_id = $2
			RETURNING `+rowCols,
			s.Kind, s.ID, int16(a.Level), a.Reason, inputs, string(a.Result.Class), a.Result.Role, string(a.Result.Width),
			a.RulesRev, a.ComputedAt, bump,
			int16(a.Business.Level), string(a.Business.Basis), a.Business.Reason, a.Business.Rev))
		return err
	})
	if err != nil {
		return Row{}, false, err
	}
	return out, changed, nil
}

// Get implements Store.
func (p *PGStore) Get(ctx context.Context, tenant string, cross bool, s Subject) (Row, bool, error) {
	rows, err := p.List(ctx, tenant, cross, []Subject{s})
	if err != nil || len(rows) == 0 {
		return Row{}, false, err
	}
	if !cross && len(rows) > 1 {
		return Row{}, false, errors.New("prioritystore: one subject, several rows")
	}
	return rows[0], true, nil
}

// List implements Store.
func (p *PGStore) List(ctx context.Context, tenant string, cross bool, subjects []Subject) ([]Row, error) {
	if err := validSubjects(subjects); err != nil {
		return nil, err
	}
	out := []Row{}
	if len(subjects) == 0 {
		return out, nil
	}
	scope := tenant
	if !cross {
		t, err := Tenant(tenant)
		if err != nil {
			return nil, err
		}
		scope = t
	}
	kinds := make([]string, len(subjects))
	ids := make([]string, len(subjects))
	for i, s := range subjects {
		kinds[i], ids[i] = s.Kind, s.ID
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	err := p.db.WithTenant(ctx, scope, cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+rowCols+` FROM case_priorities
			WHERE (subject_kind, subject_id) IN (SELECT * FROM unnest($1::text[], $2::text[]))
			ORDER BY tenant_id, subject_kind, subject_id`, kinds, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRow(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Set implements Store.
func (p *PGStore) Set(ctx context.Context, tenant string, s Subject, c Choice, revision int64) (Row, error) {
	t, err := Tenant(tenant)
	if err != nil {
		return Row{}, err
	}
	if err := s.Validate(); err != nil {
		return Row{}, err
	}
	c.At = c.At.UTC()
	if err := c.validate(); err != nil {
		return Row{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var out Row
	err = p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO case_priorities (tenant_id, subject_kind, subject_id)
			VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, t, s.Kind, s.ID); err != nil {
			return err
		}
		before, _, err := p.lockRow(ctx, tx, s)
		if err != nil {
			return err
		}
		if before.Revision != revision {
			return ErrStale
		}
		if err := insertChange(ctx, tx, personChange(t, s, before, c.Level, c.By, c.Reason, c.At)); err != nil {
			return err
		}
		out, err = scanRow(tx.QueryRow(ctx, `UPDATE case_priorities SET
			set_level = $3, set_by = $4, set_at = $5, set_reason = $6, auto_when_set = auto_level,
			revision = revision + 1, updated_at = $5
			WHERE subject_kind = $1 AND subject_id = $2
			RETURNING `+rowCols, s.Kind, s.ID, int16(c.Level), c.By, c.At, c.Reason))
		return err
	})
	if err != nil {
		return Row{}, err
	}
	return out, nil
}

// Clear implements Store.
func (p *PGStore) Clear(ctx context.Context, tenant string, s Subject, by string, at time.Time, revision int64) (Row, error) {
	t, err := Tenant(tenant)
	if err != nil {
		return Row{}, err
	}
	if err := s.Validate(); err != nil {
		return Row{}, err
	}
	if err := text(by, 256, "by"); err != nil || strings.TrimSpace(by) == "" || at.IsZero() {
		return Row{}, fmt.Errorf("%w: who cleared it, and when, are required", ErrInvalid)
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var out Row
	err = p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		before, found, err := p.lockRow(ctx, tx, s)
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		if before.Revision != revision {
			return ErrStale
		}
		if before.Set == nil {
			out = before
			return nil
		}
		if err := insertChange(ctx, tx, personChange(t, s, before, before.Auto.Level, by, "", at)); err != nil {
			return err
		}
		out, err = scanRow(tx.QueryRow(ctx, `UPDATE case_priorities SET
			set_level = NULL, set_by = '', set_at = NULL, set_reason = '', auto_when_set = 0,
			revision = revision + 1, updated_at = $3
			WHERE subject_kind = $1 AND subject_id = $2
			RETURNING `+rowCols, s.Kind, s.ID, at.UTC()))
		return err
	})
	if err != nil {
		return Row{}, err
	}
	return out, nil
}

// History implements Store.
func (p *PGStore) History(ctx context.Context, tenant string, cross bool, s Subject) ([]Change, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	scope := tenant
	if !cross {
		t, err := Tenant(tenant)
		if err != nil {
			return nil, err
		}
		scope = t
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	out := []Change{}
	err := p.db.WithTenant(ctx, scope, cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tenant_id, subject_kind, subject_id, source, from_level, to_level, auto_level,
			fault_class, role, scope, actor, reason, at
			FROM priority_changes WHERE subject_kind = $1 AND subject_id = $2
			ORDER BY at DESC, id DESC LIMIT $3`, s.Kind, s.ID, MaxHistory)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				c             Change
				from, to, aut int16
			)
			if err := rows.Scan(&c.TenantID, &c.Subject.Kind, &c.Subject.ID, &c.Source, &from, &to, &aut,
				&c.Class, &c.Role, &c.Width, &c.Actor, &c.Reason, &c.At); err != nil {
				return err
			}
			c.From, c.To, c.Auto = casepriority.Level(from), casepriority.Level(to), casepriority.Level(aut)
			c.At = c.At.UTC()
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
