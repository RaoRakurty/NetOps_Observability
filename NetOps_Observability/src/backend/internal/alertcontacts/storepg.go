// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertcontacts

// storepg.go — the Postgres store (migration 0086: tenant_alert_contacts,
// tenant_iso FORCE RLS).
//
// Every statement runs inside WithTenant so the policy always has its GUC. The
// scoped reads carry no `WHERE tenant_id = …`: that is RLS's job, and a
// redundant predicate would let a future edit remove the real enforcement while
// the tests stayed green. Writes stamp tenant_id from the argument (the
// caller's token tenant), never from the contact body.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

const pgTimeout = 10 * time.Second

const selectCols = `tenant_id, contact_id, kind, address, label, enabled, created_at, updated_at, last_test_at, last_test`

func scanContact(row pgx.Row) (Contact, error) {
	var c Contact
	var lastAt *time.Time
	if err := row.Scan(&c.TenantID, &c.ID, &c.Kind, &c.Address, &c.Label, &c.Enabled, &c.CreatedAt, &c.UpdatedAt, &lastAt, &c.LastTest); err != nil {
		return Contact{}, err
	}
	c.CreatedAt, c.UpdatedAt = c.CreatedAt.UTC(), c.UpdatedAt.UTC()
	if lastAt != nil {
		t := lastAt.UTC()
		c.LastTestAt = &t
	}
	return c, nil
}

// List returns the scope's contacts.
func (p *PGStore) List(ctx context.Context, tenant string, cross bool) ([]Contact, error) {
	if !cross {
		t, ok := CustomerTenant(tenant)
		if !ok {
			return []Contact{}, nil
		}
		tenant = t
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	out := []Contact{}
	err := p.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+selectCols+` FROM tenant_alert_contacts ORDER BY tenant_id, kind, address, contact_id LIMIT 10000`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanContact(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Get returns one contact the scope can see.
func (p *PGStore) Get(ctx context.Context, tenant string, cross bool, id string) (Contact, bool, error) {
	if !ValidID(id) {
		return Contact{}, false, nil
	}
	if !cross {
		t, ok := CustomerTenant(tenant)
		if !ok {
			return Contact{}, false, nil
		}
		tenant = t
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var (
		c     Contact
		found bool
	)
	err := p.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		got, err := scanContact(tx.QueryRow(ctx, `SELECT `+selectCols+` FROM tenant_alert_contacts WHERE contact_id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		c, found = got, true
		return nil
	})
	return c, found, err
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// Create inserts under tenant, under a per-tenant transaction lock so two
// concurrent creates cannot pass the cap together.
func (p *PGStore) Create(ctx context.Context, tenant string, c Contact) error {
	t, ok := CustomerTenant(tenant)
	if !ok {
		return ErrTenant
	}
	if !ValidID(c.ID) {
		return fmt.Errorf("alertcontacts: malformed id")
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	err := p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('tenant_alert_contacts:' || $1))`, t); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenant_alert_contacts WHERE kind = $1`, c.Kind).Scan(&n); err != nil {
			return err
		}
		if n >= Limit(c.Kind) {
			return ErrLimit
		}
		_, err := tx.Exec(ctx, `
INSERT INTO tenant_alert_contacts (tenant_id, contact_id, kind, address, label, enabled, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`, t, c.ID, c.Kind, c.Address, c.Label, c.Enabled, c.CreatedAt.UTC())
		return err
	})
	if isUniqueViolation(err) {
		return ErrDuplicate
	}
	return err
}

// Update rewrites an existing contact of tenant.
func (p *PGStore) Update(ctx context.Context, tenant string, c Contact) (bool, error) {
	t, ok := CustomerTenant(tenant)
	if !ok || !ValidID(c.ID) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	n := int64(0)
	err := p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `
UPDATE tenant_alert_contacts SET address = $2, label = $3, enabled = $4, updated_at = $5
 WHERE contact_id = $1`, c.ID, c.Address, c.Label, c.Enabled, c.UpdatedAt.UTC())
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return nil
	})
	if isUniqueViolation(err) {
		return false, ErrDuplicate
	}
	return n == 1, err
}

// Delete removes one contact of tenant.
func (p *PGStore) Delete(ctx context.Context, tenant, id string) (bool, error) {
	t, ok := CustomerTenant(tenant)
	if !ok || !ValidID(id) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	n := int64(0)
	err := p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `DELETE FROM tenant_alert_contacts WHERE contact_id = $1`, id)
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return nil
	})
	return n == 1, err
}

// RecordTest stamps the outcome of a test send.
func (p *PGStore) RecordTest(ctx context.Context, tenant, id string, at time.Time, ok bool) error {
	t, okT := CustomerTenant(tenant)
	if !okT || !ValidID(id) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	return p.db.WithTenant(ctx, t, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenant_alert_contacts SET last_test_at = $2, last_test = $3 WHERE contact_id = $1`, id, at.UTC(), testWord(ok))
		return err
	})
}
