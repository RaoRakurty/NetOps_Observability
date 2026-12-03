// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

// import.go — the one-time file→Postgres cutover for output views (the
// main.domainImportCollections seam, docs/DEPLOY_POSTGRES_APPSTATE.md).
//
// Stricter than NewFileStore, which drops an unreadable row and records LoadErr
// so a running install keeps serving: a migration REFUSES instead, because a
// dropped view is a tenant's work the operator never gets back. Every row is
// re-validated through the same four checks a write goes through, so a cutover
// cannot carry in a view the API would refuse today.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// importTimeout bounds the whole-collection write (§9).
const importTimeout = 2 * time.Minute

// CountRows reports how many view rows the Postgres target holds across every
// tenant. It is the ONE platform-scope read in this feature and exists only for
// the importer's marker gate; it exposes a count, never a row.
func CountRows(ctx context.Context, db DB) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, pgTimeout)
	defer cancel()
	var n int
	err := db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM tac_output_views`).Scan(&n)
	})
	return n, err
}

// ImportFile writes the file store into tac_output_views, preserving each
// view's id, owning tenant, version and timestamps. Returns the rows written.
func ImportFile(ctx context.Context, db DB, raw []byte) (int, error) {
	var buckets map[string][]View
	if err := json.Unmarshal(raw, &buckets); err != nil {
		return 0, fmt.Errorf("outputshape: the output-view file is malformed: %w", err)
	}
	val := NewValidator(nil)
	type row struct {
		v    View
		data []byte
	}
	rows := []row{}
	for rawTenant, list := range buckets {
		tenant, err := concreteTenant(rawTenant)
		if err != nil {
			return 0, fmt.Errorf("outputshape: the output-view file holds a non-concrete tenant bucket %q", rawTenant)
		}
		if len(list) > MaxViewsPerTenant {
			return 0, fmt.Errorf("outputshape: tenant %s holds %d views, over the %d cap — refusing to import a truncated set",
				tenant, len(list), MaxViewsPerTenant)
		}
		seen := map[string]string{}
		for _, stored := range list {
			if !ValidID(stored.ID) {
				return 0, fmt.Errorf("outputshape: tenant %s holds a view with an invalid id %q", tenant, stored.ID)
			}
			v, res := val.Validate(stored)
			if !res.OK {
				return 0, fmt.Errorf("outputshape: tenant %s view %s no longer passes validation: %s", tenant, stored.ID, res.First())
			}
			// Identity is the stored row's; the BUCKET is authoritative for
			// ownership (§3a rule 2).
			v.ID, v.TenantID, v.CreatedBy = stored.ID, tenant, clip(stored.CreatedBy, 128)
			v.CreatedAt, v.UpdatedAt, v.Version = stored.CreatedAt, stored.UpdatedAt, stored.Version
			if v.Version < 1 {
				v.Version = 1
			}
			if v.CreatedAt.IsZero() {
				v.CreatedAt = time.Now().UTC()
			}
			if v.UpdatedAt.IsZero() {
				v.UpdatedAt = v.CreatedAt
			}
			if other, dup := seen[v.key()]; dup {
				return 0, fmt.Errorf("outputshape: tenant %s holds two views (%s, %s) for the same platform and command", tenant, other, v.ID)
			}
			seen[v.key()] = v.ID
			data, merr := json.Marshal(v)
			if merr != nil {
				return 0, merr
			}
			rows = append(rows, row{v: v, data: data})
		}
	}
	if len(rows) == 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, importTimeout)
	defer cancel()
	err := db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		for _, r := range rows {
			if _, err := tx.Exec(ctx,
				`INSERT INTO tac_output_views (tenant_id, view_id, dialect, command_key, name, version, data, created_by, created_at, updated_at)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				r.v.TenantID, r.v.ID, r.v.Dialect, NormCommand(r.v.Command), r.v.Name, r.v.Version,
				r.data, r.v.CreatedBy, r.v.CreatedAt, r.v.UpdatedAt); err != nil {
				return fmt.Errorf("outputshape: import view %s (tenant %s): %w", r.v.ID, r.v.TenantID, err)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(rows), nil
}
