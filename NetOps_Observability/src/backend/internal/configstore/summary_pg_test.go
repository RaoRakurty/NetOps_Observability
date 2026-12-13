// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package configstore

import "testing"

// TestCaptureSummaryPG runs the capture-summary assertions against a REAL
// Postgres, as the NOBYPASSRLS app role, so the cross-tenant read genuinely
// goes through the tenant_iso FORCE policy with the platform ('*') scope.
func TestCaptureSummaryPG(t *testing.T) {
	_, _, s := pgFixture(t)
	checkCaptureSummary(t, s)
}
