// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/platformdb"
	"netops/backend/nms"
)

// TestPgUniFiIntegrationUnderTenantIso proves the UniFi controller connection
// on the real FORCE-RLS integrations tables (migration 0020), run as the
// non-superuser app role: two tenants' UniFi controllers each read only their
// own row and credentials, a cross-tenant get/delete finds nothing, the
// password is stored only as vault ciphertext (never plaintext in the row),
// and the env break-glass presence check sees them. Gated on DATABASE_URL_TEST.
func TestPgUniFiIntegrationUnderTenantIso(t *testing.T) {
	adminDSN := os.Getenv("DATABASE_URL_TEST")
	if adminDSN == "" {
		t.Skip("set DATABASE_URL_TEST to run the Postgres UniFi isolation test")
	}
	ctx := context.Background()
	ps, err := platformdb.NewPGStore(ctx, provisionAppRole(ctx, t, adminDSN))
	if err != nil {
		t.Fatalf("newPgStore: %v", err)
	}
	defer ps.DB().Close()
	st := nms.NewPGStore(ps.DB(), newTestVault(t))

	if nmsUniFiConfigured(st)(ctx) {
		t.Fatal("no UniFi integration yet: the env break-glass must not be suppressed")
	}
	pw := "unifi-pg-" + t.Name() // built at run time: no credential-shaped literal
	ids := map[string]string{"t_unifi_a": "nmsi-unifi-a", "t_unifi_b": "nmsi-unifi-b"}
	for tenant, id := range ids {
		if err := st.Upsert(ctx, nms.Integration{Tenant: tenant, ID: id, Vendor: "unifi", Product: "Ubiquiti UniFi Network",
			DisplayName: tenant, BaseURL: "https://" + tenant + ".example:8443", Enabled: false, PollIntervalS: 60}); err != nil {
			t.Fatalf("upsert %s: %v", tenant, err)
		}
		if err := st.SetCredentials(ctx, tenant, id, map[string]string{"username": "ro", "password": pw + tenant, "site": "default"}); err != nil {
			t.Fatalf("credentials %s: %v", tenant, err)
		}
	}
	for tenant, id := range ids {
		list, err := st.List(ctx, tenant, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].ID != id || list[0].Vendor != "unifi" {
			t.Fatalf("%s lists %+v, want only its own UniFi controller", tenant, list)
		}
		creds, names, err := st.Credentials(ctx, tenant, id)
		if err != nil || creds.Password != pw+tenant || creds.Extra["site"] != "default" || len(names) != 3 {
			t.Fatalf("%s own credentials: names=%v err=%v", tenant, names, err)
		}
	}
	// Cross-tenant by id: not found, and a delete aimed at it changes nothing.
	if _, ok, err := st.Get(ctx, "t_unifi_a", false, "nmsi-unifi-b"); err != nil || ok {
		t.Fatalf("tenant A Get of B's controller: ok=%v err=%v (want not found)", ok, err)
	}
	if deleted, err := st.Delete(ctx, "t_unifi_a", false, "nmsi-unifi-b"); err != nil || deleted {
		t.Fatalf("tenant A Delete of B's controller: deleted=%v err=%v", deleted, err)
	}
	if _, ok, _ := st.Get(ctx, "t_unifi_b", false, "nmsi-unifi-b"); !ok {
		t.Fatal("B's controller removed by A's delete")
	}
	if _, names, err := st.Credentials(ctx, "t_unifi_a", "nmsi-unifi-b"); err == nil && len(names) > 0 {
		t.Fatalf("tenant A read B's credential field names %v", names)
	}
	// Ciphertext only: the plaintext password is nowhere in the stored row.
	var raw string
	if err := ps.DB().WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT vault_ref FROM integration_credentials_metadata WHERE tenant_id=$1 AND integration_id=$2`,
			"t_unifi_a", "nmsi-unifi-a").Scan(&raw)
	}); err != nil {
		t.Fatalf("read stored credentials: %v", err)
	}
	if raw == "" || strings.Contains(raw, pw) {
		t.Fatal("the UniFi password must be stored as vault ciphertext, never plaintext")
	}
	// Paused integrations still own the controller: the env break-glass stands down.
	if !nmsUniFiConfigured(st)(ctx) {
		t.Fatal("UniFi integrations exist: the env break-glass must stand down")
	}
}
