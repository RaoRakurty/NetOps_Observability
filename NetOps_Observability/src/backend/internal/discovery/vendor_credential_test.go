// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package discovery

// vendor_credential_test.go — the vendor-detection pass must dial each device
// with the credential the POLLER uses for it: the device's SNMP profile
// resolved through the injected resolver (main wires snmpcred.TargetFor, the
// pool's own), v2c or v3, the poller's fallback for a device with no profile,
// and never one tenant's profile for another tenant's device (§3a). It used to
// dial every device with SNMP_COMMUNITY/"public".

import (
	"context"
	"sync"
	"testing"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/snmpcred"
	"netops/backend/models"
)

// fixtureCommunity builds a test community at run time (no secret-shaped
// literal in the tree).
func fixtureCommunity(owner string) string { return "ro-" + owner + "-fixture" }

// credFixture is a real SNMP profile store: a platform v2c profile, a platform
// v3 profile and one v2c profile owned by tenant acme.
func credFixture(t *testing.T) *snmpcred.Store {
	t.Helper()
	cs, err := snmpcred.NewStore("snmp_credentials.json", nil, memKV{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []snmpcred.Credential{
		{ID: "plat-ro", Name: "Platform RO", Version: "v2c", Community: fixtureCommunity("platform")},
		{ID: "core-v3", Name: "Core v3", Version: "v3", SecurityName: "mon", SecurityLevel: "authPriv",
			AuthProtocol: "SHA", AuthKey: fixtureCommunity("auth"), PrivProtocol: "AES128", PrivKey: fixtureCommunity("priv")},
		{ID: "acme-ro", Name: "Acme RO", Version: "v2c", Community: fixtureCommunity("acme"), TenantID: "acme"},
	} {
		if _, err := cs.Upsert(c); err != nil {
			t.Fatal(err)
		}
	}
	return cs
}

// recordingDetector records the target handed to it per device address.
type recordingDetector struct {
	mu  sync.Mutex
	got map[string]collectors.Target
}

func (r *recordingDetector) detect(_ context.Context, t collectors.Target) (string, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got[t.Address] = t
	return "cisco", ciscoSysDescr
}

func TestEnrichVendors_DialsWithDevicesStoredCredential(t *testing.T) {
	cs := credFixture(t)
	rec := &recordingDetector{got: map[string]collectors.Target{}}
	a := NewDiscoveryAggregator()
	a.detectVendor = rec.detect
	a.SetSNMPTargetResolver(func(dev models.Device) collectors.Target {
		return snmpcred.TargetFor(dev, cs, nil)
	})
	devs := []models.Device{
		{ID: "acme-r1", Address: "192.0.2.1", TenantID: "acme", CredentialRef: "acme-ro"},     // tenant v2c
		{ID: "core-1", Address: "192.0.2.2", CredentialRef: "core-v3"},                        // platform v3
		{ID: "plat-1", Address: "192.0.2.3", CredentialRef: "Platform RO"},                    // by name
		{ID: "lone-1", Address: "192.0.2.4", TenantID: "acme"},                                // no profile
		{ID: "globex-r1", Address: "192.0.2.5", TenantID: "globex", CredentialRef: "acme-ro"}, // §3a: other tenant's ref
		{ID: "globex-r2", Address: "192.0.2.6", TenantID: "globex", CredentialRef: "Acme RO"}, // §3a: by name
		{ID: "scan-1", Address: "192.0.2.7", CredentialRef: "acme-ro"},                        // §3a: platform-owned device
		{ID: "globex-r3", Address: "192.0.2.8", TenantID: "globex", CredentialRef: "plat-ro"}, // platform profile serves all
	}
	for _, d := range devs {
		a.cache[d.ID] = d
	}
	a.enrichVendors(context.Background())

	if got := rec.got["192.0.2.1"]; got.Community != fixtureCommunity("acme") || got.SNMPVersion == 3 || got.TenantID != "acme" {
		t.Errorf("acme device must be dialled with acme's v2c profile, got %+v", got)
	}
	if got := rec.got["192.0.2.2"]; got.SNMPVersion != 3 || got.V3User != "mon" || got.V3Level != "authPriv" ||
		got.V3AuthKey != fixtureCommunity("auth") || got.V3PrivKey != fixtureCommunity("priv") || got.Community != "" {
		t.Errorf("v3-bound device must be dialled with its v3 USM profile, got %+v", got)
	}
	if got := rec.got["192.0.2.3"]; got.Community != fixtureCommunity("platform") {
		t.Errorf("name-bound device must resolve its profile by name, got %q", got.Community)
	}
	if got := rec.got["192.0.2.4"]; got.Community != "" || got.SNMPVersion != 0 || got.V3User != "" {
		t.Errorf("device with no profile must get the poller's credential-less fallback target, got %+v", got)
	}
	for _, addr := range []string{"192.0.2.5", "192.0.2.6", "192.0.2.7"} {
		got, ok := rec.got[addr]
		if !ok {
			t.Fatalf("%s was not probed", addr)
		}
		if got.Community == fixtureCommunity("acme") {
			t.Errorf("%s: dialled with tenant acme's community — cross-tenant credential use (§3a)", addr)
		}
		if got.Community != "" {
			t.Errorf("%s: an unusable profile must fall back like the poller, got community %q", addr, got.Community)
		}
	}
	if got := rec.got["192.0.2.8"]; got.Community != fixtureCommunity("platform") {
		t.Errorf("a platform profile serves every tenant's device, got %q", got.Community)
	}
	if len(rec.got) != len(devs) {
		t.Errorf("probed %d devices, want %d", len(rec.got), len(devs))
	}
}

// With no resolver wired (tests, builds without the credential store) the pass
// still runs, with the poller's credential-less fallback target.
func TestEnrichVendors_NoResolverFallsBackLikePoller(t *testing.T) {
	rec := &recordingDetector{got: map[string]collectors.Target{}}
	a := NewDiscoveryAggregator()
	a.detectVendor = rec.detect
	a.cache["r1"] = models.Device{ID: "r1", Name: "r1", Address: "192.0.2.10", TenantID: "acme", CredentialRef: "acme-ro"}
	a.enrichVendors(context.Background())
	got, ok := rec.got["192.0.2.10"]
	if !ok {
		t.Fatal("device was not probed")
	}
	if got.Community != "" || got.SNMPVersion != 0 || got.ID != "r1" || got.TenantID != "acme" {
		t.Fatalf("no resolver must yield the credential-less fallback target for the row, got %+v", got)
	}
	if a.cache["r1"].Vendor != "cisco" {
		t.Fatalf("enrichment did not apply: %+v", a.cache["r1"])
	}
}

// The address dialled is always the inventory row's own, whatever a resolver
// returns.
func TestEnrichVendors_AddressIsTheRowsOwn(t *testing.T) {
	rec := &recordingDetector{got: map[string]collectors.Target{}}
	a := NewDiscoveryAggregator()
	a.detectVendor = rec.detect
	a.SetSNMPTargetResolver(func(dev models.Device) collectors.Target {
		return collectors.Target{ID: dev.ID, Address: "198.51.100.99", Community: fixtureCommunity("x")}
	})
	a.cache["r1"] = models.Device{ID: "r1", Address: "192.0.2.11"}
	a.enrichVendors(context.Background())
	if _, ok := rec.got["192.0.2.11"]; !ok || len(rec.got) != 1 {
		t.Fatalf("must dial the row's address only, got %v", rec.got)
	}
}

// The OS-version ladder's candidate target carries the row's credential_ref
// and tenant from the same snapshot, so the SNMP rung resolves the device's own
// profile (vulns_http.go osProbeSysDescrWith) the way the poller does.
func TestOSProbeCandidate_CarriesCredentialRefAndTenant(t *testing.T) {
	a := NewDiscoveryAggregator()
	a.cache["acme-r1"] = models.Device{ID: "acme-r1", Address: "192.0.2.1", Vendor: "cisco", TenantID: "acme", CredentialRef: "acme-ro"}
	a.mu.Lock()
	cands := a.osProbeCandidatesLocked(time.Now().UTC())
	a.mu.Unlock()
	if len(cands) != 1 {
		t.Fatalf("got %d candidates, want 1", len(cands))
	}
	if got := cands[0].target; got.CredentialRef != "acme-ro" || got.TenantID != "acme" || got.DeviceID != "acme-r1" {
		t.Fatalf("candidate target = %+v, want the row's credential_ref + tenant", got)
	}
}
