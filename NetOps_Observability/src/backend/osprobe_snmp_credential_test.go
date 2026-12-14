// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"testing"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/osprobe"
)

// osprobe_snmp_credential_test.go — the OS-version ladder's SNMP rung must dial
// each device with the credential the POLLER uses for it (the device's SNMP
// profile, via snmpcred.TargetFor), not a deployment-wide SNMP_COMMUNITY: v2c
// and v3, the sentinel's learned override honoured, the poller's own fallback
// for a device with no profile, and never one tenant's profile for another
// tenant's device (§3a). It used to read only SNMP_COMMUNITY/"public".

// rungCapture builds the SNMP rung over the server's real resolver and a
// detector that records the target it was handed instead of dialling.
func rungCapture(t *testing.T) (*osprobe.SNMPSource, *collectors.Target) {
	t.Helper()
	creds, ov := targetFixture(t)
	s := &server{snmpCreds: creds, credOverrides: ov}
	var got collectors.Target
	detect := func(_ context.Context, tg collectors.Target) (string, string) {
		got = tg
		return "cisco", "Cisco IOS XE Software, Version 17.09.04a"
	}
	return osprobe.NewSNMPSource(osProbeSysDescrWith(s.snmpTargetFor, detect)), &got
}

func TestOSProbeSNMPRung_UsesDeviceV2cProfile(t *testing.T) {
	rung, got := rungCapture(t)
	ver, err := rung.Probe(context.Background(), osprobe.Target{
		DeviceID: "acme-r1", Address: "192.0.2.21", TenantID: "acme", CredentialRef: "acme-ro",
	})
	if err != nil || ver == "" {
		t.Fatalf("probe = %q, %v", ver, err)
	}
	if got.Community != "acme-secret" || got.SNMPVersion == 3 {
		t.Fatalf("rung must dial with the device's own v2c profile, got community=%q version=%d", got.Community, got.SNMPVersion)
	}
	if got.Address != "192.0.2.21" || got.TenantID != "acme" {
		t.Fatalf("target must be the probed row's address and tenant, got %+v", *got)
	}
}

func TestOSProbeSNMPRung_UsesDeviceV3Profile(t *testing.T) {
	rung, got := rungCapture(t)
	if _, err := rung.Probe(context.Background(), osprobe.Target{
		DeviceID: "core-1", Address: "192.0.2.1", CredentialRef: "core-v3",
	}); err != nil {
		t.Fatal(err)
	}
	if got.SNMPVersion != 3 || got.V3User != "mon" || got.V3Level != "authPriv" ||
		got.V3AuthProto != "SHA" || got.V3AuthKey == "" || got.V3PrivProto != "AES128" || got.V3PrivKey == "" {
		t.Fatalf("rung must speak the device's v3 USM profile, got %+v", *got)
	}
	if got.Community != "" {
		t.Fatalf("a v3 device must carry no community, got %q", got.Community)
	}
}

// A device with no profile gets the poller's no-profile target: no community,
// v2c — collectors.DetectVendorTarget then applies the poller's
// SNMP_COMMUNITY/"public" fallback (proved on the wire in collectors).
func TestOSProbeSNMPRung_NoProfileFallsBackLikePoller(t *testing.T) {
	rung, got := rungCapture(t)
	if _, err := rung.Probe(context.Background(), osprobe.Target{DeviceID: "lone", Address: "192.0.2.9", TenantID: "acme"}); err != nil {
		t.Fatal(err)
	}
	if got.Community != "" || got.SNMPVersion != 0 || got.V3User != "" {
		t.Fatalf("no profile must leave the target credential-less (poller fallback), got %+v", *got)
	}
}

// §3a: a device of tenant globex bound (by id or by name) to acme's profile
// must never be dialled with acme's community.
func TestOSProbeSNMPRung_NeverUsesAnotherTenantsProfile(t *testing.T) {
	for _, ref := range []string{"acme-ro", "Acme RO"} {
		rung, got := rungCapture(t)
		if _, err := rung.Probe(context.Background(), osprobe.Target{
			DeviceID: "globex-r1", Address: "192.0.2.31", TenantID: "globex", CredentialRef: ref,
		}); err != nil {
			t.Fatal(err)
		}
		if got.Community == "acme-secret" {
			t.Fatalf("ref %q: tenant globex's device was dialled with tenant acme's community", ref)
		}
		if got.Community != "" {
			t.Fatalf("ref %q: an unusable profile must resolve to the poller fallback, got community %q", ref, got.Community)
		}
	}
	// Nor a platform-owned (scan-discovered) device.
	rung, got := rungCapture(t)
	if _, err := rung.Probe(context.Background(), osprobe.Target{DeviceID: "scan-1", Address: "192.0.2.41", CredentialRef: "acme-ro"}); err != nil {
		t.Fatal(err)
	}
	if got.Community == "acme-secret" {
		t.Fatal("a platform-owned device was dialled with tenant acme's community")
	}
}

// The sentinel's learned override wins, exactly as it does for the poller.
func TestOSProbeSNMPRung_HonoursSentinelOverride(t *testing.T) {
	creds, ov := targetFixture(t)
	if err := ov.Set(credOverride{DeviceID: "vedge-1", ProfileID: "vedge-ro", Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	s := &server{snmpCreds: creds, credOverrides: ov}
	var got collectors.Target
	rung := osprobe.NewSNMPSource(osProbeSysDescrWith(s.snmpTargetFor, func(_ context.Context, tg collectors.Target) (string, string) {
		got = tg
		return "", ""
	}))
	if _, err := rung.Probe(context.Background(), osprobe.Target{DeviceID: "vedge-1", Address: "192.0.2.51"}); err != nil {
		t.Fatal(err)
	}
	if got.Community != "vedge-ro-secret" {
		t.Fatalf("unbound device must be probed with the sentinel's adopted profile, got %q", got.Community)
	}
}

// A server with no credential store wired (early boot) still probes, with the
// poller fallback, rather than failing.
func TestOSProbeSNMPRung_NilStoresFallBack(t *testing.T) {
	s := &server{}
	var got collectors.Target
	rung := osprobe.NewSNMPSource(osProbeSysDescrWith(s.snmpTargetFor, func(_ context.Context, tg collectors.Target) (string, string) {
		got = tg
		return "", ""
	}))
	if _, err := rung.Probe(context.Background(), osprobe.Target{DeviceID: "d", Address: "192.0.2.61", CredentialRef: "acme-ro"}); err != nil {
		t.Fatal(err)
	}
	if got.Community != "" || got.Address != "192.0.2.61" {
		t.Fatalf("nil stores must yield the credential-less fallback target, got %+v", got)
	}
}
