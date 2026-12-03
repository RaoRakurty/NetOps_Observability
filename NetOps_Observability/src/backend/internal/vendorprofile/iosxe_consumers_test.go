// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package vendorprofile

import "testing"

// iosxe_consumers_test.go — what the 2026-12-03 IOS-XE marker change (cisco
// ios_xe os_parse + platform_contains learned the "[Amsterdam] … Virtual XE
// Software" sysDescr shape) does to EVERY consumer of Cisco product
// resolution, pinned on the reference lab's real strings.
//
// The lab cEdges moved cisco/ios → cisco/ios_xe. The pins below prove which
// consumers that changes and which it must not:
//
//   - os_parse product / ProfileForOS / the OS-version + identity probes:
//     CHANGED (ios → ios_xe; the ios_xe profile declares an OS-version probe,
//     ios never did — an improvement: the SSH/gNMI rung now has a version
//     source for these edges).
//   - ProfileForPlatformText (showparse dialect, TAC plan, secfindings
//     ProfileID, Iris upgrade answers): CHANGED to cisco/ios_xe — the edges run
//     IOS-XE, and both dialects/plans exist, so nothing loses coverage.
//   - hardening binding and CLI dialect: UNCHANGED — every Cisco IOS-family
//     profile already binds cisco-iosxe, so the cEdges were already evaluated
//     against the IOS-XE rule set (no behaviour change, no regression).
//   - config capture family (configstore): UNCHANGED — the config_capture
//     table is separate data; cEdges stay on the cisco exec path, vEdges on
//     the interactive viptela dialect.
//   - packet-capture family: UNCHANGED (its own token rules).
func TestIOSXEMarkerChangeConsumers(t *testing.T) {
	r := Default()
	const cedgeOS = "Cisco IOS Software [Amsterdam], Virtual XE Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.3.2, RELEASE SOFTWARE (fc3)"
	cedgePlatform := "cisco " + cedgeOS + " C8000V"
	const classicOS = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc1)"
	classicPlatform := "cisco " + classicOS + " WS-C2960X-48TS-L"
	vedgePlatform := "cisco Viptela SNMP agent vedge-cloud"

	// os_parse → profile.
	for os, want := range map[string]string{cedgeOS: "cisco/ios_xe", classicOS: "cisco/ios", "Viptela SNMP agent": "cisco/viptela"} {
		p, ok := r.ProfileForOS("cisco", os)
		if !ok || p.ID != want {
			t.Errorf("ProfileForOS(cisco, %q) = %q,%v; want %q", os, p.ID, ok, want)
		}
	}
	// The OS-version probe: the ios_xe profile declares one, so a cEdge now has
	// a non-SNMP version source; classic IOS still has none (not authored).
	if p, probe, ok := r.OSVersionProbeForDevice("cisco", cedgeOS); !ok || p.ID != "cisco/ios_xe" || !probe.HasCLI() {
		t.Errorf("cEdge OS-version probe = %q,%v", p.ID, ok)
	}
	if _, _, ok := r.OSVersionProbeForDevice("cisco", classicOS); ok {
		t.Error("classic IOS gained an OS-version probe it never authored")
	}
	if p, _, ok := r.IdentityProbeForDevice("cisco", cedgeOS); !ok || p.ID != "cisco/ios_xe" {
		t.Errorf("cEdge identity probe = %q,%v", p.ID, ok)
	}

	// Platform text → profile.
	for platform, want := range map[string]string{cedgePlatform: "cisco/ios_xe", classicPlatform: "cisco/ios", vedgePlatform: "cisco/viptela"} {
		p, ok := r.ProfileForPlatformText(platform)
		if !ok || p.ID != want {
			t.Errorf("ProfileForPlatformText(%q) = %q,%v; want %q", platform, p.ID, ok, want)
		}
	}

	// Hardening + CLI dialect: unchanged (cisco-iosxe for both IOS families);
	// a vEdge still binds NO hardening rule set (Viptela OS is not IOS).
	for _, platform := range []string{cedgePlatform, classicPlatform} {
		if b, ok := r.HardeningBindingForPlatform(platform); !ok || b != "cisco-iosxe" {
			t.Errorf("hardening binding for %q = %q,%v; want cisco-iosxe", platform, b, ok)
		}
		if d, ok := r.CLIDialectForPlatform(platform); !ok || d != "cisco-iosxe" {
			t.Errorf("CLI dialect for %q = %q,%v; want cisco-iosxe", platform, d, ok)
		}
	}
	if b, ok := r.HardeningBindingForPlatform(vedgePlatform); ok {
		t.Errorf("a vEdge must bind no hardening rule set, got %q", b)
	}

	// Config capture: cEdge on the cisco exec family (NOT the viptela dialect,
	// which a cEdge answers with "% Invalid input"); vEdge on viptela.
	for platform, want := range map[string]string{cedgePlatform: "cisco", classicPlatform: "cisco", vedgePlatform: "viptela"} {
		if v, ok := r.ConfigCaptureVendorForPlatform(platform); !ok || v != want {
			t.Errorf("config capture family for %q = %q,%v; want %q", platform, v, ok, want)
		}
	}

	// Packet capture: its own token rules, so the marker change moves nothing.
	cedgeFam, ok1 := r.PcapFamilyForPlatform(cedgePlatform)
	classicFam, ok2 := r.PcapFamilyForPlatform(classicPlatform)
	if !ok1 || !ok2 || cedgeFam != classicFam {
		t.Errorf("pcap family cEdge=%q,%v classic=%q,%v; both must stay on the same Cisco family", cedgeFam, ok1, classicFam, ok2)
	}
}
