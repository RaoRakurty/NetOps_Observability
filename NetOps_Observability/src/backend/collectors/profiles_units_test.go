// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Tracker 534 (ingest follow-ups from audit D3–D5): a series' value is in the
// unit its name states, no profile polls one OID under two names, and the
// SNMP_PROFILES_FILE overlay has exactly one reader.

func builtinProfileNamed(t *testing.T, name string) SNMPProfile {
	t.Helper()
	for _, p := range builtinProfiles() {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no built-in profile %q", name)
	return SNMPProfile{}
}

func TestDramBytesIsBytes(t *testing.T) {
	// jnxOperatingMemory is MEGABYTES (JUNIPER-MIB); the series is named _bytes.
	for _, m := range builtinProfileNamed(t, "juniper").Metrics {
		if m.Name != "device_dram_bytes" {
			continue
		}
		if m.Scale != 1<<20 {
			t.Fatalf("device_dram_bytes Scale = %d, want 1<<20 (MB -> bytes)", m.Scale)
		}
		got, ok := m.scaled(2048)
		if !ok || got != 2048*1024*1024 {
			t.Fatalf("2048 MB scaled = %d (ok=%v), want %d bytes", got, ok, int64(2048)*1024*1024)
		}
		return
	}
	t.Fatal("juniper profile lost device_dram_bytes")
}

func TestScaleIsIdentityByDefaultAndRefusesOverflow(t *testing.T) {
	for _, s := range []int64{0, 1} {
		if got, ok := (SNMPMetric{Scale: s}).scaled(-7); !ok || got != -7 {
			t.Fatalf("Scale %d: got %d ok=%v, want -7 unchanged", s, got, ok)
		}
	}
	m := SNMPMetric{Scale: 1 << 20}
	for _, v := range []int64{math.MaxInt64 / (1 << 19), math.MinInt64 / (1 << 19)} {
		if _, ok := m.scaled(v); ok {
			t.Fatalf("scaled(%d) overflowed int64 but reported ok", v)
		}
	}
}

func TestOverlayScaleIsCarriedAndNegativeRefused(t *testing.T) {
	var ext []profileJSON
	overlay := `[{"name":"juniper","enterprise":2636,"metrics":[
		{"name":"device_x_bytes","oid":"1.3.6.1.4.1.2636.9","scale":1024},
		{"name":"device_y_bytes","oid":"1.3.6.1.4.1.2636.10","scale":-1}]}]`
	if err := json.Unmarshal([]byte(overlay), &ext); err != nil {
		t.Fatal(err)
	}
	profs, notes := mergeProfiles(builtinProfiles(), ext)
	var x, y bool
	for _, p := range profs {
		if p.Name != "juniper" {
			continue
		}
		for _, m := range p.Metrics {
			x = x || (m.Name == "device_x_bytes" && m.Scale == 1024)
			y = y || m.Name == "device_y_bytes"
		}
	}
	if !x || y {
		t.Fatalf("overlay scale: carried=%v negative-kept=%v, want true/false", x, y)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "negative scale") {
		t.Fatalf("a refused negative scale must be reported, notes: %v", notes)
	}
}

func TestNoProfilePollsOneOIDUnderTwoNames(t *testing.T) {
	// Palo Alto polled panSessionActive / Max / Utilization and panSysHAState
	// twice, as device_fw_* and device_session_* / device_ha_state.
	for _, p := range builtinProfiles() {
		seen := map[string]string{}
		for _, m := range p.Metrics {
			k := oidString(m.OID)
			if prev, dup := seen[k]; dup && prev != m.Name {
				t.Errorf("profile %q polls %s as both %q and %q", p.Name, k, prev, m.Name)
			}
			seen[k] = m.Name
		}
	}
}

func TestSNMPProfilesFileHasOneReader(t *testing.T) {
	// The collector overlay (this package) and the root package's UI profile
	// library are different formats; the library read AND rewrote the same
	// variable until tracker 534.
	files, err := filepath.Glob(filepath.Join("..", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(Getenv|envOr|LookupEnv)\(\s*"SNMP_PROFILES_FILE"`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) // #nosec G304 -- repo source files in a test
		if err != nil {
			t.Fatal(err)
		}
		if re.Match(b) {
			t.Errorf("%s reads SNMP_PROFILES_FILE: only collectors/profiles.go may (the library uses SNMP_PROFILE_LIBRARY_FILE)", f)
		}
	}
}
