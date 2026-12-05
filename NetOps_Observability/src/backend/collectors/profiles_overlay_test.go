// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit D3 (2026-12-05): the SNMP profile overlay file merges OVER the built-in
// catalog instead of replacing same-named profiles, and the files that actually
// run (src/config/snmp_profiles.json for Compose, its Helm-staged copy) are
// tested — not only profiles.go.

// shippedProfileFiles are the overlay files a Compose install (src/config is
// mounted at /config) and a Helm install (the chart's ConfigMap) actually load.
var shippedProfileFiles = []string{
	filepath.Join("..", "..", "config", "snmp_profiles.json"),
	filepath.Join("..", "..", "..", "deployment", "helm", "correlix", "files", "config", "snmp_profiles.json"),
}

// The row families the pre-D3 shipped file silently dropped from the generic
// profile: if_crc's only SNMP source, the flap timestamp, and PoE.
var d3LostGenericRows = []string{
	"device_if_fcs_errors",
	"device_if_last_change",
	"device_poe_port_detection_status",
	"device_poe_port_power_class",
	"device_poe_pse_consumption_watts",
}

func profileByName(t *testing.T, profs []SNMPProfile, name string) SNMPProfile {
	t.Helper()
	for _, p := range profs {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no %q profile", name)
	return SNMPProfile{}
}

func metricIndex(p SNMPProfile, name string) int {
	for i, m := range p.Metrics {
		if m.Name == name {
			return i
		}
	}
	return -1
}

func loadWithFile(t *testing.T, path string) []SNMPProfile {
	t.Helper()
	t.Setenv("SNMP_PROFILES_FILE", path)
	return loadProfiles()
}

func writeOverlay(t *testing.T, js string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snmp_profiles.json")
	if err := os.WriteFile(path, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// assertSameCatalog fails unless got is row-for-row the built-in catalog.
func assertSameCatalog(t *testing.T, label string, got []SNMPProfile) {
	t.Helper()
	want := builtinProfiles()
	if len(got) != len(want) {
		t.Fatalf("%s: %d profiles, built-in catalog has %d", label, len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Name != w.Name || g.Enterprise != w.Enterprise || len(g.Metrics) != len(w.Metrics) {
			t.Fatalf("%s: profile #%d is %s/%d with %d rows, built-in is %s/%d with %d rows",
				label, i, g.Name, g.Enterprise, len(g.Metrics), w.Name, w.Enterprise, len(w.Metrics))
		}
		for j := range w.Metrics {
			if !sameMetric(g.Metrics[j], w.Metrics[j]) {
				t.Fatalf("%s: %s row #%d = %+v, built-in = %+v", label, w.Name, j, g.Metrics[j], w.Metrics[j])
			}
		}
	}
}

// The shipped overlay is EMPTY, so what runs is exactly builtinProfiles() —
// the catalog every contract test (profiles_test.go,
// tests/test_gnmi_ownership_contract.py, scripts/audit_metric_contract.py)
// reads. A product row added to the shipped JSON instead of profiles.go would
// run untested; this fails first.
func TestShippedProfileFileIsAnEmptyOverlay(t *testing.T) {
	for _, path := range shippedProfileFiles {
		b, err := os.ReadFile(path) // #nosec G304 -- fixed repo path
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var ext []profileJSON
		if err := json.Unmarshal(b, &ext); err != nil {
			t.Fatalf("%s is not valid profile JSON: %v", path, err)
		}
		if len(ext) != 0 {
			t.Errorf("%s carries %d profile(s); product rows belong in builtinProfiles() "+
				"(profiles.go), where the ownership/order/coverage contract tests read them — "+
				"the shipped file is the operator's empty overlay", path, len(ext))
		}
		assertSameCatalog(t, path, loadWithFile(t, path))
	}
}

// What a Compose/Helm install actually polls keeps the rows D3 lost and walks
// ifAdminStatus before ifOperStatus (tracker 388).
func TestShippedProfilesCarryTheRowsTheOldFileDropped(t *testing.T) {
	for _, path := range shippedProfileFiles {
		generic := profileByName(t, loadWithFile(t, path), "generic")
		for _, name := range d3LostGenericRows {
			if metricIndex(generic, name) < 0 {
				t.Errorf("%s: generic profile has no %s", path, name)
			}
		}
		if a, o := metricIndex(generic, "device_if_admin_status"), metricIndex(generic, "device_if_oper_status"); a < 0 || o < 0 || a > o {
			t.Errorf("%s: admin #%d must be walked before oper #%d", path, a, o)
		}
	}
}

// Upgrade: an install still carrying the PRE-D3 shipped file (an operator who
// edited it keeps their copy) — testdata/snmp_profiles_pre_d3.json is that file
// byte for byte. Its rows still win where it names them, and the built-in rows it
// never mentioned are no longer lost.
func TestLegacyShippedFileNoLongerDropsBuiltinRows(t *testing.T) {
	profs := loadWithFile(t, filepath.Join("testdata", "snmp_profiles_pre_d3.json"))
	generic := profileByName(t, profs, "generic")
	for _, name := range d3LostGenericRows {
		if metricIndex(generic, name) < 0 {
			t.Errorf("legacy file: generic profile lost %s", name)
		}
	}
	// The file's override wins in place: it declares ifOperStatus with no owner.
	o := metricIndex(generic, "device_if_oper_status")
	if o < 0 || generic.Metrics[o].Owner != "" {
		t.Fatalf("legacy file's ifOperStatus row must win: %+v", generic.Metrics)
	}
	// In place means the built-in walk order survives an override.
	if a := metricIndex(generic, "device_if_admin_status"); a < 0 || a > o {
		t.Errorf("admin #%d must still precede oper #%d after the override", a, o)
	}
	// Rows only the file has are appended.
	if metricIndex(generic, "device_if_mtu") < 0 {
		t.Error("legacy file's device_if_mtu row was not merged")
	}
	// A profile only the file names (palo_alto, not the built-in paloalto) is
	// appended; the poll-time (metric, OID) dedupe keeps it from double-emitting.
	if metricIndex(profileByName(t, profs, "palo_alto"), "device_session_count") < 0 {
		t.Error("legacy file's palo_alto profile was not appended")
	}
	// Vendor built-ins survive too: every built-in Cisco row outlives the
	// file's cisco copy.
	cisco := profileByName(t, profs, "cisco")
	for _, m := range profileByName(t, builtinProfiles(), "cisco").Metrics {
		if metricIndex(cisco, m.Name) < 0 {
			t.Errorf("legacy file: cisco lost built-in %s", m.Name)
		}
	}
}

func TestMergeProfiles(t *testing.T) {
	builtin := []SNMPProfile{{Name: "generic", Enterprise: 0, Metrics: []SNMPMetric{
		{Name: "a", OID: []int{1, 3, 1}, Table: true, Owner: "gnmi"},
		{Name: "b", OID: []int{1, 3, 2}, Table: true},
		{Name: "c", OID: []int{1, 3, 3}},
	}}}
	names := func(p SNMPProfile) string {
		out := make([]string, len(p.Metrics))
		for i, m := range p.Metrics {
			out[i] = m.Name
		}
		return strings.Join(out, ",")
	}
	parse := func(js string) []profileJSON {
		var ext []profileJSON
		if err := json.Unmarshal([]byte(js), &ext); err != nil {
			t.Fatal(err)
		}
		return ext
	}
	cases := []struct {
		name      string
		js        string
		want      string // generic profile's row names, in walk order
		wantNotes []string
		check     func(t *testing.T, profs []SNMPProfile)
	}{
		{
			name: "empty overlay is the built-in catalog",
			js:   `[]`, want: "a,b,c",
		},
		{
			name: "override replaces in place, new row appends, rest kept",
			js:   `[{"name":"generic","enterprise":0,"metrics":[{"name":"z","oid":"1.3.9"},{"name":"b","oid":"1.3.22","table":true}]}]`,
			want: "a,b,c,z", wantNotes: []string{`metric "b" overrides the built-in row (oid 1.3.2`},
			check: func(t *testing.T, profs []SNMPProfile) {
				if got := oidString(profs[0].Metrics[1].OID); got != "1.3.22" {
					t.Errorf("b oid = %s, want the file's 1.3.22", got)
				}
			},
		},
		{
			name: "an identical row is not reported as an override",
			js:   `[{"name":"generic","enterprise":0,"metrics":[{"name":"b","oid":"1.3.2","table":true}]}]`,
			want: "a,b,c",
		},
		{
			name: "an override without owner drops the owner (the file wins)",
			js:   `[{"name":"generic","enterprise":0,"metrics":[{"name":"a","oid":"1.3.1","table":true}]}]`,
			want: "a,b,c", wantNotes: []string{`owner "gnmi" -> oid 1.3.1 owner ""`},
		},
		{
			name: "disabled removes the built-in row explicitly",
			js:   `[{"name":"generic","enterprise":0,"metrics":[{"name":"b","disabled":true}]}]`,
			want: "a,c", wantNotes: []string{`built-in metric "b" disabled`},
		},
		{
			name: "replace:true restores whole-profile replacement",
			js:   `[{"name":"generic","enterprise":0,"replace":true,"metrics":[{"name":"z","oid":"1.3.9"}]}]`,
			want: "z", wantNotes: []string{`replaces the built-in profile`},
		},
		{
			name: "a new profile name is appended whole",
			js:   `[{"name":"acme","enterprise":4242,"metrics":[{"name":"z","oid":"1.3.9"}]}]`,
			want: "a,b,c",
			check: func(t *testing.T, profs []SNMPProfile) {
				if len(profs) != 2 || profs[1].Name != "acme" || profs[1].Enterprise != 4242 || names(profs[1]) != "z" {
					t.Errorf("acme not appended: %+v", profs)
				}
			},
		},
		{
			name: "a malformed oid is skipped and reported, the built-in row survives",
			js:   `[{"name":"generic","enterprise":0,"metrics":[{"name":"b","oid":"1.x.2"}]}]`,
			want: "a,b,c", wantNotes: []string{`malformed oid "1.x.2" skipped`},
			check: func(t *testing.T, profs []SNMPProfile) {
				if got := oidString(profs[0].Metrics[1].OID); got != "1.3.2" {
					t.Errorf("b oid = %s, want the built-in 1.3.2", got)
				}
			},
		},
		{
			name: "a file cannot re-key a built-in profile's enterprise",
			js:   `[{"name":"generic","enterprise":9,"metrics":[]}]`,
			want: "a,b,c", wantNotes: []string{`enterprise 9 ignored`},
			check: func(t *testing.T, profs []SNMPProfile) {
				if profs[0].Enterprise != 0 {
					t.Errorf("generic enterprise = %d, want 0", profs[0].Enterprise)
				}
			},
		},
		{
			name: "a name repeated in the file merges once",
			js:   `[{"name":"generic","enterprise":0,"metrics":[{"name":"z","oid":"1.3.9"},{"name":"z","oid":"1.3.10"}]}]`,
			want: "a,b,c,z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profs, notes := mergeProfiles(builtin, parse(tc.js))
			if got := names(profs[0]); got != tc.want {
				t.Errorf("generic rows = %s, want %s", got, tc.want)
			}
			joined := strings.Join(notes, "\n")
			for _, w := range tc.wantNotes {
				if !strings.Contains(joined, w) {
					t.Errorf("notes %q lack %q", joined, w)
				}
			}
			if len(tc.wantNotes) == 0 && len(notes) != 0 {
				t.Errorf("unexpected notes: %q", joined)
			}
			if tc.check != nil {
				tc.check(t, profs)
			}
		})
	}
	// The built-in slice the caller passed is never mutated.
	if names(builtin[0]) != "a,b,c" || oidString(builtin[0].Metrics[1].OID) != "1.3.2" {
		t.Fatalf("mergeProfiles mutated the built-in catalog: %+v", builtin)
	}
}

// An unreadable or invalid overlay falls back to the built-in catalog — never
// to an empty one.
func TestLoadProfilesFallsBackToBuiltins(t *testing.T) {
	assertSameCatalog(t, "missing file", loadWithFile(t, filepath.Join(t.TempDir(), "absent.json")))
	assertSameCatalog(t, "invalid JSON", loadWithFile(t, writeOverlay(t, `{not json`)))
}

// The same (metric, OID) reached through two selected profiles is polled and
// emitted once — the shape a legacy overlay produces (the pre-D3 file copied
// generic hrProcessorLoad into its arista profile). A different metric name on
// the same OID is a different series and is still emitted.
func TestPollDevicePollsADuplicatedRowOnce(t *testing.T) {
	hrProcessorLoad := []int{1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2}
	table := agentTable(30065)
	table[dottedOID(hrProcessorLoad, 196608)] = intVal(37)
	addr := fakeUDPAgent(t, table)

	c := NewSNMPMetrics(func() []Target { return nil }).(*metricsCollector)
	c.profiles = []SNMPProfile{
		{Name: "generic", Metrics: []SNMPMetric{{Name: "device_cpu_percent", OID: hrProcessorLoad, Table: true, Owner: "gnmi"}}},
		{Name: "arista", Enterprise: 30065, Metrics: []SNMPMetric{
			{Name: "device_cpu_percent", OID: hrProcessorLoad, Table: true, Owner: "gnmi"}, // exact duplicate
			{Name: "device_cpu_alias", OID: hrProcessorLoad, Table: true},                  // same OID, another series
		}},
	}
	r := c.pollDevice(context.Background(), Target{ID: "dev", Address: addr, Community: "public"})
	count := func(prefix string) int {
		n := 0
		for _, l := range r.lines {
			if strings.HasPrefix(l, prefix+"{") {
				n++
			}
		}
		return n
	}
	if n := count("device_cpu_percent"); n != 1 {
		t.Errorf("device_cpu_percent emitted %d times, want once:\n%s", n, strings.Join(r.lines, "\n"))
	}
	if n := count("device_cpu_alias"); n != 1 {
		t.Errorf("device_cpu_alias emitted %d times, want once", n)
	}
	ev := 0
	for _, e := range r.events {
		if e.Metric == "device_cpu_percent" {
			ev++
		}
	}
	if ev != 1 {
		t.Errorf("device_cpu_percent metric events = %d, want 1", ev)
	}
}
