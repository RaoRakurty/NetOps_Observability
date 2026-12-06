// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package vendorprofile

import (
	"strings"
	"testing"
	"testing/fstest"
)

// Tracker 526: a platform's gNMI streaming binding (gnmic subscriptions,
// default port, password variable) is vendor data, resolved vendor-bounded.

func TestShippedGNMIBindings(t *testing.T) {
	r := Default()
	cases := []struct {
		vendor, os, wantID string
		wantPort           int
		wantEnv            string
	}{
		{"nokia", "SR Linux", "nokia/srlinux", 57400, "GNMI_SRLINUX_PASSWORD"},
		{"Nokia", "SRLinux-v24.10.1 7220 IXR-D3L", "nokia/srlinux", 57400, "GNMI_SRLINUX_PASSWORD"},
		{"arista", "EOS", "arista/eos", 6030, "GNMI_EOS_PASSWORD"},
		{"Arista Networks", "", "arista/eos", 6030, "GNMI_EOS_PASSWORD"}, // one platform: no label needed
	}
	for _, c := range cases {
		p, g, ok := r.GNMITelemetryForDevice(c.vendor, c.os)
		if !ok || p.ID != c.wantID || g.DefaultPort != c.wantPort || g.PasswordEnv != c.wantEnv {
			t.Errorf("%s/%q: ok=%v id=%s binding=%+v", c.vendor, c.os, ok, p.ID, g)
		}
	}
}

func TestGNMIBindingIsNeverGuessed(t *testing.T) {
	r := Default()
	for _, c := range []struct{ vendor, os string }{
		{"nokia", ""},      // SR OS or SR Linux: their gNMI trees differ
		{"nokia", "SR OS"}, // no shipped subscription set
		{"acme", "EOS"},
		{"", "EOS"},
		{"juniper", "JUNOS 23.4R1"},
	} {
		if _, g, ok := r.GNMITelemetryForDevice(c.vendor, c.os); ok {
			t.Errorf("%q/%q resolved to %+v; must be ok=false", c.vendor, c.os, g)
		}
	}
	// The registry hands out a copy.
	_, g, _ := r.GNMITelemetryForDevice("arista", "EOS")
	g.Subscriptions[0] = "mutated"
	if _, again, _ := r.GNMITelemetryForDevice("arista", "EOS"); again.Subscriptions[0] == "mutated" {
		t.Fatal("caller mutation reached the registry")
	}
}

func gnmiDoc(block string) fstest.MapFS {
	body := `{
  "schema_version": 1, "vendor": "acme", "display_name": "Acme",
  "detection": {"sysobjectid_prefixes": ["1.3.6.1.4.1.99999"], "os_version_pattern": "(?i)\\bAcmeOS-v([0-9][0-9A-Za-z.]*)"},
  "dialect": {}, "verify": {}, "config_capture": {}, "snmp_configgen": {}, "device_type": {},
  "profiles": [{
    "platform": "acmeos", "display_name": "Acme OS", "device_class": ["router"], "fidelity": "doc_claimed",
    "detection": {"os_parse": {"product": "acmeos", "rank": 1, "sysdescr_contains_any": []}},
    "capture": {}, "advisory": {}, "hardening": {},
    "gnmi_telemetry": ` + block + `
  }]
}`
	return fstest.MapFS{"profiles/acme.json": &fstest.MapFile{Data: []byte(body)}}
}

func TestLoaderValidatesTheGNMIBinding(t *testing.T) {
	if _, err := Load(gnmiDoc(`{"default_port": 57400, "subscriptions": ["acme-if"], "password_env": "GNMI_ACME_PASSWORD"}`), "profiles"); err != nil {
		t.Fatalf("a complete binding was refused: %v", err)
	}
	cases := map[string]struct{ block, wantIn string }{
		"no port":           {`{"subscriptions": ["a"], "password_env": "GNMI_A_PASSWORD"}`, "default_port"},
		"port out of range": {`{"default_port": 70000, "subscriptions": ["a"], "password_env": "GNMI_A_PASSWORD"}`, "default_port"},
		"no subscription":   {`{"default_port": 1, "password_env": "GNMI_A_PASSWORD"}`, "subscriptions"},
		"a $ in a name":     {`{"default_port": 1, "subscriptions": ["${X}"], "password_env": "GNMI_A_PASSWORD"}`, "not a gnmic subscription name"},
		"twice":             {`{"default_port": 1, "subscriptions": ["a", "a"], "password_env": "GNMI_A_PASSWORD"}`, "declared twice"},
		"gnmic namespace":   {`{"default_port": 1, "subscriptions": ["a"], "password_env": "GNMIC_A_PASSWORD"}`, "password_env"},
		"not a password":    {`{"default_port": 1, "subscriptions": ["a"], "password_env": "GNMI_A_TOKEN"}`, "password_env"},
		"unknown key":       {`{"default_port": 1, "subscriptions": ["a"], "password_env": "GNMI_A_PASSWORD", "password": "x"}`, "unknown field"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(gnmiDoc(c.block), "profiles")
			if err == nil || !strings.Contains(err.Error(), c.wantIn) {
				t.Fatalf("err = %v, want it to mention %q", err, c.wantIn)
			}
		})
	}
}
