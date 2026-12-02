// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"errors"
	"strings"
	"testing"
)

func TestRecognizeEachFixtureAsItsOwnDialect(t *testing.T) {
	for _, fx := range fixtures {
		got, err := Recognize(fx.dialect, readFixture(t, fx.file))
		if err != nil || got != fx.dialect {
			t.Errorf("%s: Recognize(%s) = %s, %v", fx.file, fx.dialect, got, err)
		}
	}
}

// TestRecognizeRefusesEveryOtherDialect is the mislabelled-device matrix: each
// realistic capture, hinted as every OTHER dialect, must be refused — never
// parsed under the wrong grammar. IOS and EOS share one configuration grammar,
// so that pair is the only one allowed to cross.
func TestRecognizeRefusesEveryOtherDialect(t *testing.T) {
	sameGrammar := func(a, b Dialect) bool {
		ios := map[Dialect]bool{DialectIOS: true, DialectEOS: true}
		return a == b || (ios[a] && ios[b])
	}
	for _, fx := range fixtures {
		text := readFixture(t, fx.file)
		for _, hint := range Dialects() {
			if sameGrammar(fx.dialect, hint) {
				continue
			}
			got, err := Recognize(hint, text)
			if err == nil {
				t.Errorf("%s (a %s capture) was ACCEPTED as %s", fx.file, fx.dialect, hint)
				continue
			}
			if got != DialectUnknown {
				t.Errorf("%s as %s: refused but returned dialect %s", fx.file, hint, got)
			}
			if !errors.Is(err, ErrNotRecognized) && !errors.Is(err, ErrMalformed) {
				t.Errorf("%s as %s: refusal is neither not-recognized nor malformed: %v", fx.file, hint, err)
			}
		}
	}
}

func TestRecognizeRefusals(t *testing.T) {
	cases := []struct {
		name    string
		hint    Dialect
		text    string
		wantErr error
		reason  string
	}{
		{"unknown hint", DialectUnknown, "hostname r1\n", ErrUnknownDialect, ""},
		{"vendor id is not a dialect", Dialect("cisco"), "hostname r1\n", ErrUnknownDialect, ""},
		{"empty IOS", DialectIOS, "", ErrNotRecognized, "no configuration"},
		{"comments only IOS", DialectIOS, "!\n! Last configuration change\n!\n", ErrNotRecognized, "no configuration"},
		{"empty Junos", DialectJunosSet, "\n\n## Last commit\n", ErrNotRecognized, "no configuration"},
		{"Junos brace form", DialectJunosSet, "system {\n    host-name r1;\n    services {\n        ssh;\n    }\n}\n",
			ErrNotRecognized, "display set"},
		{"SR Linux tree form", DialectSRLinux, "system {\n    ntp {\n        admin-state enable\n    }\n}\n",
			ErrNotRecognized, "info flat"},
		{"SR OS MD-CLI", DialectSROS, "configure {\n    system {\n        name \"r1\"\n    }\n}\n", ErrNotRecognized, ""},
		{"OpenConfig JSON", DialectSONiC, `{"openconfig-interfaces:interfaces": {"interface": []}}`, ErrNotRecognized, ""},
		{"JSON array", DialectSONiC, `[{"PORT": {}}]`, ErrNotRecognized, "not a JSON object"},
		{"text as SONiC", DialectSONiC, "hostname r1\n", ErrNotRecognized, "not a JSON object"},
		{"empty SONiC object", DialectSONiC, "{}", ErrNotRecognized, "no configuration"},
		{"mostly SR Linux under IOS", DialectIOS,
			"hostname r1\nset / system ntp admin-state enable\nset / system ntp server 192.0.2.1\n", ErrNotRecognized, "another grammar"},
		{"IOS with a few SR Linux paths under SR Linux", DialectSRLinux,
			"hostname r1\ninterface Gi1\nip ssh version 2\nservice password-encryption\nset / system ntp admin-state enable\n",
			ErrNotRecognized, "another grammar"},
		{"cEdge-looking text under Viptela", DialectViptela,
			"system\n system-ip 1.1.1.1\n!\nhostname c1\ninterface GigabitEthernet1\n no shutdown\nline vty 0 4\n", ErrNotRecognized, "another grammar"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Recognize(tc.hint, tc.text)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.reason != "" && !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("reason %q does not mention %q", err.Error(), tc.reason)
			}
		})
	}
}

// TestRefusalNeverQuotesTheConfig: a refusal's message is operator-facing and
// may be logged; it must carry counts and hints, never configuration text.
func TestRefusalNeverQuotesTheConfig(t *testing.T) {
	canary := "fabricated-community-canary1"
	inputs := map[Dialect]string{
		DialectIOS:      "set / system snmp community " + canary + "\nset / x y\n",
		DialectJunosSet: "snmp-server community " + canary + "\nhostname r\n",
		DialectSRLinux:  "snmp-server community " + canary + "\n",
		DialectSONiC:    `{"bad": "` + canary + `"}`,
	}
	for d, text := range inputs {
		_, err := Recognize(d, text)
		if err == nil {
			t.Fatalf("%s accepted %q", d, text)
		}
		if strings.Contains(err.Error(), canary) {
			t.Errorf("%s refusal quotes the configuration: %v", d, err)
		}
	}
}

func TestRecognizeNXOSAndIOSXRUnderIOS(t *testing.T) {
	nxos := "!Command: show running-config\n!Time: Mon Nov 30 10:00:00 2026\n\nversion 9.3(8) Bios:version 05.45\n" +
		"hostname nx1\nfeature ssh\nfeature nxapi\nusername admin password 5 $5$FAKE role network-admin\n" +
		"banner motd #NX lab#\ninterface Ethernet1/1\n  description uplink\n  no shutdown\nline vty\n  access-class MGMT in\n"
	if _, err := Recognize(DialectIOS, nxos); err != nil {
		t.Errorf("NX-OS under IOS: %v", err)
	}
	xr := "!! IOS XR Configuration 7.9.2\nhostname xr1\nbanner motd ;\nXR lab\n;\ninterface GigabitEthernet0/0/0/0\n ipv4 address 10.0.0.1 255.255.255.0\n!\n" +
		"router bgp 65000\n neighbor 10.0.0.2\n  remote-as 65001\n  address-family ipv4 unicast\n  !\n !\n!\nend\n"
	if _, err := Recognize(DialectIOS, xr); err != nil {
		t.Errorf("IOS-XR under IOS: %v", err)
	}
}
