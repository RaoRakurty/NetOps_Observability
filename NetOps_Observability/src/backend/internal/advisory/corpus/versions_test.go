// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"reflect"
	"testing"

	"netops/backend/internal/advisory"
)

func TestVersionKeyEquivalence(t *testing.T) {
	same := [][2]string{
		{"17.03.02a", "17.3.2a"},      // IOS-XE zero-padded train spelling
		{"16.09.01", "16.9.1"},        // IOS-XE
		{"17.3.2A", "17.3.2a"},        // case
		{"9.3(8)", "9.3.8"},           // NX-OS paren vs dotted
		{"9.3(7a)", "9.3.7a"},         // NX-OS lettered rebuild
		{"7.3(0)D1(1)", "7.3.0.d1.1"}, // NX-OS legacy train
		{"v7.4.3,build2573", "7.4.3"}, // FortiOS sysDescr spelling
		{"19.2.097", "19.2.97"},       // SD-WAN zero-padded patch
		{" 17.9.4a ", "17.9.4a"},
		{"FL.10.13.1101", "10.13.1101"}, // AOS-CX image-family prefix
		{"4.34.2F", "4.34.2f"},          // EOS release suffix kept (case-folded)
	}
	for _, p := range same {
		if VersionKey(p[0]) != VersionKey(p[1]) {
			t.Errorf("VersionKey(%q)=%q != VersionKey(%q)=%q", p[0], VersionKey(p[0]), p[1], VersionKey(p[1]))
		}
	}
	differ := [][2]string{
		{"17.3.2a", "17.3.2"},        // trailing letter is a distinct rebuild
		{"17.3.2a", "17.3.2b"},       //
		{"9.3(7a)", "9.3(7)"},        // NX-OS
		{"9.16.1.28", "9.16.1"},      // ASA interim release is its own version
		{"16.12.1z1", "16.12.1z"},    // IOS-XE z-builds
		{"21.4R3-S5", "21.4R3-S5.9"}, // Junos respin (ranges handle it; exact does not)
	}
	for _, p := range differ {
		if VersionKey(p[0]) == VersionKey(p[1]) {
			t.Errorf("VersionKey(%q) == VersionKey(%q) = %q; must differ", p[0], p[1], VersionKey(p[0]))
		}
	}
	if VersionKey("") != "" || NormalizeVersion(string(make([]byte, 65))) != "" {
		t.Error("empty / over-long versions must normalize to empty")
	}
}

func TestValidVersion(t *testing.T) {
	for _, v := range []string{"16.9.1a", "7.3(0)D1(1)", "21.4R3-S5.9", "10.2.0-h3", "v7.4.3", "4.34.2F", "1.0+build"} {
		if !validVersion(v) {
			t.Errorf("validVersion(%q) = false", v)
		}
	}
	for _, v := range []string{"", "v", "all", "upcoming 7.2.14", "7.2.0 through 7.2.5", "<1.0", "1.0;rm", string(make([]byte, 70))} {
		if validVersion(v) {
			t.Errorf("validVersion(%q) = true", v)
		}
	}
}

func TestProductKey(t *testing.T) {
	cases := map[string]string{
		"Cisco IOS XE Software": "iosxe",
		"IOS-XE":                "iosxe",
		"ios_xe":                "iosxe",
		"Cisco IOS XR Software": "iosxr",
		"Cisco NX-OS Software":  "nxos",
		"nx-os":                 "nxos",
		"Cisco IOS Software":    "ios",
		"Cisco Secure Firewall Adaptive Security Appliance (ASA) Software": "asa",
		"Cisco Secure Firewall Threat Defense (FTD) Software":              "ftd",
		"Cisco Catalyst SD-WAN Manager":                                    "sdwanmanager",
		"vManage":                                                          "sdwanmanager",
		"Viptela":                                                          "sdwan",
		"Cisco SD-WAN vEdge Router":                                        "sdwan",
		"Cisco SD-WAN vEdge Cloud":                                         "sdwan",
		"Cisco IOS XE Catalyst SD-WAN":                                     "iosxe",
		"PAN-OS":                                                           "panos",
		"pan-os":                                                           "panos",
		"FortiOS":                                                          "fortios",
		"Junos OS":                                                         "junos",
		"JUNOS":                                                            "junos",
		"Junos OS Evolved":                                                 "junosevolved",
		"Arista EOS":                                                       "eos",
		"SR OS":                                                            "sros",
		"EOS":                                                              "eos",
		"AOS-CX":                                                           "aoscx",
		"":                                                                 "",
		"Cisco":                                                            "cisco", // a vendor alone is not stripped to nothing
	}
	for in, want := range cases {
		if got := ProductKey(in); got != want {
			t.Errorf("ProductKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseSpec(t *testing.T) {
	cases := []struct {
		raw, product string
		want         spec
	}{
		{"16.9.1a", "Cisco IOS XE Software", spec{exact: []string{"16.9.1a"}}},
		{"7.3(0)D1(1)", "Cisco NX-OS Software", spec{exact: []string{"7.3(0)D1(1)"}}},
		{"FortiOS/8.0.0", "FortiOS", spec{exact: []string{"8.0.0"}}},
		{"FortiOS/>=7.6.0|<=7.6.7", "FortiOS", spec{ranges: []Range{{StartIncl: "7.6.0", EndIncl: "7.6.7"}}}},
		{"FortiOS/7.0 all versions", "FortiOS", spec{ranges: []Range{{Prefix: "7.0"}}}},
		{"FortiOS/ 8.0 all versions", "FortiOS", spec{ranges: []Range{{Prefix: "8.0"}}}},
		{"PAN-OS 9.0 All", "PAN-OS", spec{ranges: []Range{{Prefix: "9.0"}}}},
		{"vers:generic/PAN-OS<10.2.0-h3", "PAN-OS", spec{ranges: []Range{{EndExcl: "10.2.0-h3"}}}},
		{"vers:generic/PAN-OS>=10.2.1-h2", "PAN-OS", spec{ranges: []Range{{StartIncl: "10.2.1-h2"}}}},
		{"vers:generic/>=1.0|<2.0|>=3.0|<4.0", "", spec{ranges: []Range{{StartIncl: "1.0", EndExcl: "2.0"}, {StartIncl: "3.0", EndExcl: "4.0"}}}},
		{"vers:generic/=1.2|!=1.3", "", spec{exact: []string{"1.2"}}},
		{"Cloud NGFW All", "Cloud NGFW", spec{all: true}},
		{"EOS version 4.34.2", "EOS", spec{exact: []string{"4.34.2"}}},
		{"AOS-CX 10.16.1006", "AOS-CX", spec{exact: []string{"10.16.1006"}}},
		{"vers:semver/>=10.16.0000|<=10.16.1000", "AOS-CX", spec{ranges: []Range{{StartIncl: "10.16.0000", EndIncl: "10.16.1000"}}}},
		// Anything the matcher cannot order is UNPARSED, never an exact
		// version that silently matches nothing.
		{"vers:nothing", "", spec{unparsed: "vers:nothing"}},
		{"FortiOSX 1.0", "FortiOS", spec{unparsed: "FortiOSX 1.0"}}, // not the product prefix
		{"FortiOS 7.2.0 through 7.2.5", "FortiOS", spec{unparsed: "FortiOS 7.2.0 through 7.2.5"}},
		{"upcoming 7.2.14", "FortiOS", spec{unparsed: "upcoming 7.2.14"}},
		{">=7.0|<=", "", spec{unparsed: ">=7.0|<="}},
		{"!=1.3", "", spec{unparsed: "!=1.3"}},
		{"<script>", "", spec{unparsed: "<script>"}},
	}
	for _, c := range cases {
		got := parseSpec(c.raw, c.product)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("parseSpec(%q, %q) = %+v, want %+v", c.raw, c.product, got, c.want)
		}
	}
}

func TestRangeMatches(t *testing.T) {
	cases := []struct {
		r    Range
		v    string
		want bool
	}{
		// Junos ranges (CVE 5 lessThan semantics)
		{Range{StartIncl: "21.4", EndExcl: "21.4R3-S5"}, "21.4R3-S4", true},
		{Range{StartIncl: "21.4", EndExcl: "21.4R3-S5"}, "21.4R3-S4.9", true},
		{Range{StartIncl: "21.4", EndExcl: "21.4R3-S5"}, "21.4R3-S5", false},
		{Range{StartIncl: "21.4", EndExcl: "21.4R3-S5"}, "21.4R1", true},
		{Range{StartIncl: "21.4", EndExcl: "21.4R3-S5"}, "21.3R3-S9", false},
		{Range{EndExcl: "20.4R3-S9"}, "19.4R3-S12", true},
		// FortiOS
		{Range{StartIncl: "7.4.0", EndIncl: "7.4.12"}, "7.4.12", true},
		{Range{StartIncl: "7.4.0", EndIncl: "7.4.12"}, "7.4.2", true},
		{Range{StartIncl: "7.4.0", EndIncl: "7.4.12"}, "7.4.13", false},
		{Range{StartIncl: "7.4.0", EndIncl: "7.4.12"}, "v7.4.9,build2829", true},
		{Range{Prefix: "7.0"}, "7.0.17", true},
		{Range{Prefix: "7.0"}, "7.0", true},
		{Range{Prefix: "7.0"}, "7.01.1", false}, // 7.01 tokenizes to 7.1
		{Range{Prefix: "7.0"}, "7.2.1", false},
		// PAN-OS hotfix ladder
		{Range{StartIncl: "10.2.5", EndExcl: "10.2.5-h6"}, "10.2.5", true},
		{Range{StartIncl: "10.2.5", EndExcl: "10.2.5-h6"}, "10.2.5-h5", true},
		{Range{StartIncl: "10.2.5", EndExcl: "10.2.5-h6"}, "10.2.5-h6", false},
		{Range{StartIncl: "10.2.5", EndExcl: "10.2.5-h6"}, "10.2.6", false},
		{Range{Prefix: "10.2", EndExcl: "10.2.0-h3"}, "10.1.9", false},
		// degenerate
		{Range{}, "1.0", false},
		{Range{StartIncl: "1.0"}, "", false},
	}
	for _, c := range cases {
		if got := c.r.Matches(c.v); got != c.want {
			t.Errorf("%+v.Matches(%q) = %v, want %v", c.r, c.v, got, c.want)
		}
	}
}

func TestRangeConstraint(t *testing.T) {
	if got := (Range{Prefix: "7.0"}).Constraint(); got != (advisory.VersionConstraint{StartIncl: "7.0", EndExcl: "7.1"}) {
		t.Fatalf("prefix constraint = %+v", got)
	}
	if got := (Range{StartIncl: "1", EndExcl: "2"}).Constraint(); got != (advisory.VersionConstraint{StartIncl: "1", EndExcl: "2"}) {
		t.Fatalf("plain constraint = %+v", got)
	}
	if nextTrain("7.x") != "" || nextTrain("9") != "10" || nextTrain("10.9") != "10.10" {
		t.Fatal("nextTrain")
	}
}

func TestSameVendor(t *testing.T) {
	for _, c := range [][2]string{{"cisco", "Cisco"}, {"fortinet", "Fortinet PSIRT"}, {"Juniper", "Juniper Networks"}, {"", "Cisco"}, {"Palo Alto Networks", "paloalto"}, {"aruba", "HPE Aruba Networking"}, {"hp", "HPE Aruba Networking"}} {
		if !sameVendor(c[0], c[1]) {
			t.Errorf("sameVendor(%q,%q) = false", c[0], c[1])
		}
	}
	if sameVendor("juniper", "Cisco") {
		t.Error("juniper != cisco")
	}
}
