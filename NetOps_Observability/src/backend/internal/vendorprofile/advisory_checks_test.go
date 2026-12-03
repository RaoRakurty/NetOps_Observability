// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package vendorprofile

import (
	"reflect"
	"strings"
	"testing"

	"netops/backend/internal/cfgparse"
)

// advisory_checks_test.go — the advisory exposure checker's show-command
// allowlist is CLOSED and READ-ONLY: anything that is not a plain show/display
// command with at most one `| include`/`| section` literal filter is refused at
// load, and the shipped rows are pinned so a silent addition fails review here.

func TestValidateAdvisoryShowCommandAcceptsReadOnlyForms(t *testing.T) {
	for _, cmd := range []string{
		"show ip http server status",
		"show snmp user",
		"show version | include operating mode",
		"show running-config | include ip http",
		"show running-config | section crypto ssl policy",
		"display current-configuration | include snmp-agent",
		"show interfaces Gi0/0/1",
	} {
		if err := ValidateAdvisoryShowCommand(cmd); err != nil {
			t.Errorf("%q refused: %v", cmd, err)
		}
	}
}

func TestValidateAdvisoryShowCommandRefuses(t *testing.T) {
	cases := map[string]string{
		"":                                             "empty",
		"configure terminal":                           "not a show verb",
		"copy running-config tftp://10.0.0.1/x":        "not a show verb",
		"reload":                                       "not a show verb",
		"write memory":                                 "not a show verb",
		"debug ip http all":                            "not a show verb",
		"terminal length 0":                            "not a show verb",
		"admin display-config":                         "capture-only verb, not in this allowlist",
		"info from running flat":                       "capture-only verb, not in this allowlist",
		"show version; reload":                         "chaining",
		"show version && reload":                       "chaining",
		"show version\nreload":                         "newline",
		"show version\rreload":                         "carriage return",
		"show version `id`":                            "backtick",
		"show version $(id)":                           "subshell",
		"show running-config > flash:x":                "redirect",
		"show running-config | redirect flash:x":       "unapproved filter",
		"show running-config | append flash:x":         "unapproved filter",
		"show running-config | tee flash:x":            "unapproved filter",
		"show running-config | begin ip http":          "unapproved filter",
		"show running-config | exclude ip":             "unapproved filter",
		"show running-config | count lobby":            "unapproved filter",
		"show running-config | include ip http|secure": "second pipe",
		"show running-config | include ip.*http":       "regex metacharacter",
		"show running-config | include ^ip http":       "regex metacharacter",
		"show running-config | include (ip)":           "regex metacharacter",
		"show running-config | include":                "missing literal",
		"show running-config |include ip":              "irregular filter spacing",
		"show running-config  | include ip":            "irregular filter spacing",
		"show running-config | include  ip":            "irregular literal spacing",
		"show running-config | include \"ip\"":         "quote",
		"show running-config | include 'ip'":           "quote",
		" show version":                                "untrimmed",
		"show version\x00":                             "control byte",
		"show  version":                                "irregular spacing",
	}
	for cmd, why := range cases {
		if err := ValidateAdvisoryShowCommand(cmd); err == nil {
			t.Errorf("%q accepted (%s)", cmd, why)
		}
	}
}

func TestLoaderRefusesAnUnsafeAdvisoryShowCommand(t *testing.T) {
	doc := captureDoc("acme", 1, "99991", "show running-config", nil)
	doc["advisory_checks"] = map[string]any{"show_commands": []any{map[string]any{
		"id": "acme.bad", "command": "show version | redirect flash:x", "families": []string{"acme"},
	}}}
	if _, err := loadDocs(t, doc); err == nil || !strings.Contains(err.Error(), "acme.bad") {
		t.Fatalf("an unsafe command loaded (err=%v)", err)
	}
}

func TestLoaderRefusesAnAdvisoryShowCommandForAnUnknownFamily(t *testing.T) {
	doc := captureDoc("acme", 1, "99991", "show running-config", nil)
	doc["advisory_checks"] = map[string]any{"show_commands": []any{map[string]any{
		"id": "acme.ver", "command": "show version", "families": []string{"nosuchfamily"},
	}}}
	if _, err := loadDocs(t, doc); err == nil || !strings.Contains(err.Error(), "not a config capture family") {
		t.Fatalf("a command for an unknown family loaded (err=%v)", err)
	}
}

func TestLoaderRefusesADuplicateAdvisoryShowCommandID(t *testing.T) {
	a := captureDoc("acme", 1, "99991", "show running-config", nil)
	a["advisory_checks"] = map[string]any{"show_commands": []any{map[string]any{
		"id": "shared.ver", "command": "show version", "families": []string{"acme"},
	}}}
	b := captureDoc("brand", 2, "99992", "show running-config", nil)
	b["advisory_checks"] = map[string]any{"show_commands": []any{map[string]any{
		"id": "shared.ver", "command": "show version", "families": []string{"brand"},
	}}}
	if _, err := loadDocs(t, a, b); err == nil || !strings.Contains(err.Error(), "two vendor documents") {
		t.Fatalf("a duplicate id across documents loaded (err=%v)", err)
	}
}

func TestLoaderRefusesMalformedAdvisoryCheckFields(t *testing.T) {
	for name, cmd := range map[string]map[string]any{
		"bad id":        {"id": "Acme Ver", "command": "show version", "families": []string{"acme"}},
		"no families":   {"id": "acme.ver", "command": "show version", "families": []string{}},
		"huge output":   {"id": "acme.ver", "command": "show version", "families": []string{"acme"}, "max_output_bytes": MaxAdvisoryOutputBytes + 1},
		"unknown field": {"id": "acme.ver", "command": "show version", "families": []string{"acme"}, "run_as": "root"},
	} {
		doc := captureDoc("acme", 1, "99991", "show running-config", nil)
		doc["advisory_checks"] = map[string]any{"show_commands": []any{cmd}}
		if _, err := loadDocs(t, doc); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestLoaderRefusesAMalformedParseDialect(t *testing.T) {
	doc := captureDoc("acme", 1, "99991", "show running-config", nil)
	doc["config_capture"].(map[string]any)["parse_dialect"] = "Cisco IOS"
	if _, err := loadDocs(t, doc); err == nil || !strings.Contains(err.Error(), "parse_dialect") {
		t.Fatalf("a malformed parse_dialect loaded (err=%v)", err)
	}
}

// TestShippedAdvisoryShowCommandsArePinned — the closed allowlist, row by row.
// Adding a command is a reviewed change to THIS table as well as the profile.
func TestShippedAdvisoryShowCommandsArePinned(t *testing.T) {
	reg := Default()
	want := map[string]string{
		"cisco.ip-http-server-status":  "show ip http server status",
		"cisco.snmp-user":              "show snmp user",
		"cisco.version-operating-mode": "show version | include operating mode",
	}
	got := map[string]string{}
	for _, id := range reg.AdvisoryShowCommandIDs() {
		c, ok := reg.AdvisoryShowCommand(id)
		if !ok {
			t.Fatalf("listed id %q does not resolve", id)
		}
		got[id] = c.Command
		if err := ValidateAdvisoryShowCommand(c.Command); err != nil {
			t.Errorf("%s: %v", id, err)
		}
		if !reflect.DeepEqual(c.Families, []string{"cisco"}) {
			t.Errorf("%s: families %v, want [cisco]", id, c.Families)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("shipped advisory show commands = %v\nwant %v", got, want)
	}
	// A copy, never the index.
	c, _ := reg.AdvisoryShowCommand("cisco.snmp-user")
	c.Families[0] = "mutated"
	if again, _ := reg.AdvisoryShowCommand("cisco.snmp-user"); again.Families[0] != "cisco" {
		t.Fatal("AdvisoryShowCommand handed out the index's slice")
	}
}

// TestShippedParseDialectsAreRealDialects pins every capture family's parse
// dialect against internal/cfgparse's own vocabulary (the load check is only a
// format check, to keep this package a leaf).
func TestShippedParseDialectsAreRealDialects(t *testing.T) {
	reg := Default()
	want := map[string]string{
		"arista":  "arista-eos",
		"cisco":   "cisco-ios",
		"viptela": "viptela-confd",
		"juniper": "junos-display-set",
		"nokia":   "nokia-sros-classic",
		"srlinux": "nokia-srlinux-flat",
	}
	for _, fam := range reg.ConfigCaptureFamilies() {
		d, ok := reg.ConfigParseDialect(fam)
		if w, pinned := want[fam]; pinned {
			if !ok || d != w {
				t.Errorf("family %s: parse dialect %q (ok=%v), want %q", fam, d, ok, w)
			}
		} else if ok {
			t.Errorf("family %s gained parse dialect %q — pin it here", fam, d)
		}
		if ok {
			if _, err := cfgparse.ParseDialect(d); err != nil {
				t.Errorf("family %s: %q is not a cfgparse dialect: %v", fam, d, err)
			}
		}
	}
	if _, ok := reg.ConfigParseDialect("nosuchfamily"); ok {
		t.Fatal("an unknown family resolved a parse dialect")
	}
}
