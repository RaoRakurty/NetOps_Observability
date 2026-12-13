// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package vendorprofile

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// TestEmbeddedProfilesLoad is the gate that makes Default()'s panic-on-error
// contract safe: the SHIPPED profile set must load and validate in CI.
func TestEmbeddedProfilesLoad(t *testing.T) {
	reg := Default()
	if len(reg.VendorIDs()) == 0 {
		t.Fatal("registry loaded no vendors")
	}
	if len(reg.IDs()) == 0 {
		t.Fatal("registry loaded no profiles")
	}
	for _, p := range reg.Profiles() {
		if p.ID != p.Vendor+"/"+p.Platform {
			t.Errorf("profile id %q is not <vendor>/<platform> (%s/%s)", p.ID, p.Vendor, p.Platform)
		}
		if _, ok := reg.Vendor(p.Vendor); !ok {
			t.Errorf("profile %q references unknown vendor %q", p.ID, p.Vendor)
		}
	}
}

// TestLoadDeterminism — two independent loads of the same filesystem must
// produce identical registries (ordering, indexes and all). The profile set is
// reference data; a map-iteration-ordered load would make every downstream
// verdict irreproducible.
func TestLoadDeterminism(t *testing.T) {
	a, err := Load(profilesFS, "profiles")
	if err != nil {
		t.Fatalf("load a: %v", err)
	}
	b, err := Load(profilesFS, "profiles")
	if err != nil {
		t.Fatalf("load b: %v", err)
	}
	if !reflect.DeepEqual(a.IDs(), b.IDs()) {
		t.Fatalf("profile order differs between loads:\n%v\n%v", a.IDs(), b.IDs())
	}
	if !reflect.DeepEqual(a.VendorIDs(), b.VendorIDs()) {
		t.Fatalf("vendor order differs between loads")
	}
	if !reflect.DeepEqual(a.Profiles(), b.Profiles()) {
		t.Fatal("profile contents differ between loads")
	}
	// Ranked tables must be sorted ascending — the first-match-wins semantics
	// of sysDescr and platform resolution depend on it.
	for i := 1; i < len(a.descrRules); i++ {
		if a.descrRules[i-1].rank >= a.descrRules[i].rank {
			t.Fatalf("descrRules not strictly ascending at %d", i)
		}
	}
	for i := 1; i < len(a.platRules); i++ {
		if a.platRules[i-1].rank >= a.platRules[i].rank {
			t.Fatalf("platRules not strictly ascending at %d", i)
		}
	}
}

// goodDoc is a minimal, valid vendor document used as the base for the negative
// schema cases below.
func goodDoc() map[string]any {
	return map[string]any{
		"schema_version": SchemaVersion,
		"vendor":         "acme",
		"display_name":   "Acme",
		"detection": map[string]any{
			"sysobjectid_prefixes": []string{"1.3.6.1.4.1.99999"},
			"sysdescr_contains":    []string{"acmeos"},
			"sysdescr_rank":        1,
			"os_version_pattern":   `(?i)\bAcmeOS[ :]+([0-9.]+)`,
		},
		"dialect": map[string]any{"vrf_term": "VRF", "vrf_term_keys": []string{"acme"}},
		"profiles": []any{map[string]any{
			"platform":     "acmeos",
			"display_name": "Acme AcmeOS",
			"device_class": []string{"switch"},
			"fidelity":     FidelityDocClaimed,
			"detection":    map[string]any{"os_parse": map[string]any{"product": "acmeos", "sysdescr_contains_any": []string{}, "rank": 1}},
			"capture":      map[string]any{},
			"advisory":     map[string]any{"provider": "offline-feed", "product_ids": []string{"acmeos"}},
			"hardening":    map[string]any{},
		}},
	}
}

func loadDoc(t *testing.T, doc map[string]any) (*Registry, error) {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	name := "p/" + doc["vendor"].(string) + ".json"
	return Load(fstest.MapFS{name: &fstest.MapFile{Data: b}}, "p")
}

func TestLoaderAcceptsAValidDocument(t *testing.T) {
	reg, err := loadDoc(t, goodDoc())
	if err != nil {
		t.Fatalf("valid document rejected: %v", err)
	}
	if _, ok := reg.Lookup("acme/acmeos"); !ok {
		t.Fatal("acme/acmeos not indexed")
	}
}

// TestLoaderRejectsUnknownKeys — strict schema validation. A typo'd or invented
// key must FAIL the load, not be silently dropped (a dropped `hardening` block
// would silently disable a vendor's rules).
func TestLoaderRejectsUnknownKeys(t *testing.T) {
	t.Run("top level", func(t *testing.T) {
		d := goodDoc()
		d["hardning"] = "typo"
		if _, err := loadDoc(t, d); err == nil {
			t.Fatal("unknown top-level key accepted")
		}
	})
	t.Run("nested detection", func(t *testing.T) {
		d := goodDoc()
		d["detection"].(map[string]any)["sysdescr_contains_typo"] = []string{"x"}
		if _, err := loadDoc(t, d); err == nil {
			t.Fatal("unknown detection key accepted")
		}
	})
	t.Run("nested profile", func(t *testing.T) {
		d := goodDoc()
		d["profiles"].([]any)[0].(map[string]any)["capure"] = map[string]any{}
		if _, err := loadDoc(t, d); err == nil {
			t.Fatal("unknown profile key accepted")
		}
	})
}

// TestLoaderRejectsInvalidDocuments covers every required-field and invariant
// check, one mutation per case.
func TestLoaderRejectsInvalidDocuments(t *testing.T) {
	cases := map[string]func(d map[string]any){
		"wrong schema version": func(d map[string]any) { d["schema_version"] = 99 },
		"missing vendor":       func(d map[string]any) { d["vendor"] = "" },
		"upper-case vendor":    func(d map[string]any) { d["vendor"] = "Acme" },
		"missing display name": func(d map[string]any) { d["display_name"] = "" },
		"bad sysobjectid prefix": func(d map[string]any) {
			d["detection"].(map[string]any)["sysobjectid_prefixes"] = []string{"1.3.6.1.2.1.1"}
		},
		"deep sysobjectid prefix": func(d map[string]any) {
			d["detection"].(map[string]any)["sysobjectid_prefixes"] = []string{"1.3.6.1.4.1.9.1.1"}
		},
		"upper-case sysdescr":      func(d map[string]any) { d["detection"].(map[string]any)["sysdescr_contains"] = []string{"AcmeOS"} },
		"sysdescr without rank":    func(d map[string]any) { delete(d["detection"].(map[string]any), "sysdescr_rank") },
		"rank without sysdescr":    func(d map[string]any) { delete(d["detection"].(map[string]any), "sysdescr_contains") },
		"bad version regexp":       func(d map[string]any) { d["detection"].(map[string]any)["os_version_pattern"] = "([" },
		"vendor-level profile key": func(d map[string]any) { d["detection"].(map[string]any)["platform_rank"] = 3 },
		"dialect keys no term": func(d map[string]any) {
			d["dialect"] = map[string]any{"vrf_synonyms": []string{"vrf"}}
		},
		"dialect term no keys": func(d map[string]any) { d["dialect"] = map[string]any{"vrf_term": "VRF"} },
		// The scope keyword is ONE CLI token: a second word would silently widen
		// every VRF-scoped command the TAC plans render at a device.
		"dialect scope keyword with a space": func(d map[string]any) {
			d["dialect"].(map[string]any)["vrf_scope_keyword"] = "vpn instance"
		},
		"dialect scope keyword upper case": func(d map[string]any) {
			d["dialect"].(map[string]any)["vrf_scope_keyword"] = "VRF"
		},
		"missing platform": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["platform"] = ""
		},
		"platform with slash": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["platform"] = "acme/os"
		},
		"missing device class": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["device_class"] = []string{}
		},
		"unknown device class": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["device_class"] = []string{"toaster"}
		},
		"unknown fidelity": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["fidelity"] = "probably-fine"
		},
		"profile-level vendor key": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["detection"].(map[string]any)["sysdescr_rank"] = 2
		},
		"os_parse without product": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["detection"].(map[string]any)["os_parse"] = map[string]any{"rank": 1}
		},
		"platform_contains without rank": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["detection"].(map[string]any)["platform_contains"] = []string{"acme"}
		},
		"bad prompt regexp": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["capture"] = map[string]any{"prompt_regex": "(["}
		},
		"hardening binding without display": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["hardening"] = map[string]any{"binding": "acme"}
		},
		"advisory products without provider": func(d map[string]any) {
			d["profiles"].([]any)[0].(map[string]any)["advisory"] = map[string]any{"product_ids": []string{"acmeos"}}
		},
		"file name does not match vendor": func(d map[string]any) {
			// vendor renamed after the file name is derived → mismatch
			d["vendor"] = "acme2"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := goodDoc()
			fname := "p/acme.json"
			mutate(d)
			b, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Load(fstest.MapFS{fname: &fstest.MapFile{Data: b}}, "p"); err == nil {
				t.Fatalf("invalid document accepted (%s)", name)
			}
		})
	}
}

// TestLoaderRejectsCrossDocumentConflicts covers the invariants that only show
// up once two documents are indexed together.
func TestLoaderRejectsCrossDocumentConflicts(t *testing.T) {
	mk := func(t *testing.T, vendor string, mutate func(map[string]any)) *fstest.MapFile {
		t.Helper()
		d := goodDoc()
		d["vendor"] = vendor
		if mutate != nil {
			mutate(d)
		}
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return &fstest.MapFile{Data: b}
	}
	t.Run("duplicate enterprise number", func(t *testing.T) {
		a := mk(t, "acme", nil)
		b := mk(t, "beta", func(d map[string]any) {
			d["detection"].(map[string]any)["sysdescr_rank"] = 2
		})
		if _, err := Load(fstest.MapFS{"p/acme.json": a, "p/beta.json": b}, "p"); err == nil ||
			!strings.Contains(err.Error(), "enterprise") {
			t.Fatalf("duplicate enterprise not rejected: %v", err)
		}
	})
	t.Run("duplicate sysdescr rank", func(t *testing.T) {
		a := mk(t, "acme", nil)
		b := mk(t, "beta", func(d map[string]any) {
			d["detection"].(map[string]any)["sysobjectid_prefixes"] = []string{"1.3.6.1.4.1.99998"}
		})
		if _, err := Load(fstest.MapFS{"p/acme.json": a, "p/beta.json": b}, "p"); err == nil ||
			!strings.Contains(err.Error(), "sysdescr_rank") {
			t.Fatalf("duplicate sysdescr_rank not rejected: %v", err)
		}
	})
	t.Run("two unconditional os_parse defaults for one vendor", func(t *testing.T) {
		d := goodDoc()
		second := map[string]any{
			"platform": "acmeos2", "display_name": "Acme AcmeOS 2",
			"device_class": []string{"switch"}, "fidelity": FidelityDocClaimed,
			"detection": map[string]any{"os_parse": map[string]any{"product": "acmeos2", "sysdescr_contains_any": []string{}, "rank": 2}},
			"capture":   map[string]any{}, "advisory": map[string]any{}, "hardening": map[string]any{},
		}
		d["profiles"] = append(d["profiles"].([]any), second)
		if _, err := loadDoc(t, d); err == nil || !strings.Contains(err.Error(), "unconditional") {
			t.Fatalf("two unconditional defaults not rejected: %v", err)
		}
	})
	t.Run("unconditional default must rank last", func(t *testing.T) {
		d := goodDoc()
		second := map[string]any{
			"platform": "acmeos2", "display_name": "Acme AcmeOS 2",
			"device_class": []string{"switch"}, "fidelity": FidelityDocClaimed,
			"detection": map[string]any{"os_parse": map[string]any{"product": "acmeos2", "sysdescr_contains_any": []string{"acme2"}, "rank": 2}},
			"capture":   map[string]any{}, "advisory": map[string]any{}, "hardening": map[string]any{},
		}
		d["profiles"] = append(d["profiles"].([]any), second)
		if _, err := loadDoc(t, d); err == nil || !strings.Contains(err.Error(), "highest rank") {
			t.Fatalf("mis-ranked unconditional default not rejected: %v", err)
		}
	})
	t.Run("empty directory", func(t *testing.T) {
		if _, err := Load(fstest.MapFS{}, "p"); err == nil {
			t.Fatal("an empty profile directory must be an error, not an empty registry")
		}
	})
}

// ─── packet-capture command templates ────────────────────────────────────────

// withCapture returns goodDoc() with the profile's capture block replaced.
func withCapture(capture map[string]any) map[string]any {
	doc := goodDoc()
	doc["profiles"].([]any)[0].(map[string]any)["capture"] = capture
	return doc
}

// TestLoaderAcceptsAWellFormedPcapCommandSet is the positive half: a complete,
// well-formed declaration loads and survives the round trip intact.
func TestLoaderAcceptsAWellFormedPcapCommandSet(t *testing.T) {
	reg, err := loadDoc(t, withCapture(map[string]any{
		"pcap_start_cmd":       []string{"capture {name} interface {iface} count {count} for {secs}[ filter \"{filter}\"]"},
		"pcap_stop_cmd":        []string{"capture {name} stop"},
		"pcap_cleanup_cmd":     []string{"delete flash:{file}.pcap"},
		"pcap_remote_path":     "flash:{file}.pcap",
		"pcap_supports_filter": true,
		"pcap_family":          "acme_acmeos",
		"pcap_platform_rules":  []any{map[string]any{"rank": 1, "tokens": []string{"acmeos"}}},
	}))
	if err != nil {
		t.Fatalf("a well-formed pcap command set was rejected: %v", err)
	}
	if fam, ok := reg.PcapFamilyForPlatform("Acme AcmeOS 7.1"); !ok || fam != "acme_acmeos" {
		t.Fatalf("PcapFamilyForPlatform did not resolve the declared family: %q %v", fam, ok)
	}
	c, err := reg.CaptureFor("acme/acmeos")
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasPcapCommands() || len(c.PcapStartCmd) != 1 || c.PcapRemotePath != "flash:{file}.pcap" || !c.PcapSupportsFilter {
		t.Fatalf("the capture block did not survive the load: %+v", c)
	}
}

// TestPcapCaptureIsDeepCopiedOut — the registry is shared immutable reference
// data; a caller must not be able to reach back into the index through a slice.
func TestPcapCaptureIsDeepCopiedOut(t *testing.T) {
	reg, err := loadDoc(t, withCapture(map[string]any{
		"pcap_start_cmd":   []string{"capture {name} interface {iface} for {secs}"},
		"pcap_stop_cmd":    []string{"capture {name} stop"},
		"pcap_cleanup_cmd": []string{"delete flash:{file}.pcap"},
		"pcap_remote_path": "flash:{file}.pcap",
		"pcap_family":      "acme_acmeos",
	}))
	if err != nil {
		t.Fatal(err)
	}
	first, err := reg.CaptureFor("acme/acmeos")
	if err != nil {
		t.Fatal(err)
	}
	first.PcapStartCmd[0] = "reload"
	first.PcapCleanupCmd[0] = "reload"
	first.PcapStopCmd[0] = "reload"
	second, err := reg.CaptureFor("acme/acmeos")
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range [][]string{second.PcapStartCmd, second.PcapStopCmd, second.PcapCleanupCmd} {
		if got[0] == "reload" {
			t.Fatal("a caller mutated the registry through a returned capture slice")
		}
	}
}

// TestLoaderRejectsMalformedPcapCommandSets — every one of these must fail at
// LOAD, in CI, rather than at a live router.
func TestLoaderRejectsMalformedPcapCommandSets(t *testing.T) {
	complete := func(over map[string]any) map[string]any {
		c := map[string]any{
			"pcap_start_cmd":   []string{"capture {name} interface {iface} for {secs}"},
			"pcap_cleanup_cmd": []string{"delete flash:{file}.pcap"},
			"pcap_remote_path": "flash:{file}.pcap",
			"pcap_family":      "acme_acmeos",
		}
		for k, v := range over {
			c[k] = v
		}
		return c
	}
	// Without this every case below could pass for a reason of its own making.
	for name, good := range map[string]map[string]any{
		"as is":                nil,
		"with a dump":          {"pcap_remote_path": "", "pcap_dump_cmd": "show capture {name}"},
		"with no time limit":   {"pcap_start_cmd": []string{"capture {iface}"}, "pcap_start_mode": "until_interrupt"},
		"that waits by itself": {"pcap_start_mode": "until_done"},
		"that prints the packets": {"pcap_remote_path": "", "pcap_output": "text", "pcap_cleanup_cmd": []string{},
			"pcap_start_mode": "until_interrupt", "pcap_start_cmd": []string{"capture vpn {vpn} {iface}"}, "pcap_vpn_cmd": "show vpn | nomore"},
	} {
		if _, err := loadDoc(t, withCapture(complete(good))); err != nil {
			t.Fatalf("the set the cases below are made from, %s: %v", name, err)
		}
	}
	for _, tc := range []struct {
		name    string
		capture map[string]any
	}{
		{"a stop command with no start", map[string]any{"pcap_stop_cmd": []string{"capture stop"}}},
		{"a start with no remote path", map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface}"}, "pcap_cleanup_cmd": []string{"delete x"}}},
		{"a file and a dump command", complete(map[string]any{
			"pcap_dump_cmd": "show capture {name}"})},
		{"a dump command with a shell metacharacter", map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface}"}, "pcap_cleanup_cmd": []string{"delete x"},
			"pcap_dump_cmd": "show capture {name}; reload"}},
		{"a file and printed packets", complete(map[string]any{
			"pcap_output": "hex", "pcap_start_mode": "until_done"})},
		{"an unknown output", complete(map[string]any{
			"pcap_remote_path": "", "pcap_output": "xml", "pcap_start_mode": "until_done"})},
		{"printed packets from a command that returns at once", complete(map[string]any{
			"pcap_remote_path": "", "pcap_output": "hex"})},
		{"a VPN nothing reads", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface} {vpn}"}})},
		{"a VPN nothing uses", complete(map[string]any{
			"pcap_vpn_cmd": "show vpn"})},
		{"a placeholder in the VPN command", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface} {vpn}"}, "pcap_vpn_cmd": "show vpn {iface}"})},
		{"a second command in the VPN command", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface} {vpn}"}, "pcap_vpn_cmd": "show vpn; reload"})},
		{"an interface kind with a shell metacharacter", complete(map[string]any{
			"pcap_interfaces": []map[string]string{{"name": "Ethernet", "command": "et;reload"}}})},
		{"an interface kind with no name", complete(map[string]any{
			"pcap_interfaces": []map[string]string{{"command": "et"}}})},
		{"no time limit", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {iface}"}})},
		{"no time limit on a command that waits", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {iface}"}, "pcap_start_mode": "until_done"})},
		{"an unknown start mode", complete(map[string]any{
			"pcap_start_mode": "sometimes"})},
		{"a start with no cleanup", map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface}"}, "pcap_remote_path": "flash:{file}.pcap"}},
		{"an unknown placeholder", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {hostname}"}})},
		{"an unterminated placeholder", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface"}})},
		{"a stray closing brace", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} iface}"}})},
		{"a shell metacharacter", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface}; reload"}})},
		{"a command substitution", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} $(id)"}})},
		{"a newline", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface}\nreload"}})},
		{"an unclosed optional group", complete(map[string]any{
			"pcap_start_cmd":       []string{"capture {secs} {iface}[ filter \"{filter}\""},
			"pcap_supports_filter": true})},
		{"a nested optional group", complete(map[string]any{
			"pcap_start_cmd":       []string{"capture {secs} {iface}[ a[ b{filter}]]"},
			"pcap_supports_filter": true})},
		{"a stray closing bracket", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface}]"}})},
		{"an optional group with no placeholder", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface}[ always]"}})},
		{"an ungrouped filter", complete(map[string]any{
			"pcap_start_cmd":       []string{"capture {secs} {iface} filter \"{filter}\""},
			"pcap_supports_filter": true})},
		{"a filter template with supports_filter false", complete(map[string]any{
			"pcap_start_cmd": []string{"capture {secs} {iface}[ filter \"{filter}\"]"}})},
		{"supports_filter with no filter template", complete(map[string]any{
			"pcap_supports_filter": true})},
		{"a remote path with no {file}", complete(map[string]any{
			"pcap_remote_path": "flash:capture.pcap"})},
		{"a remote path with an optional group", complete(map[string]any{
			"pcap_remote_path": "flash:{file}[.{count}].pcap"})},
		{"an empty command template", complete(map[string]any{
			"pcap_cleanup_cmd": []string{"   "}})},
	} {
		if _, err := loadDoc(t, withCapture(tc.capture)); err == nil {
			t.Errorf("%s was ACCEPTED — a malformed template must fail at load, not at a live router", tc.name)
		}
	}
}

// ─── verify.commands (T9 residual: internal/verify's command tables) ─────────

// TestLoaderEnforcesReadOnlyVerifyCommands is the load-time half of the
// active-verification read-only guarantee. The engine will execute nothing but
// these strings, so a document that declares a state-changing or chainable
// command must fail the BUILD, not a live router.
func TestLoaderEnforcesReadOnlyVerifyCommands(t *testing.T) {
	bad := []string{
		"reload",
		"configure terminal",
		"show ip interface brief; reload",
		"show ip interface brief | include reload",
		"show ip interface brief && reload",
		"show ip interface brief\nreload",
		"clear counters",
		"write memory",
		"copy running-config startup-config",
		"request system reboot",
		"rollback 1",
		"delete flash:x",
		"show $(reload)",
		"show `reload`",
		" show ip interface brief",
		"",
	}
	for _, cmd := range bad {
		d := goodDoc()
		d["verify"] = map[string]any{"commands": map[string]any{"ssh_interfaces": cmd}}
		if _, err := loadDoc(t, d); err == nil {
			t.Errorf("verify command %q was accepted — the engine would run it", cmd)
		}
	}
	for _, cmd := range []string{
		"show ip interface brief",
		"show running-config",
		"show running-config diffs",
		"show system rollback",
		"display configuration commit list",
	} {
		d := goodDoc()
		d["verify"] = map[string]any{"commands": map[string]any{"ssh_interfaces": cmd}}
		if _, err := loadDoc(t, d); err != nil {
			t.Errorf("legal read-only command %q was rejected: %v", cmd, err)
		}
	}
}

// TestLoaderRejectsMalformedVerifyCheckID — the id keys the engine's check
// selection; an upper-cased or space-carrying id would silently never resolve.
func TestLoaderRejectsMalformedVerifyCheckID(t *testing.T) {
	for _, id := range []string{"", "SSH_Interfaces", "ssh interfaces", "ssh/interfaces"} {
		d := goodDoc()
		d["verify"] = map[string]any{"commands": map[string]any{id: "show version"}}
		if _, err := loadDoc(t, d); err == nil {
			t.Errorf("verify check id %q was accepted", id)
		}
	}
}

// ─── cli dialect (T9 residual: protocoldiag's platform→vendor switch) ────────

// TestLoaderEnforcesCLIBindingPairing — a dialect without its operator label
// (or the reverse) is a half-declared binding, and two profiles claiming the
// same dialect with different labels would render one device two ways.
func TestLoaderEnforcesCLIBindingPairing(t *testing.T) {
	t.Run("dialect without display", func(t *testing.T) {
		d := goodDoc()
		d["profiles"].([]any)[0].(map[string]any)["cli"] = map[string]any{"dialect": "acme-cli"}
		if _, err := loadDoc(t, d); err == nil {
			t.Fatal("half-declared cli binding accepted")
		}
	})
	t.Run("display without dialect", func(t *testing.T) {
		d := goodDoc()
		d["profiles"].([]any)[0].(map[string]any)["cli"] = map[string]any{"display": "Acme CLI"}
		if _, err := loadDoc(t, d); err == nil {
			t.Fatal("half-declared cli binding accepted")
		}
	})
	t.Run("non-canonical dialect id", func(t *testing.T) {
		d := goodDoc()
		d["profiles"].([]any)[0].(map[string]any)["cli"] = map[string]any{"dialect": "Acme CLI", "display": "Acme CLI"}
		if _, err := loadDoc(t, d); err == nil {
			t.Fatal("upper-cased/space-carrying cli dialect accepted")
		}
	})
	t.Run("two displays for one dialect", func(t *testing.T) {
		d := goodDoc()
		p0 := d["profiles"].([]any)[0].(map[string]any)
		p0["cli"] = map[string]any{"dialect": "acme-cli", "display": "Acme CLI"}
		p1 := map[string]any{
			"platform": "acmeos2", "display_name": "Acme AcmeOS 2",
			"device_class": []string{"switch"}, "fidelity": FidelityDocClaimed,
			"detection": map[string]any{}, "capture": map[string]any{},
			"advisory": map[string]any{}, "hardening": map[string]any{},
			"cli": map[string]any{"dialect": "acme-cli", "display": "Acme CLI 2"},
		}
		d["profiles"] = []any{p0, p1}
		if _, err := loadDoc(t, d); err == nil {
			t.Fatal("one cli dialect with two displays accepted")
		}
	})
}
