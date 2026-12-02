// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// fixtures are the realistic, synthetic per-dialect captures under testdata/.
// Every secret in them is an obviously fake value.
var fixtures = []struct {
	file    string
	dialect Dialect
}{
	{"iosxe_cedge.txt", DialectIOS},
	{"arista_eos.txt", DialectEOS},
	{"viptela_vedge.txt", DialectViptela},
	{"sros_classic.txt", DialectSROS},
	{"junos_display_set.txt", DialectJunosSet},
	{"srlinux_flat.txt", DialectSRLinux},
	{"sonic_config_db.json", DialectSONiC},
}

func readFixture(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- fixed test fixture names
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(b)
}

func mustParse(t testing.TB, d Dialect, text string) *Tree {
	t.Helper()
	tree, err := Parse(d, text, Limits{})
	if err != nil {
		t.Fatalf("Parse(%s): %v", d, err)
	}
	return tree
}

// render is the golden format: one node per line, indented by depth, with its
// source line number, its kind, its normalized text and — for path forms — the
// token boundaries, so a tokenization change is visible in review.
func render(tree *Tree) string {
	var b strings.Builder
	b.WriteString("dialect=" + string(tree.Dialect) + " form=" + tree.Form.String() +
		" nodes=" + strconv.Itoa(tree.Count) + "\n")
	tree.Walk(func(n *Node, depth int) bool {
		b.WriteString(strings.Repeat("  ", depth))
		b.WriteString("L" + strconv.Itoa(n.Line) + " ")
		if n.Kind == KindText {
			b.WriteString("[text] ")
		}
		b.WriteString(n.Text)
		if n.Path != nil {
			b.WriteString("  ⟨" + strings.Join(n.Path, " | ") + "⟩")
		}
		if n.Inactive {
			b.WriteString("  [inactive]")
		}
		b.WriteString("\n")
		return true
	})
	return b.String()
}

// TestGoldenParses pins the full tree for every dialect's realistic capture.
// Regenerate with CFGPARSE_UPDATE_GOLDEN=1 and REVIEW the diff.
func TestGoldenParses(t *testing.T) {
	update := os.Getenv("CFGPARSE_UPDATE_GOLDEN") == "1"
	for _, fx := range fixtures {
		t.Run(fx.file, func(t *testing.T) {
			tree := mustParse(t, fx.dialect, readFixture(t, fx.file))
			got := render(tree)
			golden := filepath.Join("testdata", "golden", fx.file+".golden")
			if update {
				if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden) // #nosec G304 -- fixed golden path
			if err != nil {
				t.Fatalf("read golden (run with CFGPARSE_UPDATE_GOLDEN=1 to create): %v", err)
			}
			if got != string(want) {
				t.Errorf("parse of %s differs from %s:\n--- got ---\n%s", fx.file, golden, got)
			}
		})
	}
}

// TestLineNumbersAreTheSourceLines: every statement node's Raw is exactly the
// source line it claims (trailing whitespace aside) — evidence line numbers
// must point at the real line.
func TestLineNumbersAreTheSourceLines(t *testing.T) {
	for _, fx := range fixtures {
		if FormOf(fx.dialect) == FormJSON {
			continue // JSON leaves carry the line of their value token; checked below
		}
		text := readFixture(t, fx.file)
		src := strings.Split(text, "\n")
		tree := mustParse(t, fx.dialect, text)
		tree.Walk(func(n *Node, _ int) bool {
			if n.Line < 1 || n.Line > len(src) {
				t.Errorf("%s: node %q has line %d outside 1..%d", fx.file, n.Text, n.Line, len(src))
				return true
			}
			if got := strings.TrimRight(src[n.Line-1], " \t\r"); got != n.Raw {
				t.Errorf("%s: node line %d Raw %q != source %q", fx.file, n.Line, n.Raw, got)
			}
			return true
		})
	}
	text := readFixture(t, "sonic_config_db.json")
	src := strings.Split(text, "\n")
	tree := mustParse(t, DialectSONiC, text)
	for _, n := range tree.Nodes {
		if !strings.Contains(src[n.Line-1], n.Value) {
			t.Errorf("JSON leaf %v=%q claims line %d, which reads %q", n.Path, n.Value, n.Line, src[n.Line-1])
		}
	}
}

func findTop(tree *Tree, text string) *Node {
	for _, n := range tree.Nodes {
		if n.Text == text {
			return n
		}
	}
	return nil
}

func childTexts(n *Node) []string {
	var out []string
	for _, c := range n.Children {
		out = append(out, c.Text)
	}
	return out
}

func TestIOSStructure(t *testing.T) {
	tree := mustParse(t, DialectIOS, readFixture(t, "iosxe_cedge.txt"))

	vty := findTop(tree, "line vty 0 4")
	if vty == nil || strings.Join(childTexts(vty), ";") != "access-class 23 in;exec-timeout 10 0;transport input ssh" {
		t.Fatalf("line vty 0 4 children = %v", childTexts(vty))
	}
	// Banner: the header statement is the KIND only, and the body is text.
	motd := findTop(tree, "banner motd")
	if motd == nil || len(motd.Children) != 4 {
		t.Fatalf("banner motd = %+v", motd)
	}
	for _, c := range motd.Children {
		if c.Kind != KindText {
			t.Errorf("banner body line %d parsed as a statement: %q", c.Line, c.Text)
		}
	}
	exec := findTop(tree, "banner exec")
	if exec == nil || len(exec.Children) != 1 || exec.Children[0].Text != "Session recorded" {
		t.Fatalf("one-line banner exec = %+v", exec)
	}
	// Markers, preamble and the post-`end` prompt are not statements.
	tree.Walk(func(n *Node, _ int) bool {
		switch {
		case n.Text == "exit", strings.HasPrefix(n.Text, "exit-"), n.Text == "end",
			strings.HasPrefix(n.Text, "Building configuration"), strings.HasPrefix(n.Text, "Current configuration"),
			n.Text == "cEdge-21#", strings.HasPrefix(n.Text, "!"):
			t.Errorf("line %d %q should not be a node", n.Line, n.Text)
		}
		return true
	})
	// Nested SD-WAN blocks closed by `exit` keep their depth.
	sdwan := findTop(tree, "sdwan")
	if sdwan == nil || len(sdwan.Children) != 3 {
		t.Fatalf("sdwan children = %v", childTexts(sdwan))
	}
	tun := sdwan.Children[0].Children[0]
	if tun.Text != "tunnel-interface" || len(tun.Children) != 9 {
		t.Fatalf("tunnel-interface = %q children %v", tun.Text, childTexts(tun))
	}
	vrf := findTop(tree, "vrf definition 10")
	if vrf == nil || strings.Join(childTexts(vrf), ";") != "rd 1:10;address-family ipv4;address-family ipv6" {
		t.Fatalf("vrf definition 10 children = %v", childTexts(vrf))
	}
}

func TestEOSBannerEOF(t *testing.T) {
	tree := mustParse(t, DialectEOS, readFixture(t, "arista_eos.txt"))
	login := findTop(tree, "banner login")
	if login == nil || len(login.Children) != 2 || login.Children[1].Kind != KindText {
		t.Fatalf("banner login = %+v", login)
	}
	if findTop(tree, "transport input telnet is not a config statement here") != nil {
		t.Fatal("banner text leaked into the statement tree")
	}
	if findTop(tree, "logging host 192.0.2.50") == nil {
		t.Fatal("statement after the EOS banners is missing")
	}
	bgp := findTop(tree, "router bgp 65012")
	af := bgp.Children[len(bgp.Children)-1]
	if af.Text != "address-family ipv4" || len(af.Children) != 1 {
		t.Fatalf("EOS nested address-family = %q %v", af.Text, childTexts(af))
	}
}

func TestViptelaStructure(t *testing.T) {
	tree := mustParse(t, DialectViptela, readFixture(t, "viptela_vedge.txt"))
	vpn0 := findTop(tree, "vpn 0")
	if vpn0 == nil {
		t.Fatal("vpn 0 missing")
	}
	ge := vpn0.Children[0]
	if ge.Text != "interface ge0/0" {
		t.Fatalf("vpn 0 first child = %q", ge.Text)
	}
	var tunnel *Node
	for _, c := range ge.Children {
		if c.Text == "tunnel-interface" {
			tunnel = c
		}
	}
	if tunnel == nil || len(tunnel.Children) != 11 {
		t.Fatalf("tunnel-interface children = %v", childTexts(tunnel))
	}
	// ConfD's `!` closers are comments; `exit` inside ntp is a marker.
	sys := findTop(tree, "system")
	ntp := sys.Children[len(sys.Children)-1]
	if ntp.Text != "ntp" || len(ntp.Children) != 1 || len(ntp.Children[0].Children) != 2 {
		t.Fatalf("system ntp = %q %v", ntp.Text, childTexts(ntp))
	}
}

func TestSROSStructure(t *testing.T) {
	tree := mustParse(t, DialectSROS, readFixture(t, "sros_classic.txt"))
	if len(tree.Nodes) != 1 || tree.Nodes[0].Text != "configure" {
		t.Fatalf("SR OS top level = %v", childTexts(&Node{Children: tree.Nodes}))
	}
	cfg := tree.Nodes[0]
	if strings.Join(childTexts(cfg), ";") != "system;port 1/1/1;router Base" {
		t.Fatalf("configure children = %v", childTexts(cfg))
	}
	sec := cfg.Children[0].Children[3]
	if sec.Text != "security" || !strings.Contains(strings.Join(childTexts(sec), ";"), "telnet-server") {
		t.Fatalf("system security = %q %v", sec.Text, childTexts(sec))
	}
}

func TestJunosSet(t *testing.T) {
	tree := mustParse(t, DialectJunosSet, readFixture(t, "junos_display_set.txt"))
	byText := map[string]*Node{}
	for _, n := range tree.Nodes {
		byText[n.Text] = n
	}
	msg := byText["system login message Authorized access only. Activity is logged."]
	if msg == nil || len(msg.Path) != 4 || msg.Path[3] != "Authorized access only. Activity is logged." {
		t.Fatalf("quoted value not one token: %+v", msg)
	}
	if n := byText["system services telnet"]; n == nil || !n.Inactive {
		t.Fatalf("deactivated telnet must be Inactive: %+v", n)
	}
	if n := byText["interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24"]; n == nil || !n.Inactive {
		t.Fatalf("statement under a deactivated interface must be Inactive: %+v", n)
	}
	if n := byText["system services ssh protocol-version v2"]; n == nil || n.Inactive {
		t.Fatalf("active statement marked inactive: %+v", n)
	}
	for _, n := range tree.Nodes {
		if strings.HasPrefix(n.Text, "deactivate") || strings.HasPrefix(n.Text, "set ") {
			t.Errorf("verb leaked into Text: %q", n.Text)
		}
	}
}

func TestSRLinuxThreeSpellingsNormalize(t *testing.T) {
	tree := mustParse(t, DialectSRLinux, readFixture(t, "srlinux_flat.txt"))
	have := map[string]bool{}
	for _, n := range tree.Nodes {
		have[n.Text] = true
	}
	for _, want := range []string{
		"interface ethernet-1/1 admin-state enable",                            // `set / a b`
		"interface ethernet-1/2 admin-state disable",                           // `set /a b`
		"interface ethernet-1/3 admin-state enable",                            // `set /a[k=v]/b`
		"system json-rpc-server network-instance mgmt http admin-state enable", // `set /a/b/c`
		"interface ethernet-1/1 description to spine1 e1/1",
		"system dns server-list [ 192.0.2.53 198.51.100.53 ]",
	} {
		if !have[want] {
			t.Errorf("missing normalized statement %q", want)
		}
	}
	for txt := range have {
		if strings.Contains(txt, "!!!") {
			t.Errorf("SR Linux comment parsed as a statement: %q", txt)
		}
	}
}

func TestSONiCLeaves(t *testing.T) {
	tree := mustParse(t, DialectSONiC, readFixture(t, "sonic_config_db.json"))
	var ports []string
	got := map[string]string{}
	for _, n := range tree.Nodes {
		key := strings.Join(n.Path, "/")
		if key == "ACL_TABLE/SSH_ONLY/ports" {
			ports = append(ports, n.Value)
		}
		got[key] = n.Value
	}
	if strings.Join(ports, ",") != "Ethernet0,Ethernet4" {
		t.Errorf("list elements must share the list's path: %v", ports)
	}
	if got["SSH_SERVER/POLICIES/login_timeout"] != "120" || got["FEATURE/telemetry/has_timer"] != "false" {
		t.Errorf("number/bool rendering: %q %q", got["SSH_SERVER/POLICIES/login_timeout"], got["FEATURE/telemetry/has_timer"])
	}
	for k := range got {
		if strings.HasPrefix(k, "INTERFACE/") || strings.HasPrefix(k, "NTP_SERVER/") {
			t.Errorf("an empty object must yield no leaf: %s", k)
		}
	}
}

func TestCRLFAndTabs(t *testing.T) {
	text := "hostname r1\r\ninterface Gi1\r\n\tdescription x\r\n\tno ip proxy-arp\r\n!\r\nline vty 0 4\r\n transport input ssh\r\nend\r\n"
	tree := mustParse(t, DialectIOS, text)
	gi := findTop(tree, "interface Gi1")
	if gi == nil || strings.Join(childTexts(gi), ";") != "description x;no ip proxy-arp" {
		t.Fatalf("CRLF/tab parse = %v", childTexts(gi))
	}
	if gi.Children[1].Line != 4 || strings.HasSuffix(gi.Children[1].Raw, "\r") {
		t.Fatalf("line/CR handling: line %d raw %q", gi.Children[1].Line, gi.Children[1].Raw)
	}
}

func TestBannerDelimiters(t *testing.T) {
	cases := map[string]struct {
		text string
		body []string
	}{
		"caret-C multi-line": {"hostname r\nbanner motd ^C\nhello\nworld\n^C\nip ssh version 2\n", []string{"hello", "world"}},
		"hash NX-OS":         {"hostname r\nbanner motd #Welcome to\nthe lab#\nip ssh version 2\n", []string{"Welcome to", "the lab"}},
		"same-line":          {"hostname r\nbanner login %Authorized only%\nip ssh version 2\n", []string{"Authorized only"}},
		"closing-with-tail":  {"hostname r\nbanner exec ;\nbody\n; trailing\nip ssh version 2\n", []string{"body"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tree := mustParse(t, DialectIOS, tc.text)
			var bn *Node
			for _, n := range tree.Nodes {
				if strings.HasPrefix(n.Text, "banner ") {
					bn = n
				}
			}
			if bn == nil || strings.Join(childTexts(bn), "|") != strings.Join(tc.body, "|") {
				t.Fatalf("banner body = %v, want %v", childTexts(bn), tc.body)
			}
			if findTop(tree, "ip ssh version 2") == nil {
				t.Fatal("statement after the banner was swallowed")
			}
		})
	}
}

func TestIOSMacroBodyIsText(t *testing.T) {
	text := "hostname r\nmacro name EDGE\nswitchport mode access\nno ip proxy-arp\n@\ninterface Gi1\n no shutdown\n"
	tree := mustParse(t, DialectIOS, text)
	m := findTop(tree, "macro name EDGE")
	if m == nil || len(m.Children) != 2 || m.Children[0].Kind != KindText {
		t.Fatalf("macro = %+v", m)
	}
	if findTop(tree, "no ip proxy-arp") != nil {
		t.Fatal("macro body read as configuration")
	}
}

// TestRealLabCaptures parses the redacted lab captures other packages keep, when
// they are present (they belong to the removable enterprise dialect pack).
func TestRealLabCaptures(t *testing.T) {
	for _, c := range []struct {
		path string
		d    Dialect
	}{
		{"../../enterprise/dialects/testdata/arista_leaf1_running.txt", DialectEOS},
		{"../../enterprise/dialects/testdata/srlinux_spine1_running.txt", DialectSRLinux},
		{"../configstore/testdata/arista_leaf1_excerpt.txt", DialectEOS},
		{"../configstore/testdata/srlinux_spine1_excerpt.txt", DialectSRLinux},
	} {
		b, err := os.ReadFile(c.path) // #nosec G304 -- fixed in-repo fixture paths
		if errors.Is(err, os.ErrNotExist) {
			t.Logf("skip %s: not present", c.path)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		tree, err := Parse(c.d, string(b), Limits{})
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		if tree.Count < 10 {
			t.Errorf("%s: only %d nodes", c.path, tree.Count)
		}
	}
}

func TestWalkStops(t *testing.T) {
	tree := mustParse(t, DialectIOS, readFixture(t, "iosxe_cedge.txt"))
	seen := 0
	tree.Walk(func(*Node, int) bool { seen++; return seen < 3 })
	if seen != 3 {
		t.Fatalf("walk visited %d after stop", seen)
	}
	var nilTree *Tree
	nilTree.Walk(func(*Node, int) bool { t.Fatal("nil tree walked"); return true })
}

func TestDialectHelpers(t *testing.T) {
	for _, d := range Dialects() {
		if FormOf(d) == FormUnknown {
			t.Errorf("%s has no form", d)
		}
		if got, err := ParseDialect(string(d)); err != nil || got != d {
			t.Errorf("ParseDialect(%s) = %s, %v", d, got, err)
		}
	}
	if _, err := ParseDialect("cisco"); !errors.Is(err, ErrUnknownDialect) {
		t.Errorf("a vendor id is not a dialect: %v", err)
	}
	if FormUnknown.String() != "unknown" {
		t.Error(FormUnknown.String())
	}
}
