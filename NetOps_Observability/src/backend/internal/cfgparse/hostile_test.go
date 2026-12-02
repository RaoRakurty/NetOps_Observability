// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// hostile_test.go — the configuration is attacker-influenced. Every dimension
// that could grow memory or time is bounded, and exceeding a bound is an error,
// never a truncated tree.

func TestInputTooLarge(t *testing.T) {
	text := "hostname r1\n" + strings.Repeat("ip ssh version 2\n", 200)
	if _, err := Parse(DialectIOS, text, Limits{MaxBytes: 1024}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestHugeLineRefused(t *testing.T) {
	huge := "hostname r1\ndescription " + strings.Repeat("A", DefaultMaxLineBytes+1) + "\n"
	for _, d := range []Dialect{DialectIOS, DialectJunosSet} {
		if _, err := Parse(d, huge, Limits{}); !errors.Is(err, ErrLineTooLong) {
			t.Errorf("%s: err = %v, want ErrLineTooLong", d, err)
		}
	}
	// A minified config_db is legitimately one long line: bounded by bytes, not
	// by the line cap.
	var b strings.Builder
	b.WriteString(`{"DEVICE_METADATA":{"localhost":{"hostname":"x"}},"PORT":{`)
	for i := 0; i < 3000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"Ethernet` + strconv.Itoa(i) + `":{"admin_status":"up","mtu":"9100"}`)
	}
	b.WriteString("}}")
	if b.Len() <= DefaultMaxLineBytes {
		t.Fatalf("fixture too short: %d", b.Len())
	}
	tree, err := Parse(DialectSONiC, b.String(), Limits{})
	if err != nil || tree.Count != 6001 {
		t.Fatalf("minified config_db: %v count=%v", err, tree)
	}
}

func TestDeepNestingRefused(t *testing.T) {
	var ind strings.Builder
	ind.WriteString("hostname r1\n")
	for i := 0; i < 100; i++ {
		ind.WriteString(strings.Repeat(" ", i) + "level" + strconv.Itoa(i) + "\n")
	}
	if _, err := Parse(DialectIOS, ind.String(), Limits{}); !errors.Is(err, ErrTooDeep) {
		t.Errorf("indented: err = %v, want ErrTooDeep", err)
	}

	deepJSON := `{"PORT":` + strings.Repeat(`{"a":`, 100) + `"x"` + strings.Repeat("}", 100) + "}"
	if _, err := Parse(DialectSONiC, deepJSON, Limits{}); !errors.Is(err, ErrTooDeep) {
		t.Errorf("json: err = %v, want ErrTooDeep", err)
	}
	deepArr := `{"PORT":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "}"
	if _, err := Parse(DialectSONiC, deepArr, Limits{}); !errors.Is(err, ErrTooDeep) {
		t.Errorf("json arrays: err = %v, want ErrTooDeep", err)
	}

	longPath := "set system " + strings.Repeat("x ", 100) + "\n"
	if _, err := Parse(DialectJunosSet, longPath, Limits{}); !errors.Is(err, ErrTooDeep) {
		t.Errorf("set path: err = %v, want ErrTooDeep", err)
	}
	gnmi := "set /system" + strings.Repeat("/x", 100) + "\n"
	if _, err := Parse(DialectSRLinux, gnmi, Limits{}); !errors.Is(err, ErrTooDeep) {
		t.Errorf("gNMI path: err = %v, want ErrTooDeep", err)
	}
}

func TestTooManyNodesRefused(t *testing.T) {
	lim := Limits{MaxNodes: 10}
	ios := "hostname r1\n" + strings.Repeat("ip ssh version 2\n", 20)
	if _, err := Parse(DialectIOS, ios, lim); !errors.Is(err, ErrTooManyNodes) {
		t.Errorf("ios: %v", err)
	}
	banner := "hostname r1\nbanner motd ^C\n" + strings.Repeat("x\n", 20) + "^C\n"
	if _, err := Parse(DialectIOS, banner, lim); !errors.Is(err, ErrTooManyNodes) {
		t.Errorf("banner text counts against the cap: %v", err)
	}
	junos := strings.Repeat("set system ntp server 192.0.2.1\n", 20)
	if _, err := Parse(DialectJunosSet, junos, lim); !errors.Is(err, ErrTooManyNodes) {
		t.Errorf("junos: %v", err)
	}
	sonic := `{"PORT":{` + strings.Repeat(`"a":"b",`, 20) + `"z":"y"}}`
	if _, err := Parse(DialectSONiC, sonic, lim); !errors.Is(err, ErrTooManyNodes) {
		t.Errorf("sonic: %v", err)
	}
}

// TestUnterminatedBodiesFailClosed: an unclosed banner / macro / quote would
// turn the rest of the configuration into free text, invisible to every rule —
// so it is refused, not tolerated.
func TestUnterminatedBodiesFailClosed(t *testing.T) {
	cases := []struct {
		d    Dialect
		text string
	}{
		{DialectIOS, "hostname r1\nbanner motd ^C\nhello\nip http server\n"},
		{DialectIOS, "hostname r1\nbanner login #\nip http server\n"},
		{DialectEOS, "hostname r1\nbanner login\nhello\nip http server\n"},
		{DialectIOS, "hostname r1\nmacro name X\nno ip proxy-arp\n"},
		{DialectIOS, "hostname r1\nbanner motd \xff\xfe\nip http server\n"},
		{DialectJunosSet, "set system login message \"never closed\nset system services telnet\n"},
		{DialectSRLinux, "set / system banner login-banner \"open\nset / system ntp admin-state enable\n"},
		{DialectSRLinux, "set / system banner login-banner \"open\nline\n"},
		{DialectSRLinux, "set / system banner login-banner \"open\n" + strings.Repeat("x\n", maxContinuationLines+5) + "\"\n"},
		{DialectSRLinux, "set /system/x[name=a/b\n"},
		{DialectSONiC, `{"PORT": {"a": "b"}} trailing`},
		{DialectSONiC, `{"PORT": {"a": "b"`},
	}
	for i, tc := range cases {
		if _, err := Parse(tc.d, tc.text, Limits{}); !errors.Is(err, ErrMalformed) {
			t.Errorf("case %d (%s): err = %v, want ErrMalformed", i, tc.d, err)
		}
	}
}

func TestSRLinuxMultiLineValueIsOneStatement(t *testing.T) {
	text := "set / system ntp admin-state enable\n" +
		"set / system banner login-banner \"line one\n: set / is only text here?\nline three\"\n" +
		"set / system ntp server 192.0.2.1\n"
	// A continuation line that merely CONTAINS `set /` is banner text; only one
	// that STARTS a statement is refused (see TestUnterminatedBodiesFailClosed).
	if _, err := Parse(DialectSRLinux, text, Limits{}); err != nil {
		t.Fatalf("a continuation line that does not START with set is text: %v", err)
	}
	tree := mustParse(t, DialectSRLinux, text)
	if tree.Count != 3 || tree.Nodes[1].Line != 2 || tree.Nodes[2].Line != 5 {
		t.Fatalf("multi-line value: count=%d lines=%d,%d", tree.Count, tree.Nodes[1].Line, tree.Nodes[2].Line)
	}
	if !strings.Contains(tree.Nodes[1].Path[len(tree.Nodes[1].Path)-1], "line three") {
		t.Fatalf("value = %q", tree.Nodes[1].Path)
	}
}

func TestLimitsClamp(t *testing.T) {
	l := Limits{MaxBytes: 1 << 40, MaxLineBytes: 1 << 40, MaxDepth: 1 << 20, MaxNodes: 1 << 40}.normalized()
	if l.MaxBytes != ceilMaxBytes || l.MaxLineBytes != ceilMaxLineBytes || l.MaxDepth != ceilMaxDepth || l.MaxNodes != ceilMaxNodes {
		t.Fatalf("limits not clamped: %+v", l)
	}
	d := Limits{MaxBytes: -1}.normalized()
	if d.MaxBytes != DefaultMaxBytes || d.MaxDepth != DefaultMaxDepth {
		t.Fatalf("defaults: %+v", d)
	}
}

// TestLargeConfigParsesInLinearTime: a default-limit-sized capture parses well
// inside a generous wall-clock budget (the parser is one pass per line).
func TestLargeConfigParsesInLinearTime(t *testing.T) {
	var b strings.Builder
	b.WriteString("hostname big\n")
	for i := 0; b.Len() < 6<<20; i++ {
		b.WriteString("interface GigabitEthernet0/" + strconv.Itoa(i) + "\n description x\n no ip proxy-arp\n ip address 10.0.0.1 255.255.255.0\n!\n")
	}
	start := time.Now()
	tree, err := Parse(DialectIOS, b.String(), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 20*time.Second {
		t.Fatalf("6 MiB parse took %v", el)
	}
	if tree.Count < 100000 {
		t.Fatalf("count %d", tree.Count)
	}
}
