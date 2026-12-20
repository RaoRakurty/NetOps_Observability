// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertrecovery

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const goodCatalogue = `{"version":1,"rules":[
 {"rule":"HighCPU","mode":"presence","selector":"device_cpu_percent","match":["device"]},
 {"rule":"IfErrors","mode":"presence","selector":"if_in_errors{kind=\"phy\"}","window":"5m","match":["device","ifname"]},
 {"rule":"BGPSessionDown","mode":"recovery","expr":"device_bgp_peer_state == 6","match":["device","peer"],"note":"the rule stops matching after 7 days down"},
 {"rule":"SiteDark","mode":"manual"}
]}`

func TestLoadGood(t *testing.T) {
	c, err := Load(strings.NewReader(goodCatalogue))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Rules(), ","); got != "BGPSessionDown,HighCPU,IfErrors,SiteDark" {
		t.Fatalf("rules: %s", got)
	}
	if e := c.For("HighCPU"); e.Mode != ModePresence || e.WindowDuration() != DefaultWindow {
		t.Fatalf("default window: %+v", e)
	}
	if e := c.For("IfErrors"); e.WindowDuration() != 5*time.Minute {
		t.Fatalf("window: %v", e.WindowDuration())
	}
	if q := c.For("IfErrors").ProbeQuery(); q != `present_over_time(if_in_errors{kind="phy"}[300s])` {
		t.Fatalf("presence probe: %s", q)
	}
	if q := c.For("BGPSessionDown").ProbeQuery(); q != "device_bgp_peer_state == 6" {
		t.Fatalf("recovery probe: %s", q)
	}
	if q := c.For("SiteDark").ProbeQuery(); q != "" {
		t.Fatalf("manual has no probe: %s", q)
	}
}

// A rule nobody declared resolves only by an operator.
func TestUndeclaredRuleIsManual(t *testing.T) {
	c, err := Load(strings.NewReader(goodCatalogue))
	if err != nil {
		t.Fatal(err)
	}
	for _, cat := range []*Catalogue{c, nil} {
		e := cat.For("NotInTheFile")
		if e.Mode != ModeManual || e.ProbeQuery() != "" || e.Rule != "NotInTheFile" {
			t.Fatalf("undeclared rule must be manual: %+v", e)
		}
	}
	if (*Catalogue)(nil).Rules() != nil {
		t.Fatal("nil catalogue lists nothing")
	}
}

func TestLoadRejects(t *testing.T) {
	wrap := func(entries string) string { return `{"version":1,"rules":[` + entries + `]}` }
	bad := map[string]string{
		"not json":            `{`,
		"unknown top field":   `{"version":1,"rules":[],"extra":1}`,
		"unknown entry field": wrap(`{"rule":"A","mode":"manual","resolve_after":"1h"}`),
		"wrong version":       `{"version":2,"rules":[]}`,
		"missing version":     `{"rules":[]}`,
		"trailing data":       `{"version":1,"rules":[]} {"version":1}`,
		"duplicate rule":      wrap(`{"rule":"A","mode":"manual"},{"rule":"A","mode":"manual"}`),
		"bad rule name":       wrap(`{"rule":"1A","mode":"manual"}`),
		"empty rule":          wrap(`{"rule":"","mode":"manual"}`),
		"unknown mode":        wrap(`{"rule":"A","mode":"timeout"}`),
		"manual with expr":    wrap(`{"rule":"A","mode":"manual","expr":"up"}`),
		"manual with match":   wrap(`{"rule":"A","mode":"manual","match":["device"]}`),
		"presence with expr":  wrap(`{"rule":"A","mode":"presence","selector":"up","expr":"up","match":["device"]}`),
		"presence function":   wrap(`{"rule":"A","mode":"presence","selector":"rate(x[5m])","match":["device"]}`),
		"presence range":      wrap(`{"rule":"A","mode":"presence","selector":"x[5m]","match":["device"]}`),
		"presence binary":     wrap(`{"rule":"A","mode":"presence","selector":"x > 5","match":["device"]}`),
		"presence no match":   wrap(`{"rule":"A","mode":"presence","selector":"x"}`),
		"window too long":     wrap(`{"rule":"A","mode":"presence","selector":"x","window":"11m","match":["device"]}`),
		"window zero":         wrap(`{"rule":"A","mode":"presence","selector":"x","window":"0s","match":["device"]}`),
		"window junk":         wrap(`{"rule":"A","mode":"presence","selector":"x","window":"soon","match":["device"]}`),
		"recovery no expr":    wrap(`{"rule":"A","mode":"recovery","match":["device"]}`),
		"recovery selector":   wrap(`{"rule":"A","mode":"recovery","expr":"x","selector":"x","match":["device"]}`),
		"recovery window":     wrap(`{"rule":"A","mode":"recovery","expr":"x","window":"1m","match":["device"]}`),
		"unbalanced":          wrap(`{"rule":"A","mode":"recovery","expr":"sum(x","match":["device"]}`),
		"crossed brackets":    wrap(`{"rule":"A","mode":"recovery","expr":"sum(x{a=\"b\")}","match":["device"]}`),
		"open quote":          wrap(`{"rule":"A","mode":"recovery","expr":"x{a=\"b}","match":["device"]}`),
		"newline":             wrap(`{"rule":"A","mode":"recovery","expr":"x\n== 1","match":["device"]}`),
		"match name":          wrap(`{"rule":"A","mode":"recovery","expr":"x","match":["de-vice"]}`),
		"match __name__":      wrap(`{"rule":"A","mode":"recovery","expr":"x","match":["__name__"]}`),
		"match twice":         wrap(`{"rule":"A","mode":"recovery","expr":"x","match":["device","device"]}`),
		"match too many":      wrap(`{"rule":"A","mode":"recovery","expr":"x","match":["a","b","c","d","e","f","g","h","i"]}`),
		"long note":           wrap(`{"rule":"A","mode":"manual","note":"` + strings.Repeat("n", 501) + `"}`),
		"long expr":           wrap(`{"rule":"A","mode":"recovery","expr":"` + strings.Repeat("x", MaxExprLen+1) + `","match":["device"]}`),
		"oversize file":       `{"version":1,"rules":[],"pad":"` + strings.Repeat(" ", MaxCatalogueSize) + `"}`,
	}
	for name, doc := range bad {
		t.Run(name, func(t *testing.T) {
			c, err := Load(strings.NewReader(doc))
			if err == nil || c != nil {
				t.Fatalf("accepted: %v", c)
			}
			if !errors.Is(err, ErrCatalogue) {
				t.Fatalf("error does not wrap ErrCatalogue: %v", err)
			}
		})
	}
}

func TestLoadBounds(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"version":1,"rules":[`)
	for i := 0; i <= MaxEntries; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"rule":"R`)
		b.WriteString(strconv.Itoa(i))
		b.WriteString(`","mode":"manual"}`)
	}
	b.WriteString(`]}`)
	if _, err := Load(strings.NewReader(b.String())); err == nil {
		t.Fatal("more than MaxEntries accepted")
	}
	// Exactly the bounds are accepted.
	ok := `{"version":1,"rules":[{"rule":"A","mode":"presence","selector":"x","window":"10m","match":["a","b","c","d","e","f","g","h"]},` +
		`{"rule":"B","mode":"recovery","expr":"` + strings.Repeat("x", MaxExprLen) + `","match":["device"]}]}`
	if _, err := Load(strings.NewReader(ok)); err != nil {
		t.Fatalf("at the bounds: %v", err)
	}
}

// Brackets and quotes inside string literals do not count.
func TestCheckExprQuotes(t *testing.T) {
	for _, s := range []string{
		`x{a="(("} == 1`,
		`x{a='}'}`,
		"x{a=`[`}",
		`x{a="\"("}`,
		`sum by (device) (rate(x[5m])) > 0 unless on (device) y`,
	} {
		if err := checkExpr(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{`)(`, `x{a="b"`, `x{a="b\"}`, " ", "x\x7f"} {
		if err := checkExpr(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestMatches(t *testing.T) {
	alert := map[string]string{"device": "r1", "peer": "10.0.0.5", "severity": "high"}
	if !Matches(map[string]string{"device": "r1", "ifname": "Gi0/1"}, map[string]string{"device": "r1", "ifname": "Gi0/1"}, []string{"device", "ifname"}) {
		t.Fatal("the same interface matches")
	}
	match := []string{"device", "peer"}
	cases := []struct {
		name   string
		series map[string]string
		match  []string
		want   bool
	}{
		{"same subject, extra labels", map[string]string{"__name__": "x", "device": "r1", "peer": "10.0.0.5", "vrf": "a"}, match, true},
		{"other peer", map[string]string{"device": "r1", "peer": "10.0.0.6"}, match, false},
		{"other device", map[string]string{"device": "r2", "peer": "10.0.0.5"}, match, false},
		{"series lacks a label", map[string]string{"device": "r1"}, match, false},
		{"no match labels", map[string]string{"device": "r1", "peer": "10.0.0.5"}, nil, false},
		{"optional label absent on both", map[string]string{"device": "r1", "peer": "10.0.0.5"}, []string{"device", "peer", "vrf"}, true},
		{"optional label set on the series only", map[string]string{"device": "r1", "peer": "10.0.0.5", "vrf": "red"}, []string{"device", "peer", "vrf"}, false},
		{"only absent labels prove nothing", map[string]string{"device": "r1"}, []string{"vrf", "ifname"}, false},
		{"sibling interface does not speak for the alert", map[string]string{"device": "r1", "peer": "10.0.0.5", "ifname": "Gi0/2"}, []string{"device", "ifname"}, false},
	}
	for _, tc := range cases {
		if got := Matches(alert, tc.series, tc.match); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
	all := []map[string]string{{"device": "r2", "peer": "10.0.0.5"}, {"device": "r1", "peer": "10.0.0.5"}}
	if !Observed(alert, all, match) || Observed(alert, all[:1], match) || Observed(alert, nil, match) {
		t.Fatal("Observed must be true only when some series matches")
	}
}

func TestUnclosedQuoteWithBalancedBrackets(t *testing.T) {
	if err := checkExpr(`up == "a`); err == nil {
		t.Fatal("an unclosed string literal must be refused")
	}
}

// The size bound is exact: a valid document of MaxCatalogueSize bytes loads,
// one byte more does not, even when the extra byte is harmless whitespace.
func TestLoadSizeBoundIsExact(t *testing.T) {
	doc := `{"version":1,"rules":[]}`
	at := doc + strings.Repeat(" ", MaxCatalogueSize-len(doc))
	if _, err := Load(strings.NewReader(at)); err != nil {
		t.Fatalf("exactly at the bound: %v", err)
	}
	if _, err := Load(strings.NewReader(at + " ")); err == nil {
		t.Fatal("one byte over the bound accepted")
	}
}

// An entry built in code, not loaded, still probes with the default window.
func TestProbeQueryDefaultWindow(t *testing.T) {
	e := Entry{Rule: "A", Mode: ModePresence, Selector: "x", Match: []string{"device"}}
	if q := e.ProbeQuery(); q != "present_over_time(x[180s])" {
		t.Fatalf("got %s", q)
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	good := dir + "/alert-recovery.json"
	if err := os.WriteFile(good, []byte(goodCatalogue), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadFile(good)
	if err != nil || len(c.Rules()) != 4 {
		t.Fatalf("load: %v %v", c, err)
	}
	if c, err := LoadFile(dir + "/missing.json"); err == nil || c != nil || !errors.Is(err, ErrCatalogue) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file is an error that says so: %v %v", c, err)
	}
}
