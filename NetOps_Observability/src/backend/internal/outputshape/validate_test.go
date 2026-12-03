// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

import (
	"strings"
	"testing"
)

func okView() View {
	return View{
		Name: "Port states", Dialect: "arista-eos", Command: "show interfaces",
		Extract: &Extract{
			Pattern: `^(?P<port>\S+) is (?P<state>[a-z ]+), line protocol is (?P<proto>\w+)`,
			Fields:  []Field{{Group: "port", Label: "Port"}, {Group: "state", Label: "Oper state"}},
		},
		Redact: []Redaction{{Pattern: `SN[0-9A-Z]{8}`, Label: "serials"}},
	}
}

func TestValidateAcceptsAWellFormedView(t *testing.T) {
	v, res := NewValidator([]string{"arista-eos"}).Validate(okView())
	if !res.OK || len(res.Problems) != 0 {
		t.Fatalf("a well-formed view was refused: %+v", res.Problems)
	}
	if v.Name != "Port states" || v.Extract == nil || len(v.Redact) != 1 {
		t.Fatalf("validate lost content: %+v", v)
	}
}

func TestValidateNormalizesWhatItStores(t *testing.T) {
	in := okView()
	in.Name = "  Port states  "
	in.Dialect = " Arista-EOS "
	in.Command = "  show   interfaces "
	v, res := NewValidator([]string{"arista-eos"}).Validate(in)
	if !res.OK {
		t.Fatalf("refused: %+v", res.Problems)
	}
	if v.Name != "Port states" || v.Dialect != "arista-eos" || v.Command != "show interfaces" {
		t.Fatalf("not normalized: %q %q %q", v.Name, v.Dialect, v.Command)
	}
}

// Each refusal names the check that refused it, in the pipeline's order.
func TestValidateRefusals(t *testing.T) {
	long := strings.Repeat("a", MaxPatternBytes+1)
	cases := []struct {
		name  string
		edit  func(*View)
		check string
		field string
	}{
		{"no name", func(v *View) { v.Name = "" }, CheckShape, "name"},
		{"long name", func(v *View) { v.Name = strings.Repeat("n", MaxNameBytes+1) }, CheckShape, "name"},
		{"control char in name", func(v *View) { v.Name = "a\x07b" }, CheckShape, "name"},
		{"does nothing", func(v *View) { v.Extract = nil; v.Redact = nil }, CheckShape, "view"},
		{"oversize pattern", func(v *View) { v.Redact[0].Pattern = long }, CheckShape, "redact[0].pattern"},
		{"empty pattern", func(v *View) { v.Extract.Pattern = "" }, CheckShape, "extract.pattern"},
		{"non-ascii pattern", func(v *View) { v.Redact[0].Pattern = "é+" }, CheckShape, "redact[0].pattern"},
		{"newline in pattern", func(v *View) { v.Redact[0].Pattern = "a\nb" }, CheckShape, "redact[0].pattern"},
		{"too many redactions", func(v *View) {
			for i := 0; i <= MaxRedactions; i++ {
				v.Redact = append(v.Redact, Redaction{Pattern: "x+"})
			}
		}, CheckShape, "redact"},
		{"too many fields", func(v *View) {
			for i := 0; i <= MaxFields; i++ {
				v.Extract.Fields = append(v.Extract.Fields, Field{Group: "port"})
			}
		}, CheckShape, "extract.fields"},
		{"bad field name", func(v *View) { v.Extract.Fields[0].Group = "Port" }, CheckShape, "extract.fields[0].group"},
		{"long label", func(v *View) { v.Extract.Fields[0].Label = strings.Repeat("l", MaxLabelBytes+1) }, CheckShape, "extract.fields[0].label"},
		{"bad dialect shape", func(v *View) { v.Dialect = "Arista EOS!" }, CheckShape, "dialect"},
		{"control char in command", func(v *View) { v.Command = "show\x00interfaces" }, CheckShape, "command"},
		{"bad regex", func(v *View) { v.Redact[0].Pattern = "SN[0-9" }, CheckPattern, "redact[0].pattern"},
		{"backreference (not RE2)", func(v *View) { v.Redact[0].Pattern = `(a)\1` }, CheckPattern, "redact[0].pattern"},
		{"lookahead (not RE2)", func(v *View) { v.Redact[0].Pattern = `a(?=b)` }, CheckPattern, "redact[0].pattern"},
		{"empty-matching hide", func(v *View) { v.Redact[0].Pattern = `a*` }, CheckComplexity, "redact[0].pattern"},
		{"anchor-only hide", func(v *View) { v.Redact[0].Pattern = `^` }, CheckComplexity, "redact[0].pattern"},
		{"word-boundary-only hide", func(v *View) { v.Redact[0].Pattern = `\b` }, CheckComplexity, "redact[0].pattern"},
		{"optional alternation", func(v *View) { v.Redact[0].Pattern = `(x|)` }, CheckComplexity, "redact[0].pattern"},
		{"empty-matching extract", func(v *View) { v.Extract.Pattern = `(?P<port>\S*)` }, CheckComplexity, "extract.pattern"},
		{"huge repeat", func(v *View) { v.Redact[0].Pattern = `a{1000}` }, CheckComplexity, "redact[0].pattern"},
		{"repeat over the cap", func(v *View) { v.Redact[0].Pattern = `a{65}` }, CheckComplexity, "redact[0].pattern"},
		{"program too large", func(v *View) { v.Redact[0].Pattern = `([a-z]{1,64}[0-9]{1,64}){1,8}` }, CheckComplexity, "redact[0].pattern"},
		{"no named group", func(v *View) { v.Extract.Pattern = `^(\S+) is up`; v.Extract.Fields = nil }, CheckComplexity, "extract.pattern"},
		{"upper-case group", func(v *View) { v.Extract.Pattern = `^(?P<Port>\S+) is`; v.Extract.Fields = nil }, CheckComplexity, "extract.pattern"},
		{"field not in pattern", func(v *View) { v.Extract.Fields = []Field{{Group: "speed"}} }, CheckComplexity, "extract.fields[0].group"},
		{"field listed twice", func(v *View) {
			v.Extract.Fields = []Field{{Group: "port"}, {Group: "port"}}
		}, CheckComplexity, "extract.fields[1].group"},
		{"config command", func(v *View) { v.Command = "configure terminal" }, CheckScope, "command"},
		{"chained command", func(v *View) { v.Command = "show version; reload" }, CheckScope, "command"},
		{"write pipe", func(v *View) { v.Command = "show run | redirect flash:x" }, CheckScope, "command"},
		{"extract without a command", func(v *View) { v.Command = "" }, CheckScope, "command"},
		{"unknown platform", func(v *View) { v.Dialect = "made-up-os" }, CheckScope, "dialect"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := okView()
			tc.edit(&v)
			_, res := NewValidator([]string{"arista-eos"}).Validate(v)
			if res.OK {
				t.Fatal("accepted, want a refusal")
			}
			for _, p := range res.Problems {
				if p.Check == tc.check && p.Field == tc.field {
					if p.Reason == "" {
						t.Fatal("a refusal with no reason")
					}
					return
				}
			}
			t.Fatalf("want %s/%s, got %+v", tc.check, tc.field, res.Problems)
		})
	}
}

func TestValidateAllowsAHideOnlyViewForEveryCommand(t *testing.T) {
	v := View{Name: "Hide our serials", Redact: []Redaction{{Pattern: `SN[0-9A-Z]{8}`}}}
	if _, res := NewValidator(nil).Validate(v); !res.OK {
		t.Fatalf("a hide-only every-command view was refused: %+v", res.Problems)
	}
}

func TestValidateFieldsDefaultToEveryNamedGroup(t *testing.T) {
	v := okView()
	v.Extract.Fields = nil
	if _, res := NewValidator(nil).Validate(v); !res.OK {
		t.Fatalf("refused: %+v", res.Problems)
	}
}

// A shape refusal stops the pipeline: a pattern that is too long is not then
// compiled and reported a second time under another check.
func TestShapeRefusalStopsThePipeline(t *testing.T) {
	v := okView()
	v.Name = ""
	v.Redact[0].Pattern = "SN[0-9"
	_, res := NewValidator(nil).Validate(v)
	for _, p := range res.Problems {
		if p.Check != CheckShape {
			t.Fatalf("a later check ran after a shape refusal: %+v", res.Problems)
		}
	}
}

func TestNullable(t *testing.T) {
	for p, want := range map[string]bool{
		`a`: false, `a*`: true, `a+`: false, `a?`: true, `(a|b)`: false, `(a|)`: true,
		`a{0,3}`: true, `a{2}`: false, `^a`: false, `^$`: true, `\bfoo\b`: false, `(?i)x`: false,
		`[0-9]+\.[0-9]+`: false, `(?:x*y*)`: true,
	} {
		re, err := compilePattern(p)
		got := err != nil
		if got != want {
			t.Errorf("%q: refused=%v, want refused=%v (%v, %v)", p, got, want, re, err)
		}
	}
}
