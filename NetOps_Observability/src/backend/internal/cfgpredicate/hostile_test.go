// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/cfgparse"
)

// TestCatastrophicLookingPatternsAreLinear: patterns that make a backtracking
// engine explode run in linear time under RE2, against the longest lines the
// parser admits.
//
// It asserts GROWTH, not a wall-clock ceiling: the same patterns over 4x the
// input must cost roughly 4x, never orders of magnitude more. A fixed seconds
// budget failed on a loaded CI runner under -race ((a|aa)+c took 5.2 s on
// 2026-12-02) while proving nothing about linearity; a ratio is independent of
// runner speed and still catches exponential blow-up.
func TestCatastrophicLookingPatternsAreLinear(t *testing.T) {
	long := strings.Repeat("a", cfgparse.DefaultMaxLineBytes-16)
	build := func(lines int) *cfgparse.Tree {
		var b strings.Builder
		b.WriteString("hostname r\n")
		for i := 0; i < lines; i++ {
			b.WriteString("description " + long + "!\n")
		}
		return parse(t, cfgparse.DialectIOS, b.String())
	}
	small, large := build(4), build(16)
	e := newEval(t, Options{})
	for _, p := range []string{`(a+)+$`, `(a|a)*b`, `(a|aa)+c`, `(x+x+)+y`, `^(a?){30}a{30}$`, `(.*a){20}`} {
		r := compile(t, `{"id":"t","assert":{"absent":{"pattern":"`+p+`"}}}`)
		cost := func(tree *cfgparse.Tree) time.Duration {
			best := time.Duration(1<<63 - 1)
			for i := 0; i < 3; i++ { // best of 3 damps scheduler noise
				start := time.Now()
				res := e.Evaluate(r, tree)
				if el := time.Since(start); el < best {
					best = el
				}
				if res.Verdict == "" {
					t.Fatalf("%s: empty verdict", p)
				}
			}
			return best
		}
		cs, cl := cost(small), cost(large)
		// Linear is ~4x; allow generous noise. Exponential growth over a 4x
		// longer input would be many orders of magnitude, not 16x.
		if cl > 16*cs+50*time.Millisecond {
			t.Errorf("%s: 4x input cost %v vs %v — not linear", p, cl, cs)
		}
	}
}

// TestWorkBudgetExhaustionIsNotAssessed: a rule that would scan a big
// configuration many times stops at the budget and says not_assessed — never a
// verdict computed over half the configuration.
func TestWorkBudgetExhaustionIsNotAssessed(t *testing.T) {
	var b strings.Builder
	b.WriteString("hostname r\n")
	for i := 0; i < 2000; i++ {
		b.WriteString("interface Gi0/" + strconv.Itoa(i) + "\n description x\n no ip proxy-arp\n")
	}
	tree := parse(t, cfgparse.DialectIOS, b.String())
	tight := newEval(t, Options{Budget: 10000})
	r := compile(t, `{"id":"t","assert":{"block":{"header":"^interface","has":"^no ip proxy-arp$"}}}`)
	res := tight.Evaluate(r, tree)
	if res.Verdict != VerdictNotAssessed || !strings.Contains(res.Reason, "budget") || len(res.Evidence) != 0 {
		t.Fatalf("tight budget: %+v", res)
	}
	if res := newEval(t, Options{}).Evaluate(r, tree); res.Verdict != VerdictPass {
		t.Fatalf("default budget: %+v", res)
	}
	// Budget exhaustion inside applies_when is also not_assessed.
	r2 := compile(t, `{"id":"t","applies_when":{"present":{"pattern":"^nope"}},"assert":{"present":{"pattern":"x"}}}`)
	if res := tight.Evaluate(r2, tree); res.Verdict != VerdictNotAssessed {
		t.Fatalf("applies_when exhaustion: %+v", res)
	}
}

// TestHeavyRuleOverDefaultCeilingFinishes: the worst rule the load caps admit
// (wide all of block predicates whose headers match every node) over a large
// tree finishes promptly, by verdict or by budget.
func TestHeavyRuleOverDefaultCeilingFinishes(t *testing.T) {
	var b strings.Builder
	b.WriteString("hostname r\n")
	for i := 0; i < 20000; i++ {
		b.WriteString("interface Gi0/" + strconv.Itoa(i) + "\n description " + strings.Repeat("x", 100) + "\n")
	}
	tree := parse(t, cfgparse.DialectIOS, b.String())
	ops := make([]string, 0, 32)
	for i := 0; i < 32; i++ {
		ops = append(ops, `{"block":{"header":".","has":"zzz`+strconv.Itoa(i)+`"}}`)
	}
	r := compile(t, `{"id":"t","assert":{"any":[`+strings.Join(ops, ",")+`]}}`)
	start := time.Now()
	res := newEval(t, Options{}).Evaluate(r, tree)
	if el := time.Since(start); el > 20*time.Second {
		t.Fatalf("heavy rule took %v (%s)", el, res.Verdict)
	}
}

func TestPanickingRedactorIsNotAssessed(t *testing.T) {
	e, err := NewEvaluator(func(cfgparse.Dialect, string) string { panic("boom") }, Options{})
	if err != nil {
		t.Fatal(err)
	}
	tree := parse(t, cfgparse.DialectIOS, iosConfig)
	res := e.Evaluate(compile(t, `{"id":"t","assert":{"absent":{"pattern":"^ip http server"}}}`), tree)
	if res.Verdict != VerdictNotAssessed || len(res.Evidence) != 0 {
		t.Fatalf("panicking redactor: %+v", res)
	}
}

func TestOptionsClamp(t *testing.T) {
	e := newEval(t, Options{Budget: 1 << 62, MaxEvidence: 1 << 20})
	if e.budget != ceilBudget || e.maxEvidence != ceilMaxEvidence {
		t.Fatalf("not clamped: %d %d", e.budget, e.maxEvidence)
	}
}

func TestEvidenceMaskHelpers(t *testing.T) {
	cases := map[string]string{
		"-----BEGIN RSA PRIVATE KEY-----":                                       Mask,
		"  3082022B 30820194 A0030201 02020101 300D0609":                        Mask,
		"ssh-key ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7FakeFakeFakeFake user": "ssh-key ssh-rsa **** user",
		"interface GigabitEthernet0/0/0/0.100":                                  "interface GigabitEthernet0/0/0/0.100",
		"description uplink-to-the-very-long-named-core-router-in-dc-1":         "description uplink-to-the-very-long-named-core-router-in-dc-1",
	}
	for in, want := range cases {
		if got := maskKeyMaterial(in); got != want {
			t.Errorf("maskKeyMaterial(%q) = %q, want %q", in, got, want)
		}
	}
	if got := truncate(strings.Repeat("é", 200), 11); got != "éééé…" {
		t.Errorf("rune-safe truncate = %q", got)
	}
}
