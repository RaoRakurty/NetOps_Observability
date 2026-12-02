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
func TestCatastrophicLookingPatternsAreLinear(t *testing.T) {
	var b strings.Builder
	b.WriteString("hostname r\n")
	long := strings.Repeat("a", cfgparse.DefaultMaxLineBytes-16)
	for i := 0; i < 50; i++ {
		b.WriteString("description " + long + "!\n")
	}
	tree := parse(t, cfgparse.DialectIOS, b.String())
	e := newEval(t, Options{})
	for _, p := range []string{`(a+)+$`, `(a|a)*b`, `(a|aa)+c`, `(x+x+)+y`, `^(a?){30}a{30}$`, `(.*a){20}`} {
		start := time.Now()
		res := e.Evaluate(compile(t, `{"id":"t","assert":{"absent":{"pattern":"`+p+`"}}}`), tree)
		if el := time.Since(start); el > 5*time.Second {
			t.Errorf("%s took %v", p, el)
		}
		if res.Verdict == "" {
			t.Errorf("%s: empty verdict", p)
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
