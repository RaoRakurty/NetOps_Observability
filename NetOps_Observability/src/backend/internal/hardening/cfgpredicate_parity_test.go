// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package hardening

// cfgpredicate_parity_test.go — ADAPTER PROOF for the shared config parser and
// predicate engine (internal/cfgparse + internal/cfgpredicate).
//
// Six of this catalogue's Cisco IOS-XE rules are re-expressed as declarative
// predicates (testdata/cfgpredicate_parity/rules.json) and evaluated over the
// same fixtures as the Go detections. The verdicts must agree:
//
//	Go Detect Tripped        ⇔ predicate fail
//	Go Detect not Tripped    ⇔ predicate pass, or not_applicable where the rule
//	                           carries an applies_when the Go rule folds into a
//	                           clean result ("HTTP server off" is not "HTTP server
//	                           ACL-restricted", but neither is a finding)
//
// Nothing in this package changes; the test only reads its catalogue. It lives
// here rather than beside cfgpredicate because internal/hardening is a
// removable security producer that nothing outside an allowlist may import
// (security_lane_removability_test.go); a producer may import the shared
// library, not the other way round.

import (
	"os"
	"path/filepath"
	"testing"

	"netops/backend/internal/cfgparse"
	"netops/backend/internal/cfgpredicate"
)

const parityDir = "testdata/cfgpredicate_parity"

// parityFixtures are the configurations both engines read. banner_trap.cfg is
// NOT a parity fixture — see TestCfgpredicateReadsBannersAsTextNotConfig.
var parityFixtures = []string{"hardened.cfg", "insecure.cfg", "mixed.cfg", "novty.cfg", "sdwan_cedge.cfg"}

func parityRules(t *testing.T) []*cfgpredicate.Rule {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parityDir, "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := cfgpredicate.CompileSet(b)
	if err != nil {
		t.Fatalf("compile parity rules: %v", err)
	}
	return rules
}

func parityEvaluator(t *testing.T) *cfgpredicate.Evaluator {
	t.Helper()
	// Verdict parity does not depend on evidence text; a pass-through redactor
	// keeps this producer's tests free of the config-backup module.
	e, err := cfgpredicate.NewEvaluator(func(_ cfgparse.Dialect, s string) string { return s }, cfgpredicate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func goBinding(t *testing.T, cat *Catalog, id string) VendorBinding {
	t.Helper()
	for _, r := range cat.Rules() {
		if r.ID == id {
			b, ok := r.Binding(VendorCiscoIOSXE)
			if !ok {
				t.Fatalf("rule %s has no IOS-XE binding", id)
			}
			return b
		}
	}
	t.Fatalf("rule %s is not in the catalogue", id)
	return VendorBinding{}
}

func TestCfgpredicateParityWithGoRules(t *testing.T) {
	rules := parityRules(t)
	if len(rules) < 3 {
		t.Fatalf("only %d parity rules", len(rules))
	}
	cat := DefaultCatalog()
	eval := parityEvaluator(t)
	tripped := map[string]int{}
	clean := map[string]int{}
	for _, fx := range parityFixtures {
		raw, err := os.ReadFile(filepath.Join(parityDir, fx)) // #nosec G304 -- fixed fixture names
		if err != nil {
			t.Fatal(err)
		}
		tree, err := cfgparse.Parse(cfgparse.DialectIOS, string(raw), cfgparse.Limits{})
		if err != nil {
			t.Fatalf("%s: parse: %v", fx, err)
		}
		cfg := NewConfig(VendorCiscoIOSXE, string(raw))
		for _, r := range rules {
			goRes := goBinding(t, cat, r.ID()).Detect(cfg)
			res := eval.Evaluate(r, tree)
			if goRes.Tripped {
				tripped[r.ID()]++
				if res.Verdict != cfgpredicate.VerdictFail {
					t.Errorf("%s / %s: Go rule TRIPPED (%s) but predicate says %s (%s)",
						fx, r.ID(), goRes.Evidence, res.Verdict, res.Reason)
				}
				continue
			}
			clean[r.ID()]++
			if res.Verdict != cfgpredicate.VerdictPass && res.Verdict != cfgpredicate.VerdictNotApplicable {
				t.Errorf("%s / %s: Go rule clean (%s) but predicate says %s (%s)",
					fx, r.ID(), goRes.Evidence, res.Verdict, res.Reason)
			}
		}
	}
	// Parity is only meaningful if every rule is seen both ways.
	for _, r := range rules {
		if tripped[r.ID()] == 0 || clean[r.ID()] == 0 {
			t.Errorf("rule %s: fixtures trip it %d time(s) and clear it %d time(s) — need both",
				r.ID(), tripped[r.ID()], clean[r.ID()])
		}
	}
}

// TestCfgpredicateReadsBannersAsTextNotConfig records the one place the two
// engines deliberately differ. The Go detections read raw lines, so a banner
// body line reading `ip http server` at column 0 trips http-server-nontls; the
// parser knows that line is banner TEXT, so the predicate does not. This is
// not a parity failure to fix in the predicate — it is the false positive the
// grammar-aware reader exists to remove.
func TestCfgpredicateReadsBannersAsTextNotConfig(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(parityDir, "banner_trap.cfg"))
	if err != nil {
		t.Fatal(err)
	}
	tree, err := cfgparse.Parse(cfgparse.DialectIOS, string(raw), cfgparse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var rule *cfgpredicate.Rule
	for _, r := range parityRules(t) {
		if r.ID() == "http-server-nontls" {
			rule = r
		}
	}
	goRes := goBinding(t, DefaultCatalog(), "http-server-nontls").Detect(NewConfig(VendorCiscoIOSXE, string(raw)))
	res := parityEvaluator(t).Evaluate(rule, tree)
	if !goRes.Tripped || res.Verdict != cfgpredicate.VerdictPass {
		t.Fatalf("expected Go rule to trip on banner text and the predicate to pass; Go=%v predicate=%+v",
			goRes.Tripped, res)
	}
}
