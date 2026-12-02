// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate

import (
	"errors"
	"testing"

	"netops/backend/internal/cfgparse"
)

// FuzzCompileEvaluate: arbitrary rule documents either refuse with
// ErrInvalidRule or compile into a rule that evaluates — over every form —
// to one of the four verdicts without panicking.
func FuzzCompileEvaluate(f *testing.F) {
	for _, s := range []string{
		`{"id":"a","assert":{"present":{"pattern":"^ip http server"}}}`,
		`{"id":"a","applies_when":{"absent":{"pattern":"x"}},"assert":{"block":{"header":"^line","lacks":"telnet","match":"any","if_none":"pass"}}}`,
		`{"id":"a","assert":{"not":{"path":{"prefix":["system","*"],"value":"v2"}}}}`,
		`{"id":"a","dialects":["sonic-config-db"],"assert":{"any":[{"path":{"prefix":["ACL_TABLE"]}},{"all":[{"present":{"pattern":"."}}]}]}}`,
		`{"id":"a","assert":{"all":[]}}`, `[]`, `{}`, `null`,
	} {
		f.Add([]byte(s))
	}
	trees := []*cfgparse.Tree{
		parse(f, cfgparse.DialectIOS, iosConfig),
		parse(f, cfgparse.DialectJunosSet, junosConfig),
		parse(f, cfgparse.DialectSONiC, sonicConfig),
	}
	e := newEval(f, Options{Budget: 1 << 20})
	valid := map[Verdict]bool{VerdictPass: true, VerdictFail: true, VerdictNotApplicable: true, VerdictNotAssessed: true}
	f.Fuzz(func(t *testing.T, doc []byte) {
		r, err := Compile(doc)
		if err != nil {
			if !errors.Is(err, ErrInvalidRule) {
				t.Fatalf("unclassified compile error: %v", err)
			}
			return
		}
		for _, tree := range trees {
			res := e.Evaluate(r, tree)
			if !valid[res.Verdict] {
				t.Fatalf("invalid verdict %q", res.Verdict)
			}
			if len(res.Evidence) > DefaultMaxEvidence {
				t.Fatalf("evidence over cap: %d", len(res.Evidence))
			}
		}
	})
}
