// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestCompileRefusesInvalidRules(t *testing.T) {
	many := func(n int, item string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = item
		}
		return strings.Join(parts, ",")
	}
	nest := func(depth int) string {
		return strings.Repeat(`{"not":`, depth) + `{"present":{"pattern":"x"}}` + strings.Repeat("}", depth)
	}
	cases := []struct {
		name, doc, want string
	}{
		{"not JSON", `{`, "unexpected EOF"},
		{"unknown field", `{"id":"r","assert":{"present":{"pattern":"x"}},"severity":"high"}`, "unknown field"},
		{"unknown predicate key", `{"id":"r","assert":{"contains":{"pattern":"x"}}}`, "unknown field"},
		{"trailing data", `{"id":"r","assert":{"present":{"pattern":"x"}}} {}`, "trailing data"},
		{"missing id", `{"assert":{"present":{"pattern":"x"}}}`, "id must match"},
		{"bad id", `{"id":"Bad ID","assert":{"present":{"pattern":"x"}}}`, "id must match"},
		{"missing assert", `{"id":"r"}`, "assert is required"},
		{"two operators", `{"id":"r","assert":{"present":{"pattern":"x"},"absent":{"pattern":"y"}}}`, "exactly one"},
		{"no operator", `{"id":"r","assert":{}}`, "exactly one"},
		{"empty all", `{"id":"r","assert":{"all":[]}}`, "needs 1..32"},
		{"too wide any", `{"id":"r","assert":{"any":[` + many(33, `{"present":{"pattern":"x"}}`) + `]}}`, "needs 1..32"},
		{"empty pattern", `{"id":"r","assert":{"present":{"pattern":""}}}`, "pattern is empty"},
		{"bad regex", `{"id":"r","assert":{"present":{"pattern":"(unclosed"}}}`, "missing closing )"},
		{"backreference", `{"id":"r","assert":{"present":{"pattern":"(a)\\1"}}}`, "invalid escape"},
		{"lookahead", `{"id":"r","assert":{"present":{"pattern":"a(?=b)"}}}`, "invalid or unsupported Perl syntax"},
		{"pattern too long", `{"id":"r","assert":{"present":{"pattern":"` + strings.Repeat("a", MaxPatternBytes+1) + `"}}}`, "limit 1024"},
		{"program too large", `{"id":"r","assert":{"present":{"pattern":"(?:[a-z][0-9]xyz){1000}"}}}`, "instructions"},
		{"too many patterns", `{"id":"r","assert":{"all":[` + many(32, `{"all":[{"present":{"pattern":"a"}},{"present":{"pattern":"b"}},{"present":{"pattern":"c"}}]}`) + `]}}`, "more than 64 patterns"},
		{"too deep", `{"id":"r","assert":` + nest(MaxPredicateDepth) + `}`, "nest deeper"},
		{"block has and lacks", `{"id":"r","assert":{"block":{"header":"^line","has":"a","lacks":"b"}}}`, "exactly one of has or lacks"},
		{"block neither", `{"id":"r","assert":{"block":{"header":"^line"}}}`, "exactly one of has or lacks"},
		{"block bad match", `{"id":"r","assert":{"block":{"header":"^line","has":"a","match":"most"}}}`, "every"},
		{"block bad if_none", `{"id":"r","assert":{"block":{"header":"^line","has":"a","if_none":"not_assessed"}}}`, "if_none"},
		{"unknown dialect", `{"id":"r","dialects":["cisco"],"assert":{"present":{"pattern":"x"}}}`, "unknown dialect"},
		{"empty dialects", `{"id":"r","dialects":[],"assert":{"present":{"pattern":"x"}}}`, "at least one"},
		{"block on set dialect", `{"id":"r","dialects":["junos-display-set"],"assert":{"block":{"header":"x","has":"y"}}}`, "indented"},
		{"path on indented dialect", `{"id":"r","dialects":["cisco-ios"],"assert":{"path":{"prefix":["a"]}}}`, "set/JSON"},
		{"path no prefix", `{"id":"r","assert":{"path":{"prefix":[]}}}`, "needs 1..32"},
		{"path empty segment", `{"id":"r","assert":{"path":{"prefix":["a",""]}}}`, "segment"},
		{"bad applies_when", `{"id":"r","applies_when":{"present":{}},"assert":{"present":{"pattern":"x"}}}`, "applies_when.present.pattern"},
		{"doc too large", `{"id":"r","title":"` + strings.Repeat("x", MaxRuleBytes) + `","assert":{"present":{"pattern":"x"}}}`, "limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Compile([]byte(tc.doc))
			if err == nil {
				t.Fatalf("compiled: %+v", r)
			}
			if !errors.Is(err, ErrInvalidRule) {
				t.Errorf("error does not wrap ErrInvalidRule: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestTooManyPredicates(t *testing.T) {
	// 129 predicates within the arity and depth caps.
	inner := make([]string, 0, 32)
	for i := 0; i < 32; i++ {
		inner = append(inner, `{"not":{"not":{"not":{"present":{"pattern":"x"}}}}}`)
	}
	doc := `{"id":"r","assert":{"all":[` + strings.Join(inner, ",") + `]}}`
	_, err := Compile([]byte(doc))
	if err == nil || !strings.Contains(err.Error(), "more than 128 predicates") {
		t.Fatalf("err = %v", err)
	}
}

func TestCompileSet(t *testing.T) {
	good := `[{"id":"a","assert":{"present":{"pattern":"x"}}},{"id":"b","title":"B","dialects":["cisco-ios"],"assert":{"absent":{"pattern":"y"}}}]`
	rules, err := CompileSet([]byte(good))
	if err != nil || len(rules) != 2 || rules[1].Title() != "B" || rules[1].Dialects()[0] != "cisco-ios" || rules[0].Dialects() != nil {
		t.Fatalf("CompileSet = %v, %v", rules, err)
	}
	for name, doc := range map[string]string{
		"duplicate": `[{"id":"a","assert":{"present":{"pattern":"x"}}},{"id":"a","assert":{"present":{"pattern":"y"}}}]`,
		"object":    `{"id":"a","assert":{"present":{"pattern":"x"}}}`,
		"one bad":   `[{"id":"a","assert":{"present":{"pattern":"x"}}},{"id":"b"}]`,
	} {
		if _, err := CompileSet([]byte(doc)); !errors.Is(err, ErrInvalidRule) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	var big strings.Builder
	big.WriteString("[")
	for i := 0; i <= MaxRulesPerSet; i++ {
		if i > 0 {
			big.WriteString(",")
		}
		big.WriteString(`{"id":"r` + strconv.Itoa(i) + `","assert":{"present":{"pattern":"x"}}}`)
	}
	big.WriteString("]")
	if _, err := CompileSet([]byte(big.String())); err == nil || !strings.Contains(err.Error(), "rules, limit") {
		t.Errorf("rule count cap: %v", err)
	}
}
