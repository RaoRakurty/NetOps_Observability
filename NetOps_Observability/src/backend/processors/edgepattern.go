// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

// edgepattern.go — one pattern, two engines.
//
// Go's regexp (validation, preview) and the Rust engine inside Vector are both
// RE2-family but do not accept the same spellings, and do not mean the same by
// \b, \w, \d and \s: Rust's are Unicode-aware. That matters twice. A pattern
// only Go accepts makes Vector refuse the whole generated file, and that file
// holds every tenant's rules, so one saved rule would freeze them all. And an
// SSN right after a Chinese character has no Unicode word boundary in front of
// it, so the preview would hide what the pipeline stores.
//
// So the edge never sees the operator's spelling. The pattern is parsed here
// and written back from its syntax tree, in which classes are explicit ranges
// and literals are escaped; the one assertion that still differs, \b, is then
// pinned to its ASCII meaning.

import (
	"errors"
	"fmt"
	"regexp/syntax"
	"strings"
)

// maxPatternCost bounds a pattern's compiled size at the edge (character ranges
// times repetitions). Vector refuses a pattern past its own size limit, and
// refuses the whole file with it.
const maxPatternCost = 20000

func edgePattern(pattern string) (string, error) {
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", err
	}
	cost, err := patternCost(tree)
	if err != nil {
		return "", err
	}
	if cost > maxPatternCost {
		return "", errors.New("it repeats too large a set of characters; shorten the repetition")
	}
	src := tree.String()
	var b strings.Builder
	for i := 0; i < len(src); i++ {
		if src[i] != '\\' || i+1 >= len(src) {
			b.WriteByte(src[i])
			continue
		}
		i++
		if src[i] == 'b' {
			b.WriteString(`(?-u:\b)`)
			continue
		}
		b.WriteByte('\\')
		b.WriteByte(src[i])
	}
	// A single quote would end VRL's raw-regex literal.
	return strings.ReplaceAll(b.String(), "'", `\x27`), nil
}

// patternCost estimates the compiled size: the ranges in each class, multiplied
// through every repetition around it.
func patternCost(re *syntax.Regexp) (int, error) {
	switch re.Op {
	case syntax.OpNoWordBoundary:
		return 0, errors.New(`\B is not supported`)
	case syntax.OpCharClass:
		return 1 + len(re.Rune)/2, nil
	case syntax.OpLiteral:
		return len(re.Rune), nil
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 2, nil
	}
	sum := 1
	for _, sub := range re.Sub {
		c, err := patternCost(sub)
		if err != nil {
			return 0, err
		}
		sum += c
	}
	if re.Op == syntax.OpRepeat {
		n := re.Max
		if n < re.Min {
			n = re.Min
		}
		if n > 1 {
			sum *= n
		}
	}
	if sum > maxPatternCost*100 {
		sum = maxPatternCost * 100 // bounded; the caller refuses it anyway
	}
	return sum, nil
}

// vrlRegex renders a pattern as a VRL raw-regex literal. ok=false means the
// pattern cannot run at the edge; callers then emit nothing for the rule, so
// the other rules in the file still load.
func vrlRegex(pattern string) (expr string, ok bool) {
	p, err := edgePattern(pattern)
	if err != nil {
		return "", false
	}
	return "r'" + escapeEnv(p) + "'", true
}

// Problem says why a saved rule is not running, or "". Validation refuses such
// a rule today; one saved by an earlier release can still be in the store.
func (r Processor) Problem() string {
	spec, ok := lookupAction(r.Type)
	if !ok {
		return fmt.Sprintf("unknown action %q", r.Type)
	}
	if spec.CompileVRL(r) == "" {
		if r.Type == TypeSeal {
			return "sealing keys are not available for this tenant"
		}
		return "the pipeline cannot run this pattern; edit and save it"
	}
	if r.Match != nil {
		if m, ok := lookupMatcher(r.Match.Op); !ok || m.CompileVRL(*r.Match) == "" {
			return "the pipeline cannot run this condition; edit and save it"
		}
	}
	return ""
}
