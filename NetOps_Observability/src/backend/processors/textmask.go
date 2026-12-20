// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

// textmask.go — a workspace's hiding rules applied OUTSIDE the ingest pipeline
// (owner decision 12 revised, 2026-12-19: no screen, API answer or outbound
// model call shows what the workspace hides). Text that never passed the router
// — a change author taken from the engine's signal, a question and its evidence
// sent to a language model — gets the same pattern rules, with the same
// replacement, through the same Go code the rule preview uses.
//
// Only pattern rules (redact_pattern: shipped detectors, custom expressions,
// exact text) apply: they name WHAT to hide wherever it appears. Field rules
// name a place in an event, and a sentence has no such place.

import (
	"bytes"
	"encoding/json"
	"fmt"
)

type maskPass struct {
	str, num func(string) (string, bool)
}

// Masker applies a set of pattern rules to any text. The zero value and a nil
// *Masker hide nothing. Safe for concurrent use once built.
type Masker struct {
	passes []maskPass
}

// NewMasker builds a Masker from rules: every ENABLED redact_pattern rule, on
// any lane, once per distinct pattern and replacement, in the order the
// pipeline runs them. The caller chooses whose rules these are (§3a): a
// workspace's own, never another's.
func NewMasker(rules []Rule) *Masker {
	chain := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled && r.Type == TypeRedactPattern {
			chain = append(chain, r)
		}
	}
	orderRules(chain)
	seen := map[string]bool{}
	m := &Masker{}
	for _, r := range chain {
		repl := replacementFor(r)
		k := r.PatternKind + "\x00" + r.Pattern + "\x00" + repl
		if seen[k] {
			continue
		}
		seen[k] = true
		vs := variantsFor(r)
		if len(vs) == 0 {
			continue
		}
		str, num := sweepFns(vs, repl)
		m.passes = append(m.passes, maskPass{str: str, num: num})
	}
	return m
}

// Empty reports whether the Masker hides nothing.
func (m *Masker) Empty() bool { return m == nil || len(m.passes) == 0 }

// String returns s with every match hidden, and whether anything was.
func (m *Masker) String(s string) (string, bool) {
	if m.Empty() {
		return s, false
	}
	hit := false
	for _, p := range m.passes {
		if next, ok := p.str(s); ok {
			s, hit = next, true
		}
	}
	return s, hit
}

// Value hides matches in every string (and whole-number) leaf of a decoded
// JSON value, in place where it can, and returns the result.
func (m *Masker) Value(v any) (any, bool) {
	if m.Empty() {
		return v, false
	}
	hit := false
	for _, p := range m.passes {
		next, ok := sweepValue(v, p.str, p.num)
		v = next
		hit = hit || ok
	}
	return v, hit
}

// JSON hides matches in a serialized JSON document and returns it serialized
// again. A document that does not parse is an error, never returned as it came:
// the caller decides how to fail closed.
func (m *Masker) JSON(body []byte) ([]byte, error) {
	if m.Empty() {
		return body, nil
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("mask: body is not JSON: %w", err)
	}
	doc, hit := m.Value(doc)
	if !hit {
		return body, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("mask: re-encode: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
