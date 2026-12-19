// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

// rawcopies.go — a rule on `message` covers the other places the message sits.
//
// The collector keeps the frame it received beside the parsed message when the
// two differ, and derives a title, a summary and keys from the text. A rule
// that cleaned only `message` would leave the value readable one field down in
// the same record, while the preview of `message` looked right.

// rawCopies lists the fields that hold the message again. Whole-value actions
// reach only the verbatim copy: replacing a title with "***" would lose it for
// nothing, while the copy holds exactly what the rule hides.
func rawCopies(r Rule) []string {
	if r.Field != "message" {
		return nil
	}
	switch r.Type {
	case TypeRedactPattern:
		return []string{"message_original", "structured_data", "title", "summary", "dedup_key", "correlation_key"}
	case TypeRedactField, TypeMask, TypeHash, TypeDropField, TypeSeal:
		return []string{"message_original"}
	}
	return nil
}

// copyRule is the rule as it applies to one copy. A sealed value is bound to the
// field it came from, so the copy of a sealed message is removed, not sealed.
func copyRule(r Rule, field string) Rule {
	c := r
	c.Field = field
	if r.Type == TypeSeal {
		c.Type = TypeDropField
	}
	return c
}

func compileWithCopies(spec ActionSpec, r Rule) string {
	out := spec.CompileVRL(r)
	copies := rawCopies(r)
	if out == "" || len(copies) == 0 {
		return out
	}
	for _, f := range copies {
		c := copyRule(r, f)
		cs, ok := lookupAction(c.Type)
		if !ok {
			return ""
		}
		stmt := cs.CompileVRL(c)
		if stmt == "" {
			return ""
		}
		out += "\n_was = _hit; _hit = true; " + stmt + "; _hit = _hit || _was"
	}
	return out
}

func applyWithCopies(spec ActionSpec, ev map[string]any, r Rule) bool {
	hit := spec.Apply(ev, r)
	for _, f := range rawCopies(r) {
		c := copyRule(r, f)
		if cs, ok := lookupAction(c.Type); ok && cs.Apply(ev, c) {
			hit = true
		}
	}
	return hit
}
