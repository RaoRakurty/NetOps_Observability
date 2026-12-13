// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// change.go — what a change replaced: one entry per field, old value and new
// (owner decision 2026-12-13). Secrets are never shown, only that they changed.
//
// Call sites pass a VIEW of the object built for the trail, never the stored
// object: a field nobody listed is a field nobody can leak. The name check
// below is the second lock, for a view that gains a secret later.

const (
	maxChanges    = 40
	maxValueRunes = 200
	maxDepth      = 4
	// HiddenValue stands where a secret's value would be.
	HiddenValue = "(hidden)"
)

// Change is one field's old and new value, as text. Old is empty when the field
// was not set before, New when it is not set any more.
type Change struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// secretField matches a field NAMED as a secret, at the end of the name: a
// policy such as min_password_length or password_history is not one.
var secretField = regexp.MustCompile(`(?i)(password|passwd|passphrase|secret|token|private_?key|api_?key|ssh_?key|credential|community|hash)s?$`)

// Secret records that a secret was set or replaced, without its value.
func Secret(field string) Change {
	return Change{Field: field, New: "changed, value " + HiddenValue}
}

// Changes compares two views of one object and returns the fields that differ,
// sorted by name. A nil `before` is an object that was created, a nil `after`
// one that was deleted. Long values are cut and a long list is capped, so a
// record stays bounded whatever the object holds.
func Changes(before, after any) ([]Change, error) {
	old, err := flat(before)
	if err != nil {
		return nil, err
	}
	now, err := flat(after)
	if err != nil {
		return nil, err
	}
	fields := make([]string, 0, len(old)+len(now))
	for k := range old {
		fields = append(fields, k)
	}
	for k := range now {
		if _, seen := old[k]; !seen {
			fields = append(fields, k)
		}
	}
	sort.Strings(fields)
	out := []Change{}
	for _, k := range fields {
		if old[k] == now[k] {
			continue
		}
		if len(out) == maxChanges {
			out = append(out, Change{Field: "more", New: "other fields changed too; not listed"})
			break
		}
		if secretField.MatchString(k) {
			out = append(out, Secret(k))
			continue
		}
		out = append(out, Change{Field: k, Old: cut(old[k]), New: cut(now[k])})
	}
	return out, nil
}

// flat turns a view into "a.b" → text, through its JSON form so the names are
// the ones the API uses. Unset (null, "") fields are left out: a field that was
// empty and stays empty is not a change.
func flat(v any) (map[string]string, error) {
	out := map[string]string{}
	if v == nil {
		return out, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("audit: describe change: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("audit: a change is described by an object: %w", err)
	}
	flatten("", m, 1, out)
	return out, nil
}

func flatten(prefix string, m map[string]any, depth int, out map[string]string) {
	for k, v := range m {
		name := prefix + k
		if sub, ok := v.(map[string]any); ok && depth < maxDepth {
			flatten(name+".", sub, depth+1, out)
			continue
		}
		if s := text(v); s != "" {
			out[name] = s
		}
	}
}

func text(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "on"
		}
		return "off"
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			parts = append(parts, text(e))
		}
		return strings.Join(parts, ", ")
	}
	// An object inside a list, or one nested too deep. Its inner names are not
	// checked against secretField, so its content is not shown.
	return "(not shown)"
}

func cut(s string) string {
	r := []rune(s)
	if len(r) <= maxValueRunes {
		return s
	}
	return string(r[:maxValueRunes]) + "…"
}
