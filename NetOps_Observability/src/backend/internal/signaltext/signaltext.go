// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package signaltext keeps the text of a log line out of what the API returns
// from the correlation engine's stored signals.
//
// # Why it exists (decision 12, owner 2026-12-19)
//
// The engine reads every event before the router applies a tenant's hiding
// rules. Until parser_rev 2026-12-19-no-free-text-attrs it copied the first 256
// characters of an unrecognised error line into attrs.text, 240 of an optics
// line into attrs.message, and a controller's message into attrs.message. Those
// rows sit in corr_signals (30 days) and corr_signals_archive (90 days by
// default) and left through the events feed and the incident detail, carrying
// whatever password, key or address the line held. The owner rule: no screen,
// API response or export shows what a hiding rule hides.
//
// The engine no longer writes the keys. Strip removes them from rows stored
// before that, at every API read of a signal slice. It is the same for every
// tenant and depends on no tenant's rules, so it can reveal nothing about one
// tenant to another. No reader uses either key: the line itself is read from
// log search, where the hiding rules ran.
package signaltext

import (
	"bytes"
	"encoding/json"
)

// FreeTextKeys are the attrs keys that held the text of a log line.
var freeTextKeys = [...]string{"text", "message"}

// FreeTextKeys returns the attrs keys Strip removes.
func FreeTextKeys() []string { return append([]string(nil), freeTextKeys[:]...) }

// Strip removes the free-text keys from one attrs JSON object. It returns the
// input unchanged, and false, when no key is present. A blob that is not a JSON
// object, yet names a key, is replaced by "{}" and reported as changed: a
// malformed blob cannot be cleaned, so it is withheld rather than served.
func Strip(raw string) (string, bool) {
	if raw == "" || !mentionsKey(raw) {
		return raw, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		// Not a JSON object that names a key: it cannot be cleaned, so withhold it.
		return "{}", true
	}
	if obj == nil {
		// JSON null with a key name elsewhere in the text: nothing to keep.
		return "{}", true
	}
	changed := false
	for _, k := range freeTextKeys {
		if _, ok := obj[k]; ok {
			delete(obj, k)
			changed = true
		}
	}
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return "{}", true
	}
	return string(out), true
}

// StripRows applies Strip to the "attrs" of every row, whether it is still the
// stored JSON string or an already-decoded object, and returns how many rows
// changed.
func StripRows(rows []map[string]any) int {
	n := 0
	for _, row := range rows {
		switch a := row["attrs"].(type) {
		case string:
			if out, changed := Strip(a); changed {
				row["attrs"] = out
				n++
			}
		case map[string]any:
			changed := false
			for _, k := range freeTextKeys {
				if _, ok := a[k]; ok {
					delete(a, k)
					changed = true
				}
			}
			if changed {
				n++
			}
		}
	}
	return n
}

// mentionsKey is a cheap pre-check so a row without either key is never
// decoded: it looks for the quoted key name anywhere in the blob. A false
// positive (the word inside a value) only costs a decode.
func mentionsKey(raw string) bool {
	b := []byte(raw)
	for _, k := range freeTextKeys {
		if bytes.Contains(b, []byte(`"`+k+`"`)) {
			return true
		}
	}
	return false
}
