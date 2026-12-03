// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package usergate masks device USERNAMES in log documents for a caller whose
// role may not see who (owner decision 2026-12-03, closing the INVARIANTS §22
// open item "a role with explore:read and no security need cannot read
// usernames").
//
// Device syslog keeps usernames on purpose, for security attribution (owner
// decision D7). Reading them is now a role question: administrators and the
// security/compliance role see them; every other role holding explore:read sees
// the same lines with the person masked. The composition root decides who may
// see; this package only does the masking, and it fails CLOSED — a document it
// cannot parse is an error, never relayed unmasked.
//
// Three rules, applied to every string in a document:
//
//   - a field whose KEY names an account (user, audit_user, username, …) is
//     replaced whole: its value is nothing but the person;
//   - every OTHER occurrence of such an account value in the same document is
//     masked too — a parser's "Session of X" summary or "… by X" title has no
//     vendor shape a pattern could know, but it repeats the extracted account;
//   - every string then passes the injected text masker (ai.RedactUsernames),
//     which knows the vendor line shapes ("Configured from console by X",
//     "Accepted publickey for X", "User 'X' authenticated", user=X, …) and keeps
//     the rest of the line — and every operational identifier — readable.
//
// Pure: no state, safe for concurrent use.
package usergate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Mask replaces an account value.
const Mask = "***"

// accountKeys are the document keys whose value is an account, compared
// lower-cased. The pipeline extracts `.user` and `.audit_user`; the rest are
// the ECS / vendor spellings a parser may add.
func accountKey(k string) bool {
	switch strings.ToLower(k) {
	case "user", "username", "user_name", "audit_user", "src_user", "dst_user", "login_user",
		"user.name", "user_id", "userid", "account", "account_name", "principal", "eap_identity", "identity":
		return true
	}
	return false
}

// minAccountLen keeps a one- or two-letter account from masking every word
// that contains it; such an account is still masked in its own field and by
// the line patterns.
const minAccountLen = 3

// collectAccounts gathers the values of account-keyed fields anywhere in v.
func collectAccounts(v any, out map[string]bool) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if s, ok := val.(string); ok && accountKey(k) {
				if s = strings.TrimSpace(s); len(s) >= minAccountLen && s != Mask {
					out[s] = true
				}
				continue
			}
			collectAccounts(val, out)
		}
	case []any:
		for _, val := range t {
			collectAccounts(val, out)
		}
	}
}

// accountMasker masks every occurrence of the document's own accounts, then
// applies the line patterns. Longest first, so "admin2" is not left as "***2".
func accountMasker(accounts map[string]bool, mask func(string) string) func(string) string {
	if len(accounts) == 0 {
		return mask
	}
	list := make([]string, 0, len(accounts))
	for a := range accounts {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	return func(s string) string {
		for _, a := range list {
			s = strings.ReplaceAll(s, a, Mask)
		}
		return mask(s)
	}
}

// walk masks a decoded JSON value in place and reports whether it changed.
func walk(v any, mask func(string) string) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		changed := false
		for k, val := range t {
			if s, ok := val.(string); ok && accountKey(k) && s != "" {
				if s != Mask {
					t[k] = Mask
					changed = true
				}
				continue
			}
			nv, ch := walk(val, mask)
			if ch {
				t[k] = nv
				changed = true
			}
		}
		return t, changed
	case []any:
		changed := false
		for i, val := range t {
			nv, ch := walk(val, mask)
			if ch {
				t[i] = nv
				changed = true
			}
		}
		return t, changed
	case string:
		m := mask(t)
		return m, m != t
	}
	return v, false
}

func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// MaskSource masks one document (`_source`). An unparseable document is an
// error: the caller must refuse it, not relay it.
func MaskSource(raw json.RawMessage, mask func(string) string) (json.RawMessage, error) {
	if mask == nil {
		return nil, fmt.Errorf("usergate: no text masker")
	}
	v, err := decode(raw)
	if err != nil {
		return nil, fmt.Errorf("usergate: document is not JSON: %w", err)
	}
	accounts := map[string]bool{}
	collectAccounts(v, accounts)
	out, changed := walk(v, accountMasker(accounts, mask))
	if !changed {
		return raw, nil
	}
	b, err := encode(out)
	if err != nil {
		return nil, fmt.Errorf("usergate: encode: %w", err)
	}
	return b, nil
}

// MaskSearchResponse masks every hit's `_source` in an OpenSearch search
// answer. Aggregations are left alone: the log searches aggregate counts by
// severity and routine class, never by account.
func MaskSearchResponse(raw []byte, mask func(string) string) ([]byte, error) {
	if mask == nil {
		return nil, fmt.Errorf("usergate: no text masker")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("usergate: search response is not a JSON object: %w", err)
	}
	outerRaw, ok := top["hits"]
	if !ok {
		return raw, nil
	}
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(outerRaw, &outer); err != nil {
		return nil, fmt.Errorf("usergate: hits is not a JSON object: %w", err)
	}
	listRaw, ok := outer["hits"]
	if !ok {
		return raw, nil
	}
	var hits []map[string]json.RawMessage
	if err := json.Unmarshal(listRaw, &hits); err != nil {
		return nil, fmt.Errorf("usergate: hits.hits is not a list of objects: %w", err)
	}
	changed := false
	for i, hit := range hits {
		src, ok := hit["_source"]
		if !ok {
			continue
		}
		masked, err := MaskSource(src, mask)
		if err != nil {
			return nil, fmt.Errorf("usergate: hit %d: %w", i, err)
		}
		if !bytes.Equal(masked, src) {
			hit["_source"] = masked
			changed = true
		}
	}
	if !changed {
		return raw, nil
	}
	list, err := encode(hits)
	if err != nil {
		return nil, err
	}
	outer["hits"] = list
	inner, err := encode(outer)
	if err != nil {
		return nil, err
	}
	top["hits"] = inner
	return encode(top)
}
