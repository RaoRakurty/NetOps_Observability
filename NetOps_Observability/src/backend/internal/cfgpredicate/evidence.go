// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate

import (
	"strings"
	"unicode/utf8"

	"netops/backend/internal/cfgparse"
)

// evidence.go — the ONLY path by which configuration text leaves this package.
//
// A running-config is a secret store. Every evidence line goes through, in
// order:
//
//  1. the injected Redactor, on the line as the device wrote it (its rules are
//     written against the source spelling, so it must see the source);
//  2. the built-in structural masks below, which need no vendor knowledge:
//     key material (PEM markers, hex certificate bodies, long base64 runs) and,
//     for SONiC config_db leaves — a grammar no redactor in the tree knows yet
//     — the value of any secret-looking field and the community-name key;
//  3. truncation to MaxEvidenceText, AFTER redaction (truncating first could
//     cut the keyword a redaction rule anchors on and publish the secret).
//
// Every step errs toward masking: a masked keyword costs an operator a word; a
// missed one publishes a credential.

// Mask is the fixed replacement for masked text (the same token
// internal/configstore uses, so masked evidence reads the same everywhere).
const Mask = "****"

// evidence renders node references as redacted Evidence, deduplicated by line.
func (e *Evaluator) evidence(tree *cfgparse.Tree, nodes []*cfgparse.Node) []Evidence {
	if len(nodes) == 0 {
		return nil
	}
	seen := map[*cfgparse.Node]bool{}
	out := make([]Evidence, 0, len(nodes))
	for _, n := range nodes {
		if seen[n] || len(out) >= e.maxEvidence {
			continue
		}
		seen[n] = true
		out = append(out, Evidence{Line: n.Line, Text: e.redactNode(tree, n)})
	}
	return out
}

// redactNode applies the three-step pipeline to one node.
func (e *Evaluator) redactNode(tree *cfgparse.Tree, n *cfgparse.Node) string {
	src := n.Raw
	if tree.Form == cfgparse.FormJSON {
		src = jsonEvidence(n)
	}
	text := maskKeyMaterial(strings.TrimSpace(e.redact(tree.Dialect, src)))
	return truncate(text, MaxEvidenceText)
}

// jsonEvidence renders a config_db leaf as `A / B / c = value`, masking what a
// SONiC secret looks like. The injected redactor is still applied to the
// rendered line afterwards, but it may know nothing of SONiC — which is exactly
// why these masks exist.
func jsonEvidence(n *cfgparse.Node) string {
	path := append([]string(nil), n.Path...)
	val := n.Value
	for i, seg := range path {
		if secretish(seg) {
			if i == len(path)-1 {
				val = Mask
			} else if i+1 < len(path) {
				// A secret-named table/container: its keys are the secret
				// (SNMP_COMMUNITY's key IS the community string).
				path[i+1] = Mask
				val = Mask
			}
		}
	}
	return strings.Join(path, " / ") + " = " + val
}

// secretish reports a key name that holds or names a credential.
func secretish(s string) bool {
	l := strings.ToLower(s)
	for _, w := range []string{"pass", "secret", "key", "community", "psk", "token", "credential", "auth"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// maskKeyMaterial masks text whose SHAPE is key material, whatever keyword
// introduced it: a PEM marker or body line, a hex certificate body (Cisco
// `crypto pki certificate chain`), or any whitespace-delimited token that is a
// long base64/hex run (an SSH public key body, an inline key).
func maskKeyMaterial(text string) string {
	up := strings.ToUpper(text)
	if strings.Contains(up, "-----BEGIN") || strings.Contains(up, "-----END") || strings.Contains(up, "PRIVATE KEY") {
		return Mask
	}
	if isHexBlob(text) {
		return Mask
	}
	fields := strings.Fields(text)
	changed := false
	for i, f := range fields {
		if f != Mask && isLongEncoded(strings.Trim(f, `"'`)) {
			fields[i] = Mask
			changed = true
		}
	}
	if !changed {
		return text
	}
	return strings.Join(fields, " ")
}

// isHexBlob: only hex digits and spaces, with at least 32 hex digits.
func isHexBlob(s string) bool {
	n := 0
	for _, r := range s {
		switch {
		case r == ' ' || r == '\t':
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
			n++
		default:
			return false
		}
	}
	return n >= 32
}

// isLongEncoded: a run of at least 40 base64-alphabet characters containing
// both letters and digits — the shape of key/cipher material, not of a word or
// an interface name.
func isLongEncoded(s string) bool {
	if len(s) < 40 {
		return false
	}
	letters, digits := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters = true
		case c >= '0' && c <= '9':
			digits = true
		case c == '+' || c == '/' || c == '=' || c == '$' || c == '.':
		default:
			return false
		}
	}
	return letters && digits
}

// truncate cuts s to at most max bytes on a rune boundary, marking the cut.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
