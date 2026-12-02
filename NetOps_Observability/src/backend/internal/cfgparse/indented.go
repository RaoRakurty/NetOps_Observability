// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// indented.go — the FormIndented reader (IOS / IOS-XE / NX-OS, EOS, Viptela
// ConfD, SR OS classic).
//
// Nesting is indentation: a line belongs to the nearest preceding line that is
// indented LESS than it. That one rule reads every one of these renderings,
// including the irregular indents real captures carry, without a per-dialect
// block vocabulary. What differs per dialect is only what is NOT a statement:
// comment markers, block terminators, and the free-text bodies (banners,
// macros) that must never be parsed as configuration.

// frame is one open block on the indentation stack.
type frame struct {
	indent int
	node   *Node
}

// parseIndented builds the tree for an indented dialect.
func parseIndented(b *builder, d Dialect, lines []line) error {
	var stack []frame
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		trimmed := strings.TrimSpace(ln.text)
		if trimmed == "" || isIndentedComment(d, trimmed) {
			continue
		}
		indent := indentOf(ln.text)
		if isBlockMarker(d, trimmed) {
			continue
		}
		if indent == 0 && trimmed == "end" && (d == DialectIOS || d == DialectEOS) {
			// A top-level `end` closes the configuration; anything after it in a
			// capture is the session (a prompt, a pager line), not config.
			break
		}
		if d == DialectIOS && indent == 0 && isIOSPreamble(trimmed) {
			continue
		}

		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		if len(stack)+1 > b.lim.MaxDepth {
			return fmt.Errorf("%w: line %d is nested deeper than %d levels", ErrTooDeep, ln.no, b.lim.MaxDepth)
		}
		if err := b.add(); err != nil {
			return err
		}
		n := &Node{Kind: KindStatement, Line: ln.no, Text: trimmed, Raw: ln.text}
		if len(stack) == 0 {
			b.roots = append(b.roots, n)
		} else {
			parent := stack[len(stack)-1].node
			parent.Children = append(parent.Children, n)
		}
		stack = append(stack, frame{indent: indent, node: n})

		// Free-text bodies: consume them here so not one of their lines is ever
		// read as a statement.
		next, err := consumeTextBody(b, d, n, lines, i, len(stack))
		if err != nil {
			return err
		}
		i = next
	}
	return nil
}

// consumeTextBody reads the free-text body that n opens, if it opens one, and
// returns the index of the last line consumed (i when n opens no body). depth is
// n's depth counted from 1, used to bound the text nodes it adds.
func consumeTextBody(b *builder, d Dialect, n *Node, lines []line, i, depth int) (int, error) {
	if d == DialectIOS || d == DialectEOS {
		kind, delim, rest, ok := bannerOpen(n.Text)
		if kind != "" && !ok {
			return i, fmt.Errorf("%w: banner on line %d has an unreadable delimiter", ErrMalformed, n.Line)
		}
		if ok {
			// The statement is the banner's KIND only. A one-line banner's body
			// rides on the header line, and a pattern must not be able to match
			// free text through the header statement (Raw keeps the source).
			n.Text = "banner " + kind
			return consumeBanner(b, n, lines, i, depth, delim, rest)
		}
		if d == DialectIOS && strings.HasPrefix(n.Text, "macro name ") {
			return consumeUntil(b, n, lines, i, depth, "@")
		}
	}
	return i, nil
}

// bannerTypes are the IOS / EOS / NX-OS banner kinds whose body is free text.
func isBannerType(s string) bool {
	switch s {
	case "motd", "login", "exec", "incoming", "slip-ppp", "prompt-timeout", "config-save", "lcd":
		return true
	}
	return false
}

// bannerOpen recognizes a banner header and returns its kind, its delimiter and whatever
// follows the opening delimiter on the header line. An empty delimiter means the
// EOS form: the body runs to a line reading `EOF`.
//
// IOS prints the ETX delimiter an operator typed as the two characters "^C" in
// `show running-config`, so "^C" is one delimiter; any other delimiter is the
// first character after the banner kind (NX-OS `#`, IOS-XR `;`, …).
func bannerOpen(text string) (kind, delim, rest string, ok bool) {
	f := strings.Fields(text)
	if len(f) < 2 || f[0] != "banner" || !isBannerType(f[1]) {
		return "", "", "", false
	}
	kind = f[1]
	after := strings.TrimLeft(strings.TrimPrefix(strings.TrimLeft(text[len("banner"):], " \t"), kind), " \t")
	if after == "" {
		return kind, "", "", true
	}
	if strings.HasPrefix(after, "^C") {
		return kind, "^C", after[2:], true
	}
	r, size := utf8.DecodeRuneInString(after)
	if r == utf8.RuneError && size <= 1 {
		// Not valid UTF-8: no delimiter can be named, so the body cannot be
		// bounded. The caller refuses the configuration rather than guess.
		return kind, "", "", false
	}
	return kind, after[:size], after[size:], true
}

// consumeBanner reads a banner body into KindText children of n.
func consumeBanner(b *builder, n *Node, lines []line, i, depth int, delim, rest string) (int, error) {
	if delim == "" {
		return consumeUntil(b, n, lines, i, depth, "EOF")
	}
	// Closed on the header line itself: `banner motd ^C text ^C`.
	if idx := strings.Index(rest, delim); idx >= 0 {
		if body := strings.TrimSpace(rest[:idx]); body != "" {
			return i, addText(b, n, lines[i], body, depth)
		}
		return i, nil
	}
	if body := strings.TrimSpace(rest); body != "" {
		if err := addText(b, n, lines[i], body, depth); err != nil {
			return i, err
		}
	}
	for j := i + 1; j < len(lines); j++ {
		if idx := strings.Index(lines[j].text, delim); idx >= 0 {
			if body := strings.TrimSpace(lines[j].text[:idx]); body != "" {
				if err := addText(b, n, lines[j], body, depth); err != nil {
					return j, err
				}
			}
			return j, nil
		}
		if body := strings.TrimSpace(lines[j].text); body != "" {
			if err := addText(b, n, lines[j], body, depth); err != nil {
				return j, err
			}
		}
	}
	// An unterminated banner would turn the REST of the configuration into
	// banner text — every statement after it invisible to every rule, which is
	// exactly how "insecure line absent" becomes a false PASS. Refuse.
	return i, fmt.Errorf("%w: banner opened on line %d is never closed", ErrMalformed, n.Line)
}

// consumeUntil reads lines into KindText children of n up to a line whose
// trimmed text equals end.
func consumeUntil(b *builder, n *Node, lines []line, i, depth int, end string) (int, error) {
	for j := i + 1; j < len(lines); j++ {
		t := strings.TrimSpace(lines[j].text)
		if t == end {
			return j, nil
		}
		if t == "" {
			continue
		}
		if err := addText(b, n, lines[j], t, depth); err != nil {
			return j, err
		}
	}
	return i, fmt.Errorf("%w: text block opened on line %d is never closed by %q", ErrMalformed, n.Line, end)
}

func addText(b *builder, parent *Node, ln line, text string, depth int) error {
	if depth+1 > b.lim.MaxDepth {
		return fmt.Errorf("%w: line %d is nested deeper than %d levels", ErrTooDeep, ln.no, b.lim.MaxDepth)
	}
	if err := b.add(); err != nil {
		return err
	}
	parent.Children = append(parent.Children, &Node{Kind: KindText, Line: ln.no, Text: text, Raw: ln.text})
	return nil
}

// indentOf returns the column of the first non-blank character (tabs advance to
// the next multiple of 8).
func indentOf(s string) int {
	col := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ':
			col++
		case '\t':
			col = (col/8 + 1) * 8
		default:
			return col
		}
	}
	return col
}

// isIndentedComment reports a comment line in the dialect's convention.
func isIndentedComment(d Dialect, trimmed string) bool {
	if d == DialectSROS {
		return strings.HasPrefix(trimmed, "#")
	}
	return strings.HasPrefix(trimmed, "!")
}

// isBlockMarker reports a line that only closes a block: `exit`,
// `exit-address-family` and the other `exit-<mode>` markers, SR OS `exit all`,
// the IOS PKI `quit`, and SR OS `echo "…"` section banners (display only).
// Indentation already carries the structure they describe.
func isBlockMarker(d Dialect, trimmed string) bool {
	if trimmed == "exit" {
		return true
	}
	if strings.HasPrefix(trimmed, "exit-") && !strings.ContainsAny(trimmed, " \t") {
		return true
	}
	switch d {
	case DialectSROS:
		return trimmed == "exit all" || strings.HasPrefix(trimmed, "echo \"")
	case DialectIOS:
		return trimmed == "quit"
	}
	return false
}

// isIOSPreamble reports the capture preamble IOS prints before the
// configuration proper.
func isIOSPreamble(trimmed string) bool {
	return strings.HasPrefix(trimmed, "Building configuration") ||
		strings.HasPrefix(trimmed, "Current configuration :") ||
		strings.HasPrefix(trimmed, "Current configuration:")
}
