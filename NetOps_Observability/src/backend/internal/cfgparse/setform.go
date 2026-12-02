// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"fmt"
	"strings"

	"netops/backend/internal/srlpath"
)

// setform.go — the FormSet reader: Junos `display set` and SR Linux flat.
//
// Every statement is one line and one PATH. The tree is therefore flat: each
// node carries its token Path and the normalized Text (tokens joined by one
// space, `set` removed), which is what lets one predicate read all three SR
// Linux path spellings and every Junos quoting style alike.

// stmt is one logical set-form statement: the line it starts on, its first
// physical line, and its full text (a quoted value may span lines).
type stmt struct {
	no    int
	first string
	full  string
}

// maxContinuationLines caps how many physical lines one quoted value may span.
// SR Linux writes a login banner or an inline PEM certificate as a quoted
// string over many lines; a few hundred covers both with a wide margin, while a
// stray quote cannot swallow the rest of a configuration.
const maxContinuationLines = 512

// setStatements joins physical lines into logical statements. A double-quoted
// value left open at the end of a line continues on the next one (SR Linux
// banners and certificates). Fail closed on anything that looks like a quote
// running away with the configuration: a continuation that reaches another
// `set` statement, exceeds maxContinuationLines, or never closes is malformed —
// guessing would hide every statement after it from every rule.
func setStatements(lines []line) ([]stmt, error) {
	var out []stmt
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		t := strings.TrimSpace(ln.text)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if isSRLComment(t) || !quoteOpen(t, false) {
			out = append(out, stmt{no: ln.no, first: t, full: t})
			continue
		}
		var full strings.Builder
		full.WriteString(t)
		open, closed := true, false
		j := i + 1
		for ; j < len(lines); j++ {
			if j-i > maxContinuationLines {
				return nil, fmt.Errorf("%w: quoted value opened on line %d spans more than %d lines", ErrMalformed, ln.no, maxContinuationLines)
			}
			next := lines[j].text
			if v, _ := splitVerb(strings.TrimSpace(next)); v == "set" || v == "deactivate" {
				return nil, fmt.Errorf("%w: quoted value opened on line %d runs into the statement on line %d", ErrMalformed, ln.no, lines[j].no)
			}
			full.WriteString("\n")
			full.WriteString(next)
			// Carry the quote state line to line: rescanning the joined text
			// would be quadratic in the continuation length.
			if open = quoteOpen(next, open); !open {
				closed = true
				break
			}
		}
		if !closed {
			return nil, fmt.Errorf("%w: quoted value opened on line %d is never closed", ErrMalformed, ln.no)
		}
		out = append(out, stmt{no: ln.no, first: t, full: full.String()})
		i = j
	}
	return out, nil
}

// isSRLComment reports SR Linux's in-config comment statement `set / !!! …`.
func isSRLComment(t string) bool {
	verb, rest := splitVerb(t)
	return verb == "set" && strings.HasPrefix(rest, "/") && strings.HasPrefix(strings.TrimLeft(rest[1:], " \t"), "!!!")
}

// quoteOpen reports whether s ends inside a double-quoted string, given
// whether it started inside one.
func quoteOpen(s string, in bool) bool {
	for i := 0; i < len(s); i++ {
		switch {
		case in && s[i] == '\\':
			i++
		case s[i] == '"':
			in = !in
		}
	}
	return in
}

// parseSet builds the flat statement list for a set-form dialect.
func parseSet(b *builder, d Dialect, lines []line, stmts []stmt) error {
	var deactivated map[string]bool
	for _, st := range stmts {
		t := st.full
		verb, rest := splitVerb(t)
		var path []string
		var err error
		switch {
		case d == DialectJunosSet && verb == "set":
			path, err = tokenize(rest)
		case d == DialectJunosSet && verb == "deactivate":
			// `deactivate <path>`: everything under <path> is configured but
			// NOT in effect. Recorded, then applied once every statement is in.
			p, terr := tokenize(rest)
			if terr != nil {
				return fmt.Errorf("%w: line %d: %w", ErrMalformed, st.no, terr)
			}
			if len(p) > 0 {
				if deactivated == nil {
					deactivated = map[string]bool{}
				}
				deactivated[pathKey(p)] = true
			}
			continue
		case d == DialectSRLinux && verb == "set" && srlpath.IsStatement(t):
			path, err = srlinuxPath(rest)
		default:
			// Not a configuration statement of this grammar (a prompt, a
			// `{master:0}` banner, a pager line). Recognize has already
			// established that statements dominate the capture.
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: line %d: %w", ErrMalformed, st.no, err)
		}
		if len(path) == 0 {
			continue // `set /` alone, or an SR Linux `!!!` comment statement
		}
		if len(path) > b.lim.MaxDepth {
			return fmt.Errorf("%w: line %d has %d path elements, limit %d", ErrTooDeep, st.no, len(path), b.lim.MaxDepth)
		}
		if err := b.add(); err != nil {
			return err
		}
		b.roots = append(b.roots, &Node{Kind: KindStatement, Line: st.no,
			Text: strings.Join(path, " "), Raw: rawLine(lines, st.no), Path: path})
	}
	if len(deactivated) > 0 {
		for _, n := range b.roots {
			for i := 1; i <= len(n.Path); i++ {
				if deactivated[pathKey(n.Path[:i])] {
					n.Inactive = true
					break
				}
			}
		}
	}
	return nil
}

// pathKey joins path tokens with a separator no token can contain unescaped.
func pathKey(p []string) string { return strings.Join(p, "\x00") }

// splitVerb splits a statement into its first word and the remainder.
func splitVerb(t string) (verb, rest string) {
	i := strings.IndexAny(t, " \t")
	if i < 0 {
		return t, ""
	}
	return t[:i], strings.TrimLeft(t[i:], " \t")
}

// srlinuxPath tokenizes the part of an SR Linux statement after `set`, in any
// of the three spellings:
//
//	/ system aaa authentication …     bare slash, space-separated
//	/system aaa authentication …      slash glued to the first element
//	/system/aaa/authentication/…      gNMI-style, keys as elements or [k=v]
func srlinuxPath(rest string) ([]string, error) {
	if !strings.HasPrefix(rest, "/") {
		return nil, fmt.Errorf("statement path does not start with /")
	}
	after := rest[1:]
	if after == "" {
		return nil, nil
	}
	if after[0] == ' ' || after[0] == '\t' {
		if strings.HasPrefix(strings.TrimLeft(after, " \t"), "!!!") {
			// `set / !!! text` — SR Linux's in-config comment. Free text, so it
			// is never tokenized (an apostrophe or quote in it is not syntax).
			return nil, nil
		}
		return tokenize(after)
	}
	first, tail := splitFirstToken(after)
	elems, err := splitGNMIPath(first)
	if err != nil {
		return nil, err
	}
	more, err := tokenize(tail)
	if err != nil {
		return nil, err
	}
	return append(elems, more...), nil
}

// splitFirstToken splits off the first whitespace-delimited token, treating
// whitespace inside [...] or "..." as part of the token.
func splitFirstToken(s string) (first, tail string) {
	depth, inQuote := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote:
			if c == '\\' {
				i++
			} else if c == '"' {
				inQuote = false
			}
		case c == '"':
			inQuote = true
		case c == '[':
			depth++
		case c == ']':
			if depth > 0 {
				depth--
			}
		case (c == ' ' || c == '\t') && depth == 0:
			return s[:i], strings.TrimLeft(s[i:], " \t")
		}
	}
	return s, ""
}

// splitGNMIPath splits `a/b[k=v]/c` into a, b, v, c. A list key value may
// itself contain slashes (`interface[name=ethernet-1/1]`), so slashes inside
// brackets do not split.
func splitGNMIPath(p string) ([]string, error) {
	var out []string
	depth, inQuote, start := 0, false, 0
	flush := func(end int) error {
		elem := p[start:end]
		if elem == "" {
			return nil
		}
		toks, err := gnmiElem(elem)
		if err != nil {
			return err
		}
		out = append(out, toks...)
		return nil
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case inQuote:
			if c == '\\' {
				i++
			} else if c == '"' {
				inQuote = false
			}
		case c == '"':
			inQuote = true
		case c == '[':
			depth++
		case c == ']':
			if depth == 0 {
				return nil, fmt.Errorf("unbalanced ] in path")
			}
			depth--
		case c == '/' && depth == 0:
			if err := flush(i); err != nil {
				return nil, err
			}
			start = i + 1
		}
	}
	if inQuote || depth != 0 {
		return nil, fmt.Errorf("unterminated quote or bracket in path")
	}
	if err := flush(len(p)); err != nil {
		return nil, err
	}
	return out, nil
}

// gnmiElem renders one gNMI path element `name[k1=v1][k2=v2]` as the tokens
// name, v1, v2 — the same tokens the space-separated spelling carries.
func gnmiElem(elem string) ([]string, error) {
	i := strings.IndexByte(elem, '[')
	if i < 0 {
		return []string{elem}, nil
	}
	out := []string{elem[:i]}
	rest := elem[i:]
	for rest != "" {
		if rest[0] != '[' {
			return nil, fmt.Errorf("unexpected text after list key")
		}
		end := closingBracket(rest)
		if end < 0 {
			return nil, fmt.Errorf("unterminated list key")
		}
		kv := rest[1:end]
		eq := strings.IndexByte(kv, '=')
		if eq < 0 {
			return nil, fmt.Errorf("list key without =")
		}
		v, err := tokenize(kv[eq+1:])
		if err != nil {
			return nil, err
		}
		out = append(out, strings.Join(v, " "))
		rest = rest[end+1:]
	}
	return out, nil
}

// closingBracket returns the index of the ] closing the [ at s[0], honouring
// quotes, or -1.
func closingBracket(s string) int {
	inQuote := false
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote:
			if c == '\\' {
				i++
			} else if c == '"' {
				inQuote = false
			}
		case c == '"':
			inQuote = true
		case c == ']':
			return i
		}
	}
	return -1
}

// tokenize splits on whitespace, joining "double-quoted" runs (with \" and \\
// escapes) into one token with the quotes removed. An unterminated quote is an
// error: guessing where it ends would misplace every token after it.
func tokenize(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inTok, inQuote := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote:
			switch {
			case c == '\\' && i+1 < len(s):
				i++
				cur.WriteByte(s[i])
			case c == '"':
				inQuote = false
			default:
				cur.WriteByte(c)
			}
		case c == '"':
			inQuote, inTok = true, true
		case c == ' ' || c == '\t':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteByte(c)
			inTok = true
		}
	}
	if inQuote {
		return nil, fmt.Errorf("unterminated quoted string")
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out, nil
}

// rawLine returns the source line numbered no (lines are numbered from 1 in
// order, so it is an index).
func rawLine(lines []line, no int) string {
	if no >= 1 && no <= len(lines) {
		return lines[no-1].text
	}
	return ""
}
