// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"fmt"
	"strings"
)

// Limits bounds the work one Parse may do. The input is attacker-influenced, so
// every dimension that could grow memory or time is capped, and exceeding a cap
// is an ERROR — a truncated tree would silently under-report what the device is
// configured to do.
//
// A zero field takes its default; a field above its hard ceiling is clamped to
// the ceiling, so no caller can configure the parser out of being bounded.
type Limits struct {
	// MaxBytes caps the whole input. Default 8 MiB, ceiling 32 MiB.
	MaxBytes int
	// MaxLineBytes caps one line of a line-oriented grammar (FormIndented,
	// FormSet). FormJSON is bounded by MaxBytes, depth and nodes instead (a
	// valid config_db.json may legitimately be one minified line). Default
	// 64 KiB, ceiling 1 MiB.
	MaxLineBytes int
	// MaxDepth caps nesting (indentation levels, path tokens, JSON depth).
	// Default 64, ceiling 256.
	MaxDepth int
	// MaxNodes caps the total node count. Default 250 000, ceiling 2 000 000.
	MaxNodes int
}

// Default and ceiling values for Limits.
const (
	DefaultMaxBytes     = 8 << 20
	DefaultMaxLineBytes = 64 << 10
	DefaultMaxDepth     = 64
	DefaultMaxNodes     = 250000

	ceilMaxBytes     = 32 << 20
	ceilMaxLineBytes = 1 << 20
	ceilMaxDepth     = 256
	ceilMaxNodes     = 2000000
)

// normalized returns l with defaults applied and ceilings enforced.
func (l Limits) normalized() Limits {
	l.MaxBytes = bound(l.MaxBytes, DefaultMaxBytes, ceilMaxBytes)
	l.MaxLineBytes = bound(l.MaxLineBytes, DefaultMaxLineBytes, ceilMaxLineBytes)
	l.MaxDepth = bound(l.MaxDepth, DefaultMaxDepth, ceilMaxDepth)
	l.MaxNodes = bound(l.MaxNodes, DefaultMaxNodes, ceilMaxNodes)
	return l
}

func bound(v, def, ceil int) int {
	if v <= 0 {
		return def
	}
	if v > ceil {
		return ceil
	}
	return v
}

// Parse recognizes text as the hinted dialect and parses it into a Tree.
//
// It is the only way to obtain a Tree, and it always applies the dialect's
// shape test (see Recognize): a capture the hinted grammar cannot read is
// refused with ErrNotRecognized and the reason, and no Tree is returned — so no
// rule is ever evaluated over a configuration nothing understood. (Set forms
// are shape-tested on the lines before parsing; indented and JSON forms on the
// parsed top level, so a banner body cannot vote on which grammar it is.)
func Parse(hint Dialect, text string, lim Limits) (*Tree, error) {
	lim = lim.normalized()
	if len(text) > lim.MaxBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds the %d-byte limit", ErrTooLarge, len(text), lim.MaxBytes)
	}
	form := FormOf(hint)
	if form == FormUnknown {
		return nil, fmt.Errorf("%w: %q", ErrUnknownDialect, string(hint))
	}
	lines, err := splitLines(text, form, lim)
	if err != nil {
		return nil, err
	}
	b := &builder{lim: lim}
	switch form {
	case FormSet:
		stmts, err := setStatements(lines)
		if err != nil {
			return nil, err
		}
		if err := checkSetShape(hint, stmts); err != nil {
			return nil, err
		}
		if err := parseSet(b, hint, lines, stmts); err != nil {
			return nil, err
		}
	case FormIndented:
		if err := parseIndented(b, hint, lines); err != nil {
			return nil, err
		}
		if err := checkIndentedShape(hint, b.roots); err != nil {
			return nil, err
		}
	case FormJSON:
		if err := checkJSONPrefix(hint, text); err != nil {
			return nil, err
		}
		if err := parseJSON(b, text); err != nil {
			return nil, err
		}
		if err := checkJSONShape(hint, b.roots); err != nil {
			return nil, err
		}
	}
	d := hint
	return &Tree{Dialect: d, Form: FormOf(d), Nodes: b.roots, Count: b.count}, nil
}

// line is one source line: its 1-based number and its text with the line
// terminator and trailing whitespace removed.
type line struct {
	no   int
	text string
}

// splitLines splits on LF, accepting CRLF and a lone trailing CR, and enforces
// the per-line cap for line-oriented forms.
func splitLines(text string, f Form, lim Limits) ([]line, error) {
	parts := strings.Split(text, "\n")
	out := make([]line, 0, len(parts))
	for i, p := range parts {
		if f != FormJSON && len(p) > lim.MaxLineBytes {
			return nil, fmt.Errorf("%w: line %d is %d bytes, limit %d", ErrLineTooLong, i+1, len(p), lim.MaxLineBytes)
		}
		out = append(out, line{no: i + 1, text: strings.TrimRight(p, " \t\r")})
	}
	return out, nil
}

// builder accumulates nodes while enforcing the node cap.
type builder struct {
	lim   Limits
	roots []*Node
	count int
}

// add counts a node against MaxNodes.
func (b *builder) add() error {
	b.count++
	if b.count > b.lim.MaxNodes {
		return fmt.Errorf("%w: more than %d nodes", ErrTooManyNodes, b.lim.MaxNodes)
	}
	return nil
}
