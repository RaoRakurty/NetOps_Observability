// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package jsonguard is the one admission gate every vendor-advisory parser in
// internal/advisory runs third-party JSON through before encoding/json sees it
// (CLAUDE.md §3: every input is hostile; §15: advisory text is untrusted
// third-party content). It enforces a byte ceiling and a nesting-depth ceiling
// with a single linear pre-scan, so a hostile document can neither exhaust
// memory nor drive the decoder into deep recursion, and it never panics.
//
// It only gates SHAPE. Field-level bounds (counts, string lengths) belong to
// each parser, because only the parser knows what a sane count is.
package jsonguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

var (
	// ErrTooLarge — the document exceeds the caller's byte ceiling.
	ErrTooLarge = errors.New("jsonguard: document exceeds size limit")
	// ErrTooDeep — the document nests objects/arrays beyond the depth ceiling.
	ErrTooDeep = errors.New("jsonguard: document exceeds nesting limit")
	// ErrMalformed — the document is not well-formed JSON (or is empty).
	ErrMalformed = errors.New("jsonguard: malformed document")
)

// ReadBounded reads at most max bytes from r. A reader that holds more than
// max bytes is refused with ErrTooLarge rather than silently truncated — a
// truncated advisory would parse as a different, smaller advisory.
func ReadBounded(r io.Reader, max int64) ([]byte, error) {
	if max <= 0 {
		return nil, fmt.Errorf("%w: non-positive limit", ErrTooLarge)
	}
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("jsonguard: read: %w", err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, max)
	}
	return data, nil
}

// CheckShape verifies len(data) <= maxBytes and that no object/array nests
// deeper than maxDepth. Brackets inside JSON strings (including escaped quotes)
// are not counted. It does not validate the grammar beyond bracket balance —
// encoding/json does that afterwards.
func CheckShape(data []byte, maxBytes int64, maxDepth int) error {
	if int64(len(data)) > maxBytes {
		return fmt.Errorf("%w: %d bytes > %d", ErrTooLarge, len(data), maxBytes)
	}
	depth := 0
	inString, escaped := false, false
	for _, c := range data {
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return fmt.Errorf("%w: depth > %d", ErrTooDeep, maxDepth)
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return fmt.Errorf("%w: unbalanced brackets", ErrMalformed)
			}
		}
	}
	if inString || depth != 0 {
		return fmt.Errorf("%w: unterminated document", ErrMalformed)
	}
	return nil
}

// Decode gates data through CheckShape and then unmarshals it into v. Unknown
// fields are ignored (forward-compatible with schema additions); a type
// mismatch is an error, never a panic.
func Decode(data []byte, maxBytes int64, maxDepth int, v any) error {
	if err := CheckShape(data, maxBytes, maxDepth); err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}
