// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// jsonform.go — the FormJSON reader: SONiC config_db.json.
//
// config_db is TABLE → key → field → value. Every scalar leaf becomes one node
// whose Path is the keys down to it and whose Value is the scalar; a list of
// scalars yields one node per element under the SAME path (so "the ACL is bound
// to Ethernet0" is one path match, wherever Ethernet0 sits in the list), and a
// list of objects indexes its elements "0", "1", ….
//
// It streams tokens (encoding/json Decoder.Token) rather than unmarshalling
// into interface{} so depth and node count are enforced WHILE reading, and so
// each leaf keeps the line it was written on.

// jsonReader carries the decoder and the line index.
type jsonReader struct {
	b          *builder
	dec        *json.Decoder
	lineStarts []int
}

// parseJSON builds the leaf list for a config_db document.
func parseJSON(b *builder, text string) error {
	r := &jsonReader{b: b, dec: json.NewDecoder(strings.NewReader(text)), lineStarts: lineIndex(text)}
	r.dec.UseNumber()
	tok, err := r.dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("%w: config_db must be a JSON object", ErrMalformed)
	}
	if err := r.object(nil, 1); err != nil {
		return err
	}
	if _, err := r.dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: data after the top-level object", ErrMalformed)
	}
	return nil
}

// object reads members up to the closing brace (the opening one is consumed).
func (r *jsonReader) object(path []string, depth int) error {
	if depth > r.b.lim.MaxDepth {
		return fmt.Errorf("%w: JSON nested deeper than %d levels", ErrTooDeep, r.b.lim.MaxDepth)
	}
	for r.dec.More() {
		tok, err := r.dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("%w: object key is not a string", ErrMalformed)
		}
		if err := r.value(appendPath(path, key), depth, notInArray); err != nil {
			return err
		}
	}
	if _, err := r.dec.Token(); err != nil { // the closing }
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}

// array reads elements up to the closing bracket (the opening one is consumed).
func (r *jsonReader) array(path []string, depth int) error {
	if depth > r.b.lim.MaxDepth {
		return fmt.Errorf("%w: JSON nested deeper than %d levels", ErrTooDeep, r.b.lim.MaxDepth)
	}
	for i := 0; r.dec.More(); i++ {
		if err := r.value(path, depth, i); err != nil {
			return err
		}
	}
	if _, err := r.dec.Token(); err != nil { // the closing ]
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}

// notInArray is the arrayIndex of a value that is an object member.
const notInArray = -1

// value reads one value at path. Inside an array (arrayIndex >= 0), a scalar
// stays at the array's path while a container is indexed by its position.
func (r *jsonReader) value(path []string, depth int, arrayIndex int) error {
	tok, err := r.dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if d, ok := tok.(json.Delim); ok {
		if arrayIndex >= 0 {
			path = appendPath(path, strconv.Itoa(arrayIndex))
		}
		switch d {
		case '{':
			return r.object(path, depth+1)
		case '[':
			return r.array(path, depth+1)
		}
		return fmt.Errorf("%w: unexpected %q", ErrMalformed, d.String())
	}
	if len(path) > r.b.lim.MaxDepth {
		return fmt.Errorf("%w: JSON path deeper than %d levels", ErrTooDeep, r.b.lim.MaxDepth)
	}
	if err := r.b.add(); err != nil {
		return err
	}
	val := scalar(tok)
	text := strings.Join(path, " ") + " " + val
	r.b.roots = append(r.b.roots, &Node{Kind: KindStatement, Line: r.lineOf(r.dec.InputOffset()),
		Text: text, Raw: text, Path: path, Value: val})
	return nil
}

// appendPath returns path+elem in a fresh backing array (paths are retained by
// nodes and must never alias each other).
func appendPath(path []string, elem string) []string {
	out := make([]string, len(path)+1)
	copy(out, path)
	out[len(path)] = elem
	return out
}

// scalar renders a JSON scalar token as text.
func scalar(tok json.Token) string {
	switch v := tok.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	case nil:
		return "null"
	}
	return fmt.Sprint(tok)
}

// lineIndex returns the byte offset at which each line starts.
func lineIndex(text string) []int {
	starts := []int{0}
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// lineOf maps the offset just past a token to its 1-based line.
func (r *jsonReader) lineOf(offsetAfter int64) int {
	off := int(offsetAfter) - 1
	if off < 0 {
		off = 0
	}
	// The last line start <= off.
	return sort.Search(len(r.lineStarts), func(i int) bool { return r.lineStarts[i] > off })
}
