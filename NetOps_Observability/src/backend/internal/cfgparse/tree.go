// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"errors"
	"fmt"
)

// Dialect names one configuration grammar this package can read. It is the
// package's OWN vocabulary (a grammar), not a vendor id: several vendors'
// platforms can share a Dialect and one vendor can need several.
type Dialect string

// The supported dialects.
const (
	// DialectUnknown is no dialect: Parse and Recognize refuse it.
	DialectUnknown Dialect = ""
	// DialectIOS is the Cisco IOS / IOS-XE / NX-OS indented grammar, including
	// an IOS-XE SD-WAN (cEdge, controller mode) capture.
	DialectIOS Dialect = "cisco-ios"
	// DialectEOS is the Arista EOS indented grammar.
	DialectEOS Dialect = "arista-eos"
	// DialectViptela is the Cisco SD-WAN vEdge (Viptela OS, ConfD) indented
	// `show running-config` rendering.
	DialectViptela Dialect = "viptela-confd"
	// DialectSROS is the Nokia SR OS classic CLI (`admin display-config`).
	DialectSROS Dialect = "nokia-sros-classic"
	// DialectJunosSet is Junos `show configuration | display set`.
	DialectJunosSet Dialect = "junos-display-set"
	// DialectSRLinux is Nokia SR Linux `info from running flat`.
	DialectSRLinux Dialect = "nokia-srlinux-flat"
	// DialectSONiC is the SONiC config_db.json document.
	DialectSONiC Dialect = "sonic-config-db"
)

// Dialects returns every supported dialect, in a stable order. Fresh slice per
// call.
func Dialects() []Dialect {
	return []Dialect{DialectIOS, DialectEOS, DialectViptela, DialectSROS,
		DialectJunosSet, DialectSRLinux, DialectSONiC}
}

// Form is the structural shape a dialect parses into. It decides which
// predicates are meaningful over a Tree: blocks exist only in FormIndented,
// paths only in FormSet and FormJSON.
type Form uint8

// The forms.
const (
	FormUnknown Form = iota
	FormIndented
	FormSet
	FormJSON
)

// String renders the form for messages.
func (f Form) String() string {
	switch f {
	case FormIndented:
		return "indented"
	case FormSet:
		return "set"
	case FormJSON:
		return "json"
	}
	return "unknown"
}

// FormOf returns the structural form of a dialect (FormUnknown for an
// unsupported one).
func FormOf(d Dialect) Form {
	switch d {
	case DialectIOS, DialectEOS, DialectViptela, DialectSROS:
		return FormIndented
	case DialectJunosSet, DialectSRLinux:
		return FormSet
	case DialectSONiC:
		return FormJSON
	}
	return FormUnknown
}

// ParseDialect validates a dialect name (e.g. one read from a rule document).
func ParseDialect(s string) (Dialect, error) {
	d := Dialect(s)
	if FormOf(d) == FormUnknown {
		return DialectUnknown, fmt.Errorf("%w: %q", ErrUnknownDialect, s)
	}
	return d, nil
}

// Kind classifies a node.
type Kind uint8

const (
	// KindStatement is a configuration statement.
	KindStatement Kind = iota
	// KindText is free text carried inside a configuration that is NOT
	// configuration — a banner body, an IOS macro body. It is kept (with its
	// line number) so a rule can inspect a banner, but statement-level
	// predicates never read it: text an operator typed into a banner must not
	// satisfy or trip a configuration check.
	KindText
)

// Node is one statement (or one line of free text) of a parsed configuration.
//
// A Tree and its Nodes are read-only once Parse returns; callers must not
// modify them (they are shared with every rule evaluated over the tree).
type Node struct {
	// Kind is KindStatement or KindText.
	Kind Kind
	// Line is the 1-based line number in the ORIGINAL input text.
	Line int
	// Text is the normalized statement a pattern is matched against:
	//   FormIndented  the line with surrounding whitespace trimmed;
	//   FormSet       the path tokens joined by one space, with the leading
	//                 `set` keyword removed and quotes resolved (so all three
	//                 SR Linux spellings normalize to the same Text);
	//   FormJSON      the key path and the scalar value joined by one space.
	Text string
	// Raw is the source line with trailing whitespace removed (FormJSON: the
	// leaf rendered as Text, since a minified document is one line). It may
	// carry a secret; it is what a redactor sees, never what a caller
	// displays unredacted.
	Raw string
	// Path is the token path (FormSet: every statement token; FormJSON: the
	// object keys / array indexes down to the leaf). Nil in FormIndented.
	Path []string
	// Value is the scalar of a FormJSON leaf (strings unquoted, numbers and
	// booleans as written, null as "null"). Empty otherwise.
	Value string
	// Inactive marks a Junos statement covered by a `deactivate` — present in
	// the text, not in effect on the device. Predicates skip it.
	Inactive bool
	// Children are the nested statements (FormIndented only).
	Children []*Node
}

// Tree is a parsed configuration.
type Tree struct {
	// Dialect is the grammar the text was recognized and parsed as.
	Dialect Dialect
	// Form is FormOf(Dialect).
	Form Form
	// Nodes are the top-level nodes in source order.
	Nodes []*Node
	// Count is the total number of nodes at every depth.
	Count int
}

// Walk visits every node depth-first in source order, passing its depth (0 for
// a top-level node). Returning false from fn stops the walk.
func (t *Tree) Walk(fn func(n *Node, depth int) bool) {
	if t == nil {
		return
	}
	walkNodes(t.Nodes, 0, fn)
}

func walkNodes(nodes []*Node, depth int, fn func(*Node, int) bool) bool {
	for _, n := range nodes {
		if !fn(n, depth) {
			return false
		}
		if !walkNodes(n.Children, depth+1, fn) {
			return false
		}
	}
	return true
}

// Errors. Every refusal wraps one of these so a caller can branch on the class
// while the message carries the operator-facing reason.
var (
	// ErrUnknownDialect: the hint names no supported dialect.
	ErrUnknownDialect = errors.New("cfgparse: unknown dialect")
	// ErrNotRecognized: the text is not the hinted dialect's grammar.
	ErrNotRecognized = errors.New("cfgparse: configuration not recognized")
	// ErrTooLarge: the input exceeds Limits.MaxBytes.
	ErrTooLarge = errors.New("cfgparse: input too large")
	// ErrLineTooLong: a line exceeds Limits.MaxLineBytes.
	ErrLineTooLong = errors.New("cfgparse: line too long")
	// ErrTooDeep: nesting exceeds Limits.MaxDepth.
	ErrTooDeep = errors.New("cfgparse: nesting too deep")
	// ErrTooManyNodes: the tree would exceed Limits.MaxNodes.
	ErrTooManyNodes = errors.New("cfgparse: too many nodes")
	// ErrMalformed: the text is the right grammar but structurally broken
	// (unterminated banner, invalid JSON, unbalanced quote).
	ErrMalformed = errors.New("cfgparse: malformed configuration")
)
