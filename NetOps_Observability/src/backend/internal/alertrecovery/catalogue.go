// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertrecovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Mode is how a rule's recovery is validated.
type Mode string

const (
	// ModePresence: the subject is still reported (the selector returns its
	// series within Window) and the rule no longer matches it. Correct only
	// for a plain "metric OP threshold" rule: a rule with a time window, a
	// join or an "unless" can stop matching while the fault persists, and
	// must use ModeRecovery.
	ModePresence Mode = "presence"
	// ModeRecovery: Expr returns the series that PROVE recovery
	// (e.g. device_bgp_peer_state == 6).
	ModeRecovery Mode = "recovery"
	// ModeManual: nothing can validate recovery; only an operator resolves.
	ModeManual Mode = "manual"
)

// Bounds on the catalogue file and its entries.
const (
	CatalogueVersion = 1
	MaxCatalogueSize = 1 << 20
	MaxEntries       = 2000
	MaxExprLen       = 2000
	MaxMatchLabels   = 8
	DefaultWindow    = 3 * time.Minute
	MaxWindow        = 10 * time.Minute
)

// Entry is one rule's recovery declaration.
type Entry struct {
	Rule string `json:"rule"`
	Mode Mode   `json:"mode"`
	// Selector (presence) is a plain series selector: metric{label="v",...}.
	Selector string `json:"selector,omitempty"`
	// Window (presence) bounds how recent a sample must be; Go duration,
	// default DefaultWindow, at most MaxWindow.
	Window string `json:"window,omitempty"`
	// Expr (recovery) returns the series that prove recovery.
	Expr string `json:"expr,omitempty"`
	// Match names the labels that join a probe series to an alert. Every one
	// must be set on the alert and equal on the series.
	Match []string `json:"match,omitempty"`
	// Note says why this mode was chosen; shown in review, never evaluated.
	Note string `json:"note,omitempty"`

	window time.Duration
}

// WindowDuration is the validated presence window.
func (e Entry) WindowDuration() time.Duration { return e.window }

// Catalogue is the validated set of entries, keyed by rule name.
type Catalogue struct {
	entries map[string]Entry
}

type catalogueFile struct {
	Version int     `json:"version"`
	Rules   []Entry `json:"rules"`
}

var (
	ruleNameRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_:.-]{0,199}$`)
	labelNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)
	// A plain selector: a metric name, optionally followed by one {...}
	// matcher block with no nesting, no range and no function call.
	selectorRE = regexp.MustCompile(`^[A-Za-z_:][A-Za-z0-9_:]*(\{[^{}()\[\]]*\})?$`)
)

// ErrCatalogue wraps every validation failure.
var ErrCatalogue = errors.New("alert recovery catalogue invalid")

// Load reads and validates a catalogue. Unknown fields, a wrong version,
// duplicate rules or an invalid entry reject the whole file: a half-read
// catalogue could turn a manual rule into one that resolves on its own.
func Load(r io.Reader) (*Catalogue, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxCatalogueSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %w", ErrCatalogue, err)
	}
	if len(raw) > MaxCatalogueSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrCatalogue, MaxCatalogueSize)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f catalogueFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCatalogue, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data after the catalogue", ErrCatalogue)
	}
	if f.Version != CatalogueVersion {
		return nil, fmt.Errorf("%w: version %d, want %d", ErrCatalogue, f.Version, CatalogueVersion)
	}
	if len(f.Rules) > MaxEntries {
		return nil, fmt.Errorf("%w: %d entries, at most %d", ErrCatalogue, len(f.Rules), MaxEntries)
	}
	c := &Catalogue{entries: make(map[string]Entry, len(f.Rules))}
	for i, e := range f.Rules {
		v, err := validate(e)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %d (%q): %w", ErrCatalogue, i, e.Rule, err)
		}
		if _, dup := c.entries[v.Rule]; dup {
			return nil, fmt.Errorf("%w: rule %q declared twice", ErrCatalogue, v.Rule)
		}
		c.entries[v.Rule] = v
	}
	return c, nil
}

// LoadFile loads the catalogue at path. A missing or unreadable file is an
// error: the caller leaves every rule manual (fail closed).
func LoadFile(path string) (c *Catalogue, err error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured config path
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCatalogue, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			c, err = nil, fmt.Errorf("%w: close: %w", ErrCatalogue, cerr)
		}
	}()
	return Load(f)
}

func validate(e Entry) (Entry, error) {
	if !ruleNameRE.MatchString(e.Rule) {
		return e, errors.New("rule name missing or malformed")
	}
	if len(e.Note) > 500 {
		return e, errors.New("note longer than 500 characters")
	}
	switch e.Mode {
	case ModeManual:
		if e.Selector != "" || e.Expr != "" || e.Window != "" || len(e.Match) > 0 {
			return e, errors.New("a manual entry carries no selector, expr, window or match")
		}
		return e, nil
	case ModePresence:
		if e.Expr != "" {
			return e, errors.New("a presence entry uses selector, not expr")
		}
		if !selectorRE.MatchString(e.Selector) || len(e.Selector) > MaxExprLen {
			return e, errors.New("selector must be a plain series selector: metric{label=\"v\"}")
		}
		e.window = DefaultWindow
		if e.Window != "" {
			w, err := time.ParseDuration(e.Window)
			if err != nil || w <= 0 || w > MaxWindow {
				return e, fmt.Errorf("window must be a duration in (0, %s]", MaxWindow)
			}
			e.window = w
		}
	case ModeRecovery:
		if e.Selector != "" || e.Window != "" {
			return e, errors.New("a recovery entry uses expr only")
		}
		if err := checkExpr(e.Expr); err != nil {
			return e, err
		}
	default:
		return e, fmt.Errorf("mode %q is not presence, recovery or manual", e.Mode)
	}
	if len(e.Match) == 0 || len(e.Match) > MaxMatchLabels {
		return e, fmt.Errorf("match must name 1 to %d labels", MaxMatchLabels)
	}
	seen := map[string]bool{}
	for _, l := range e.Match {
		if !labelNameRE.MatchString(l) || l == "__name__" {
			return e, fmt.Errorf("match label %q is not a label name", l)
		}
		if seen[l] {
			return e, fmt.Errorf("match label %q listed twice", l)
		}
		seen[l] = true
	}
	return e, nil
}

// checkExpr is the structural check this package can make without a PromQL
// parser (none in the stdlib): bounded, one line, printable, brackets
// balanced outside string literals. Whether the expression is valid PromQL
// is proven by the catalogue coverage test, which evaluates every entry.
func checkExpr(s string) error {
	if strings.TrimSpace(s) == "" || len(s) > MaxExprLen {
		return fmt.Errorf("expr must be 1 to %d characters", MaxExprLen)
	}
	var stack []rune
	var quote rune
	escaped := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return errors.New("expr contains a control character")
		}
		if quote != 0 {
			switch {
			case escaped:
				escaped = false
			case r == '\\':
				escaped = true
			case r == quote:
				quote = 0
			}
			continue
		}
		switch r {
		case '"', '\'', '`':
			quote = r
		case '(', '{', '[':
			stack = append(stack, r)
		case ')', '}', ']':
			open := map[rune]rune{')': '(', '}': '{', ']': '['}[r]
			if len(stack) == 0 || stack[len(stack)-1] != open {
				return errors.New("expr brackets do not balance")
			}
			stack = stack[:len(stack)-1]
		}
	}
	if quote != 0 || len(stack) != 0 {
		return errors.New("expr brackets or quotes do not balance")
	}
	return nil
}

// For returns the rule's entry. A rule with no entry, or a nil catalogue,
// is manual: nothing resolves it automatically (fail closed).
func (c *Catalogue) For(rule string) Entry {
	if c != nil {
		if e, ok := c.entries[rule]; ok {
			return e
		}
	}
	return Entry{Rule: rule, Mode: ModeManual}
}

// Rules lists the declared rule names, sorted.
func (c *Catalogue) Rules() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.entries))
	for r := range c.entries {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// ProbeQuery is the instant query whose result validates recovery for the
// entry's rule, or "" for a manual entry. One query per rule per tick: the
// caller matches each open alert against the returned series with Matches.
func (e Entry) ProbeQuery() string {
	switch e.Mode {
	case ModePresence:
		w := e.window
		if w <= 0 {
			w = DefaultWindow
		}
		return fmt.Sprintf("present_over_time(%s[%ds])", e.Selector, int64(w/time.Second))
	case ModeRecovery:
		return e.Expr
	default:
		return ""
	}
}

// Matches reports whether a probe series speaks for the alert: every match
// label has the same value on both, where absent equals absent (a label
// that is optional on the metric is missing on the alert and on the same
// series alike), and at least one match label is set on the alert. The match
// list is the subject's FULL identity: an interface rule that joined on the
// device alone would let a sibling interface prove a vanished one recovered.
func Matches(alert, series map[string]string, match []string) bool {
	set := false
	for _, l := range match {
		v := alert[l]
		if series[l] != v {
			return false
		}
		if v != "" {
			set = true
		}
	}
	return set
}

// Observed reports whether any probe series matches the alert.
func Observed(alert map[string]string, series []map[string]string, match []string) bool {
	for _, s := range series {
		if Matches(alert, s, match) {
			return true
		}
	}
	return false
}
