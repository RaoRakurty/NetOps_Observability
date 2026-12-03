// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

// apply.go — applying a tenant's views to ONE command's output, at read time.
//
// WHICH VIEWS APPLY. A view applies to a command when its platform is "" or the
// command's own dialect, and its selector is "" or the command's first words
// ("show interfaces" applies to `show interfaces Et1`, not to
// `show interfaces-status`). Then:
//
//   - HIDING STACKS. Every applicable view's hide patterns run. More hiding is
//     always the safe direction, so nothing is chosen between them.
//   - EXTRACTION IS CHOSEN. One table per output: the applicable view with the
//     longest selector, then the platform-specific one, then the lowest id —
//     deterministic, so two screens never disagree about which view they show.
//
// ORDER. Hiding runs first and extraction reads the HIDDEN text, so a value a
// hide pattern covers can never reappear as a table cell. Every hide pattern is
// matched against the ORIGINAL line and the matched spans are merged before any
// mask is written, so a pattern cannot match inside another pattern's mask and
// the text can grow by at most one mask per merged span.
//
// PER LINE. Patterns match within one line, and a line is at most MaxLineBytes.
// That bounds every match by a line, and it is how an operator reads show output
// anyway. A longer line cannot be hidden safely in pieces, so when a hide
// pattern applies the result is withheld; with no hide pattern it is shown as is
// and not read for fields.
//
// FAIL CLOSED. The deadline is checked as lines are processed. A view that runs
// out of time is WITHHELD — ErrWithheld and an empty result — never returned
// half-applied: a hide overlay that stopped at line 4,000 of 9,000 would show
// lines 4,001 onwards unmasked. The same holds for a stored view that no longer
// compiles: the overlay is incomplete, so nothing shaped is returned.

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Applied names one view that shaped a result.
type Applied struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
	// Fields / Hides say what this view contributed.
	Fields bool `json:"fields"`
	Hides  bool `json:"hides"`
}

// Result is one command's output as the tenant's views shape it.
type Result struct {
	// Applied lists the views that applied. Empty means no view applies to
	// this command — Text is then the output unchanged.
	Applied []Applied `json:"applied"`
	// Text is the output with every applicable hide pattern applied.
	Text string `json:"text"`
	// Hidden counts the spans the overlay masked.
	Hidden int `json:"hidden"`
	// Columns / Rows are the extraction table, when a view picks out fields.
	Columns []string   `json:"columns,omitempty"`
	Rows    [][]string `json:"rows,omitempty"`
	// Truncated is set when any ceiling cut the result; Notes say which.
	Truncated bool     `json:"truncated,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

// Lines renders the result as at most n plain lines: the table rows as
// "Label: value · Label: value" when the table has rows, otherwise the first n
// non-empty lines of the shaped text. It is how a consumer that wants a few
// lines (Iris's evidence) reads the view rather than the raw output.
func (r Result) Lines(n int) []string {
	if n <= 0 {
		return nil
	}
	out := make([]string, 0, n)
	// A table with no rows says nothing; the hidden text is still evidence.
	if len(r.Columns) > 0 && len(r.Rows) > 0 {
		for _, row := range r.Rows {
			parts := make([]string, 0, len(row))
			for i, cell := range row {
				if i < len(r.Columns) && cell != "" {
					parts = append(parts, r.Columns[i]+": "+cell)
				}
			}
			if len(parts) > 0 {
				out = append(out, strings.Join(parts, " · "))
			}
			if len(out) >= n {
				break
			}
		}
		return out
	}
	for _, line := range strings.Split(r.Text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
			if len(out) >= n {
				break
			}
		}
	}
	return out
}

// Engine applies views. The zero value uses the wall clock and DefaultBudget.
type Engine struct {
	// Now is the clock the budget is measured on.
	Now func() time.Time
	// Budget is the wall-clock budget for one Shape call.
	Budget time.Duration
}

func (e Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e Engine) budget() time.Duration {
	if e.Budget > 0 {
		return e.Budget
	}
	return DefaultBudget
}

// column is one extracted field: its submatch index and its header.
type column struct {
	index int
	label string
}

// compiled is a view ready to apply.
type compiled struct {
	view    View
	sel     string
	extract *regexp.Regexp
	cols    []column
	redact  []*regexp.Regexp
}

// compileView re-runs the PATTERN and COMPLEXITY gate on a stored view. A view
// that fails it is not applied — and because a failing hide overlay would be an
// incomplete one, the caller withholds the whole result.
func compileView(v View) (*compiled, error) {
	c := &compiled{view: v, sel: NormCommand(v.Command)}
	if v.Extract != nil {
		if c.sel == "" {
			return nil, fmt.Errorf("view %s extracts fields without naming a command", v.ID)
		}
		re, err := compilePattern(v.Extract.Pattern)
		if err != nil {
			return nil, fmt.Errorf("view %s: %w", v.ID, err)
		}
		c.extract = re
		names := re.SubexpNames()
		if len(v.Extract.Fields) == 0 {
			for i, n := range names {
				if n != "" {
					c.cols = append(c.cols, column{index: i, label: n})
				}
			}
		} else {
			for _, f := range v.Extract.Fields {
				idx := re.SubexpIndex(f.Group)
				if idx < 0 {
					return nil, fmt.Errorf("view %s: field %q is not in its pattern", v.ID, f.Group)
				}
				label := f.Label
				if label == "" {
					label = f.Group
				}
				c.cols = append(c.cols, column{index: idx, label: label})
			}
		}
		if len(c.cols) == 0 {
			return nil, fmt.Errorf("view %s names no field", v.ID)
		}
	}
	for _, r := range v.Redact {
		re, err := compilePattern(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("view %s: %w", v.ID, err)
		}
		c.redact = append(c.redact, re)
	}
	return c, nil
}

// applies reports whether a view's platform and selector cover this command.
func applies(v View, dialect, normCmd string) bool {
	if v.Dialect != "" && v.Dialect != dialect {
		return false
	}
	sel := NormCommand(v.Command)
	return sel == "" || normCmd == sel || strings.HasPrefix(normCmd, sel+" ")
}

// Shape applies every view in views that covers (dialect, command) to output.
// output is never modified; the result is new text. ErrWithheld means nothing
// shaped may be shown.
func (e Engine) Shape(views []View, dialect, command, output string) (Result, error) {
	normCmd := NormCommand(command)
	var matched []*compiled
	for _, v := range views {
		if !applies(v, dialect, normCmd) {
			continue
		}
		c, err := compileView(v)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrWithheld, err)
		}
		matched = append(matched, c)
	}
	if len(matched) == 0 {
		return Result{Applied: []Applied{}, Text: output}, nil
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].view.ID < matched[j].view.ID })

	extractor := pickExtractor(matched)
	var redact []*regexp.Regexp
	res := Result{Applied: make([]Applied, 0, len(matched))}
	for _, c := range matched {
		redact = append(redact, c.redact...)
		a := Applied{ID: c.view.ID, Name: c.view.Name, Version: c.view.Version, Hides: len(c.redact) > 0}
		if c == extractor {
			a.Fields = true
		}
		if a.Fields || a.Hides {
			res.Applied = append(res.Applied, a)
		}
	}
	if extractor != nil {
		res.Columns = make([]string, 0, len(extractor.cols))
		for _, col := range extractor.cols {
			res.Columns = append(res.Columns, col.label)
		}
		res.Rows = [][]string{}
	}

	if strings.TrimSpace(output) == "" {
		res.Notes = append(res.Notes, "the command returned no output")
		return res, nil
	}
	if len(output) > MaxInputBytes {
		output = clip(output, MaxInputBytes)
		res.Truncated = true
		res.Notes = append(res.Notes, fmt.Sprintf("only the first %d KB of the output were shaped", MaxInputBytes>>10))
	}

	deadline := e.now().Add(e.budget())
	var text strings.Builder
	textFull := false
	rowsFull := false
	lines := strings.Split(output, "\n")
	longSkipped := 0
	for i, line := range lines {
		if e.now().After(deadline) {
			return Result{}, ErrWithheld
		}
		line = strings.TrimRight(line, "\r")
		if len(line) > MaxLineBytes {
			if len(redact) > 0 {
				// A hide pattern must see the whole line or the line cannot
				// be shown; splitting it could cut a secret in two halves
				// neither pattern recognises.
				return Result{}, fmt.Errorf("%w: a line is longer than %d KB", ErrWithheld, MaxLineBytes>>10)
			}
			longSkipped++
		}
		shaped, n, inTime := maskLine(line, redact, func() bool { return !e.now().After(deadline) })
		if !inTime {
			return Result{}, ErrWithheld
		}
		res.Hidden += n
		if !textFull {
			add := len(shaped)
			if i > 0 {
				add++
			}
			if text.Len()+add > MaxOutputBytes {
				textFull = true
			} else {
				if i > 0 {
					text.WriteByte('\n')
				}
				text.WriteString(shaped)
			}
		}
		if extractor != nil && !rowsFull && len(shaped) <= MaxLineBytes {
			if m := extractor.extract.FindStringSubmatch(shaped); m != nil {
				if len(res.Rows) >= MaxRows {
					rowsFull = true
				} else {
					row := make([]string, len(extractor.cols))
					for k, col := range extractor.cols {
						row[k] = clip(strings.TrimSpace(m[col.index]), MaxCellBytes)
					}
					res.Rows = append(res.Rows, row)
				}
			}
		}
	}
	if e.now().After(deadline) {
		return Result{}, ErrWithheld
	}
	if textFull {
		res.Truncated = true
		res.Notes = append(res.Notes, fmt.Sprintf("the shaped text was cut at %d KB", MaxOutputBytes>>10))
	}
	if longSkipped > 0 && extractor != nil {
		res.Notes = append(res.Notes, fmt.Sprintf("%d line(s) longer than %d KB were not read for fields", longSkipped, MaxLineBytes>>10))
	}
	if rowsFull {
		res.Truncated = true
		res.Notes = append(res.Notes, fmt.Sprintf("only the first %d rows are shown", MaxRows))
	}
	res.Text = text.String()
	return res, nil
}

// pickExtractor chooses the one view whose table is shown: longest selector,
// then platform-specific over every-platform, then lowest id (matched is already
// in id order, and the comparison is strict, so the first wins a full tie).
func pickExtractor(matched []*compiled) *compiled {
	var best *compiled
	for _, c := range matched {
		if c.extract == nil {
			continue
		}
		switch {
		case best == nil:
			best = c
		case len(c.sel) > len(best.sel):
			best = c
		case len(c.sel) == len(best.sel) && c.view.Dialect != "" && best.view.Dialect == "":
			best = c
		}
	}
	return best
}

// maskLine masks every span any pattern matches in line, merging overlapping and
// touching spans first. It returns the masked line and the number of masks.
// inTime is consulted before each pattern, so the budget can overshoot by at
// most ONE pattern over ONE line; when it reports false the line is abandoned
// and ok is false.
func maskLine(line string, redact []*regexp.Regexp, inTime func() bool) (masked string, n int, ok bool) {
	if len(redact) == 0 || line == "" {
		return line, 0, true
	}
	var spans [][2]int
	for _, re := range redact {
		if inTime != nil && !inTime() {
			return "", 0, false
		}
		for _, m := range re.FindAllStringIndex(line, -1) {
			if m[1] > m[0] {
				spans = append(spans, [2]int{m[0], m[1]})
			}
		}
	}
	if len(spans) == 0 {
		return line, 0, true
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	merged := spans[:1]
	for _, s := range spans[1:] {
		last := &merged[len(merged)-1]
		if s[0] <= last[1] {
			if s[1] > last[1] {
				last[1] = s[1]
			}
			continue
		}
		merged = append(merged, s)
	}
	var b strings.Builder
	b.Grow(len(line) + len(merged)*len(Mask))
	at := 0
	for _, s := range merged {
		b.WriteString(line[at:s[0]])
		b.WriteString(Mask)
		at = s[1]
	}
	b.WriteString(line[at:])
	return b.String(), len(merged), true
}

// Lister is the read half of a Store — all a Resolver needs.
type Lister interface {
	List(ctx context.Context, tenant string) ([]View, error)
}

// Resolver shapes one command's output with ONE tenant's saved views. It is the
// seam every consumer goes through — the TAC output view, Iris's evidence — so
// "which views apply" is decided in one place.
type Resolver struct {
	Store  Lister
	Engine Engine
}

// Shape loads the tenant's views and applies them. A store that cannot be read
// is ErrWithheld: without the list nobody can say whether an overlay should
// have hidden something, so nothing shaped is returned.
func (r Resolver) Shape(ctx context.Context, tenant, dialect, command, output string) (Result, error) {
	if r.Store == nil {
		return Result{Applied: []Applied{}, Text: output}, nil
	}
	t, err := concreteTenant(tenant)
	if err != nil {
		return Result{Applied: []Applied{}, Text: output}, nil
	}
	views, err := r.Store.List(ctx, t)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrWithheld, err)
	}
	return r.Engine.Shape(views, dialect, command, output)
}
