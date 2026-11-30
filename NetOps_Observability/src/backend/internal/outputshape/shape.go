// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package outputshape is OUTPUT SHAPING for captured show commands — Iris AI
// design §5.3 ("Retrieve and modify the output of show commands — capture, then
// shape"), docs/design/IRIS_AI_DESIGN.md, and IRIS_FINAL_DESIGN_2026-09-21 §5.
//
// Retrieval (which commands run) already ships as the per-tenant command sets in
// internal/tac. This package is the other half: once a capture has run, how its
// output READS. A tenant's administrator writes an OUTPUT VIEW for one show
// command — "pick out these fields", "hide these strings", "call this column
// Port" — and every place that renders that command's output can apply it.
//
// THE INVARIANTS, and where each one is enforced:
//
//   - A VIEW, NEVER AN EDIT. Shaping runs at READ time over text that was
//     already collected and already redacted by the platform. Nothing in this
//     package writes device output anywhere: Shape takes a string and returns a
//     new View. The stored capture, and the TAC bundle built from it, keep the
//     collected bytes — a view is never the record of truth.
//   - NO PATH TO A DEVICE. The `command` on a view is a SELECTOR matched against
//     commands that already ran under the output-only gate. It is never
//     executed, it cannot add a command to a capture, and it is held to the
//     read-only grammar anyway so a view can only ever name an output command.
//   - NO CODE, NO EVAL. A view is data: RE2 patterns (Go regexp — linear time,
//     no backreferences, no lookaround), a list of field names and labels, and a
//     FIXED mask. There is no replacement template, no expansion, no script.
//   - BOUNDED. Pattern length, compiled program size, repeat counts, rule and
//     field counts, input size, output size, table rows and a wall-clock budget
//     per application are all ceilings enforced server-side. A view that cannot
//     finish inside its budget is WITHHELD (fail closed), never half-applied: a
//     redaction overlay that stopped halfway would show what it was asked to
//     hide.
//   - THE OVERLAY ONLY ADDS HIDING. A redaction overlay runs on text the
//     platform has already redacted; it can mask more, never unmask.
//
// Validation is modelled on internal/tac/templates.go's pipeline: four checks,
// in order, each reported by name — SHAPE, PATTERN, COMPLEXITY, SCOPE.
package outputshape

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// Limits. Every one is enforced server-side on the way in or on the way out; a
// client cannot raise one by asking.
const (
	// MaxViewsPerTenant bounds one tenant's saved views.
	MaxViewsPerTenant = 100
	// MaxRedactions bounds the hide patterns on one view.
	MaxRedactions = 16
	// MaxFields bounds the columns one view may pick out.
	MaxFields = 12
	// MaxPatternBytes bounds ONE pattern's source text.
	MaxPatternBytes = 256
	// MaxProgramInsts bounds a compiled pattern's program. Go's RE2 engine is
	// linear in the input, but the constant is the program size: this keeps
	// the per-line cost small whatever the pattern says.
	MaxProgramInsts = 400
	// MaxRepeat bounds an explicit {n,m} count. A counted repeat is unrolled at
	// compile time, so a large count is a large program in disguise.
	MaxRepeat = 64
	// MaxNameBytes / MaxCommandBytes / MaxLabelBytes bound the free text.
	MaxNameBytes    = 80
	MaxCommandBytes = 200
	MaxLabelBytes   = 40
	// MaxInputBytes bounds how much of ONE command's output a view reads. A
	// longer output is shaped over its first MaxInputBytes and says so.
	MaxInputBytes = 512 << 10
	// MaxOutputBytes bounds the shaped text. Masking can lengthen text (a
	// short match becomes the mask), so the result is capped, and the cap is
	// reported rather than silently applied.
	MaxOutputBytes = 768 << 10
	// MaxLineBytes bounds one line a pattern is run over. Every pattern runs
	// per line, so this is what bounds one match's cost.
	MaxLineBytes = 4 << 10
	// MaxRows bounds an extraction table; MaxCellBytes one cell.
	MaxRows      = 500
	MaxCellBytes = 200
	// MaxSampleBytes bounds the "try it" text the preview route accepts.
	MaxSampleBytes = 64 << 10
	// DefaultBudget is the wall-clock budget for applying the views that match
	// one command's output.
	DefaultBudget = 250 * time.Millisecond
)

// Mask is what a hidden match is replaced with. It is FIXED: a view cannot
// choose its replacement, so there is no template to expand and no way for a
// rule to write text of its own into the output. It differs from the platform's
// own "[REDACTED]" so an operator can tell the two layers apart.
const Mask = "[HIDDEN]"

// The four checks, by name. They are reported on every refusal so the operator
// is told which kind of rule they broke, not just "invalid".
const (
	CheckShape      = "shape"
	CheckPattern    = "pattern"
	CheckComplexity = "complexity"
	CheckScope      = "scope"
)

// Errors.
var (
	// ErrNotFound is a view id this tenant does not have. Another tenant's id
	// answers the same way: the store is never an existence oracle (§3a).
	ErrNotFound = errors.New("outputshape: view not found")
	// ErrFull is the per-tenant ceiling.
	ErrFull = errors.New("outputshape: this workspace already holds the maximum number of output views")
	// ErrDuplicate is a second view for the same platform and command.
	ErrDuplicate = errors.New("outputshape: there is already a view for this command on this platform — edit that one")
	// ErrInvalid is a view that failed validation; the Validation carries why.
	ErrInvalid = errors.New("outputshape: the view is not valid")
	// ErrNoTenant is a write with no concrete tenant scope.
	ErrNoTenant = errors.New("outputshape: a concrete tenant is required to manage output views")
	// ErrWithheld is a view that could not be applied in full — over its time
	// budget, or a stored rule that no longer compiles. The caller shows NO
	// shaped output rather than a partial one.
	ErrWithheld = errors.New("outputshape: the output view could not be applied in full, so it was withheld")
	// ErrStoreUnreadable is a file store whose file exists but could not be
	// read: every write is refused rather than replace it with an empty set.
	ErrStoreUnreadable = errors.New("outputshape: the output-view file could not be read; writes are refused until it is repaired")
)

// idRE is the shape of a stored view id.
var idRE = regexp.MustCompile(`^ov-[0-9a-f]{24}$`)

// ValidID reports whether id is addressable at all. A malformed id is answered
// with the same 404 an absent one gets.
func ValidID(id string) bool { return idRE.MatchString(id) }

// groupRE is the shape of a named capture group a view may pick out.
var groupRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Field is one column a view picks out of a line: a named group of the extract
// pattern, and the label the operator wants it called (cosmetic relabelling).
type Field struct {
	Group string `json:"group"`
	Label string `json:"label,omitempty"`
}

// Extract is the field-extraction half of a view: ONE pattern with named groups,
// applied to every line of the output. A line that matches becomes a table row.
type Extract struct {
	Pattern string `json:"pattern"`
	// Fields chooses and orders the columns. Empty means every named group, in
	// the order the pattern declares them, labelled by its group name.
	Fields []Field `json:"fields,omitempty"`
}

// Redaction is one hide pattern of the overlay.
type Redaction struct {
	Pattern string `json:"pattern"`
	// Label says what the pattern hides ("serial numbers"). It is shown to the
	// administrator; it never appears in the output — the mask is fixed.
	Label string `json:"label,omitempty"`
}

// View is one saved output view.
type View struct {
	ID string `json:"id"`
	// TenantID is the OWNER, stamped from the authenticated principal and never
	// from a request body (§3a rule 2). Not serialised: a caller only ever
	// receives its own rows.
	TenantID string `json:"-"`

	Name string `json:"name"`
	// Dialect narrows the view to one CLI dialect (arista-eos, cisco-iosxe, …).
	// "" means every platform.
	Dialect string `json:"dialect,omitempty"`
	// Command is the show command this view shapes, matched on whole words:
	// "show interfaces" shapes `show interfaces` and `show interfaces Et1`, not
	// `show interfaces-status`. "" means every command — allowed only for a
	// view that hides and does not extract (an overlay for all output).
	Command string `json:"command"`

	Extract *Extract    `json:"extract,omitempty"`
	Redact  []Redaction `json:"redact,omitempty"`

	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	// Version starts at 1 and increments on every update, so "which revision of
	// the view did this screen use" has an answer.
	Version int `json:"version"`
}

// NormCommand is the comparison form of a command: lower case, single spaces.
// It is how a view's selector and a collected command are compared, and the key
// the one-view-per-command rule is enforced on.
func NormCommand(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// key is the uniqueness key of a view inside one tenant.
func (v View) key() string { return v.Dialect + "\x00" + NormCommand(v.Command) }

// concreteTenant returns the tenant when it is a real one. "" and "*" are "no
// scope" and "every scope", and neither may own a row.
func concreteTenant(tenant string) (string, error) {
	t := strings.TrimSpace(tenant)
	if t == "" || t == "*" {
		return "", ErrNoTenant
	}
	return t, nil
}

// clip truncates s to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
