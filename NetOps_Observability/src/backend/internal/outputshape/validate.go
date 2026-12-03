// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

// validate.go — the four checks every view passes before it is stored, and the
// compile step every view passes again before it is applied.
//
// Modelled on internal/tac/templates.go, which holds a command line to SHAPE →
// POLICY → CATALOG → PROBE/READ-ONLY. A view is not a command, so the checks are
// the ones that fit a view, in this order:
//
//	1. SHAPE       — required fields present, every field inside its byte cap,
//	                 patterns printable ASCII, counts inside their ceilings, and
//	                 the view does SOMETHING (picks out fields, hides text, or
//	                 both). A rule Correlix cannot read is a rule it must not run.
//	2. PATTERN     — every pattern parses as RE2 (Go regexp, Perl syntax). RE2
//	                 has no backreferences and no lookaround, so there is no
//	                 catastrophic backtracking to guard against — and no code:
//	                 a pattern matches text, it cannot execute anything.
//	3. COMPLEXITY  — the compiled program is small (MaxProgramInsts), counted
//	                 repeats are small (MaxRepeat — a {1000} is a big program in
//	                 disguise), and no pattern can match the EMPTY string, which
//	                 would "match" at every position: a hide pattern would mask
//	                 between every character and a field pattern would make a
//	                 row of every line. Field names are lower-case identifiers,
//	                 there is at least one to show, and every field the view
//	                 lists is a group the pattern actually declares.
//	4. SCOPE       — the view names a READ-ONLY show command (the same grammar
//	                 protocoldiag enforces before anything reaches a device),
//	                 because a view may only ever shape output; a view that picks
//	                 out fields must name the command it reads; the platform is
//	                 one this deployment knows.
//
// The command on a view is a selector, never executed. Holding it to the
// read-only grammar is not what keeps a device safe — the collector's gate does
// that — it is what keeps a view from pretending it could be about anything else.

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"

	"netops/backend/internal/protocoldiag"
)

// Problem is one refusal: which check, which field, and why.
type Problem struct {
	Check  string `json:"check"`
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// Validation is the verdict on one view.
type Validation struct {
	OK       bool      `json:"ok"`
	Problems []Problem `json:"problems"`
}

// First is the one-sentence summary of a refusal.
func (v Validation) First() string {
	if len(v.Problems) == 0 {
		return ErrInvalid.Error()
	}
	p := v.Problems[0]
	return p.Field + ": " + p.Reason
}

// Validator runs the four checks. dialects is the set of CLI dialect slugs this
// deployment knows; a nil set accepts any well-formed slug (the compile step at
// read time, where the platform was already checked on the way in).
type Validator struct {
	dialects map[string]bool
}

// NewValidator builds a validator over the known dialect slugs.
func NewValidator(dialects []string) *Validator {
	v := &Validator{}
	if dialects != nil {
		v.dialects = make(map[string]bool, len(dialects))
		for _, d := range dialects {
			v.dialects[d] = true
		}
	}
	return v
}

var dialectRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Normalize trims the free-text fields so the stored view is the one that was
// checked. Patterns are left byte-for-byte: whitespace in a pattern means
// something.
func Normalize(in View) View {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.Dialect = strings.ToLower(strings.TrimSpace(in.Dialect))
	out.Command = strings.Join(strings.Fields(in.Command), " ")
	if in.Extract != nil {
		ex := Extract{Pattern: in.Extract.Pattern}
		for _, f := range in.Extract.Fields {
			ex.Fields = append(ex.Fields, Field{Group: strings.TrimSpace(f.Group), Label: strings.TrimSpace(f.Label)})
		}
		out.Extract = &ex
	}
	out.Redact = nil
	for _, r := range in.Redact {
		out.Redact = append(out.Redact, Redaction{Pattern: r.Pattern, Label: strings.TrimSpace(r.Label)})
	}
	return out
}

// Validate runs the four checks over a normalized copy of in and returns it with
// the verdict. The caller stores the RETURNED view, never its own input.
func (v *Validator) Validate(in View) (View, Validation) {
	view := Normalize(in)
	var res Validation
	add := func(check, field, reason string) {
		res.Problems = append(res.Problems, Problem{Check: check, Field: field, Reason: reason})
	}

	// 1. SHAPE. When the view's shape is wrong nothing else is meaningful, so
	// the remaining checks run only on a well-shaped view.
	shapeChecks(view, add)
	if len(res.Problems) > 0 {
		return view, res
	}

	// 2. PATTERN + 3. COMPLEXITY, per pattern.
	if view.Extract != nil {
		if re, ok := checkPattern(view.Extract.Pattern, "extract.pattern", add); ok {
			checkFields(re, view.Extract.Fields, add)
		}
	}
	for i, r := range view.Redact {
		checkPattern(r.Pattern, fmt.Sprintf("redact[%d].pattern", i), add)
	}

	// 4. SCOPE.
	if view.Dialect != "" && v.dialects != nil && !v.dialects[view.Dialect] {
		add(CheckScope, "dialect", fmt.Sprintf("%q is not a platform this deployment knows", view.Dialect))
	}
	switch {
	case view.Command == "" && view.Extract != nil:
		add(CheckScope, "command", "a view that picks out fields must name the show command it reads")
	case view.Command != "":
		if err := protocoldiag.ValidateReadOnly(view.Command); err != nil {
			add(CheckScope, "command", "a view can only shape the output of a read-only show command: "+err.Error())
		}
	}

	res.OK = len(res.Problems) == 0
	if res.Problems == nil {
		res.Problems = []Problem{}
	}
	return view, res
}

func shapeChecks(v View, add func(check, field, reason string)) {
	switch {
	case v.Name == "":
		add(CheckShape, "name", "a view needs a name")
	case len(v.Name) > MaxNameBytes:
		add(CheckShape, "name", fmt.Sprintf("is longer than %d characters", MaxNameBytes))
	case !printableText(v.Name):
		add(CheckShape, "name", "contains a control character")
	}
	if v.Dialect != "" && !dialectRE.MatchString(v.Dialect) {
		add(CheckShape, "dialect", "is not a platform name")
	}
	switch {
	case len(v.Command) > MaxCommandBytes:
		add(CheckShape, "command", fmt.Sprintf("is longer than %d characters", MaxCommandBytes))
	case !printableASCII(v.Command):
		add(CheckShape, "command", "may contain only printable ASCII characters")
	}
	if v.Extract == nil && len(v.Redact) == 0 {
		add(CheckShape, "view", "a view must pick out fields, hide text, or both")
	}
	if v.Extract != nil {
		patternShape(v.Extract.Pattern, "extract.pattern", add)
		if len(v.Extract.Fields) > MaxFields {
			add(CheckShape, "extract.fields", fmt.Sprintf("at most %d fields", MaxFields))
		}
		for i, f := range v.Extract.Fields {
			if !groupRE.MatchString(f.Group) {
				add(CheckShape, fmt.Sprintf("extract.fields[%d].group", i),
					"a field name is a lower-case letter followed by letters, digits or _ (at most 32)")
			}
			labelShape(f.Label, fmt.Sprintf("extract.fields[%d].label", i), add)
		}
	}
	if len(v.Redact) > MaxRedactions {
		add(CheckShape, "redact", fmt.Sprintf("at most %d hide patterns", MaxRedactions))
	}
	for i, r := range v.Redact {
		patternShape(r.Pattern, fmt.Sprintf("redact[%d].pattern", i), add)
		labelShape(r.Label, fmt.Sprintf("redact[%d].label", i), add)
	}
}

func patternShape(p, field string, add func(check, field, reason string)) {
	switch {
	case p == "":
		add(CheckShape, field, "the pattern is empty")
	case len(p) > MaxPatternBytes:
		add(CheckShape, field, fmt.Sprintf("is longer than %d characters", MaxPatternBytes))
	case !printableASCII(p):
		add(CheckShape, field, "may contain only printable ASCII characters (write a tab as \\t)")
	}
}

func labelShape(l, field string, add func(check, field, reason string)) {
	switch {
	case len(l) > MaxLabelBytes:
		add(CheckShape, field, fmt.Sprintf("is longer than %d characters", MaxLabelBytes))
	case !printableText(l):
		add(CheckShape, field, "contains a control character")
	}
}

// checkPattern runs the PATTERN and COMPLEXITY checks on one pattern and returns
// the compiled expression when both pass.
func checkPattern(p, field string, add func(check, field, reason string)) (*regexp.Regexp, bool) {
	re, err := compilePattern(p)
	if err != nil {
		var pe *patternError
		if errors.As(err, &pe) {
			add(pe.check, field, pe.reason)
		} else {
			add(CheckPattern, field, err.Error())
		}
		return nil, false
	}
	return re, true
}

// patternError carries which check a compile failure belongs to.
type patternError struct {
	check  string
	reason string
}

func (e *patternError) Error() string { return e.check + ": " + e.reason }

// compilePattern is the PATTERN + COMPLEXITY gate. It is the ONE way a pattern
// becomes a *regexp.Regexp in this package — on the way into the store and
// again on the way into Shape — so a stored row that predates a tightened rule
// is refused at read time rather than applied.
func compilePattern(p string) (*regexp.Regexp, error) {
	if p == "" || len(p) > MaxPatternBytes || !printableASCII(p) {
		return nil, &patternError{CheckShape, "the pattern is empty, too long or not printable ASCII"}
	}
	tree, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return nil, &patternError{CheckPattern, "is not a valid pattern: " + syntaxReason(err)}
	}
	if n := maxRepeat(tree); n > MaxRepeat {
		return nil, &patternError{CheckComplexity, fmt.Sprintf("repeats something %d times; at most %d", n, MaxRepeat)}
	}
	if nullable(tree) {
		return nil, &patternError{CheckComplexity,
			"can match an empty string, so it would match at every position — make it require at least one character"}
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return nil, &patternError{CheckPattern, "is not a valid pattern: " + syntaxReason(err)}
	}
	if len(prog.Inst) > MaxProgramInsts {
		return nil, &patternError{CheckComplexity, fmt.Sprintf("is too complex (%d steps; at most %d) — split it or simplify it",
			len(prog.Inst), MaxProgramInsts)}
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, &patternError{CheckPattern, "is not a valid pattern: " + syntaxReason(err)}
	}
	return re, nil
}

// syntaxReason renders a parse error without echoing the pattern back twice.
func syntaxReason(err error) string {
	var se *syntax.Error
	if errors.As(err, &se) {
		return string(se.Code)
	}
	return err.Error()
}

// checkFields is the field half of COMPLEXITY: named groups are lower-case
// identifiers, there is at least one to show and at most MaxFields, and every
// listed field is a declared group, listed once.
func checkFields(re *regexp.Regexp, fields []Field, add func(check, field, reason string)) {
	declared := map[string]bool{}
	named := 0
	for _, n := range re.SubexpNames() {
		if n == "" {
			continue
		}
		named++
		declared[n] = true
		if !groupRE.MatchString(n) {
			add(CheckComplexity, "extract.pattern",
				fmt.Sprintf("the field name %q must be a lower-case letter followed by letters, digits or _", n))
		}
	}
	switch {
	case named == 0:
		add(CheckComplexity, "extract.pattern",
			"names no field to show — write (?P<name>…) around each value you want as a column")
		return
	case named > MaxFields:
		add(CheckComplexity, "extract.pattern", fmt.Sprintf("names %d fields; at most %d", named, MaxFields))
	}
	seen := map[string]bool{}
	for i, f := range fields {
		if !declared[f.Group] {
			add(CheckComplexity, fmt.Sprintf("extract.fields[%d].group", i),
				fmt.Sprintf("%q is not a field the pattern names", f.Group))
		}
		if seen[f.Group] {
			add(CheckComplexity, fmt.Sprintf("extract.fields[%d].group", i), fmt.Sprintf("%q is listed twice", f.Group))
		}
		seen[f.Group] = true
	}
}

// maxRepeat is the largest explicit repeat count anywhere in the tree.
func maxRepeat(re *syntax.Regexp) int {
	n := 0
	if re.Op == syntax.OpRepeat {
		n = re.Min
		if re.Max > n {
			n = re.Max
		}
	}
	for _, sub := range re.Sub {
		if m := maxRepeat(sub); m > n {
			n = m
		}
	}
	return n
}

// nullable reports whether re can match the empty string. Zero-width assertions
// (^ $ \b \A \z) match the empty string by definition. An operator this function
// does not know is treated as nullable — the conservative answer refuses.
func nullable(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpNoMatch, syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return false
	case syntax.OpLiteral:
		return len(re.Rune) == 0
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpStar, syntax.OpQuest:
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return nullable(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min == 0 || nullable(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if !nullable(sub) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if nullable(sub) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func printableText(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}
