// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate

import (
	"errors"
	"strconv"
	"strings"

	"netops/backend/internal/cfgparse"
)

// Verdict is the outcome of one rule over one configuration.
type Verdict string

// The four verdicts. They are distinct answers and none is honest in another's
// place: Pass means we read the configuration and the assertion holds;
// NotApplicable means the rule's precondition (applies_when, dialect scope, or
// "no such block exists") says the question does not arise on this device;
// NotAssessed means we could not answer at all (no tree, wrong form, work budget
// exhausted) and must never be rendered as clean.
const (
	VerdictPass          Verdict = "pass"
	VerdictFail          Verdict = "fail"
	VerdictNotApplicable Verdict = "not_applicable"
	VerdictNotAssessed   Verdict = "not_assessed"
)

// Evidence is one configuration line supporting a verdict. Text has been
// through the redactor and the built-in key-material masks and is truncated;
// the raw configuration is never returned.
type Evidence struct {
	Line int    `json:"line"`
	Text string `json:"text"`
}

// Result is a rule's verdict over one configuration. Reason is composed only
// of this package's own phrases, counts and dialect names — never of
// configuration text — so it is safe to log.
type Result struct {
	RuleID   string     `json:"rule_id"`
	Verdict  Verdict    `json:"verdict"`
	Reason   string     `json:"reason,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
}

// Redactor masks secrets on one configuration line of the given dialect. It is
// INJECTED (internal/configstore's RedactLine is the intended implementation,
// adapted from cfgparse.Dialect to its vendor family) so this package does not
// take on the capture/storage module's dependencies. It must be idempotent and
// must never widen what it is given.
type Redactor func(d cfgparse.Dialect, line string) string

// Options tunes an Evaluator. Zero fields take defaults; values above a ceiling
// are clamped.
type Options struct {
	// Budget is the matching work one rule evaluation may spend, in weighted
	// bytes (each pattern test costs the tested text's length times the
	// pattern's program weight). Default 256 Mi units, ceiling 1 Gi.
	Budget int64
	// MaxEvidence caps the evidence lines in one Result. Default 16, ceiling 64.
	MaxEvidence int
}

// Defaults and ceilings for Options.
const (
	DefaultBudget      int64 = 256 << 20
	DefaultMaxEvidence       = 16
	ceilBudget         int64 = 1 << 30
	ceilMaxEvidence          = 64
	// MaxEvidenceText caps one evidence line, in bytes, after redaction.
	MaxEvidenceText = 256
)

// ErrNoRedactor: an Evaluator cannot be built without a redactor — evidence
// would otherwise carry raw configuration text.
var ErrNoRedactor = errors.New("cfgpredicate: a redactor is required")

// Evaluator evaluates compiled rules over parsed configurations. It holds no
// per-evaluation state and is safe for concurrent use.
type Evaluator struct {
	redact      Redactor
	budget      int64
	maxEvidence int
}

// NewEvaluator builds an Evaluator. A nil redactor is refused (ErrNoRedactor).
func NewEvaluator(redact Redactor, opts Options) (*Evaluator, error) {
	if redact == nil {
		return nil, ErrNoRedactor
	}
	e := &Evaluator{redact: redact, budget: opts.Budget, maxEvidence: opts.MaxEvidence}
	if e.budget <= 0 {
		e.budget = DefaultBudget
	} else if e.budget > ceilBudget {
		e.budget = ceilBudget
	}
	if e.maxEvidence <= 0 {
		e.maxEvidence = DefaultMaxEvidence
	} else if e.maxEvidence > ceilMaxEvidence {
		e.maxEvidence = ceilMaxEvidence
	}
	return e, nil
}

// EvaluateAll evaluates every rule over one tree, in order.
func (e *Evaluator) EvaluateAll(rules []*Rule, tree *cfgparse.Tree) []Result {
	out := make([]Result, 0, len(rules))
	for _, r := range rules {
		out = append(out, e.Evaluate(r, tree))
	}
	return out
}

// Evaluate returns one rule's verdict over one tree. It never panics on a
// compiled rule: an internal failure (including a panicking redactor) is
// reported NotAssessed, never as a verdict.
func (e *Evaluator) Evaluate(r *Rule, tree *cfgparse.Tree) (res Result) {
	if r == nil {
		return Result{Verdict: VerdictNotAssessed, Reason: "no rule"}
	}
	res.RuleID = r.id
	defer func() {
		if p := recover(); p != nil {
			res = Result{RuleID: r.id, Verdict: VerdictNotAssessed, Reason: "internal evaluation error"}
		}
	}()
	if tree == nil {
		res.Verdict, res.Reason = VerdictNotAssessed, "no parsed configuration"
		return res
	}
	if !r.covers(tree.Dialect) {
		res.Verdict, res.Reason = VerdictNotApplicable, "rule does not cover dialect "+string(tree.Dialect)
		return res
	}
	c := &evalCtx{tree: tree, budget: e.budget, maxEvidence: e.maxEvidence}
	var out outcome
	if r.appliesWhen != nil {
		pre := c.eval(r.appliesWhen)
		switch {
		case c.exhausted:
			out = outcome{v: VerdictNotAssessed}
		case pre.v == VerdictPass:
			// The precondition's lines lead the evidence: a PSIRT verdict reads
			// "affected: line 3 enables the HTTP server, and no ACL restricts it".
			out = c.eval(r.assert)
			out.ev = c.addEv(append([]*cfgparse.Node(nil), pre.ev...), out.ev...)
		case pre.v == VerdictNotAssessed:
			out = outcome{v: VerdictNotAssessed, reason: "applies_when: " + pre.reason}
		default:
			out = outcome{v: VerdictNotApplicable, reason: "applies_when not met"}
		}
	} else {
		out = c.eval(r.assert)
	}
	if c.exhausted {
		res.Verdict, res.Reason = VerdictNotAssessed,
			"evaluation work budget exhausted ("+strconv.FormatInt(e.budget, 10)+" units)"
		return res
	}
	res.Verdict, res.Reason = out.v, out.reason
	res.Evidence = e.evidence(tree, out.ev)
	return res
}

// outcome is an internal verdict with evidence as node references (redacted
// only once, at the end).
type outcome struct {
	v      Verdict
	reason string
	ev     []*cfgparse.Node
}

// evalCtx is one evaluation's mutable state.
type evalCtx struct {
	tree        *cfgparse.Tree
	budget      int64
	exhausted   bool
	maxEvidence int
}

// test matches m against s, charging the budget first. Once the budget is gone
// every test reports false and the evaluation is discarded as NotAssessed.
func (c *evalCtx) test(m *matcher, s string) bool {
	if c.exhausted {
		return false
	}
	cost := (int64(len(s)) + 1) * m.weight
	if cost > c.budget {
		c.exhausted = true
		return false
	}
	c.budget -= cost
	return m.re.MatchString(s)
}

// addEv appends evidence up to the cap.
func (c *evalCtx) addEv(ev []*cfgparse.Node, n ...*cfgparse.Node) []*cfgparse.Node {
	for _, x := range n {
		if len(ev) >= c.maxEvidence {
			break
		}
		ev = append(ev, x)
	}
	return ev
}

func (c *evalCtx) eval(n *node) outcome {
	switch n.op {
	case opPresent, opAbsent:
		return c.presence(n)
	case opBlock:
		return c.block(n)
	case opPath:
		return c.path(n)
	case opNot:
		o := c.eval(n.kids[0])
		switch o.v {
		case VerdictPass:
			o.v = VerdictFail
		case VerdictFail:
			o.v = VerdictPass
		}
		if o.reason != "" {
			o.reason = "not (" + o.reason + ")"
		}
		return o
	case opAll:
		return c.combine(n, true)
	case opAny:
		return c.combine(n, false)
	}
	return outcome{v: VerdictNotAssessed, reason: "unknown predicate"}
}

// statements visits every node a statement predicate may read: KindStatement,
// not Inactive, at depth 0 only when topLevel. fn returning false stops.
func (c *evalCtx) statements(topLevel bool, fn func(n *cfgparse.Node) bool) {
	c.tree.Walk(func(n *cfgparse.Node, depth int) bool {
		if c.exhausted {
			return false
		}
		if n.Kind != cfgparse.KindStatement || n.Inactive || (topLevel && depth > 0) {
			return true
		}
		return fn(n)
	})
}

// presence evaluates present / absent.
func (c *evalCtx) presence(n *node) outcome {
	var hits []*cfgparse.Node
	c.statements(n.topLevel, func(s *cfgparse.Node) bool {
		if c.test(n.pattern, s.Text) {
			hits = c.addEv(hits, s)
			if len(hits) >= c.maxEvidence {
				return false
			}
		}
		return true
	})
	found := len(hits) > 0
	switch {
	case n.op == opPresent && found:
		return outcome{v: VerdictPass, reason: "required statement present", ev: hits}
	case n.op == opPresent:
		return outcome{v: VerdictFail, reason: "required statement absent"}
	case found:
		return outcome{v: VerdictFail, reason: "prohibited statement present", ev: hits}
	}
	return outcome{v: VerdictPass, reason: "prohibited statement absent"}
}

// block evaluates a block predicate.
func (c *evalCtx) block(n *node) outcome {
	if c.tree.Form != cfgparse.FormIndented {
		return outcome{v: VerdictNotAssessed,
			reason: "block predicates read indented configurations; this is a " + c.tree.Form.String() + " configuration"}
	}
	var headers []*cfgparse.Node
	c.statements(n.topLevel, func(s *cfgparse.Node) bool {
		if c.test(n.header, s.Text) {
			headers = append(headers, s)
		}
		return true
	})
	if len(headers) == 0 {
		return outcome{v: n.ifNone, reason: "no block matches the header"}
	}
	var ok, bad []*cfgparse.Node // decisive evidence per side
	satisfied := 0
	for _, h := range headers {
		hit := c.firstChildMatch(h, n.pattern)
		sat := hit == nil
		if !n.lacks {
			sat = hit != nil
		}
		if sat {
			satisfied++
			ok = c.addEv(ok, h)
			if hit != nil {
				ok = c.addEv(ok, hit)
			}
		} else {
			bad = c.addEv(bad, h)
			if hit != nil {
				bad = c.addEv(bad, hit)
			}
		}
		if c.exhausted {
			break
		}
	}
	total := strconv.Itoa(len(headers))
	if n.every {
		if satisfied == len(headers) {
			return outcome{v: VerdictPass, reason: "all " + total + " matching block(s) comply", ev: ok}
		}
		return outcome{v: VerdictFail, reason: strconv.Itoa(len(headers)-satisfied) + " of " + total +
			" matching block(s) do not comply", ev: bad}
	}
	if satisfied > 0 {
		return outcome{v: VerdictPass, reason: strconv.Itoa(satisfied) + " of " + total + " matching block(s) comply", ev: ok}
	}
	return outcome{v: VerdictFail, reason: "none of " + total + " matching block(s) comply", ev: bad}
}

// firstChildMatch returns the first descendant of h whose Text matches m, or
// nil. Free text (banner / macro bodies) is read only when it belongs directly
// to h — a block predicate over `banner login` may inspect the banner, but no
// other block can be satisfied by text an operator typed into a banner.
// Inactive statements are skipped.
func (c *evalCtx) firstChildMatch(h *cfgparse.Node, m *matcher) *cfgparse.Node {
	var found *cfgparse.Node
	var walk func(parent *cfgparse.Node) bool
	walk = func(parent *cfgparse.Node) bool {
		for _, ch := range parent.Children {
			if c.exhausted {
				return false
			}
			readable := !ch.Inactive && (ch.Kind == cfgparse.KindStatement || parent == h)
			if readable && c.test(m, ch.Text) {
				found = ch
				return false
			}
			if !walk(ch) {
				return false
			}
		}
		return true
	}
	walk(h)
	return found
}

// path evaluates a path predicate.
func (c *evalCtx) path(n *node) outcome {
	if c.tree.Form != cfgparse.FormSet && c.tree.Form != cfgparse.FormJSON {
		return outcome{v: VerdictNotAssessed,
			reason: "path predicates read set/JSON configurations; this is a " + c.tree.Form.String() + " configuration"}
	}
	var hits []*cfgparse.Node
	c.statements(false, func(s *cfgparse.Node) bool {
		if !c.prefixMatches(n.prefix, s.Path) {
			return true
		}
		if n.value != nil && !c.test(n.value, remainder(s, len(n.prefix), c.tree.Form)) {
			return true
		}
		hits = c.addEv(hits, s)
		return len(hits) < c.maxEvidence
	})
	if len(hits) > 0 {
		return outcome{v: VerdictPass, reason: "statement present under the path", ev: hits}
	}
	return outcome{v: VerdictFail, reason: "no statement under the path"}
}

func (c *evalCtx) prefixMatches(prefix []segment, path []string) bool {
	if len(path) < len(prefix) {
		return false
	}
	for i, seg := range prefix {
		if seg.glob == nil {
			if path[i] != seg.literal {
				return false
			}
			continue
		}
		if !c.test(seg.glob, path[i]) {
			return false
		}
	}
	return true
}

// remainder is what a path predicate's value pattern reads: the path tokens
// after the prefix, plus a JSON leaf's scalar, joined by single spaces.
func remainder(n *cfgparse.Node, skip int, f cfgparse.Form) string {
	parts := append([]string(nil), n.Path[skip:]...)
	if f == cfgparse.FormJSON {
		parts = append(parts, n.Value)
	}
	return strings.Join(parts, " ")
}

// combine evaluates all (conj) / any (!conj).
//
//	all: any Fail → Fail; else any NotAssessed → NotAssessed; else any Pass →
//	     Pass; else NotApplicable.
//	any: any Pass → Pass; else any NotAssessed → NotAssessed; else any Fail →
//	     Fail; else NotApplicable.
//
// A definite answer outranks "could not tell" only on the side that decides
// the combinator; otherwise NotAssessed wins over a verdict it might overturn.
func (c *evalCtx) combine(n *node, conj bool) outcome {
	decisive, opposite := VerdictFail, VerdictPass
	if !conj {
		decisive, opposite = VerdictPass, VerdictFail
	}
	var dec, unk, opp []outcome
	for _, k := range n.kids {
		o := c.eval(k)
		switch o.v {
		case decisive:
			dec = append(dec, o)
		case VerdictNotAssessed:
			unk = append(unk, o)
		case opposite:
			opp = append(opp, o)
		}
		if c.exhausted {
			return outcome{v: VerdictNotAssessed}
		}
	}
	name := "all"
	if !conj {
		name = "any"
	}
	of := " of " + strconv.Itoa(len(n.kids))
	merge := func(os []outcome) []*cfgparse.Node {
		var ev []*cfgparse.Node
		for _, o := range os {
			ev = c.addEv(ev, o.ev...)
		}
		return ev
	}
	switch {
	case len(dec) > 0:
		return outcome{v: decisive, reason: name + ": " + strconv.Itoa(len(dec)) + of + " " + string(decisive) +
			" (first: " + dec[0].reason + ")", ev: merge(dec)}
	case len(unk) > 0:
		return outcome{v: VerdictNotAssessed, reason: name + ": " + strconv.Itoa(len(unk)) + of +
			" not assessed (first: " + unk[0].reason + ")"}
	case len(opp) > 0:
		return outcome{v: opposite, reason: name + ": " + strconv.Itoa(len(opp)) + of + " " + string(opposite), ev: merge(opp)}
	}
	return outcome{v: VerdictNotApplicable, reason: name + ": every operand not applicable"}
}
