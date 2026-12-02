// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	"netops/backend/internal/cfgparse"
)

// Load-time bounds. A rule document is operator- or feed-supplied (a PSIRT
// advisory pack, a compliance benchmark), so it is validated like any external
// input: every dimension that could cost memory or time is capped, and a rule
// over a cap is REFUSED at load with a message naming the cap — never silently
// trimmed into a different rule.
const (
	// MaxRuleBytes caps one rule document.
	MaxRuleBytes = 64 << 10
	// MaxSetBytes caps a rule-set document.
	MaxSetBytes = 4 << 20
	// MaxRulesPerSet caps the rules in one set.
	MaxRulesPerSet = 2048
	// MaxPatternBytes caps one regular expression's source.
	MaxPatternBytes = 1024
	// MaxPatternsPerRule caps the regular expressions (and wildcard path
	// segments) in one rule.
	MaxPatternsPerRule = 64
	// MaxPredicates caps the predicate nodes in one rule.
	MaxPredicates = 128
	// MaxPredicateDepth caps predicate nesting.
	MaxPredicateDepth = 12
	// MaxCombinatorArity caps the operands of one all/any.
	MaxCombinatorArity = 32
	// MaxPathSegments caps a path prefix.
	MaxPathSegments = 32
	// maxProgInsts caps a compiled pattern's program size, which bounds the
	// per-byte cost of matching it (RE2 matching is linear in the text, with a
	// constant proportional to the program).
	maxProgInsts = 4000
)

// ErrInvalidRule wraps every load-time refusal.
var ErrInvalidRule = errors.New("cfgpredicate: invalid rule")

// opKind is a compiled predicate's operator.
type opKind uint8

const (
	opPresent opKind = iota + 1
	opAbsent
	opBlock
	opPath
	opAll
	opAny
	opNot
)

// matcher is a compiled pattern plus its matching-cost weight.
type matcher struct {
	re     *regexp.Regexp
	weight int64
}

// segment is one path-prefix element: a literal, or a wildcard glob.
type segment struct {
	literal string
	glob    *matcher // nil for a literal
}

// node is a compiled predicate.
type node struct {
	op       opKind
	pattern  *matcher // present / absent / block child pattern
	header   *matcher // block
	lacks    bool     // block: lacks (true) or has (false)
	every    bool     // block: every (true) or any (false)
	topLevel bool     // present / absent / block header scope
	ifNone   Verdict  // block with no matching header
	prefix   []segment
	value    *matcher // path (nil: any)
	kids     []*node
}

// Rule is a compiled, validated predicate rule. It is immutable and safe for
// concurrent use by any number of evaluations.
type Rule struct {
	id          string
	title       string
	dialects    []cfgparse.Dialect // nil: every dialect
	appliesWhen *node
	assert      *node
}

// ID returns the rule id.
func (r *Rule) ID() string { return r.id }

// Title returns the rule title ("" when the document gave none).
func (r *Rule) Title() string { return r.title }

// Dialects returns the dialects the rule is restricted to (nil: all). Fresh
// slice per call.
func (r *Rule) Dialects() []cfgparse.Dialect {
	if r.dialects == nil {
		return nil
	}
	return append([]cfgparse.Dialect(nil), r.dialects...)
}

// covers reports whether the rule applies to dialect d.
func (r *Rule) covers(d cfgparse.Dialect) bool {
	if r.dialects == nil {
		return true
	}
	for _, x := range r.dialects {
		if x == d {
			return true
		}
	}
	return false
}

// ─── document shapes ──────────────────────────────────────────────────────────

type ruleDoc struct {
	ID          string   `json:"id"`
	Title       string   `json:"title,omitempty"`
	Dialects    []string `json:"dialects,omitempty"`
	AppliesWhen *predDoc `json:"applies_when,omitempty"`
	Assert      *predDoc `json:"assert"`
}

type predDoc struct {
	Present *matchDoc `json:"present,omitempty"`
	Absent  *matchDoc `json:"absent,omitempty"`
	Block   *blockDoc `json:"block,omitempty"`
	Path    *pathDoc  `json:"path,omitempty"`
	All     []predDoc `json:"all,omitempty"`
	Any     []predDoc `json:"any,omitempty"`
	Not     *predDoc  `json:"not,omitempty"`
}

type matchDoc struct {
	Pattern  string `json:"pattern"`
	TopLevel bool   `json:"top_level,omitempty"`
}

type blockDoc struct {
	Header   string  `json:"header"`
	Has      *string `json:"has,omitempty"`
	Lacks    *string `json:"lacks,omitempty"`
	Match    string  `json:"match,omitempty"`
	TopLevel bool    `json:"top_level,omitempty"`
	IfNone   string  `json:"if_none,omitempty"`
}

type pathDoc struct {
	Prefix []string `json:"prefix"`
	Value  *string  `json:"value,omitempty"`
}

// ─── compile ─────────────────────────────────────────────────────────────────

// Compile parses and validates one rule document.
func Compile(doc []byte) (*Rule, error) {
	if len(doc) > MaxRuleBytes {
		return nil, invalid("", "rule document is %d bytes, limit %d", len(doc), MaxRuleBytes)
	}
	var rd ruleDoc
	if err := decodeStrict(doc, &rd); err != nil {
		return nil, invalid("", "%v", err)
	}
	return compileDoc(rd)
}

// CompileSet parses and validates a rule set: a JSON array of rule documents.
// Rule ids must be unique within the set. One invalid rule refuses the set.
func CompileSet(doc []byte) ([]*Rule, error) {
	if len(doc) > MaxSetBytes {
		return nil, invalid("", "rule set is %d bytes, limit %d", len(doc), MaxSetBytes)
	}
	var docs []json.RawMessage
	if err := decodeStrict(doc, &docs); err != nil {
		return nil, invalid("", "rule set must be a JSON array of rules: %v", err)
	}
	if len(docs) > MaxRulesPerSet {
		return nil, invalid("", "rule set has %d rules, limit %d", len(docs), MaxRulesPerSet)
	}
	seen := map[string]bool{}
	out := make([]*Rule, 0, len(docs))
	for i, raw := range docs {
		r, err := Compile(raw)
		if err != nil {
			return nil, fmt.Errorf("rule #%d: %w", i, err)
		}
		if seen[r.id] {
			return nil, invalid(r.id, "duplicate rule id in set")
		}
		seen[r.id] = true
		out = append(out, r)
	}
	return out, nil
}

func decodeStrict(doc []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the document")
	}
	return nil
}

func invalid(id, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if id != "" {
		return fmt.Errorf("%w %q: %s", ErrInvalidRule, id, msg)
	}
	return fmt.Errorf("%w: %s", ErrInvalidRule, msg)
}

// compiler carries the per-rule budgets while a document compiles.
type compiler struct {
	id       string
	patterns int
	preds    int
	forms    map[cfgparse.Form]bool // forms of the declared dialects (nil: undeclared)
}

func compileDoc(rd ruleDoc) (*Rule, error) {
	if !validID(rd.ID) {
		return nil, invalid("", "id must match [a-z0-9][a-z0-9._-]{0,127}")
	}
	if len(rd.Title) > 512 {
		return nil, invalid(rd.ID, "title longer than 512 bytes")
	}
	c := &compiler{id: rd.ID}
	r := &Rule{id: rd.ID, title: rd.Title}
	if rd.Dialects != nil {
		if len(rd.Dialects) == 0 {
			return nil, invalid(rd.ID, "dialects, when given, must name at least one dialect")
		}
		c.forms = map[cfgparse.Form]bool{}
		for _, s := range rd.Dialects {
			d, err := cfgparse.ParseDialect(s)
			if err != nil {
				return nil, invalid(rd.ID, "dialects: unknown dialect %q", s)
			}
			r.dialects = append(r.dialects, d)
			c.forms[cfgparse.FormOf(d)] = true
		}
	}
	if rd.Assert == nil {
		return nil, invalid(rd.ID, "assert is required")
	}
	var err error
	if r.assert, err = c.pred(rd.Assert, 1, "assert"); err != nil {
		return nil, err
	}
	if rd.AppliesWhen != nil {
		if r.appliesWhen, err = c.pred(rd.AppliesWhen, 1, "applies_when"); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func validID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && (c == '.' || c == '_' || c == '-'))
		if !ok {
			return false
		}
	}
	return true
}

// pred compiles one predicate node. where names its position for messages.
func (c *compiler) pred(p *predDoc, depth int, where string) (*node, error) {
	if depth > MaxPredicateDepth {
		return nil, invalid(c.id, "%s: predicates nest deeper than %d", where, MaxPredicateDepth)
	}
	c.preds++
	if c.preds > MaxPredicates {
		return nil, invalid(c.id, "more than %d predicates", MaxPredicates)
	}
	set := 0
	for _, b := range []bool{p.Present != nil, p.Absent != nil, p.Block != nil, p.Path != nil,
		p.All != nil, p.Any != nil, p.Not != nil} {
		if b {
			set++
		}
	}
	if set != 1 {
		return nil, invalid(c.id, "%s: a predicate must have exactly one of present, absent, block, path, all, any, not (has %d)", where, set)
	}
	switch {
	case p.Present != nil:
		return c.match(opPresent, p.Present, where+".present")
	case p.Absent != nil:
		return c.match(opAbsent, p.Absent, where+".absent")
	case p.Block != nil:
		return c.block(p.Block, where+".block")
	case p.Path != nil:
		return c.path(p.Path, where+".path")
	case p.Not != nil:
		kid, err := c.pred(p.Not, depth+1, where+".not")
		if err != nil {
			return nil, err
		}
		return &node{op: opNot, kids: []*node{kid}}, nil
	}
	op, list, name := opAll, p.All, "all"
	if p.Any != nil {
		op, list, name = opAny, p.Any, "any"
	}
	if len(list) == 0 || len(list) > MaxCombinatorArity {
		return nil, invalid(c.id, "%s.%s: needs 1..%d predicates, has %d", where, name, MaxCombinatorArity, len(list))
	}
	n := &node{op: op}
	for i := range list {
		kid, err := c.pred(&list[i], depth+1, where+"."+name+"["+strconv.Itoa(i)+"]")
		if err != nil {
			return nil, err
		}
		n.kids = append(n.kids, kid)
	}
	return n, nil
}

func (c *compiler) match(op opKind, m *matchDoc, where string) (*node, error) {
	re, err := c.regex(m.Pattern, where+".pattern")
	if err != nil {
		return nil, err
	}
	return &node{op: op, pattern: re, topLevel: m.TopLevel}, nil
}

func (c *compiler) block(b *blockDoc, where string) (*node, error) {
	if c.forms != nil && (c.forms[cfgparse.FormSet] || c.forms[cfgparse.FormJSON]) {
		return nil, invalid(c.id, "%s: block predicates read indented configurations, but the rule declares a set/JSON dialect", where)
	}
	hdr, err := c.regex(b.Header, where+".header")
	if err != nil {
		return nil, err
	}
	if (b.Has == nil) == (b.Lacks == nil) {
		return nil, invalid(c.id, "%s: exactly one of has or lacks is required", where)
	}
	n := &node{op: opBlock, header: hdr, topLevel: b.TopLevel, every: true, ifNone: VerdictNotApplicable}
	child, field := b.Has, ".has"
	if b.Lacks != nil {
		child, field, n.lacks = b.Lacks, ".lacks", true
	}
	if n.pattern, err = c.regex(*child, where+field); err != nil {
		return nil, err
	}
	switch b.Match {
	case "", "every":
	case "any":
		n.every = false
	default:
		return nil, invalid(c.id, "%s.match: must be \"every\" or \"any\"", where)
	}
	switch Verdict(b.IfNone) {
	case "":
	case VerdictPass, VerdictFail, VerdictNotApplicable:
		n.ifNone = Verdict(b.IfNone)
	default:
		return nil, invalid(c.id, "%s.if_none: must be pass, fail or not_applicable", where)
	}
	return n, nil
}

func (c *compiler) path(p *pathDoc, where string) (*node, error) {
	if c.forms != nil && c.forms[cfgparse.FormIndented] {
		return nil, invalid(c.id, "%s: path predicates read set/JSON configurations, but the rule declares an indented dialect", where)
	}
	if len(p.Prefix) == 0 || len(p.Prefix) > MaxPathSegments {
		return nil, invalid(c.id, "%s.prefix: needs 1..%d segments, has %d", where, MaxPathSegments, len(p.Prefix))
	}
	n := &node{op: opPath}
	for i, s := range p.Prefix {
		if s == "" || len(s) > 256 {
			return nil, invalid(c.id, "%s.prefix[%d]: segment must be 1..256 bytes", where, i)
		}
		if !strings.Contains(s, "*") {
			n.prefix = append(n.prefix, segment{literal: s})
			continue
		}
		parts := strings.Split(s, "*")
		for j := range parts {
			parts[j] = regexp.QuoteMeta(parts[j])
		}
		m, err := c.regex(`^`+strings.Join(parts, `.*`)+`$`, where+".prefix["+strconv.Itoa(i)+"]")
		if err != nil {
			return nil, err
		}
		n.prefix = append(n.prefix, segment{glob: m})
	}
	if p.Value != nil {
		m, err := c.regex(*p.Value, where+".value")
		if err != nil {
			return nil, err
		}
		n.value = m
	}
	return n, nil
}

// regex compiles one pattern under the per-rule caps.
func (c *compiler) regex(src, where string) (*matcher, error) {
	if src == "" {
		return nil, invalid(c.id, "%s: pattern is empty", where)
	}
	if len(src) > MaxPatternBytes {
		return nil, invalid(c.id, "%s: pattern is %d bytes, limit %d", where, len(src), MaxPatternBytes)
	}
	c.patterns++
	if c.patterns > MaxPatternsPerRule {
		return nil, invalid(c.id, "more than %d patterns", MaxPatternsPerRule)
	}
	parsed, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return nil, invalid(c.id, "%s: %v", where, err)
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return nil, invalid(c.id, "%s: %v", where, err)
	}
	if len(prog.Inst) > maxProgInsts {
		return nil, invalid(c.id, "%s: pattern compiles to %d instructions, limit %d", where, len(prog.Inst), maxProgInsts)
	}
	re, err := regexp.Compile(src)
	if err != nil {
		return nil, invalid(c.id, "%s: %v", where, err)
	}
	return &matcher{re: re, weight: 1 + int64(len(prog.Inst))/64}, nil
}
