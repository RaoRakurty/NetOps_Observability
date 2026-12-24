// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

// compose.go — the sentence forms. Each form takes one fact (or states the
// absence of one) and returns one Line. No form reads a case-wide total.

type composer struct {
	in    Input
	facts []*Fact
	lead  *Fact
	day   string // the date the current passage already gave
}

// Compose writes the brief. The same input always gives the same brief.
func Compose(in Input) Brief {
	c := &composer{in: in, facts: buildFacts(in.Observations)}
	b := Brief{Version: Version, Marker: c.marker()}
	if len(c.facts) == 0 || c.facts[0].Class == ClassPassed {
		c.empty(&b)
		return b
	}
	c.lead = c.facts[0]
	b.Headline = Line{Form: "event", Text: c.lead.headline(), Facts: []string{c.lead.ID}}
	b.Now, b.Impact, b.Next, b.Ticket = c.now(), c.impact(), c.next(), c.ticket()
	b.Evidence, b.Boundary, b.Missing, b.Test = c.evidence(), c.boundary(), c.missing(), c.test()
	b.Executive = c.executive()
	for _, f := range c.facts {
		b.Facts = append(b.Facts, *f)
	}
	b.Key = c.key(b.Next)
	return b
}

func (c *composer) key(n Next) string {
	names := []string{}
	for _, o := range c.lead.Objects {
		names = append(names, o.Name)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	for _, f := range c.facts {
		switch f.Class {
		case ClassUser, ClassFailed, ClassDegraded, ClassPassed:
			seen[string(f.Class)+" "+f.Status] = true
		}
	}
	return strings.Join([]string{c.marker(), c.lead.Kind, strings.Join(names, ","), c.lead.Status,
		strings.Join(sortedKeys(seen), ","), n.Owner, n.Check}, "|")
}

func (c *composer) marker() string {
	switch {
	case c.in.MergedInto != "":
		return "Merged into " + c.in.MergedInto
	case c.in.Internal:
		return "Internal monitoring check, not a customer service"
	case c.in.Validation:
		return "Validation exercise"
	}
	return ""
}

// empty is the honest brief of a case with no fault evidence to read.
func (c *composer) empty(b *Brief) {
	b.Headline = Line{Form: "missing", Text: "No fault is recorded in this case", Basis: "coverage"}
	b.Now = Line{Form: "missing", Text: "Its evidence is empty or no longer stored.", Basis: "coverage"}
	if c.in.FaultClaim == "suspected" || c.in.FaultClaim == "confirmed" {
		// The case did record a fault; only the rows behind it are gone.
		b.Headline.Text = "A fault was recorded, but its evidence is not available"
		b.Now.Text = "What failed and its current state can't be read from this case."
	}
	b.Key = strings.Join([]string{c.marker(), "no evidence", c.in.FaultClaim}, "|")
	b.Impact = Line{Form: "missing", Text: "Not measured.", Basis: "coverage"}
	b.Next = Next{Owner: c.owner(), Check: "Confirm whether the case is still needed.", Text: c.owner() + ": confirm whether the case is still needed."}
	b.Ticket = c.ticket()
	b.Executive = []Line{{Form: "missing", Text: "This case holds no fault evidence.", Basis: "coverage"}, {Form: "missing", Text: "No effect on a service was measured.", Basis: "impact"}}
	for _, f := range c.facts {
		b.Facts = append(b.Facts, *f)
	}
}

func (f *Fact) headline() string {
	t := f.term.Fault
	if len(f.Objects) > 1 && f.term.Many != "" && len(f.open) != 1 {
		t = f.term.Many
	}
	if strings.HasPrefix(t, "{") && !strings.HasPrefix(t, "{label}") {
		return f.fill(t) // it starts with a name, which keeps its own spelling
	}
	return capital(f.fill(t))
}

// ── the first view ───────────────────────────────────────────────────────────

// now states the lead fact's last known condition and when it was last seen. It
// never says that a fault continues: the last observation is all that is known.
func (c *composer) now() Line {
	f := c.lead
	l := Line{Form: "state", Facts: []string{f.ID}}
	var s string
	at := c.clock(f.LastAt)
	switch {
	case f.Status == "recovered" && f.isCheck():
		s = fmt.Sprintf("The check passed again at %s.", c.clock(f.RecoveredAt))
	case f.Status == "recovered":
		s = fmt.Sprintf("Recovered at %s, reported by %s.", c.clock(f.RecoveredAt), f.source())
	case f.Status == "partial":
		s = fmt.Sprintf("%s recovered. %s last reported trouble at %s and %s not recovered since.",
			names(f.back), names(f.open), c.clock(lastOf(f.open)), pick(len(f.open) == 1, "has", "have"))
	case f.Class == ClassFailed && f.Count > 1:
		s = fmt.Sprintf("%s failed the check %s, last at %s.", f.sourceStart(), times(f.Count), at)
	case f.Class == ClassFailed:
		s = fmt.Sprintf("%s failed the check at %s.", f.sourceStart(), at)
	case f.Class == ClassDegraded && f.measured() != "":
		s = fmt.Sprintf("%s measured %s at %s.", f.sourceStart(), f.measured(), at)
	case f.Class == ClassChange:
		s = fmt.Sprintf("Recorded by %s at %s.", f.source(), at)
	case f.Count > 1 && len(f.Objects) == 1:
		s = fmt.Sprintf("%s reported it %s, last at %s.", f.sourceStart(), times(f.Count), at)
	default:
		s = fmt.Sprintf("%s reported it at %s.", f.sourceStart(), at)
	}
	if !Known(f.Kind) && f.details() != "" {
		s += " Details: " + f.details() + "."
	}
	if p := c.passedAfter(f); p != nil {
		s += fmt.Sprintf(" A check from %s passed at %s.", p.source(), c.clock(p.LastAt))
		l.Facts = append(l.Facts, p.ID)
	} else if f.Status == "open" && !f.neutral() {
		s += " " + c.unknownNow(f)
	} else if f.Status == "open" && !Known(f.Kind) {
		s += " Its current state is unknown."
	}
	if r := c.recoveredBefore(f); r != nil {
		s += fmt.Sprintf(" Trouble continued after %s came back at %s.", r.fill("{where}"), c.clock(r.RecoveredAt))
		l.Facts = append(l.Facts, r.ID)
	}
	if p := c.path(); p != nil {
		switch {
		case p.DeniedBy != "":
			s += fmt.Sprintf(" %s recorded that it denied this connection at %s.", p.DeniedBy, c.clock(p.DeniedAt))
		case p.LastReply != "" && !p.Reached:
			s += fmt.Sprintf(" The last trace reply came from hop %d, %s. Where the traffic stops is not known.", p.LastHop, p.LastReply)
		case p.Reached:
			s += " A trace reached the target while the check was failing."
		}
	}
	if o := c.other(); o != nil {
		s += fmt.Sprintf(" %s: %s at %s.", pick(linked(f, o, c.in.Linked), "Also", "Separately"), lower(o.headline()), c.clock(o.LastAt))
		l.Facts = append(l.Facts, o.ID)
	}
	l.Text = s
	return l
}

// recoveredBefore is a component that came back while the lead check or traffic
// was still bad: the component's recovery did not restore the service.
func (c *composer) recoveredBefore(f *Fact) *Fact {
	if !f.isCheck() && f.Class != ClassTraffic && f.Class != ClassUser {
		return nil
	}
	for _, r := range c.facts {
		if r.Class == ClassFault && !r.isCheck() && r.Status == "recovered" && f.LastAt.After(r.RecoveredAt) {
			return r
		}
	}
	return nil
}

func (c *composer) unknownNow(f *Fact) string {
	switch {
	case c.in.MergedInto != "":
		return "This case was merged into " + c.in.MergedInto + "."
	case c.in.RecoveryUnread:
		return "Later recovery records could not be read."
	case !c.in.Open:
		return "The case closed with no recovery recorded."
	case f.isCheck():
		return "Current state unknown: no later result."
	}
	return "No recovery recorded since."
}

// passedAfter finds a passed check of the same target after the fact's last
// failure: the two results disagree, or the service came back.
func (c *composer) passedAfter(f *Fact) *Fact {
	if !f.isCheck() || f.Status == "recovered" {
		return nil
	}
	for _, p := range c.facts {
		if p.Class == ClassPassed && p.lookup("target") == f.lookup("target") && p.LastAt.After(f.FirstAt) {
			return p
		}
	}
	return nil
}

// path is the measured path when the lead fact is the check it belongs to.
func (c *composer) path() *Path {
	if c.in.Path == nil || !c.lead.isCheck() || c.in.MergedInto != "" {
		return nil
	}
	return c.in.Path
}

// isDenial: the fact is the very record that names the path's failure point.
func (c *composer) isDenial(f *Fact) bool {
	p := c.path()
	if p == nil || p.DeniedRecord == "" {
		return false
	}
	for _, id := range f.EvidenceIDs {
		if id == p.DeniedRecord {
			return true
		}
	}
	return false
}

// other is the strongest second fact worth a sentence: another fault, not
// recovered, that the impact line does not already state.
func (c *composer) other() *Fact {
	for _, f := range c.facts[1:] {
		if f.Class == ClassFault && f.Status != "recovered" && !c.isDenial(f) && !(weakKinds[f.Kind] && f.severity < 2 && linked(c.lead, f, c.in.Linked)) {
			return f
		}
	}
	return nil
}

// impact states what was measured on users or checks, and only that.
func (c *composer) impact() Line {
	l := c.measuredImpact()
	if s := list(c.in.Services, 2); s != "" && !strings.Contains(c.lead.headline(), s) {
		l.Text += " Service in scope: " + s + "."
	}
	return l
}

func (c *composer) measuredImpact() Line {
	users := "Real users not measured."
	switch c.in.ImpactRealUser {
	case "none_detected":
		users = "No impact seen in real user traffic."
	case "indicator_detected":
		users = "Real traffic also moved away from normal."
	case "detected", "confirmed":
		users = "Errors were also measured on real user traffic."
	}
	if c.lead.Class == ClassUser {
		return Line{Form: "impact", Text: "Real user traffic is affected: these errors were measured on it.", Facts: []string{c.lead.ID}}
	}
	if c.lead.Class == ClassFailed || c.lead.Class == ClassDegraded {
		from, ids := map[string]bool{}, []string{}
		for _, f := range c.facts {
			if f.Class == c.lead.Class && f.lookup("target") == c.lead.lookup("target") {
				from[f.Observer] = true
				ids = append(ids, f.ID)
			}
		}
		s := "Seen from one location."
		if len(from) > 1 {
			s = fmt.Sprintf("Seen from %d locations: %s.", len(from), list(sortedKeys(from), 3))
		}
		return Line{Form: "impact", Text: s + " " + users, Facts: ids}
	}
	var fails, slow, pass *Fact
	for _, f := range c.facts {
		switch {
		case f.Class == ClassUser:
			return Line{Form: "impact", Text: fmt.Sprintf("%s, measured at %s.", f.headline(), c.clock(f.LastAt)), Facts: []string{f.ID}}
		case f.Class == ClassFailed && fails == nil:
			fails = f
		case f.Class == ClassDegraded && slow == nil:
			slow = f
		case f.Class == ClassPassed && pass == nil:
			pass = f
		}
	}
	for _, f := range []*Fact{fails, slow} {
		if f == nil {
			continue
		}
		s := fmt.Sprintf("%s at %s.", f.headline(), c.clock(f.LastAt))
		if f.Status == "recovered" {
			s = fmt.Sprintf("%s at %s, then the check passed at %s.", f.headline(), c.clock(f.LastAt), c.clock(f.RecoveredAt))
		}
		if !linked(c.lead, f, c.in.Linked) {
			s += " Link to this fault not proven."
		} else {
			s += " " + users
		}
		return Line{Form: "impact", Text: s, Facts: []string{f.ID}}
	}
	if pass != nil {
		return Line{Form: "impact", Facts: []string{pass.ID},
			Text: fmt.Sprintf("None seen: %s passed, last at %s. %s", pick(pass.Count == 1, "the check of "+pass.lookup("target"),
				fmt.Sprintf("%d checks of %s", pass.Count, pass.lookup("target"))), c.clock(pass.LastAt), users)}
	}
	switch c.in.ImpactRealUser {
	case "none_detected", "indicator_detected":
		return Line{Form: "impact", Text: users + " No check covers it.", Basis: "impact"}
	}
	return Line{Form: "missing", Text: "Not measured. No check or user traffic covers it.", Basis: "impact"}
}

func (c *composer) owner() string {
	if c.in.Owner == "" {
		return "NOC"
	}
	return c.in.Owner
}

func (c *composer) next() Next {
	f := c.lead
	if c.in.MergedInto != "" {
		t := "continue on " + c.in.MergedInto
		return Next{Owner: c.owner(), Check: capital(t), Text: c.owner() + ": " + t + ".", Facts: []string{f.ID}}
	}
	if p := c.path(); p != nil && p.Next.Check != "" && f.Status == "open" {
		n := p.Next
		n.Facts = []string{f.ID}
		return n
	}
	n := Next{Owner: c.owner(), Check: capital(f.fill(f.term.Check)), Facts: []string{f.ID}}
	n.Text = n.Owner + ": " + f.fill(f.term.Check) + "."
	for _, side := range []string{f.term.OK, f.term.Bad} {
		for _, o := range strings.Split(side, "; ") {
			if cond, then, ok := strings.Cut(f.fill(o), ": "); ok {
				n.Outcomes = append(n.Outcomes, Outcome{If: capital(cond), Then: capital(then)})
				n.Text += " " + capital(cond) + ": " + then + "."
			}
		}
	}
	return n
}

// policyWords says a policy reason without the engine's words. The policy is
// not changed: an unknown reason is printed as the policy wrote it.
var policyWords = []struct{ has, say string }{
	{"validation scenario", "this is a validation exercise"},
	{"undetermined", "no cause is supported by the evidence yet"},
	{"low authority", "one check source is not enough"},
	{"single active-probe", "one check source is not enough"},
	{"severity below critical", "the fault is suspected and its severity is below critical"},
	{"no meaningful affected entity", "the evidence names no affected device or service"},
	{"internal monitoring only", "only internal monitoring is affected"},
	{"ticketing policy disabled", "the ticket policy is switched off"},
	{"below policy threshold", "the fault is not certain enough for this policy"},
}

func (c *composer) ticket() Line {
	l := Line{Form: "policy", Basis: "policy"}
	reason := strings.TrimSpace(c.in.TicketReason)
	for _, p := range policyWords {
		if strings.Contains(reason, p.has) {
			reason = p.say
			break
		}
	}
	switch {
	case c.in.MergedInto != "":
		l.Text = "Handled on " + c.in.MergedInto + "."
	case c.in.TicketState == "opened":
		l.Text = "Open."
	case c.in.TicketState == "resolved":
		l.Text = "Resolved."
	case c.in.TicketState == "failed":
		l.Text = "Not created: the ticket system refused or could not be reached."
	case c.in.TicketPolicy == "open":
		l.Text = "The policy allows a ticket. None exists yet."
	case c.in.TicketPolicy == "hold" && reason != "":
		l.Text = "Held by policy: " + strings.TrimRight(reason, ".") + "."
	case c.in.TicketPolicy == "hold":
		l.Text = "Held by policy."
	default:
		l.Text = "Not evaluated."
	}
	return l
}

// ── the engineer's view ──────────────────────────────────────────────────────

func (c *composer) evidence() []Line {
	var out []Line
	for _, f := range c.facts {
		when := f.FirstAt.UTC().Format("2006-01-02 15:04:05") + " UTC"
		if f.LastAt.Sub(f.FirstAt) >= 1e9 {
			when += " to " + f.LastAt.UTC().Format("15:04:05") + " UTC"
		}
		s := fmt.Sprintf("%s, %s: %s", when, f.source(), lower(f.headline()))
		if len(f.Objects) > 1 {
			var all []string
			for _, o := range f.Objects {
				all = append(all, o.Name)
			}
			s += " (" + list(all, 6) + ")"
		}
		if m := f.measured(); m != "" && !strings.Contains(s, m) {
			s += ", " + m
		}
		if d := f.details(); d != "" {
			s += "; recorded " + d
		}
		if f.Count > 1 {
			s += fmt.Sprintf("; %d observations", f.Count)
		}
		switch f.Status {
		case "recovered":
			s += "; recovered " + f.RecoveredAt.UTC().Format("15:04:05") + " UTC"
		case "partial":
			s += "; " + names(f.back) + " recovered, " + names(f.open) + " did not"
		case "open":
			if !f.neutral() {
				s += "; no recovery recorded"
			}
		}
		out = append(out, Line{Form: "observation", Text: s + ".", Facts: []string{f.ID}})
	}
	return out
}

func (c *composer) boundary() []Line {
	var out []Line
	add := func(s string) { out = append(out, Line{Form: "claim", Text: s, Basis: "claims"}) }
	denied := ""
	if p := c.path(); p != nil {
		denied = p.DeniedBy
	}
	causeUnknown := c.in.CauseLine == "" || c.in.CauseClaim == "possible" && restates(c.in.Cause, c.lead.headline())
	switch c.in.FaultClaim {
	case "confirmed":
		if len(c.in.ConfirmedBy) == 2 {
			add(fmt.Sprintf("The fault is confirmed by two independent sources: %s and %s.", c.in.ConfirmedBy[0], c.in.ConfirmedBy[1]))
		} else {
			add("The fault is confirmed by two independent sources.")
		}
	case "suspected":
		add("The fault is suspected. No second, independent source has confirmed it.")
	default:
		// A device's own deny record says more than "observed"; it follows below.
		if denied == "" && causeUnknown {
			add("The event was observed. Why it happened is not known.")
		} else if denied == "" {
			add("The event was observed. No fault is confirmed.")
		}
	}
	switch {
	case !causeUnknown:
		add(c.in.CauseLine)
	case denied == "" && (c.in.FaultClaim == "confirmed" || c.in.FaultClaim == "suspected"):
		add("Why it happened is not known.")
	}
	if denied != "" {
		out = append(out, Line{Form: "claim", Basis: "path",
			Text: fmt.Sprintf("%s blocked the connection: its own record matches the source, target, port and time of the failed check. Who changed the rule, and when, is not recorded here.", denied)})
	}
	for _, f := range c.facts[1:] {
		if c.isDenial(f) || f.Class == ClassPassed || f.isCheck() && f.lookup("target") == c.lead.lookup("target") {
			continue
		}
		if at := c.crossed(f); at != "" && !linked(c.lead, f, c.in.Linked) {
			out = append(out, Line{Form: "relation", Basis: "path", Facts: []string{c.lead.ID, f.ID},
				Text: fmt.Sprintf("The trace crosses %s, so this and the event %q may be related. That is not proven.", at, f.headline())})
			break
		}
		if !linked(c.lead, f, c.in.Linked) {
			out = append(out, Line{Form: "relation", Facts: []string{c.lead.ID, f.ID},
				Text: fmt.Sprintf("No shared device, path or dependency is recorded between this and the event %q.", f.headline())})
			break
		}
	}
	return out
}

// restates reports that a cause only repeats the symptom in other words.
func restates(cause, headline string) bool {
	h := strings.ToLower(headline)
	hits, n := 0, 0
	for _, w := range strings.Fields(strings.ToLower(cause)) {
		if len(w) < 3 {
			continue
		}
		n++
		if strings.Contains(h, strings.Trim(w, "().,/")) {
			hits++
		}
	}
	return n == 0 || hits*2 >= n
}

// missing lists the evidence the case lacks. A reason that is already a sentence
// is printed as it is; "only one source" is left out, because boundary() says it.
func (c *composer) missing() []Line {
	var out []Line
	for _, m := range c.in.Missing {
		if len(out) == 4 {
			break
		}
		sentence := strings.HasSuffix(m, ".")
		if sentence && strings.HasSuffix(m, "independent source is needed to confirm.") && c.in.FaultClaim != "confirmed" {
			continue
		}
		if !sentence {
			if r := []rune(m); len(r) > 1 && unicode.IsUpper(r[0]) && unicode.IsLower(r[1]) {
				r[0] = unicode.ToLower(r[0])
				m = string(r)
			}
			m = "Not available: " + m + "."
		}
		out = append(out, Line{Form: "missing", Text: m, Basis: "coverage"})
	}
	return out
}

// crossed names the fact's device when the measured path went through it.
func (c *composer) crossed(f *Fact) string {
	if p := c.path(); p != nil {
		for _, d := range p.Crossed {
			for _, o := range f.Objects {
				if strings.EqualFold(d, o.Name) || strings.EqualFold(d, o.Device) {
					return d
				}
			}
		}
	}
	return ""
}

func (c *composer) test() Line {
	if c.path() != nil {
		return Line{} // the path is measured; what is left to test is the next check
	}
	for _, f := range c.facts[1:] {
		check, fault := f, c.lead
		if c.lead.isCheck() {
			check, fault = c.lead, f
		}
		if check.isCheck() && check.Class != ClassPassed && fault.Class == ClassFault && !linked(check, fault, c.in.Linked) {
			return Line{Form: "test", Facts: []string{check.ID, fault.ID},
				Text: fmt.Sprintf("Trace the path from %s to %s. If it crosses %s, the two events may be related. If not, treat them as separate faults.",
					check.source(), check.lookup("target"), fault.lookup("where"))}
		}
	}
	// With one fault, the first check is the deciding test: say it once.
	return Line{}
}

// ── the executive's view ─────────────────────────────────────────────────────

func (c *composer) executive() []Line {
	c.day = "" // its own passage
	f := c.lead
	what := f.fill(f.term.Plain)
	first, second := "", ""
	switch {
	case f.Status == "recovered":
		first = fmt.Sprintf("%s had a fault and recovered at %s.", capital(what), c.clock(f.RecoveredAt))
	case f.Class == ClassFailed:
		first = fmt.Sprintf("%s failed.", capital(what))
	case f.Class == ClassDegraded:
		first = fmt.Sprintf("%s showed slower or incomplete responses.", capital(what))
	case f.Class == ClassUser:
		first = fmt.Sprintf("Users of %s received errors or slow responses.", what)
	case f.Class == ClassFault && !f.neutral():
		first = fmt.Sprintf("%s has a reported fault.", capital(what))
	default:
		first = fmt.Sprintf("An event on %s is under review.", what)
	}
	switch imp := c.impact(); {
	case f.Class == ClassUser:
	case c.in.ImpactRealUser == "confirmed" || c.in.ImpactRealUser == "detected":
		first += " Users are affected."
	case strings.HasPrefix(imp.Text, "None seen"):
		first += " Service checks still pass."
	default:
		first += " The effect on users has not been measured."
	}
	switch {
	case c.in.MergedInto != "":
		second = "The work continues on " + c.in.MergedInto + "."
	case f.Status == "recovered":
		second = "Remaining risk: it may return, because why it happened is not known."
		if c.in.CauseClaim == "confirmed" {
			second = "Its cause is known."
		}
	case c.passedAfter(f) != nil:
		second = "A later check passed. Whether the fault is over is not confirmed."
	case f.Class == ClassUser:
		second = "It has not been seen to recover."
	case f.neutral():
		second = capital("remaining risk: " + f.fill(f.term.Risk) + ".")
	default:
		second = "It has not been seen to recover. Remaining risk: " + f.fill(f.term.Risk) + "."
	}
	return []Line{{Form: "executive", Text: first, Facts: []string{f.ID}}, {Form: "executive", Text: second, Facts: []string{f.ID}}}
}

// Text is the first view as plain text, for surfaces with no layout.
func (b Brief) Text() string {
	parts := []string{}
	if b.Marker != "" {
		parts = append(parts, b.Marker+".")
	}
	parts = append(parts, b.Headline.Text+".", b.Now.Text, "Impact: "+b.Impact.Text, "Next, "+b.Next.Text, "Ticket: "+b.Ticket.Text)
	return strings.Join(parts, " ")
}

func lastOf(ms []member) (t time.Time) {
	for _, m := range ms {
		if m.last.After(t) {
			t = m.last
		}
	}
	return t
}

func pick(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// lower makes a sentence start fit mid-sentence, leaving names and acronyms.
func lower(s string) string {
	w, _, _ := strings.Cut(s, " ")
	for _, r := range w[min(1, len(w)):] {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return s
		}
	}
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
