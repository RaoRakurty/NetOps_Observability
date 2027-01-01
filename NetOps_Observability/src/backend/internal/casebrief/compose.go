// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"slices"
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
	group *group // the primary failure (primary.go); the lead is its first fact
	day   string // the date the current passage already gave
}

// Compose writes the brief. The same input always gives the same brief.
func Compose(in Input) Brief {
	c := &composer{in: in, facts: buildFacts(in.Observations, in.Linked)}
	b := Brief{Version: Version, Marker: c.marker()}
	if len(c.facts) == 0 || c.facts[0].Class == ClassPassed {
		c.empty(&b)
		b.Subject, b.Incident = b.Headline.Text, c.incident()
		return b
	}
	if in.Counter != nil {
		c.counter(&b)
		return b
	}
	if in.Shared == nil || !c.takeShared() {
		c.in.Shared, c.group = nil, selectPrimary(c.facts, in.Linked)
	}
	c.lead = c.facts[0]
	b.Headline = Line{Form: "event", Text: c.lossHeadline(c.lead.headline()), Facts: []string{c.lead.ID}}
	if p := c.path(); p != nil && p.DeniedBy != "" { // a device's own record is the strongest finding
		b.Headline.Text = fmt.Sprintf("%s denied %s traffic to %s", p.DeniedBy, p.Flow, p.Target)
	}
	if c.many() {
		b.Headline.Text = c.manyHeadline()
	}
	if targets := c.together(); targets != nil {
		b.Headline.Text = fmt.Sprintf("%d checks from %s failed at about the same time", len(targets), c.lead.source())
	}
	if c.in.Shared != nil {
		b.Headline.Form, b.Headline.Text = FormCause, c.sharedHeadline()
	}
	b.Finding, b.Now, b.Impact, b.Next, b.Ticket = c.finding(), c.now(), c.impact(), c.next(), c.ticket()
	b.Case = c.caseStatus()
	b.Subject, b.Location, b.Escalate, b.Incident = c.subject(b.Headline.Text), c.location(), c.escalate(), c.incident()
	b.Evidence, b.Boundary, b.Missing, b.Test = c.evidence(), c.boundary(), c.missing(), c.test()
	b.Executive = c.executive()
	p := c.describePrimary()
	b.Primary = &p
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
	if c.many() {
		names = append([]string{}, c.group.devices...)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	for _, f := range c.facts {
		switch f.Class {
		case ClassUser, ClassFailed, ClassDegraded, ClassPassed:
			seen[string(f.Class)+" "+f.Status] = true
		}
	}
	parts := []string{c.marker(), c.lead.Kind, strings.Join(names, ","), c.state(), strings.Join(sortedKeys(seen), ","), n.Owner, n.Check}
	if s := c.in.Shared; s != nil {
		parts = append(parts, s.Title, s.Certainty)
	}
	return strings.Join(parts, "|")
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
	b.Finding, b.Now = b.Now, Line{Form: "missing", Text: "Current state unknown.", Basis: "coverage"}
	b.Key = strings.Join([]string{c.marker(), "no evidence", c.in.FaultClaim}, "|")
	b.Impact = Line{Form: "missing", Text: "Not measured.", Basis: "coverage"}
	b.Next = Next{Owner: c.owner(), Check: "Confirm whether the case is still needed.", Text: c.owner() + ": confirm whether the case is still needed."}
	b.Ticket, b.Case = c.ticket(), c.caseStatus()
	b.Executive = []Line{{Form: "missing", Text: "This case holds no fault evidence.", Basis: "coverage"}, {Form: "missing", Text: "Its effect on services is unknown.", Basis: "impact"}}
	for _, f := range c.facts {
		b.Facts = append(b.Facts, *f)
	}
}

// FormCounter marks the lines of a case that only counts records.
const FormCounter = "counter"

// counter words the count of low-severity records. No record of it is a fault, so none leads.
func (c *composer) counter(b *Brief) {
	n := c.in.Counter
	line := func(form, text string) Line { return Line{Form: form, Text: text, Basis: "coverage"} }
	b.Headline = line(FormCounter, "Low-severity records counted in a busy period: no incident")
	b.Finding = line(FormCounter, fmt.Sprintf("Correlix counted %s on %s instead of opening a case for each. None of them is a fault by itself.", strings.ToLower(counted(n.Records, "low-severity record")), strings.ToLower(counted(n.Objects, "object"))))
	b.Now = line(FormCounter, "This count has no state to recover.")
	b.Impact = Line{Form: "missing", Text: "Not measured.", Basis: "impact"}
	b.Next = Next{Owner: c.owner(), Check: "No action is needed for this count", Text: c.owner() + ": no action is needed for this count. Work on the open cases of the same period."}
	b.Ticket, b.Case = c.ticket(), c.caseStatus()
	b.Executive = []Line{line(FormCounter, b.Headline.Text+"."), b.Finding, line(FormCounter, "No action is needed for this count.")}
	b.Subject, b.Incident = b.Headline.Text, c.incident()
	b.Key = strings.Join([]string{c.marker(), "counter"}, "|")
	for _, f := range c.facts {
		b.Facts = append(b.Facts, *f)
	}
}

func (f *Fact) headline() string {
	if IsFlap(f.Kind) {
		return f.flapHeadline()
	}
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

// finding states what the evidence establishes about the lead fact, and what it
// does not. Every source, count and time in it belongs to one fact.
func (c *composer) finding() Line {
	if c.in.Shared != nil {
		return c.sharedFinding()
	}
	if c.many() {
		c.day = c.group.from().UTC().Format("2 Jan")
		return c.manyFinding()
	}
	if c.lead.Kind == restart {
		return c.restartFinding()
	}
	if loadKinds[c.lead.Kind] {
		return c.loadFinding()
	}
	if IsFlap(c.lead.Kind) {
		return c.flapFinding()
	}
	if targets := c.together(); targets != nil {
		return c.togetherFinding(targets)
	}
	f := c.lead
	l := Line{Form: "finding", Facts: []string{f.ID}}
	var s string
	p := c.path()
	switch {
	case p != nil && p.DeniedBy != "":
		s = fmt.Sprintf("%s denied the connection from %s at %s UTC. %s from %s failed.", pick(p.DeniedRule != "", "Rule "+p.DeniedRule, "Its own policy"),
			p.DeniedSource, p.DeniedAt.UTC().Format("2 Jan 15:04:05"), counted(f.Count, "monitoring check"), f.source())
		c.day = p.DeniedAt.UTC().Format("2 Jan")
	case f.Class == ClassFailed && f.Count > 1:
		s = fmt.Sprintf("%s failed %s since %s.", f.sourceStart(), f.check(), c.clock(f.FirstAt))
	case f.Class == ClassFailed:
		s = fmt.Sprintf("%s failed %s at %s.", f.sourceStart(), f.check(), c.clock(f.LastAt))
	case f.Class == ClassDegraded && strings.Contains(f.headline(), "increased from"): // the headline has both numbers
		s = fmt.Sprintf("Measured by %s at %s.", f.source(), c.clock(f.LastAt))
	case f.Class == ClassDegraded && f.measured() != "":
		s = fmt.Sprintf("%s measured %s at %s.", f.sourceStart(), f.measured(), c.clock(f.LastAt))
	case f.Class == ClassChange:
		s = fmt.Sprintf("Recorded by %s at %s.", f.source(), c.clock(f.LastAt))
	case f.Count > 1 && len(f.Objects) == 1:
		s = fmt.Sprintf("Recorded %s by %s since %s.", times(f.Count), f.source(), c.clock(f.FirstAt))
	default:
		s = fmt.Sprintf("Recorded by %s at %s.", f.source(), c.clock(f.FirstAt))
	}
	if d := f.details(f.headline()); !Known(f.Kind) && d != "" {
		s += " Recorded details: " + d + "."
	} else if r := f.Details["reason"]; r != "" {
		s += " Reason given: " + strings.TrimRight(r, ".") + "."
	}
	if p != nil && p.DeniedBy == "" {
		if p.LastReply != "" && !p.Reached {
			s += fmt.Sprintf(" The last trace reply came from hop %d, %s, which does not locate the failure.", p.LastHop, p.LastReply)
		} else if p.Reached {
			s += " A trace reached the target while the check was failing."
		}
	}
	if c.in.CauseClaim != "confirmed" && c.other() == nil && f.term.Open != "" && (p == nil || p.DeniedBy == "" && !(p.LastReply != "" && !p.Reached)) {
		s += " " + c.open(f)
	}
	if o := c.other(); o != nil {
		if o.standing() {
			s += " " + c.beside(o)
		} else {
			s += fmt.Sprintf(" %s: %s at %s.", pick(linked(f, o, c.in.Linked), "Also recorded", pick(sharedDevice(f, o) != "", "On the same device", "Separate event")), lower(o.headline()), c.clock(o.LastAt))
		}
		l.Facts = append(l.Facts, o.ID)
	}
	l.Text = s
	return l
}

// check names the failed check by the service it tested, and how often it failed.
// Two services are two checks: their failures are not one check failing twice.
func (f *Fact) check() string {
	switch n := len(f.Services); {
	case n > 1:
		return "the checks of " + list(f.Services, 3)
	case n == 1 && f.Count > 1:
		return "the " + f.Services[0] + " check " + times(f.Count)
	case n == 1:
		return "the " + f.Services[0] + " check"
	case f.Count > 1:
		return "the check " + times(f.Count)
	}
	return "the check"
}

// open says what the event does not establish.
func (c *composer) open(f *Fact) string {
	if f.noState() {
		return f.newState()
	}
	s := f.fill(f.term.Open)
	if why, ok := strings.CutPrefix(s, "why "); ok {
		return "The reason " + why + " has not been established."
	}
	for _, q := range []string{"whether ", "which ", "where ", "who ", "what ", "how "} {
		if strings.HasPrefix(s, q) {
			return "It is not established " + s + "."
		}
	}
	return capital(s) + " has not been established."
}

// now is the condition at the last observation. It never says that a fault
// continues: the last observation is all that is known.
func (c *composer) now() Line {
	f := c.lead
	l := Line{Form: "state", Facts: []string{f.ID}}
	c.day = "" // a ticket opens with this line, so it carries its own date
	if c.many() {
		return c.manyNow()
	}
	if IsFlap(f.Kind) {
		return c.flapNow()
	}
	if p := c.checkBack(); p != nil && f.Status == "open" && f.failedAgainAfter().IsZero() && !c.in.RecoveryUnread && c.in.MergedInto == "" {
		said, id := c.serviceBack(f, p)
		l.Text, l.Facts = said, append(l.Facts, id)
		return l
	}
	var s string
	at := c.clock(f.LastAt)
	switch {
	case !f.failedAgainAfter().IsZero():
		c.day = "" // the earlier time comes first and carries the date
		s = fmt.Sprintf("Failed again after a recovery at %s.", c.clock(f.failedAgainAfter()))
		s += fmt.Sprintf(" Last failure at %s.", c.clock(f.LastAt))
	case f.Status == "recovered" && f.isCheck() && f.run != nil && f.run.Passes > 1:
		s = fmt.Sprintf("Recovered: the check passed %d times in a row, the last time at %s.", f.run.Passes, c.clock(f.RecoveredAt))
	case f.Status == "recovered" && f.isCheck():
		s = fmt.Sprintf("Recovered: the check passed again at %s.", c.clock(f.RecoveredAt))
	case f.Status == "recovered":
		s = fmt.Sprintf("Recovered at %s, reported by %s.", c.clock(f.RecoveredAt), f.source())
	case f.Status == "partial":
		s = fmt.Sprintf("Partly recovered: %s recovered; %s last reported the fault at %s and %s not recovered since.",
			names(f.back), names(f.open), c.clock(lastOf(f.open)), pick(len(f.open) == 1, "has", "have"))
	case f.Class == ClassFailed:
		s = fmt.Sprintf("Last failed check at %s.", at)
	case f.isCheck():
		s = fmt.Sprintf("Last measured at %s.", at)
	case c.otherReport(f) != nil:
		r := c.otherReport(f)
		l.Text = fmt.Sprintf("Last reported at %s. %s reported its recovery at %s. %s recorded none.", at, r.sourceStart(), c.clockSeconds(r.RecoveredAt), f.sourceStart())
		l.Facts = append(l.Facts, r.ID)
		return l
	case f.Status == "open" && f.noState() && f.failedAgainAfter().IsZero() && !c.in.RecoveryUnread && c.in.MergedInto == "":
		more, facts := c.afterRecovery(f)
		l.Text, l.Facts = pick(f.Details["state"] == "", "Unknown.", "Last recorded state: "+f.Details["state"]+", at "+at+".")+" No later state is recorded."+more, append(l.Facts, facts...)
		return l
	case f.Status == "open" && !f.neutral() && f.failedAgainAfter().IsZero() && c.in.Open && !c.in.RecoveryUnread && c.in.MergedInto == "":
		more, facts := c.afterRecovery(f)
		l.Text, l.Facts = fmt.Sprintf("No recovery has been recorded since %s.", at)+more, append(l.Facts, facts...)
		return l
	case f.Status == "open" && f.neutral() && f.Count == 1 && c.in.Open && c.in.MergedInto == "" && c.passedAfter(f) == nil:
		l.Text = "No later state is recorded." // the finding gives the only time there is
		return l
	default:
		s = fmt.Sprintf("Last reported at %s.", at)
	}
	if p := c.passedAfter(f); p != nil {
		s += fmt.Sprintf(" A check from %s passed at %s.", p.source(), c.clock(p.LastAt))
		l.Facts = append(l.Facts, p.ID)
	} else if f.Status == "open" && f.run != nil && !f.run.SilentSince.IsZero() && c.in.MergedInto == "" {
		s += " The check has sent no result since, so the present state is unknown."
	} else if f.Status == "open" && !f.neutral() || c.in.MergedInto != "" {
		s += " " + c.unknownNow(f)
	} else if f.Status == "open" {
		s += " No later state is recorded."
	}
	if r := c.recoveredBefore(f); r != nil {
		s += fmt.Sprintf(" Failures continued after %s came back at %s.", r.fill("{where}"), c.clock(r.RecoveredAt))
		l.Facts = append(l.Facts, r.ID)
	} else if r := c.recoveredSince(f); r != nil {
		s += fmt.Sprintf(" The %s %s recovered at %s.", midSentence(r.term.Noun), r.fill("[on {dev}]"), c.clock(r.RecoveredAt))
		l.Facts = append(l.Facts, r.ID)
	}
	more, facts := c.afterRecovery(f)
	l.Text = s + more
	l.Facts = append(l.Facts, facts...)
	return l
}

// afterRecovery adds what a passing check leaves open: a component that has not recovered,
// results that never arrived, and a check that keeps failing.
func (c *composer) afterRecovery(f *Fact) (s string, facts []string) {
	if c.in.MergedInto != "" {
		return "", nil
	}
	// An open fault leads the case, so a component that failed is the lead for as long as it
	// has not recovered, and the check that passes again is said beside it.
	if p := c.checkBack(); p != nil {
		said, id := c.serviceBack(f, p)
		s, facts = s+" "+said, append(facts, id)
	}
	if k := f.run; k != nil && f.Status == "recovered" {
		if !k.NoResultFrom.IsZero() {
			s += fmt.Sprintf(" No result arrived between %s and %s.", c.clock(k.NoResultFrom), c.clock(k.NoResultTo))
		}
		if k.Failures > 0 {
			s += fmt.Sprintf(" It failed %d times in %d minutes, so it may fail again.", k.Failures, int(k.Window.Minutes()))
		}
	}
	return s, facts
}

// serviceBack says which check came back, over which path, and which component did not:
// "partly recovered" alone names neither.
func (c *composer) serviceBack(f, p *Fact) (string, string) {
	check := strings.TrimSpace(list(p.Services, 2) + " check")
	s := fmt.Sprintf("The %s from %s recovered at %s.", check, p.source(), c.clockSeconds(p.RecoveredAt))
	switch r := c.in.Reroute; {
	case r != nil && r.Via != "":
		s += fmt.Sprintf(" A trace at %s reached the destination through %s instead of %s.", c.clockSeconds(r.At), r.Via, r.Away)
	case r != nil:
		s += fmt.Sprintf(" A trace at %s reached the destination without crossing %s.", c.clockSeconds(r.At), r.Away)
	default:
		s += " The path in use now is not verified."
	}
	return s + fmt.Sprintf(" Recovery of the %s %s remains unverified, so a ticket for this case is not resolved automatically.",
		midSentence(f.term.Noun), f.fill("[on {dev}]")), p.ID
}

// checkBack is a check that passes again while the component it is linked to, the lead of
// the case, has not reported its own recovery. Nil when there is none.
func (c *composer) checkBack() *Fact {
	if c.lead == nil || c.lead.isCheck() || c.lead.Status == "recovered" || !c.lead.awaits {
		return nil
	}
	for _, r := range c.facts {
		if r.isCheck() && r.Status == "recovered" && linked(c.lead, r, c.in.Linked) {
			return r
		}
	}
	return nil
}

// effect is what the checks measured, as the start of an impact sentence.
func (f *Fact) effect() string {
	switch {
	case f.Class == ClassFailed:
		return "Monitoring failed"
	case strings.HasSuffix(f.Kind, "_loss"):
		return "Packet loss was measured"
	case strings.HasPrefix(f.Kind, "synthetic_http_4xx"), strings.HasPrefix(f.Kind, "synthetic_http_5xx"):
		return "Error responses were measured"
	}
	return "Slow responses were measured"
}

func counted(n int, what string) string {
	words := []string{"", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"}
	if n > 0 && n < len(words) {
		return words[n] + " " + what + pick(n == 1, "", "s")
	}
	return fmt.Sprintf("%d %ss", n, what)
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

// midSentence lowers the first letter of a noun, but not of an abbreviation.
func midSentence(noun string) string {
	if len(noun) > 1 && noun[1] >= 'a' && noun[1] <= 'z' {
		return strings.ToLower(noun[:1]) + noun[1:]
	}
	return noun
}

// recoveredSince is a linked component that came back after the last bad check: what
// the check would show now is not known, but the recovery is.
func (c *composer) recoveredSince(f *Fact) *Fact {
	for _, r := range c.facts {
		if f.isCheck() && f.Status == "open" && r.Class == ClassFault && !r.isCheck() && r.Status == "recovered" && linked(f, r, c.in.Linked) {
			return r
		}
	}
	return nil
}

// otherReport is the same event of the same object, reported by a second source that also
// recorded a recovery after the first source's last report. It speaks for that source only.
func (c *composer) otherReport(f *Fact) *Fact {
	if f.Status != "open" || f.isCheck() || f.neutral() || c.in.RecoveryUnread || c.in.MergedInto != "" {
		return nil
	}
	for _, r := range c.facts {
		if r.Kind == f.Kind && r.Observer != f.Observer && r.Status == "recovered" && r.RecoveredAt.After(f.LastAt) &&
			slices.EqualFunc(r.Objects, f.Objects, func(a, b Object) bool { return a.Name == b.Name }) {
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
	case !c.in.Open && !f.failedAgainAfter().IsZero():
		return "The case closed with no later recovery recorded."
	case !c.in.Open:
		return "The case closed with no recovery recorded."
	case !f.failedAgainAfter().IsZero():
		return "No later recovery has been recorded."
	case f.isCheck():
		return "No subsequent result is available."
	}
	return "No recovery has been recorded since."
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
		if c.many() && c.group.has(f) {
			continue
		}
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
	users := "Customer impact has not been measured."
	switch c.in.ImpactRealUser {
	case "none_detected":
		users = "User-traffic measurements show no impact."
	case "indicator_detected":
		users = "User traffic also left its normal range."
	case "detected", "confirmed":
		users = "Errors were also measured on user traffic."
	}
	if c.lead.Class == ClassUser {
		return Line{Form: "impact", Text: "User traffic is affected: these errors were measured on it.", Facts: []string{c.lead.ID}}
	}
	if c.lead.Class == ClassFailed || c.lead.Class == ClassDegraded {
		from, ids := map[string]bool{}, []string{}
		for _, f := range c.facts {
			if f.Class == c.lead.Class && f.lookup("target") == c.lead.lookup("target") {
				from[f.Observer] = true
				ids = append(ids, f.ID)
			}
		}
		s := c.lead.effect() + " from one location."
		if len(from) > 1 {
			s = fmt.Sprintf("%s from %d locations: %s.", c.lead.effect(), len(from), list(sortedKeys(from), 3))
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
			s += " No link to this fault is established."
		} else {
			s += " " + users
		}
		return Line{Form: "impact", Text: s, Facts: []string{f.ID}}
	}
	if pass != nil {
		return Line{Form: "impact", Facts: []string{pass.ID},
			Text: fmt.Sprintf("No service failure measured: %s passed, last at %s. %s", pick(pass.Count == 1, "the check of "+pass.lookup("target"),
				fmt.Sprintf("%d checks of %s", pass.Count, pass.lookup("target"))), c.clock(pass.LastAt), users)}
	}
	switch c.in.ImpactRealUser {
	case "none_detected", "indicator_detected":
		return Line{Form: "impact", Text: users + " No active check covers this object.", Basis: "impact"}
	}
	return Line{Form: "missing", Text: "Not measured: no check or user traffic covers this object.", Basis: "impact"}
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
	if c.in.Shared != nil {
		return c.sharedNext()
	}
	if c.many() {
		return c.manyNext()
	}
	if c.together() != nil {
		return c.togetherNext()
	}
	check := f.term.Check
	if check == "" {
		check = "verify " + f.term.Verify
	}
	n := Next{Owner: c.owner(), Check: capital(f.fill(check)), Facts: []string{f.ID}}
	n.Text = n.Owner + ": " + f.fill(check) + "."
	for _, o := range strings.Split(f.term.Results, "; ") {
		if cond, then, ok := strings.Cut(f.fill(o), ": "); ok {
			n.Outcomes = append(n.Outcomes, Outcome{If: capital(cond), Then: capital(then)})
			n.Text += " " + capital(cond) + ": " + then + "."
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
	{"severity below critical", "no fault is confirmed and the severity is below critical"},
	{"no meaningful affected entity", "the case scope lists no affected device or service"},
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
		l.Text = "A ticket is open."
	case c.in.TicketState == "resolved":
		l.Text = "The ticket is resolved."
	case c.in.TicketState == "failed":
		l.Text = "Not created: the ticket system refused or could not be reached."
	case c.in.TicketPolicy == "open" && !c.in.Open:
		l.Text = "Not opened. The ticket policy allows one, but the case is closed."
	case c.in.TicketPolicy == "open":
		l.Text = "Eligible under the ticket policy. No ticket exists yet."
	case c.in.TicketPolicy == "hold" && !c.in.Open && reason != "":
		l.Text = "Not opened under the current policy: " + strings.TrimRight(reason, ".") + "."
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
				all = append(all, tunnelName(o.Name))
			}
			s += " (" + list(all, 6) + ")"
		}
		if m := f.measured(); m != "" && !strings.Contains(s, m) && !strings.Contains(s, "increased from") {
			s += ", " + m
		}
		if d := f.details(""); d != "" {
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
			if t := f.failedAgainAfter(); !t.IsZero() {
				s += "; recovered " + t.UTC().Format("15:04:05") + " UTC and failed again"
			} else if !f.neutral() && !f.noState() {
				s += "; no recovery recorded"
			}
		}
		out = append(out, Line{Form: "observation", Text: s + ".", Facts: []string{f.ID}})
	}
	return out
}

// reporters names every source that recorded the lead symptom, the lead's own first.
func (c *composer) reporters() []string {
	by := []string{c.lead.source()}
	for _, f := range c.facts {
		if f.Kind == c.lead.Kind && (f.headline() == c.lead.headline() || f.isCheck() && f.lookup("target") == c.lead.lookup("target")) {
			by = append(by, f.source())
		}
	}
	return unique(by)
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
		add(c.confirmation())
	case "suspected":
		add("The fault is suspected. No second, independent source has confirmed it.")
	default:
		if denied == "" {
			by, only := c.reporters(), " only"
			if len(by) > 1 {
				only = ""
			}
			add(fmt.Sprintf("Reported by %s%s.%s", list(by, 3), only, pick(c.lead.neutral(), "", " No independent source has confirmed a fault.")))
		}
	}
	switch {
	case !causeUnknown:
		add(c.in.CauseLine)
	case denied == "" && c.lead.term.Open != "":
		add(c.open(c.lead))
	}
	if denied != "" {
		out = append(out, Line{Form: "claim", Basis: "path",
			Text: fmt.Sprintf("%s denied the connection: its record matches the source, target, port and time of the failed check. Whether the policy is intended has not been established.", denied)})
	}
	for _, f := range c.facts[1:] {
		if c.many() && c.group.has(f) {
			continue // one failure, not two events to relate
		}
		if c.isDenial(f) || f.Class == ClassPassed || f.isCheck() && f.lookup("target") == c.lead.lookup("target") {
			continue
		}
		if at := c.crossed(f); at != "" && !linked(c.lead, f, c.in.Linked) {
			out = append(out, Line{Form: "relation", Basis: "path", Facts: []string{c.lead.ID, f.ID},
				Text: fmt.Sprintf("The trace crosses %s, so this and the event %q may be related. That is not proven.", at, f.headline())})
			break
		}
		if !linked(c.lead, f, c.in.Linked) {
			if d := sharedDevice(c.lead, f); d != "" {
				out = append(out, Line{Form: "relation", Facts: []string{c.lead.ID, f.ID},
					Text: fmt.Sprintf("The event %q is also on %s. It is not established that one caused the other.", f.headline(), d)})
				break
			}
			if linked(c.lead, f, c.in.WeaklyLinked) {
				out = append(out, Line{Form: "relation", Facts: []string{c.lead.ID, f.ID},
					Text: fmt.Sprintf("Only a shared label places the event %q in this case. No device, path or dependency connects the two.", f.headline())})
				break
			}
			out = append(out, Line{Form: "relation", Facts: []string{c.lead.ID, f.ID},
				Text: fmt.Sprintf("No shared device, path or dependency is recorded between this and the event %q.", f.headline())})
			break
		}
	}
	return out
}

// confirmation says what the two confirming sources each recorded.
func (c *composer) confirmation() string {
	if len(c.in.ConfirmedBy) != 2 {
		return "The fault is confirmed by two independent sources."
	}
	var by [2]*Fact
	for i, name := range c.in.ConfirmedBy {
		for _, f := range c.facts {
			if strings.EqualFold(f.Observer, name) && f.Class != ClassPassed {
				by[i] = f
				break
			}
		}
	}
	a, b := by[0], by[1]
	if a == nil || b == nil {
		return fmt.Sprintf("The fault is confirmed by two independent sources: %s and %s.", SourceName(c.in.ConfirmedBy[0]), SourceName(c.in.ConfirmedBy[1]))
	}
	what := fmt.Sprintf("%s (%s) and %s (%s)", a.source(), lower(a.headline()), b.source(), lower(b.headline()))
	if linked(a, b, c.in.Linked) || sharedDevice(a, b) != "" {
		return "The fault is confirmed by two independent, related observations: " + what + "."
	}
	// A pair nothing connects never gets here as confirmed (rca.SettleConfirmation).
	// What is left is an older record that does not say how it joined the two.
	return "The fault is confirmed by two independent sources: " + what + "."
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
	team := map[string]string{"NOC": "Network Operations", "Security": "Security Operations"}[c.owner()]
	if team == "" {
		team = c.owner()
	}
	who := f.fill(f.term.Plain)
	if o := f.term.Plain; !strings.HasPrefix(o, "{") {
		who = capital(who)
	}
	what := who + " " + f.fill(f.term.Does)
	ask := f.fill(f.term.Ask)
	if p := c.path(); p != nil && p.DeniedBy != "" {
		what = fmt.Sprintf("A security control, %s, blocked a monitored connection to %s", p.DeniedBy, p.Target)
		ask, team = "whether that policy is intended", orOwner(p.Next.Owner, team)
	}
	if c.many() {
		what = pick(len(c.group.devices) == 1, "SD-WAN edge "+list(c.group.devices, 1)+" lost ", "Several SD-WAN edges reported loss of ") + c.lostPlain()
		ask = "whether the edges reach their controllers and each other"
	}
	if c.in.Shared != nil {
		what, ask = c.sharedPlain()
	}
	first := what + "."
	if c.state() == "recovered" {
		first = fmt.Sprintf("%s and recovered at %s.", what, c.clock(c.recoveredAt()))
		if c.many() {
			first = fmt.Sprintf("%s. Every lost session recovered, the last at %s.", what, c.clock(c.recoveredAt()))
		}
	}

	users := "User-traffic measurements are unavailable, so customer impact remains unverified."
	switch c.in.ImpactRealUser {
	case "none_detected":
		users = "User-traffic measurements show no impact."
	case "indicator_detected":
		users = "User traffic also left its normal range; the effect on users is not confirmed."
	case "detected", "confirmed":
		users = "Users are affected."
	}
	extent := users
	switch {
	case f.Class == ClassUser:
		extent = "Users received errors or slow responses."
	case strings.HasPrefix(c.impact().Text, "No service failure measured"):
		extent = "Service checks still pass. " + users
	case f.Class == ClassFailed:
		extent = strings.SplitAfter(c.measuredImpact().Text, ".")[0] + " " + users
	}

	var last string
	switch {
	case c.in.MergedInto != "":
		last = "The work continues on " + c.in.MergedInto + "."
	case c.state() == "recovered" && c.in.CauseClaim == "confirmed":
		last = "Its cause is known."
	case c.state() == "recovered":
		last = fmt.Sprintf("%s Next action: %s should find out %s.", pick(c.in.CauseClaim == "possible" || c.in.CauseClaim == "likely", "The cause is not confirmed.", "The cause has not been determined."), team, askAfter(ask))
	case c.passedAfter(f) != nil:
		last = fmt.Sprintf("A later check passed, but recovery is not confirmed. Next action: %s should check %s.", team, ask)
	case c.in.RecoveryUnread:
		last = fmt.Sprintf("Whether it has recovered is unknown, because later records could not be read. Next action: %s should check %s.", team, ask)
	case f.neutral():
		last = fmt.Sprintf("Next action: %s should check %s.", team, ask)
	case f.noState() && f.Status == "open" && f.failedAgainAfter().IsZero() && c.checkBack() == nil:
		last = fmt.Sprintf("%s Next action: %s should check the current state of the %s and its recent changes.", f.newState(), team, midSentence(f.term.Noun))
	default:
		state := "No recovery has been recorded."
		switch {
		case !f.failedAgainAfter().IsZero():
			state = "It recovered and then failed again."
		case f.isCheck() && f.run != nil && !f.run.SilentSince.IsZero():
			state = "The check has stopped reporting, so the present state is unknown."
		case c.state() == "partial":
			state = "Part of it has recovered."
		case c.checkBack() != nil:
			state = "The service check recovered, but recovery of the fault itself is not verified."
		}
		last = fmt.Sprintf("%s Next action: %s should check %s.", state, team, ask)
	}
	facts := []string{f.ID}
	return []Line{{Form: "executive", Text: first, Facts: facts}, {Form: "executive", Text: extent, Facts: facts}, {Form: "executive", Text: last, Facts: facts}}
}

func orOwner(owner, team string) string {
	if owner == "Security" {
		return "Security Operations"
	}
	return team
}

// askAfter is the open question once the fault is over.
func askAfter(ask string) string {
	if strings.Contains(ask, "recovered") || strings.Contains(ask, "continues") {
		return "why it happened and whether it has happened before"
	}
	return ask
}

// Text is the first view as plain text, for surfaces with no layout.
func (b Brief) Text() string {
	parts := []string{}
	if b.Marker != "" {
		parts = append(parts, b.Marker+".")
	}
	parts = append(parts, b.Headline.Text+".", b.Finding.Text, b.Now.Text, "Impact: "+b.Impact.Text, "Next, "+b.Next.Text, "Ticket: "+b.Ticket.Text)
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
