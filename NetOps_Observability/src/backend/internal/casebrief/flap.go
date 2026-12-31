// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// flap.go — how a tunnel or a session that keeps going down is told (owner, 2026-12-31). The
// heading counts the losses only when their number and their time were recorded. Without both it
// says that instability is suspected. Whether the tunnel is up, down or unknown now is a line of
// its own: a report of instability establishes neither.

// flapNouns are the kinds counted from the losses of one session, and what flaps.
var flapNouns = map[string]string{"tunnel_flap": "tunnel", "bgp_peer_flap": "session"}

// IsFlap reports whether the kind is a count of the losses of one session or tunnel.
func IsFlap(kind string) bool { return flapNouns[kind] != "" }

// transports spells the transport names that are abbreviations. Any other name is the
// customer's own and is printed as configured.
var transports = map[string]string{"mpls": "MPLS", "lte": "LTE", "5g": "5G", "vsat": "VSAT", "dia": "DIA"}

func transportName(s string) string {
	if t := transports[strings.ToLower(s)]; t != "" {
		return t
	}
	return s
}

// tunnelEnd is one end of a tunnel: the address of the edge and the transport it uses.
type tunnelEnd struct{ address, transport string }

// tunnelEnds reads a tunnel id that names both ends, "<address>/<transport>|<address>/<transport>".
func tunnelEnds(id string) (a, b tunnelEnd, ok bool) {
	left, right, two := strings.Cut(id, "|")
	if !two || strings.Contains(right, "|") {
		return a, b, false
	}
	end := func(s string) (tunnelEnd, bool) {
		i := strings.LastIndex(s, "/")
		if i <= 0 || i == len(s)-1 {
			return tunnelEnd{}, false
		}
		return tunnelEnd{s[:i], transportName(s[i+1:])}, true
	}
	a, okA := end(left)
	b, okB := end(right)
	return a, b, okA && okB
}

// over names the transport of a tunnel: one name, or both when its ends use different ones.
func over(a, b tunnelEnd) string {
	if a.transport == b.transport {
		return a.transport
	}
	return a.transport + " to " + b.transport
}

// tunnelName writes such an id for a reader, "10.0.0.1 ↔ 10.0.0.2 (MPLS)", and leaves any other
// name as it is.
func tunnelName(id string) string {
	if a, b, ok := tunnelEnds(id); ok {
		return a.address + " ↔ " + b.address + " (" + over(a, b) + ")"
	}
	return id
}

// ends are the two ends of the fact's tunnel, when the evidence names them.
func (f *Fact) ends() (a, b tunnelEnd, ok bool) {
	if len(f.Objects) > 0 {
		if a, b, ok = tunnelEnds(f.Objects[0].Name); ok {
			return a, b, true
		}
	}
	return tunnelEnds(f.Details["tunnel"])
}

// losses is how often the session went down and in what time; ok is false when either is unknown.
func (f *Fact) losses() (n int, from time.Time, ok bool) {
	n, err := strconv.Atoi(f.Details["losses"])
	from, errAt := time.Parse(time.RFC3339Nano, f.Details["first_loss"])
	if err != nil || errAt != nil || n < 2 || !f.LastAt.After(from) {
		return 0, time.Time{}, false
	}
	return n, from, true
}

// lossKinds are the losses a flap is counted from.
var lossKinds = map[string]string{"controller_bfd_down": "tunnel_flap", "controller_tunnel_state": "tunnel_flap", "bgp_adjacency_change": "bgp_peer_flap"}

// flapFirst lets the count of the losses lead, when one of these losses would: "lost BFD" hides
// that the same tunnel was lost again and again. The reporter of that loss is preferred.
func flapFirst(facts []*Fact) {
	at := -1
	for i, f := range facts {
		if i == 0 || lossKinds[facts[0].Kind] != f.Kind || f.Details["peer"] != facts[0].Details["peer"] || !slices.ContainsFunc(f.Objects, func(o Object) bool {
			return slices.ContainsFunc(facts[0].Objects, func(l Object) bool { return o.Name == l.Name && o.Type == l.Type })
		}) {
			continue
		}
		if at < 0 || f.Observer == facts[0].Observer && facts[at].Observer != facts[0].Observer {
			at = i
		}
	}
	if at > 0 {
		f := facts[at]
		copy(facts[1:at+1], facts[:at])
		facts[0] = f
	}
}

func (f *Fact) flapHeadline() string {
	what := f.fill("BGP session[ to {peer}][ on {at}]")
	suspected := "Suspected instability of the " + what
	if f.Kind == "tunnel_flap" {
		what, suspected = f.unstableTunnel()
	}
	if n, from, ok := f.losses(); ok {
		return capital(fmt.Sprintf("%s flapped %s in %s", what, times(n), span(f.LastAt.Sub(from))))
	}
	return suspected
}

// unstableTunnel names the tunnel by its transport when both ends are known: the ends have a
// line of their own. Otherwise the tunnel's own name, or the device, is all there is.
func (f *Fact) unstableTunnel() (what, suspected string) {
	if a, b, ok := f.ends(); ok {
		return over(a, b) + " tunnel", "Suspected " + over(a, b) + " tunnel instability"
	}
	if len(f.Objects) > 0 && f.Objects[0].Type == "device" {
		on := " on " + f.Objects[0].Name
		return "tunnel" + on, "Suspected tunnel instability" + on
	}
	return "tunnel " + f.lookup("where"), "Suspected instability of tunnel " + f.lookup("where")
}

// flapReports are the lead and every other report of the same session: each end reports its own.
func (c *composer) flapReports() []*Fact {
	out := []*Fact{c.lead}
	for _, f := range c.facts {
		if f != c.lead && c.lead.sameEvent(f) {
			out = append(out, f)
		}
	}
	return out
}

// sameEvent: another source reported the same event of the same object.
func (f *Fact) sameEvent(o *Fact) bool {
	return f.Kind == o.Kind && f.Details["peer"] == o.Details["peer"] &&
		slices.EqualFunc(f.Objects, o.Objects, func(a, b Object) bool { return a.Name == b.Name && a.Type == b.Type })
}

// flapFinding is the line under the heading: the ends, who reported it, and what was counted.
func (c *composer) flapFinding() Line {
	f, noun := c.lead, flapNouns[c.lead.Kind]
	l := Line{Form: "finding"}
	var by []string
	for _, r := range c.flapReports() {
		by, l.Facts = append(by, r.source()), append(l.Facts, r.ID)
	}
	var s string
	if a, b, ok := f.ends(); ok {
		s = "Endpoints: " + a.address + " ↔ " + b.address + ". "
	}
	if n, from, ok := f.losses(); ok {
		s += fmt.Sprintf("Reported by %s. The %s went down %s between %s and %s, and came back in between.", list(by, 3), noun, times(n), c.clockSeconds(from), c.clockSeconds(f.LastAt))
	} else {
		s += fmt.Sprintf("Reported by %s at %s. How often the %s changed state, and for how long, was not recorded, so repeated flapping cannot be assessed.",
			list(by, 3), c.clock(f.FirstAt), noun)
	}
	if c.in.CauseClaim != "confirmed" {
		s += " The cause has not been determined."
	}
	for _, o := range c.facts[1:] {
		if o.Class == ClassFault && o.Status != "recovered" && !c.lead.sameEvent(o) && !weakKinds[o.Kind] {
			s += fmt.Sprintf(" %s: %s at %s.", pick(linked(f, o, c.in.Linked), "Also recorded", pick(sharedDevice(f, o) != "", "On the same device", "Separate event")), lower(o.headline()), c.clock(o.LastAt))
			l.Facts = append(l.Facts, o.ID)
			break
		}
	}
	l.Text = s
	return l
}

// flapNow says whether the session is up, down or unknown. "Down" is said only while the case is
// open: later, nothing shows that it stayed down.
func (c *composer) flapNow() Line {
	f, noun := c.lead, capital(flapNouns[c.lead.Kind])
	l := Line{Form: "state", Facts: []string{f.ID}}
	at := c.clock(f.LastAt)
	other := c.otherReport(f)
	switch {
	case f.Status == "recovered":
		c.day = ""
		l.Text = fmt.Sprintf("%s up when last reported, at %s. No later loss is recorded.", noun, c.clock(f.RecoveredAt))
	case c.in.MergedInto != "" || c.in.RecoveryUnread:
		l.Text = fmt.Sprintf("%s state unknown. It was last reported down at %s. %s", noun, at, c.unknownNow(f))
	case other != nil:
		l.Text = fmt.Sprintf("%s state unknown. %s last reported it down at %s, and %s reported it up at %s.", noun, f.sourceStart(), at, other.source(), c.clockSeconds(other.RecoveredAt))
		l.Facts = append(l.Facts, other.ID)
	case c.in.Open:
		l.Text = fmt.Sprintf("%s down when last reported, at %s. No recovery observation is recorded.", noun, at)
	default:
		l.Text = fmt.Sprintf("%s state unknown. It was last reported down at %s, and no recovery observation is recorded.", noun, at)
	}
	more, facts := c.afterRecovery(f)
	l.Text += more
	l.Facts = append(l.Facts, facts...)
	return l
}

// Closure is how the case ended, as the engine recorded it when it closed the case.
type Closure struct {
	At time.Time
	// Reason is quiet (no new report for Quiet) or limit (the most open cases was reached); any
	// other value reads "not recorded".
	Reason string
	Quiet  time.Duration
}

// caseStatus says why the case ended, and nothing while it is open. That is not why it has no ticket, and it is not a recovery.
func (c *composer) caseStatus() Line {
	l := Line{Form: "case", Basis: "lifecycle"}
	switch {
	case c.in.MergedInto != "":
		l.Text = "Merged into " + c.in.MergedInto + "."
	case c.in.Open:
		return Line{}
	default:
		day := c.day
		c.day = ""
		l.Text = "Closed"
		if !c.in.Closure.At.IsZero() {
			l.Text += " at " + c.clock(c.in.Closure.At)
		}
		c.day = day
		ended := c.lead != nil && c.state() == "recovered"
		switch q := c.in.Closure; {
		case q.Reason == "quiet" && q.Quiet > 0:
			l.Text += ": nothing new was reported for " + span(q.Quiet) + "." + pick(ended, "", " That does not show that the fault ended.")
		case q.Reason == "limit":
			l.Text += ": the limit of open cases was reached. That does not show that the fault ended."
		default:
			l.Text += ". The reason for closing was not recorded."
		}
	}
	return l
}
