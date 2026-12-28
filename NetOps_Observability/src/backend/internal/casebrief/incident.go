// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"strconv"
	"strings"
)

// incident.go — the one place that counts and states what is established about
// a case. Every surface prints Rows, so two of them cannot show different
// numbers, and no number stands without the thing it counts: many observations
// from one device are one reporting device, and none of these counts is a
// confirmation. Only ConfirmingSources is.
type Incident struct {
	Observations       int  `json:"observations"`        // evidence rows of this case, repeats included
	ReportingDevices   int  `json:"reporting_devices"`   // devices, controllers and providers that reported
	MeasurementSources int  `json:"measurement_sources"` // probes and agents that ran a check
	EvidenceClasses    int  `json:"evidence_classes"`    // kinds of measurement, e.g. control plane, active check
	ConfirmingSources  int  `json:"confirming_sources"`  // independent sources that confirm the fault; 0 until confirmed
	FaultConfirmed     bool `json:"fault_confirmed"`
	LocationVerified   bool `json:"location_verified"`
	// Location is the one claim every surface makes about the place: verified | suspected | unknown.
	Location       string `json:"location"`
	CauseConfirmed bool   `json:"cause_confirmed"`
	// SyntheticImpact: failed | loss | slow | passing | not_measured.
	SyntheticImpact string `json:"synthetic_impact"`
	// CustomerImpact is the report's real-user state, unchanged.
	CustomerImpact string `json:"customer_impact"`
	// State: open | failed_again | partial | recovered | event | unknown: the lead fact, and "partial"
	// too when it is open and another fact linked to it recovered.
	State string `json:"state"`
	// TicketEligible is the policy's answer; TicketState is what exists.
	TicketEligible bool   `json:"ticket_eligible"`
	TicketState    string `json:"ticket_state"`
	// Established says in one line how far fault, location and cause are proven.
	Established string `json:"established"`
	Rows        []Row  `json:"rows"`
}

// Row is one labelled fact, ready to print.
type Row struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Value string `json:"value"`
}

const (
	LocationVerified  = "verified"
	LocationSuspected = "suspected"
	LocationUnknown   = "unknown"
)

// SuspectedAt is the one sentence for a place the evidence points at and does not prove.
func SuspectedAt(name string) string {
	return "Suspected at " + name + ", where the evidence points. The origin of the failure is not verified."
}

// place is how far the evidence locates the primary failure. Where something was observed is
// not where it failed. Evidence on a path locates the failed check it belongs to, or a fault
// of the device it names, and never another failure of the case.
func (c *composer) place() string {
	if c.lead == nil || c.in.Counter != nil || c.in.MergedInto != "" {
		return LocationUnknown
	}
	if p := c.path(); p != nil && p.DeniedBy != "" {
		return LocationVerified
	}
	if c.in.Located != "" {
		return LocationVerified
	}
	if c.in.Suspect != "" {
		own := c.lead.isCheck() || c.in.SuspectHandoff
		for id, name := range c.group.names {
			own = own || strings.EqualFold(name, c.in.Suspect) || strings.EqualFold(id, c.in.Suspect)
		}
		if own {
			return LocationSuspected
		}
	}
	return LocationUnknown
}

func (c *composer) incident() Incident {
	n := Incident{Observations: len(c.in.Observations), FaultConfirmed: c.in.FaultClaim == "confirmed", CauseConfirmed: c.in.CauseClaim == "confirmed",
		CustomerImpact: orWord(c.in.ImpactRealUser, "not_measured"), SyntheticImpact: "not_measured", State: "unknown",
		TicketEligible: c.in.TicketPolicy == "open", TicketState: orWord(c.in.TicketState, "none")}
	reporters, checkers, classes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	rank := map[string]int{"not_measured": 0, "passing": 1, "slow": 2, "loss": 3, "failed": 4}
	for _, o := range c.in.Observations {
		effect := map[Class]string{ClassFailed: "failed", ClassDegraded: "slow", ClassPassed: "passing"}[o.Class]
		if effect == "slow" && strings.HasSuffix(o.Kind, "_loss") {
			effect = "loss"
		}
		if rank[effect] > rank[n.SyntheticImpact] {
			n.SyntheticImpact = effect
		}
		if o.Observer != "" {
			if effect != "" {
				checkers[o.Observer] = true
			} else {
				reporters[o.Observer] = true
			}
		}
		if o.Plane != "" {
			classes[o.Plane] = true
		}
	}
	n.ReportingDevices, n.MeasurementSources, n.EvidenceClasses = len(reporters), len(checkers), len(classes)
	if n.FaultConfirmed {
		n.ConfirmingSources = len(c.in.ConfirmedBy)
	}
	n.Location = c.place()
	n.LocationVerified = n.Location == LocationVerified
	if c.lead != nil {
		n.State = c.state()
		if n.State == "open" && c.in.RecoveryUnread {
			n.State = "unknown" // later records were not read, so "no recovery" is not known either
		}
		if n.State == "open" && c.lead.run != nil && !c.lead.run.SilentSince.IsZero() {
			n.State = "unknown" // the check stopped reporting while it failed
		}
		if n.State == "open" && !c.lead.failedAgainAfter().IsZero() {
			n.State = "failed_again" // it did recover, so "no recovery recorded" would be false
		}
		if n.State == "open" && c.checkBack() != nil {
			n.State = "partial" // the service is back, the component that failed is not
		}
		// The first line may be the check that still fails while the device beside it has
		// recovered: "no recovery recorded" would deny a recovery the case holds.
		for _, f := range c.facts {
			if !c.many() && n.State == "open" && f != c.lead && (f.plane() == c.lead.plane() || c.lead.isCheck() || f.isCheck()) && !f.neutral() && (f.Status == "recovered" || f.Status == "partial") && linked(c.lead, f, c.in.Linked) {
				n.State = "partial"
			}
		}
		if n.State == "open" && c.lead.noState() {
			n.State = "unknown" // the event does not say which state it changed to
		}
	}
	yes := func(b bool, y, no string) string { return pick(b, y, no) }
	fault := map[string]string{"confirmed": "Confirmed", "suspected": "Suspected, not confirmed"}[c.in.FaultClaim]
	if fault == "" {
		fault = "Not established"
	}
	policy := yes(n.TicketEligible, "Eligible for a ticket", "On hold")
	if c.in.MergedInto != "" {
		policy = "Handled on " + c.in.MergedInto
	} else if !c.in.Open {
		policy = yes(n.TicketEligible, "Would qualify if the case were open", "Would not qualify if the case were open")
	}
	n.Established = pick(fault == "Not established", "Events and checks only, no fault established", "Fault "+strings.ToLower(fault)) +
		". Location " + yes(n.LocationVerified, "verified", yes(n.Location == LocationSuspected, "suspected, not verified", "not verified")) + ". Cause " + yes(n.CauseConfirmed, "confirmed", "not confirmed") + "."
	n.Rows = []Row{
		{"observations", "Observations in this case", fmt.Sprintf("%d, repeats included", n.Observations)},
		{"reporting_devices", "Devices and controllers that reported", strconv.Itoa(n.ReportingDevices)},
		{"measurement_sources", "Probes that ran a check", strconv.Itoa(n.MeasurementSources)},
		{"evidence_classes", "Kinds of evidence", strconv.Itoa(n.EvidenceClasses)},
		{"confirming_sources", "Independent sources that confirm the fault", strconv.Itoa(n.ConfirmingSources)},
		{"fault", "Fault", fault},
		{"location", "Failure location", yes(n.LocationVerified, "Verified", yes(n.Location == LocationSuspected, "Suspected, not verified", "Not verified"))},
		{"cause", "Underlying cause", yes(n.CauseConfirmed, "Confirmed", "Not established")},
		{"synthetic_impact", "Monitoring checks", map[string]string{"failed": "Failed", "loss": "Packet loss", "slow": "Slower than usual", "passing": "Passing", "not_measured": "None cover this object"}[n.SyntheticImpact]},
		{"customer_impact", "Customer impact", customerWord(n.CustomerImpact)},
		{"state", "State at the last observation", map[string]string{"open": "No recovery recorded", "failed_again": "Failed again", "partial": "Partly recovered", "recovered": "Recovered", "event": "Single event", "unknown": "Unknown"}[n.State]},
		{"ticket_policy", "Ticket policy", policy},
		{"ticket", "Ticket", map[string]string{"none": "None exists", "opened": "Open", "resolved": "Resolved", "failed": "Creation failed"}[n.TicketState]},
	}
	return n
}

func customerWord(state string) string {
	switch state {
	case "none_detected":
		return "None in user-traffic measurements"
	case "indicator_detected":
		return "Indicated, not confirmed"
	case "detected", "confirmed":
		return "Measured on user traffic"
	}
	return "Not measured"
}

func orWord(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// RecoveredParts names what came back when a component and a check of the service both
// did ("BGP session and connectivity check"), and is empty otherwise.
func (b Brief) RecoveredParts() string {
	var parts []string
	check := false
	for i := range b.Facts {
		f := &b.Facts[i]
		if f.Status != "recovered" || f.neutral() {
			continue
		}
		if f.isCheck() {
			check = true
			continue
		}
		parts = append(parts, midSentence(f.term.Noun))
	}
	if !check || len(parts) == 0 {
		return ""
	}
	return list(append(unique(parts), "connectivity check"), 4)
}

// subject is the ticket's one-line summary: the fault and its object, and first
// of all whether it is over.
func (c *composer) subject(headline string) string {
	if c.in.MergedInto == "" && c.state() == "recovered" {
		return "Recovered: " + headline
	}
	return headline
}

// location says where the failure is, or how far the evidence goes.
func (c *composer) location() Line {
	f, p := c.lead, c.path()
	l := Line{Form: "location", Facts: []string{f.ID}}
	switch {
	case p != nil && p.DeniedBy != "":
		l.Text = p.DeniedBy + ", verified by its own denial record."
	case c.place() == LocationVerified:
		l.Text = "Located at " + c.in.Located + " by independent evidence that names it."
	case c.place() == LocationSuspected:
		l.Text = SuspectedAt(c.in.Suspect)
	case p != nil && p.LastReply != "" && !p.Reached:
		l.Text = fmt.Sprintf("Not verified. The last trace reply came from hop %d, %s.", p.LastHop, p.LastReply)
	case f.isCheck():
		l.Text = "Not verified. The checks show the result at the target only."
	case c.many():
		l.Text = fmt.Sprintf("Observed at %s. The origin of the failure is not verified.", list(c.group.devices, 6))
	default:
		// A restart, a higher CPU reading or a changed session is no failure by itself.
		l.Text = fmt.Sprintf("Observed at %s. The origin of the %s is not verified.", f.lookup("at"), pick(neutralKinds[f.Kind] || weakKinds[f.Kind] || f.noState() && f.Status == "open", "change", "failure"))
	}
	return l
}

// escalate names the conditions that change who acts. It never sets a priority.
func (c *composer) escalate() Line {
	l := Line{Form: "escalate", Facts: []string{c.lead.ID}}
	switch {
	case c.in.MergedInto != "":
		l.Text = "Follow the escalation of " + c.in.MergedInto + "."
	case c.state() == "recovered":
		l.Text = "Escalate if the fault repeats or a user-impact report matches its time."
	default:
		l.Text = "Escalate if customer impact is measured or reported, if more objects fail, or if the check result points to another team."
	}
	return l
}
