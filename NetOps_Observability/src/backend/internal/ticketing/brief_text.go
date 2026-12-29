// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

import (
	"fmt"
	"slices"
	"strings"

	"netops/backend/internal/noclabel"
)

// briefDescription lays the case brief out for a ticket body (ServiceNow, Jira),
// in the order an assignee works: state, impact, place, finding, cause, the one
// first action with its outcomes, then the record. The subject is the ticket's
// own field and is not repeated. Plain text, no sentence of its own.
func briefDescription(p Payload) string {
	t := p.Brief
	var b strings.Builder
	if t.Marker != "" {
		fmt.Fprintf(&b, "%s\n\n", t.Marker)
	}
	for _, r := range [][2]string{{"Current state", t.Now}, {"Impact", t.Impact}, {"Failure location", t.Location}, {"Finding", t.Finding}, {"Confidence", p.ClaimsLine()}} {
		if r[1] != "" {
			fmt.Fprintf(&b, "%s: %s\n", r[0], r[1])
		}
	}
	if t.Check != "" {
		fmt.Fprintf(&b, "\nFirst action: %s.\nExpected results:\n", strings.TrimSuffix(t.Check, "."))
		bullets(&b, t.Outcomes)
		fmt.Fprintf(&b, "\nRecommended assignment: %s\n", t.Team)
	}
	if t.Escalate != "" {
		fmt.Fprintf(&b, "Escalation: %s\n", t.Escalate)
	}
	if len(t.Seen) > 0 {
		b.WriteString("\nRecorded evidence:\n")
		bullets(&b, t.Seen)
	}
	if len(t.Proves) > 0 {
		b.WriteString("\nWhat the evidence establishes:\n")
		bullets(&b, t.Proves)
	}
	// "No second source" is already said above; the list holds the rest.
	missing := slices.DeleteFunc(slices.Clone(p.MissingEvidence), func(m string) bool { return strings.HasPrefix(m, "independent observer") })
	if len(missing) > 0 {
		b.WriteString("\nMissing evidence:\n")
		bullets(&b, missing)
	}
	b.WriteString("\n")
	if len(p.ImpactedApps) > 0 {
		fmt.Fprintf(&b, "Applications in scope: %s\n", strings.Join(p.ImpactedApps, ", "))
	}
	if p.PriorityBasis != "" {
		fmt.Fprintf(&b, "Priority basis: %s\n", p.PriorityBasis)
	}
	fmt.Fprintf(&b, "Correlix case: %s\n", noclabel.ProblemDisplayID(p.CorrObjectID))
	if p.RCAURL != "" {
		fmt.Fprintf(&b, "Full RCA: %s\n", p.RCAURL)
	}
	return b.String()
}

func bullets(b *strings.Builder, lines []string) {
	for _, l := range lines {
		fmt.Fprintf(b, "- %s\n", l)
	}
}

// chatText and chatAction are the short form for a chat card or a page: the
// current state and impact, and the one first check with its outcomes.
func chatText(p Payload) string {
	if p.Brief == nil {
		return p.Summary
	}
	s := strings.TrimSpace(p.Brief.Finding+"\n"+p.Brief.Now) + "\nImpact: " + p.Brief.Impact
	if p.Brief.Marker != "" {
		s = p.Brief.Marker + "\n" + s
	}
	return s
}

func chatAction(p Payload) (title, text string) {
	if p.Brief == nil || p.Brief.Check == "" {
		return "Recommended action", p.RecommendedAction
	}
	return "First action (" + p.Brief.Team + ")", strings.Join(append([]string{p.Brief.Check}, p.Brief.Outcomes...), "\n")
}
