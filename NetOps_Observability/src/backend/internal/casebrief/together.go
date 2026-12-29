// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import "fmt"

// togetherMin is the smallest number of targets a shared failure is told for. The engine
// marks the failure ("together") from the same number.
const togetherMin = 3

// together lists the targets of a failure that the checks of one place share: the engine
// recorded that every recent check of the lead's checking point failed at about the same
// time. It is nil for any other case.
func (c *composer) together() []string {
	if c.lead.Class != ClassFailed || !c.lead.isCheck() {
		return nil
	}
	marked, targets := false, map[string]bool{}
	for _, f := range c.facts {
		if f.Class == ClassFailed && f.isCheck() && f.Observer == c.lead.Observer {
			marked = marked || f.Details["together"] != ""
			targets[f.lookup("target")] = true
		}
	}
	if !marked || len(targets) < togetherMin {
		return nil
	}
	return sortedKeys(targets)
}

// togetherFinding says what failed and what that does not show.
func (c *composer) togetherFinding(targets []string) Line {
	f := c.lead
	return Line{Form: "finding", Facts: []string{f.ID}, Text: fmt.Sprintf(
		"At about %s every recent check from %s failed: %s. It is not established what the checks share that failed, or where.",
		c.clock(f.FirstAt), f.source(), list(targets, 3))}
}

// togetherNext starts at the checking point: a fault there explains every failed check.
func (c *composer) togetherNext() Next {
	from := c.lead.source()
	n := Next{Owner: c.owner(), Facts: []string{c.lead.ID}, Check: fmt.Sprintf("Test the gateway of %s and one address on the same network", from),
		Outcomes: []Outcome{
			{If: "These fail too", Then: fmt.Sprintf("Look for the fault at %s or next to it", from)},
			{If: "Both answer", Then: "Check the first hops that all these checks share, up to the edge of the site"},
		}}
	n.Text = fmt.Sprintf("%s: %s.", n.Owner, lower(n.Check))
	for _, o := range n.Outcomes {
		n.Text += " " + o.If + ": " + lower(o.Then) + "."
	}
	return n
}
