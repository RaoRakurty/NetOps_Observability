// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"slices"
	"strings"
)

// SharedCause is what the losses of a case have in common, as the engine reasoned it from what
// each of them needs (correlation/common_cause.py). Nothing here is a measurement of the cause.
type SharedCause struct {
	Title     string   // "WAN transport biz-internet is down"
	Losses    string   // what was lost, when, and what all of it needs
	Certainty string   // suspected | likely
	Named     bool     // false: several causes explain the losses equally well, and Title counts them
	Steps     []string // what to check, in order
	Nodes     []string // Observation.Node of everything the cause took down
}

// FormCause marks a headline that names the cause of the losses and not one of the losses.
const FormCause = "cause"

// takeShared makes everything the cause took down the failure this case is about. Its state is
// the state of all of it: one tunnel that came back is not the end of the outage. Without any
// of those records there is nothing to tell the cause from, and the case is worded without it.
func (c *composer) takeShared() bool {
	g := &group{objects: map[string]bool{}, resolved: true}
	var rest []*Fact
	for _, f := range c.facts {
		if f.Class == ClassFault && slices.ContainsFunc(c.in.Shared.Nodes, func(n string) bool { return f.nodes[n] }) {
			g.facts = append(g.facts, f)
		} else {
			rest = append(rest, f)
		}
	}
	if len(g.facts) == 0 {
		return false
	}
	g.count()
	c.group, c.facts = g, append(append([]*Fact{}, g.facts...), rest...)
	return true
}

var overNow = strings.NewReplacer(" is down", " was down", " are down", " were down",
	" does not answer", " did not answer", " do not answer", " did not answer")

// sharedTitle is in the past once nothing shows that the losses last.
func (c *composer) sharedTitle() string {
	if c.in.Open && c.state() != "recovered" {
		return c.in.Shared.Title
	}
	return overNow.Replace(c.in.Shared.Title)
}

func (c *composer) sharedHeadline() string {
	if !c.in.Shared.Named {
		return c.in.Shared.Title
	}
	return fmt.Sprintf("%s (%s)", c.sharedTitle(), c.in.Shared.Certainty)
}

func (c *composer) sharedFinding() Line {
	l := Line{Form: "finding", Text: c.in.Shared.Losses}
	for _, f := range c.group.facts {
		l.Facts = append(l.Facts, f.ID)
	}
	if c.in.Shared.Named {
		l.Text += " Correlix concludes this from the losses. It has no measurement of the cause itself."
	}
	l.Text += " Reporting devices: " + list(c.group.devices, 6) + "."
	if o := c.other(); o != nil {
		l.Text += " " + c.beside(o)
		l.Facts = append(l.Facts, o.ID)
	}
	return l
}

func (c *composer) sharedNext() Next {
	n := Next{Owner: c.owner(), Check: strings.TrimSuffix(c.in.Shared.Steps[0], "."), Facts: []string{c.lead.ID}}
	n.Text = n.Owner + ": " + strings.Join(c.in.Shared.Steps, " ")
	return n
}

// sharedPlain is the first sentence and the open question for a reader who does not run the network.
func (c *composer) sharedPlain() (what, ask string) {
	if !c.in.Shared.Named {
		return c.in.Shared.Title, "what the lost connections have in common"
	}
	return "Many connections were lost at about the same time, and the evidence points to one reason: " + lower(c.sharedTitle()), "whether that is the reason"
}
