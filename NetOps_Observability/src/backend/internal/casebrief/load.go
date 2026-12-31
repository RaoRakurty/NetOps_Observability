// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"strings"
	"time"
)

// load.go — how a case about a busy device is told (owner, 2026-12-31). The heading says only what
// was measured: an increase, a high load that lasted, or the packet loss that it may explain. The
// line below it gives the reading, how long it lasted, and whether an effect on service was measured.

// sustainedLoad is a load that stayed above its limit for the whole window of its check.
const sustainedLoad = "device_resource_saturation"

var loadKinds = map[string]bool{"device_resource_anomaly": true, "device_cpu_context": true, sustainedLoad: true}

// saturatedPercent is the engine's own limit for a high CPU (proactive.CPU_HIGH_PCT).
const saturatedPercent = 90.0

// loadFinding is the line under the heading.
func (c *composer) loadFinding() Line {
	f := c.lead
	reading := capital(strings.TrimSpace(f.fill("{resource|CPU or memory}"))) + ": "
	switch {
	case f.Value == nil || f.unit() == "":
		reading += "no value recorded"
	case f.Details["limit"] != "":
		reading += number(*f.Value) + f.unit() + ", limit " + f.Details["limit"] + f.unit()
	case f.Baseline != nil:
		reading += number(*f.Value) + f.unit() + ", usual " + number(*f.Baseline) + f.unit()
	default:
		reading += number(*f.Value) + f.unit()
	}
	effect := "Not established"
	if l := c.impact(); l.Form != "missing" {
		effect = strings.TrimRight(l.Text, ".")
	}
	from := f.FirstAt
	if !f.Since.IsZero() && f.Since.Before(from) {
		from = f.Since
	}
	return Line{Form: "finding", Facts: []string{f.ID}, Text: fmt.Sprintf("%s · Duration: %s · Service impact: %s. Recorded by %s, first at %s.",
		reading, f.lasted(from), effect, f.source(), c.clock(from))}
}

// lasted is the measured time from the first reading to the recovery, or to the last reading.
func (f *Fact) lasted(from time.Time) string {
	switch {
	case f.Status == "recovered" && f.RecoveredAt.After(from):
		return span(f.RecoveredAt.Sub(from))
	case f.LastAt.After(from):
		return "at least " + span(f.LastAt.Sub(from))
	}
	return "Not measured, one reading"
}

// span is a time in words, to the minute from one minute on.
func span(d time.Duration) string {
	unit := func(n int, word string) string { return fmt.Sprintf("%d %s%s", n, word, pick(n == 1, "", "s")) }
	if d < time.Minute {
		return unit(max(1, int(d.Round(time.Second).Seconds())), "second")
	}
	m := int(d.Round(time.Minute).Minutes())
	if m < 60 {
		return unit(m, "minute")
	}
	if m%60 == 0 {
		return unit(m/60, "hour")
	}
	return unit(m/60, "hour") + " " + unit(m%60, "minute")
}

// lossHeadline adds the saturated CPU that may explain a measured packet loss. It is said only
// when the load was measured at the time of the loss, the engine related the two, and the case
// names no other cause: a high load proves nothing about forwarding by itself.
func (c *composer) lossHeadline(said string) string {
	if !strings.HasSuffix(c.lead.Kind, "_loss") || c.lead.Class != ClassFailed && c.lead.Class != ClassDegraded ||
		c.in.CauseClaim != "" && c.in.CauseClaim != "not_determined" {
		return said
	}
	for _, f := range c.facts {
		over := f.Status == "recovered" && f.RecoveredAt.Before(c.lead.FirstAt)
		if !loadKinds[f.Kind] || f.Kind == "device_cpu_context" || f.Details["resource"] != "cpu" || f.unit() == "" || f.Value == nil ||
			*f.Value < saturatedPercent || over || f.FirstAt.After(c.lead.LastAt) || !linked(c.lead, f, c.in.Linked) {
			continue
		}
		device := f.fill("{dev|name}")
		if device == c.lead.lookup("target") {
			return "Packet loss on " + device + "; CPU saturation suspected"
		}
		return said + "; CPU saturation suspected on " + device
	}
	return said
}
