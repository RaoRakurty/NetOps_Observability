// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
)

var severityRank = map[string]int{"crit": 3, "high": 2, "warn": 1}

// buildFacts groups observations into facts. The key is the source, the event,
// its state and the device: never two sources, two events or two devices in one
// fact. Two rows with the same key, object and time are one observation.
func buildFacts(obs []Observation, pairs [][2]string) []*Fact {
	byKey := map[string]*Fact{}
	seen := map[string]bool{}
	var out []*Fact
	for _, o := range obs {
		state := strings.ToLower(o.Details["state"])
		group := o.Object.Name
		// Only sibling interfaces of one device are "equivalent objects".
		if o.Object.Type == "interface" && o.Object.Device != "" {
			group = "if\x00" + o.Object.Device
		}
		key := strings.Join([]string{o.Observer, o.Kind, string(o.Class), state, o.Details["peer"], group}, "\x00")
		f := byKey[key]
		if f == nil {
			f = &Fact{Kind: o.Kind, Class: o.Class, Observer: o.Observer, Source: o.ObserverType, Details: o.Details,
				Value: o.Value, Baseline: o.Baseline, FirstAt: o.At, LastAt: o.At, Since: o.Since, Clock: o.Clock,
				label: o.Label, term: termFor(o.Kind, o.Class), nodes: map[string]bool{}}
			byKey[key] = f
			out = append(out, f)
		}
		if f.Details["lane"] != o.Details["lane"] || f.Details["reading"] != o.Details["reading"] {
			// Several lanes or readings: one of them alone would describe the port wrongly.
			f.Details = maps.Clone(f.Details)
			delete(f.Details, "lane")
			delete(f.Details, "reading")
		}
		if v := o.Details["together"]; v != "" && f.Details["together"] == "" {
			// Known only from the check that completed it, not from the first failure.
			f.Details = maps.Clone(f.Details)
			f.Details["together"] = v
		}
		f.nodes[o.Node] = true
		dup := key + "\x00" + o.Object.Name + "\x00" + o.Service + "\x00" + o.At.Format(time.RFC3339Nano)
		f.EvidenceIDs = append(f.EvidenceIDs, o.ID)
		if !seen[dup] {
			seen[dup] = true
			f.Count++
		}
		if !o.Since.IsZero() && (f.Since.IsZero() || o.Since.Before(f.Since)) {
			f.Since = o.Since
		}
		if o.At.Before(f.FirstAt) {
			f.FirstAt = o.At
		}
		if o.At.After(f.LastAt) { // the value stated is the last one measured
			f.LastAt, f.Value, f.Baseline = o.At, o.Value, o.Baseline
			for _, k := range []string{"often", "losses", "first_loss"} { // they belong to that value
				if v := o.Details[k]; v != f.Details[k] {
					f.Details = maps.Clone(f.Details)
					f.Details[k] = v
				}
			}
		}
		f.awaits = f.awaits || o.AwaitsRecovery
		if f.run == nil {
			f.run = o.Check
		}
		f.severity = max(f.severity, severityRank[o.Severity])
		f.addObject(o)
	}
	for _, f := range out {
		f.settle()
	}
	related := relatedFacts(out, pairs)
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := related[out[i]], related[out[j]]; a != b && (out[i].background() == 0) == (out[j].background() == 0) {
			return a
		}
		return leads(out[i], out[j])
	})
	flapFirst(out)
	for i, f := range out {
		f.ID = fmt.Sprintf("f%d", i+1)
	}
	return out
}

func (f *Fact) addObject(o Observation) {
	for i := range f.open {
		if f.open[i].obj == o.Object && f.open[i].service == o.Service && f.open[i].check == o.CheckID {
			if o.At.After(f.open[i].last) {
				f.open[i].last = o.At
			}
			if o.RecoveredAt.After(f.open[i].recov) {
				f.open[i].recov = o.RecoveredAt
			}
			if o.LapsedAt.After(f.open[i].lapsed) {
				f.open[i].lapsed = o.LapsedAt
			}
			return
		}
	}
	if !slices.Contains(f.Objects, o.Object) {
		f.Objects = append(f.Objects, o.Object)
	}
	if o.Service != "" && !slices.Contains(f.Services, o.Service) {
		f.Services = append(f.Services, o.Service)
	}
	f.open = append(f.open, member{obj: o.Object, service: o.Service, check: o.CheckID, context: o.Context, last: o.At, recov: o.RecoveredAt, lapsed: o.LapsedAt})
}

// contextWords say how two checks of one service and address differ, in this order.
var contextWords = [][2]string{{"network_context", "in %s"}, {"site_id", "from site %s"}, {"schedule_id", "on schedule %s"},
	{"dns_server", "through resolver %s"}, {"target_id", "for target %s"}, {"seam_id", "on seam %s"}, {"signal_purpose", "for %s"}}

// tellApart adds to the name of each check of one service and address what makes it
// another check: "TCP/443 in VRF-GUEST".
func tellApart(ms []member) {
	groups := map[string][]int{}
	for i, m := range ms {
		k := m.obj.Name + "\x00" + m.service
		groups[k] = append(groups[k], i)
	}
	for _, idx := range groups {
		if len(idx) < 2 {
			continue
		}
		for _, w := range contextWords {
			first, differ := ms[idx[0]].context[w[0]], false
			for _, i := range idx {
				differ = differ || ms[i].context[w[0]] != first
			}
			if !differ {
				continue
			}
			for _, i := range idx {
				v := ms[i].context[w[0]]
				if v == "" {
					v = "an unnamed one"
				}
				ms[i].service = strings.TrimSpace(ms[i].service + " " + fmt.Sprintf(w[1], v))
			}
			break
		}
	}
}

// settle splits the objects into recovered and not: an object is recovered only
// by its own recovery, seen after its own last fault.
func (f *Fact) settle() {
	tellApart(f.open)
	var open []member
	for _, m := range f.open {
		if m.recov.After(m.last) {
			f.back = append(f.back, m)
			if m.recov.After(f.RecoveredAt) {
				f.RecoveredAt = m.recov
			}
			continue
		}
		open = append(open, m)
	}
	f.open = open
	if len(f.open)+len(f.back) > 1 {
		f.run = nil // several checks: one's run says nothing about the others
	}
	switch {
	case f.Class == ClassPassed || f.Class == ClassChange || f.Kind == restart: // a restart is over when it is reported
		f.open, f.back, f.RecoveredAt = append(f.open, f.back...), nil, time.Time{}
		f.Status = "event"
	case len(f.open) == 0:
		f.Status = "recovered"
	case len(f.back) > 0:
		f.Status = "partial"
	default:
		f.Status = "open"
	}
}

// failedAgainAfter is the latest recovery that a still failing object did not keep; zero
// when it never recovered. A neutral event has no failure to repeat.
func (f *Fact) failedAgainAfter() (t time.Time) {
	if f.Status != "open" || f.neutral() {
		return t
	}
	if f.run != nil && !f.run.FailedAgainAfter.IsZero() {
		return f.run.FailedAgainAfter
	}
	for _, m := range f.open {
		if m.lapsed.IsZero() {
			return time.Time{} // one of several objects never recovered: "failed again" is not true of it
		}
		if m.lapsed.After(t) {
			t = m.lapsed
		}
	}
	return t
}

// consequence orders facts by what they prove about the service: measured user
// errors, a failed check, a fault the evidence names, a degraded check, then
// events whose meaning is weaker. Among equals: severity, then the earliest.
func (f *Fact) consequence() int {
	switch f.Class {
	case ClassUser:
		return 0
	case ClassFailed:
		return 1
	case ClassFault:
		if weakKinds[f.Kind] {
			return 4
		}
		return 2
	case ClassDegraded:
		return 3
	case ClassTraffic:
		return 5
	case ClassChange:
		return 6
	}
	return 7
}

// weakKinds say that something was raised or read, not that something broke.
var weakKinds = map[string]bool{"device_alarm": true, "controller_alarm": true, "controller_activity": true, "device_resource_anomaly": true,
	"device_cpu_context": true, sustainedLoad: true, "stp_topology_change": true, "topology_change": true, "sot_drift": true, "clock_skew": true}

// neutralKinds are state changes that can be normal: a failover, a tree change.
// They are reported as events, never as a fault that waits for a recovery.
var neutralKinds = map[string]bool{"fhrp_state_change": true, "stp_topology_change": true, "topology_change": true, "evpn_mac_move": true,
	"bgp_path_change": true, "bgp_origin_change": true, "bgp_transit_change": true, "tloc_change": true, "ipsec_rekey": true, "device_restart": true, "sot_drift": true}

func (f *Fact) neutral() bool {
	return neutralKinds[f.Kind] || weakKinds[f.Kind] || f.Class == ClassTraffic || f.Class == ClassChange || !Known(f.Kind) && !f.isCheck()
}

// routine is true for an event that is normal by itself and breaks nothing: a change, a login,
// a key renewal, a new transport address. A failover or a MAC move is not routine: it can be
// the first sign of the fault.
func (f *Fact) routine() bool {
	return f.Class == ClassChange || f.Kind == "ipsec_rekey" || f.Kind == "tloc_change"
}

// background is 0 for a failure, 1 for something raised or read beside one, 2 for a routine
// event. A failure that has recovered still leads an alarm that never says it ended.
func (f *Fact) background() int {
	switch {
	case f.routine():
		return 2
	case weakKinds[f.Kind]:
		return 1
	}
	return 0
}

// noState is true when the event says a state changed and not to which one, so
// its finding cannot name a failure.
func (f *Fact) noState() bool {
	return strings.Contains(f.term.Fault, "{v:") && !troubled[strings.ToLower(f.Details["state"])]
}

// newState says what such an event records about the state it changed to.
func (f *Fact) newState() string {
	if s := f.Details["state"]; s != "" {
		return "The event records the new state as " + s + "."
	}
	return "The event does not record the new state."
}

// relatedFacts are the facts the engine related to another fault of the case.
// When there are some, an event it related to nothing cannot be the headline: it
// is in the case by time or by name only. With no recorded relation at all the
// set is empty and the order is by consequence alone.
func relatedFacts(facts []*Fact, pairs [][2]string) map[*Fact]bool {
	holds := map[string][]*Fact{}
	for _, f := range facts {
		if f.Class != ClassPassed {
			for n := range f.nodes {
				holds[n] = append(holds[n], f)
			}
		}
	}
	related := map[*Fact]bool{}
	for _, p := range pairs {
		for _, a := range holds[p[0]] {
			for _, b := range holds[p[1]] {
				if a != b {
					related[a], related[b] = true, true
				}
			}
		}
	}
	return related
}

// leads orders the facts of a case, routine events last. A change records no recovery, so
// comparing recoveries first gave it the headline of every case whose fault had come back
// (lab, 2026-12-26).
func leads(a, b *Fact) bool {
	if ra, rb := a.background(), b.background(); ra != rb {
		return ra < rb
	}
	if ra, rb := a.Status == "recovered", b.Status == "recovered"; ra != rb {
		return rb
	}
	if ca, cb := a.consequence(), b.consequence(); ca != cb {
		return ca < cb
	}
	if a.severity != b.severity {
		return a.severity > b.severity
	}
	return a.FirstAt.Before(b.FirstAt)
}

func (f *Fact) isCheck() bool {
	return f.Class == ClassFailed || f.Class == ClassDegraded || f.Class == ClassPassed
}

// sharedDevice is the device both facts are on ("" = none recorded).
func sharedDevice(a, b *Fact) string {
	on := map[string]bool{}
	for _, o := range a.Objects {
		on[o.Device] = true
	}
	for _, o := range b.Objects {
		if o.Device != "" && on[o.Device] {
			return o.Device
		}
	}
	return ""
}

// linked reports whether the engine related the two facts, directly or through
// other events of the case.
func linked(a, b *Fact, pairs [][2]string) bool {
	reached := map[string]bool{}
	for n := range a.nodes {
		reached[n] = true
	}
	for grew := true; grew; {
		grew = false
		for _, p := range pairs {
			if reached[p[0]] != reached[p[1]] {
				reached[p[0]], reached[p[1]], grew = true, true, true
			}
		}
	}
	for n := range b.nodes {
		if reached[n] {
			return true
		}
	}
	return false
}
