// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package portalarm decides which port faults that a device only LOGGED reach the
// operations queue. A polled port that is down already raises InterfaceDown
// (config/rules.yaml). A loss-of-light or PCS alarm that arrives as a log line is
// read by the correlation engine alone, and a case whose cause is not determined
// opens no ticket: without this decision nobody is told.
//
// It is an alarm, not a diagnosis: it names the port and what the device logged.
// It states no cause and no priority.
//
// NOT WIRED (2026-12-26): nothing calls this package. Activation is an owner
// decision; docs/design/port-alarm-visibility-2026-12-26.md has the proposal.
package portalarm

import (
	"sort"
	"strings"
	"time"
)

const (
	// HoldDown is how long a fault must last without a recovery before it is an
	// alarm: the same two minutes InterfaceDown waits.
	HoldDown = 2 * time.Minute
	// FlapWindow and FlapCount: short faults that repeat are an alarm too.
	FlapWindow = 10 * time.Minute
	FlapCount  = 3
	// Reopen is how soon after a recovery a new fault continues the same alarm.
	Reopen = 15 * time.Minute
	// maxEvidence bounds the event ids one alarm keeps (the newest win).
	maxEvidence = 50
)

// faults are the logged port events that mean the port cannot carry traffic.
// Readings that only drift (error rates, light level, temperature) are not here.
var faults = map[string]string{
	"link_down_no_light": "no light received",
	"pcs_local_fault":    "local fault",
	"pcs_remote_fault":   "remote fault",
	"pcs_deskew_fault":   "lane alignment lost",
}

// Known is a fact that may be missing.
type Known int

const (
	Unknown Known = iota
	Yes
	No
)

// Port identifies one port of one tenant's device.
type Port struct{ Tenant, Device, Interface string }

// Event is one logged fault, or the recovery of the port (Clear).
type Event struct {
	Port
	ID    string
	Kind  string
	At    time.Time
	Clear bool
}

// Facts are what Correlix knows of the port now.
type Facts struct {
	Monitored Known
	AdminUp   Known
	// Redundant: another link carries the traffic. It never silences the alarm.
	Redundant Known
	// Maintenance: a declared window covers the port now.
	Maintenance bool
	// OpenAlert is the id of an alert already open for this port ("" for none).
	OpenAlert string
}

// Action is what to do with one port.
type Action string

const (
	Raise Action = "raise" // open an alarm in the operations queue
	Link  Action = "link"  // add the evidence to the alert that is already open
	Hold  Action = "hold"  // the alarm exists; its notification waits for the window to end
	Wait  Action = "wait"  // not long enough yet
	None  Action = "none"
)

// Decision is one port's outcome. Reason is always set, so nothing is dropped
// without a word.
type Decision struct {
	Port
	Action   Action
	AlertID  string
	Summary  string
	Reason   string
	Since    time.Time
	Evidence []string
	Faults   int
}

// Decide judges every port the events name, at one moment. Silence is never a
// recovery: a fault without a recovery stays open however old it is.
func Decide(events []Event, facts func(Port) Facts, now time.Time) []Decision {
	byPort := map[Port][]Event{}
	seen := map[Port]map[string]bool{}
	for _, e := range events {
		p := e.Port
		if p.Device == "" || p.Interface == "" || e.At.IsZero() || e.At.After(now) {
			continue
		}
		if _, ok := faults[e.Kind]; !ok && !e.Clear {
			continue
		}
		if seen[p] == nil {
			seen[p] = map[string]bool{}
		}
		if e.ID != "" && seen[p][e.ID] {
			continue // delivered twice
		}
		seen[p][e.ID] = true
		byPort[p] = append(byPort[p], e)
	}
	out := make([]Decision, 0, len(byPort))
	for p, evs := range byPort {
		out = append(out, decide(p, evs, facts(p), now))
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Port, out[j].Port
		if a.Tenant != b.Tenant {
			return a.Tenant < b.Tenant
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		return a.Interface < b.Interface
	})
	return out
}

func decide(p Port, evs []Event, f Facts, now time.Time) Decision {
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].At.Before(evs[j].At) })
	d := Decision{Port: p, Action: None}
	var down, cleared time.Time // the running fault, and the last recovery
	var what string
	var starts []time.Time
	for _, e := range evs {
		if e.Clear {
			if !down.IsZero() {
				down, cleared = time.Time{}, e.At
			}
			continue
		}
		if down.IsZero() {
			down, what = e.At, faults[e.Kind]
			starts = append(starts, e.At)
			if d.Since.IsZero() || (!cleared.IsZero() && e.At.Sub(cleared) > Reopen) {
				d.Since, d.Evidence, d.Faults = e.At, nil, 0
			}
			d.Faults++
		}
		if e.ID != "" {
			d.Evidence = append(d.Evidence, e.ID)
		}
	}
	if n := len(d.Evidence); n > maxEvidence {
		d.Evidence = d.Evidence[n-maxEvidence:]
	}
	recent := 0
	for _, s := range starts {
		if now.Sub(s) <= FlapWindow {
			recent++
		}
	}
	flapping := recent >= FlapCount
	switch {
	case len(starts) == 0:
		d.Reason = "no fault was logged"
		return d
	case f.AdminUp == No:
		d.Reason = "the port is administratively down"
		return d
	case f.Monitored == No:
		d.Reason = "the port is not monitored"
		return d
	case down.IsZero() && !flapping:
		d.Reason = "the port recovered"
		return d
	}
	d.AlertID = strings.Join([]string{"PortFaultLogged", p.Tenant, p.Device, p.Interface}, "|")
	d.Summary = p.Device + " " + p.Interface + ": the device logged " + what + ". Cause not determined."
	if d.Faults > 1 {
		d.Summary = p.Device + " " + p.Interface + ": the device logged repeated faults, last " + what + ". Cause not determined."
	}
	if f.AdminUp == Unknown {
		d.Summary += " Whether the port is enabled is not known."
	}
	switch f.Redundant {
	case Yes:
		d.Summary += " Another link is recorded for this traffic; it is not verified that it carries it."
	case Unknown:
		d.Summary += " Whether another link carries the traffic is not known."
	}
	switch {
	case !flapping && now.Sub(down) < HoldDown:
		d.Action, d.Reason = Wait, "the fault is younger than two minutes"
	case f.OpenAlert != "":
		d.Action, d.AlertID, d.Reason = Link, f.OpenAlert, "an alert is already open for this port"
	case f.Maintenance:
		d.Action, d.Reason = Hold, "a maintenance window covers the port; notify if the fault is still there when it ends"
	default:
		d.Action, d.Reason = Raise, "a fault on a monitored port without a recorded recovery"
		if flapping {
			d.Reason = "the port failed repeatedly within ten minutes"
		}
	}
	return d
}
