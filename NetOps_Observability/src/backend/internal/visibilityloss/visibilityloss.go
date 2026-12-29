// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package visibilityloss assembles the alarms of one monitoring outage into one case. When a
// collector loses its path, every device behind it stops answering and dozens of alarms fire,
// each about a part. The case says what is known: monitoring was lost, and the state of the
// devices could not be determined. It never says that the devices were down.
//
// NOT WIRED (2026-12-27): nothing calls this package. It is a proposal, tested on recorded
// alarms; activation is an owner decision.
package visibilityloss

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"time"
)

// Hold is how long an alarm must last to count: the two minutes DeviceUnreachable waits.
const Hold = 2 * time.Minute

// Join is the longest pause between two alarms of one loss. A loss that ends and returns
// later than this is another case.
const Join = 15 * time.Minute

// Kind is what an alarm says is missing.
type Kind string

const (
	Device Kind = "device" // one device stopped answering
	Site   Kind = "site"   // no polled device of a site answers
	Source Kind = "source" // a collector or a controller integration delivers nothing
)

// Kinds are the alarm rules that report an absence. A rule that reports a measured value, a
// zero included, is not here: a value is an answer.
var kinds = map[string]Kind{
	"DeviceUnreachable": Device, "SiteCollectionLost": Site,
	"CollectorDown": Source, "CollectorAllTargetsUnreachable": Source, "NMSIntegrationDown": Source,
}

// KindOf returns what a rule says is missing, "" for a rule that reports no absence.
func KindOf(rule string) Kind { return kinds[rule] }

// Scope is where a loss is judged. Alarms of two scopes never share a case.
type Scope struct {
	Tenant string
	// Site is set while other sites of the domain still answer. When the whole domain is
	// silent the loss is the domain's, and the caller leaves Site empty for all its alarms.
	Site   string
	Domain string // the collection domain: a collector group, or one controller integration
}

// Alarm is one alarm from its first to its last firing. Ended is zero while it fires.
type Alarm struct {
	Scope
	ID      string
	Rule    string
	Devices []string // inventory ids: the device of a device alarm, the members of a silent site
	Began   time.Time
	Ended   time.Time
	Planned bool // a declared maintenance window covers it
}

// Restart is a cold start reported by a device after a loss began.
type Restart struct {
	Scope
	ID     string
	Device string
	At     time.Time
	// Uptime is the device's own uptime at At, 0 when it was not read.
	Uptime time.Duration
}

// Reading is a measurement a device made. A reading taken during the loss and delivered after
// it shows the device was working: the records were late, not absent.
type Reading struct {
	Scope
	Device          string
	Taken, Received time.Time
}

// State of a case.
type State string

const (
	Open      State = "open"
	Restoring State = "restoring" // some devices answer again
	Restored  State = "restored"
	Planned   State = "planned"
)

// Case is one loss of visibility.
type Case struct {
	ID string
	Scope
	State  State
	Began  time.Time // the first alarm began
	Ended  time.Time // the last alarm ended; zero while one fires
	Total  int       // devices the scope monitors
	Lost   []string  // devices that stopped answering
	Back   []string  // of those, the devices that answer again
	Alarms []string  // evidence: the alarm ids, oldest first
	// Sources is the number of independent observations: always 1. Every alarm here is read
	// from the same absence, and none confirms another.
	Sources int
	// DuringLoss are devices whose own readings from the gap arrived later.
	DuringLoss []string
	Restarts   []Restart
	Headline   string
	Statement  []string // one sentence each: scope, restarts, late records, what is not known
	Notify     bool     // planned work notifies nobody
}

// Input is everything known at one moment.
type Input struct {
	Alarms   []Alarm
	Restarts []Restart
	Readings []Reading
	// Monitored counts the monitored devices of a scope.
	Monitored func(Scope) int
	Now       time.Time
}

// Assemble returns the cases, oldest first. The same input gives the same cases and ids.
func Assemble(in Input) []Case {
	byScope := map[Scope][]Alarm{}
	seen := map[string]bool{}
	for _, a := range in.Alarms {
		end := a.Ended
		if end.IsZero() {
			end = in.Now
		}
		key := a.Tenant + "\x00" + a.ID
		if KindOf(a.Rule) == "" || a.Tenant == "" || a.Began.IsZero() || a.Began.After(in.Now) || end.Sub(a.Began) < Hold || seen[key] {
			continue
		}
		seen[key] = true
		byScope[a.Scope] = append(byScope[a.Scope], a)
	}
	var out []Case
	for scope, alarms := range byScope {
		slices.SortFunc(alarms, func(a, b Alarm) int { return cmp.Or(a.Began.Compare(b.Began), cmp.Compare(a.ID, b.ID)) })
		for len(alarms) > 0 {
			n, end, firing := 1, alarms[0].Ended, alarms[0].Ended.IsZero()
			for n < len(alarms) && (firing || !alarms[n].Began.After(end.Add(Join))) {
				firing = firing || alarms[n].Ended.IsZero()
				if alarms[n].Ended.After(end) {
					end = alarms[n].Ended
				}
				n++
			}
			if c, ok := build(scope, alarms[:n], in); ok {
				out = append(out, c)
			}
			alarms = alarms[n:]
		}
	}
	slices.SortFunc(out, func(a, b Case) int { return cmp.Or(a.Began.Compare(b.Began), cmp.Compare(a.ID, b.ID)) })
	return out
}

func build(scope Scope, alarms []Alarm, in Input) (Case, bool) {
	c := Case{Scope: scope, Began: alarms[0].Began, Sources: 1, State: Open}
	if in.Monitored != nil {
		c.Total = in.Monitored(scope)
	}
	firing, planned, wide := false, true, false
	down := map[string]bool{} // device → an alarm of it still fires
	for _, a := range alarms {
		c.Alarms = append(c.Alarms, a.ID)
		planned = planned && a.Planned
		firing = firing || a.Ended.IsZero()
		if a.Ended.After(c.Ended) {
			c.Ended = a.Ended
		}
		if KindOf(a.Rule) != Device {
			wide = true
		}
		for _, d := range a.Devices {
			down[d] = down[d] || a.Ended.IsZero()
		}
	}
	for d, still := range down {
		c.Lost = append(c.Lost, d)
		if !still {
			c.Back = append(c.Back, d)
		}
	}
	slices.Sort(c.Lost)
	slices.Sort(c.Back)
	if !wide && len(c.Lost) < 2 {
		return Case{}, false // one silent device is that device's own alarm
	}
	switch {
	case planned:
		c.State = Planned
	case !firing:
		c.State = Restored
	case len(c.Back) > 0:
		c.State = Restoring
	}
	if firing {
		c.Ended = time.Time{}
	}
	c.Notify = !planned
	for _, r := range in.Restarts {
		if r.Scope == scope && slices.Contains(c.Lost, r.Device) && !r.At.Before(c.Began) && (c.Ended.IsZero() || !r.At.After(c.Ended.Add(Join))) {
			c.Restarts = append(c.Restarts, r)
		}
	}
	slices.SortFunc(c.Restarts, func(a, b Restart) int { return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.ID, b.ID)) })
	for _, r := range in.Readings {
		if r.Scope == scope && slices.Contains(c.Lost, r.Device) && r.Taken.After(c.Began) && r.Received.After(r.Taken.Add(Hold)) &&
			(c.Ended.IsZero() || r.Taken.Before(c.Ended)) && !slices.Contains(c.DuringLoss, r.Device) {
			c.DuringLoss = append(c.DuringLoss, r.Device)
		}
	}
	slices.Sort(c.DuringLoss)
	sum := sha256.Sum256([]byte(scope.Tenant + "\x00" + scope.Site + "\x00" + scope.Domain + "\x00" + c.Began.UTC().Format(time.RFC3339Nano)))
	c.ID = hex.EncodeToString(sum[:8])
	c.describe()
	return c, true
}

var words = [...]string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"}

func devices(n int) string {
	word, noun := strconv.Itoa(n), " devices"
	if n < len(words) {
		word = words[n]
	}
	if n == 1 {
		noun = " device"
	}
	return word + noun
}

func (c *Case) describe() {
	across, clock := "", func(t time.Time) string { return t.UTC().Format("2 Jan 15:04 UTC") }
	switch {
	case len(c.Lost) == 0:
		across = " for " + c.Domain
	case c.Total > len(c.Lost):
		across = " for " + devices(len(c.Lost)) + " of " + strconv.Itoa(c.Total)
	default:
		across = " across " + devices(len(c.Lost))
	}
	c.Headline = "Monitoring visibility was lost" + across + ". Device and customer-service availability could not be determined during the gap."
	if c.State == Planned {
		c.Headline = "Planned work: monitoring visibility was lost" + across + "."
	}
	say := func(format string, args ...any) { c.Statement = append(c.Statement, fmt.Sprintf(format, args...)) }
	switch c.State {
	case Open:
		say("The first alarm began at %s. Nothing has answered since.", clock(c.Began))
	case Restoring:
		say("The first alarm began at %s. %d of %d devices answer again.", clock(c.Began), len(c.Back), len(c.Lost))
	default:
		say("The first alarm began at %s and the last ended at %s.", clock(c.Began), clock(c.Ended))
	}
	for _, r := range c.Restarts {
		began := ""
		if r.Uptime > 0 {
			began = fmt.Sprintf(" It had been running for %s.", r.Uptime.Round(time.Second))
		}
		say("%s reported a cold start at %s.%s", r.Device, clock(r.At), began)
	}
	if len(c.Restarts) > 0 {
		say("A cold start shows that the device restarted. It does not show when it went down, or that the restart began the loss.")
	}
	if n := len(c.DuringLoss); n > 0 {
		say("Readings that %s took during the gap arrived later: those devices were working, and their records were late.", devices(n))
	}
	if n := len(c.Alarms); n > 1 {
		say("The %d alarms come from one absence of data and are one observation.", n)
	}
	say("The reason is not known.")
}
