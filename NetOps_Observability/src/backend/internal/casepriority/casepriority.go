// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package casepriority decides how urgent a network problem is: P1 to P4, or
// "not assessed" with the reason. It is a pure function over facts the caller
// gathered; it reads nothing and knows no tenant.
//
// Three rules hold throughout:
//
//   - Priority is how much service is lost and how widely, not how sure anyone
//     is of the cause. The RCA verdict is not an input.
//   - A fact nobody could establish is a named unknown. It can raise a case to
//     P2 at most, and can never turn one into a quiet P4.
//   - Severity (what a device said about itself) is not an input either: a lost
//     last WAN link is P1 whether the box logged it as "critical" or "notice".
package casepriority

import (
	"sort"
	"strings"
)

// Level is a priority. Lower is more urgent; NotAssessed is none.
type Level int

const (
	NotAssessed Level = 0
	P1          Level = 1 // service lost for a site or wider: work it now
	P2          Level = 2 // part of a site lost, or a hub lost its protection
	P3          Level = 3 // degraded, or an ordinary site lost its protection
	P4          Level = 4 // minor, recovered or planned
)

func (l Level) String() string {
	if l < P1 || l > P4 {
		return "Not assessed"
	}
	return "P" + string(rune('0'+int(l)))
}

// moreUrgent orders levels; a level beats "not assessed".
func (l Level) moreUrgent(o Level) bool {
	if l == NotAssessed || o == NotAssessed {
		return l != NotAssessed && o == NotAssessed
	}
	return l < o
}

// State is what happened to the service.
type State string

const (
	Lost        State = "lost"        // nothing left to carry traffic
	Unprotected State = "unprotected" // still carried, with less behind it
	Degraded    State = "degraded"    // up but impaired
	Recovered   State = "recovered"
)

// Width is how much of the network it reaches.
type Width string

const (
	Wide Width = "wide" // hub, data center, core, controller, or 3+ sites
	Site Width = "site" // one ordinary site
	Part Width = "part" // part of a site
)

// matrix is the whole scale: state by width.
var matrix = map[State]map[Width]Level{
	Lost:        {Wide: P1, Site: P1, Part: P2},
	Unprotected: {Wide: P2, Site: P3, Part: P3},
	Degraded:    {Wide: P2, Site: P3, Part: P4},
	Recovered:   {Wide: P4, Site: P4, Part: P4},
}

// Question is one fact a rule needs. The caller answers the ones it can; an
// unanswered one is an unknown, never a "no".
type Question string

const (
	OtherPathUp           Question = "other_path_up"
	PeerDeviceUp          Question = "peer_device_up"
	CoreOrHub             Question = "core_or_hub"
	DistributionDevice    Question = "distribution_device"
	WANEdgeDevice         Question = "wan_edge_device"
	WANLink               Question = "wan_link"
	Uplink                Question = "uplink"
	ThreeSites            Question = "three_sites"
	SeveralDown           Question = "several_down"
	SecondWitness         Question = "second_witness"
	CollectorReachesOther Question = "collector_reaches_other_sites"
	ThreeAccessPoints     Question = "three_access_points"
	CompleteLoss          Question = "complete_loss"
	TwoVantages           Question = "two_vantages"
)

// wording: what is not known, and the two answers as an "If …" clause.
var wording = map[Question]struct{ unknown, yes, no string }{
	OtherPathUp:           {"whether another path is carrying the traffic", "another path is", "none is"},
	PeerDeviceUp:          {"whether a second device does the same job", "one does", "none does"},
	CoreOrHub:             {"whether this is a hub, core or data center device", "it is", "it is not"},
	DistributionDevice:    {"whether this is a distribution switch", "it is", "it is not"},
	WANEdgeDevice:         {"whether this device connects the site to the WAN", "it does", "it does not"},
	WANLink:               {"whether this is a WAN link", "it is", "it is not"},
	Uplink:                {"whether this port connects to another network device", "it does", "it does not"},
	ThreeSites:            {"whether three or more sites are affected", "they are", "they are not"},
	SeveralDown:           {"whether more of the site's tunnels are down", "more are", "no more are"},
	SecondWitness:         {"whether a second source sees it too", "one does", "none does"},
	CollectorReachesOther: {"whether the same collector still reaches other sites", "it does", "it does not"},
	ThreeAccessPoints:     {"whether three or more access points are down here", "they are", "they are not"},
	CompleteLoss:          {"whether all traffic is lost or only some", "all is", "only some is"},
	TwoVantages:           {"whether it fails from a second place too", "it does", "it does not"},
}

// Answers holds the facts the caller could establish.
type Answers map[Question]bool

// Fault is one thing wrong in a case.
type Fault struct {
	// Kind is the correlation signal kind or the alert rule name.
	Kind string
	// Where is the device, link or site as people call it.
	Where string
	// Role is the device role as classified, "" when unknown. Kept for learning.
	Role    string
	Answers Answers
	// Inferred marks a fault no device, controller or probe stated; only a
	// hypothesis says it is there. It can reach P2 at most.
	Inferred bool
	// Recovered, OperatorShut and Planned are each true only when established.
	Recovered    bool
	OperatorShut bool
	Planned      bool
}

// Unknown is one open question that changes the answer.
type Unknown struct {
	Question Question `json:"question"`
	Text     string   `json:"text"`
}

// Result is the assessment of a case.
type Result struct {
	Level Level  `json:"level"`
	Class Class  `json:"class,omitempty"`
	State State  `json:"state,omitempty"`
	Width Width  `json:"width,omitempty"`
	Role  string `json:"role,omitempty"`
	Where string `json:"where,omitempty"`
	// Reason is one plain sentence. It never mentions the cause.
	Reason   string    `json:"reason"`
	Unknowns []Unknown `json:"unknowns,omitempty"`
	// CouldBe is the level the open questions could lead to when that is more
	// urgent than Level, else NotAssessed.
	CouldBe Level `json:"could_be,omitempty"`
	// Planned is set when a maintenance window covers every fault; WouldBe is the
	// level without it.
	Planned bool  `json:"planned,omitempty"`
	WouldBe Level `json:"would_be,omitempty"`
	// NotClassified names the kinds no rule covers.
	NotClassified []string `json:"not_classified,omitempty"`
}

// Assess sets the priority of a case from its faults. The order of the faults
// does not matter.
func Assess(faults []Fault) Result {
	var open []Fault
	var missing []string
	recovered, shut, planned := 0, 0, 0
	for _, f := range faults {
		c, ok := ClassOf(f.Kind)
		switch {
		case !ok:
			missing = append(missing, f.Kind)
			continue
		case c == NotAFault:
			continue
		case f.Recovered:
			recovered++
			continue
		case f.OperatorShut:
			shut++
			continue
		}
		if f.Planned {
			planned++
		}
		open = append(open, f)
	}
	sort.Strings(missing)
	missing = compact(missing)

	if len(open) == 0 {
		return quiet(recovered, shut, missing)
	}
	best := assessFault(open[0])
	for _, f := range open[1:] {
		if r := assessFault(f); before(r, best) {
			best = r
		}
	}
	best.NotClassified = missing
	// A window that leaves one fault uncovered explains nothing about that fault,
	// so it changes nothing.
	if planned == len(open) {
		best.Planned, best.WouldBe = true, best.Level
		best.Level, best.CouldBe = P4, NotAssessed
		best.Reason = "Planned work. Without the maintenance window this would be " + best.WouldBe.String() + ". " + best.Reason
	}
	return best
}

func quiet(recovered, shut int, missing []string) Result {
	r := Result{NotClassified: missing}
	switch {
	case len(missing) > 0:
		// Something is reported and no rule reads it: that is not a P4.
		r.Reason = "No priority rule covers this kind of event: " + strings.Join(missing, ", ") + "."
	case shut > 0:
		r.Level, r.State, r.Width, r.Reason = P4, Degraded, Part, "Shut down by an operator. Nothing else failed because of it."
	case recovered > 0:
		r.Level, r.State, r.Width, r.Reason = P4, Recovered, Part, "Every fault has recovered."
	default:
		r.Reason = "No fault is recorded in this case."
	}
	return r
}

// before orders two assessments: urgency, then the broader class, then the name,
// so the same faults always give the same headline.
func before(a, b Result) bool {
	if a.Level != b.Level {
		return a.Level.moreUrgent(b.Level)
	}
	if ra, rb := classRank[a.Class], classRank[b.Class]; ra != rb {
		return ra < rb
	}
	return a.Where < b.Where
}

// outcome is what one rule says when every question it asked has an answer.
type outcome struct {
	level Level
	state State
	width Width
	text  string // what is wrong, starting in lower case after "<where>: "
}

func on(s State, w Width, text string) outcome {
	return outcome{level: matrix[s][w], state: s, width: w, text: text}
}

// at overrides the matrix where a class has a level of its own.
func (o outcome) at(l Level) outcome { o.level = l; return o }

func assessFault(f Fault) Result {
	class, _ := ClassOf(f.Kind)
	worst, best, unknowns := explore(rules[class], f.Answers, fixed[f.Kind])
	r := Result{Level: worst.level, Class: class, State: worst.state, Width: worst.width, Role: f.Role, Where: f.Where}
	r.Reason = sentence(f.Where, worst.text)

	if best.level != worst.level {
		// The facts decide the state and the width, and some are missing: say
		// only what is known, never the hopeful branch as if it were seen.
		r.State, r.Width = "", ""
		r.Reason = sentence(f.Where, titles[class])
		if worst.level == P1 {
			r.Level, r.CouldBe = P2, P1
		}
		for _, u := range unknowns {
			r.Unknowns = append(r.Unknowns, Unknown{Question: u.q, Text: wording[u.q].unknown})
		}
		r.Reason += notKnown(unknowns, worst.level, r.Level)
	}
	if f.Inferred && r.Level == P1 {
		r.Level, r.CouldBe = P2, P1
		r.Reason += " No device, controller or probe reported this directly, so it is not P1."
	}
	return r
}

func sentence(where, text string) string {
	if where == "" {
		return strings.ToUpper(text[:1]) + text[1:] + "."
	}
	return where + ": " + text + "."
}

func notKnown(us []open, worst, level Level) string {
	texts := make([]string, 0, len(us))
	for _, u := range us {
		texts = append(texts, wording[u.q].unknown)
	}
	s := " Not known: " + strings.Join(texts, "; ") + "."
	if worst.moreUrgent(level) {
		if len(us) == 1 {
			w := wording[us[0].q]
			clause := w.no
			if us[0].worstWhen {
				clause = w.yes
			}
			return s + " If " + clause + ", this is " + worst.String() + "."
		}
		return s + " At worst this is " + worst.String() + "."
	}
	return s
}

// open is a question whose answer changes the level.
type open struct {
	q         Question
	worstWhen bool // the answer that leads to the more urgent level
}

// rule decides one class. It asks for the facts it needs, in order; a question
// it does not ask does not matter for that fault.
type rule func(ask func(Question) bool) outcome

// explore runs the rule over every possible answer to the questions nobody
// could answer, and returns the most and least urgent results plus the questions
// that make the difference. A rule asks at most a handful, so this is tiny.
func explore(r rule, known, always Answers) (worst, best outcome, unknowns []open) {
	given := Answers{}
	for q, v := range known {
		given[q] = v
	}
	for q, v := range always {
		given[q] = v
	}
	seen := map[Question]bool{}
	var walk func() (outcome, outcome)
	walk = func() (outcome, outcome) {
		var pending Question
		o := r(func(q Question) bool {
			if v, ok := given[q]; ok {
				return v
			}
			if pending == "" {
				pending = q
			}
			return false
		})
		if pending == "" {
			return o, o
		}
		given[pending] = true
		yw, yb := walk()
		given[pending] = false
		nw, nb := walk()
		delete(given, pending)
		if yw.level != nw.level || yb.level != nb.level {
			if !seen[pending] {
				seen[pending] = true
				unknowns = append(unknowns, open{q: pending, worstWhen: yw.level.moreUrgent(nw.level) || yw.level == nw.level && yb.level.moreUrgent(nb.level)})
			}
		}
		w, b := yw, yb
		if nw.level.moreUrgent(w.level) {
			w = nw
		}
		if b.level.moreUrgent(nb.level) {
			b = nb
		}
		return w, b
	}
	worst, best = walk()
	// walk finds the deepest question first; people read the first one asked first.
	for i, j := 0, len(unknowns)-1; i < j; i, j = i+1, j-1 {
		unknowns[i], unknowns[j] = unknowns[j], unknowns[i]
	}
	return worst, best, unknowns
}

func compact(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
