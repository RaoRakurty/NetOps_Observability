// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package casebrief is the one writer of an RCA case. It turns a case's
// observations, claims and policy result into a versioned brief that the report,
// the browser, the exports, tickets, notifications and Iris all print, so they
// cannot tell the case differently.
//
// Two layers, kept apart:
//
//   - facts (facts.go): observations grouped only when the same source saw the
//     same thing on the same object, or on sibling objects of one device. Every
//     time, reporter and object in a sentence comes from ONE fact.
//   - language (vocabulary.go, compose.go): how an engineer says that fact. A new
//     technology is a vocabulary row; an event with no row still names its
//     source, object, time and recorded details.
//
// The package is pure: no I/O, no clock, no dependency on the report or the
// ticket worker. It never decides anything: claims, impact, recovery and policy
// arrive decided.
package casebrief

import "time"

// Version of the brief contract. Readers refuse a major they do not know.
const Version = "brief/1"

// Class is what an observation says about its object.
type Class string

const (
	ClassFault    Class = "fault"    // a component or service reported in trouble
	ClassFailed   Class = "failed"   // an active check that failed
	ClassDegraded Class = "degraded" // an active check that answered, but worse than usual
	ClassPassed   Class = "passed"   // an active check that passed
	ClassUser     Class = "user"     // errors measured on real user traffic
	ClassTraffic  Class = "traffic"  // real traffic volume away from normal
	ClassChange   Class = "change"   // a change or an admin action
)

// Object is what an observation is about.
type Object struct {
	Type string `json:"type,omitempty"`
	Name string `json:"name"`
	// Device is the device or parent the object sits on ("" = none recorded).
	Device string `json:"device,omitempty"`
	// DeviceID is the inventory record that name belongs to ("" = not resolved). The
	// recorded name is kept: it is what the evidence says.
	DeviceID string `json:"device_id,omitempty"`
}

// Observation is one stored evidence row, already decoded and masked for the
// caller. Value and Baseline are nil when the row does not prove a measurement.
type Observation struct {
	ID, Kind, Label, Observer, ObserverType string
	Class                                   Class
	Object                                  Object
	// Details are the recorded attributes the reader may see (peer, vlan, …).
	Details map[string]string
	// Plane is the kind of measurement the row came from (control plane, active check, …).
	Plane           string
	Value, Baseline *float64
	Severity        string
	At              time.Time
	// Since is when the reported condition began, if the source says so and it was earlier.
	Since time.Time
	Clock string
	// RecoveredAt is when this object's own fault was seen to recover (zero =
	// never seen). The caller matches it per object and fault family.
	RecoveredAt time.Time
	// LapsedAt is a recovery of this object that did not last: it failed again after it.
	LapsedAt time.Time
	// AwaitsRecovery: this fault says itself when it ends, and has not said so.
	AwaitsRecovery bool
	// Check is what is known about a monitoring check beyond its failures (nil = nothing).
	Check *CheckState
	// Service is the tested service of a monitoring check ("TCP/443"); "" when the
	// check does not say, or tests none.
	Service string
	// CheckID tells apart the checks of one service and address; Context says how they
	// differ, by name (site_id, schedule_id, network_context, …).
	CheckID string
	Context map[string]string
	// Node is the engine's relationship key for this observation.
	Node string
}

// Fact is one observation, or a defined group of equivalent ones: the same
// source, the same event and state, on one object or on sibling objects.
type Fact struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Class       Class             `json:"class"`
	Observer    string            `json:"observer"`
	Source      string            `json:"source,omitempty"`
	Objects     []Object          `json:"objects"`
	Services    []string          `json:"services,omitempty"`
	Details     map[string]string `json:"details,omitempty"`
	Value       *float64          `json:"value,omitempty"`
	Baseline    *float64          `json:"baseline,omitempty"`
	FirstAt     time.Time         `json:"first_at"`
	Since       time.Time         `json:"since,omitzero"`
	LastAt      time.Time         `json:"last_at"`
	Count       int               `json:"count"`
	EvidenceIDs []string          `json:"evidence_ids"`
	Clock       string            `json:"clock,omitempty"`
	// Status: open (no recovery seen), partial, recovered, event (nothing to
	// recover from: a change, a passed check).
	Status      string    `json:"status"`
	RecoveredAt time.Time `json:"recovered_at,omitzero"`

	severity int
	label    string
	term     Term
	open     []member // objects with no recovery seen
	back     []member // objects that recovered
	awaits   bool
	run      *CheckState // of a fact about one check
	nodes    map[string]bool
}

// CheckState is how a monitoring check itself went on after it failed.
type CheckState struct {
	// Passes is the number of measurement intervals in a row that passed, since PassedSince.
	Passes      int
	PassedSince time.Time
	// Failures is how often the check failed within Window, stated only when that is
	// often enough to call the check unstable.
	Failures int
	Window   time.Duration
	// NoResultFrom and NoResultTo bound the longest time without any result.
	NoResultFrom, NoResultTo time.Time
	// FailedAgainAfter is an earlier recovery the check did not keep.
	FailedAgainAfter time.Time
	// SilentSince is the check's last result when it has stopped reporting.
	SilentSince time.Time
}

// Reroute is a trace that reached the target without the component that failed.
type Reroute struct {
	At   time.Time
	Away string // the component that failed
	Via  string // the device the trace crossed instead; "" when more than one could be meant
}

type member struct {
	obj         Object
	service     string
	check       string
	context     map[string]string
	last, recov time.Time
	lapsed      time.Time // a recovery it did not keep
}

// Line is one sentence or two with the facts they rest on. Form says which rule
// built it; a line with no fact rests on the named non-fact basis (Basis).
type Line struct {
	Form  string   `json:"form"`
	Text  string   `json:"text"`
	Facts []string `json:"facts,omitempty"`
	Basis string   `json:"basis,omitempty"` // claims | policy | impact | coverage
}

// Outcome is what one result of the check leads to.
type Outcome struct {
	If   string `json:"if"`
	Then string `json:"then"`
}

// Next is the one first check.
type Next struct {
	Owner    string    `json:"owner"`
	Check    string    `json:"check"`
	Outcomes []Outcome `json:"outcomes"`
	Text     string    `json:"text"`
	Facts    []string  `json:"facts,omitempty"`
}

// Brief is the case, written once for every surface.
type Brief struct {
	Version string `json:"version"`
	// Key names the state a responder acts on: what failed, whether it is still
	// open, which kinds of evidence measure its effect, and the next check. It
	// holds no time, count or reading, so a ticket is updated when the case
	// changes, not each time a check repeats.
	Key string `json:"key"`
	// Marker is the case's environment or lifecycle warning ("" = none).
	Marker string `json:"marker,omitempty"`
	// First view, for the NOC.
	Headline Line `json:"headline"`
	// Subject is the headline for a ticket: it says first when the fault is over.
	Subject string `json:"subject"`
	// Finding is what the evidence establishes, and what it leaves open.
	Finding Line `json:"finding"`
	// Now is the condition at the last observation.
	Now    Line `json:"now"`
	Impact Line `json:"impact"`
	Next   Next `json:"next"`
	Ticket Line `json:"ticket"`
	// Case is why the case was closed; absent while it is open.
	Case Line `json:"case,omitzero"`
	// Location is where the failure is, or how far the evidence goes. Escalate
	// names the conditions that change who acts.
	Location Line `json:"location"`
	Escalate Line `json:"escalate"`
	// Incident is the one count of the case's evidence and what it establishes.
	Incident Incident `json:"incident"`
	// Primary is the failure all of the lines above speak of.
	Primary *Primary `json:"primary,omitempty"`
	// The engineer's view: what was seen, what it proves, what it does not.
	Evidence []Line `json:"evidence"`
	Boundary []Line `json:"boundary"`
	Missing  []Line `json:"missing,omitempty"`
	Test     Line   `json:"test"`
	// The business reader: what happened, its verified extent, status and next action.
	Executive []Line `json:"executive"`
	Facts     []Fact `json:"facts"`
}

// Path is the measured path of the case's failing check, already judged.
type Path struct {
	// DeniedBy names the device whose own record says it denied this flow.
	DeniedBy string
	// DeniedRecord is that record's evidence id.
	DeniedRecord string
	DeniedAt     time.Time
	// DeniedRule, DeniedSource and Flow ("TCP/443") are that record's own values.
	DeniedRule, DeniedSource, Flow string
	Target                         string
	// LastReply names the last hop that answered a trace that did not arrive.
	LastReply string
	LastHop   int
	Reached   bool
	// Crossed are the known devices that answered on the path.
	Crossed []string
	Next    Next
}

// Counter is one object that stands for many low-severity records. In a busy period the engine
// counts them instead of opening a case for each.
type Counter struct{ Records, Objects int }

// Input is everything the brief may say, decided elsewhere.
type Input struct {
	Observations []Observation
	// Linked lists the pairs of Observation.Node the engine related.
	Linked [][2]string
	// WeaklyLinked are pairs the engine joined only by a shared label. They
	// explain why two events are in one case and prove nothing about them.
	WeaklyLinked [][2]string
	// Open is false once the case is closed or merged.
	Open bool
	// Closure is how a closed case ended.
	Closure Closure
	// MergedInto is the surviving case's display id.
	MergedInto string
	Validation bool
	// Counter is set when the case is the engine's count of low-severity records in a busy
	// period, not an incident.
	Counter *Counter
	// Shared is set when the engine found what the losses of the case have in common.
	Shared *SharedCause
	// Internal: every observation is the platform's own monitoring check.
	Internal bool
	// RecoveryUnread: recoveries after the case window could not be read.
	RecoveryUnread bool
	// FaultClaim is observed | suspected | confirmed; ConfirmedBy its two sources.
	FaultClaim  string
	ConfirmedBy []string
	// CauseClaim is not_determined | possible | likely | confirmed.
	CauseClaim string
	// CauseLine is the claim model's own sentence about the cause ("" = none).
	Cause, CauseLine string
	// ImpactRealUser is the report's real-user impact state.
	ImpactRealUser string
	// Path is what a trace of the failing check showed (nil = none matched).
	Path *Path
	// Reroute is set when a later trace shows the traffic on another way.
	Reroute *Reroute
	// Suspect names the device or handoff the engine's evidence points at. SuspectHandoff is true
	// for a handoff: it is no device of the failure, and belongs to the case as a whole.
	Suspect        string
	SuspectHandoff bool
	// Located names the handoff that every source of a confirmed fault names itself.
	Located string
	// Services the engine placed in the case's scope.
	Services []string
	// Missing evidence, in words.
	Missing []string
	Owner   string
	// Ticket: the policy's result and what exists. Empty Policy = not evaluated.
	TicketPolicy, TicketReason, TicketState string
}
