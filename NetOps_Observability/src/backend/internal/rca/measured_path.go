// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// measured_path.go — which stored path trace belongs to a case, and what may
// be said about where the traffic stopped.
//
// Two rules hold everywhere in this file:
//
//   - A trace belongs to a case only when the same tenant's same vantage traced
//     the same address while its check was failing. A trace from another time is
//     shown with its own time and never explains the failure.
//   - A failure location is named only by a direct record: a device that says it
//     denied this flow. The last hop that answered is not a location. Routers
//     often do not answer traces, so silence after a hop proves nothing.
//
// Pure: no I/O, no clock.

import (
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"netops/backend/internal/casebrief"
	"netops/backend/internal/noclabel"
)

// Path finding states.
const (
	PathBlockVerified   = "block_verified"   // a device recorded that it denied the flow
	PathLocationUnknown = "location_unknown" // the trace did not reach the target
	PathReached         = "reached"          // the trace reached the target
	PathConflict        = "conflict"         // traces of the same moment disagree
	PathOtherTime       = "other_time"       // only traces from before or after the failure exist
	PathTopologyOnly    = "topology_only"    // no trace; known topology is context
	PathNone            = "none"             // no trace and no topology
	PathUnread          = "unread"           // the path store could not be read
	PathRelated         = "related_trace"    // only traces of another protocol or port exist
)

// Relation of a trace to the failing check.
const (
	PathDuring = "during"
	PathBefore = "before"
	PathAfter  = "after"
)

// pathGrace covers one trace interval: a trace started right after the last
// failed check still describes the failing path.
const pathGrace = 2 * time.Minute

const (
	maxPathTargets = 4
	denialSkew     = 30 * time.Second
	pathContext    = time.Hour // how far around the failure a trace is still worth showing
)

// MeasuredHop is one probe position of a trace.
type MeasuredHop struct {
	TTL     int    `json:"ttl"`
	Address string `json:"address,omitempty"`
	Name    string `json:"name,omitempty"` // set only when the address belongs to a known device
	Replied bool   `json:"replied"`
	// nil when the hop did not answer: silence is not 0 ms and not 0 % loss.
	MinRTTms *float64 `json:"min_rtt_ms,omitempty"`
	LossPct  *float64 `json:"loss_pct,omitempty"`
	Role     string   `json:"role,omitempty"` // last_reply | denied | ""
}

// PathCandidate is one stored trace, as read for the case owner's tenant.
type PathCandidate struct {
	ObservationID, VantageID, Destination string
	Method, Protocol, SourceAddress       string
	Port                                  int    // of a TCP trace; 0 = not recorded
	Network                               string // network context (VRF) it was measured in
	ObservedAt                            time.Time
	Reached                               bool
	Hops                                  []MeasuredHop
}

// PathProbe is one failing check a trace can belong to.
type PathProbe struct {
	VantageID, Destination, Target, Protocol, Port string
	FirstFailed, LastFailed                        time.Time
	RecoveredAt                                    time.Time // zero = no recovery recorded
	Count                                          int
	// Named: the check aims at a name. Traces store addresses, and a name is
	// never resolved at read time (it may resolve differently today).
	Named bool
	// Partial: every failed result still got some answers, so the target is reachable
	// and the question is where packets are lost, not whether the service listens.
	Partial bool

	fails, clears []time.Time
	run           checkRun
	service       string // place, destination and service, without what tells two checks of it apart
}

// checkClear is one recovery of one check.
type checkClear struct {
	run checkRun
	at  time.Time
}

// SameService: the trace used the protocol and, for TCP, the port of the failed
// check. TCP/443 and TCP/8443 can meet different firewall rules and balancers. A
// trace merged from ICMP and TCP runs, or without a recorded port, is neither.
func (p PathProbe) SameService(c PathCandidate) bool {
	if p.Protocol == "" || c.Protocol != p.Protocol || c.Method == "traceroute_mixed" {
		return false
	}
	return p.Protocol == "icmp" || p.Port != "" && p.Port == strconv.Itoa(c.Port)
}

// flowName is a checked service in words: "TCP port 443", "ICMP".
func flowName(protocol, port string) string {
	switch {
	case protocol == "":
		return ""
	case protocol == "icmp":
		return "ICMP"
	case port == "" || port == "0":
		return strings.ToUpper(protocol) + " (port not recorded)"
	}
	return strings.ToUpper(protocol) + " port " + port
}

func (p PathProbe) flow() string {
	if n := flowName(p.Protocol, p.Port); n != "" {
		return n
	}
	return "The failed check"
}

// DenialMatch is a device's own record that it denied the checked flow.
type DenialMatch struct {
	Device     string    `json:"device"`
	Rule       string    `json:"rule,omitempty"`
	At         time.Time `json:"at"`
	Source     string    `json:"source"`
	Dest       string    `json:"destination"`
	Port       string    `json:"port"`
	Protocol   string    `json:"protocol"`
	EvidenceID string    `json:"evidence_id,omitempty"`
}

// MeasuredPath is the trace chosen for the case.
type MeasuredPath struct {
	ObservationID string        `json:"observation_id"`
	VantageID     string        `json:"vantage_id"`
	SourceAddress string        `json:"source_address,omitempty"`
	Destination   string        `json:"destination"`
	Target        string        `json:"target,omitempty"`
	Protocol      string        `json:"protocol"`
	Method        string        `json:"method"`
	Port          string        `json:"port,omitempty"`
	ObservedAt    time.Time     `json:"observed_at"`
	Relation      string        `json:"relation"`
	Reached       bool          `json:"reached"`
	Hops          []MeasuredHop `json:"hops"`
	LastReplyTTL  int           `json:"last_reply_ttl,omitempty"`
	Matches       int           `json:"matches"` // traces that matched the same check
	// SameService: this is a trace of the failed check's own protocol and port.
	SameService bool `json:"same_service"`
	TracePort   int  `json:"trace_port,omitempty"`
	// Networks counts the network contexts (VRFs) whose traces fit this check. With
	// more than one, nothing says which of them the check used.
	Networks int `json:"networks,omitempty"`
	// Flow is what the trace sent, in words: "TCP port 443", "ICMP".
	Flow string `json:"flow"`
	// Change says that traces of this check took different ways; Other is the
	// nearest one that did.
	Change string     `json:"change,omitempty"`
	Other  *OtherPath `json:"other,omitempty"`
}

// How the path of one check changed between its traces.
const (
	PathMoved     = "moved"     // one change
	PathAlternate = "alternate" // more than one
)

// OtherPath is a trace of the same check that shows another way.
type OtherPath struct {
	ObservationID string        `json:"observation_id"`
	ObservedAt    time.Time     `json:"observed_at"`
	Reached       bool          `json:"reached"`
	Hops          []MeasuredHop `json:"hops"`
}

// PathFinding is everything a screen, a PDF or a ticket may say about the path.
type PathFinding struct {
	State      string         `json:"state"`
	Badge      string         `json:"badge"`
	Headline   string         `json:"headline"`
	Statement  string         `json:"statement"`
	WhyTitle   string         `json:"why_title"`
	Why        []PathNote     `json:"why,omitempty"`
	Next       casebrief.Next `json:"next"`
	Path       *MeasuredPath  `json:"path,omitempty"`
	Denial     *DenialMatch   `json:"denial,omitempty"`
	Membership []PathMember   `json:"membership,omitempty"`
	// partial: the check lost part of its packets (PathProbe.Partial).
	partial bool
}

// PathNote is one labelled fact beside the path.
type PathNote struct {
	Label string `json:"label"`
	Text  string `json:"text"`
}

// PathMember is one device or transport the topology lists (no path implied).
type PathMember struct {
	Name     string `json:"name"`
	Relation string `json:"relation"`
	Peer     string `json:"peer,omitempty"`
}

// PathProbes lists the case's failing checks that a trace could belong to,
// most failed first. Lab, debug and validation checks never carry a path.
func PathProbes(signals []map[string]any) []PathProbe {
	byKey := map[string]*PathProbe{}
	recovered := map[string][]checkClear{}
	for _, s := range signals {
		kind := asString(s["kind"])
		if !strings.HasPrefix(kind, "probe_loss") || isDebugProbe(s) || IsValidationSignal(s) {
			continue
		}
		clear := strings.HasSuffix(kind, "_clear")
		if !clear && !signalAttached(s) {
			continue // a recovery counts even when the engine did not attach it
		}
		vantage, dst, ok := strings.Cut(asString(s["entity_id"]), "->")
		at, okT := parseChTS(asString(s["ts"]))
		if !ok || !okT {
			continue
		}
		vantage, dst = strings.TrimSpace(vantage), strings.TrimSpace(dst)
		if obs := asString(s["observer_id"]); obs != "" {
			vantage = obs
		}
		key := vantage + "|" + strings.ToLower(dst) + "|" + rcaCheckKey(s)
		if clear {
			service := vantage + "|" + strings.ToLower(dst) + "|" + rcaCheckService(s)
			recovered[service] = append(recovered[service], checkClear{run: checkRunOf(s), at: at})
			continue
		}
		p := byKey[key]
		if p == nil {
			target := attrStr(s["attrs"], "target")
			p = &PathProbe{VantageID: vantage, Destination: dst, Target: target, FirstFailed: at, LastFailed: at,
				Protocol: probeProtocol(attrStr(s["attrs"], "probe_kind")), Port: targetPort(target), Named: net.ParseIP(dst) == nil, Partial: true}
			p.run, p.service = checkRunOf(s), vantage+"|"+strings.ToLower(dst)+"|"+rcaCheckService(s)
			byKey[key] = p
		}
		p.Count++
		if v := asFloat(s["value"]); v <= 0 || v >= 100 {
			p.Partial = false
		}
		p.fails = append(p.fails, at)
		if at.Before(p.FirstFailed) {
			p.FirstFailed = at
		}
		if at.After(p.LastFailed) {
			p.LastFailed = at
		}
	}
	out := make([]PathProbe, 0, len(byKey))
	failing := map[string][]*PathProbe{}
	for _, p := range byKey {
		failing[p.service] = append(failing[p.service], p)
	}
	for service, clears := range recovered {
		probes := failing[service]
		runs := make([]checkRun, len(probes))
		for i, p := range probes {
			runs[i] = p.run
		}
		for _, c := range clears {
			for i, yes := range c.run.speaksFor(runs) {
				if yes {
					probes[i].clears = append(probes[i].clears, c.at)
				}
			}
		}
	}
	for _, p := range byKey {
		for _, r := range p.clears {
			if r.After(p.LastFailed) && (p.RecoveredAt.IsZero() || r.Before(p.RecoveredAt)) {
				p.RecoveredAt = r
			}
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Named != b.Named {
			return !a.Named
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.VantageID+"|"+a.Destination+"|"+a.Protocol+"|"+a.Port+"|"+a.Target < b.VantageID+"|"+b.Destination+"|"+b.Protocol+"|"+b.Port+"|"+b.Target
	})
	if len(out) > maxPathTargets {
		out = out[:maxPathTargets]
	}
	return out
}

func signalAttached(s map[string]any) bool {
	v, stamped := s["attached"]
	if !stamped {
		return true
	}
	b, ok := v.(bool)
	return !ok || b
}

func probeProtocol(kind string) string {
	switch strings.ToLower(kind) {
	case "icmp", "ping":
		return "icmp"
	case "tcp", "http", "https", "tls":
		return "tcp"
	case "udp", "dns":
		return "udp"
	}
	return ""
}

func targetPort(target string) string {
	if i := strings.Index(target, "://"); i >= 0 {
		scheme := strings.ToLower(target[:i])
		host, _, _ := strings.Cut(target[i+3:], "/")
		if _, port, err := net.SplitHostPort(host); err == nil {
			return port
		}
		return map[string]string{"https": "443", "http": "80"}[scheme]
	}
	if _, port, err := net.SplitHostPort(target); err == nil {
		return port
	}
	return ""
}

// PathRelation places a trace against a failing check. A trace taken after the
// check passed again and before it failed again is not a trace of the failure.
func PathRelation(at time.Time, p PathProbe) string {
	if at.Before(p.FirstFailed) {
		return PathBefore
	}
	if at.After(p.LastFailed.Add(pathGrace)) {
		return PathAfter
	}
	var lastFail time.Time
	for _, f := range p.fails {
		if !f.After(at) && f.After(lastFail) {
			lastFail = f
		}
	}
	for _, c := range p.clears {
		if c.After(lastFail) && !c.After(at) {
			return PathAfter
		}
	}
	return PathDuring
}

func sameAddress(a, b string) bool {
	x, y := net.ParseIP(strings.TrimSpace(a)), net.ParseIP(strings.TrimSpace(b))
	return x != nil && y != nil && x.Equal(y)
}

// matchPath picks the trace for one check: of the same service and the failing
// period when one exists, then of another service in that period, then nearest to
// the last failed check. conflict = traces of the same service and the failing
// period disagree on a hop or on the outcome.
func matchPath(p PathProbe, cands []PathCandidate) (best *MeasuredPath, conflict bool) {
	type scored struct {
		c   PathCandidate
		rel string
		own bool // the failed check's own protocol and port
	}
	var hits []scored
	seen := map[string]bool{}
	for _, c := range cands {
		if c.VantageID != p.VantageID || !sameAddress(c.Destination, p.Destination) || c.ObservedAt.IsZero() || len(c.Hops) == 0 {
			continue
		}
		// The collector stores an unchanged run again under a new id.
		k := c.Protocol + "|" + strconv.Itoa(c.Port) + "|" + c.Method + "|" + c.ObservedAt.UTC().Format(time.RFC3339Nano)
		if seen[k] {
			continue
		}
		seen[k] = true
		hits = append(hits, scored{c, PathRelation(c.ObservedAt, p), p.SameService(c)})
	}
	if len(hits) == 0 {
		return nil, false
	}
	networks := map[string]bool{}
	for _, h := range hits {
		if h.own {
			networks[h.c.Network] = true
		}
	}
	if len(networks) > 1 { // one address in two VRFs is two destinations
		for i := range hits {
			hits[i].own = false
		}
	}
	class := func(h scored) int {
		switch {
		case h.own && h.rel == PathDuring:
			return 3
		case h.rel == PathDuring:
			return 2
		case h.own:
			return 1
		}
		return 0
	}
	top3 := 0
	for _, h := range hits {
		top3 = max(top3, class(h))
	}
	pool := hits[:0:0]
	for _, h := range hits {
		if class(h) == top3 {
			pool = append(pool, h)
		}
	}
	dist := func(t time.Time) time.Duration { return t.Sub(p.LastFailed).Abs() }
	sort.SliceStable(pool, func(i, j int) bool {
		a, b := pool[i].c, pool[j].c
		if am, bm := a.Protocol == p.Protocol, b.Protocol == p.Protocol; am != bm {
			return am
		}
		if da, db := dist(a.ObservedAt), dist(b.ObservedAt); da != db {
			return da < db
		}
		return a.ObservationID < b.ObservationID
	})
	top := pool[0]
	for _, h := range pool {
		if top3 == 3 && disagree(top.c, h.c) {
			conflict = true
		}
	}
	mp := &MeasuredPath{
		ObservationID: top.c.ObservationID, VantageID: p.VantageID, SourceAddress: top.c.SourceAddress,
		Destination: p.Destination, Target: p.Target, Protocol: top.c.Protocol, Method: top.c.Method, Port: p.Port,
		ObservedAt: top.c.ObservedAt, Relation: top.rel, Reached: top.c.Reached, Matches: len(pool),
		Hops: append([]MeasuredHop(nil), top.c.Hops...), SameService: top.own, TracePort: top.c.Port,
	}
	if len(networks) > 1 {
		mp.Networks = len(networks)
	}
	if top.own {
		var own []PathCandidate
		for _, h := range hits {
			if h.own {
				own = append(own, h.c)
			}
		}
		mp.Change, mp.Other = pathChange(top.c, own)
	}
	sort.SliceStable(mp.Hops, func(i, j int) bool { return mp.Hops[i].TTL < mp.Hops[j].TTL })
	last := -1
	for i, h := range mp.Hops {
		if h.Replied {
			last = i
		} else {
			mp.Hops[i].MinRTTms, mp.Hops[i].LossPct = nil, nil
		}
	}
	if last >= 0 {
		mp.LastReplyTTL = mp.Hops[last].TTL
		if !mp.Reached {
			mp.Hops[last].Role = "last_reply"
		}
	}
	return mp, conflict
}

// pathChange compares the traces of one check in order of time: did the traffic
// change its way, once or more often, and which trace shows the other way?
func pathChange(top PathCandidate, own []PathCandidate) (string, *OtherPath) {
	sort.SliceStable(own, func(i, j int) bool { return own[i].ObservedAt.Before(own[j].ObservedAt) })
	changes := 0
	var other *PathCandidate
	for i := range own {
		if i > 0 && otherWay(own[i-1], own[i]) {
			changes++
		}
		if otherWay(top, own[i]) && (other == nil || own[i].ObservedAt.Sub(top.ObservedAt).Abs() < other.ObservedAt.Sub(top.ObservedAt).Abs()) {
			other = &own[i]
		}
	}
	if other == nil {
		return "", nil
	}
	change := PathMoved
	if changes > 1 {
		change = PathAlternate
	}
	o := &OtherPath{ObservationID: other.ObservationID, ObservedAt: other.ObservedAt, Reached: other.Reached, Hops: slices.Clone(other.Hops)}
	sort.SliceStable(o.Hops, func(i, j int) bool { return o.Hops[i].TTL < o.Hops[j].TTL })
	for i, h := range o.Hops {
		if !h.Replied {
			o.Hops[i].MinRTTms, o.Hops[i].LossPct = nil, nil
		}
	}
	return change, o
}

// NearestTraces picks which stored traces are worth reading hop by hop: up to n
// from the failing period and the last one before it (the path before a change),
// else the two nearest ones.
func NearestTraces(p PathProbe, metas []PathCandidate, n int) []PathCandidate {
	var during, other []PathCandidate
	seen := map[string]bool{}
	for _, c := range metas {
		k := c.Protocol + "|" + strconv.Itoa(c.Port) + "|" + c.Method + "|" + c.ObservedAt.UTC().Format(time.RFC3339Nano)
		if c.VantageID != p.VantageID || c.ObservedAt.IsZero() || seen[k] {
			continue
		}
		seen[k] = true
		if PathRelation(c.ObservedAt, p) == PathDuring {
			during = append(during, c)
		} else {
			other = append(other, c)
		}
	}
	pool := during
	var before []PathCandidate
	if len(pool) == 0 {
		pool, n = other, 2
	} else {
		for _, c := range other {
			if c.ObservedAt.Before(p.FirstFailed) && (len(before) == 0 || c.ObservedAt.After(before[0].ObservedAt)) {
				before = []PathCandidate{c}
			}
		}
	}
	sort.SliceStable(pool, func(i, j int) bool {
		di, dj := pool[i].ObservedAt.Sub(p.LastFailed).Abs(), pool[j].ObservedAt.Sub(p.LastFailed).Abs()
		return di < dj
	})
	if len(pool) > n {
		pool = pool[:n]
	}
	return append(pool, before...)
}

func disagree(a, b PathCandidate) bool { return a.Reached != b.Reached || otherWay(a, b) }

// otherWay: two devices answered at the same distance. A silent hop proves nothing.
func otherWay(a, b PathCandidate) bool {
	at := map[int]string{}
	for _, h := range a.Hops {
		if h.Replied {
			at[h.TTL] = h.Address
		}
	}
	for _, h := range b.Hops {
		if prev, ok := at[h.TTL]; ok && h.Replied && prev != h.Address {
			return true
		}
	}
	return false
}

// summarizesSeveralFlows: a cloud reject record can stand for a whole rule. The
// Azure and Google Cloud collectors send one per rule and read cycle, with the
// addresses of its first flow, the time of its last one and the number of flows as
// its value. AWS sends one record per flow; its value is bytes.
func summarizesSeveralFlows(s map[string]any) bool {
	return asString(s["metric_name"]) == "rejected_flow" && attrStr(s["attrs"], "provider") != "aws" && asFloat(s["value"]) != 1
}

// matchDenial finds a device's own record that it denied the checked flow.
// Source, destination, port, protocol and time must all be recorded and match;
// a record with a gap names nothing.
func matchDenial(mp *MeasuredPath, p PathProbe, signals []map[string]any) *DenialMatch {
	if mp == nil || mp.SourceAddress == "" || p.Port == "" || p.Protocol == "" {
		return nil
	}
	var found *DenialMatch
	for _, s := range signals {
		if !signalAttached(s) || IsValidationSignal(s) || isDebugProbe(s) {
			continue
		}
		a := s["attrs"]
		switch strings.ToUpper(attrStr(a, "action")) {
		case "DENY", "DENIED", "REJECT", "DROP", "BLOCK":
		default:
			continue
		}
		if summarizesSeveralFlows(s) {
			continue
		}
		at, ok := parseChTS(asString(s["ts"]))
		device := asString(s["entity_id"])
		// The device logs the packet; the check logs its own timeout a little later.
		if !ok || device == "" || at.Before(p.FirstFailed.Add(-denialSkew)) || at.After(p.LastFailed.Add(denialSkew)) {
			continue
		}
		if !sameAddress(attrStr(a, "srcaddr"), mp.SourceAddress) || !sameAddress(attrStr(a, "dstaddr"), p.Destination) ||
			attrStr(a, "dstport") != p.Port || !strings.EqualFold(attrStr(a, "protocol"), p.Protocol) {
			continue
		}
		d := &DenialMatch{Device: device, Rule: attrStr(a, "rule"), At: at, Source: mp.SourceAddress, Dest: p.Destination,
			Port: p.Port, Protocol: strings.ToUpper(p.Protocol), EvidenceID: asString(s["signal_id"])}
		if found != nil && found.Device != d.Device {
			return nil // two devices claim the same flow: no single location
		}
		if found == nil || d.At.Before(found.At) {
			found = d
		}
	}
	return found
}

// BuildPathFinding decides what the case may say about its path.
func BuildPathFinding(signals []map[string]any, cands []PathCandidate, readErr bool, topo TopologyContext) PathFinding {
	probes := PathProbes(signals)
	if readErr {
		return PathFinding{State: PathUnread, Badge: "Path not read", Headline: "The stored path traces could not be read",
			Statement: "A trace may exist. Reload the case before you conclude that there is none.",
			WhyTitle:  "What remains unknown?", Next: pathNext("NOC", "Reload this case", "Still not read", "trace the path by hand from the source of the failed check")}
	}
	var chosen *MeasuredPath
	var probe PathProbe
	conflict := false
	rank := func(m *MeasuredPath) int {
		switch {
		case m == nil:
			return 0
		case m.Relation == PathDuring && m.SameService:
			return 3
		case m.Relation == PathDuring:
			return 2
		}
		return 1
	}
	for _, p := range probes {
		if mp, c := matchPath(p, cands); rank(mp) > rank(chosen) {
			chosen, probe, conflict = mp, p, c
		}
	}
	if chosen == nil {
		return noPathFinding(probes, topo)
	}
	chosen.Flow = traceFlow(chosen)
	f := PathFinding{Path: chosen, partial: probe.Partial}
	target := pathTarget(probe)
	at := chosen.ObservedAt.UTC().Format("2006-01-02 15:04:05") + " UTC"
	from := chosen.VantageID
	proto := strings.ToUpper(chosen.Protocol)
	if chosen.Method == "traceroute_mixed" {
		proto = "Mixed ICMP and TCP"
	}
	if proto == "" {
		proto = "unknown-protocol"
	}
	scope := fmt.Sprintf("%s trace from %s to %s at %s.", proto, from, chosen.Destination, at)
	if !chosen.SameService && chosen.Networks == 0 {
		scope += fmt.Sprintf(" %s can take another path.", probe.flow())
	}
	if chosen.Matches > 1 {
		scope += fmt.Sprintf(" %d traces of this check were compared; the one nearest to the last failure is shown.", chosen.Matches)
	}
	last := hopName(chosen.Hops, chosen.LastReplyTTL)

	if chosen.Relation == PathDuring && !conflict {
		if d := matchDenial(chosen, probe, signals); d != nil {
			f.Denial = d
			for i, h := range chosen.Hops {
				if h.Replied && (strings.EqualFold(h.Name, d.Device) || h.Address == d.Device) {
					chosen.Hops[i].Role = "denied"
				}
			}
			name := noclabel.Entity(d.Device)
			f.State, f.Badge = PathBlockVerified, "Block verified"
			f.Headline = fmt.Sprintf("%s denied the connection to %s", name, target)
			f.Statement = fmt.Sprintf("%s recorded that it denied %s port %s from %s to %s.", name, d.Protocol, d.Port, d.Source, d.Dest)
			f.WhyTitle = "Why this location?"
			ev := fmt.Sprintf("%s logged the denial at %s UTC. Source, target, port and time match the failed check.", name, d.At.UTC().Format("2006-01-02 15:04:05"))
			if d.Rule != "" {
				ev += " Rule: " + d.Rule + "."
			}
			f.Why = []PathNote{{"Direct evidence", ev}, {"Scope", scope}}
			which := "the rule that denied this flow"
			if d.Rule != "" {
				which = "rule " + d.Rule
			}
			f.Next = pathNext("Security", fmt.Sprintf("Verify the intended policy for %s on %s and review the rule's change history", which, name),
				"The denial is intended", fmt.Sprintf("tell the owner of %s that policy blocks this flow, and change nothing", target),
				"The denial is not intended", "request a reviewed rule change, then repeat the failed check")
			return f
		}
	}
	related := chosen.Relation == PathDuring && !chosen.SameService
	switch {
	case related:
		f.State, f.Badge = PathRelated, "Related trace"
		f.Headline = fmt.Sprintf("The path of the failed check to %s was not traced", target)
		f.Statement = fmt.Sprintf("This trace used %s. %s can take another path or meet another firewall rule, so the trace does not show where the failed check stopped.", traceFlow(chosen), probe.flow())
		if chosen.Networks > 0 {
			f.Statement = fmt.Sprintf("%s was traced in %d network contexts (VRFs), and the failed check does not say which one it used. The trace shown is not tied to this check.", chosen.Destination, chosen.Networks)
		}
		f.WhyTitle = "What remains unknown?"
		f.Why = []PathNote{{"Not known", "The path of the failed check, and where it stopped."}, {"Scope", scope}}
		f.Next = pathNext("NOC", fmt.Sprintf("Trace the path from %s to %s with %s", from, chosen.Destination, traceWith(probe)),
			"The trace arrives", "repeat the failed check, because the path is open now", "The trace stops", "trace from a second location to separate the source side from the target side")
	case chosen.Relation != PathDuring:
		f.State, f.Badge = PathOtherTime, "Other time"
		word := map[string]string{PathBefore: "before the check failed", PathAfter: "after the check last failed"}[chosen.Relation]
		f.Headline = "No trace was taken while the check was failing"
		f.Statement = fmt.Sprintf("The nearest trace was taken %s. It does not show where the traffic stopped.", word)
		f.WhyTitle = "What remains unknown?"
		f.Why = []PathNote{{"Scope", scope}, {"Not known", "The path the traffic took during the failure."}}
		f.Next = pathNext("NOC", fmt.Sprintf("Trace the path from %s to %s with the protocol and port of the failed check", from, target),
			"The trace arrives", "repeat the failed check, because the path is open now", "The trace stops", "trace from a second location to separate the source side from the target side")
	case conflict && chosen.Change == PathMoved:
		f.State, f.Badge = PathConflict, "Path changed"
		f.Headline = fmt.Sprintf("The path to %s changed during the incident", target)
		f.Statement = "Traces of this check from before and after the change crossed different devices. No single stopping point is claimed."
		f.WhyTitle = "What remains unknown?"
		f.Why = []PathNote{{"Not known", "Which path carried the failed packets, when a check failed between two traces."}, {"Scope", scope}}
		f.Next = pathNext("NOC", "Compare the time of the path change with the routing events and the first failed check",
			"The check failed before the change", "examine the earlier path", "The check failed after the change", "examine the new path")
	case conflict:
		f.State, f.Badge = PathConflict, "Traces disagree"
		f.Headline = fmt.Sprintf("Traces to %s disagree", target)
		f.Statement = "Traces taken while the check was failing show different hops or different results. No single stopping point is claimed."
		f.WhyTitle = "What remains unknown?"
		f.Why = []PathNote{{"Possible explanations", "Traffic is spread over several paths, or the route changed between traces."}, {"Scope", scope}}
		f.Next = pathNext("NOC", fmt.Sprintf("Trace the path from %s to %s several times with different source ports", from, target),
			"Hops alternate", "parallel paths are in use, so test each one", "Hops are stable", "review routing changes at the time of the failure")
	case chosen.Reached && probe.Partial:
		f.State, f.Badge = PathReached, "Path complete"
		f.Headline = fmt.Sprintf("The trace reached %s", target)
		f.Statement = "The target answered this trace, but part of the check's packets were lost. One trace does not show where. Hops that did not answer are not faults."
		f.WhyTitle = "What remains unknown?"
		f.Why = []PathNote{{"Known", fmt.Sprintf("%s could reach the address over %s.", from, proto)}, {"Not known", "Which hop loses the packets."}, {"Scope", scope}}
		f.Next = pathNext("NOC", fmt.Sprintf("Measure packet loss at each hop from %s to %s, with 100 packets per hop", from, target),
			"Loss starts at one hop and continues to the target", "examine the link into that hop", "Loss appears at one hop only", "ignore it, because that router limits its own replies")
	case chosen.Reached:
		f.State, f.Badge = PathReached, "Path complete"
		f.Headline = fmt.Sprintf("The trace reached %s", target)
		f.Statement = "The network path was open to this trace while the check was failing. Hops that did not answer are not faults."
		f.WhyTitle = "What this rules out"
		f.Why = []PathNote{{"Known", fmt.Sprintf("%s could reach the address over %s.", from, proto)}, {"Not known", "Whether the service answered on its own port."}, {"Scope", scope}}
		f.Next = pathNext("NOC", fmt.Sprintf("Test the service port on %s from its own network", target),
			"It answers", "check firewall records for the source and port of the failed check", "It does not answer", "ask the service owner to verify that the service is listening")
	default:
		f.State, f.Badge = PathLocationUnknown, "Location unknown"
		f.WhyTitle = "What remains unknown?"
		if last == "" {
			f.Headline = fmt.Sprintf("No hop answered the trace to %s", target)
			f.Statement = "This does not locate the failure: routers may be set not to answer traces."
			f.Why = append(f.Why, PathNote{"Last verified point", "None."})
		} else {
			f.Headline = fmt.Sprintf("The last reply came from hop %d", chosen.LastReplyTTL)
			f.Statement = fmt.Sprintf("There is no evidence that %s caused the failure.", last)
			f.Why = append(f.Why, PathNote{"Last verified point", fmt.Sprintf("%s answered at hop %d.", last, chosen.LastReplyTTL)})
		}
		f.Why = append(f.Why,
			PathNote{"Possible explanations", "A device drops the traffic, a device does not answer traces, or the return path is broken."},
			PathNote{"Scope", scope})
		f.Next = pathNext("NOC", fmt.Sprintf("Trace the path to %s from a second location and check the firewall records at the edge of the target's network for this flow", target),
			"The flow is recorded there", "check the target and the return path",
			"The flow is not recorded there", fmt.Sprintf("examine the path between %s and that edge", lastOr(last, from)))
	}
	if note := changeNote(chosen); note.Text != "" {
		f.Why = append([]PathNote{note}, f.Why...)
	}
	return f
}

// changeNote says that the check's traffic took another way at another time.
func changeNote(m *MeasuredPath) PathNote {
	if m.Other == nil {
		return PathNote{}
	}
	hms := func(t time.Time) string { return t.UTC().Format("15:04:05") }
	a, b := m.Other.Hops, m.Hops
	first, second := m.Other.ObservedAt, m.ObservedAt
	if second.Before(first) {
		a, b, first, second = b, a, second, first
	}
	ttl, was, is := differentHop(a, b)
	if m.Change == PathAlternate {
		return PathNote{"Several paths", fmt.Sprintf("Traces of this check changed their path more than once. For example, hop %d was %s at %s UTC and %s at %s UTC.", ttl, was, hms(first), is, hms(second))}
	}
	return PathNote{"Path change", fmt.Sprintf("Between %s and %s UTC the path changed: at hop %d, %s replaced %s.", hms(first), hms(second), ttl, is, was)}
}

// differentHop names the first position at which two traces show two devices.
func differentHop(a, b []MeasuredHop) (ttl int, was, is string) {
	for _, x := range a {
		for _, y := range b {
			if x.TTL == y.TTL && x.Replied && y.Replied && x.Address != y.Address {
				return x.TTL, hopLabel(x), hopLabel(y)
			}
		}
	}
	return 0, "", ""
}

// traceFlow is what the trace itself sent.
func traceFlow(m *MeasuredPath) string {
	if m.Method == "traceroute_mixed" {
		return "a mix of ICMP and TCP"
	}
	if n := flowName(m.Protocol, strconv.Itoa(m.TracePort)); n != "" {
		return n
	}
	return "an unknown protocol"
}

// traceWith is the instruction to trace what the check sends.
func traceWith(p PathProbe) string {
	if p.Protocol == "" || p.Protocol != "icmp" && p.Port == "" {
		return "the protocol and port of the failed check"
	}
	return p.flow()
}

func noPathFinding(probes []PathProbe, topo TopologyContext) PathFinding {
	f := PathFinding{State: PathNone, Badge: "No measured path", Headline: "No path was measured for this case",
		Statement: "No trace is attached, so no hop and no failure location is shown.", WhyTitle: "Evidence limits"}
	named := ""
	for _, p := range probes {
		if p.Named && named == "" {
			named = p.Destination
		}
	}
	if named != "" {
		f.Why = append(f.Why, PathNote{"Trace not matched", fmt.Sprintf("The check aims at the name %s. Stored traces hold addresses only, so none can be matched to it.", named)})
	}
	if len(probes) > 0 {
		p := probes[0]
		f.Next = pathNext("NOC", fmt.Sprintf("Trace %s from %s", pathTarget(p), p.VantageID),
			"Reaches the target", "test the service", "Stops early", "trace from a second location")
	}
	seen := map[PathMember]bool{}
	for _, e := range topo.Edges {
		if m, ok := pathMember(topo, e); ok && !seen[m] && len(f.Membership) < 24 {
			seen[m] = true
			f.Membership = append(f.Membership, m)
		}
	}
	if len(f.Membership) == 0 {
		return f
	}
	f.State, f.Badge = PathTopologyOnly, "Topology only"
	f.Headline = "Known connections, no measured path"
	f.Statement = "The inventory lists these connections. They do not show the route the traffic took or where it stopped."
	f.Why = append(f.Why, PathNote{"No hop sequence", "No trace is attached to this case."})
	if len(topo.Unmapped) > 0 {
		f.Why = append(f.Why, PathNote{"Not in the inventory", strings.Join(capStrings(topo.Unmapped, 4), ", ")})
	}
	if f.Next.Check == "" {
		check := "Trace the path from the affected device to its peer"
		if a, b := managedPair(topo); a != "" {
			check = fmt.Sprintf("Trace from %s to %s", a, b)
		}
		f.Next = pathNext("NOC", check, "Trace completes", "compare it with these connections", "Trace stops early", "trace from the other end")
	}
	return f
}

// onePathStep keeps one first step on the page: without a trace of the failure, section 6
// repeats the first view's check and lists the trace as the way to measure one.
func onePathStep(rep *Report) {
	f := &rep.PathFinding
	if f.State != PathTopologyOnly && f.State != PathRelated && f.State != PathOtherTime || rep.Brief.Next.Check == "" || rep.Brief.Next.Check == f.Next.Check {
		return
	}
	f.Why = append(slices.Clone(f.Why), PathNote{"To measure the path", f.Next.Check + "."})
	f.Next = rep.Brief.Next
}

// managedPair names the first recorded connection between a device of this case
// and another managed device ("" when there is none).
func managedPair(topo TopologyContext) (from, to string) {
	nodes := map[string]TopoCtxNode{}
	for _, n := range topo.Nodes {
		nodes[n.ID] = n
	}
	for _, e := range topo.Edges {
		a, b := nodes[e.A], nodes[e.B]
		if !a.Anchor && b.Anchor {
			a, b = b, a
		}
		if a.Anchor && a.Managed && b.Managed && a.Label != "" && b.Label != "" {
			return a.Label, b.Label
		}
	}
	return "", ""
}

func capStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(append([]string(nil), in[:n]...), fmt.Sprintf("%d more", len(in)-n))
}

func lastOr(last, from string) string {
	if last != "" {
		return last
	}
	return from
}

func pathTarget(p PathProbe) string {
	if p.Target == "" {
		return p.Destination
	}
	if i := strings.Index(p.Target, "://"); i >= 0 {
		host, _, _ := strings.Cut(p.Target[i+3:], "/")
		return host
	}
	return p.Target
}

func hopName(hops []MeasuredHop, ttl int) string {
	for _, h := range hops {
		if h.TTL == ttl && h.Replied {
			if h.Name != "" {
				return h.Name
			}
			return h.Address
		}
	}
	return ""
}

// pathMember is one inventory connection, by name.
func pathMember(topo TopologyContext, e TopoCtxEdge) (PathMember, bool) {
	name := func(id string) string {
		for _, n := range topo.Nodes {
			if n.ID == id {
				return n.Label
			}
		}
		return ""
	}
	a, b := name(e.A), name(e.B)
	if a == "" || b == "" {
		return PathMember{}, false
	}
	if e.APort != "" {
		a += " " + e.APort
	}
	if e.BPort != "" {
		b += " " + e.BPort
	}
	rel := map[string]string{"physical": "Cabled to", "routing": "Routing neighbor of", "overlay": "Overlay tunnel to", "membership": "Member of"}[e.Relationship]
	if rel == "" {
		rel = "Connected to"
	}
	if e.Stale {
		rel += " (last seen earlier)"
	}
	return PathMember{Name: a, Relation: rel, Peer: b}, true
}

// PathTargets are the (vantage, address) pairs whose traces a case needs, and
// the time range to read them in.
func PathTargets(signals []map[string]any) (probes []PathProbe, from, to time.Time) {
	for _, p := range PathProbes(signals) {
		if p.Named {
			continue
		}
		probes = append(probes, p)
		if lo := p.FirstFailed.Add(-pathContext); from.IsZero() || lo.Before(from) {
			from = lo
		}
		if hi := p.LastFailed.Add(pathContext); hi.After(to) {
			to = hi
		}
	}
	return probes, from, to
}

// pathNext builds a check with its outcomes: condition, step, condition, step.
func pathNext(owner, check string, pairs ...string) casebrief.Next {
	n := casebrief.Next{Owner: owner, Check: check, Text: owner + ": " + rcaMidSentence(check) + "."}
	for i := 0; i+1 < len(pairs); i += 2 {
		n.Outcomes = append(n.Outcomes, casebrief.Outcome{If: pairs[i], Then: rcaTitleCaseFirst(pairs[i+1])})
		n.Text += " " + pairs[i] + ": " + pairs[i+1] + "."
	}
	return n
}

func rcaTitleCaseFirst(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// briefPath gives the brief what the trace showed. Only a trace of the failing
// period without conflict says anything about the failure.
func briefPath(f PathFinding) *casebrief.Path {
	if f.Path == nil || f.Path.Relation != PathDuring {
		return nil
	}
	if f.State == PathConflict {
		return &casebrief.Path{Next: f.Next} // no single path: only the check that settles it
	}
	if !f.Path.SameService && f.Denial == nil {
		return nil // another service's trace says nothing about this failure
	}
	p := &casebrief.Path{Reached: f.Path.Reached && f.Path.SameService && !f.partial, Next: f.Next}
	for _, h := range f.Path.Hops {
		if !f.Path.SameService {
			break
		}
		if h.Replied && h.Name != "" {
			p.Crossed = append(p.Crossed, h.Name)
		}
	}
	if f.Path.LastReplyTTL > 0 && !f.Path.Reached && f.Path.SameService {
		p.LastReply, p.LastHop = hopName(f.Path.Hops, f.Path.LastReplyTTL), f.Path.LastReplyTTL
	}
	if f.Denial != nil {
		p.DeniedBy, p.DeniedRecord, p.DeniedAt = noclabel.Entity(f.Denial.Device), f.Denial.EvidenceID, f.Denial.At
		p.DeniedRule, p.DeniedSource, p.Flow, p.Target = f.Denial.Rule, f.Denial.Source, f.Denial.Protocol+"/"+f.Denial.Port, f.Denial.Dest
	}
	return p
}

// applyVerifiedBlock makes the document's place and first owner follow a
// recorded denial. The causal owner and the claims are not touched: who denied
// the flow is known, why the rule is there is not.
func applyVerifiedBlock(rep *Report) {
	onePathStep(rep)
	d := rep.PathFinding.Denial
	if d == nil {
		if rep.AtAGlance.WhereBasis == "none" && rep.Brief.Location.Text != "" { // the brief's own answer to "where"
			rep.AtAGlance.Where = rep.Brief.Location.Text
		}
		// A restart or a changed session is no failure by itself. The brief knows which it is.
		const failure, change = "The origin of the failure is not verified.", "The origin of the change is not verified."
		if strings.HasSuffix(rep.Brief.Location.Text, change) {
			rep.AtAGlance.Where = strings.Replace(rep.AtAGlance.Where, failure, change, 1)
			rep.FaultLocalization.Statement = strings.Replace(rep.FaultLocalization.Statement, failure, change, 1)
		}
		return
	}
	name := noclabel.Entity(d.Device)
	rep.AtAGlance.Where = name + ", from its own record of the denied connection"
	rep.AtAGlance.Owners = []string{rep.PathFinding.Next.Owner}
	rep.Document.Owner.Owner = rep.PathFinding.Next.Owner
	rep.Document.Owner.Why = name + " recorded that it denied the connection. The team that runs its rules checks first."
}
