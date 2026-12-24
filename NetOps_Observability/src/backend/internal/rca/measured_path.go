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

	fails, clears []time.Time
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
	recovered := map[string][]time.Time{}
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
		key := vantage + "|" + strings.ToLower(dst)
		if clear {
			recovered[key] = append(recovered[key], at)
			continue
		}
		p := byKey[key]
		if p == nil {
			target := attrStr(s["attrs"], "target")
			p = &PathProbe{VantageID: vantage, Destination: dst, Target: target, FirstFailed: at, LastFailed: at,
				Protocol: probeProtocol(attrStr(s["attrs"], "probe_kind")), Port: targetPort(target), Named: net.ParseIP(dst) == nil}
			byKey[key] = p
		}
		p.Count++
		p.fails = append(p.fails, at)
		if at.Before(p.FirstFailed) {
			p.FirstFailed = at
		}
		if at.After(p.LastFailed) {
			p.LastFailed = at
		}
	}
	out := make([]PathProbe, 0, len(byKey))
	for k, p := range byKey {
		p.clears = recovered[k]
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
		return a.VantageID+"|"+a.Destination < b.VantageID+"|"+b.Destination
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

// matchPath picks the trace for one check: from the failing period when one
// exists, same protocol first, then nearest to the last failed check.
// conflict = traces of the failing period disagree on a hop or on the outcome.
func matchPath(p PathProbe, cands []PathCandidate) (best *MeasuredPath, conflict bool) {
	type scored struct {
		c   PathCandidate
		rel string
	}
	var hits []scored
	seen := map[string]bool{}
	for _, c := range cands {
		if c.VantageID != p.VantageID || !sameAddress(c.Destination, p.Destination) || c.ObservedAt.IsZero() || len(c.Hops) == 0 {
			continue
		}
		// The collector stores an unchanged run again under a new id.
		k := c.Protocol + "|" + c.Method + "|" + c.ObservedAt.UTC().Format(time.RFC3339Nano)
		if seen[k] {
			continue
		}
		seen[k] = true
		hits = append(hits, scored{c, PathRelation(c.ObservedAt, p)})
	}
	during := hits[:0:0]
	for _, h := range hits {
		if h.rel == PathDuring {
			during = append(during, h)
		}
	}
	pool := during
	if len(pool) == 0 {
		pool = hits
	}
	if len(pool) == 0 {
		return nil, false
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
	for _, h := range during {
		if h.c.Protocol == top.c.Protocol && disagree(top.c, h.c) {
			conflict = true
		}
	}
	mp := &MeasuredPath{
		ObservationID: top.c.ObservationID, VantageID: p.VantageID, SourceAddress: top.c.SourceAddress,
		Destination: p.Destination, Target: p.Target, Protocol: top.c.Protocol, Method: top.c.Method, Port: p.Port,
		ObservedAt: top.c.ObservedAt, Relation: top.rel, Reached: top.c.Reached, Matches: len(pool),
		Hops: append([]MeasuredHop(nil), top.c.Hops...),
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

// NearestTraces picks which stored traces are worth reading hop by hop: up to n
// from the failing period, else the single nearest one.
func NearestTraces(p PathProbe, metas []PathCandidate, n int) []PathCandidate {
	var during, other []PathCandidate
	seen := map[string]bool{}
	for _, c := range metas {
		k := c.Method + "|" + c.ObservedAt.UTC().Format(time.RFC3339Nano)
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
	if len(pool) == 0 {
		pool, n = other, 1
	}
	sort.SliceStable(pool, func(i, j int) bool {
		di, dj := pool[i].ObservedAt.Sub(p.LastFailed).Abs(), pool[j].ObservedAt.Sub(p.LastFailed).Abs()
		return di < dj
	})
	if len(pool) > n {
		pool = pool[:n]
	}
	return pool
}

func disagree(a, b PathCandidate) bool {
	if a.Reached != b.Reached {
		return true
	}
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
	f := PathFinding{Path: chosen}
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
	if chosen.Protocol != probe.Protocol && probe.Protocol != "" {
		scope += fmt.Sprintf(" The failed check uses %s, which can take another path.", strings.ToUpper(probe.Protocol))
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
	switch {
	case chosen.Relation != PathDuring:
		f.State, f.Badge = PathOtherTime, "Other time"
		word := map[string]string{PathBefore: "before the check failed", PathAfter: "after the check last failed"}[chosen.Relation]
		f.Headline = "No trace was taken while the check was failing"
		f.Statement = fmt.Sprintf("The nearest trace was taken %s. It does not show where the traffic stopped.", word)
		f.WhyTitle = "What remains unknown?"
		f.Why = []PathNote{{"Scope", scope}, {"Not known", "The path the traffic took during the failure."}}
		f.Next = pathNext("NOC", fmt.Sprintf("Trace the path from %s to %s with the protocol and port of the failed check", from, target),
			"The trace arrives", "repeat the failed check, because the path is open now", "The trace stops", "trace from a second location to separate the source side from the target side")
	case conflict:
		f.State, f.Badge = PathConflict, "Traces disagree"
		f.Headline = fmt.Sprintf("Traces to %s disagree", target)
		f.Statement = "Traces taken while the check was failing show different hops or different results. No single stopping point is claimed."
		f.WhyTitle = "What remains unknown?"
		f.Why = []PathNote{{"Possible explanations", "Traffic is spread over several paths, or the route changed between traces."}, {"Scope", scope}}
		f.Next = pathNext("NOC", fmt.Sprintf("Trace the path from %s to %s several times with different source ports", from, target),
			"Hops alternate", "traffic uses parallel paths, so test each one", "Hops are stable", "review routing changes at the time of the failure")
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
	return f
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

// onePathStep keeps one first step on the page: without a measured path, section 6
// repeats the first view's check and lists the trace as the way to measure one.
func onePathStep(rep *Report) {
	f := &rep.PathFinding
	if f.State != PathTopologyOnly || rep.Brief.Next.Check == "" || rep.Brief.Next.Check == f.Next.Check {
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
	if f.Path == nil || f.Path.Relation != PathDuring || f.State == PathConflict {
		return nil
	}
	p := &casebrief.Path{Reached: f.Path.Reached, Next: f.Next}
	for _, h := range f.Path.Hops {
		if h.Replied && h.Name != "" {
			p.Crossed = append(p.Crossed, h.Name)
		}
	}
	if f.Path.LastReplyTTL > 0 && !f.Path.Reached {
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
		return
	}
	name := noclabel.Entity(d.Device)
	rep.AtAGlance.Where = name + ", from its own record of the denied connection"
	rep.AtAGlance.Owners = []string{rep.PathFinding.Next.Owner}
	rep.Document.Owner.Owner = rep.PathFinding.Next.Owner
	rep.Document.Owner.Why = name + " recorded that it denied the connection. The team that runs its rules checks first."
}
