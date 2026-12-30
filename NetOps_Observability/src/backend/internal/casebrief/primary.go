// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// primary.go: the one place that selects which failure of a case is told first.
// The headline, the finding, the location, the scope, the state and the next
// action are all written from its result, so they cannot speak of different
// failures. A group says which objects failed together. It never says why.

// Primary is the failure the case is about, and what the selection rests on.
type Primary struct {
	// Facts and EvidenceIDs are the group; every other fact of the case is outside it.
	Facts       []string `json:"facts"`
	EvidenceIDs []string `json:"evidence_ids"`
	// Devices are the distinct devices that failed. DevicesResolved is false when a name
	// is not in the inventory: two names can then be one device, and no count is stated.
	Devices         []string  `json:"devices,omitempty"`
	DevicesResolved bool      `json:"devices_resolved"`
	Objects         []string  `json:"objects"`
	Reporters       []string  `json:"reporters"`
	From            time.Time `json:"from"`
	To              time.Time `json:"to"`
	State           string    `json:"state"`
	// Basis is single | broad: one fault, or several objects of one technology.
	Basis string `json:"basis"`
}

const restart = "device_restart"

// restartWindow: a device that starts sends its start message once per way it is configured to
// report. Messages this close together are one restart.
const restartWindow = 2 * time.Minute

// overlayKinds report one SD-WAN overlay: its controller sessions and its tunnels.
var overlayKinds = map[string]string{"controller_control_connection_loss": "control connections", "controller_bfd_down": "BFD sessions",
	"controller_tunnel_state": "tunnels"}

// degradedKinds are counters that moved. They accompany a failure more often than they are one.
var degradedKinds = map[string]bool{"if_discards": true, "if_errors": true, "if_crc": true, "if_util_high": true, "queue_drops": true, "tunnel_degraded": true}

// ContextKind is true for a kind that says something was read, changed or raised, and not
// that something broke. It never opens, holds or closes the state of the fault beside it.
func ContextKind(kind string) bool {
	return weakKinds[kind] || neutralKinds[kind] || kind == "login_activity" || kind == "controller_activity" ||
		kind == "device_config_change" || kind == "controller_policy_change"
}

func (f *Fact) plane() string {
	if overlayKinds[f.Kind] != "" {
		return "overlay"
	}
	return f.term.Noun
}

// groupable is a fault that can be one of several of the same failure.
func (f *Fact) groupable() bool {
	return f.Class == ClassFault && !f.neutral() && !f.isCheck() && Known(f.Kind)
}

type group struct {
	facts    []*Fact
	devices  []string // distinct, by resolved identity where there is one
	resolved bool
	objects  map[string]bool
	names    map[string]string // device id to the name shown
}

// groups joins faults of one technology that the engine related, or that name the same
// device or the same peer. Two failures at the same time alone are not one group.
func groups(facts []*Fact, pairs [][2]string) []*group {
	var in []*Fact
	for _, f := range facts {
		if f.groupable() {
			in = append(in, f)
		}
	}
	parent := make([]int, len(in))
	for i := range parent {
		parent[i] = i
	}
	var root func(int) int
	root = func(i int) int {
		if parent[i] != i {
			parent[i] = root(parent[i])
		}
		return parent[i]
	}
	for i := range in {
		for j := i + 1; j < len(in); j++ {
			if in[i].plane() == in[j].plane() && root(i) != root(j) && (sameFailure(in[i], in[j]) || directlyLinked(in[i], in[j], pairs)) {
				parent[root(j)] = root(i)
			}
		}
	}
	byRoot := map[int]*group{}
	var out []*group
	for i, f := range in {
		g := byRoot[root(i)]
		if g == nil {
			g = &group{objects: map[string]bool{}, resolved: true}
			byRoot[root(i)] = g
			out = append(out, g)
		}
		g.facts = append(g.facts, f)
	}
	for _, g := range out {
		g.count()
	}
	return out
}

// count names the distinct devices and objects. A name the inventory does not know may be
// a second name of a device already counted, so one such name makes the count unknown.
func (g *group) count() {
	seen := map[string]bool{}
	g.names = map[string]string{}
	add := func(id, name string) {
		if id == "" {
			g.resolved = false
			id = strings.ToLower(name)
		}
		if name != "" && !seen[id] {
			seen[id] = true
			g.devices = append(g.devices, name)
			g.names[id] = name
		}
	}
	for _, f := range g.facts {
		peer := f.Details["peer"]
		for _, o := range f.Objects {
			switch {
			case peer != "":
				g.objects[f.plane()+"\x00"+peer] = true
			case o.Type != "device":
				g.objects[strings.ToLower(o.Name)] = true
			}
			if o.Device != "" {
				add(o.DeviceID, o.Device)
			}
		}
	}
	sort.Strings(g.devices)
}

// broad: more than one device, or at least three failed sessions, tunnels or ports. Names that
// may be one device twice count only through what failed on them.
func (g *group) broad() bool {
	return g.resolved && len(g.devices) > 1 || len(g.objects) >= 3
}

func (g *group) from() (t time.Time) {
	for _, f := range g.facts {
		if t.IsZero() || f.FirstAt.Before(t) {
			t = f.FirstAt
		}
	}
	return t
}

func (g *group) to() (t time.Time) {
	for _, f := range g.facts {
		if f.LastAt.After(t) {
			t = f.LastAt
		}
	}
	return t
}

func (g *group) has(f *Fact) bool {
	for _, x := range g.facts {
		if x == f {
			return true
		}
	}
	return false
}

// session is one lost session or tunnel, however many sources reported it.
type session struct {
	device, peer, tunnel string
	last, back           time.Time
}

// sessions merges the reports of one session: the same device, by inventory record where
// there is one, the same event and the same peer. Each source reports its own end, so the
// latest of them is when the session came back.
func (g *group) sessions() []session {
	at := map[string]int{}
	var out []session
	for _, f := range g.facts {
		peer := f.Details["peer"]
		if role, _, _ := strings.Cut(strings.ToLower(f.Details["peer_type"]), "("); peer == "" || peer == "::" || peer == "0.0.0.0" {
			peer = role
		}
		for _, m := range append(append([]member{}, f.open...), f.back...) {
			dev := m.obj.DeviceID
			if dev == "" {
				dev = m.obj.Device
			}
			name := dev
			if m.obj.Type != "device" {
				name = m.obj.Name
			}
			k := strings.ToLower(f.Kind + "\x00" + name + "\x00" + peer + "\x00" + m.check)
			i, ok := at[k]
			if !ok {
				i = len(out)
				at[k] = i
				out = append(out, session{device: f.Kind + "\x00" + dev, peer: peer, tunnel: m.check})
			}
			if m.last.After(out[i].last) {
				out[i].last = m.last
			}
			if m.recov.After(out[i].back) {
				out[i].back = m.recov
			}
		}
	}
	// A report that names no peer is about the device as a whole: it is over when every
	// session of that device the case names is.
	for i := range out {
		if out[i].peer != "" || out[i].tunnel != "" || out[i].back.After(out[i].last) {
			continue
		}
		var all time.Time
		for _, s := range out {
			if s.device != out[i].device || s.peer == "" {
				continue
			}
			if !s.back.After(s.last) {
				all = time.Time{}
				break
			}
			if s.back.After(all) {
				all = s.back
			}
		}
		out[i].back = all
	}
	return out
}

// state of the group is the state of all its sessions, and of nothing else in the case.
func (g *group) state() string {
	open, back := 0, 0
	for _, s := range g.sessions() {
		if s.back.After(s.last) {
			back++
		} else {
			open++
		}
	}
	switch {
	case open == 0:
		return "recovered"
	case back > 0:
		return "partial"
	}
	return "open"
}

func sameFailure(a, b *Fact) bool {
	if p := a.Details["peer"]; p != "" && p != "::" && p != "0.0.0.0" && p == b.Details["peer"] {
		return true
	}
	for _, x := range a.Objects {
		for _, y := range b.Objects {
			if x.DeviceID != "" && x.DeviceID == y.DeviceID || x.Device != "" && x.Device == y.Device || x.Name == y.Name && x.Type == y.Type {
				return true
			}
		}
	}
	return false
}

func directlyLinked(a, b *Fact, pairs [][2]string) bool {
	for _, p := range pairs {
		if a.nodes[p[0]] && b.nodes[p[1]] || a.nodes[p[1]] && b.nodes[p[0]] {
			return true
		}
	}
	return false
}

// selectPrimary returns the group the case is about, and puts its strongest fact first.
// The order by consequence stands unless a broad failure is hidden behind a weaker lead:
// one that began later, a counter, or a condition that was there before the case. The last
// also gives way to a narrow failure on another device.
func selectPrimary(facts []*Fact, pairs [][2]string) *group {
	if len(facts) == 0 {
		return nil
	}
	lead := facts[0]
	var own, best *group
	for _, g := range groups(facts, pairs) {
		if g.has(lead) {
			own = g
		}
		if (g.broad() || g.newerThan(lead)) && (best == nil || g.beats(best)) {
			best = g
		}
	}
	if own == nil {
		own = &group{facts: []*Fact{lead}, objects: map[string]bool{}, resolved: true}
		own.count()
	}
	if best == nil || best == own || lead.isCheck() && lead.Status != "recovered" || lead.Class == ClassUser {
		return own
	}
	if own.broad() && !best.beats(own) {
		return own
	}
	displaced := lead.Status == "recovered" && best.state() != "recovered" || lead.neutral() || degradedKinds[lead.Kind] || lead.standing() ||
		best.state() != "recovered" && best.from().Before(lead.FirstAt)
	if !displaced {
		return own
	}
	for i, f := range facts {
		if f == best.facts[0] {
			copy(facts[1:i+1], facts[:i])
			facts[0] = f
			break
		}
	}
	return best
}

func (g *group) beats(o *group) bool {
	if a, b := g.state() == "recovered", o.state() == "recovered"; a != b {
		return b
	}
	if len(g.devices) != len(o.devices) && g.resolved && o.resolved {
		return len(g.devices) > len(o.devices)
	}
	if len(g.objects) != len(o.objects) {
		return len(g.objects) > len(o.objects)
	}
	return g.from().Before(o.from())
}

// newerThan is true for a failure of this case beside a condition that was there before it, on
// another device. However narrow the failure is, the older condition is not what the case is about.
func (g *group) newerThan(lead *Fact) bool {
	if !lead.standing() {
		return false
	}
	for _, f := range g.facts {
		if f.standing() || degradedKinds[f.Kind] || sameFailure(f, lead) {
			return false
		}
	}
	return true
}

// standing is true for a condition that began before this case did.
func (f *Fact) standing() bool {
	return !f.Since.IsZero() && f.Since.Before(f.FirstAt.Add(-time.Minute))
}

func (c *composer) describePrimary() Primary {
	g := c.group
	p := Primary{DevicesResolved: g.resolved && len(g.devices) > 0, Devices: g.devices, From: g.from(), To: g.to(), State: c.state(), Basis: pick(c.many(), "broad", "single")}
	objects, by := map[string]bool{}, map[string]bool{}
	for _, f := range g.facts {
		p.Facts = append(p.Facts, f.ID)
		p.EvidenceIDs = append(p.EvidenceIDs, f.EvidenceIDs...)
		by[f.source()] = true
		for _, o := range f.Objects {
			objects[o.Name] = true
		}
	}
	p.Objects, p.Reporters = sortedKeys(objects), sortedKeys(by)
	return p
}

// many is true when the primary failure is told as a group: several failed objects, and
// a technology whose group has its own words.
func (c *composer) many() bool {
	return c.in.Shared != nil || c.group != nil && len(c.group.facts) > 1 && c.group.broad() && c.group.facts[0].plane() == "overlay"
}

func (c *composer) whatFailed() string {
	seen := map[string]bool{}
	for _, f := range c.group.facts {
		seen[overlayKinds[f.Kind]] = true
	}
	var out []string
	for _, w := range []string{"control connections", "BFD sessions", "tunnels"} {
		if seen[w] {
			out = append(out, w)
		}
	}
	return list(out, 3)
}

// lostPlain is the same for a reader who does not run the network: what was lost, and nothing
// about the traffic of a site, which these sessions do not show.
func (c *composer) lostPlain() string {
	s := strings.Replace(c.whatFailed(), "control connections", "control connections to the SD-WAN controllers", 1)
	return strings.Replace(s, "BFD sessions", "BFD sessions, which test the tunnels between edges", 1)
}

// around is the start of the group, said once in its headline.
func (c *composer) around() string { return c.group.from().UTC().Format("15:04") + " UTC" }

func (c *composer) manyHeadline() string {
	if len(c.group.devices) == 1 {
		return fmt.Sprintf("SD-WAN edge %s lost %s around %s", c.group.devices[0], c.whatFailed(), c.around())
	}
	return fmt.Sprintf("Several SD-WAN edges reported loss of %s around %s", c.whatFailed(), c.around())
}

func (c *composer) manyFinding() Line {
	g := c.group
	l := Line{Form: "finding"}
	for _, f := range g.facts {
		l.Facts = append(l.Facts, f.ID)
	}
	s := "The cause and effect on user traffic are unverified."
	switch {
	case len(g.devices) > 1 && g.resolved:
		s += fmt.Sprintf(" %s: %s.", counted(len(g.devices), "edge")+" by inventory record", list(g.devices, 6))
	case len(g.devices) > 1:
		s += " The number of edges is not stated, because some names are not in the inventory: " + list(g.devices, 6) + "."
	}
	if roles := c.controllers(); roles != "" {
		s += " Controller sessions lost: " + roles + "."
	}
	if o := c.other(); o != nil {
		s += " " + c.beside(o)
		l.Facts = append(l.Facts, o.ID)
	}
	l.Text = s
	return l
}

// beside words the strongest fact outside the primary failure as what it is.
func (c *composer) beside(o *Fact) string {
	lead := pick(linked(c.lead, o, c.in.Linked), "Also recorded", "Separate finding")
	if o.standing() {
		return fmt.Sprintf("Separate finding: %s. That condition began at %s, before this failure.", lower(o.headline()), c.clockSeconds(o.Since))
	}
	return fmt.Sprintf("%s: %s at %s.", lead, lower(o.headline()), c.clock(o.LastAt))
}

// controllers names the controller roles whose sessions were lost, as the devices recorded them.
func (c *composer) controllers() string {
	seen := map[string]bool{}
	for _, f := range c.group.facts {
		role, _, _ := strings.Cut(strings.ToLower(f.Details["peer_type"]), "(")
		switch role {
		case "vsmart":
			seen["vSmart"] = true
		case "vmanage":
			seen["vManage"] = true
		case "vbond":
			seen["vBond"] = true
		}
	}
	return list(sortedKeys(seen), 3)
}

func (c *composer) manyNow() Line {
	l := Line{Form: "state", Facts: []string{c.lead.ID}}
	last := c.group.to()
	var down []string
	for _, s := range c.group.sessions() {
		_, dev, _ := strings.Cut(s.device, "\x00")
		if !s.back.After(s.last) {
			down = append(down, c.group.nameOf(dev))
		}
	}
	switch c.group.state() {
	case "recovered":
		l.Text = fmt.Sprintf("Recovered: every lost session reported its own recovery, the last at %s.", c.clockSeconds(c.recoveredAt()))
	case "partial":
		c.day = ""
		l.Text = fmt.Sprintf("Partly recovered: the last session to return did so at %s. Some sessions of %s have no recorded recovery.", c.clockSeconds(c.recoveredAt()), list(down, 4))
	default:
		l.Text = fmt.Sprintf("Last failure at %s.", c.clock(last))
		l.Text += " " + c.unknownNow(c.lead)
	}
	if c.in.MergedInto != "" {
		l.Text += " " + c.unknownNow(c.lead)
	}
	return l
}

// nameOf is the name the group gives a device id.
func (g *group) nameOf(id string) string {
	if n := g.names[id]; n != "" {
		return n
	}
	return id
}

func (c *composer) manyNext() Next {
	where := list(c.group.devices, 4)
	if where == "" {
		where = "the reporting edges"
	}
	n := Next{Owner: c.owner(), Facts: []string{c.lead.ID},
		Check: fmt.Sprintf("Verify the SD-WAN control-connection history of %s: last change reason, controller reachability, and the transport they have in common", where),
		Outcomes: []Outcome{
			{If: "Controllers unreachable from every edge", Then: "Check the controllers and the network in front of them"},
			{If: "Only one transport failed", Then: "Test that transport from two edges"},
			{If: "Sessions are up", Then: "Record the recovery times and the reason of the last change"}}}
	if len(c.group.devices) == 1 {
		n.Check = fmt.Sprintf("Verify the SD-WAN control-connection history of %s: last change reason, controller reachability, and the state of each transport", where)
		n.Outcomes[0] = Outcome{If: "Every transport failed", Then: "Check the edge itself, its power and its uplinks"}
		n.Outcomes[1] = Outcome{If: "Only one transport failed", Then: "Test that transport from this edge to its next hop"}
	}
	n.Text = n.Owner + ": " + strings.ToLower(n.Check[:1]) + n.Check[1:] + "."
	for _, o := range n.Outcomes {
		n.Text += " " + o.If + ": " + strings.ToLower(o.Then[:1]) + o.Then[1:] + "."
	}
	return n
}

// restartFinding says how often the device restarted, which is not how many messages it sent,
// and what failed on it in the same minutes and came back.
func (c *composer) restartFinding() Line {
	f := c.lead
	l := Line{Form: "finding", Facts: []string{f.ID}}
	s := fmt.Sprintf("Recorded by %s at %s.", f.source(), c.clockSeconds(f.FirstAt))
	if f.Count > 1 && f.LastAt.Sub(f.FirstAt) <= restartWindow {
		s = fmt.Sprintf("%s sent %d start messages within %s. They describe one restart, at %s.", f.sourceStart(), f.Count, seconds(f.LastAt.Sub(f.FirstAt)), c.clockSeconds(f.FirstAt))
	} else if f.Count > 1 {
		s = fmt.Sprintf("%s sent %d start messages between %s and %s.", f.sourceStart(), f.Count, c.clockSeconds(f.FirstAt), c.clockSeconds(f.LastAt))
	}
	s += " Why it restarted has not been established."
	for _, o := range c.facts[1:] {
		if o.Class != ClassFault || o.neutral() || sharedDevice(f, o) == "" || o.FirstAt.Sub(f.FirstAt).Abs() > restartWindow {
			continue
		}
		s += " In the same minutes: " + lower(o.headline())
		if o.Status == "recovered" {
			s += ", recovered at " + c.clockSeconds(o.RecoveredAt)
		}
		s += "."
		l.Facts = append(l.Facts, o.ID)
		break
	}
	l.Text = s
	return l
}

func seconds(d time.Duration) string {
	if d <= time.Second {
		return "one second"
	}
	return fmt.Sprintf("%d seconds", int((d+time.Second-1)/time.Second))
}

// state is the state of the primary failure. Nothing outside the group changes it.
func (c *composer) state() string {
	if c.many() {
		return c.group.state()
	}
	return c.lead.Status
}

func (c *composer) recoveredAt() (t time.Time) {
	if !c.many() {
		return c.lead.RecoveredAt
	}
	for _, s := range c.group.sessions() {
		if s.back.After(s.last) && s.back.After(t) {
			t = s.back
		}
	}
	return t
}
