// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package igpmon

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// live.go — the OPTIONAL half: adjacency state read live from
// VictoriaMetrics, where such a series is actually collected.
//
// Every read here carries the caller's device boundary as `extra_filters[]`,
// which VictoriaMetrics AND-injects into every series selector server-side. The
// module refuses to issue an unfiltered read for a scoped principal: an absent
// filter is a wiring bug, and answering it with the fleet is the leak.
//
// "No series" and "query failed" are BOTH reported as live_series:false with a
// note. They are never reported as zero adjacencies — a protocol nobody is
// watching must not render as a protocol with nothing wrong.

// LiveAdj is one live adjacency sample, decoded.
type LiveAdj struct {
	Device string `json:"device"`
	Peer   string `json:"peer,omitempty"`
	IfName string `json:"ifname,omitempty"`
	Level  string `json:"level,omitempty"` // IS-IS level (L1/L2); empty for OSPF
	VRF    string `json:"vrf,omitempty"`
	State  string `json:"state"` // decoded MIB state name
	Up     bool   `json:"up"`
	Value  int    `json:"value"` // the raw canonical MIB numeric

	// The engine-mirroring verdict (verdict.go) and the evidence it was read
	// from. Zero values mean "not read": Role 0 = undecided, BelowSince 0 =
	// unknown, LastSeen 0 = the row is current.
	Health     Health `json:"health,omitempty"`
	Role       int    `json:"-"`
	BelowSince int64  `json:"-"` // unix seconds the state left Full/Up
	AtLeast    bool   `json:"-"` // BelowSince is the lookback's start: "longer than"
	Gone       bool   `json:"-"` // dropped out of the live table, device still reporting
	LastSeen   int64  `json:"-"` // unix seconds of a gone row's last sample
}

// liveSet is the outcome of a live-series read: rows plus the honest reason
// there are none.
type liveSet struct {
	rows      []LiveAdj
	available bool // a query ran AND at least one series came back
	note      string
	// uptime is device label → seconds since boot (SNMPv2-MIB sysUpTime), for
	// every device the scoped read returned. Absent = not collected.
	uptime map[string]int64
	// queried is true when the state read itself answered (with or without
	// series) — the context reads run only then.
	queried bool
	// extraNotes are the honest sentences for the CONTEXT reads that failed
	// (role, dwell, vanished rows, uptime). The adjacency state itself is still
	// served; each sentence names what is missing and what the page did instead.
	extraNotes []string
}

// promQuote renders an already-sanitized identifier for a PromQL `=~` matcher.
// The chToken charset admits no quote and no backslash, so escaping the single
// remaining metacharacter is complete: an unescaped '.' would let one device's
// selector match a different device of the same shape.
func promQuote(tok string) string {
	return strings.ReplaceAll(tok, ".", `\\.`)
}

// deviceSelector renders {device=~"a|b"} for the resolved device identities, or
// "" when the read is fleet-wide (the tenant extra_filters[] still bound it).
func deviceSelector(ids []string) string {
	parts := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		t := chToken(id)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		parts = append(parts, promQuote(t))
	}
	if len(parts) == 0 {
		return ""
	}
	return `{device=~"` + strings.Join(parts, "|") + `"}`
}

// seriesQuery builds the instant query for a metric, optionally narrowed to a
// device identity set.
func seriesQuery(metric string, ids []string) string {
	return metric + deviceSelector(ids)
}

// metricFilters returns the caller's VictoriaMetrics device boundary, or an
// error when a SCOPED principal has none. Cross-tenant principals legitimately
// carry no filter (nothing to restrict).
func (a *API) metricFilters(r *http.Request, p Principal) ([]string, error) {
	f := a.deps.ScopeFilters(r, p)
	if p.Cross {
		return f, nil
	}
	if len(f) == 0 {
		return nil, errScopeless
	}
	return f, nil
}

// fetchLive reads the protocol's adjacency-state series for the given device
// identities (empty = every device the caller's filters admit), plus the
// context the engine's verdict reads (verdict.go): the OSPF Full-required role,
// how long each state has been below Full/Up, the neighbours that dropped out
// of the table inside the window, and each device's uptime. Every one of those
// reads carries the same extra_filters[] boundary as the state read.
//
// names canonicalises device labels (the SNMP lane labels a device by its id,
// the gNMI lane by its target name), so "is this device still reporting" and
// "how long has it been up" read the same device across lanes.
func (a *API) fetchLive(ctx context.Context, r *http.Request, p Principal, proto Proto, ids []string,
	window time.Duration, names NameIndex) liveSet {
	set := a.fetchLiveState(ctx, r, p, proto, ids)
	if !set.queried {
		// A refused or failed state read: nothing else is read on its behalf.
		return set
	}
	filters, err := a.metricFilters(r, p)
	if err != nil { // unreachable: fetchLiveState already refused this principal
		return liveSet{note: "live series unavailable: no device scope could be derived for this principal"}
	}
	now := a.deps.Now().UTC().Unix()
	// The state read ANSWERED. Even with no current series the device's uptime
	// is read, and so are the neighbours that dropped out of the table: a
	// router whose ONLY neighbour died has no current adjacency series at all,
	// and that is exactly the row the page must show.
	stateAnswered := set.available

	roles, since := map[adjKey]int{}, map[string]int64{}
	if stateAnswered {
		var rerr, serr error
		roles, rerr = a.readRoles(ctx, proto, ids, filters)
		if rerr != nil {
			set.extraNotes = append(set.extraNotes, "the OSPF Full-required role could not be read; 2-Way is shown as healthy, "+
				"which is also what the correlation engine does without a role")
		}
		since, serr = a.readBelowSince(ctx, proto, ids, filters)
		if serr != nil {
			set.extraNotes = append(set.extraNotes, "how long each adjacency has been below "+upWord(proto)+" could not be read")
		}
	}
	rawUptime, uerr := a.readUptime(ctx, ids, filters)
	if uerr != nil {
		set.extraNotes = append(set.extraNotes, "device uptime (sysUpTime) could not be read")
	}
	uptime := make(map[string]int64, len(rawUptime))
	for dev, secs := range rawUptime {
		uptime[names.canonID(dev)] = secs
	}
	set.uptime = uptime

	current := map[adjKey]bool{}
	reporting := map[string]bool{}
	for i := range set.rows {
		l := &set.rows[i]
		current[adjKey{l.Device, l.Peer}] = true
		reporting[names.canonID(l.Device)] = true
		l.Role = roles[adjKey{l.Device, l.Peer}]
		if b, ok := since[liveKey(*l)]; ok {
			l.BelowSince = b
			l.AtLeast = b <= now-int64(sinceLookback.Seconds())+int64(2*sinceStep.Seconds())
		}
	}
	for dev := range uptime {
		reporting[dev] = true
	}

	gone, gerr := a.readGone(ctx, proto, ids, filters, window, current, func(dev string) bool {
		return reporting[names.canonID(dev)]
	})
	if gerr != nil {
		set.extraNotes = append(set.extraNotes, "neighbours that dropped out of the live table could not be read; "+
			"only the neighbours still listed are shown")
	}
	set.rows = append(set.rows, gone...)
	if !stateAnswered {
		if len(gone) == 0 {
			// Still nothing to show: keep the honest "no live series" answer,
			// with the uptime that was read.
			return liveSet{note: set.note, queried: true, uptime: uptime}
		}
		set.available, set.note = true, ""
	}

	for i := range set.rows {
		l := &set.rows[i]
		if l.Gone {
			l.Health = HealthGone
			l.Up = false
			continue
		}
		belowFor := int64(-1)
		if l.BelowSince > 0 && now >= l.BelowSince {
			belowFor = now - l.BelowSince
		}
		up := int64(-1)
		if u, ok := uptime[names.canonID(l.Device)]; ok {
			up = u
		}
		l.Health = classify(proto, l.Value, l.Role, belowFor, up)
		l.Up = l.Health.healthy()
	}
	sortLive(set.rows)
	return set
}

// The "below Full since" read: a 7-day lookback (the API's largest window) at a
// 5-minute step — a stuck adjacency is stuck for hours or days, and the answer
// has to reach past the page's own window to say so.
const (
	sinceLookback = 7 * 24 * time.Hour
	sinceStep     = 5 * time.Minute
)

// liveKey is the full series identity: an IS-IS neighbour can hold an L1 and an
// L2 adjacency on the same interface, and each has its own state.
func liveKey(l LiveAdj) string {
	return l.Device + "\x00" + l.Peer + "\x00" + l.IfName + "\x00" + l.Level
}

func upWord(proto Proto) string {
	if proto == ProtoOSPF {
		return "Full"
	}
	return "Up"
}

// readRoles reads the collector's Full-required role (OSPF only; IS-IS has no
// such notion — every IS-IS adjacency must be Up).
func (a *API) readRoles(ctx context.Context, proto Proto, ids, filters []string) (map[adjKey]int, error) {
	out := map[adjKey]int{}
	if proto.RoleMetric() == "" {
		return out, nil
	}
	samples, err := a.deps.VMQuery(ctx, seriesQuery(proto.RoleMetric(), ids), filters)
	if err != nil {
		return out, err
	}
	for _, s := range samples {
		dev := s.Labels["device"]
		if dev == "" {
			continue
		}
		v := int(s.Value)
		if v != roleRequired && v != roleNotRequired { // the engine refuses any other value too
			continue
		}
		out[adjKey{dev, s.Labels[proto.PeerLabel()]}] = v
	}
	return out, nil
}

// belowSinceQuery is the instant query whose value is the unix time each series
// last left Full/Up: the last change of the "is it up" boolean over the
// lookback. A series that never changed inside it reports the lookback's first
// step, which the caller renders as "longer than 7 days".
func belowSinceQuery(proto Proto, ids []string) string {
	return fmt.Sprintf("tlast_change_over_time((%s == bool %d)[%s:%s])",
		seriesQuery(proto.AdjMetric(), ids), proto.upValue(), promDuration(sinceLookback), promDuration(sinceStep))
}

func (a *API) readBelowSince(ctx context.Context, proto Proto, ids, filters []string) (map[string]int64, error) {
	out := map[string]int64{}
	samples, err := a.deps.VMQuery(ctx, belowSinceQuery(proto, ids), filters)
	if err != nil {
		return out, err
	}
	for _, s := range samples {
		dev := s.Labels["device"]
		if dev == "" || s.Value <= 0 {
			continue
		}
		out[liveKey(LiveAdj{Device: dev, Peer: s.Labels[proto.PeerLabel()], IfName: s.Labels["ifName"], Level: s.Labels["isis_level"]})] = int64(s.Value)
	}
	return out, nil
}

// uptimeMetric is SNMPv2-MIB sysUpTime (TimeTicks, hundredths of a second) —
// the same series the engine's restart grace reads (PR 5b.1).
const uptimeMetric = "device_sysuptime"

func (a *API) readUptime(ctx context.Context, ids, filters []string) (map[string]int64, error) {
	out := map[string]int64{}
	samples, err := a.deps.VMQuery(ctx, seriesQuery(uptimeMetric, ids), filters)
	if err != nil {
		return out, err
	}
	for _, s := range samples {
		dev := s.Labels["device"]
		// TimeTicks is [0, 2^32): anything else is not an uptime (the engine
		// refuses it as well).
		if dev == "" || s.Value < 0 || s.Value >= 4294967296 {
			continue
		}
		out[dev] = int64(s.Value) / 100
	}
	return out, nil
}

// goneQuery returns, per series seen inside the window, the unix time of its
// last sample. A series the current read did not return is no longer in the
// device's table.
func goneQuery(proto Proto, ids []string, window time.Duration) string {
	return fmt.Sprintf("tlast_over_time(%s[%s])", seriesQuery(proto.AdjMetric(), ids), promDuration(window))
}

// readGone finds the neighbours that dropped out of the live table inside the
// window. One is reported only while its DEVICE still reports (another
// adjacency series or its uptime is current): a device that went silent
// altogether is a different fact — nothing is known about its neighbours — and
// is not turned into a list of "down" adjacencies.
func (a *API) readGone(ctx context.Context, proto Proto, ids, filters []string, window time.Duration,
	current map[adjKey]bool, reporting func(device string) bool) ([]LiveAdj, error) {
	samples, err := a.deps.VMQuery(ctx, goneQuery(proto, ids, window), filters)
	if err != nil {
		return nil, err
	}
	latest := map[adjKey]LiveAdj{}
	for _, s := range samples {
		dev := s.Labels["device"]
		k := adjKey{dev, s.Labels[proto.PeerLabel()]}
		if dev == "" || current[k] || !reporting(dev) || s.Value <= 0 {
			continue
		}
		seen := int64(s.Value)
		if prev, ok := latest[k]; ok && prev.LastSeen >= seen {
			continue
		}
		latest[k] = LiveAdj{
			Device: dev, Peer: k.peer, IfName: s.Labels["ifName"], Level: s.Labels["isis_level"],
			VRF: s.Labels["vrf"], State: "gone", Gone: true, LastSeen: seen,
		}
	}
	out := make([]LiveAdj, 0, len(latest))
	for _, l := range latest {
		out = append(out, l)
	}
	return out, nil
}

// promDuration renders a whole-second PromQL duration ("604800s").
func promDuration(d time.Duration) string {
	return strconv.FormatInt(int64(d.Seconds()), 10) + "s"
}

func sortLive(rows []LiveAdj) {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Device != rows[j].Device {
			return rows[i].Device < rows[j].Device
		}
		if rows[i].Peer != rows[j].Peer {
			return rows[i].Peer < rows[j].Peer
		}
		return rows[i].Level < rows[j].Level
	})
}

// fetchLiveState is the adjacency-state read itself.
func (a *API) fetchLiveState(ctx context.Context, r *http.Request, p Principal, proto Proto, ids []string) liveSet {
	filters, err := a.metricFilters(r, p)
	if err != nil {
		a.deps.LogWarn("refusing an unscoped metrics read", map[string]any{
			"proto": string(proto), "tenant": p.Tenant, "subject": p.Subject,
		})
		return liveSet{note: "live series unavailable: no device scope could be derived for this principal"}
	}
	samples, err := a.deps.VMQuery(ctx, seriesQuery(proto.AdjMetric(), ids), filters)
	if err != nil {
		return liveSet{note: "live series unavailable: the metric store could not be queried"}
	}
	if len(samples) == 0 {
		return liveSet{note: noSeriesNote(proto), queried: true}
	}
	rows := make([]LiveAdj, 0, len(samples))
	for _, s := range samples {
		dev := s.Labels["device"]
		if dev == "" {
			// A series with no device label cannot be attributed to a device and
			// is therefore not evidence about one.
			continue
		}
		rows = append(rows, LiveAdj{
			Device: dev,
			Peer:   s.Labels[proto.PeerLabel()],
			IfName: s.Labels["ifName"],
			Level:  s.Labels["isis_level"],
			VRF:    s.Labels["vrf"],
			State:  proto.stateName(s.Value),
			Up:     proto.isUp(s.Value),
			Value:  int(s.Value),
		})
	}
	if len(rows) == 0 {
		return liveSet{note: noSeriesNote(proto), queried: true}
	}
	sortLive(rows)
	return liveSet{rows: rows, available: true, queried: true}
}

// noSeriesNote is the honest sentence a UI renders when a protocol has no live
// series here. It names the transport that would carry it, so the reader can
// tell "not collected" from "collected and healthy".
//
// The subject is "these devices" — plural — because fetchLive serves BOTH the
// per-device handlers AND the fleet roll-up (handleSummary passes no device
// ids). Saying "this device" on a fleet answer misattributes the gap to one
// box, and it is the only one of the five coverage notes that ever did: the
// LSDB/SPF/area/timer notes in advanced.go all say "these devices". All five
// agree now, and copy_denylist_test.go keeps them that way.
func noSeriesNote(proto Proto) string {
	if proto == ProtoOSPF {
		return "no live series collected for these devices; adjacency history is from syslog/trap events only " +
			"(device_ospf_nbr_state is SNMP-owned via OSPF-MIB ospfNbrTable and the OpenConfig ospfv2 gNMI path is unvalidated)"
	}
	return "no live series collected for these devices; adjacency history is from syslog/trap events only " +
		"(device_isis_adj_state is carried by gNMI on gNMI-capable devices)"
}
