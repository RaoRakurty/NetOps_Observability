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

	"netops/backend/internal/httppage"
)

// bgp.go — the routers' OWN BGP sessions, one row per session (owner,
// 2026-12-09; Protocol Monitoring PR 2): GET /api/protocols/bgp/sessions.
//
// It lives beside the IGP views because it is the same question asked of a
// third protocol — is this neighbour up, since when, why not, and is the engine
// treating it as a fault — and it reuses their read path unchanged: the
// principal's extra_filters[] on every VictoriaMetrics read, the caller's
// tenant_scope on the ClickHouse read, ?device= through the principal-scoped
// inventory, and names.go for "which of my routers owns this peer address".
//
// Every field is a collected fact, standard MIB first (multi-vendor rule):
//
//	state            device_bgp_peer_state         BGP4-MIB bgpPeerState (Cisco, Juniper,
//	                                               Nokia, Arista over SNMP; vendor VRF tables
//	                                               for VRF peers; OpenConfig over gNMI — SONiC
//	                                               via CISCO-BGP4-MIB cbgpPeer2State)
//	admin            device_bgp_peer_admin_status  bgpPeerAdminStatus stop(1)/start(2) (5c-go)
//	peer AS          device_bgp_peer_remote_as     bgpPeerRemoteAs
//	established ×N   device_bgp_fsm_transitions    bgpPeerFsmEstablishedTransitions (increase)
//	prefixes         device_bgp_pfx_in             OpenConfig afi-safi prefixes/received (gNMI)
//	reason           bgp_adjacency_change signals  the device's own NOTIFICATION line (reason,
//	                                               code/subcode), from the correlation spine
//
// Accepted (post-policy) prefixes are NOT collected on any lane, so the API has
// no such field; received prefixes are null where no gNMI series exists.
//
// THE VERDICT mirrors the correlation engine's BGP check
// (src/correlation/proactive.py `proactive.bgp.not_established`, significance
// registry row `bgp_session_not_established`): a peer below Established is a
// fault only once it has held for the engine's 300 s dwell and the device is
// past the 600 s restart grace — before that it is "starting". Owner decision
// D8 (2026-12-06): a peer the operator stopped (bgpPeerAdminStatus = stop) is
// not a fault — "admin_down", never "down". An absent admin status is read as
// start, which is what the engine infers until the status is collected.
//
// Unlike an OSPF neighbour, a BGP peer does not drop out of the table when its
// session dies — a configured peer stays in bgpPeerTable in Idle — so there is
// no "gone" verdict here: a peer that vanished was deconfigured, not broken.

// BGP series and signal kind.
const (
	bgpStateMetric       = "device_bgp_peer_state"
	bgpAdminMetric       = "device_bgp_peer_admin_status"
	bgpRemoteASMetric    = "device_bgp_peer_remote_as"
	bgpTransitionsMetric = "device_bgp_fsm_transitions"
	bgpPrefixesMetric    = "device_bgp_pfx_in"
	bgpEventKind         = "bgp_adjacency_change"

	bgpStateEstablished = 6
	bgpAdminStop        = 1
	bgpAdminStart       = 2

	// maxBGPSessions bounds the rows one response carries (§9, ?limit=
	// 1..5000); a truncated answer says so.
	maxBGPSessions = 5000
	// maxBGPEventRefs bounds the change events carried per session (for
	// pinning a device-level case to the session whose evidence is in it).
	maxBGPEventRefs = 50
	// maxBGPEventGroups bounds the ClickHouse aggregate's (device, peer) rows.
	maxBGPEventGroups = 5000
)

// protoBGP is the metrics label for the BGP read. It is deliberately NOT
// accepted by ProtoFrom: the IGP handlers must never serve BGP.
const protoBGP Proto = "bgp"

// BGPHealth is one session's verdict.
type BGPHealth string

const (
	// BGPEstablished — bgpPeerState established(6).
	BGPEstablished BGPHealth = "established"
	// BGPAdminDown — stopped by the operator (bgpPeerAdminStatus stop): not a
	// fault (owner D8).
	BGPAdminDown BGPHealth = "admin_down"
	// BGPStarting — below Established for less than the engine's dwell, or on a
	// device inside its restart grace: the engine is still waiting.
	BGPStarting BGPHealth = "starting"
	// BGPDown — below Established past the dwell and the grace.
	BGPDown BGPHealth = "down"
)

// bgpStateName decodes bgpPeerState (RFC 4273): the FSM state, never folded
// into "down" — Idle, Connect and Active mean different things to an operator.
func bgpStateName(v int) string {
	switch v {
	case 1:
		return "idle"
	case 2:
		return "connect"
	case 3:
		return "active"
	case 4:
		return "opensent"
	case 5:
		return "openconfirm"
	case 6:
		return "established"
	}
	return "unknown"
}

// classifyBGP decides one session's verdict. belowFor is how long the session
// has been below Established (seconds, < 0 = unknown); uptime is the device's
// (seconds, < 0 = unknown). An unknown dwell or uptime never holds the verdict
// back — the engine holds only on what it actually saw.
func classifyBGP(state, admin int, belowFor, uptime int64) BGPHealth {
	if state == bgpStateEstablished {
		return BGPEstablished
	}
	if admin == bgpAdminStop {
		return BGPAdminDown
	}
	if belowFor >= 0 && belowFor < engineDwellSeconds {
		return BGPStarting
	}
	if uptime >= 0 && uptime < engineRestartGraceSeconds {
		return BGPStarting
	}
	return BGPDown
}

// bgpRank orders sessions worst first: down, starting, established but
// changing in the window, admin-down, steady.
func bgpRank(s BGPSession) int {
	switch {
	case s.Health == BGPDown:
		return 0
	case s.Health == BGPStarting:
		return 1
	case s.Changes > 0 && s.Health == BGPEstablished:
		return 2
	case s.Health == BGPAdminDown:
		return 3
	}
	return 4
}

// BGPEventRef is one change event of a session, carried so the page can pin a
// device-level case to the session whose evidence triggered it.
type BGPEventRef struct {
	TS       string `json:"ts"`
	SignalID string `json:"signal_id"`
	State    string `json:"state"`
}

// BGPSession is one (device, VRF, peer) session with its evidence.
type BGPSession struct {
	// Device is the series' device label; DeviceID the inventory id it
	// resolves to (the label itself when the inventory does not know it).
	Device   string `json:"device"`
	DeviceID string `json:"device_id"`
	VRF      string `json:"vrf,omitempty"`
	Peer     string `json:"peer"`
	// PeerDevice / PeerName / PeerIfName: which of the caller's OWN routers
	// holds the peer address (an iBGP loopback, a p2p address), where the
	// interface addresses settle it.
	PeerDevice string `json:"peer_device,omitempty"`
	PeerName   string `json:"peer_name,omitempty"`
	PeerIfName string `json:"peer_ifname,omitempty"`
	// PeerAS is null where bgpPeerRemoteAs is not collected.
	PeerAS *int64 `json:"peer_as"`

	State      string    `json:"state"`
	StateValue int       `json:"state_value"`
	Admin      string    `json:"admin"` // start | stop | "" (not collected)
	Health     BGPHealth `json:"health"`

	// StateSince is when the session last entered (established) or left
	// (otherwise) Established, read up to 7 days back; StateSinceAtLeast means
	// it has been so for the whole lookback.
	StateSince        string `json:"state_since,omitempty"`
	StateSinceAtLeast bool   `json:"state_since_at_least,omitempty"`
	// LastChange is the last FSM state change of any kind in the window.
	LastChange string `json:"last_change,omitempty"`
	// Changes is the number of sampled state changes in the window;
	// EstablishedTransitions the counter's increase (null = not collected) —
	// it also catches a flap faster than the poll.
	Changes                int    `json:"changes"`
	EstablishedTransitions *int64 `json:"established_transitions"`
	// PrefixesReceived is null where no prefix series exists (gNMI only).
	PrefixesReceived *int64 `json:"prefixes_received"`

	// The device's own word on the last failure (a NOTIFICATION line), up to 7
	// days back, and the last time it reported the session down.
	LastDown         string `json:"last_down,omitempty"`
	LastReason       string `json:"last_reason,omitempty"`
	LastReasonCode   string `json:"last_reason_code,omitempty"`
	LastReasonAt     string `json:"last_reason_at,omitempty"`
	LastReasonSource string `json:"last_reason_source,omitempty"`

	DeviceUptimeSeconds *int64        `json:"device_uptime_seconds"`
	Events              []BGPEventRef `json:"events"`
}

// BGPCoverage says which evidence actually backed the answer. Each flag is a
// separate read that fails independently.
type BGPCoverage struct {
	LiveSeries  bool `json:"live_series"`
	AdminStatus bool `json:"admin_status"`
	RemoteAS    bool `json:"remote_as"`
	Transitions bool `json:"transitions"`
	Prefixes    bool `json:"prefixes"`
	Events      bool `json:"events"`
}

// BGPCounts is the roll-up the page's strip reads. Null-free: it counts rows
// that exist, and live_series:false says when there are none to count.
type BGPCounts struct {
	Total       int `json:"total"`
	Established int `json:"established"`
	Down        int `json:"down"`
	Starting    int `json:"starting"`
	AdminDown   int `json:"admin_down"`
	Changing    int `json:"changing"`
}

type bgpKey struct{ device, vrf, peer string }

func bgpKeyOf(l map[string]string) bgpKey {
	return bgpKey{l["device"], l["vrf"], l["peer"]}
}

// ── GET /api/protocols/bgp/sessions ─────────────────────────────────────────

func (a *API) handleBGPSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := a.deps.Authz(w, r, GateRead)
	if !ok {
		return
	}
	if err := httppage.RejectUnknownQuery(r, "device", "since", "limit"); err != nil {
		a.deps.WriteError(w, http.StatusBadRequest, err)
		return
	}
	window, err := parseWindow(r.URL.Query().Get("since"))
	if err != nil {
		a.deps.WriteError(w, http.StatusBadRequest, err)
		return
	}
	limit, err := parseLimit(r.URL.Query().Get("limit"), maxBGPSessions, maxBGPSessions)
	if err != nil {
		a.deps.WriteError(w, http.StatusBadRequest, err)
		return
	}
	var deviceIDs []string
	deviceParam := strings.TrimSpace(r.URL.Query().Get("device"))
	if deviceParam != "" {
		_, ids, dok := a.resolveDevice(w, r, p, deviceParam)
		if !dok {
			return
		}
		deviceIDs = ids
	}

	now := a.deps.Now().UTC()
	since := now.Add(-window)
	ctx := r.Context()

	names, nameNote := a.scopedNames(r, p)
	set := a.fetchBGP(ctx, r, p, deviceIDs, window, names)
	notes := append([]string(nil), set.notes...)
	if nameNote != "" {
		notes = append(notes, nameNote)
	}

	evs, evErr := a.fetchBGPEvents(ctx, a.deps.Scope(r), deviceIDs, now.Add(-sinceLookback), since)
	if evErr != nil {
		notes = append(notes, "the reason a session last went down could not be read: the correlation store did not answer")
	} else {
		set.cov.Events = true
		attachBGPEvents(set.rows, evs, names)
	}

	sort.SliceStable(set.rows, func(i, j int) bool {
		ri, rj := bgpRank(set.rows[i]), bgpRank(set.rows[j])
		if ri != rj {
			return ri < rj
		}
		if set.rows[i].Changes != set.rows[j].Changes {
			return set.rows[i].Changes > set.rows[j].Changes
		}
		x, y := set.rows[i], set.rows[j]
		if x.DeviceID != y.DeviceID {
			return x.DeviceID < y.DeviceID
		}
		if x.VRF != y.VRF {
			return x.VRF < y.VRF
		}
		return x.Peer < y.Peer
	})
	truncated := false
	if len(set.rows) > limit {
		set.rows = set.rows[:limit]
		truncated = true
		notes = append(notes, fmt.Sprintf("showing the %d worst sessions only", limit))
	}

	a.deps.Metrics.Query(protoBGP, "sessions")
	a.deps.WriteJSON(w, http.StatusOK, map[string]any{
		"protocol":       string(protoBGP),
		"device":         deviceParam,
		"window_seconds": int(window.Seconds()),
		"since":          since.Format(time.RFC3339),
		"now":            now.Format(time.RFC3339),
		"sessions":       nonNilSessions(set.rows),
		"counts":         bgpCountsOf(set.rows),
		"coverage":       set.cov,
		"notes":          nonNilNotes(notes),
		"limit":          limit,
		"truncated":      truncated,
	})
}

func nonNilSessions(s []BGPSession) []BGPSession {
	if s == nil {
		return []BGPSession{}
	}
	return s
}

func nonNilNotes(n []string) []string {
	if n == nil {
		return []string{}
	}
	return n
}

func bgpCountsOf(rows []BGPSession) BGPCounts {
	c := BGPCounts{Total: len(rows)}
	for _, s := range rows {
		switch s.Health {
		case BGPEstablished:
			c.Established++
		case BGPDown:
			c.Down++
		case BGPStarting:
			c.Starting++
		case BGPAdminDown:
			c.AdminDown++
		}
		if s.Changes > 0 {
			c.Changing++
		}
	}
	return c
}

// ── the live read ───────────────────────────────────────────────────────────

type bgpSet struct {
	rows  []BGPSession
	cov   BGPCoverage
	notes []string
}

// bgpNoSeriesNote is the honest sentence for a deployment where nothing
// collects BGP session state for these devices.
const bgpNoSeriesNote = "no BGP session state is collected for these devices (device_bgp_peer_state: " +
	"BGP4-MIB bgpPeerTable over SNMP, OpenConfig neighbor state over gNMI)"

// fetchBGP reads the session state and its context. Every read carries the
// same extra_filters[] device boundary; a scoped principal with none is
// refused before any read.
func (a *API) fetchBGP(ctx context.Context, r *http.Request, p Principal, ids []string,
	window time.Duration, names NameIndex) bgpSet {
	filters, err := a.metricFilters(r, p)
	if err != nil {
		a.deps.LogWarn("refusing an unscoped metrics read", map[string]any{
			"proto": string(protoBGP), "tenant": p.Tenant, "subject": p.Subject,
		})
		return bgpSet{notes: []string{"live series unavailable: no device scope could be derived for this principal"}}
	}
	samples, err := a.deps.VMQuery(ctx, seriesQuery(bgpStateMetric, ids), filters)
	if err != nil {
		return bgpSet{notes: []string{"BGP session state unavailable: the metric store could not be queried"}}
	}
	set := bgpSet{}
	byKey := map[bgpKey]int{}
	for _, s := range samples {
		k := bgpKeyOf(s.Labels)
		if k.device == "" || k.peer == "" {
			continue // not attributable to a session
		}
		if _, dup := byKey[k]; dup {
			continue
		}
		v := int(s.Value)
		byKey[k] = len(set.rows)
		set.rows = append(set.rows, BGPSession{
			Device: k.device, DeviceID: names.canonID(k.device), VRF: k.vrf, Peer: k.peer,
			State: bgpStateName(v), StateValue: v, Events: []BGPEventRef{},
		})
	}
	if len(set.rows) == 0 {
		set.notes = append(set.notes, bgpNoSeriesNote)
		return set
	}
	set.cov.LiveSeries = true

	note := func(what string) {
		set.notes = append(set.notes, what)
	}
	read := func(q string) ([]Sample, bool) {
		out, qerr := a.deps.VMQuery(ctx, q, filters)
		return out, qerr == nil
	}
	each := func(out []Sample, fn func(row *BGPSession, v float64)) {
		for _, s := range out {
			if i, ok := byKey[bgpKeyOf(s.Labels)]; ok {
				fn(&set.rows[i], s.Value)
			}
		}
	}

	admin := map[int]int{}
	if out, ok := read(seriesQuery(bgpAdminMetric, ids)); !ok {
		note("the peers' admin status (bgpPeerAdminStatus) could not be read; every peer is treated as started, as the correlation engine does without it")
	} else {
		each(out, func(row *BGPSession, v float64) {
			switch int(v) {
			case bgpAdminStop:
				row.Admin = "stop"
				set.cov.AdminStatus = true
			case bgpAdminStart:
				row.Admin = "start"
				set.cov.AdminStatus = true
			}
		})
		for i := range set.rows {
			switch set.rows[i].Admin {
			case "stop":
				admin[i] = bgpAdminStop
			case "start":
				admin[i] = bgpAdminStart
			}
		}
	}
	if out, ok := read(seriesQuery(bgpRemoteASMetric, ids)); !ok {
		note("the peers' AS numbers could not be read")
	} else {
		each(out, func(row *BGPSession, v float64) {
			if v > 0 && v < 4294967296 {
				as := int64(v)
				row.PeerAS = &as
				set.cov.RemoteAS = true
			}
		})
	}
	if out, ok := read(fmt.Sprintf("sum by (device, vrf, peer) (%s)", seriesQuery(bgpPrefixesMetric, ids))); !ok {
		note("received prefixes could not be read")
	} else {
		each(out, func(row *BGPSession, v float64) {
			if v >= 0 {
				n := int64(v)
				row.PrefixesReceived = &n
				set.cov.Prefixes = true
			}
		})
	}
	if out, ok := read(fmt.Sprintf("increase(%s[%s])", seriesQuery(bgpTransitionsMetric, ids), promDuration(window))); !ok {
		note("the established-transition counter could not be read")
	} else {
		each(out, func(row *BGPSession, v float64) {
			if v >= 0 {
				n := int64(v + 0.5) // increase() extrapolates; a count is whole
				row.EstablishedTransitions = &n
				set.cov.Transitions = true
			}
		})
	}
	if out, ok := read(fmt.Sprintf("changes(%s[%s])", seriesQuery(bgpStateMetric, ids), promDuration(window))); !ok {
		note("how often each session changed state could not be read")
	} else {
		each(out, func(row *BGPSession, v float64) {
			if v > 0 {
				row.Changes = int(v)
			}
		})
	}
	lastChange := map[int]int64{}
	if out, ok := read(fmt.Sprintf("tlast_change_over_time(%s[%s])", seriesQuery(bgpStateMetric, ids), promDuration(window))); ok {
		for _, s := range out {
			if i, found := byKey[bgpKeyOf(s.Labels)]; found && s.Value > 0 {
				lastChange[i] = int64(s.Value)
			}
		}
	}
	sinceAt := map[int]int64{}
	if out, ok := read(bgpSinceQuery(ids)); !ok {
		note("how long each session has been up or down could not be read")
	} else {
		for _, s := range out {
			if i, found := byKey[bgpKeyOf(s.Labels)]; found && s.Value > 0 {
				sinceAt[i] = int64(s.Value)
			}
		}
	}
	rawUptime, uerr := a.readUptime(ctx, ids, filters)
	if uerr != nil {
		note("device uptime (sysUpTime) could not be read")
	}
	uptime := make(map[string]int64, len(rawUptime))
	for dev, secs := range rawUptime {
		uptime[names.canonID(dev)] = secs
	}

	nowS := a.deps.Now().UTC().Unix()
	floor := nowS - int64(sinceLookback.Seconds()) + int64(2*sinceStep.Seconds())
	for i := range set.rows {
		row := &set.rows[i]
		belowFor := int64(-1)
		if t, ok := sinceAt[i]; ok {
			row.StateSince = time.Unix(t, 0).UTC().Format(time.RFC3339)
			row.StateSinceAtLeast = t <= floor
			if row.StateValue != bgpStateEstablished && nowS >= t {
				belowFor = nowS - t
			}
		}
		if t, ok := lastChange[i]; ok && row.Changes > 0 {
			row.LastChange = time.Unix(t, 0).UTC().Format(time.RFC3339)
		}
		up := int64(-1)
		if u, ok := uptime[row.DeviceID]; ok {
			v := u
			row.DeviceUptimeSeconds = &v
			up = u
		}
		row.Health = classifyBGP(row.StateValue, admin[i], belowFor, up)
		resolveBGPPeer(row, names)
	}
	return set
}

// bgpSinceQuery is the instant query whose value is the unix time each session
// last entered or left Established, over the 7-day lookback at a 5-minute
// step (the IGP "below since" read, verdict.go).
func bgpSinceQuery(ids []string) string {
	return fmt.Sprintf("tlast_change_over_time((%s == bool %d)[%s:%s])",
		seriesQuery(bgpStateMetric, ids), bgpStateEstablished, promDuration(sinceLookback), promDuration(sinceStep))
}

// resolveBGPPeer names the peer from the caller's OWN interface addresses: an
// iBGP peer on a loopback, or an eBGP peer on a p2p link to one of the
// caller's routers. A peer address on the session's own router names nobody.
func resolveBGPPeer(row *BGPSession, names NameIndex) {
	owner, ok := names.Addrs[row.Peer]
	if !ok || owner.Device == "" || owner.Device == row.DeviceID {
		return
	}
	row.PeerDevice, row.PeerIfName = owner.Device, owner.IfName
	if d, ok := names.device(owner.Device); ok {
		row.PeerName = d.Name
	}
}

// ── the reason, from the device's own logs and traps ────────────────────────

// bgpEventGroup is one (device, peer) aggregate from the correlation spine.
type bgpEventGroup struct {
	Device, Peer               string
	LastDownMS, ReasonMS       int64
	Reason, Code, ReasonSource string
	Recent                     []BGPEventRef
	recentMS                   []int64
}

// bgpEventsSQL is the bounded aggregate over the BGP change signals: per
// (device, peer), the last down, the newest reason/code the device stated (a
// NOTIFICATION line: "hold time expired", 4/0) and the newest change events
// inside the window. A trap-born signal names its entity `<device>:<peer>`, so
// the device is recovered by stripping the peer it carries; the ?device=
// predicate admits both shapes.
//
// Pure, so the exact SQL is pinned by a test. Both tables carry the tenant_iso
// FORCE row policy on tenant_scope — the scope passed to CHQuery is the
// boundary; this WHERE only narrows.
func bgpEventsSQL(devices []string, lookbackMS, windowMS int64) string {
	pred := []string{
		"kind = '" + bgpEventKind + "'",
		"entity_type = 'device'",
		fmt.Sprintf("ts >= fromUnixTimestamp64Milli(toInt64(%d))", lookbackMS),
	}
	if in := chList(devices); in != "" {
		prefixes := make([]string, 0, len(devices))
		seen := map[string]bool{}
		for _, d := range devices {
			t := chToken(d)
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			prefixes = append(prefixes, "'"+t+":'")
		}
		pred = append(pred, "(entity_id IN ("+in+") OR arrayExists(x -> startsWith(entity_id, x), ["+strings.Join(prefixes, ",")+"]))")
	}
	where := strings.Join(pred, " AND ")
	const cols = `toUnixTimestamp64Milli(ts) AS ts_ms, toString(signal_id) AS signal_id, ` +
		`toString(source) AS source, JSONExtractString(attrs,'peer') AS peer, ` +
		`if(peer != '' AND endsWith(entity_id, concat(':', peer)), ` +
		`substring(entity_id, 1, length(entity_id) - length(peer) - 1), entity_id) AS device, ` +
		`JSONExtractString(attrs,'state') AS state, JSONExtractString(attrs,'reason') AS said_reason, ` +
		`JSONExtractString(attrs,'code') AS said_code`
	// The inner names must differ from the output names: ClickHouse resolves
	// `argMaxIf(reason, …) AS reason` to itself and refuses the statement
	// ("Cyclic aliases", code 174).
	const stated = "(said_reason != '' OR said_code != '')"
	return "SELECT device, peer," +
		" maxIf(ts_ms, state = 'down') AS last_down_ms," +
		" maxIf(ts_ms, " + stated + ") AS reason_ms," +
		" argMaxIf(said_reason, ts_ms, " + stated + ") AS reason," +
		" argMaxIf(said_code, ts_ms, " + stated + ") AS code," +
		" argMaxIf(source, ts_ms, " + stated + ") AS reason_source," +
		fmt.Sprintf(" arraySlice(arrayReverseSort(x -> x.1, groupArrayIf((ts_ms, signal_id, state), ts_ms >= %d)), 1, %d) AS recent", windowMS, maxBGPEventRefs*2) +
		" FROM (" +
		" SELECT " + cols + " FROM " + tableSignals + " WHERE " + where +
		" UNION ALL" +
		" SELECT " + cols + " FROM " + tableArchive + " WHERE " + where +
		" ) WHERE peer != '' GROUP BY device, peer ORDER BY device, peer LIMIT " + strconv.Itoa(maxBGPEventGroups) + " FORMAT JSON"
}

// fetchBGPEvents runs the aggregate. A scope that admits nothing
// short-circuits before the DB is touched.
func (a *API) fetchBGPEvents(ctx context.Context, scope string, devices []string, lookback, window time.Time) ([]bgpEventGroup, error) {
	if scopeReadsNothing(scope) {
		return nil, nil
	}
	rows, err := a.deps.CHQuery(ctx, scope, bgpEventsSQL(devices, lookback.UnixMilli(), window.UnixMilli()))
	if err != nil {
		return nil, err
	}
	out := make([]bgpEventGroup, 0, len(rows))
	for _, r := range rows {
		g := bgpEventGroup{
			Device: cellString(r["device"]), Peer: cellString(r["peer"]),
			LastDownMS: cellInt(r["last_down_ms"]), ReasonMS: cellInt(r["reason_ms"]),
			Reason: boundedText(cellString(r["reason"]), 120), Code: boundedText(cellString(r["code"]), 16),
			ReasonSource: cellString(r["reason_source"]),
		}
		if g.Device == "" || g.Peer == "" {
			continue
		}
		seen := map[string]bool{}
		recent, _ := r["recent"].([]any)
		for _, item := range recent {
			tup, ok := item.([]any)
			if !ok || len(tup) != 3 {
				continue
			}
			ms, id := cellInt(tup[0]), cellString(tup[1])
			if ms <= 0 || id == "" || seen[id] || len(g.Recent) >= maxBGPEventRefs {
				continue
			}
			seen[id] = true
			g.Recent = append(g.Recent, BGPEventRef{
				TS: time.UnixMilli(ms).UTC().Format(time.RFC3339Nano), SignalID: id,
				State: normalizeEventState(cellString(tup[2])),
			})
			g.recentMS = append(g.recentMS, ms)
		}
		out = append(out, g)
	}
	return out, nil
}

// boundedText trims remote-authored text to a display bound.
func boundedText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// attachBGPEvents joins the aggregate onto the sessions by (device, peer). A
// peer address configured in two VRFs of one router shares its events: the
// device's log line does not say which VRF it was about.
func attachBGPEvents(rows []BGPSession, groups []bgpEventGroup, names NameIndex) {
	if len(rows) == 0 || len(groups) == 0 {
		return
	}
	type dp struct{ device, peer string }
	byKey := make(map[dp]bgpEventGroup, len(groups))
	for _, g := range groups {
		k := dp{names.canonID(g.Device), g.Peer}
		if prev, ok := byKey[k]; ok {
			// The same router under its id and its name: keep the newer facts.
			g = mergeEventGroups(prev, g)
		}
		byKey[k] = g
	}
	for i := range rows {
		g, ok := byKey[dp{rows[i].DeviceID, rows[i].Peer}]
		if !ok {
			continue
		}
		if g.LastDownMS > 0 {
			rows[i].LastDown = time.UnixMilli(g.LastDownMS).UTC().Format(time.RFC3339)
		}
		if g.ReasonMS > 0 && (g.Reason != "" || g.Code != "") {
			rows[i].LastReason, rows[i].LastReasonCode = g.Reason, g.Code
			rows[i].LastReasonAt = time.UnixMilli(g.ReasonMS).UTC().Format(time.RFC3339)
			rows[i].LastReasonSource = g.ReasonSource
		}
		if len(g.Recent) > 0 {
			rows[i].Events = append([]BGPEventRef(nil), g.Recent...)
		}
	}
}

func mergeEventGroups(a, b bgpEventGroup) bgpEventGroup {
	out := a
	if b.LastDownMS > out.LastDownMS {
		out.LastDownMS = b.LastDownMS
	}
	if b.ReasonMS > out.ReasonMS {
		out.ReasonMS, out.Reason, out.Code, out.ReasonSource = b.ReasonMS, b.Reason, b.Code, b.ReasonSource
	}
	type ref struct {
		ms int64
		r  BGPEventRef
	}
	all := make([]ref, 0, len(a.Recent)+len(b.Recent))
	seen := map[string]bool{}
	for _, g := range []bgpEventGroup{a, b} {
		for i, e := range g.Recent {
			if seen[e.SignalID] {
				continue
			}
			seen[e.SignalID] = true
			all = append(all, ref{g.recentMS[i], e})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].ms > all[j].ms })
	if len(all) > maxBGPEventRefs {
		all = all[:maxBGPEventRefs]
	}
	out.Recent, out.recentMS = nil, nil
	for _, x := range all {
		out.Recent = append(out.Recent, x.r)
		out.recentMS = append(out.recentMS, x.ms)
	}
	return out
}
