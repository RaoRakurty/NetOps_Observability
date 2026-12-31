// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tunnelview

import (
	"sort"
	"strings"
	"time"

	"netops/backend/collectors"
	"netops/backend/nms"
)

// changes.go — a tunnel's loss or return as an event, for a customer whose devices are only
// polled. The edge wrote it into its own history (collectors/sdwan_bfd_history.go); this gives
// it the tunnel id that a trap, a log line and a manager's record of the same loss carry.

// Event is one change of one tunnel, as the device at one end saw it. It is the engine's record
// (src/correlation/polled_tunnels.py) and says how it was read: polled over SNMP.
type Event struct {
	TenantID       string  `json:"tenant_id"`
	ObserverType   string  `json:"observer_type"`
	ModalityClass  string  `json:"modality_class"`
	CollectionPath string  `json:"collection_path"`
	Device         string  `json:"device"`
	SignalFamily   string  `json:"signal_family"`
	Metric         string  `json:"metric"`
	Value          float64 `json:"value"` // 1 up, 0 not up
	TunnelID       string  `json:"tunnel_id"`
	State          string  `json:"state"` // up | down | admin-down | inactive
	LocalColor     string  `json:"local_color"`
	RemoteColor    string  `json:"remote_color"`
	RemoteSystemIP string  `json:"remote_system_ip"`
	TS             string  `json:"ts"` // the device's own time of the change
}

// Constants of the wire.
const (
	EventFamily = "overlay_tunnel"
	EventMetric = "sdwan_bfd"
	// MaxEvents bounds what one tenant sends in one cycle. The rest goes with the next one:
	// a device keeps telling a change for ten minutes.
	MaxEvents = 5000
	// sentFor is how long an event is remembered as sent, longer than a device tells it.
	sentFor = 30 * time.Minute
)

// Sent remembers the events that were delivered. One goroutine uses it.
type Sent map[Event]time.Time

// Mark records that these were delivered, and forgets those that no device tells any more.
func (s Sent) Mark(es []Event, now time.Time) {
	for _, e := range es {
		s[e] = now
	}
	for e, at := range s {
		if now.Sub(at) > sentFor {
			delete(s, e)
		}
	}
}

// ChangeStats says what was not sent.
type ChangeStats struct {
	NoTunnel int // no id both ends agree on: a colour or an address is not usable
	NoTenant int // from a device that the inventory does not know
	Waiting  int // over MaxEvents: sent with a later cycle
}

// Changes returns tenant → the events not sent yet, losses first and then by time.
//
// §3a: the tenant is that of the reporting device in the inventory, never one a device names,
// and an address names a device of the same tenant only.
func Changes(in FoldInput, sent Sent) (map[string][]Event, ChangeStats) {
	var st ChangeStats
	own := ownSystemIPs(in.SystemIPs)
	out := map[string][]Event{}
	for dev, f := range in.Facts {
		if len(f.Changes) == 0 || f.Source == collectors.OverlaySourceController {
			continue // a manager sends its own events
		}
		tenant, known := in.DevTenant[dev]
		if !known {
			st.NoTenant += len(f.Changes)
			continue
		}
		local := normIPv4(f.SystemIP)
		if local == "" {
			local = own[tenant][dev]
		}
		for _, c := range f.Changes {
			lc, rc := strings.ToLower(strings.TrimSpace(c.LocalColor)), strings.ToLower(strings.TrimSpace(c.RemoteColor))
			tid := ""
			if local != "" {
				tid = nms.CanonicalTunnelID(local, lc, c.SystemIP, rc)
			}
			if tid == "" {
				st.NoTunnel++
				continue
			}
			e := Event{TenantID: tenant, ObserverType: "device", ModalityClass: "control_plane", CollectionPath: "snmp_poll",
				Device: dev, SignalFamily: EventFamily, Metric: EventMetric, TunnelID: tid, State: c.State,
				LocalColor: lc, RemoteColor: rc, RemoteSystemIP: normIPv4(c.SystemIP), TS: c.At.UTC().Format(time.RFC3339Nano)}
			if c.State == StateUp {
				e.Value = 1
			}
			if _, done := sent[e]; !done {
				out[tenant] = append(out[tenant], e)
			}
		}
	}
	for tenant, es := range out {
		sort.Slice(es, func(i, j int) bool {
			a, b := es[i], es[j]
			if la, lb := a.State == StateDown, b.State == StateDown; la != lb {
				return la
			}
			if a.TS != b.TS {
				return a.TS < b.TS
			}
			return a.Device+a.TunnelID < b.Device+b.TunnelID
		})
		if n := len(es) - MaxEvents; n > 0 {
			st.Waiting += n
			es = es[:MaxEvents]
		}
		// A device's record reaches the engine in the order it happened.
		sort.SliceStable(es, func(i, j int) bool { return es[i].TS < es[j].TS })
		out[tenant] = es
	}
	return out, st
}
