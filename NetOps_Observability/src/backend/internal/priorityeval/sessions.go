// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

// sessions.go — "is another path up" for the faults whose other path is a
// session on the same device: a BGP session (another established peer), an
// SD-WAN tunnel (other BFD sessions up) and a controller connection (other OMP
// peers up). Plus "are several of the site's tunnels down".
//
// Read from the device's own session state over the last 15 minutes. A device
// with no such series, or an observation that names no device, answers nothing:
// unknown is never a "no".

import (
	"strings"

	"netops/backend/internal/casepriority"
)

// BGPEstablished is the BGP4-MIB bgpPeerState value of an established session.
const BGPEstablished = 6

// Sessions is one device's routing and overlay sessions as last read.
type Sessions struct {
	// BGP maps a peer address, lowercased, to its last bgpPeerState.
	BGP map[string]int
	// Tunnels counts the device's SD-WAN BFD sessions; HasTunnels says the
	// counts were read.
	TunnelsUp, TunnelsDown int
	HasTunnels             bool
	// Controllers counts the device's OMP peers (its controllers).
	ControllersUp, ControllersDown int
	HasControllers                 bool
}

// tunnelKinds are the tunnel faults an SD-WAN BFD count describes. An IPsec or
// cloud VPN tunnel is not a BFD session, so its count says nothing about it.
var tunnelKinds = map[string]bool{"controller_bfd_down": true}

// sessionFacts answers the session questions for one fault, or nil.
func sessionFacts(kind string, sigs []map[string]any, sessions map[string]Sessions) casepriority.Answers {
	class, ok := casepriority.ClassOf(kind)
	if !ok || len(sessions) == 0 || len(sigs) == 0 {
		return nil
	}
	device := ""
	for _, sig := range sigs {
		d := sessionDevice(sig)
		if d == "" || (device != "" && !strings.EqualFold(d, device)) {
			return nil // no device, or a fault over several: not one device's sessions
		}
		device = d
	}
	s, ok := sessions[strings.ToLower(device)]
	if !ok {
		return nil
	}
	switch class {
	case casepriority.BGPDown:
		return bgpFacts(sigs, s)
	case casepriority.TunnelDown:
		if !tunnelKinds[kind] || !s.HasTunnels {
			return nil
		}
		a := casepriority.Answers{}
		switch {
		case s.TunnelsUp > 0:
			a[casepriority.OtherPathUp] = true
		case s.TunnelsDown > 0:
			a[casepriority.OtherPathUp] = false
		}
		switch {
		case s.TunnelsDown >= 2:
			a[casepriority.SeveralDown] = true
		case s.TunnelsDown == 1:
			a[casepriority.SeveralDown] = false
		}
		return nonEmpty(a)
	case casepriority.ControllerLost:
		if !s.HasControllers {
			return nil
		}
		switch {
		case s.ControllersUp > 0:
			return casepriority.Answers{casepriority.OtherPathUp: true}
		case s.ControllersDown > 0:
			return casepriority.Answers{casepriority.OtherPathUp: false}
		}
	}
	return nil
}

// bgpFacts: another session is up when a peer the fault does not name is
// established. Every session is down when none of the device's peers is
// established. A fault that names no peer cannot tell its own session from
// another, so it answers only the second.
func bgpFacts(sigs []map[string]any, s Sessions) casepriority.Answers {
	if len(s.BGP) == 0 {
		return nil
	}
	down := map[string]bool{}
	for _, sig := range sigs {
		p := strings.ToLower(strings.TrimSpace(firstAttr(sig, "peer", "peer_id", "neighbor")))
		if p == "" {
			down = nil
			break
		}
		down[p] = true
	}
	anyUp := false
	for peer, state := range s.BGP {
		if state != BGPEstablished {
			continue
		}
		anyUp = true
		if down != nil && !down[peer] {
			return casepriority.Answers{casepriority.OtherPathUp: true}
		}
	}
	if !anyUp {
		return casepriority.Answers{casepriority.OtherPathUp: false}
	}
	return nil
}

// sessionDevice names the device a session observation is about: a device
// entity (a controller's session entity is "<device>:<peer>", the peer it
// names stripped), an interface's device, or the device a controller relays for
// (origin_device). Anything else names no device.
func sessionDevice(sig map[string]any) string {
	id, _ := sig["entity_id"].(string)
	id = strings.TrimSpace(id)
	switch t, _ := sig["entity_type"].(string); t {
	case "device":
		if p := firstAttr(sig, "peer", "peer_id", "neighbor"); p != "" {
			id = strings.TrimSuffix(id, ":"+p)
		}
		return id
	case "interface":
		if i := strings.Index(id, ":"); i > 0 {
			return strings.TrimSpace(id[:i])
		}
		return ""
	}
	return strings.TrimSpace(attr(sig, "origin_device"))
}

func firstAttr(sig map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := attr(sig, k); v != "" {
			return v
		}
	}
	return ""
}

func nonEmpty(a casepriority.Answers) casepriority.Answers {
	if len(a) == 0 {
		return nil
	}
	return a
}
