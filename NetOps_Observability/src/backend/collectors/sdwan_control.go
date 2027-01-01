// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// sdwan_control.go — the connections an SD-WAN edge holds with its controllers, one per
// transport ("show control connections"). With them the SNMP route can tell a lost
// controller from a lost transport, as the manager's own list does on the other route.
//
// controlConnectionsTable is .2.2 under both families' security MIB. Table, index and
// columns are the same in every published release (VIPTELA-SECURITY 20.9 to 26.1,
// CISCO-SDWAN-SECURITY-MIB 17.9 to 26.1, compared 2026-12-30):
//
//	INDEX {instance, peer-type, site-id, domain-id, local-private-ip, port, public-ip, port}
const (
	controlSystemIP   = 9
	controlLocalColor = 11
	controlState      = 15
	controlStateUp    = 7 // of down(0) connect handshake trying challenge(4..6) up(7) tear-down(8)
	controlRowCap     = 256
)

// controlPeerRoles are the peer types that keep a connection. An edge meets the
// orchestrator (vbond, 4) only to find the others, and that connection ends by design.
var controlPeerRoles = map[int]string{3: "vsmart", 5: "vmanage"}

// OverlayControl is one connection of an edge to a controller.
type OverlayControl struct {
	SystemIP string `json:"system_ip"`
	Role     string `json:"role"`
	Color    string `json:"color"`
	Up       bool   `json:"up"`
	// RefusedAt is set when it is not up and the last attempt ended because one side did not
	// accept the certificate or the identity of the other (sdwan_control_refused.go).
	RefusedAt time.Time `json:"refused_at,omitzero"`
}

// controlEntry is controlConnectionsEntry of a family: the local properties are .5 of the
// same subtree.
func (m sdwanMIB) controlEntry() []int { return append(col(m.local[:len(m.local)-1], 2), 1) }

// readControl walks an edge's connections. The state, the peer and the transport must all
// answer: a connection without one of them names nothing.
func readControl(ctx context.Context, walk walkFn, addr string, creds snmpCreds, mib string) ([]OverlayControl, error) {
	for _, m := range sdwanMIBs {
		if m.name != mib {
			continue
		}
		cols := map[int]map[string]berVal{}
		for _, c := range []int{controlState, controlSystemIP, controlLocalColor} {
			vals, truncated, err := walk(ctx, addr, creds, col(m.controlEntry(), c), controlRowCap)
			if err != nil {
				return nil, err
			}
			if truncated {
				return nil, fmt.Errorf("sdwan control: more than %d connections", controlRowCap)
			}
			cols[c] = vals
		}
		var out []OverlayControl
		for idx, v := range cols[controlState] {
			arcs, ok := parseArcs(idx)
			if !ok || len(arcs) < 2 || controlPeerRoles[arcs[1]] == "" || !isIntegerTag(v.tag) {
				continue
			}
			sys, haveSys := cols[controlSystemIP][idx]
			color, haveColor := cols[controlLocalColor][idx]
			if !haveSys || !haveColor {
				continue
			}
			c := OverlayControl{SystemIP: strings.TrimSpace(sys.ip()), Role: controlPeerRoles[arcs[1]],
				Color: colorName(color), Up: v.int() == controlStateUp}
			if c.SystemIP == "" || c.SystemIP == "0.0.0.0" || c.Color == "" {
				continue
			}
			out = append(out, c)
		}
		sort.Slice(out, func(i, j int) bool {
			a, b := out[i], out[j]
			if a.SystemIP != b.SystemIP {
				return a.SystemIP < b.SystemIP
			}
			if a.Color != b.Color {
				return a.Color < b.Color
			}
			return a.Up && !b.Up
		})
		return out, nil
	}
	return nil, fmt.Errorf("sdwan control: unknown MIB family %q", mib)
}
