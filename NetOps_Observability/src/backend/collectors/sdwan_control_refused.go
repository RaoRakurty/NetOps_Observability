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

// sdwan_control_refused.go — why an edge has no connection to a controller.
//
// A controller that answers and is not accepted, or that does not accept the edge, is a
// different fault from one that cannot be reached: the circuit carried the packets of both.
// controlConnectionsHistoryTable ("show control connections-history") keeps the code of the
// last failure of every attempt. It also lists a refused connection that the table of
// current connections leaves out.
//
// It is read only after a loss, and for controlWanted from then: the loss itself is often
// written without a reason, and the refusal comes with the next attempt.
//
// The table is .2.3, beside the current connections. Its index is {instance, index}. The
// columns and the codes used here are the same in every published release (VIPTELA-SECURITY
// 20.9 to 26.1, CISCO-SDWAN-SECURITY-MIB 17.9 to 26.1, compared 2026-12-31).
const (
	historyPeerType   = 3
	historySystemIP   = 10
	historyLocalColor = 12
	historyLocalEnum  = 15 // what this side found
	historyRemoteEnum = 16 // what the other side said
	historyDowntime   = 19
	historyRowCap     = 1024

	// codeTornDown: the other side ended the connection. Its own code says why.
	codeTornDown = 33 // RXTRDWN
)

// controlRefusals are the ConnFlagEnum codes that say that one side checked the other and
// did not accept it. Meanings: Cisco, "Troubleshoot SD-WAN Control Connections".
var controlRefusals = map[int64]string{
	30: "CRTREJSER",   // the peer rejected the answer to its challenge
	35: "NOSLPRCRT",   // the peer sent no certificate
	36: "DUPSER",      // the serial number is in use twice
	37: "SERNTPRES",   // the serial number is not on the list
	38: "CRTVERFL",    // the certificate of the peer does not verify
	40: "BIDNTVRFD",   // the board id of the peer does not verify
	41: "BDSGVERFL",   // the signature of the board id does not verify
	44: "VSCRTREV",    // the certificate of the controller is revoked
	45: "VECRTREV",    // the certificate of the edge is revoked
	48: "CTORGNMMIS",  // the certificate names another organization
	53: "CERTEXPRD",   // the certificate ran out
	65: "DUPSYSIPDEL", // the system address is in use twice
}

// controlWanted is how long after its last attempt an unlisted connection still counts as
// wanted. An edge tries a controller again within minutes; one that it no longer tries was
// taken out of its configuration.
const controlWanted = time.Hour

type controlKey struct{ systemIP, role, color string }

func (c OverlayControl) key() controlKey { return controlKey{c.SystemIP, c.Role, c.Color} }

// controlEnd is how the last attempt of a connection ended.
type controlEnd struct {
	at      time.Time
	refused bool
}

// controlLost reports whether a connection of an edge is down, or was listed before and is
// not any more. An edge read for the first time may have lost one that nobody remembers.
func controlLost(before, now []OverlayControl) bool {
	up := map[controlKey]bool{}
	for _, c := range now {
		up[c.key()] = up[c.key()] || c.Up
	}
	for _, ok := range up {
		if !ok {
			return true
		}
	}
	for _, c := range before {
		if !up[c.key()] {
			return true
		}
	}
	return len(before) == 0
}

// readControlHistory returns how the last attempt of every connection ended.
func readControlHistory(ctx context.Context, walk walkFn, addr string, creds snmpCreds, mib string) (map[controlKey]controlEnd, error) {
	for _, m := range sdwanMIBs {
		if m.name != mib {
			continue
		}
		entry := append(col(m.local[:len(m.local)-1], 3), 1)
		cols := map[int]map[string]berVal{}
		for _, c := range []int{historyPeerType, historySystemIP, historyLocalColor, historyLocalEnum, historyRemoteEnum, historyDowntime} {
			vals, truncated, err := walk(ctx, addr, creds, col(entry, c), historyRowCap)
			if err != nil {
				return nil, err
			}
			if truncated {
				return nil, fmt.Errorf("sdwan control history: more than %d rows", historyRowCap)
			}
			cols[c] = vals
		}
		last := map[controlKey]controlEnd{}
		for idx, when := range cols[historyDowntime] {
			at, ok := controlTime(when.str())
			local, haveLocal := cols[historyLocalEnum][idx]
			remote, haveRemote := cols[historyRemoteEnum][idx]
			peer, havePeer := cols[historyPeerType][idx]
			sys, haveSys := cols[historySystemIP][idx]
			color, haveColor := cols[historyLocalColor][idx]
			if !ok || !haveLocal || !haveRemote || !havePeer || !haveSys || !haveColor || !isIntegerTag(local.tag) || !isIntegerTag(remote.tag) || !isIntegerTag(peer.tag) {
				continue
			}
			k := controlKey{strings.TrimSpace(sys.ip()), controlPeerRoles[int(peer.int())], colorName(color)}
			if k.role == "" || k.color == "" || k.systemIP == "" || k.systemIP == "0.0.0.0" {
				continue
			}
			code := local.int()
			if code == codeTornDown {
				code = remote.int()
			}
			end := controlEnd{at: at, refused: controlRefusals[code] != ""}
			switch prev, seen := last[k]; {
			case !seen || at.After(prev.at):
				last[k] = end
			case at.Equal(prev.at) && !end.refused: // two endings at one moment: not known to be a refusal
				last[k] = end
			}
		}
		return last, nil
	}
	return nil, fmt.Errorf("sdwan control history: unknown MIB family %q", mib)
}

// controlTime reads the edge's own notation, for example 2026-12-31T02:03:04+0000.
func controlTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02T15:04:05-0700", time.RFC3339} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// withRefusals marks the connections whose last attempt was refused, and adds those that the
// list of current connections leaves out. An edge keeps one connection to a manager in all,
// so a manager that it reaches over another transport was not refused.
func withRefusals(control []OverlayControl, last map[controlKey]controlEnd, now time.Time) []OverlayControl {
	listed, reached := map[controlKey]bool{}, map[string]bool{}
	out := make([]OverlayControl, 0, len(control))
	for _, c := range control {
		listed[c.key()] = true
		reached[c.SystemIP] = reached[c.SystemIP] || c.Up
		if end := last[c.key()]; !c.Up && end.refused {
			c.RefusedAt = end.at.UTC()
		}
		out = append(out, c)
	}
	n := len(out)
	for k, end := range last {
		if !end.refused || listed[k] || (k.role == "vmanage" && reached[k.systemIP]) ||
			end.at.Before(now.Add(-controlWanted)) || end.at.After(now.Add(controlWanted)) {
			continue
		}
		out = append(out, OverlayControl{SystemIP: k.systemIP, Role: k.role, Color: k.color, RefusedAt: end.at.UTC()})
	}
	added := out[n:]
	sort.Slice(added, func(i, j int) bool {
		a, b := added[i], added[j]
		if a.SystemIP != b.SystemIP {
			return a.SystemIP < b.SystemIP
		}
		if a.Role != b.Role {
			return a.Role < b.Role
		}
		return a.Color < b.Color
	})
	return out
}
