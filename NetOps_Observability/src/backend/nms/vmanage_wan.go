// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"encoding/json"
	"net"
	"regexp"
	"strings"
	"time"
)

// vmanage_wan.go — an edge's own list of WAN interfaces ("show control local-properties
// wan-interface-list") from vManage: which port carries which transport. The SNMP walk of
// collectors/sdwan_overlay.go reads the same list from the edge itself.
//
// Field names: Cisco Catalyst SD-WAN Manager API, GET /device/control/waninterface,
// documented example (26.2.0, read 2026-12-29). Not yet seen from a live manager.
//
// Each row is kept as a state of its own kind. It makes no event: a port that goes down
// is already reported by the edge, and this list only says what is behind it.

// StateKindWANInterface is one WAN interface of an edge. LocalColor is its transport.
const StateKindWANInterface = "wan_interface"

// States of a WAN interface beside "up", "down" and "admin-down".
const (
	// WANStandby: a circuit of last resort that is down while another transport works.
	WANStandby = "standby"
	// WANUnknown: the row does not say, or does not say whether down is by design.
	WANUnknown = "unknown"
)

// vmanageWANInterfaceEvery is how often the list is read. It costs a call per edge and
// changes with the configuration, while its sessions are polled every cycle.
const vmanageWANInterfaceEvery = 10 * time.Minute

// wanPort is an interface name as devices write it. "|" separates the parts of the key.
var wanPort = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9/._:-]{0,63}$`)

func vmanageWANInterfaceTransform(tenant, integrationID string, raw []byte) (Batch, error) {
	var resp struct {
		Data []struct {
			VDevice    string `json:"vdevice-name"`
			VHost      string `json:"vdevice-host-name"`
			Interface  string `json:"interface"`
			Color      string `json:"color"`
			AdminState string `json:"admin-state"`
			OperState  string `json:"operation-state"`
			LastResort string `json:"last-resort"`
			LastUpd    int64  `json:"lastupdated"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Batch{}, err
	}
	var b Batch
	for _, r := range resp.Data {
		sys, port, color := strings.TrimSpace(r.VDevice), strings.TrimSpace(r.Interface), strings.ToLower(strings.TrimSpace(r.Color))
		if net.ParseIP(sys) == nil || !wanPort.MatchString(port) || !tunnelColor.MatchString(color) {
			continue
		}
		b.States = append(b.States, ControllerState{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "vmanage",
			EntityKey: StateKindWANInterface + "|" + sys + "|" + port, StateKind: StateKindWANInterface,
			CurrentState: wanInterfaceState(r.AdminState, r.OperState, r.LastResort),
			DeviceID:     sys, Time: vmTime(r.LastUpd), LocalColor: color,
			Data: map[string]any{"device_name": r.VHost},
		})
	}
	return b, nil
}

func wanInterfaceState(admin, oper, lastResort string) string {
	admin, oper, lastResort = lower(admin), lower(oper), lower(lastResort)
	switch {
	case admin == "down":
		return bfdStateAdminDown
	case oper == "up":
		return "up"
	case oper != "down":
		return WANUnknown
	case lastResort == "yes" || lastResort == "true":
		return WANStandby
	case lastResort == "no" || lastResort == "false":
		return "down"
	}
	return WANUnknown
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// WANInterfaceOf is the edge's system address and the port of a stored WAN interface.
func WANInterfaceOf(r StateRecord) (sysIP, port string, ok bool) {
	parts := strings.Split(r.EntityKey, "|")
	if r.StateKind != StateKindWANInterface || len(parts) != 3 || net.ParseIP(parts[1]) == nil || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}
