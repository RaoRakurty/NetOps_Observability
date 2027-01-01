// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// versa_director.go — Versa Director: the alarms and the appliances that it keeps.
//
// Until 2026-12-31 this connector read an assumed format: other URLs, other fields, and a
// recovery that was looked for in the text and was refused when the word "down" was in the
// name of the alarm. Every Versa recovery keeps the name of its alarm ("sdwan-datapath-down",
// text "… is up"), so none was ever seen.
//
// doc_claimed. The sources are public; no Director of ours has answered yet:
//   - the inventory reply and the {"List":{"value":[…]}} envelope: the API collection that
//     Versa publishes (github.com/versa-networks/devops, Postman);
//   - the path of the alarms: Versa's own client (github.com/versa-networks/vnmcpserver);
//   - the fields of an alarm: Versa's webhook page for the names, and a third party's driver
//     that states Director 22.1.4 for their spelling on this path (github.com/domotz/custom-driver);
//   - the texts: docs.versa-networks.com, Alarm Logs, Secure Access Logs and VOS Device Alarms.
//
// Not known: whether an alarm that was cleared stays in the list, and for how long. An alarm that
// is no longer listed is NOT read as a recovery: a list can also be cut short.

// VersaDirectorTransformer normalizes the replies of Versa Director.
type VersaDirectorTransformer struct{}

var errVersaReply = errors.New("versa director: the reply is neither a list of alarms nor of appliances")

func (VersaDirectorTransformer) Transform(tenant, integrationID string, raw []byte) (Batch, error) {
	var resp struct {
		List       *json.RawMessage `json:"List"`
		Appliances *struct {
			Rows json.RawMessage `json:"appliances"`
		} `json:"versanms.ApplianceStatusResult"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Batch{}, err
	}
	switch {
	case resp.Appliances != nil:
		return versaAppliances(tenant, integrationID, resp.Appliances.Rows)
	case resp.List != nil:
		return versaAlarms(tenant, integrationID, *resp.List)
	}
	return Batch{}, errVersaReply // never an empty answer: a changed format must be seen
}

// versaRows reads a list that a converter from XML wrote: one row can be an object instead of a
// list, and no row can be null or "".
func versaRows[T any](raw json.RawMessage) ([]T, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) || bytes.Equal(raw, []byte(`""`)) {
		return nil, nil
	}
	if raw[0] == '{' {
		var one T
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, err
		}
		return []T{one}, nil
	}
	var many []T
	err := json.Unmarshal(raw, &many)
	return many, err
}

// versaAlarm is one alarm of GET /vnms/fault/alarms.
type versaAlarm struct {
	Device       string `json:"deviceName"`
	Org          string `json:"org"`
	Type         string `json:"type"`
	Object       string `json:"object"`
	Problem      string `json:"specific-problem"`
	LastSeverity string `json:"lastPerceivedSeverity"`
	Severity     string `json:"severity"`
	Text         string `json:"lastAlarmText"`
	ChangedMs    vmNum  `json:"lastStatusChangeTimeStamp"`
	Cleared      vmStr  `json:"isCleared"`
}

// versaDirectorAlarmKinds is keyed on the published alarm types (canonical_alarm_kinds.go). An
// alarm that is not listed is controller_alarm. "sdwan-datapath-sla-not-met" stays there: poor
// quality is not a lost path.
var versaDirectorAlarmKinds = map[string]alarmKind{
	"sdwan-datapath-down":     {Kind: "controller_tunnel_state", StateKind: "tunnel"},
	"sdwan-branch-disconnect": {Kind: "controller_control_connection_loss"},
	"sdwan-branch-connect":    {Kind: "controller_control_connection_loss"},
	"interface-down":          {Kind: "link_state_change"},
	"bgp-nbr-state-change":    {Kind: "bgp_adjacency_change"},
}

// versaNormType: the keyed kind for a Director alarm type, else controller_alarm.
func versaNormType(typ string) (string, string) {
	if k, ok := keyedAlarmKind(versaDirectorAlarmKinds, typ); ok {
		return k.Kind, k.StateKind
	}
	return "controller_alarm", ""
}

var (
	versaPath      = regexp.MustCompile(`\bDatapath from ([\w.-]{1,64})/([^/"|]{1,64}?) to ([\w.-]{1,64})/([^/"|]{1,64}?) for fwdClass ([\w-]{1,32}) is (up|down)\b`)
	versaPort      = regexp.MustCompile(`\bInterface ([a-z]{2,8}-?[\d/.]{1,16}) is (up|down)\b`)
	versaPeer      = regexp.MustCompile(`\bPeer ([0-9A-Fa-f.:]{2,45}) transitioned to (Idle|Established) state\b`)
	versaBranch    = regexp.MustCompile(`^[\w.-]{1,64}$`)
	versaStateWord = regexp.MustCompile(`\bis (up|down)\b`)
)

// versaIsClear reports whether the alarm says that the state came back. The name of an alarm never
// tells it, and one published line has a cleared severity on a new alarm: the text goes first.
func versaIsClear(a versaAlarm) bool {
	switch {
	case strings.EqualFold(a.Type, "sdwan-branch-connect"):
		return true
	case versaPeer.MatchString(a.Text):
		return versaPeer.FindStringSubmatch(a.Text)[2] == "Established"
	}
	if words := versaStateWord.FindAllStringSubmatch(a.Text, -1); len(words) > 0 {
		return words[len(words)-1][1] == "up"
	}
	return strings.EqualFold(string(a.Cleared), "true") || strings.EqualFold(a.LastSeverity, "cleared")
}

// versaNamesAPerson reports whether the alarm is about the tunnel of a person who signs in from
// outside. Its key has a third part, the name of that person, and its text has it after "user".
func versaNamesAPerson(a versaAlarm) bool {
	return strings.HasPrefix(strings.ToLower(a.Type), "ipsec") &&
		(strings.Contains(a.Text, " user ") || strings.Count(a.Object, "|") > 1 || strings.Count(a.Problem, "|") > 1)
}

func versaAlarms(tenant, integrationID string, raw json.RawMessage) (Batch, error) {
	var list struct {
		Value json.RawMessage `json:"value"`
	}
	if raw = bytes.TrimSpace(raw); len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &list); err != nil {
			return Batch{}, err
		}
	} else if len(raw) > 0 && raw[0] == '[' {
		return Batch{}, errVersaReply
	}
	rows, err := versaRows[versaAlarm](list.Value)
	if err != nil {
		return Batch{}, err
	}
	var b Batch
	now := time.Now().UTC()
	for _, a := range rows {
		if a.Device == "" || a.Type == "" || versaNamesAPerson(a) {
			continue
		}
		kind, stateKind := versaNormType(a.Type)
		at, clear := vmTime(int64(a.ChangedMs)), versaIsClear(a)
		e := ControllerEvent{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "versa_director",
			Vendor: "versa", Product: "Versa Director",
			EventTime: at, IngestTime: now, EventType: a.Type,
			Severity: normSeverity(firstNonEmpty(a.LastSeverity, a.Severity)), Category: "sdwan",
			DeviceID: a.Device, DeviceName: a.Device, Message: a.Text,
			CorrelationHints: map[string]string{"org": a.Org}, // told, never trusted: the tenant is the integration's
		}
		// What the alarm is about. An alarm of a listed type whose text does not name it stays a
		// controller_alarm: a path without its ends would become a fault of the whole device.
		about, state := a.Object, "down"
		if clear {
			state = "up"
		}
		switch kind {
		case "controller_tunnel_state":
			if m := versaPath.FindStringSubmatch(a.Text); m != nil {
				near, far := m[1]+"/"+m[2], m[3]+"/"+m[4]
				e.TunnelID = min(near, far) + "|" + max(near, far)
				about = e.TunnelID + "|" + m[5]
				e.CorrelationHints["tunnel_scheme"] = "site_circuit"
				e.CorrelationHints["local_site"], e.CorrelationHints["local_circuit"] = m[1], m[2]
				e.CorrelationHints["remote_site"], e.CorrelationHints["remote_circuit"] = m[3], m[4]
				e.CorrelationHints["traffic_class"] = m[5]
			} else {
				kind = "controller_alarm"
			}
		case "controller_control_connection_loss":
			if versaBranch.MatchString(a.Object) {
				// The controller tells it. The event is that of the branch which lost the controller,
				// as for the sessions of every other vendor (SDWANStateChangeEvents).
				e.DeviceID, e.DeviceName, e.PeerID = a.Object, a.Object, a.Device
				e.CorrelationHints["reported_by"], e.CorrelationHints["session_direction"] = a.Device, "edge_lost_controller"
			} else {
				kind = "controller_alarm"
			}
		case "link_state_change":
			if m := versaPort.FindStringSubmatch(a.Text); m != nil {
				e.InterfaceName, about = m[1], m[1]
			} else {
				kind = "controller_alarm"
			}
		case "bgp_adjacency_change":
			if m := versaPeer.FindStringSubmatch(a.Text); m != nil {
				e.PeerID, about = m[1], m[1]
			} else {
				kind = "controller_alarm"
			}
		}
		e.NormalizedEventType, e.EvidenceRole = kind, roleForEventType(kind)
		if clear {
			e.Severity = "info"
			e.CorrelationHints["transition"] = "recovery"
			if kind != "controller_alarm" {
				e.NormalizedEventType += "_clear"
			}
		}
		// Director gives an alarm no number. One change of one object is one event, however often it is read.
		e.EventID = strings.Join([]string{a.Device, strings.ToLower(a.Type), about, state, formatInt(at.UnixMilli())}, "|")
		e.RawPayload = mustJSON(a)
		e.DedupeKey = DedupeKey(e)
		b.Events = append(b.Events, e)
		if stateKind == "tunnel" && e.TunnelID != "" {
			b.States = append(b.States, ControllerState{
				TenantID: tenant, IntegrationID: integrationID, SourceSystem: "versa_director",
				EntityKey: about, StateKind: "tunnel", CurrentState: state, DeviceID: a.Device, Time: at,
				Data: map[string]any{"path": e.TunnelID, "traffic_class": e.CorrelationHints["traffic_class"]},
			})
		}
	}
	return b, nil
}

// versaAppliance is one device of GET /vnms/appliance/appliance.
type versaAppliance struct {
	Name     string `json:"name"`
	UUID     string `json:"uuid"`
	Type     string `json:"type"`
	Ping     string `json:"ping-status"`
	Software string `json:"softwareVersion"`
	Address  string `json:"ipAddress"`
	Hardware struct {
		Model  string `json:"model"`
		Serial string `json:"serialNo"`
	} `json:"Hardware"`
}

// versaAppliances: the device list, and whether Director reaches each device. A controller is a VOS
// device that the customer runs, so it is managed like a branch.
func versaAppliances(tenant, integrationID string, raw json.RawMessage) (Batch, error) {
	rows, err := versaRows[versaAppliance](raw)
	if err != nil {
		return Batch{}, err
	}
	now := time.Now().UTC()
	b := Batch{Devices: make([]ControllerDevice, 0, len(rows))} // non-nil: this IS an inventory snapshot
	for _, a := range rows {
		if a.Name == "" {
			continue
		}
		role := RoleEdge
		if strings.EqualFold(a.Type, "controller") {
			role = RoleController
		}
		version, _, _ := strings.Cut(strings.TrimSpace(a.Software), " ")
		reach := map[string]string{"REACHABLE": "reachable", "UNREACHABLE": "unreachable"}[strings.ToUpper(strings.TrimSpace(a.Ping))]
		address := ""
		if ip, err := netip.ParseAddr(strings.TrimSpace(a.Address)); err == nil {
			address = ip.String()
		}
		d := ControllerDevice{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "versa_director",
			KeyKind: KeyName, Key: a.Name, Name: a.Name, MgmtAddr: address,
			Serial: versaTold(a.Hardware.Serial), Vendor: "versa", Model: versaTold(a.Hardware.Model), OS: "VOS", OSVersion: version,
			SiteName: a.Name, Role: role, Managed: true, Reachable: reach,
			Aliases: map[string]string{"uuid": a.UUID}, LastSeen: now,
		}
		b.Devices = append(b.Devices, d)
		if reach == "" {
			continue // an unknown word is no state
		}
		b.States = append(b.States, ControllerState{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "versa_director",
			EntityKey: a.Name, StateKind: "reachability", CurrentState: reach, DeviceID: a.Name, Time: now,
			Data: map[string]any{"device_name": a.Name, "device_type": a.Type, "version": version},
		})
	}
	return b, nil
}

// versaTold drops the words that Director writes for a value it does not have.
func versaTold(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "not specified", "unknown", "unavailable", "not-applicable":
		return ""
	}
	return s
}
