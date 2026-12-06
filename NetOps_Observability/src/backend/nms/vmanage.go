// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// vmanage.go — Cisco Catalyst SD-WAN Manager (vManage) transformer. Poll
// archetype. A vManage alarm carries BOTH a discrete alarm (event) AND an
// operational state (BFD/tunnel/control-connection up/down) — so it emits into
// TWO classes (§3.2 + §3.3), the canonical example of "not everything is an
// event."

// VManageTransformer normalizes a vManage /dataservice/alarms response.
type VManageTransformer struct{}

func (VManageTransformer) Transform(tenant, integrationID string, raw []byte) (Batch, error) {
	var resp struct {
		Data []struct {
			UUID      string           `json:"uuid"`
			EventName string           `json:"eventname"`
			Type      string           `json:"type"`
			RuleDisp  string           `json:"rule_name_display"`
			Component string           `json:"component"`
			Severity  string           `json:"severity"`
			EntryTime int64            `json:"entry_time"`
			SystemIP  string           `json:"system_ip"`
			HostName  string           `json:"host_name"`
			SiteID    string           `json:"site_id"`
			Active    bool             `json:"active"`
			Values    []map[string]any `json:"values"`
			// The device a real alarm concerns: 20.6 sends it here
			// (devices[].system-ip), not in a top-level system_ip — recorded
			// in testdata/vmanage_20.6/alarms.json. Read both.
			Devices []map[string]any `json:"devices"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Batch{}, err
	}
	// vManage answers newest first. A fault and the alarm that cleared it often
	// arrive in one poll, and the state tracker folds facts in arrival order, so
	// they are emitted oldest first: down, then up — never the reverse.
	sort.SliceStable(resp.Data, func(i, j int) bool { return resp.Data[i].EntryTime < resp.Data[j].EntryTime })
	var b Batch
	for _, a := range resp.Data {
		// Canonical kind and direction from the keyed table alone
		// (vmanage_kinds.go); a rule the table does not know is the generic
		// controller alarm. `active` is NOT a direction (tracker 524,
		// vmAlarmKind): an alarm read after it cleared is still the fault it
		// reported, and its clear is the alarm that cleared it.
		net, stateKind := vmanageUnkeyed()
		recovery, isActivity, isSecurity, keyed := false, false, false, false
		resource := ""
		if k, rec, act, ok := vmanageAlarmDirection(a.RuleDisp, a.Values); ok {
			keyed = true
			net, stateKind, resource, recovery = k.Kind, k.StateKind, k.Resource, rec
			isSecurity = k.Security
			if act {
				// A both-ways rule whose new state is neither up nor down: a
				// session still changing — activity, never a loss.
				net, stateKind, resource, isActivity = kindControllerActivity, "", "", true
			}
		}
		systemIP := firstNonEmpty(a.SystemIP, vmValue(a.Devices, "system-ip"))
		hostName := firstNonEmpty(a.HostName, vmValue(a.Values, "host-name"))
		siteID := firstNonEmpty(a.SiteID, vmValue(a.Values, "site-id"))
		et := msToTime(a.EntryTime)
		e := ControllerEvent{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "vmanage",
			Vendor: "cisco", Product: "Catalyst SD-WAN Manager",
			EventID:             a.UUID,
			EventTime:           et,
			IngestTime:          time.Now().UTC(),
			EventType:           firstNonEmpty(a.Type, a.EventName),
			NormalizedEventType: net,
			Severity:            normSeverity(a.Severity),
			Category:            strings.ToLower(a.Component),
			DeviceID:            systemIP,
			DeviceName:          hostName,
			SiteID:              siteID,
			InterfaceName:       vmValue(a.Values, "if-name", "ifname", "interface-name", "interface"),
			PeerID:              vmValue(a.Values, "peer", "peer-addr", "neighbor", "neighbor-address"),
			Message:             firstNonEmpty(a.RuleDisp, a.EventName),
			RawPayload:          mustJSON(a),
			EvidenceRole:        roleForEventType(net),
			CorrelationHints:    map[string]string{"component": a.Component, "system_ip": systemIP, "rule": a.RuleDisp},
		}
		if resource != "" {
			// CPU_Usage / Memory_Usage (owner 2026-11-25): see vmAlarmKind.Resource.
			e.CorrelationHints["resource"] = resource
		}
		if recovery {
			// A recovery alarm (an *_Up rule, a new-state=up change) takes the
			// engine's clear convention at info: it is not fault evidence.
			e.NormalizedEventType += "_clear"
			e.Severity = "info"
			e.EvidenceRole = RoleSupporting
			e.CorrelationHints["transition"] = "recovery"
		}
		if isActivity {
			e.Severity = "info"
			e.EvidenceRole = RoleSupporting
			e.CorrelationHints["significance"] = "activity"
		}
		if isSecurity {
			// A security alarm (vmAlarmKind.Security): kept with vManage's own
			// severity for the record, never correlation evidence — the engine's
			// controller lane keeps it in corr_signals and out of every window
			// (owner rule 2026-12-02 / 12-05; tracker 532 b).
			e.EvidenceRole = RoleSupporting
			e.CorrelationHints["significance"] = "security"
		}
		if !a.Active {
			// Context only: the alarm had already ended when it was read. It
			// changes neither kind nor direction.
			e.CorrelationHints["alarm_state"] = "cleared"
			if !keyed {
				// An UNCLASSIFIED alarm that had already ended (vManage ends its
				// informational alarms at once: serial-file uploads, CSRs, root
				// chains — all stamped Critical) is kept as an info node, so it
				// can join a grounded component but never opens a case alone.
				// Until tracker 524 it became controller_alarm_clear, a kind no
				// table names. What an unclassified alarm may open is the
				// significance registry's decision, not the connector's.
				e.Severity = "info"
			}
		}
		e.DedupeKey = DedupeKey(e)
		b.Events = append(b.Events, e)

		// The same alarm is also a STATE fact when it's up/down-shaped.
		if stateKind != "" {
			cur := "down"
			if recovery { // an *_Up rule or a new-state=up change
				cur = "up"
			}
			b.States = append(b.States, ControllerState{
				TenantID: tenant, IntegrationID: integrationID, SourceSystem: "vmanage",
				EntityKey: firstNonEmpty(systemIP, hostName), StateKind: stateKind,
				CurrentState: cur, DeviceID: systemIP, SiteID: siteID, Time: et,
				Data: map[string]any{"component": a.Component},
			})
		}
	}
	return b, nil
}

// vmanageUnkeyed is what an alarm rule or event name missing from the keyed
// tables (vmanage_kinds.go) becomes: the generic controller alarm, with no state
// fact. Never a control-loss, tunnel, BFD or reachability kind (significance
// PR 1, owner 2026-12-05; coverage audit D1). Until then a substring guess over
// type + component + name ran here, and "tloc" / "omp" / "control conn" in an
// activity event's NAME minted fault evidence: 517 TLOC address changes became
// control-connection loss on the lab, and every IPsec rekey a tunnel fault.
func vmanageUnkeyed() (string, string) { return kindControllerAlarm, "" }
