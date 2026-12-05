// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"encoding/json"
	"strings"
	"time"
)

// ndfc.go — Cisco Nexus Dashboard / NDFC transformer. Fabric alarms → event
// (+ interface/link state). Carries fabric/VRF/tenant context in hints.

// NDFCTransformer normalizes an NDFC fabric-alarms response.
type NDFCTransformer struct{}

func (NDFCTransformer) Transform(tenant, integrationID string, raw []byte) (Batch, error) {
	var resp struct {
		Alarms []struct {
			ID           string `json:"id"`
			FabricName   string `json:"fabricName"`
			SourceName   string `json:"sourceName"`
			SwitchSerial string `json:"switchSerial"`
			ModuleName   string `json:"moduleName"`
			VRF          string `json:"vrf"`
			Tenant       string `json:"tenant"`
			Severity     string `json:"severity"`
			Category     string `json:"category"`
			PolicyChange bool   `json:"policyChange"`
			Message      string `json:"message"`
			EventType    string `json:"eventType"`
			CreatedTime  int64  `json:"createdTime"`
		} `json:"alarms"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Batch{}, err
	}
	var b Batch
	for _, a := range resp.Alarms {
		net, stateKind := ndfcNormType(a.EventType, a.PolicyChange)
		et := msToTime(a.CreatedTime)
		e := ControllerEvent{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "ndfc",
			Vendor: "cisco", Product: "Nexus Dashboard / NDFC",
			EventID:             a.ID,
			EventTime:           et,
			IngestTime:          time.Now().UTC(),
			EventType:           a.EventType,
			NormalizedEventType: net,
			Severity:            normSeverity(a.Severity),
			Category:            strings.ToLower(firstNonEmpty(a.Category, "fabric")),
			DeviceID:            firstNonEmpty(a.SwitchSerial, a.SourceName),
			DeviceName:          a.SourceName,
			InterfaceName:       a.ModuleName,
			Message:             a.Message,
			RawPayload:          mustJSON(a),
			EvidenceRole:        roleForEventType(net),
			CorrelationHints: map[string]string{
				"fabric": a.FabricName, "vrf": a.VRF, "controller_tenant": a.Tenant,
			},
		}
		// E2b: an alarm whose text reports the state came back is a recovery
		// (<kind>_clear at info), never fault evidence.
		applyRecovery(&e, e.EventType+" "+e.Message)
		e.DedupeKey = DedupeKey(e)
		b.Events = append(b.Events, e)

		if stateKind == "intf_oper" {
			b.States = append(b.States, ControllerState{
				TenantID: tenant, IntegrationID: integrationID, SourceSystem: "ndfc",
				EntityKey: a.SourceName + ":" + a.ModuleName, StateKind: "intf_oper",
				CurrentState: "down", DeviceID: firstNonEmpty(a.SwitchSerial, a.SourceName), Time: et,
				Data: map[string]any{"fabric": a.FabricName, "vrf": a.VRF},
			})
		}
	}
	return b, nil
}

// ndfcEventKinds is NDFC's keyed table, on `eventType`
// (canonical_alarm_kinds.go). doc_claimed: LINK_DOWN is the identifier the
// documented fixture carries (fixtures/ndfc/fabric_alarm.json). Every other
// event type is controller_alarm until a recorded payload adds its row; until
// 2026-12-05 the connector guessed from substrings of the type and category
// ("link" + "down", "bgp", "deploy", "config" …), significance PR 1.
var ndfcEventKinds = map[string]alarmKind{
	"link_down": {Kind: "link_state_change", StateKind: "intf_oper"},
}

// ndfcNormType: the alarm's structured policyChange flag is a policy change;
// otherwise the keyed kind for its eventType, else controller_alarm.
func ndfcNormType(eventType string, policyChange bool) (string, string) {
	if policyChange {
		return "controller_policy_change", ""
	}
	if k, ok := keyedAlarmKind(ndfcEventKinds, eventType); ok {
		return k.Kind, k.StateKind
	}
	return "controller_alarm", ""
}
