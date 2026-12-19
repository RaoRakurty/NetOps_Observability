// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"strings"
	"time"
)

// FaultState is one fault of a case, as the report counts them: the attached
// anomalies on one entity and one state (or one kind), and whether a recovery
// that answers that fault was seen after its last anomaly (tracker 443, RCA v3
// R1). It is what incident priority reads (internal/priorityeval).
type FaultState struct {
	// Kind is the first anomalous kind of the fault.
	Kind string
	// Label is the entity as the signals name it; "" when they name none.
	Label string
	// First and Last bound the fault's anomalies.
	First, Last time.Time
	// Recovered is true only when a matching recovery came after the last
	// anomaly. Equal times prove no order and leave it false.
	Recovered bool
	// Signals are the fault's own anomalous observations.
	Signals []map[string]any
}

// FaultStates groups a case's slice into faults, using the same split the report
// uses: attached, non-clear observations are anomalies; clears, and a status
// lane's "up" seen after the first anomaly, are recovery evidence; later are the
// recoveries read after the case window (LaterRecoveries). signals must already
// carry the timeline merge (MergeTimelineEvidence: "attached").
func FaultStates(signals, later []map[string]any) []FaultState {
	var anomalous, clears, ups []map[string]any
	for _, sig := range signals {
		kind := fmt.Sprintf("%v", sig["kind"])
		switch {
		case rcaIsRecoveryStateSignal(sig):
			ups = append(ups, sig)
		case strings.HasSuffix(kind, "_clear"):
			clears = append(clears, sig)
		default:
			if attached, _ := sig["attached"].(bool); attached {
				anomalous = append(anomalous, sig)
			}
		}
	}
	dated := rcaDatedAnomalies(anomalous)
	var firstObs time.Time
	for _, sig := range dated {
		if t, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok && (firstObs.IsZero() || t.Before(firstObs)) {
			firstObs = t
		}
	}
	// A healthy assertion from before the fault proves nothing about it.
	for _, sig := range ups {
		if t, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok && !firstObs.IsZero() && t.After(firstObs) {
			clears = append(clears, sig)
		}
	}
	clears = append(clears, later...)
	faults := rcaFaults(dated)
	rcaMatchRecoveries(faults, RecoveryEvidenceForIncident(dated, clears))

	members := map[*rcaFault][]map[string]any{}
	for _, sig := range dated {
		if f := rcaFaultOf(faults, sig); f != nil {
			members[f] = append(members[f], sig)
		}
	}
	out := make([]FaultState, 0, len(faults))
	for _, f := range faults {
		out = append(out, FaultState{Kind: f.kind, Label: f.label, First: f.first, Last: f.last,
			Recovered: f.recovered(), Signals: members[f]})
	}
	return out
}

// rcaFaultOf finds the fault an anomaly was grouped into (rcaFaults' key).
func rcaFaultOf(faults []*rcaFault, sig map[string]any) *rcaFault {
	kind := asString(sig["kind"])
	entity, _ := rcaRecoveryEntityKey(sig)
	family := rcaStateFamily(kind)
	for _, f := range faults {
		if f.entity != entity || f.family != family {
			continue
		}
		if family != "" {
			return f
		}
		if f.kind == kind && (!f.episode || f.series == rcaEpisodeSeries(sig)) {
			return f
		}
	}
	return nil
}
