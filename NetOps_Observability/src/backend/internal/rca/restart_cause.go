// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"maps"
	"strings"
	"time"
)

// restart_cause.go: a device that restarts takes its interfaces, tunnels and sessions down
// with it. An explanation that rests on those, and does not account for the restart, has
// cause and effect the wrong way round: a tunnel cannot restart the router it ends on.

const restartKind = "device_restart"

// restartEffectWindow is how long after a start message the losses on that device belong to it.
const restartEffectWindow = 2 * time.Minute

// settleRestart returns the case row with every explanation ruled out that does not account
// for the restart, when each fault of the case is on the restarted device and in the minutes
// around its start messages. It leaves the row alone when another fault is in the case.
func settleRestart(meta map[string]any, signals []map[string]any) map[string]any {
	starts := map[string][]time.Time{}
	for _, s := range signals {
		if attached, _ := s["attached"].(bool); attached && asString(s["kind"]) == restartKind {
			if at, ok := parseChTS(asString(s["ts"])); ok {
				starts[asString(s["entity_id"])] = append(starts[asString(s["entity_id"])], at)
			}
		}
	}
	if len(starts) == 0 {
		return meta
	}
	for _, s := range signals {
		attached, _ := s["attached"].(bool)
		if kind := asString(s["kind"]); !attached || kind == restartKind || strings.HasSuffix(kind, "_clear") || rcaIsRecoveryStateSignal(s) || contextRow(s) {
			continue
		}
		device, _, _ := strings.Cut(asString(s["entity_id"]), ":")
		at, ok := parseChTS(asString(s["ts"]))
		near := false
		for _, start := range starts[device] {
			near = near || at.Sub(start).Abs() <= restartEffectWindow
		}
		if !ok || !near {
			return meta
		}
	}
	var doc map[string]any
	if json.Unmarshal([]byte(asString(meta["hypotheses"])), &doc) != nil {
		return meta
	}
	ranking, _ := doc["ranking"].(map[string]any)
	hyps, _ := ranking["hypotheses"].([]any)
	var stand, out []any
	for _, h := range hyps {
		hyp, _ := h.(map[string]any)
		satisfied, _ := hyp["satisfied"].([]any)
		accounts := false
		for _, c := range satisfied {
			accounts = accounts || strings.Contains(asString(c), restartKind)
		}
		if hyp == nil || accounts {
			stand = append(stand, h)
			continue
		}
		hyp["contradicted"] = true
		hyp["contradictions"] = []any{restartKind}
		out = append(out, hyp)
	}
	if len(out) == 0 {
		return meta
	}
	ranking["hypotheses"] = append(stand, out...)
	blob, err := json.Marshal(doc)
	if err != nil {
		return meta // it was JSON a moment ago
	}
	settled := maps.Clone(meta)
	settled["hypotheses"] = string(blob)
	return settled
}
