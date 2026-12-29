// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// confirmation_link.go: a stored case is confirmed only when its two confirming
// observations are related (owner decision 2026-12-24). The engine enforces this
// since 3.14.0 (engine._confirm_by_related_pair). A case it closed earlier keeps its
// old tier, so the same rule is applied when the case is read: before the report, the
// ticket, the impact and the ticket policy decide anything from the tier.

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
)

// unrelatedPair is the reason prefix the engine writes (engine.UNRELATED_PAIR).
const unrelatedPair = "confirming observations not related"

// SettleConfirmation returns the case row to decide from: `meta` itself, or a copy
// lowered to suspected when nothing observed joins the two sources that confirmed it.
// It never raises a tier, and it leaves the row alone when it cannot tell: no recorded
// pair, or a source whose events are not in the slice.
func SettleConfirmation(meta map[string]any, signals, edges []map[string]any) map[string]any {
	meta = settleRestart(meta, signals)
	if !strings.EqualFold(asString(meta["verdict_tier"]), "confirmed") {
		return meta
	}
	hyps := decodeHypotheses(meta).Ranking.Hypotheses
	if len(hyps) == 0 {
		return meta
	}
	pair := distinctNonEmpty(hyps[0].Verdict.IndependentPair)
	if len(pair) < 2 || pairRelated(meta, pair[0], pair[1], signals, edges) {
		return meta
	}
	reason := fmt.Sprintf("%s: %s and %s are independent, but no observed device, path or dependency relationship joins their observations",
		unrelatedPair, pair[0], pair[1])
	missing, err := json.Marshal(appendUnique(decodeEvidenceMissing(meta), reason))
	if err != nil {
		return meta // strings always marshal
	}
	hypotheses, ok := withoutPair(asString(meta["hypotheses"]), pair[0], pair[1], reason)
	if !ok {
		return meta // it decoded above, so this row cannot reach here
	}
	out := maps.Clone(meta)
	out["verdict_tier"] = "suspected"
	out["hypotheses"] = hypotheses
	out["evidence_missing"] = string(missing)
	return out
}

// withoutPair lowers every hypothesis that names the pair, so no reader of the ranking
// finds a confirming pair the case no longer has.
func withoutPair(blob, a, b, reason string) (string, bool) {
	var doc map[string]any
	if json.Unmarshal([]byte(blob), &doc) != nil {
		return "", false
	}
	ranking, _ := doc["ranking"].(map[string]any)
	hyps, _ := ranking["hypotheses"].([]any)
	for _, h := range hyps {
		hyp, _ := h.(map[string]any)
		v, _ := hyp["verdict"].(map[string]any)
		p, _ := v["independent_pair"].([]any)
		if len(p) == 2 && ((asString(p[0]) == a && asString(p[1]) == b) || (asString(p[0]) == b && asString(p[1]) == a)) {
			v["verdict_tier"] = "suspected"
			v["independent_pair"] = nil
			v["reasons"] = []string{reason}
		}
	}
	out, err := json.Marshal(doc)
	return string(out), err == nil
}

// pairRelated reports whether an event of source a and one of source b are on one
// object or device, or joined by relationships the engine recorded as observed. True
// when either source has no event here: that is unknown, not unrelated.
func pairRelated(meta map[string]any, a, b string, signals, edges []map[string]any) bool {
	of := map[string]map[string]bool{a: {}, b: {}}
	for _, s := range signals {
		nodes, ok := of[asString(s["observer_id"])]
		if !ok || strings.HasSuffix(asString(s["kind"]), "_clear") {
			continue
		}
		typ, id := asString(s["entity_type"]), asString(s["entity_id"])
		nodes[typ+":"+id+":"+asString(s["kind"])] = true
		nodes["object:"+id] = true
		if typ == "device" || typ == "interface" {
			dev, _, _ := strings.Cut(id, ":")
			nodes["object:"+dev] = true
		}
	}
	if len(of[a]) == 0 || len(of[b]) == 0 {
		return true
	}
	strong := topoCtxAuthoritativeRefs(meta)
	reached := maps.Clone(of[a])
	for grew := true; grew; {
		grew = false
		for _, e := range edges {
			kind, ref := asString(e["grounding_kind"]), asString(e["grounding_ref"])
			// A row older than the relation record does not say whether "shared:" was
			// one resource or a label. It is left as the engine decided it.
			known := len(strong) > 0 || !strings.HasPrefix(ref, "shared:")
			if known && !topoCtxAuthoritative(kind, ref, strong) && kind != "seam" {
				continue
			}
			f, t := asString(e["from_node"]), asString(e["to_node"])
			if reached[f] != reached[t] {
				reached[f], reached[t], grew = true, true, true
			}
		}
	}
	for n := range of[b] {
		if reached[n] {
			return true
		}
	}
	return false
}
