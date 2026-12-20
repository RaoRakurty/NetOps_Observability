// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import "testing"

func pvEdge(v PathView, id string) *PathEdge {
	for i := range v.Path.Edges {
		if v.Path.Edges[i].ID == id {
			return &v.Path.Edges[i]
		}
	}
	return nil
}

func pvNode(v PathView, id string) *PathNode {
	for i := range v.Path.Nodes {
		if v.Path.Nodes[i].ID == id {
			return &v.Path.Nodes[i]
		}
	}
	return nil
}

// TestRcaPathViewWholePathMeasuredBadIsDegraded (RCA v3 R6): with no grounded
// locus the only edge is the whole probed path, which the check measured bad —
// it was drawn "healthy" (and the path annotation, keyed src->dst, never reached
// the src~dst edge).
func TestRcaPathViewWholePathMeasuredBadIsDegraded(t *testing.T) {
	meta := map[string]any{"verdict_tier": "undetermined", "top_confidence": 0.2, "trigger_signal": "p1", "evidence_missing": "[]"}
	sigs := []map[string]any{
		pvSig(map[string]any{"signal_id": "p1", "entity_type": "path", "entity_id": "vantage-x->cloud-y", "kind": "probe_loss", "modality_class": "active_probe", "observer_id": "o1", "probe_authority": "high", "probe_scope": "customer_path", "is_trigger": true}),
	}
	v := BuildPathView("obj", meta, sigs, nil)
	e := pvEdge(v, "vantage-x~cloud-y")
	if e == nil || e.State != "degraded" {
		t.Fatalf("the measured-bad whole path must be degraded, got %+v", e)
	}
	if n := pvNode(v, "vantage-x"); n == nil || n.Role != "vantage" {
		t.Fatalf("the vantage is neutral, never a green observed hop: %+v", n)
	}
}

// TestRcaPathViewStretchAfterTheLocusIsUntested: with a grounded locus, the
// locus→destination stretch was never tested on its own — unknown, not healthy.
func TestRcaPathViewStretchAfterTheLocusIsUntested(t *testing.T) {
	meta, sigs, edges := goldenInputs()
	for _, s := range sigs {
		if s["entity_type"] == "path" {
			s["entity_id"] = "vantage->cloud-z"
		}
	}
	v := BuildPathView("obj", meta, sigs, edges)
	if pvNode(v, "e2e-edge1") == nil {
		t.Fatalf("fixture must ground a locus: %+v", v.Path)
	}
	if e := pvEdge(v, "e2e-edge1~cloud-z"); e == nil || e.State != "unknown" {
		t.Fatalf("the untested stretch must be unknown, got %+v (edges %+v)", e, v.Path.Edges)
	}
}

// TestRcaPathViewNeverHealthyWithoutAMeasurement sweeps the fixture shapes: no
// edge state is "healthy" and no node claims an "observed" healthy role.
func TestRcaPathViewNeverHealthyWithoutAMeasurement(t *testing.T) {
	gm, gs, ge := goldenInputs()
	internalMeta := map[string]any{"verdict_tier": "suspected", "top_confidence": 0.5, "trigger_signal": "d1", "evidence_missing": "[]"}
	shapes := []struct {
		meta  map[string]any
		sigs  []map[string]any
		edges []map[string]any
	}{
		{gm, gs, ge},
		{map[string]any{"verdict_tier": "confirmed", "top_confidence": 0.9, "trigger_signal": "p1", "evidence_missing": "[]"},
			[]map[string]any{pvSig(map[string]any{"signal_id": "p1", "entity_type": "path", "entity_id": "a->b", "kind": "probe_loss", "modality_class": "active_probe", "is_trigger": true})}, nil},
		{internalMeta, []map[string]any{pvSig(map[string]any{"signal_id": "d1", "entity_type": "path", "entity_id": "a->b", "kind": "probe_loss", "modality_class": "active_probe", "probe_scope": "internal", "is_trigger": true})}, nil},
	}
	for i, s := range shapes {
		v := BuildPathView("obj", s.meta, s.sigs, s.edges)
		for _, e := range v.Path.Edges {
			if e.State == "healthy" {
				t.Fatalf("shape %d: edge %s claims healthy with no measurement", i, e.ID)
			}
		}
		for _, n := range v.Path.Nodes {
			if n.Role == "observed" {
				t.Fatalf("shape %d: node %s claims an observed healthy role", i, n.ID)
			}
		}
	}
}
