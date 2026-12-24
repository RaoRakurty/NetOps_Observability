// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"os"
	"testing"
)

// The report hides a first step that names a protocol the case has no evidence
// for. The rule reads single words, so a step can hide itself: until 2026-12-24
// all three steps of the OSPF signature said "neighbor" or "adjacency", which the
// rule reads as BGP, and an OSPF case showed none of them.
//
// signature_steps.json is written from the engine's catalogue
// (src/correlation/signature_wording.py), which has a test that keeps it current.
func TestEverySignatureStepCanBeShown(t *testing.T) {
	raw, err := os.ReadFile("../../../contracts/signature_steps.json")
	if err != nil {
		t.Fatal(err)
	}
	type kind struct{ Kind, Lane string }
	var sigs map[string]struct {
		Required, Optional [][]kind
		Steps              []string
	}
	if err := json.Unmarshal(raw, &sigs); err != nil {
		t.Fatal(err)
	}
	if len(sigs) < 100 {
		t.Fatalf("only %d signatures in the contract", len(sigs))
	}
	visible := func(step string, evidence []kind) bool {
		kinds, lanes := map[string]int{}, map[string]int{}
		for _, e := range evidence {
			kinds[e.Kind]++
			lanes[e.Lane]++
		}
		for _, f := range rcaStepFamilies(step) {
			if !rcaFamilyEvidencePresent(f, kinds, lanes) {
				return false
			}
		}
		return true
	}
	for id, s := range sigs {
		var all []kind
		for _, c := range append(append([][]kind{}, s.Required...), s.Optional...) {
			all = append(all, c...)
		}
		for i, step := range s.Steps {
			if !visible(step, all) {
				t.Errorf("%s: step %d can never be shown, it names a protocol this signature has no evidence for: %q", id, i+1, step)
			}
		}
		// With the least evidence that satisfies the signature, whichever kinds
		// it is, the engineer still gets an instruction.
		combos := [][]kind{nil}
		for _, clause := range s.Required {
			var next [][]kind
			for _, c := range combos {
				for _, k := range clause {
					next = append(next, append(append([]kind{}, c...), k))
				}
			}
			combos = next
		}
		for _, c := range combos {
			shown := 0
			for _, step := range s.Steps {
				if visible(step, c) {
					shown++
				}
			}
			if shown == 0 {
				t.Errorf("%s: a case with only %v shows none of its steps", id, c)
			}
		}
	}
}
