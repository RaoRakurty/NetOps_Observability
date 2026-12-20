// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// RCA v3 E6: which signals back, contradict or rule out each hypothesis. The
// engine writes them to corr_evidence as subject_kind=hypothesis rows (behind
// CORR_HYPOTHESIS_EVIDENCE); the report resolves each id against the case's
// own scoped signals. No rows (an older version, the switch off) → no field:
// the report never claims "no supporting evidence" from an absent stream.

// rcaEvidenceRef is one signal a hypothesis rests on (or is refuted by).
type rcaEvidenceRef struct {
	SignalID string `json:"signal_id"`
	Kind     string `json:"kind"`
	Entity   string `json:"entity,omitempty"`
	TS       string `json:"ts,omitempty"`
	Clause   string `json:"clause"`
	// Weight: required · optional · context — not a witness · discriminator · verification.
	Weight string `json:"weight,omitempty"`
	// Of: how many signals matched this clause in all (the engine shows ≤ 8).
	Of int `json:"of,omitempty"`
}

// rcaHypothesisEvidence groups a hypothesis's evidence by role.
type rcaHypothesisEvidence struct {
	Supporting    []rcaEvidenceRef `json:"supporting,omitempty"`
	Contradicting []rcaEvidenceRef `json:"contradicting,omitempty"`
	// RulesOut: evidence that ruled out a competitor in favour of this one.
	RulesOut []rcaEvidenceRef `json:"rules_out,omitempty"`
	// OutsideWindow: ids the engine cited that are not among the case's signals
	// as read (aged out of the archive slice) — counted, never invented.
	OutsideWindow int `json:"outside_window,omitempty"`
}

// isHypothesisEvidence reports a corr_evidence row about a hypothesis.
func isHypothesisEvidence(e map[string]any) bool {
	return fmt.Sprintf("%v", e["subject_kind"]) == "hypothesis"
}

// parseHypEvidenceNote reads the engine's note:
// "clause=<tag> <weight> n=<N> shown=<k>[ — <detail>]".
func parseHypEvidenceNote(note string) (clause, weight string, of int) {
	rest, ok := strings.CutPrefix(note, "clause=")
	if !ok {
		return "", "", 0
	}
	i := strings.Index(rest, " n=")
	if i < 0 {
		return "", "", 0
	}
	head := rest[:i]
	clause, weight, _ = strings.Cut(head, " ")
	tail := rest[i+len(" n="):]
	if j := strings.IndexByte(tail, ' '); j >= 0 {
		tail = tail[:j]
	}
	n, err := strconv.Atoi(tail)
	if err != nil || n < 0 {
		// An unreadable count is unknown, never a number: `of` stays 0 (omitted).
		return clause, weight, 0
	}
	return clause, weight, n
}

// hypothesisEvidenceBySubject resolves the hypothesis rows against the case's
// signals. A row stamped with another tenant than the case owner is dropped
// (defence in depth behind the row policy and the read's owner clause).
func hypothesisEvidenceBySubject(evRows, signals []map[string]any, owner string) map[string]*rcaHypothesisEvidence {
	sigs := make(map[string]map[string]any, len(signals))
	for _, s := range signals {
		sigs[fmt.Sprintf("%v", s["signal_id"])] = s
	}
	out := map[string]*rcaHypothesisEvidence{}
	seen := map[string]bool{}
	for _, e := range evRows {
		if !isHypothesisEvidence(e) {
			continue
		}
		if t, ok := e["tenant_id"]; ok && fmt.Sprintf("%v", t) != owner {
			continue
		}
		subj := fmt.Sprintf("%v", e["subject_id"])
		role := fmt.Sprintf("%v", e["role"])
		sid := fmt.Sprintf("%v", e["signal_id"])
		if subj == "" || sid == "" {
			continue
		}
		key := subj + "|" + role + "|" + sid
		if seen[key] {
			continue
		}
		seen[key] = true
		he := out[subj]
		if he == nil {
			he = &rcaHypothesisEvidence{}
			out[subj] = he
		}
		s, ok := sigs[sid]
		if !ok {
			he.OutsideWindow++
			continue
		}
		clause, weight, of := parseHypEvidenceNote(fmt.Sprintf("%v", e["note"]))
		ref := rcaEvidenceRef{
			SignalID: sid, Kind: fmt.Sprintf("%v", s["kind"]), Entity: fmt.Sprintf("%v", s["entity_id"]),
			TS: fmt.Sprintf("%v", s["ts"]), Clause: clause, Weight: weight, Of: of,
		}
		switch role {
		case "supports":
			he.Supporting = append(he.Supporting, ref)
		case "contradicts":
			he.Contradicting = append(he.Contradicting, ref)
		case "discriminates":
			he.RulesOut = append(he.RulesOut, ref)
		}
	}
	for _, he := range out {
		for _, refs := range [][]rcaEvidenceRef{he.Supporting, he.Contradicting, he.RulesOut} {
			sort.Slice(refs, func(i, j int) bool {
				if refs[i].TS != refs[j].TS {
					return refs[i].TS < refs[j].TS
				}
				return refs[i].SignalID < refs[j].SignalID
			})
		}
	}
	return out
}

// attachHypothesisEvidence sets each hypothesis's Evidence from the rows.
func attachHypothesisEvidence(hyps []rcaHypothesis, evRows, signals []map[string]any, owner string) {
	if len(evRows) == 0 || len(hyps) == 0 {
		return
	}
	by := hypothesisEvidenceBySubject(evRows, signals, owner)
	for i := range hyps {
		if he, ok := by[hyps[i].ID]; ok {
			hyps[i].Evidence = he
		}
	}
}
