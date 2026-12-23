// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_case_severity.go — the ONE incident-severity rule (P1.11; owner decision
// 2026-12-23). BuildReport and TicketFacts both read it, so a ticket never
// carries a severity the report would not print.
//
// Severity is never the bare maximum of the signals' own severities: one
// uncorroborated evidence stream is capped. Errors measured in real traffic lift
// the cap whatever is known about the cause, because a customer outage is
// serious before anyone can explain it.

import (
	"fmt"
	"strings"
)

var caseSevRank = map[string]int{"info": 1, "warn": 2, "high": 3, "crit": 4}

// severityEvidence accumulates what a case's attached anomalies say about
// severity.
type severityEvidence struct {
	peak      string // "unknown" until an anomaly carries a known severity
	peakKind  string
	counts    map[string]int
	lanes     map[string]bool
	observers map[string]bool
}

func newSeverityEvidence() *severityEvidence {
	return &severityEvidence{peak: "unknown", counts: map[string]int{}, lanes: map[string]bool{}, observers: map[string]bool{}}
}

// anomaly adds one attached anomaly. A security rule is evidence about the
// device, never a second witness of the fault (owner D3, 2026-11-11), so it adds
// neither a lane nor an observer.
func (e *severityEvidence) anomaly(sig map[string]any, kind, lane string) {
	if lane != "security" {
		e.lanes[lane] = true
		if o := fmt.Sprintf("%v", sig["observer_id"]); o != "" && o != "<nil>" {
			e.observers[o] = true
		}
	}
	sev := strings.ToLower(fmt.Sprintf("%v", sig["severity"]))
	e.counts[sev]++
	if caseSevRank[sev] > caseSevRank[e.peak] {
		e.peak, e.peakKind = sev, kind
	}
}

// incident returns the incident severity and the reason codes for it. outage
// says that errors were measured in real traffic.
func (e *severityEvidence) incident(analysis string, outage bool) (string, []string) {
	codes := []string{"peak_signal_severity_" + e.peak}
	oneLane, oneObserver := len(e.lanes) <= 1, len(e.observers) <= 1
	switch {
	case analysis == "confirmed" || (!oneLane && !oneObserver):
		return e.peak, append(codes, "corroborated_evidence")
	case outage:
		return e.peak, append(codes, "real_traffic_errors_measured")
	case caseSevRank[e.peak] >= caseSevRank["crit"]:
		// one uncorroborated signal stream cannot declare a production CRIT
		codes = append(codes, "capped_single_stream_uncorroborated")
		if oneLane {
			codes = append(codes, "single_evidence_class")
		}
		if oneObserver {
			codes = append(codes, "single_observer")
		}
		if oneLane && oneObserver && analysis != "probable" {
			return "warn", append(codes, "capped_pending_validation")
		}
		return "high", codes
	case oneLane && oneObserver && analysis != "probable" && caseSevRank[e.peak] >= caseSevRank["high"]:
		return "warn", append(codes, "single_evidence_class", "single_observer", "capped_pending_validation")
	}
	return e.peak, codes
}

// caseAnalysis is how mature the case's analysis is: observed | suspected |
// probable | confirmed | inconclusive.
func caseAnalysis(hb rcaHypBlob, verdict string) string {
	analysis, label, contradicted := "observed", "", false
	if len(hb.Ranking.Hypotheses) > 0 {
		h0 := hb.Ranking.Hypotheses[0]
		label, contradicted = strings.ToLower(h0.ConfidenceLabel), h0.Contradicted
	}
	switch {
	case verdict == "confirmed":
		return "confirmed"
	case label == "likely":
		analysis = "probable"
	case verdict == "suspected":
		analysis = "suspected"
	}
	if !contradicted {
		return analysis
	}
	// The leading cause is ruled out and nothing is confirmed: inconclusive,
	// unless another explanation still stands.
	for _, h := range hb.Ranking.Hypotheses {
		if !h.Contradicted && (h.Confidence > 0 || len(h.Satisfied) > 0) {
			return analysis
		}
	}
	return "inconclusive"
}

// caseSeverityOf returns the incident severity BuildReport prints for the same
// case, or "" when nothing anomalous is attached. A validation scenario keeps its
// simulated severity: the ticket policy has its own gate for those.
func caseSeverityOf(meta map[string]any, signals []map[string]any, verdict string) string {
	hb, _ := splitContextStories(decodeHypotheses(meta))
	var (
		rs  recoverySplit
		imp impactEvidence
		sev = newSeverityEvidence()
	)
	for _, sig := range signals {
		if rs.add(sig) {
			continue
		}
		if attached, _ := sig["attached"].(bool); !attached {
			continue
		}
		kind := fmt.Sprintf("%v", sig["kind"])
		sev.anomaly(sig, kind, fmt.Sprintf("%v", sig["modality_class"]))
		imp.anomaly(sig, kind)
	}
	if len(rs.anomalous) == 0 {
		return ""
	}
	s, _ := sev.incident(caseAnalysis(hb, verdict), imp.outage > 0)
	return s
}
