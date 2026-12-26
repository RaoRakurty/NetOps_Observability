// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_case_impact.go — what a case's evidence says about impact: the synthetic
// axis (configured customer-path checks), the real-user axis (real traffic) and
// their summary. BuildReport and CaseImpactOf fill the same two accumulators
// from the same slice, so the report and incident priority never disagree
// (governance policy 3, P3-2).

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Impact states. The first three are the strongest first; the last three make
// no claim of impact.
const (
	ImpactConfirmed     = "confirmed"
	ImpactDetected      = "detected"
	ImpactDegraded      = "degraded" // synthetic axis only: the checks answered, slowly or with loss
	ImpactIndicator     = "indicator_detected"
	ImpactNoneDetected  = "none_detected"
	ImpactUnknown       = "unknown" // summary only: one axis covered, the other not
	ImpactNotObservable = "not_observable"
)

// ImpactStates are a case's impact axes and their summary.
type ImpactStates struct {
	Synthetic string // confirmed | degraded | none_detected | not_observable
	RealUser  string // confirmed | detected | indicator_detected | none_detected | not_observable
	Overall   string
}

// caseLanes accumulates what each evidence lane observed.
type caseLanes struct {
	total, anomalous map[string]int
	min, max         map[string]time.Time
	// obs: the full per-observation timestamp series per lane, feeding the
	// Phase C coverage engine's rich path (internal-gap + inter-arrival cadence).
	obs map[string][]time.Time
	// series: the same observations split per (entity, metric) — the only
	// honest base for a cadence (RCA v2 §3.6).
	series map[string]map[string][]time.Time
}

func newCaseLanes() *caseLanes {
	return &caseLanes{
		total: map[string]int{}, anomalous: map[string]int{},
		min: map[string]time.Time{}, max: map[string]time.Time{},
		obs: map[string][]time.Time{}, series: map[string]map[string][]time.Time{},
	}
}

// observe counts one signal of any role: anomaly, clear or context.
func (l *caseLanes) observe(sig map[string]any, lane string, ts time.Time, tsOK bool) {
	l.total[lane]++
	if !tsOK {
		return
	}
	if l.min[lane].IsZero() || ts.Before(l.min[lane]) {
		l.min[lane] = ts
	}
	if ts.After(l.max[lane]) {
		l.max[lane] = ts
	}
	l.obs[lane] = append(l.obs[lane], ts)
	if l.series[lane] == nil {
		l.series[lane] = map[string][]time.Time{}
	}
	k := rcaSeriesKey(sig)
	l.series[lane][k] = append(l.series[lane][k], ts)
}

// coverage assesses every lane over the incident window.
func (l *caseLanes) coverage(tenant string, hb rcaHypBlob, anomalous []map[string]any, firstObs, lastObs, now time.Time) []rcaEvidenceLane {
	ordered := map[string][][]time.Time{}
	for lane, bySeries := range l.series {
		keys := make([]string, 0, len(bySeries))
		for k := range bySeries {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ordered[lane] = append(ordered[lane], bySeries[k])
		}
	}
	return buildEvidenceCoverage(tenant, l.total, l.anomalous, l.obs, ordered, l.min, l.max, hb, anomalous, firstObs, lastObs, now)
}

// impactEvidence counts the anomalies that speak about impact.
type impactEvidence struct {
	syntheticFailed   int // customer-path check results that FAILED
	syntheticDegraded int // … that were degraded (latency, partial loss)
	realUser          int
	indicator         int
	// outage counts requests from real users that were answered with errors. A
	// slow answer, a client error (4xx) or one unhealthy target behind a load
	// balancer is impact evidence, but not an outage.
	outage int
	// servingLane: a load-balancer or application kind was seen. They ride
	// device_telemetry, so their presence, not the lane's name, says that real
	// traffic was observable.
	servingLane bool
	// userAnomaly and checkAnomaly: such an event is in the window, linked to this
	// case or not. The case must then not say that nothing was measured to be wrong:
	// a case beside recorded HTTP 5xx errors said "no impact" (2026-12-25).
	userAnomaly, checkAnomaly bool
}

// observe reads one signal of any role.
func (e *impactEvidence) observe(sig map[string]any, kind string) {
	// A clear and an informational reading are coverage, not an anomaly.
	bad := !strings.HasSuffix(kind, "_clear") && !strings.EqualFold(fmt.Sprintf("%v", sig["severity"]), "info")
	switch {
	case bad && (rcaIsRealUserImpactKind(kind, fmt.Sprintf("%v", sig["entity_type"])) || rcaIsRealUserIndicatorKind(kind)):
		e.userAnomaly = true
	case bad && rcaIsSyntheticImpactKind(kind, fmt.Sprintf("%v", sig["probe_scope"])):
		e.checkAnomaly = true
	}
	switch kind {
	case "lb_5xx", "lb_target_unhealthy", "app_error_rate_high", "app_latency_high", "lb_4xx_high":
		e.servingLane = true
	}
}

// anomaly counts one attached anomaly; true when it is real-user evidence.
func (e *impactEvidence) anomaly(sig map[string]any, kind string) bool {
	switch {
	case rcaIsRealUserImpactKind(kind, fmt.Sprintf("%v", sig["entity_type"])):
		e.realUser++
		if kind == "lb_5xx" || kind == "app_error_rate_high" {
			e.outage++
		}
		return true
	case rcaIsRealUserIndicatorKind(kind):
		e.indicator++
	case rcaIsSyntheticImpactKind(kind, fmt.Sprintf("%v", sig["probe_scope"])):
		switch rcaProbeOutcome(kind, fmt.Sprintf("%v", sig["metric_name"]), asFloat(sig["value"])) {
		case rcaProbeFailed:
			e.syntheticFailed++
		case rcaProbeDegraded:
			e.syntheticDegraded++
		}
	}
	return false
}

// states words the axes (§5). A failed configured check IS the
// synthetic-transaction impact — a fact, not a hypothesis. Real-user impact
// needs real-traffic evidence, and a flow-volume delta is an INDICATOR, never
// confirmation (P1.5). "No anomaly detected" is a claim about the whole window:
// valid ONLY when the lane's CoverageAssessment is impact-eligible (P1.6).
func (e impactEvidence) states(l *caseLanes, coverage []rcaEvidenceLane, faultConfirmed, pairRefutes bool) ImpactStates {
	s := ImpactStates{Synthetic: ImpactNotObservable, RealUser: ImpactNotObservable}
	switch {
	case e.syntheticFailed > 0:
		s.Synthetic = ImpactConfirmed
	case e.syntheticDegraded > 0:
		// Measured, but the checks answered: latency or partial loss is a
		// degradation, never "the configured checks failed" (RCA v3 R5).
		s.Synthetic = ImpactDegraded
	case l.total["active_probe"] > 0 && l.anomalous["active_probe"] == 0 && !e.checkAnomaly &&
		coverageImpactEligible(coverage, "active_probe"):
		s.Synthetic = ImpactNoneDetected
	}
	realUserLanes := l.total["passive_flow"] > 0 || e.realUser > 0 || e.servingLane
	switch {
	case e.realUser > 0 && faultConfirmed && !pairRefutes:
		// Real-user evidence is upgraded to confirmed only when the fault itself
		// was confirmed by two MEASUREMENT sources (D3): a security rule or a
		// controller's statement in the pair never turns an indicator into
		// confirmed impact.
		s.RealUser = ImpactConfirmed
	case e.realUser > 0:
		s.RealUser = ImpactDetected
	case e.indicator > 0 || l.anomalous["passive_flow"] > 0:
		// P1.5: ANY anomalous real-traffic observation is an INDICATOR — the
		// classification is lane-based, never kind-name-based, so provider flow
		// kinds (cloud_flow_log, …) can never fall through to a no-impact claim.
		// One uncorroborated traffic class from one observer NEVER grounds
		// "none detected": the lane that raised the case cannot also clear it.
		s.RealUser = ImpactIndicator
	case realUserLanes && !e.userAnomaly && coverageImpactEligible(coverage, "passive_flow"):
		// A definitive real-user "none detected" needs impact-eligible flow coverage
		// (complete). A partial lane (P-027379: 78.8% + 2m13s trailing gap) is NOT
		// eligible → stays not_observable, killing the false "none detected".
		s.RealUser = ImpactNoneDetected
	}
	// The summary never claims more than the strongest axis: "missing evidence
	// is not evidence of no impact". A "none detected" claim needs BOTH axes to
	// have observed the window without an anomaly; one covering class alone can
	// report its own axis, never the claim.
	switch {
	case s.RealUser == ImpactConfirmed:
		s.Overall = ImpactConfirmed
	case s.Synthetic == ImpactConfirmed || s.Synthetic == ImpactDegraded || s.RealUser == ImpactDetected:
		s.Overall = ImpactDetected
	case s.RealUser == ImpactIndicator:
		s.Overall = ImpactIndicator
	case s.Synthetic == ImpactNoneDetected && s.RealUser == ImpactNoneDetected:
		s.Overall = ImpactNoneDetected
	case s.Synthetic == ImpactNoneDetected || s.RealUser == ImpactNoneDetected:
		s.Overall = ImpactUnknown // partial coverage — cannot ground a no-impact claim
	default:
		s.Overall = ImpactNotObservable
	}
	return s
}

// CaseImpactOf returns the impact states BuildReport would print for the same
// case. signals must already carry the timeline merge (MergeTimelineEvidence).
func CaseImpactOf(meta map[string]any, signals []map[string]any, now time.Time) ImpactStates {
	hbAll := decodeHypotheses(meta)
	hb, _ := splitContextStories(hbAll)
	verdict := headlineVerdict(fmt.Sprintf("%v", meta["verdict_tier"]), hbAll, hb)
	var (
		rs    recoverySplit
		lanes = newCaseLanes()
		ev    impactEvidence
	)
	for _, sig := range signals {
		kind := fmt.Sprintf("%v", sig["kind"])
		lane := fmt.Sprintf("%v", sig["modality_class"])
		ts, tsOK := parseChTS(fmt.Sprintf("%v", sig["ts"]))
		lanes.observe(sig, lane, ts, tsOK)
		ev.observe(sig, kind)
		if rs.add(sig) {
			continue
		}
		if attached, _ := sig["attached"].(bool); !attached {
			continue
		}
		lanes.anomalous[lane]++
		ev.anomaly(sig, kind)
	}
	cov := lanes.coverage(fmt.Sprintf("%v", meta["tenant_id"]), hb, rs.anomalous, rs.firstObs, rs.lastObs, now)
	return ev.states(lanes, cov, verdict == "confirmed", buildConfirmingPair(hb, signals).Refutes())
}
