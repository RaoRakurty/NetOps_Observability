// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"math"
	"sort"
	"time"
)

// rollup.go — reliability aggregation for RCA Time Intelligence: percentile phase
// stats (p50/p90/p95, NOT just averages — averages hide the long tail), MTBF over
// repairable objects, MTTF over non-repairable assets, and chronic-offender ranking.
// Pure stdlib; the backend feeds it per-incident summaries it derives from corr
// objects.

// IncidentSummary is one incident's reliability-relevant facts.
type IncidentSummary struct {
	CorrelationID string
	Durations     map[MetricName]int64 // COMPLETE phase durations only (ms)
	// InferredRecoveryExcluded: the incident's recovery time was dropped because
	// its end was inferred (the case only went quiet) — see RollupDurations.
	InferredRecoveryExcluded bool
	// RecoveryReason: why the service restoration was, or was not, measured
	// (coverage.go); ComponentMeasured: a component recovery time exists.
	RecoveryReason    RecoveryReason
	ComponentMeasured bool
	// RecoveryFamily: the family of the ttr_recovery duration (operator |
	// external); RecoveryUnverified: a recovery time was dropped because its
	// provenance is not a measurement (no actor, unverifiable import).
	RecoveryFamily     string
	RecoveryUnverified bool
	TimeLossDriver     TimeLossDriver
	Group              map[string]string // grouping keys: root_entity, seam_id, device, interface, app_path, provider, signature
	Severity           string
	OccurredAt         time.Time   // incident onset (window_start) — MTBF/MTTF spacing anchor
	RecoveredAt        time.Time   // zero if not recovered
	ClosedAt           time.Time   // zero if not closed
	State              string      // open | closed | merged
	IsChild            bool        // suppressed/merged duplicate → excluded from MTBF (spec test 9)
	Maintenance        bool        // planned maintenance → separated from unplanned (spec test 10)
	NonRepairable      bool        // asset is non-repairable → MTTF, not MTBF (spec test 11)
	OwnerDomain        OwnerDomain // ISP/LAN/SD-WAN/Cloud/App/Internal Platform/Unknown
	Internal           bool        // platform self-monitoring (excluded from customer-impacting default)
}

// MetricStat is the percentile summary for one phase across many incidents.
type MetricStat struct {
	Count  int   `json:"incident_count"`
	P50ms  int64 `json:"p50_ms"`
	P90ms  int64 `json:"p90_ms"`
	P95ms  int64 `json:"p95_ms"`
	MeanMs int64 `json:"mean_ms"` // secondary — shown only as a supporting figure
}

// ReliabilityRollup is one window's aggregate reliability picture for a scope.
type ReliabilityRollup struct {
	IncidentCount      int                       `json:"incident_count"`
	Metrics            map[MetricName]MetricStat `json:"metrics"`
	TopTimeLossPhase   TimeLossDriver            `json:"top_time_loss_phase"`
	RepeatIncidentRate float64                   `json:"repeat_incident_rate"` // fraction of incidents on a group that recurs (>1×)
	MTBFms             int64                     `json:"mtbf_ms"`              // overall mean time between repairable incidents (0 = N/A)
	// InferredRecoveryExcluded counts incidents whose recovery time is not in
	// the recovery stats because the case only went quiet (RCA v3 R2c).
	InferredRecoveryExcluded int `json:"inferred_recovery_excluded"`
	// RecoveryCoverage: how many cases the service restoration figure was
	// measured on, and why the rest were not (governance policy 5).
	RecoveryCoverage RecoveryCoverage `json:"recovery_coverage"`
	// RecoveryByFamily keeps the three MTTRs apart (governance policy 5):
	// telemetry = ttr_service; operator and external = ttr_recovery by the
	// class of its end. Metrics["ttr_recovery"] is the operator family only.
	RecoveryByFamily map[string]MetricStat `json:"recovery_by_family"`
	// RecoveryUnverifiedExcluded counts recovery times left out because their
	// provenance is not a measurement.
	RecoveryUnverifiedExcluded int `json:"recovery_unverified_excluded"`
}

// nearestRankPercentile returns the value at percentile p (0..100) using the
// nearest-rank method on an ascending-sorted slice.
func nearestRankPercentile(sorted []int64, p float64) int64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	rank := int(math.Ceil(p / 100 * float64(n)))
	if rank < 1 {
		rank = 1
	}
	if rank > n {
		rank = n
	}
	return sorted[rank-1]
}

// statOf computes p50/p90/p95 + mean for a set of durations.
func statOf(xs []int64) MetricStat {
	if len(xs) == 0 {
		return MetricStat{}
	}
	sorted := append([]int64(nil), xs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	var sum int64
	for _, x := range sorted {
		sum += x
	}
	return MetricStat{
		Count:  len(sorted),
		P50ms:  nearestRankPercentile(sorted, 50),
		P90ms:  nearestRankPercentile(sorted, 90),
		P95ms:  nearestRankPercentile(sorted, 95),
		MeanMs: sum / int64(len(sorted)),
	}
}

// Rollup aggregates per-incident summaries into one reliability rollup: percentile
// stats per phase, the most common time-loss phase, the repeat-incident rate, and
// the overall MTBF over repairable, unplanned, non-child incidents.
func Rollup(incidents []IncidentSummary) ReliabilityRollup {
	r := ReliabilityRollup{Metrics: map[MetricName]MetricStat{}, IncidentCount: len(incidents)}

	// Percentile stats per metric (only incidents that completed that phase).
	perMetric := map[MetricName][]int64{}
	perFamily := map[string][]int64{}
	driverVotes := map[TimeLossDriver]int{}
	for _, in := range incidents {
		for name, dur := range in.Durations {
			switch {
			case name == MetricTTRService:
				perFamily[FamilyTelemetry] = append(perFamily[FamilyTelemetry], dur)
			case name == MetricTTRRecovery && in.RecoveryFamily == FamilyExternal:
				perFamily[FamilyExternal] = append(perFamily[FamilyExternal], dur)
				continue // never mixed into the operator figure
			case name == MetricTTRRecovery:
				perFamily[FamilyOperator] = append(perFamily[FamilyOperator], dur)
			}
			perMetric[name] = append(perMetric[name], dur)
		}
		if in.RecoveryUnverified {
			r.RecoveryUnverifiedExcluded++
		}
		if in.InferredRecoveryExcluded {
			r.InferredRecoveryExcluded++
		}
		if in.TimeLossDriver != "" && in.TimeLossDriver != DriverUnknown {
			driverVotes[in.TimeLossDriver]++
		}
	}
	for _, name := range AllMetrics {
		if xs := perMetric[name]; len(xs) > 0 {
			r.Metrics[name] = statOf(xs)
		}
	}
	r.RecoveryByFamily = map[string]MetricStat{}
	for fam, xs := range perFamily {
		r.RecoveryByFamily[fam] = statOf(xs)
	}

	// Top time-loss phase (most common driver across the window).
	best, bestN := DriverUnknown, 0
	for d, n := range driverVotes {
		if n > bestN {
			best, bestN = d, n
		}
	}
	r.TopTimeLossPhase = best

	// Repeat-incident rate + overall MTBF over the primary grouping (root_entity →
	// seam_id → device fallback). Children/maintenance excluded.
	r.RepeatIncidentRate, r.MTBFms = repeatAndMTBF(incidents)
	r.RecoveryCoverage = CoverageOf(incidents)
	return r
}

// groupKeyOf picks the most specific stable identity for an incident (root_entity →
// seam_id → device → interface → app_path → provider → signature). "" if none.
func groupKeyOf(in IncidentSummary) string {
	for _, k := range []string{"root_entity", "seam_id", "device", "interface", "app_path", "provider", "signature"} {
		if v := in.Group[k]; v != "" {
			return k + ":" + v
		}
	}
	return ""
}

// repeatable filters to the incidents that count toward MTBF/repeat stats: not a
// child/suppressed duplicate (spec 9), not planned maintenance (spec 10), and has a
// usable grouping key. Returns key→sorted-occurrence-times.
func repeatableByGroup(incidents []IncidentSummary) map[string][]time.Time {
	byGroup := map[string][]time.Time{}
	for _, in := range incidents {
		if in.IsChild || in.Maintenance {
			continue
		}
		key := groupKeyOf(in)
		if key == "" || in.OccurredAt.IsZero() {
			continue
		}
		byGroup[key] = append(byGroup[key], in.OccurredAt)
	}
	for k := range byGroup {
		ts := byGroup[k]
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		byGroup[k] = ts
	}
	return byGroup
}

// repeatAndMTBF computes the repeat-incident rate (fraction of qualifying incidents
// whose group recurs) and the overall MTBF (mean gap between consecutive incidents
// on the same group, averaged across groups with ≥2 incidents).
func repeatAndMTBF(incidents []IncidentSummary) (float64, int64) {
	byGroup := repeatableByGroup(incidents)
	if len(byGroup) == 0 {
		return 0, 0
	}
	var total, repeated int
	var gapSum, gapCount int64
	for _, ts := range byGroup {
		total += len(ts)
		if len(ts) > 1 {
			repeated += len(ts)
			for i := 1; i < len(ts); i++ {
				gapSum += ts[i].Sub(ts[i-1]).Milliseconds()
				gapCount++
			}
		}
	}
	rate := 0.0
	if total > 0 {
		rate = float64(repeated) / float64(total)
	}
	var mtbf int64
	if gapCount > 0 {
		mtbf = gapSum / gapCount
	}
	return rate, mtbf
}

// ChronicOffender ranks a recurring object by incident count.
type ChronicOffender struct {
	GroupKey      string      `json:"group_key"`
	IncidentCount int         `json:"incident_count"`
	MTBFms        int64       `json:"mtbf_ms"`
	LastSeen      time.Time   `json:"last_seen"`
	OwnerDomain   OwnerDomain `json:"owner_domain"` // dominant owner → drives the recommended action
}

// ChronicOffenders ranks recurring objects (≥2 unplanned, non-child incidents) by
// incident count, returning the top N. The answer to "which circuit keeps failing".
func ChronicOffenders(incidents []IncidentSummary, topN int) []ChronicOffender {
	// occurrence times + dominant owner domain per group (children/maintenance excluded).
	times := map[string][]time.Time{}
	domVotes := map[string]map[OwnerDomain]int{}
	for _, in := range incidents {
		if in.IsChild || in.Maintenance {
			continue
		}
		key := groupKeyOf(in)
		if key == "" || in.OccurredAt.IsZero() {
			continue
		}
		times[key] = append(times[key], in.OccurredAt)
		if domVotes[key] == nil {
			domVotes[key] = map[OwnerDomain]int{}
		}
		d := in.OwnerDomain
		if d == "" {
			d = DomainUnknown
		}
		domVotes[key][d]++
	}
	out := make([]ChronicOffender, 0, len(times))
	for key, ts := range times {
		if len(ts) < 2 {
			continue // a single incident is not a chronic offender
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		var gapSum int64
		for i := 1; i < len(ts); i++ {
			gapSum += ts[i].Sub(ts[i-1]).Milliseconds()
		}
		dom, domN := DomainUnknown, 0
		for d, n := range domVotes[key] {
			if n > domN {
				dom, domN = d, n
			}
		}
		out = append(out, ChronicOffender{
			GroupKey:      key,
			IncidentCount: len(ts),
			MTBFms:        gapSum / int64(len(ts)-1),
			LastSeen:      ts[len(ts)-1],
			OwnerDomain:   dom,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IncidentCount != out[j].IncidentCount {
			return out[i].IncidentCount > out[j].IncidentCount
		}
		return out[i].MTBFms < out[j].MTBFms // tie-break: more frequent (smaller MTBF) first
	})
	if topN > 0 && len(out) > topN {
		out = out[:topN]
	}
	return out
}

// MTTF computes mean-time-to-FAILURE for NON-REPAIRABLE assets only (optics, modules,
// circuits explicitly marked non_repairable) — the lifetime until first failure.
// Logical services are excluded by design (spec 11): an incident only counts if
// NonRepairable is set. Returns 0 + count 0 when no non-repairable assets failed.
func MTTF(incidents []IncidentSummary) (mttfMs int64, count int) {
	// First failure per non-repairable group (earliest occurrence), lifetime measured
	// from a known install/birth time is unavailable here, so MTTF is the mean
	// interval to first observed failure across distinct non-repairable assets is not
	// derivable without birth times — we report the count and leave mttf 0 unless a
	// birth time is supplied later. Honest: never fabricate an MTTF.
	seen := map[string]bool{}
	for _, in := range incidents {
		if !in.NonRepairable {
			continue
		}
		key := groupKeyOf(in)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		count++
	}
	return 0, count
}

// RollupDurations is the one rule both rollup builders use for which phase
// durations an incident contributes (RCA v3 R2c):
//   - only COMPLETE metrics;
//   - never TTD (the batch paths derive no detection stamp);
//   - never a duration whose END was not measured. The engine stamps
//     "recovered" at the case window's end when a case only went quiet: that is
//     when the faults stopped being SEEN, not when service came back, and its
//     error has no bound. Counting it made MTTR the time a case was open.
//
// An inferred START is kept: the stand-in is the first signal, an observed time
// labelled "from first signal". A row computed before EndSource existed carries
// no source; its recovery end was always the inferred proxy, so it is dropped
// (fail-closed). excluded reports that the incident has no recovery duration
// in the stats for that reason: an inferred recovery dropped, or (ti-2 rows,
// governance policy 5) a CLOSED case with neither a measured recovery nor a
// telemetry restoration — its close is never counted as a restoration.
func RollupDurations(metrics []TimeMetric, state string) (durs map[MetricName]int64, excluded bool) {
	durs = map[MetricName]int64{}
	for _, m := range metrics {
		if !m.Complete || m.Name == MetricTTD {
			continue
		}
		if !measuredEnd(m) {
			excluded = excluded || m.Name == MetricTTRRecovery
			continue
		}
		if !mttrFamilyOK(m) {
			continue // RecoveryOf reports it as unverified provenance
		}
		durs[m.Name] = m.DurationMs
	}
	if !excluded && engineClosed(state) {
		_, rec := durs[MetricTTRRecovery]
		_, svc := durs[MetricTTRService]
		excluded = !rec && !svc
	}
	return durs, excluded
}

// recoveryMetrics are the MTTR durations: each feeds exactly one family
// (governance policy 5), and only from a measured end.
var recoveryMetrics = map[MetricName]string{
	MetricTTRService:   FamilyTelemetry,
	MetricTTRComponent: FamilyTelemetry,
	MetricTTRRecovery:  "", // operator or external, by its end's class
}

// mttrFamilyOK: a recovery duration counts only when its end's provenance
// class is a measurement, and of the family the metric stands for. Every
// other phase passes. A missing class fails closed (ti-2 always stamps one).
func mttrFamilyOK(m TimeMetric) bool {
	want, isRecovery := recoveryMetrics[m.Name]
	if !isRecovery {
		return true
	}
	fam := m.EndClass.Family()
	if fam == "" {
		return false
	}
	if want != "" {
		return fam == want
	}
	return fam == FamilyOperator || fam == FamilyExternal
}

// RecoveryFamilyOf is the MTTR family of an incident's ttr_recovery end
// ("" when it has none, or none that is a measurement), and whether a
// complete recovery time was dropped for unverifiable provenance.
func RecoveryFamilyOf(metrics []TimeMetric) (family string, unverified bool) {
	for _, m := range metrics {
		if m.Name != MetricTTRRecovery || !m.Complete || !measuredEnd(m) {
			continue
		}
		if mttrFamilyOK(m) {
			return m.EndClass.Family(), false
		}
		return "", true
	}
	return "", false
}

func measuredEnd(m TimeMetric) bool {
	switch m.EndSource {
	case "":
		return m.Name != MetricTTRRecovery && m.EndEvent != EvRecovered
	case SrcInferred, SrcSynthetic:
		return false
	}
	return true
}
