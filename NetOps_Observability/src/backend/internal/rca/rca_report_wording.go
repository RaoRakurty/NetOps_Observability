// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_report_wording.go — the derivation + wording half of the RCA report
// builder (rca_report.go). Every sentence here follows the directive's honesty
// rules: evidence-specific, telemetry-qualified, never circular ("evidence
// changed", "matches this issue type" and bare "no impact" are banned), and a
// suspect is named by its POSSIBLE PROBLEM, never by a generic "network change".

import (
	"encoding/json"
	"fmt"
	"netops/backend/internal/noclabel"
	"netops/backend/internal/ticketing"
	"sort"
	"strings"
	"time"
)

// sigProblemStatement — per-signature "possible problem → suspect" line (§9/§16).
// The signature TITLE says what was observed; this says what the problem would
// be if the hypothesis is right. Falls back to a domain-derived sentence.
var sigProblemStatement = map[string]string{
	"sig.ent.cloud.ipsec-tunnel-down":          "The IPsec tunnel's IKE/DPD keepalives failed, so every application behind the tunnel lost its private path.",
	"sig.ent.cloud.private-connectivity-down":  "A cloud routing or connectivity change removed the private path to the applications behind it.",
	"sig.ent.cloud.app-dependency-down":        "An in-cloud dependency (database, cache, queue, or policy) stopped answering, degrading the applications that rely on it.",
	"sig.ent.cloud.region-degradation":         "The cloud provider's region or a regional service is impaired.",
	"sig.ent.cloud.region-impairment":          "The cloud provider's region or a regional service is impaired.",
	"sig.ent.wan-edge.bgp-peer-flap":           "A WAN routing session is flapping, repeatedly withdrawing and re-learning routes.",
	"sig.ent.wan-edge.bgp-peer-down":           "A WAN routing session went down, removing routes through that peer.",
	"sig.ent.wan-edge.routing-instability":     "Routing at the WAN edge is unstable, shifting traffic between paths.",
	"sig.ent.wan-edge.congestion":              "The WAN edge link is congested and dropping or delaying traffic.",
	"sig.ent.wan-edge.tunnel-mtu-blackhole":    "Packets above a size threshold are silently dropped on the tunnel path (MTU blackhole).",
	"sig.ent.middle-mile.dia-egress-latency":   "The ISP / DIA egress path is adding latency.",
	"sig.ent.middle-mile.dia-egress-loss":      "The ISP / DIA egress path is dropping packets.",
	"sig.ent.middle-mile.physical-degradation": "A circuit or optical segment on the provider path is degrading.",
	"sig.ent.access.local-link-fault":          "A local access link is faulty or flapping.",
	"sig.ent.access.admin-link-change-induced": "An operator shut down an interface around the time this fault began; the shutdown may be its cause.",
	"sig.ent.access.uplink-down":               "An access uplink is down, isolating the devices behind it.",
	"sig.ent.internet.dns-impairment":          "DNS resolution is failing or slow, so services cannot be reached by name.",
	"sig.ent.lan.link-flap":                    "A LAN link is flapping.",
	"sig.ent.lan.stp-topology-change":          "The LAN spanning-tree topology changed, briefly interrupting forwarding.",
	"sig.ent.sdwan.tunnel-flap":                "An SD-WAN overlay tunnel is flapping between states.",
	"sig.ent.sdwan.brownout":                   "An SD-WAN path is in brownout — up, but lossy or slow.",
	"sig.ent.dc.fabric-link-down":              "A data-center fabric link is down, reducing east-west capacity.",
	"sig.ent.app.saas-experience-degraded":     "The application's user experience degraded (failed or slow checks) while no network-path fault has been demonstrated — the suspect is the application/SaaS service itself, its load balancer, or its DNS/TLS front door.",
	"sig.ent.app.lb-target-health-failure":     "The load balancer is marking backend targets unhealthy, so requests fail or drain away.",
	"sig.ent.app.tls-cert-expired":             "The service's TLS certificate expired, so clients refuse the connection.",
	"sig.ent.app.dns-failover-wrong-target":    "DNS failover moved the service name to a wrong or unhealthy target.",
	// Security family (owner review 2026-11-11). The two background stories say
	// what they are — a standing property of the device, not a fault.
	"sig.ent.security.exposure-story":               "The device carries a known security exposure while also showing a network fault; the exposure is a standing property, not a proven cause.",
	"sig.ent.security.hardening-drift-story":        "The device is outside its hardening baseline while also showing a network fault; the gap is a standing property, not a proven cause.",
	"sig.ent.security.threat-signal-story":          "A security detection fired on the device while it was also showing a network fault; the two may be one story or a coincidence.",
	"sig.ent.security.fw-policy-drop":               "A firewall policy is dropping the affected traffic.",
	"sig.ent.security.fw-ha-failover-drift":         "The firewall pair failed over or its session state drifted, breaking stateful sessions through it.",
	"sig.ent.security.fw-aa-session-owner-mismatch": "The active/active firewall pair disagrees about which unit owns the sessions, so return traffic is dropped.",
	"sig.ent.security.nat-snat-exhaustion":          "The NAT/SNAT port pool is exhausted, so new connections cannot be translated.",
	"sig.ent.security.waf-rule-false-positive":      "A web application firewall rule is blocking legitimate application traffic.",
	"sig.ent.security.waf-body-limit-block":         "The web application firewall is blocking requests larger than its inspection limit.",
	"sig.ent.security.proxy-pac-wpad-failure":       "Clients cannot fetch the proxy auto-configuration (PAC/WPAD), so web traffic does not reach the proxy.",
}

// rcaProblemFor returns the possible-problem sentence for a signature id.
// No filler: a signature without a curated statement renders no problem line
// (the title + evidence still carry the hypothesis) rather than a circular one.
func rcaProblemFor(sigID, _ string) string {
	return sigProblemStatement[sigID]
}

// CountNoun renders "One automated check" / "3 automated checks" — the report
// never prints "N thing(s)" (§2 pluralization rule).
func CountNoun(n int, noun string) string {
	switch n {
	case 1:
		return "One " + noun
	default:
		return fmt.Sprintf("%d %ss", n, noun)
	}
}

// ---- scope ---------------------------------------------------------------------

func buildRcaScope(meta map[string]any, anomalous []map[string]any, hb rcaHypBlob) rcaReportScope {
	var sc rcaReportScope
	seen := map[string]map[string]bool{}
	add := func(bucket string, v string, out *[]string) {
		v = strings.TrimSpace(v)
		if v == "" || v == "<nil>" {
			return
		}
		if seen[bucket] == nil {
			seen[bucket] = map[string]bool{}
		}
		if !seen[bucket][v] {
			seen[bucket][v] = true
			*out = append(*out, v)
		}
	}
	// affected buckets (engine-owned projection)
	if a, ok := meta["affected"].(string); ok && a != "" {
		var af struct {
			Devices  []string `json:"devices"`
			Sites    []string `json:"sites"`
			Services []string `json:"services"`
			Apps     []string `json:"apps"`
			Paths    []string `json:"paths"`
		}
		if json.Unmarshal([]byte(a), &af) == nil {
			for _, d := range af.Devices {
				add("dev", d, &sc.Devices)
			}
			for _, s := range af.Sites {
				add("site", s, &sc.Sites)
			}
			for _, s := range af.Services {
				add("svc", s, &sc.Services)
			}
			for _, s := range af.Apps {
				add("svc", s, &sc.Services)
			}
			sc.PathsCount = len(af.Paths)
		}
	}
	// named app impact (fusion layer)
	if ai, ok := meta["app_impact"].(string); ok && ai != "" {
		var parsed struct {
			Apps []struct {
				App string `json:"app"`
			} `json:"apps"`
		}
		if json.Unmarshal([]byte(ai), &parsed) == nil {
			for _, a := range parsed.Apps {
				add("svc", a.App, &sc.Services)
			}
		}
	}
	// vantages / targets / regions from the anomalous evidence itself
	for _, sig := range anomalous {
		if fmt.Sprintf("%v", sig["modality_class"]) == "active_probe" {
			add("van", fmt.Sprintf("%v", sig["observer_id"]), &sc.Vantages)
			eid := fmt.Sprintf("%v", sig["entity_id"])
			if _, dst, ok := strings.Cut(eid, "->"); ok {
				add("tgt", strings.TrimSpace(dst), &sc.Targets)
			} else if fmt.Sprintf("%v", sig["entity_type"]) == "service" {
				add("tgt", eid, &sc.Targets)
			}
		}
		if a, ok := sig["attrs"].(string); ok && a != "" {
			var at struct {
				Region  string `json:"region"`
				Account string `json:"account"`
			}
			if json.Unmarshal([]byte(a), &at) == nil {
				add("reg", at.Region, &sc.Regions)
				add("acct", at.Account, &sc.Accounts)
			}
		}
	}
	for _, s := range hb.GroundingContext.Seams {
		add("seam", s.SeamID+" ("+s.SeamType+")", &sc.Seams)
	}
	return sc
}

// latestProbeTransaction extracts the most recent FAILED synthetic check's
// per-phase results from signal attrs — the actual transaction outcome the
// prober measured (owner feedback: show full HTTP/TCP/DNS results).
func latestProbeTransaction(all []map[string]any) *rcaProbeTransaction {
	var best *rcaProbeTransaction
	var bestTS time.Time
	for _, sig := range all {
		kind := fmt.Sprintf("%v", sig["kind"])
		if !strings.HasPrefix(kind, "synthetic_") || strings.HasSuffix(kind, "_clear") {
			continue
		}
		a, _ := sig["attrs"].(string)
		if a == "" {
			continue
		}
		var at struct {
			Target     string   `json:"target"`
			Method     string   `json:"method"`
			StatusCode int      `json:"status_code"`
			FailClass  string   `json:"fail_class"`
			DNSMs      *float64 `json:"dns_ms"`
			TCPMs      *float64 `json:"tcp_connect_ms"`
			TLSMs      *float64 `json:"tls_ms"`
			TTFBMs     *float64 `json:"ttfb_ms"`
			TotalMs    *float64 `json:"total_ms"`
		}
		if json.Unmarshal([]byte(a), &at) != nil {
			continue
		}
		if at.StatusCode == 0 && at.FailClass == "" && at.TotalMs == nil {
			continue // no transaction detail on this signal
		}
		ts, ok := parseChTS(fmt.Sprintf("%v", sig["ts"]))
		if !ok || ts.Before(bestTS) {
			continue
		}
		bestTS = ts
		best = &rcaProbeTransaction{
			Target: at.Target, Method: at.Method, StatusCode: at.StatusCode,
			FailClass: at.FailClass, DNSMs: at.DNSMs, TCPMs: at.TCPMs,
			TLSMs: at.TLSMs, TTFBMs: at.TTFBMs, TotalMs: at.TotalMs, At: FmtUTC(ts),
		}
	}
	return best
}

// ---- signal summary --------------------------------------------------------------

func buildSignalSummary(all, anomalous, clears []map[string]any, observers map[string]bool, peakSev string, hb rcaHypBlob) rcaSignalSummary {
	out := rcaSignalSummary{
		Total: len(all), Anomalous: len(anomalous), Clears: len(clears),
		UniqueObservers: len(observers), PeakSeverity: peakSev,
	}
	// P1.7: dedupe derived signals into evidence groups — one (observer, entity)
	// measurement source is ONE group however many kinds it emitted.
	groups := map[string]bool{}
	for _, sig := range anomalous {
		groups[fmt.Sprintf("%v|%v", sig["observer_id"], sig["entity_id"])] = true
	}
	out.EvidenceGroups = len(groups)
	for _, sig := range all {
		if b, _ := sig["attached"].(bool); b {
			out.Attached++
		}
	}
	// probe detail — measured values only; absent means unknown, never zero (§6/§20)
	var (
		probeObs, probeFailed      int
		probeDegraded, probeHTTP   int
		vantages                   = map[string]bool{}
		stages                     = map[string]bool{}
		peakLoss, baseRtt, peakRtt *float64
		firstFailed, lastFailed    time.Time
	)
	for _, sig := range all {
		if fmt.Sprintf("%v", sig["modality_class"]) != "active_probe" {
			continue
		}
		kind := fmt.Sprintf("%v", sig["kind"])
		if strings.HasSuffix(kind, "_clear") {
			continue
		}
		probeObs++
		// Which rows count is unchanged: the case's own check results, plus a
		// failure-shaped one in the window. What each one SAYS is the R5 change:
		// failed, degraded, or neither — never "failed" for a latency anomaly.
		// The rows are check ANOMALIES, not every run, so no rate exists.
		attached, _ := sig["attached"].(bool)
		failedKind := strings.Contains(kind, "loss") || strings.Contains(kind, "fail") ||
			strings.Contains(kind, "timeout") || strings.Contains(kind, "5xx")
		class := rcaProbeInfo
		if attached || failedKind {
			class = rcaProbeOutcome(kind, fmt.Sprintf("%v", sig["metric_name"]), asFloat(sig["value"]))
		}
		if class != rcaProbeInfo {
			if class == rcaProbeFailed {
				probeFailed++
			} else {
				probeDegraded++
			}
			if rcaProbeHTTPError(kind) {
				probeHTTP++
			}
			vantages[fmt.Sprintf("%v", sig["observer_id"])] = true
			if st := rcaFailureStage(kind); st != "" {
				stages[st] = true
			}
			if ts, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok {
				if firstFailed.IsZero() || ts.Before(firstFailed) {
					firstFailed = ts
				}
				if ts.After(lastFailed) {
					lastFailed = ts
				}
			}
			v := asFloat(sig["value"])
			b := asFloat(sig["baseline"])
			metric := fmt.Sprintf("%v", sig["metric_name"])
			switch {
			case strings.Contains(metric, "loss") || strings.Contains(kind, "loss"):
				if v > 0 && (peakLoss == nil || v > *peakLoss) {
					vv := v
					peakLoss = &vv
				}
			case strings.Contains(metric, "rtt") || strings.Contains(kind, "rtt") || strings.Contains(metric, "latency"):
				if v > 0 && (peakRtt == nil || v > *peakRtt) {
					vv := v
					peakRtt = &vv
				}
				if b > 0 && baseRtt == nil {
					bb := b
					baseRtt = &bb
				}
			}
		}
	}
	if probeObs > 0 {
		p := &rcaProbeSummary{
			Observations: probeObs, Failed: probeFailed, Degraded: probeDegraded, HTTPErrors: probeHTTP,
			PeakLossPct: peakLoss, BaselineRttMs: baseRtt, PeakRttMs: peakRtt,
		}
		for v := range vantages {
			p.AffectedVantages = append(p.AffectedVantages, v)
		}
		sort.Strings(p.AffectedVantages)
		for s := range stages {
			p.FailureStages = append(p.FailureStages, s)
		}
		sort.Strings(p.FailureStages)
		if !firstFailed.IsZero() {
			p.FirstFailed = FmtUTC(firstFailed)
		}
		if !lastFailed.IsZero() {
			p.LastFailed = FmtUTC(lastFailed)
		}
		p.LastTransaction = latestProbeTransaction(all)
		// Independence is a verdict-gate fact, not an assumption (§20 rule 6).
		if len(hb.Ranking.Hypotheses) > 0 && len(hb.Ranking.Hypotheses[0].Verdict.IndependentPair) == 2 {
			// §3: name the ACTUAL confirming observers, never just assert a pair.
			pair := hb.Ranking.Hypotheses[0].Verdict.IndependentPair
			p.IndependenceNote = fmt.Sprintf(
				"independent confirming pair established by the verdict gate: %s × %s",
				strings.ReplaceAll(pair[0], "_", " "), strings.ReplaceAll(pair[1], "_", " "))
		} else if len(p.AffectedVantages) > 1 {
			p.IndependenceNote = "multiple vantages reported failures, but path/vantage independence has not been established"
		}
		out.Probe = p
	}
	return out
}

// ---- evidence coverage --------------------------------------------------------------

// buildEvidenceCoverage derives every lane's coverage from the EvidenceCoverageEngine
// (Phase C). Phase D feeds it the RICH path: the per-observation timestamp series per
// lane (enables internal-gap + inter-arrival cadence, not just min/max span) and the
// caller's tenant (so the engine applies THAT tenant's structured coverage policy —
// never another tenant's). Scope/collector-health stay `unknown` where no per-lane
// history is stored (audit §4) — the engine reports them honestly, never fabricated.
//
// RCA v2 §3.6: laneSeries splits each lane per (entity, metric); the cadence is
// read from those series (or a schedule), never from the lane's merged arrivals.
// anomalousSigs labels each lane by what actually rode it (§3.7).
func buildEvidenceCoverage(tenant string, total, anomalous map[string]int, laneObs map[string][]time.Time, laneSeries map[string][][]time.Time, laneMin, laneMax map[string]time.Time, hb rcaHypBlob, anomalousSigs []map[string]any, firstObs, lastObs, now time.Time) []rcaEvidenceLane {
	trusted := map[string]bool{}
	if len(hb.Ranking.Hypotheses) > 0 {
		v := hb.Ranking.Hypotheses[0].Verdict
		for _, m := range v.TrustedModalities {
			trusted[m] = true
		}
		if len(trusted) == 0 {
			for _, m := range v.ModalityCoverage {
				trusted[m] = true
			}
		}
	}
	var out []rcaEvidenceLane
	for _, lane := range rcaLaneOrder {
		n, an := total[lane], anomalous[lane]
		if n == 0 && lane == "management_plane" {
			continue // controller lane omitted entirely when absent, not "no data"
		}
		// Phase C engine is the single source of coverage truth; Phase D hands it the
		// full per-observation series + the caller's tenant policy (the rich path), so
		// cadence + internal gaps are derived, not stubbed `unknown`, and a lane reads
		// "complete" only when the covered intervals actually prove it.
		assessment := rcaCoverageEngine.Assess(tenant, LaneCoverageInput{
			Class:       lane,
			WindowStart: firstObs, WindowEnd: lastObs, Now: now,
			Observations: laneObs[lane],
			Series:       rcaNonNilSeries(laneSeries[lane]),
			LaneStart:    laneMin[lane], LaneEnd: laneMax[lane],
			TotalCount: n, AnomalousCount: an,
		})
		l := rcaEvidenceLane{
			Class: lane, Label: rcaLaneLabelIn(lane, anomalousSigs),
			Observations: n, Anomalous: an,
			CountsTowardConfidence: an > 0 && trusted[lane],
			Assessment:             &assessment,
		}
		if t := laneMin[lane]; !t.IsZero() {
			l.From = FmtUTC(t)
		}
		if t := laneMax[lane]; !t.IsZero() {
			l.To = FmtUTC(t)
		}
		l.State = assessment.legacyState(an > 0)
		l.Coverage = assessment.legacyCoverage()
		l.MissingInterval = assessment.MissingInterval
		if l.State == "no_data" {
			l.Availability = "no_data"
		} else {
			l.Availability = "available"
		}
		l.Finding = rcaCoverageFinding(n, an, assessment)
		out = append(out, l)
	}
	return out
}

// rcaCoverageFinding renders the NOC finding text for a lane from its coverage
// assessment — the same per-class-aware wording the engine's quality state implies.
// (Phase D replaces the whole coverage renderer; this keeps the current one honest.)
func rcaCoverageFinding(n, an int, a CoverageAssessment) string {
	switch {
	case a.legacyState(an > 0) == "no_data":
		return "No telemetry from this evidence class reached the platform in this window — unavailable or not configured. This absence is not evidence of health."
	case an > 0:
		if a.Strategy == strategyEventBased {
			return fmt.Sprintf("%d anomalous state transition(s) in this window tied to this case — a point-in-time control-plane event, not a continuous-coverage lane.", an)
		}
		return fmt.Sprintf("%d of %d observations in this window are anomalous and tied to this case.", an, n)
	case a.Quality == qualityUnknown && !a.CadenceKnown:
		return fmt.Sprintf("%d observations; the collection interval of these series is not known, so no gap and no full coverage is claimed for the incident window.", n)
	case a.NormalityEligible:
		return fmt.Sprintf("%d observations spanning the incident window at the expected cadence; none tied to this case as anomalous.", n)
	case a.Strategy == strategyEventBased:
		return fmt.Sprintf("%d observation(s), but this control-plane lane is point-in-time (state transitions only) — insufficient to assert health across the incident window.", n)
	default:
		missing := orDefault(a.MissingInterval, "unknown")
		return fmt.Sprintf("%d observations, but coverage did not span the full incident window — no anomaly observed during available coverage. Missing interval: %s. Insufficient to confirm or exclude impact for the full incident.", n, missing)
	}
}

// rcaNonNilSeries keeps "no series" distinct from "caller passed no series":
// BuildReport always knows the split, so an empty lane is an empty, non-nil set.
func rcaNonNilSeries(s [][]time.Time) [][]time.Time {
	if s == nil {
		return [][]time.Time{}
	}
	return s
}

// rcaSeriesKey keys an observation's (entity, metric) series: the entity plus
// the metric name, or the kind (a *_clear shares its anomaly's series).
func rcaSeriesKey(sig map[string]any) string {
	metric := asString(sig["metric_name"])
	if metric == "" {
		metric = strings.TrimSuffix(asString(sig["kind"]), "_clear")
	}
	return asString(sig["entity_type"]) + ":" + asString(sig["entity_id"]) + "|" + metric
}

// rcaLaneWindowCoverage reports whether a lane's observation span [laneMin,
// laneMax] covered the incident window [firstObs, lastObs], and (when partial)
// the missing interval. Its signature is kept stable for callers; internally it
// now delegates to the EvidenceCoverageEngine (continuous strategy) so there is one
// coverage definition. "Full" means the engine judged the lane complete.
func rcaLaneWindowCoverage(laneMin, laneMax, firstObs, lastObs time.Time) (bool, string) {
	a := rcaCoverageEngine.Assess("", LaneCoverageInput{
		Class:       "active_probe", // force the continuous strategy for a raw span check
		WindowStart: firstObs, WindowEnd: lastObs,
		LaneStart: laneMin, LaneEnd: laneMax,
		TotalCount: 1,
	})
	if a.Quality == qualityComplete {
		return true, ""
	}
	return false, a.MissingInterval
}

// ---- hypotheses view -------------------------------------------------------------------

// humanizeClause turns an engine clause expression ("probe_loss|synthetic_icmp_loss")
// into operator language ("Packet loss or Icmp loss check") — no raw kind token
// ever reaches the report (customer-facing language rule). Dedupes alternatives
// that humanize identically.
func humanizeClause(clause string) string {
	seen := map[string]bool{}
	var parts []string
	for _, alt := range strings.Split(clause, "|") {
		l := noclabel.Kind(strings.TrimSpace(alt))
		if l != "" && !seen[l] {
			seen[l] = true
			parts = append(parts, l)
		}
	}
	return strings.Join(parts, " or ")
}

func humanizeClauses(clauses []string) []string {
	var out []string
	for _, c := range clauses {
		if h := humanizeClause(c); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// clauseCaseEvidence renders a satisfied clause as the ACTUAL case evidence
// that matched it (§15: matching rules are not evidence): the observed kinds
// among the clause's alternatives, with signal + observer counts. Falls back
// to the humanized clause only if no observed kind matches (defensive).
func clauseCaseEvidence(clause string, kindCounts map[string]int, kindObservers map[string]map[string]bool) string {
	var parts []string
	for _, alt := range strings.Split(clause, "|") {
		k := strings.TrimSpace(alt)
		n := kindCounts[k]
		if n == 0 {
			continue
		}
		obs := len(kindObservers[k])
		label := noclabel.Kind(k)
		if obs > 1 {
			parts = append(parts, fmt.Sprintf("%s (%d observations from %d sources)", label, n, obs))
		} else {
			parts = append(parts, fmt.Sprintf("%s (%s)", label, strings.ToLower(CountNoun(n, "observation"))))
		}
	}
	if len(parts) == 0 {
		return "" // display only MATCHED evidence — never the matching rule text
	}
	return strings.Join(parts, "; ")
}

func supportingCaseEvidence(satisfied []string, kindCounts map[string]int, kindObservers map[string]map[string]bool) []string {
	var out []string
	for _, c := range satisfied {
		if e := clauseCaseEvidence(c, kindCounts, kindObservers); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// rcaRoleNearestCompetitor — the causal role AND candidacy state of a ranked
// template none of whose required clauses was satisfied (RCA v2 §3.3).
const rcaRoleNearestCompetitor = "nearest_competitor"

// rcaOptionalBonusCap mirrors the engine's OPTIONAL_BONUS_CAP (scoring.py): the
// most an optional-only match can add to a template's coverage.
const rcaOptionalBonusCap = 0.1

// rcaNoRequiredClauseSatisfied reports whether a ranked template reached the
// ranking with NONE of its required clauses satisfied. The engine persists
// `missing` = the unsatisfied REQUIRED clauses and `satisfied` = required ∪
// optional hits, with coverage = k/R + optional bonus (≤ 0.1), R = k + |missing|
// (scoring.py score_template). k ≥ 1 forces coverage ≥ 1/(|missing|+|satisfied|),
// so a coverage below that bound — and within the optional cap — means k = 0.
// Pre-coverage blobs fall back to the ranked confidence (= coverage unless
// contradicted, and a contradicted row is handled before this test).
func rcaNoRequiredClauseSatisfied(h rcaHypEntry) bool {
	if len(h.Missing) == 0 || h.Contradicted {
		return false
	}
	cov := h.Coverage
	if cov == nil {
		c := h.Confidence
		cov = &c
	}
	if *cov > rcaOptionalBonusCap+1e-9 {
		return false
	}
	bound := 1.0 / float64(len(h.Missing)+len(h.Satisfied))
	return *cov < bound-1e-9
}

// rcaTopRequiredMissing reports whether the leading template still misses a
// required clause — the §3.1 test for whether it may title the report.
func rcaTopRequiredMissing(hb rcaHypBlob) bool {
	return len(hb.Ranking.Hypotheses) > 0 && len(hb.Ranking.Hypotheses[0].Missing) > 0
}

func buildHypothesesView(hb rcaHypBlob, kindCounts map[string]int, kindObservers map[string]map[string]bool) []rcaHypothesis {
	var out []rcaHypothesis
	for i, h := range hb.Ranking.Hypotheses {
		// no filler (§9): a hypothesis earns a row by evidence or by having been
		// explicitly ruled out (contradicted rows explain the reasoning).
		if h.Confidence <= 0 && len(h.Satisfied) == 0 && !h.Contradicted {
			continue
		}
		// RCA v2 §3.2: a hypothesis is named for what it proposes — the explicit
		// NOC map, then the catalog title — never the event-phrase cascade.
		title := noclabel.HypothesisTitle(h.ID, h.Title)
		hy := rcaHypothesis{
			Type: rcaHypothesisType(h.ID),
			Rank: i + 1, ID: h.ID, Title: title,
			Problem:    rcaProblemFor(h.ID, h.Title),
			Confidence: h.Confidence, Label: h.ConfidenceLabel,
			Supporting:    supportingCaseEvidence(h.Satisfied, kindCounts, kindObservers),
			Contradicted:  h.Contradicted,
			Contradicting: noclabel.HumanizeMissing(humanizeClauses(h.Contradictions)),
			Missing:       humanizeClauses(h.Missing),
			Owner:         OwnerTeam[h.Verdict.Owner],
		}
		// P1.9 taxonomy: observation and causal role are independent axes.
		// "Condition observed: yes / origin: ruled out" is expressible; a single
		// blended "Confirmed / Ruled out" field is not renderable.
		hy.ObservationState = "not_observed"
		if len(hy.Supporting) > 0 {
			hy.ObservationState = "observed"
			// P1 issue-family confirmation gate: a hypothesis cannot be CONFIRMED
			// while its own required confirmation evidence is still missing (the
			// "underlay confirmed while missing = observe underlay status" defect).
			// Confirmation requires a confirmed verdict AND no outstanding required
			// evidence — otherwise it stays observed/suspected.
			if strings.ToLower(h.Verdict.Tier) == "confirmed" && !h.Contradicted && len(h.Missing) == 0 {
				hy.ObservationState = "confirmed"
			}
		}
		switch {
		case h.Contradicted:
			hy.CausalRole, hy.CandidacyState = "ruled_out_as_origin", "ruled_out"
			// a ruled-out row never renders a live confidence label (audit D7)
			hy.Label = ""
		case rcaNoRequiredClauseSatisfied(h):
			// RCA v2 §3.3: none of its REQUIRED observations was seen — it ranked
			// only through an optional clause. A nearest competitor, never an
			// observed or active candidate, and never a live confidence label.
			hy.ObservationState = "not_observed"
			hy.CausalRole, hy.CandidacyState = rcaRoleNearestCompetitor, rcaRoleNearestCompetitor
			hy.Label = ""
		case hy.Type == "symptom classification":
			// a symptom names what was observed — it is never ranked as a cause
			hy.CausalRole, hy.CandidacyState = "symptom", "not_ranked_as_cause"
		case strings.ToLower(h.ConfidenceLabel) == "likely" || strings.ToLower(h.ConfidenceLabel) == "confirmed":
			hy.CausalRole, hy.CandidacyState = "probable_origin", "active"
		default:
			hy.CausalRole, hy.CandidacyState = "possible_origin", "active"
		}
		for _, m := range humanizeClauses(h.Missing) {
			hy.ConfirmWhen = append(hy.ConfirmWhen, "observe "+m)
		}
		out = append(out, hy)
		if len(out) >= 5 {
			break
		}
	}
	return out
}

// ---- ownership ----------------------------------------------------------------------------

// rcaExternalOwnerTeams — owner teams that are OUTSIDE this organization.
// Accountability never lands on an external provider without demarcation
// evidence (P1.10); until then they are candidates and the internal network
// team owns the technical investigation.
var rcaExternalOwnerTeams = map[string]bool{
	"ISP / carrier": true, "Carrier": true, "Cloud provider": true,
	"Colo provider": true, "SD-WAN vendor": true,
}

func buildOwnership(analysis string, faultLocalized bool, serviceClassification string, hb rcaHypBlob, sig rcaSignalSummary, kindCounts map[string]int) Ownership {
	own := Ownership{
		TriageOwner:      "NOC",
		TriageReason:     "Default triage owner until the failure stage and fault domain are identified.",
		SuspectedDomain:  "Undetermined",
		EscalationOwner:  "Pending",
		EscalationReason: "Escalation owner is assigned when the analysis reaches probable/confirmed with a supported fault domain.",
	}
	seen := map[string]bool{}
	for _, h := range hb.Ranking.Hypotheses {
		if h.Contradicted || (h.Confidence <= 0 && len(h.Satisfied) == 0) {
			continue
		}
		team := OwnerTeam[h.Verdict.Owner]
		if team == "" || seen[team] {
			continue
		}
		seen[team] = true
		own.Candidates = append(own.Candidates, rcaOwnerCandidate{
			Team:   team,
			Reason: fmt.Sprintf("named by the %q hypothesis (%s)", noclabel.SignatureTitle(h.ID), strings.ToLower(orDefault(h.ConfidenceLabel, "candidate"))),
		})
	}
	if len(hb.Ranking.Hypotheses) > 0 && (analysis == "confirmed" || analysis == "probable") {
		top := hb.Ranking.Hypotheses[0]
		team := OwnerTeam[top.Verdict.Owner]
		if team != "" {
			own.SuspectedDomain = orDefault(top.Verdict.Layer, team)
			switch {
			case analysis == "confirmed" && rcaExternalOwnerTeams[team]:
				// P1.10: an external provider/carrier is never handed
				// accountability from a hypothesis token. The internal network
				// team owns the investigation; the provider is a CANDIDATE
				// until the demarcation evidence contract is satisfied
				// (provider-side alarm + independent-vantage evidence beyond
				// the customer boundary — assessDemarcation).
				own.TechnicalOwner = "NetOps"
				own.ExternalCandidate = team
				own.Demarcation, own.DemarcationBasis = assessDemarcation(team, kindCounts)
				if own.Demarcation == "provider_boundary_confirmed" {
					own.EscalationOwner = team
					own.EscalationReason = fmt.Sprintf("demarcation is confirmed — a provider-side alarm and independent-vantage evidence localize the fault beyond the customer boundary, so %s escalation is warranted", strings.ToLower(team))
				} else {
					own.EscalationOwner = "NetOps"
					own.EscalationReason = fmt.Sprintf("the fault localizes toward the %s domain; %s escalation is pending provider-demarcation confirmation", strings.ToLower(team), strings.ToLower(team))
				}
			case analysis == "confirmed" && faultLocalized && team == "Application team" &&
				serviceClassification == "external / third-party service":
				// §12: the internal Application team does not own a third-party
				// service — vendor escalation does, once the fault localizes there.
				own.TechnicalOwner = team
				own.EscalationOwner = "SaaS vendor escalation (via vendor management)"
				own.EscalationReason = fmt.Sprintf("the fault localizes to %s — an external service this platform does not operate", noclabel.SignatureTitle(top.ID))
			case analysis == "confirmed" && faultLocalized:
				own.TechnicalOwner = team
				own.EscalationOwner = team
				own.EscalationReason = fmt.Sprintf("the confirmed leading hypothesis (%s) places the fault in this team's domain", noclabel.SignatureTitle(top.ID))
			case analysis == "confirmed":
				// §20 restraint: a confirmed CONDITION whose fault has not been
				// localized to an object does not hand a team the pager — the
				// hypothesis names a candidate domain, not a proven owner.
				own.EscalationOwner = "Pending localization"
				own.EscalationReason = fmt.Sprintf("%s is the leading candidate domain; the fault is not yet localized to a specific component", team)
			default:
				own.EscalationOwner = "Pending confirmation"
				own.EscalationReason = fmt.Sprintf("%s is the leading candidate, pending independent confirmation", team)
			}
		}
	}
	// an evidence-free owner guess is banned (§11) — nothing more to do: the
	// triage owner stays NOC and the domain stays Undetermined by default.
	_ = sig
	return own
}

// ---- cause honesty (#113 point 4) -------------------------------------------------------------

// firstLiveCauseHypothesis picks the best hypothesis that may honestly be named
// as a POSSIBLE cause: highest-ranked, not contradicted, and an actual cause
// candidate (a symptom classification names what was seen, never why). nil when
// no hypothesis qualifies — the caller states the absence, it never invents.
func firstLiveCauseHypothesis(hyps []rcaHypothesis) *rcaHypothesis {
	for i := range hyps {
		// a nearest competitor (no required observation seen, §3.3) is never
		// named as even a possible cause
		if !hyps[i].Contradicted && hyps[i].Type != "symptom classification" &&
			hyps[i].CandidacyState != rcaRoleNearestCompetitor {
			return &hyps[i]
		}
	}
	return nil
}

// decodeEvidenceMissing reads the engine's own evidence_missing shortfalls off
// the object row (JSON array column) — honest, machine-written gaps like
// "path hop 10.0.0.9 did not respond". Malformed/absent → empty, never a guess.
func decodeEvidenceMissing(meta map[string]any) []string {
	raw := asString(meta["evidence_missing"])
	if raw == "" || raw == "[]" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

// appendUnique appends s unless already present (order-preserving).
func appendUnique(ss []string, s string) []string {
	if s == "" {
		return ss
	}
	for _, x := range ss {
		if x == s {
			return ss
		}
	}
	return append(ss, s)
}

// rcaMidSentence lowercases the first rune of a clause being embedded
// mid-sentence ("possibly because of The IPsec tunnel…" → "…the IPsec
// tunnel…"). It only touches a plain sentence-cased word: if any later letter
// of the first word is uppercase (BGP, IPsec, IKE_SA) the word is a proper
// name/acronym and is left alone.
func rcaMidSentence(s string) string {
	if s == "" {
		return s
	}
	first := s
	if i := strings.IndexAny(s, " \t"); i > 0 {
		first = s[:i]
	}
	if first[0] < 'A' || first[0] > 'Z' {
		return s
	}
	for i := 1; i < len(first); i++ {
		if first[i] >= 'A' && first[i] <= 'Z' {
			return s // acronym / camel-cased proper name — keep as written
		}
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// ---- at a glance (#113 point 2) ---------------------------------------------------------------

// buildAtAGlance composes the document's FIRST section — where it happened ·
// what possibly happened · possible owner(s) — strictly from claims the report
// already makes (localization, scope, hypotheses, ownership). Unconfirmed
// causes read "possibly because of X"; unconfirmed owners read "Possible
// owner(s)". It invents nothing and hides nothing: absent evidence renders as
// an honest absence sentence, never as a guess.
func buildAtAGlance(loc FaultLocalization, scope rcaReportScope, hyps []rcaHypothesis, own Ownership, root RootCause, analysis string) AtAGlance {
	g := AtAGlance{}

	// WHERE — localization first (the strongest claim), then observed scope.
	switch {
	case loc.Localized:
		g.Where = loc.Object
		if loc.ObjectType != "" {
			g.Where += " (" + loc.ObjectType + ")"
		}
		g.WhereBasis = "localization"
	default:
		var parts []string
		if len(scope.Services) > 0 {
			parts = append(parts, "service "+strings.Join(firstN(scope.Services, 2), ", "))
		}
		if len(scope.Sites) > 0 {
			parts = append(parts, "site "+strings.Join(firstN(scope.Sites, 2), ", "))
		}
		if len(scope.Regions) > 0 {
			parts = append(parts, "region "+strings.Join(firstN(scope.Regions, 2), ", "))
		}
		if len(parts) == 0 && len(scope.Devices) > 0 {
			parts = append(parts, strings.Join(firstN(scope.Devices, 3), ", "))
		}
		// RCA v2 §3.4: THE localisation sentence, identical to the report body
		// and the path view.
		if len(parts) > 0 {
			g.Where = noclabel.LocalisationSentence(strings.Join(parts, " · "), false)
			g.WhereBasis = "scope"
		} else {
			g.Where = noclabel.LocalisationSentence("", false)
			g.WhereBasis = "none"
		}
	}

	// WHAT (possibly) HAPPENED — best live hypothesis, honestly qualified.
	top := firstLiveCauseHypothesis(hyps)
	switch {
	case root.Identified:
		g.What = root.Statement
	case top != nil && analysis == "confirmed":
		g.What = fmt.Sprintf("%s — the fault condition is confirmed; the underlying root cause is still under investigation.",
			orDefault(top.Problem, top.Title))
	case top != nil:
		g.What = fmt.Sprintf("Possibly because of %s — unconfirmed. %s",
			rcaMidSentence(strings.TrimRight(orDefault(top.Problem, top.Title), ".")),
			"The evidence supports this as the best current hypothesis, not a conclusion.")
	default:
		g.What = "No cause hypothesis has supporting evidence yet — the anomaly is recorded without a claimed cause."
	}

	// POSSIBLE OWNER(S) — seam ownership when confirmed, candidates otherwise.
	add := func(name string) {
		if name == "" {
			return
		}
		for _, o := range g.Owners {
			if o == name {
				return
			}
		}
		g.Owners = append(g.Owners, name)
	}
	if root.Identified && root.Owner != "" {
		g.OwnersLabel = "Owner"
		add(root.Owner)
		g.OwnersReason = "the identified root cause places accountability with this party"
		return g
	}
	g.OwnersLabel = "Possible owner(s)"
	add(own.TechnicalOwner)
	if own.ExternalCandidate != "" {
		add(own.ExternalCandidate + " (candidate — demarcation " + strings.ReplaceAll(orDefault(own.Demarcation, "not_started"), "_", " ") + ")")
	}
	for _, c := range own.Candidates {
		add(c.Team)
	}
	if len(g.Owners) == 0 {
		add("Not yet narrowed — NOC triage")
		g.OwnersReason = own.TriageReason
	} else if len(own.Candidates) > 0 {
		g.OwnersReason = own.Candidates[0].Reason
	}
	g.Owners = firstN(g.Owners, 4)
	return g
}

// ---- evidence summary (owner directive 2026-07-18, docs/design/rca-evidence-summary.md) -------

// rcaSymptomBuckets — density-series resolution per symptom row (render-side
// bucketing of observation timestamps; repetition shown as ink, never counted).
const rcaSymptomBuckets = 24

// agoShort renders freshness the way a NOC reads it ("18s ago", "9m ago").
func agoShort(now, t time.Time) string {
	if t.IsZero() || now.Before(t) {
		return ""
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh %dm ago", int(d.Hours()), int(d.Minutes())%60)
	}
}

// bucketObservationTimes buckets timestamps across [start,end] into n slots —
// the per-symptom time-density series. Pure; out-of-range values clamp.
func bucketObservationTimes(times []time.Time, start, end time.Time, n int) []int {
	out := make([]int, n)
	span := end.Sub(start)
	if span <= 0 {
		span = time.Second
	}
	for _, t := range times {
		idx := int(float64(t.Sub(start)) / float64(span) * float64(n))
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		out[idx]++
	}
	return out
}

// buildEvidenceSummary derives the NOC evidence read from data the engine
// already computed: distinct symptoms (kind groups over the ATTACHED anomalous
// evidence), independent sources (the accounting model's confirm-eligible
// groups), a verdict reason in operator words that NAMES the independent pair
// (never a percentage), per-symptom density series, and the raw observation
// total demoted to a muted trailing fact.
func buildEvidenceSummary(anomalous []map[string]any, laneAnomalous map[string]int,
	acct rcaAccountingView, analysis string, sig rcaSignalSummary,
	firstObs, lastObs, now time.Time) rcaEvidenceSummary {

	type agg struct {
		lane  string
		first time.Time
		last  time.Time
		times []time.Time
		n     int
		dated bool
	}
	byKind := map[string]*agg{}
	var order []string
	for _, s := range anomalous {
		kind := fmt.Sprintf("%v", s["kind"])
		a := byKind[kind]
		if a == nil {
			a = &agg{lane: fmt.Sprintf("%v", s["modality_class"])}
			byKind[kind] = a
			order = append(order, kind)
		}
		a.n++
		if rcaFindingFirstSeen(s) != "" {
			a.dated = true
		}
		if ts, ok := parseChTS(fmt.Sprintf("%v", s["ts"])); ok {
			if a.first.IsZero() || ts.Before(a.first) {
				a.first = ts
			}
			if ts.After(a.last) {
				a.last = ts
			}
			a.times = append(a.times, ts)
		}
	}
	// onset order — the earliest symptom leads (it is where to look first).
	sort.SliceStable(order, func(i, j int) bool {
		ai, aj := byKind[order[i]], byKind[order[j]]
		if !ai.first.Equal(aj.first) {
			return ai.first.Before(aj.first)
		}
		return order[i] < order[j]
	})

	es := rcaEvidenceSummary{
		SymptomCount:       len(order),
		IndependentSources: acct.IndependentConfirmingSources,
		SourceNames:        firstN(acct.IndependentSourceIDs, 4),
		Observations:       sig.Total,
		LastObservation:    agoShort(now, lastObs),
	}
	for _, k := range order {
		a := byKind[k]
		row := rcaSymptomRow{
			Label: noclabel.Kind(k), Kind: k,
			Source:       orDefault(rcaLaneLabelIn(a.lane, anomalous), rcaTitleCase(a.lane)),
			Observations: a.n,
			Buckets:      bucketObservationTimes(a.times, firstObs, lastObs, rcaSymptomBuckets),
			standing:     rcaIsStandingFindingKind(k) && !a.dated,
		}
		if !a.first.IsZero() {
			row.First = a.first.UTC().Format("15:04") + " UTC"
			row.Last = agoShort(now, a.last)
		}
		es.Symptoms = append(es.Symptoms, row)
	}

	// The verdict names its reason — which independent pair, or what is still
	// missing — in operator language. Honest weak reads weak (§2 of the design).
	pair := ""
	if len(acct.IndependentSourceIDs) >= 2 {
		pair = " (" + strings.Join(firstN(acct.IndependentSourceIDs, 3), " + ") + ")"
	}
	soloLane := ""
	if len(laneAnomalous) == 1 {
		for lane := range laneAnomalous {
			soloLane = strings.ToLower(orDefault(rcaLaneLabelIn(lane, anomalous), lane))
		}
	}
	switch {
	case analysis == "confirmed" && acct.IndependentConfirmingSources >= 2:
		es.VerdictReason = fmt.Sprintf("Confirmed — cross-checked by %d independent sources%s.",
			acct.IndependentConfirmingSources, pair)
	case analysis == "confirmed":
		es.VerdictReason = "Confirmed by independent evidence."
	case (analysis == "suspected" || analysis == "probable") && soloLane != "":
		es.VerdictReason = fmt.Sprintf("Suspected — only %s saw this; a second independent source is needed to confirm.", soloLane)
	case analysis == "suspected" || analysis == "probable":
		es.VerdictReason = "Suspected — sources agree, but no independent pair confirms the fault yet."
	default:
		es.VerdictReason = "Not confirmed — no cause has enough supporting evidence yet."
	}
	return es
}

// ---- decision --------------------------------------------------------------------------------

// buildDecision — the policy decision. Impact wording reads ONLY the impact
// axis (owner review 2026-11-11, gap 1): a confirmed fault never implies that
// customer impact is confirmed. Escalation triggers on measured impact, or on a
// confirmed fault whose recorded confirming pair is not refuted (measuredPair:
// no security rule or controller statement in the pair).
// serviceNotVerified: "" when the recovery includes an end-to-end check that
// itself recovered (RecoveryAssessment.ServiceVerified); otherwise the sentence
// saying why it is not verified — "has recovered" is then said of the faults,
// never of the service.
func buildDecision(analysis, incident, recoveryState, impact, monitoring string, generatedAt string, pol ticketing.IncidentPolicy, configured bool, monitorWindow time.Duration, measuredPair bool, serviceNotVerified string) rcaDecision {
	polName := pol.Name
	if !configured {
		polName = pol.Name + " (platform default — no tenant policy configured)"
	}
	d := rcaDecision{
		PolicyID: pol.ID, PolicyName: polName,
		OpenThreshold: fmt.Sprintf("verdict ≥ %s%s%s", pol.MinVerdict,
			map[bool]string{true: ", affected entity named", false: ""}[pol.RequireCustomerFacing],
			map[bool]string{true: ", suspected additionally requires critical severity", false: ""}[pol.SuspectedRequiresCritical]),
		MonitoringWindow: FmtDur(monitorWindow) + " after recovery",
		AutoCloseWhen:    "no recurrence and no NEW customer-impact evidence arising within the monitoring window (impact already recorded for this incident stays recorded and does not block a clean close)",
		ReopenWhen:       fmt.Sprintf("the same condition recurs within %s (flap suppression)", FmtDur(monitorWindow)),
		EscalationState:  "armed",
		EscalateWhen:     "customer impact is confirmed, or a second independent evidence class corroborates the fault",
	}
	// The escalation conditions are EVALUATED at report time — conditions that
	// already hold render as an executed trigger, never as a future promise.
	if impact == "confirmed" || (analysis == "confirmed" && measuredPair) {
		d.EscalationState = "triggered"
		d.EscalationAt = generatedAt
	}
	d.AutoCloseEligible = monitoring == "completed_no_recurrence"
	if pol.RequirePersistenceSeconds > 0 {
		d.OpenThreshold += fmt.Sprintf(", condition persisting ≥ %s", FmtDur(time.Duration(pol.RequirePersistenceSeconds)*time.Second))
	}
	switch {
	case analysis == "confirmed" && incident == "active":
		d.Decision = "Open incident"
		d.Reason = "The fault is confirmed by independent evidence; " + rcaImpactClause(impact) + " Restoration workflow should begin."
	case incident == "recovered" || incident == "closed" || incident == "no_longer_observed":
		// Monitoring copy is RECOVERY-STATE-AWARE (P1.5/P1.6 residue): "has
		// recovered" may only ever render on observed recovery evidence. A
		// window that merely quiesced is "no longer observed" — never recovered.
		d.Decision = "Monitor"
		switch recoveryState {
		case "explicitly_confirmed":
			d.Reason = "The condition has recovered. The case is held in a monitoring window; it reopens on recurrence and closes clean otherwise."
			if serviceNotVerified != "" {
				d.Reason = "Every failed component has recovered. " + serviceNotVerified + " The case is held in a monitoring window; it reopens on recurrence and closes clean otherwise."
			}
		case "not_applicable":
			d.Reason = "This case was merged into another; lifecycle and monitoring continue on the surviving case."
		case "partial":
			d.Reason = "The condition is no longer observed, but only some of its faults were seen to recover. The case reopens on recurrence."
		case "component_only", "failed_validation":
			d.Reason = "The condition is no longer observed, but recovery is not confirmed end-to-end — recovery evidence did not cover every participating scope. The case reopens on recurrence."
		default: // inferred | not_observed — no recovery evidence: never claim recovery
			d.Reason = "The condition is no longer observed; no recovery evidence was captured. The case reopens on recurrence."
		}
		switch monitoring {
		case MonitoringRecurred:
			// A recurrence was read after the recovery: the case does not close
			// clean, whatever the recovery said (RCA v3 R2b).
			d.Reason += " The condition recurred inside the monitoring window, so it does not close clean."
		case MonitoringNotVerified:
			d.Reason += " The monitoring window has ended, but whether the condition stayed clear is not verified."
		}
	case analysis == "probable" || (analysis == "suspected" && impact == "detected"):
		d.Decision = "Investigate"
		d.Reason = "Evidence is aligned but not independently confirmed. Validate the missing evidence before opening a customer incident."
	default:
		d.Decision = "Hold"
		d.Reason = "The evidence does not meet the ticket-open policy. Auto-ticketing holds until the policy threshold is met."
	}
	return d
}

// rcaImpactClause — the impact half of a decision sentence, read ONLY from the
// overall impact axis (never from the verdict).
func rcaImpactClause(impact string) string {
	switch impact {
	case "confirmed":
		return "customer impact is measured."
	case "detected":
		return "impact is detected (failed checks or real-user errors) but not confirmed for real users."
	case "indicator_detected":
		return "real traffic changed, which indicates impact but does not confirm it."
	case "none_detected":
		return "no customer impact was measured across the window."
	}
	return "customer impact is not measured."
}

// rcaSeverityIncidentBasis renders the INCIDENT severity's reasoning from policy
// inputs — environment, current end-to-end impact, corroboration, analysis
// maturity and recovery/residual state — never the circular "peak of the
// attached evidence". Generic across issue families.
func rcaSeverityIncidentBasis(sevIncident string, validation bool, impactSyn, impactRU, analysis string, observers, anomLanes int, outage bool, ra RecoveryAssessment) string {
	if validation {
		return "Validation scenario — production severity not applicable; simulated severity reflects the injected condition only."
	}
	var parts []string
	switch impactSyn {
	case "confirmed":
		parts = append(parts, "synthetic check failures")
	case "degraded":
		parts = append(parts, "synthetic check degradation")
	}
	switch impactRU {
	case "confirmed":
		parts = append(parts, "confirmed real-user impact")
	case "detected", "indicator_detected":
		parts = append(parts, "real-traffic impact indicators")
	}
	switch analysis {
	case "confirmed":
		parts = append(parts, "confirmed fault condition")
	case "probable":
		parts = append(parts, "probable fault, not yet independently confirmed")
	}
	if anomLanes >= 2 && observers >= 2 {
		parts = append(parts, fmt.Sprintf("corroborated across %d evidence classes and %d observers", anomLanes, observers))
	} else if outage {
		parts = append(parts, "errors measured in real traffic, so severity is not capped although one evidence source saw this")
	} else {
		parts = append(parts, "single uncorroborated evidence stream (severity capped)")
	}
	if ra.Service.State == "failed_validation" {
		parts = append(parts, "service recovery failed validation")
	}
	if ra.ResidualAfterComponent {
		parts = append(parts, "residual degradation persisted after component recovery")
	}
	if len(parts) == 0 {
		parts = append(parts, "no corroborated impact or fault evidence")
	}
	return strings.ToUpper(sevIncident) + " — " + strings.Join(parts, "; ") + "."
}

// ---- titles -----------------------------------------------------------------------------------

// rcaObservedCondition is what the evidence actually shows (RCA v2 §3.1): the
// observed kind that carries the leading template's satisfied clauses (else the
// dominant anomalous kind), and where it was seen. It never names a clause that
// was not observed. Empty Label → no anomalous evidence to name.
type rcaObservedCondition struct {
	Kind       string // engine kind of the observed condition
	Label      string // "Interface metric anomaly"
	Where      string // "cedge-60-07ae8615 (4 interfaces)" — the object, not a service
	Device     string // the device the condition concentrates on ("" when none)
	Interfaces int    // distinct interfaces on Device carrying the condition
}

// Phrase renders "<Label> on <Where>" (or the label alone).
func (c rcaObservedCondition) Phrase() string {
	if c.Where == "" {
		return c.Label
	}
	return c.Label + " on " + c.Where
}

// rcaPlural returns "" for one and "s" otherwise.
func rcaPlural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// buildObservedCondition derives the observed condition from the attached
// anomalous evidence and the leading template's satisfied clauses.
func buildObservedCondition(hb rcaHypBlob, scope rcaReportScope, anomalous []map[string]any) rcaObservedCondition {
	counts := map[string]int{}
	// direct: observations of the kind that did NOT arrive as a controller's
	// relayed statement (management plane). On a tie the device's own
	// observation names the case before a controller's report of it (tracker
	// 533: "Controller alarm on cedge-80" titled a configuration read).
	direct := map[string]int{}
	for _, sig := range anomalous {
		k := asString(sig["kind"])
		if k == "" || rcaIsStandingFindingKind(k) || asString(sig["modality_class"]) == "security" {
			continue // a standing finding or a security rule never names what broke
		}
		counts[k]++
		if asString(sig["modality_class"]) != "management_plane" {
			direct[k]++
		}
	}
	// better: more observations, then more direct ones; candidates are offered
	// in a fixed order (clause order, then alphabetical), so the first of an
	// exact tie wins and the pick is deterministic. Mirrored by the page's
	// observedConditionKind (rcaDocument.ts).
	pick, best, bestDirect := "", 0, 0
	offer := func(k string) {
		if n := counts[k]; n > best || (n == best && n > 0 && direct[k] > bestDirect) {
			pick, best, bestDirect = k, n, direct[k]
		}
	}
	if len(hb.Ranking.Hypotheses) > 0 {
		for _, clause := range hb.Ranking.Hypotheses[0].Satisfied {
			for _, alt := range strings.Split(clause, "|") {
				offer(strings.TrimSpace(alt))
			}
		}
	}
	if pick == "" {
		keys := make([]string, 0, len(counts))
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			offer(k)
		}
	}
	if pick == "" {
		return rcaObservedCondition{}
	}
	c := rcaObservedCondition{Kind: pick, Label: noclabel.Kind(pick)}
	// Where: the device the condition concentrates on, with its interfaces.
	devSigs := map[string]int{}
	devIfs := map[string]map[string]bool{}
	for _, sig := range anomalous {
		if asString(sig["kind"]) != pick {
			continue
		}
		eid := asString(sig["entity_id"])
		dev := ""
		switch asString(sig["entity_type"]) {
		case "interface":
			if d, ifn, ok := strings.Cut(eid, ":"); ok && d != "" {
				dev = d
				if devIfs[dev] == nil {
					devIfs[dev] = map[string]bool{}
				}
				devIfs[dev][ifn] = true
			}
		case "device":
			dev = eid
		}
		if dev != "" {
			devSigs[dev]++
		}
	}
	devs := make([]string, 0, len(devSigs))
	for d := range devSigs {
		devs = append(devs, d)
	}
	sort.Slice(devs, func(i, j int) bool {
		if devSigs[devs[i]] != devSigs[devs[j]] {
			return devSigs[devs[i]] > devSigs[devs[j]]
		}
		return devs[i] < devs[j]
	})
	switch {
	case len(devs) > 0:
		c.Device = devs[0]
		c.Interfaces = len(devIfs[c.Device])
		c.Where = noclabel.Entity(c.Device)
		if c.Interfaces > 0 {
			c.Where += fmt.Sprintf(" (%d interface%s)", c.Interfaces, rcaPlural(c.Interfaces))
		}
		if n := len(devs) - 1; n > 0 {
			c.Where += fmt.Sprintf(" and %d more device%s", n, rcaPlural(n))
		}
	case len(scope.Devices) > 0:
		c.Device = scope.Devices[0]
		c.Where = noclabel.Entity(c.Device)
	}
	return c
}

// buildRcaTitle: evidence-based, deterministic, service-name-first (§2), and —
// RCA v2 §3.1 — the title names the OBSERVED condition. Only a fully satisfied
// signature (no required clause missing) may title the report with its own
// condition; while the leading template still misses a required clause, the
// observed condition leads and the hypothesis is a suffix:
//
//	"Interface metric anomaly on cedge-60-07ae8615 (4 interfaces) — possible local link fault"
//
// Returns (title, subtitle, problemNoun) — problemNoun feeds the management
// summary ("a condition of “interface metric anomaly”").
func buildRcaTitle(hb rcaHypBlob, topHyp, incident string, scope rcaReportScope, laneAnomalous map[string]int, anomalous []map[string]any, changes []rcaCloudChange) (string, string, string) {
	service := ""
	if len(scope.Services) > 0 {
		service = scope.Services[0]
	} else if len(scope.Targets) > 0 {
		service = noclabel.Entity(scope.Targets[0])
	}
	suffix := ""
	switch incident {
	case "recovered":
		suffix = " — recovered"
	case "no_longer_observed":
		// The window quiesced without recovery evidence — never claim recovery.
		suffix = " — no longer observed"
	}
	obs := buildObservedCondition(hb, scope, anomalous)
	// where: the named service first; otherwise the object the evidence is on.
	where := ""
	switch {
	case service != "":
		where = " on " + service
	case obs.Where != "":
		where = " on " + obs.Where
	}

	if topHyp != "" && topHyp != "undetermined" && strings.HasPrefix(topHyp, "sig.") {
		var top rcaHypEntry
		if len(hb.Ranking.Hypotheses) > 0 && hb.Ranking.Hypotheses[0].ID == topHyp {
			top = hb.Ranking.Hypotheses[0]
		}
		switch {
		case len(top.Missing) == 0:
			// Fully satisfied: the signature names the condition (factual, not
			// verdict-bearing — the badges carry certainty).
			t := noclabel.SignatureTitle(topHyp)
			noun := strings.ToLower(t)
			if service != "" {
				return t + " — " + service + suffix, "Leading hypothesis; see analysis state for certainty", noun
			}
			return t + where + suffix, "Leading hypothesis; see analysis state for certainty", noun
		case obs.Label != "" && !rcaNoRequiredClauseSatisfied(top):
			// A required clause is missing: the observation leads, the
			// hypothesis follows as "possible …".
			hyp := rcaMidSentence(noclabel.HypothesisTitle(top.ID, top.Title))
			return obs.Label + where + " — possible " + hyp + suffix,
				"The title names what was observed; the leading explanation is still missing required evidence",
				strings.ToLower(obs.Label)
		case obs.Label != "":
			return obs.Label + where + suffix,
				"The title names what was observed; no explanation has its required evidence",
				strings.ToLower(obs.Label)
		}
	}

	// No signature: describe the dominant anomalous evidence class factually.
	// "Network change" is permitted ONLY when an actual change event exists (§2).
	dominant, best := "", 0
	for _, lane := range rcaLaneOrder {
		if n := laneAnomalous[lane]; n > best {
			best, dominant = n, lane
		}
	}
	noun := map[string]string{
		"active_probe":     "active-check degradation",
		"passive_flow":     "traffic-flow anomaly",
		"control_plane":    "routing/link event cluster",
		"device_telemetry": "device-health anomaly",
		"management_plane": "controller-reported anomaly",
		"security":         "security finding",
	}[dominant]
	if dominant == "control_plane" && !rcaLaneHasRoutingOrLinkKind(anomalous, "control_plane") {
		noun = "device alarm" // §3.7: a generic alarm is not a routing/link event
	}
	if noun == "" {
		noun = "telemetry anomaly"
	}
	hasChange := false
	for _, c := range changes {
		if c.Attached {
			hasChange = true
			break
		}
	}
	adj := ""
	if incident == "recovered" {
		adj = "Transient "
	}
	title := adj + noun
	title = strings.ToUpper(title[:1]) + title[1:]
	if service != "" {
		title += " — " + service
	}
	if hasChange {
		title += " (cloud change in window)"
	}
	return title + suffix, "No fault signature matched — cause undetermined", noun
}

// ---- why / confirmation wording (§16) ------------------------------------------------------------

// rcaNonWitnessSentence (RCA v2 §3.7) says when attached anomalous evidence is
// NOT a witness for any clause of the leading template — a generic device alarm
// riding the control-plane lane next to a "local link fault" proves nothing
// about the link. Empty when every attached kind is one of the template's
// clause alternatives, or when there is no signature leader.
func rcaNonWitnessSentence(hb rcaHypBlob, anomalous []map[string]any) string {
	if len(hb.Ranking.Hypotheses) == 0 || !strings.HasPrefix(hb.Ranking.Hypotheses[0].ID, "sig.") {
		return ""
	}
	top := hb.Ranking.Hypotheses[0]
	clauseKinds := map[string]bool{}
	var needs []string
	for _, c := range append(append([]string(nil), top.Satisfied...), top.Missing...) {
		for _, alt := range strings.Split(c, "|") {
			clauseKinds[strings.TrimSpace(alt)] = true
		}
		needs = appendUnique(needs, rcaMidSentence(humanizeClause(c)))
	}
	var outside []string
	for _, s := range anomalous {
		k := asString(s["kind"])
		if k == "" || clauseKinds[k] || rcaIsStandingFindingKind(k) || asString(s["modality_class"]) == "security" {
			continue
		}
		outside = appendUnique(outside, rcaMidSentence(noclabel.Kind(k)))
	}
	if len(outside) == 0 {
		return ""
	}
	hyp := noclabel.HypothesisTitle(top.ID, top.Title)
	verb := "is"
	if len(outside) > 1 {
		verb = "are"
	}
	return fmt.Sprintf("The %s %s not evidence for the leading explanation (%s), which needs %s.",
		strings.Join(outside, " and the "), verb, hyp, strings.Join(needs, " and "))
}

func buildWhyWording(analysis string, hb rcaHypBlob, sig rcaSignalSummary, laneAnomalous map[string]int, anomalous []map[string]any) (whySusp string, whyNot []string, required string) {
	var lanes []string
	for _, l := range rcaLaneOrder {
		if laneAnomalous[l] > 0 {
			// §3.7: each lane is named by what actually rode it
			lanes = append(lanes, strings.ToLower(rcaLaneLabelIn(l, anomalous)))
		}
	}
	defer func() {
		if nw := rcaNonWitnessSentence(hb, anomalous); nw != "" {
			whySusp = strings.TrimSpace(whySusp + " " + nw)
		}
	}()
	switch {
	case len(lanes) == 1 && lanes[0] == "active checks" && sig.Probe != nil:
		whySusp = CountNoun(len(sig.Probe.AffectedVantages), "active-check source") + " reported degradation to the same target during an overlapping time window."
	case len(lanes) > 1:
		whySusp = fmt.Sprintf("Anomalies in %s align in the same time window and scope.", strings.Join(lanes, ", "))
	case len(lanes) == 1:
		whySusp = fmt.Sprintf("Anomalous %s evidence was observed in this window; no other evidence class corroborates yet.", lanes[0])
	default:
		whySusp = "No anomalous evidence is currently tied to this case."
	}
	if analysis != "confirmed" && len(hb.Ranking.Hypotheses) > 0 {
		whyNot = FriendlyReasons(hb.Ranking.Hypotheses[0].Verdict.Reasons)
	}
	if analysis != "confirmed" {
		if sig.Probe != nil && len(lanes) == 1 && lanes[0] == "active checks" {
			required = "Identify whether the checks failed during DNS, TCP, TLS, or HTTP; validate vantage independence; and compare the incident window against real-user traffic, load-balancer health, application errors, and network telemetry."
		} else {
			required = "Obtain an independent observation of the same fault from a second evidence class (routing/link state, traffic flow, device health, or an active check from an independent vantage)."
		}
	}
	return whySusp, whyNot, required
}

// ---- management summary (§3) -----------------------------------------------------------------------

// rcaMgmtWordCap is the management summary's word ceiling (130–160-word
// target). Over the cap, whole LOWER-PRIORITY sentences drop — never a
// mid-sentence truncation, never the what-happened / is-it-still-happening /
// impact sentences.
const rcaMgmtWordCap = 160

// rcaSummarySentence is one management-summary sentence with its trim priority.
type rcaSummarySentence struct {
	text      string
	protected bool // never dropped
	dropRank  int  // among unprotected sentences, HIGHER rank drops first
}

// rcaComposeSummary joins the sentences, enforcing the word cap by dropping
// unprotected sentences in deterministic priority order (highest dropRank
// first; ties drop the later sentence first). Returns the text and whether
// trimming occurred.
func rcaComposeSummary(sents []rcaSummarySentence, capWords int) (string, bool) {
	words := func() int {
		n := 0
		for _, s := range sents {
			if s.text != "" {
				n += len(strings.Fields(s.text))
			}
		}
		return n
	}
	trimmed := false
	for words() > capWords {
		drop := -1
		for i, s := range sents {
			if s.protected || s.text == "" {
				continue
			}
			if drop == -1 || s.dropRank >= sents[drop].dropRank {
				drop = i
			}
		}
		if drop == -1 {
			break // only protected sentences remain — never truncate mid-sentence
		}
		sents[drop].text = ""
		trimmed = true
	}
	var parts []string
	for _, s := range sents {
		if s.text != "" {
			parts = append(parts, s.text)
		}
	}
	return strings.Join(parts, " "), trimmed
}

func buildManagementSummary(problemNoun string, scope rcaReportScope, times rcaReportTimes, incident, analysis string, localized bool, impact, impactSyn, impactRealUser, monitoring string, decision rcaDecision, sig rcaSignalSummary, monitorWindow time.Duration, ra RecoveryAssessment, merge *rcaIncidentMerge) (string, bool) {
	// RCA v2 §3.8: never "the monitored service" without service-scope
	// evidence — the subject is the named service, else the object the evidence
	// is on, else the evidence itself.
	subject := "the observed components"
	switch {
	case len(scope.Services) > 0:
		subject = scope.Services[0]
	case len(scope.Targets) > 0:
		subject = noclabel.Entity(scope.Targets[0])
	case len(scope.Devices) == 1:
		subject = noclabel.Entity(scope.Devices[0])
	case len(scope.Devices) > 1:
		subject = fmt.Sprintf("%s and %d more device%s", noclabel.Entity(scope.Devices[0]), len(scope.Devices)-1, rcaPlural(len(scope.Devices)-1))
	}
	// Sentences are collected with their trim priority (length discipline):
	// what-happened / still-happening / impact are PROTECTED; the monitoring
	// tail drops first (rank 3), then cause status (2), then the decision (1).
	var sents []rcaSummarySentence
	addP := func(text string) {
		sents = append(sents, rcaSummarySentence{text: strings.TrimSpace(text), protected: true})
	}
	add := func(rank int, text string) {
		sents = append(sents, rcaSummarySentence{text: strings.TrimSpace(text), dropRank: rank})
	}
	// what happened + when
	when := times.FirstObserved
	if when == "" {
		when = times.WindowStart + " UTC"
	}
	src := "automated telemetry"
	if sig.Probe != nil && (sig.Probe.Failed > 0 || sig.Probe.Degraded > 0) {
		src = CountNoun(len(sig.Probe.AffectedVantages), "automated check")
		if len(sig.Probe.AffectedVantages) == 0 {
			src = "automated checks"
		}
	}
	addP(fmt.Sprintf("At %s, %s detected a condition of “%s” affecting %s.", when, src, orDefault(problemNoun, "telemetry anomaly"), subject))
	// still happening / duration. Component vs service recovery are stated
	// SEPARATELY (P1.2): a conflicting timeline is explained, never averaged.
	partial := ""
	if !times.RecoveredCaptured {
		if ra.Service.State == "partial" {
			partial = ra.Service.Basis
		} else if ra.Component.State == "partial" && ra.Service.State != "failed_validation" {
			partial = ra.Component.Basis
		}
	}
	switch {
	case partial != "":
		addP(partial)
		if incident == "active" && times.DurationBasis == "elapsed_still_active" && times.DurationMS > 0 {
			addP(fmt.Sprintf("The condition is ongoing (%s elapsed).", FmtDur(time.Duration(times.DurationMS)*time.Millisecond)))
		}
	case ra.ResidualAfterComponent && times.ComponentRecoveredAt != "" && !times.RecoveredCaptured && ra.residualScope() == "traffic":
		addP(fmt.Sprintf("A component recovered at %s, but traffic stayed away from its pre-incident level through %s — the incident entered residual degradation rather than full recovery, and recovery is not confirmed.",
			times.ComponentRecoveredAt, orDefault(times.LastAnomalous, "the end of the window")))
		if incident == "active" && times.DurationBasis == "elapsed_still_active" && times.DurationMS > 0 {
			addP(fmt.Sprintf("The condition is ongoing (%s elapsed).", FmtDur(time.Duration(times.DurationMS)*time.Millisecond)))
		}
	case ra.ResidualAfterComponent && times.ComponentRecoveredAt != "" && !times.RecoveredCaptured && ra.servicePresent:
		addP(fmt.Sprintf("A component recovered at %s, but end-to-end service checks continued failing through %s — the incident entered residual degradation rather than full recovery, and service recovery is not confirmed.",
			times.ComponentRecoveredAt, orDefault(times.LastAnomalous, "the end of the window")))
		if incident == "active" && times.DurationBasis == "elapsed_still_active" && times.DurationMS > 0 {
			addP(fmt.Sprintf("The condition is ongoing (%s elapsed).", FmtDur(time.Duration(times.DurationMS)*time.Millisecond)))
		}
	case ra.ResidualAfterComponent && times.ComponentRecoveredAt != "" && !times.RecoveredCaptured:
		// §3.8: no service-scope evidence took part — say what was seen on the
		// component, never "end-to-end service checks".
		addP(fmt.Sprintf("A recovery was observed on the affected component at %s, but anomalies on the same component continued through %s, so it is not recovered.",
			times.ComponentRecoveredAt, orDefault(times.LastAnomalous, "the end of the window")))
		if incident == "active" && times.DurationBasis == "elapsed_still_active" && times.DurationMS > 0 {
			addP(fmt.Sprintf("The condition is ongoing (%s elapsed).", FmtDur(time.Duration(times.DurationMS)*time.Millisecond)))
		}
	case times.RecoveredCaptured && times.DurationMS > 0:
		addP(fmt.Sprintf("The condition recovered after %s.", FmtDur(time.Duration(times.DurationMS)*time.Millisecond)))
	case incident == "no_longer_observed":
		last := times.LastAnomalous
		if last == "" {
			last = times.WindowEnd + " UTC"
		}
		addP(fmt.Sprintf("The anomaly was last observed at %s; no recovery evidence was captured, so recovery is NOT confirmed.", last))
	case incident == "recovered" || incident == "closed":
		addP("The condition is no longer observed; the exact recovery time was not captured.")
	case times.DurationBasis == "elapsed_still_active" && times.DurationMS > 0:
		addP(fmt.Sprintf("The condition is ongoing (%s elapsed).", FmtDur(time.Duration(times.DurationMS)*time.Millisecond)))
	default:
		addP("The condition is under observation.")
	}
	// merged source (P1): the merge and the surviving incident's ownership are
	// PROTECTED — a merged case's most load-bearing fact is that it no longer owns
	// its own lifecycle.
	if merge != nil {
		addP(merge.Statement)
	}
	// impact — ALWAYS telemetry-qualified (§3/§12); axes never conflated (P1.5)
	switch impact {
	case "confirmed":
		addP("Customer impact is confirmed by independent evidence, including real user traffic.")
	case "detected":
		if impactRealUser == "confirmed" || impactRealUser == "detected" {
			addP("Customer-impact indicators were detected but are not independently confirmed.")
		} else {
			// §5: synthetic checks model a representative transaction — they do
			// not prove real users failed the same one.
			addP("Synthetic path impact is confirmed; actual real-user impact was not confirmed because relevant real-traffic telemetry was insufficient.")
		}
	case "indicator_detected":
		addP("A real-traffic indicator was detected — traffic behaviour deviated from baseline — but actual customer impact is unconfirmed.")
	case "none_detected":
		addP("No customer impact was detected within available telemetry coverage.")
	case "not_observable":
		addP("Customer impact could not be assessed — impact telemetry coverage was unavailable or insufficient for this window.")
	default:
		if impactSyn == "none_detected" || impactRealUser == "none_detected" {
			// Partial coverage (P1.6): one axis observed cleanly, the other did
			// not cover the window — the covered axis is reported honestly, the
			// overall no-impact CLAIM is not made.
			addP("No impact signature appeared in the covered evidence, but impact-relevant coverage was incomplete for this window, so absence of customer impact is not established.")
		} else {
			addP("Customer impact is unknown.")
		}
	}
	// cause status — a confirmed FAULT is never called a confirmed ROOT CAUSE (P1.3)
	switch analysis {
	case "confirmed":
		if localized {
			add(2, "The fault condition is confirmed and the affected domain has been localized; the underlying root cause remains under investigation.")
		} else {
			add(2, "The fault condition is confirmed but not localized to a single object; the underlying root cause remains under investigation.")
		}
	case "probable":
		add(2, "A probable fault domain is identified, pending independent confirmation.")
	case "inconclusive":
		add(2, "The leading explanation was ruled out by contradicting evidence; the cause is currently inconclusive.")
	default:
		add(2, "The cause remains unconfirmed because independent evidence classes did not corroborate the observations.")
	}
	// decision + next. A merged source's decision IS the merge statement (already
	// added, protected) — avoid repeating it; state where work continues instead.
	if merge != nil {
		add(1, "Restoration, monitoring and ticketing continue on the surviving incident.")
		return rcaComposeSummary(sents, rcaMgmtWordCap)
	}
	add(1, fmt.Sprintf("Decision: %s — %s", decision.Decision, decision.Reason))
	switch {
	case monitoring == "active":
		add(3, fmt.Sprintf("Monitoring is active until %s, with automatic escalation if the condition recurs or customer-impact evidence appears.", times.MonitoringUntil))
	case monitoring == MonitoringCompleted:
		add(3, "The post-recovery monitoring window has completed without recurrence, with the affected devices answering throughout.")
	case monitoring == MonitoringRecurred:
		add(3, "The condition recurred inside the post-recovery monitoring window.")
	case monitoring == MonitoringNotVerified:
		add(3, "The post-recovery monitoring window has ended; whether the condition stayed clear is not verified.")
	case incident == "recovered" || incident == "recovering":
		add(3, fmt.Sprintf("A %s monitoring window follows recovery, with automatic escalation if the condition recurs or customer-impact evidence appears.", FmtDur(monitorWindow)))
	default:
		add(3, "Escalation follows the policy thresholds stated in the decision section.")
	}
	return rcaComposeSummary(sents, rcaMgmtWordCap)
}

// ---- NOC quick-read (§4) ----------------------------------------------------------------------------------

func buildNocQuickRead(incident, recovery, analysis, impact, impactSyn, impactRU, ticket, monitoring string, times rcaReportTimes, scope rcaReportScope, sig rcaSignalSummary, coverage []rcaEvidenceLane, own Ownership, actions []rcaAction, ra RecoveryAssessment, merge *rcaIncidentMerge) []rcaKV {
	var kv []rcaKV
	// A merged source's quick-read leads with the merge: source-case lifecycle,
	// the surviving incident, and where operational ownership now lives (P1).
	if merge != nil {
		survivor := "unresolved"
		if merge.SurvivorResolved {
			survivor = merge.SurvivingDisplayID
		}
		kv = append(kv,
			rcaKV{K: "Incident state", V: "Merged into " + survivor},
			rcaKV{K: "Surviving incident", V: survivor},
			rcaKV{K: "Operational ownership", V: "Surviving incident owns lifecycle, monitoring, ticketing and restoration"},
		)
	} else {
		kv = append(kv, rcaKV{K: "Incident", V: strings.ReplaceAll(incident, "_", " ")})
	}
	kv = append(kv, rcaKV{K: "Recovery", V: strings.ReplaceAll(recovery, "_", " ")})
	// Recovery BY SCOPE (P1.1) — the NOC sees component vs service recovery as
	// separate rows, never one blended state.
	if ra.Component.State != "not_applicable" {
		v := strings.ReplaceAll(ra.Component.State, "_", " ")
		if ra.Component.At != "" {
			v += " at " + ra.Component.At
		}
		kv = append(kv, rcaKV{K: "Component recovery", V: v})
	}
	if ra.Service.State != "not_applicable" {
		v := strings.ReplaceAll(ra.Service.State, "_", " ")
		if ra.Service.At != "" {
			v += " at " + ra.Service.At
		}
		kv = append(kv, rcaKV{K: "Service recovery", V: v})
	}
	if ra.Traffic.State != "not_applicable" {
		v := strings.ReplaceAll(ra.Traffic.State, "_", " ")
		if ra.Traffic.State == "explicitly_confirmed" {
			v = "back to its pre-incident level"
		}
		if ra.Traffic.At != "" {
			v += " at " + ra.Traffic.At
		}
		kv = append(kv, rcaKV{K: "Traffic", V: v + " (indicator)"})
	}
	if ra.Service.State == "not_applicable" && ra.Confirmed {
		// The faults recovered and no end-to-end check took part: the NOC
		// must not read silence about the service as restoration (RCA v3 R2).
		kv = append(kv, rcaKV{K: "Service recovery", V: "not verified (no end-to-end check)"})
	}
	ticketV := strings.ReplaceAll(ticket, "_", " ")
	if merge != nil {
		if merge.SurvivorResolved {
			ticketV = "Managed by surviving incident " + merge.SurvivingDisplayID
		} else {
			ticketV = "Transferred — surviving incident unresolved"
		}
	}
	kv = append(kv,
		rcaKV{K: "Analysis", V: analysis},
		rcaKV{K: "Impact", V: strings.ReplaceAll(impact, "_", " ")},
		rcaKV{K: "Synthetic impact", V: strings.ReplaceAll(impactSyn, "_", " ")},
		rcaKV{K: "Real-user impact", V: strings.ReplaceAll(impactRU, "_", " ")},
		rcaKV{K: "Ticket", V: ticketV},
	)
	if times.FirstObserved != "" {
		kv = append(kv, rcaKV{K: "First observed", V: times.FirstObserved})
	}
	if times.LastAnomalous != "" {
		kv = append(kv, rcaKV{K: "Last anomalous", V: times.LastAnomalous})
	}
	if times.RecoveredCaptured {
		kv = append(kv, rcaKV{K: "Recovered at", V: times.RecoveredAt})
	} else if incident == "no_longer_observed" {
		kv = append(kv, rcaKV{K: "Recovered at", V: "Not confirmed — the reports stopped; no recovery evidence"})
	} else if incident == "recovered" || incident == "closed" {
		kv = append(kv, rcaKV{K: "Recovered at", V: "Not captured"})
	}
	if times.DurationBasis == "single_observation" {
		kv = append(kv, rcaKV{K: "Duration", V: "Single failed observation — exact duration unknown"})
	}
	if times.DurationMS > 0 {
		basis := map[string]string{
			"to_recovery": "", "elapsed_still_active": " (elapsed, still active)",
			"to_last_observation": " (to last observation)",
		}[times.DurationBasis]
		kv = append(kv, rcaKV{K: "Duration", V: FmtDur(time.Duration(times.DurationMS)*time.Millisecond) + basis})
	}
	if times.MonitoringUntil != "" {
		label := times.MonitoringUntil
		switch monitoring {
		case MonitoringCompleted:
			label += " (completed, no recurrence)"
		case MonitoringRecurred:
			label += " (recurred)"
		case MonitoringNotVerified:
			label += " (ended, not verified)"
		}
		kv = append(kv, rcaKV{K: "Monitoring until", V: label})
	}
	if len(scope.Services) > 0 {
		kv = append(kv, rcaKV{K: "Service / application", V: strings.Join(scope.Services, ", ")})
	}
	if scope.ServiceClassification != "" {
		kv = append(kv, rcaKV{K: "Service classification", V: scope.ServiceClassification})
	}
	if len(scope.Targets) > 0 {
		kv = append(kv, rcaKV{K: "Affected targets", V: strings.Join(firstN(scope.Targets, 4), ", ")})
	}
	if len(scope.Regions) > 0 {
		kv = append(kv, rcaKV{K: "Regions", V: strings.Join(scope.Regions, ", ")})
	}
	if sig.Probe != nil {
		kv = append(kv, rcaKV{K: "Check results", V: rcaProbeResultsText(sig.Probe)})
		if len(sig.Probe.AffectedVantages) > 0 {
			// "Reporting sources", not "vantages": this is the raw observer list
			// (may include collectors like `api`); the evidence-accounting block
			// carries the classified vantage/collector/unknown split.
			kv = append(kv, rcaKV{K: "Reporting sources", V: strings.Join(sig.Probe.AffectedVantages, ", ")})
		}
		if len(sig.Probe.FailureStages) > 0 {
			// §7: packet loss / latency are SYMPTOMS, never protocol stages.
			var stages, symptoms []string
			for _, v := range sig.Probe.FailureStages {
				switch strings.ToLower(v) {
				case "packet loss", "latency high", "timeout", "response-time change":
					symptoms = append(symptoms, v)
				default:
					stages = append(stages, v)
				}
			}
			if len(stages) > 0 {
				kv = append(kv, rcaKV{K: "Failure stages", V: strings.Join(stages, ", ")})
			}
			if len(symptoms) > 0 {
				kv = append(kv, rcaKV{K: "Failure symptoms", V: strings.Join(symptoms, ", ")})
			}
			_ = []string{}
		}
	}
	kv = append(kv, rcaKV{K: "Peak severity", V: sig.PeakSeverity})
	var present, absent []string
	for _, l := range coverage {
		switch {
		case l.Availability == "available" && l.Coverage == "partial":
			present = append(present, l.Label+" (partial)")
		case l.Availability == "available":
			present = append(present, l.Label)
		default:
			absent = append(absent, l.Label)
		}
	}
	if len(present) > 0 {
		kv = append(kv, rcaKV{K: "Evidence present", V: strings.Join(present, ", ")})
	}
	if len(absent) > 0 {
		kv = append(kv, rcaKV{K: "Evidence missing", V: strings.Join(absent, ", ")})
	}
	kv = append(kv, rcaKV{K: "Triage owner", V: own.TriageOwner})
	if own.TechnicalOwner != "" {
		kv = append(kv, rcaKV{K: "Technical owner", V: own.TechnicalOwner})
	}
	if own.ExternalCandidate != "" {
		kv = append(kv, rcaKV{K: "External provider", V: own.ExternalCandidate + " (candidate — " + strings.ReplaceAll(own.Demarcation, "_", " ") + ")"})
	}
	if len(actions) > 0 {
		v := actions[0].Action
		if actions[0].OperationalPriority != "" {
			v = "[" + actions[0].OperationalPriority + "] " + v
		}
		kv = append(kv, rcaKV{K: "Next action", V: v})
	}
	return kv
}

func firstN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// rcaProbeResultsText says what the case's check results were — failed and
// degraded counted apart, never a rate (the rows are anomalies, not every run).
func rcaProbeResultsText(p *rcaProbeSummary) string {
	var parts []string
	if p.Failed > 0 {
		parts = append(parts, countOf(p.Failed, "failed result"))
	}
	if p.Degraded > 0 {
		parts = append(parts, countOf(p.Degraded, "degraded result"))
	}
	if len(parts) == 0 {
		return "none failed or degraded"
	}
	return strings.Join(parts, " · ")
}
