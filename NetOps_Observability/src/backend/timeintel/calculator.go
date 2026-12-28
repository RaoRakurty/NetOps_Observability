// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"strings"
	"time"
)

// metricDef declares a phase as a (start,end) pair of lifecycle events. impactFallback
// metrics may fall back to first_signal for a missing impact_started — an INFERENCE,
// flagged is_inferred (the earliest customer-impacting signal stands in for the
// unobservable true impact onset).
type metricDef struct {
	name           MetricName
	start, end     EventType
	impactFallback bool // start defaults to first_signal (inferred) when impact_started is absent
}

// metricDefs encodes the canonical formulas (owner spec). Note the deliberate
// distinctions the tests guard: TTA is ticket_created→acknowledged (NOT impact→ack);
// TTC is first_signal→correlation_completed; TTI is first_signal→root_domain_identified;
// recovery (→recovered) and resolution (→closed) are SEPARATE metrics.
var metricDefs = []metricDef{
	{MetricTTD, EvImpactStarted, EvDetected, true},
	{MetricTTC, EvFirstSignal, EvCorrelationCompleted, false},
	{MetricTTI, EvFirstSignal, EvRootDomainIdentified, false},
	{MetricTTE, EvFirstSignal, EvEvidenceReady, false},
	{MetricTTA, EvTicketCreated, EvAcknowledged, false},
	{MetricTTM, EvDetected, EvMitigated, false},
	{MetricTTRRecovery, EvImpactStarted, EvRecovered, true},
	{MetricTTRResolution, EvImpactStarted, EvClosed, true},
	{MetricTTRService, EvFirstObserved, EvServiceRestored, false},
	{MetricTTRComponent, EvFirstObserved, EvComponentRecovered, false},
}

// ComputeTimeMetrics decomposes one incident's lifecycle into phase metrics. It is
// pure and idempotent: same lifecycle + version → identical output (CalculatedAt is
// the only time-varying field, taken from `now`). A missing start/end yields an
// INCOMPLETE metric naming the missing event — never a bogus zero. is_inferred and
// the minimum constituent confidence propagate from the constituent stamps.
func ComputeTimeMetrics(lc Lifecycle, version string, now time.Time) []TimeMetric {
	out := make([]TimeMetric, 0, len(metricDefs))
	for _, d := range metricDefs {
		m := TimeMetric{
			Name: d.name, StartEvent: d.start, EndEvent: d.end,
			Confidence: 1, CalculatedAt: now, CalculationVersion: version,
		}

		start, hasStart := lc[d.start]
		// impact_started inference: stand in the earliest customer-impacting signal,
		// flagged inferred. The metric's start_event stays impact_started (what it MEANS).
		if !hasStart && d.impactFallback {
			if fs, ok := lc[EvFirstSignal]; ok {
				start = EventStamp{At: fs.At, Source: SrcInferred, Confidence: fs.Confidence}
				hasStart = true
			}
		}
		end, hasEnd := lc[d.end]

		if !hasStart {
			m.MissingEvent = string(d.start)
			m.BlockedBy = "missing " + string(d.start)
			out = append(out, m)
			continue
		}
		if !hasEnd {
			m.MissingEvent = string(d.end)
			m.BlockedBy = "missing " + string(d.end)
			s := start.At
			m.StartedAt = &s
			m.StartSource = start.Source
			m.StartClass = classOfStamp(d.start, start)
			out = append(out, m)
			continue
		}

		s, e := start.At, end.At
		m.Complete = true
		m.StartedAt = &s
		m.EndedAt = &e
		// Clamp negatives to 0: clock skew / out-of-order stamps must not produce a
		// negative "duration" (which would read as nonsense), but we keep the metric
		// complete and let confidence/source carry the uncertainty.
		dur := e.Sub(s)
		if dur < 0 {
			dur = 0
		}
		m.DurationMs = dur.Milliseconds()
		m.IsInferred = start.Source == SrcInferred || end.Source == SrcInferred
		m.StartSource, m.EndSource = start.Source, end.Source
		m.StartClass, m.EndClass = classOfStamp(d.start, start), classOfStamp(d.end, end)
		m.Confidence = min(start.Confidence, end.Confidence)
		out = append(out, m)
	}
	return out
}

// classOfStamp is a stamp's provenance class (provenance.go ClassOf).
func classOfStamp(ev EventType, st EventStamp) ProvenanceClass {
	return ClassOf(ev, st.Source, MeasurementRef{Kind: st.Kind, Actor: st.Actor})
}

// DriverContext carries the RCA facts the bottleneck walk needs beyond raw stamps:
// whether evidence is still gated, who owns the implicated seam, and whether an ITSM
// workflow is connected (so we can say "workflow required" instead of inventing a
// ticket phase that can't progress).
type DriverContext struct {
	EvidenceMissing   bool   // RCA evidence policy unsatisfied (evidence_missing non-empty)
	Owner             string // customer | isp | cloud_provider | saas | carrier | sdwan_vendor | unknown | ...
	WorkflowConnected bool   // an ITSM workflow is linked (false today — #78 not wired)
	// Fault is the case's Fault claim: confirmed, suspected or observed. Only a confirmed fault is
	// said to be isolated or owned by a party; the report of the same case says no more either.
	Fault string
}

// unconfirmed says how far the fault of the case is proven, or "" when it is confirmed.
func (c DriverContext) unconfirmed() string {
	switch c.Fault {
	case "confirmed":
		return ""
	case "suspected":
		return "A fault is suspected; its place is not verified"
	}
	return "No fault is established; the case holds events and checks only"
}

// ownerLabel renders a seam owner for operator-facing copy (never lowercase raw).
func ownerLabel(owner string) string {
	switch strings.ToLower(strings.TrimSpace(owner)) {
	case "isp", "carrier", "wan_provider", "provider":
		return "ISP"
	case "sdwan_vendor":
		return "SD-WAN provider"
	case "cloud_provider":
		return "Cloud provider"
	case "saas":
		return "SaaS provider"
	case "app_team":
		return "Application team"
	case "netops", "network_ops", "colo_provider":
		return "Network"
	case "", "unknown":
		return "Owner"
	default:
		words := strings.Fields(strings.ReplaceAll(strings.ToLower(owner), "_", " "))
		for i, w := range words {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
		return strings.Join(words, " ")
	}
}

// DeriveCurrentBottleneck walks the incident lifecycle in order and returns the
// EARLIEST incomplete phase as the current bottleneck, with operator-facing copy.
// This is phase-consistent: provider_repair is reported ONLY once the seam is
// isolated, evidence is ready, the ticket is created AND acknowledged — never before
// (the contradiction the old largest-segment/override logic produced).
func DeriveCurrentBottleneck(lc Lifecycle, ctx DriverContext) (TimeLossDriver, string) {
	has := func(ev EventType) bool { _, ok := lc[ev]; return ok }
	provider := isProviderOwner(ctx.Owner)
	who := ownerLabel(ctx.Owner)

	if has(EvClosed) {
		return DriverResolved, "Incident resolved and closed."
	}
	if !has(EvFirstSignal) {
		return DriverUnknown, "Insufficient lifecycle data to locate the bottleneck."
	}
	if !has(EvRootDomainIdentified) {
		return DriverRootIsolation, "No fault is named yet — correlating evidence to localise it."
	}
	if !has(EvOwnerIdentified) {
		if s := ctx.unconfirmed(); s != "" {
			return DriverOwnerAssignment, s + ". No owner is named."
		}
		return DriverOwnerAssignment, "Root domain isolated; owner assignment pending."
	}
	if ctx.EvidenceMissing || !has(EvEvidenceReady) {
		if s := ctx.unconfirmed(); s != "" {
			return DriverEvidence, s + ". Confirming a fault needs more evidence."
		}
		if provider {
			return DriverEvidence, who + "-owned seam isolated; provider escalation is waiting on evidence readiness."
		}
		return DriverEvidence, "Root domain isolated; evidence bundle pending."
	}
	// Evidence is ready. Everything past here is ITSM/workflow — if no workflow is
	// connected, say so honestly rather than invent a ticket phase that can't move.
	rec, recovered := lc[EvRecovered]
	if !recovered {
		// No operator or ITSM recovery: say what the telemetry says. A verified
		// service restoration reads "Service recovered"; a closed case with no
		// measured recovery reads "No longer observed", never recovered
		// (recoveredPrefix keys off the inferred source).
		if st, ok := lc[EvServiceRestored]; ok {
			rec, recovered = st, true
		} else if st, ok := lc[EvLastObserved]; ok {
			rec, recovered = st, true
		}
	}
	if !has(EvTicketCreated) {
		if !ctx.WorkflowConnected {
			if recovered {
				// The engine already answered "did the service come back" (a closed
				// window, source=inferred — see DeriveLifecycle's v2 mapping), so
				// claiming recovery evidence is missing would be false. What is
				// genuinely outstanding is the ticket and its closure.
				return DriverClosure, recoveredPrefix(rec) + " — ticket creation and closure require ServiceNow, Jira, PagerDuty or operator workflow evidence."
			}
			return DriverWorkflow, "Evidence bundle ready; ticket, recovery and closure require ServiceNow, Jira, PagerDuty or operator workflow evidence."
		}
		if provider {
			return DriverTicketCreation, "Evidence bundle is ready; waiting for provider ticket creation."
		}
		return DriverTicketCreation, "Evidence bundle is ready; waiting for ticket creation."
	}
	if !has(EvAcknowledged) {
		if provider {
			return DriverAcknowledgement, "Provider ticket created; waiting for carrier acknowledgement."
		}
		return DriverAcknowledgement, "Ticket created; waiting for owner acknowledgement."
	}
	if !has(EvMitigated) && !recovered {
		if provider && ctx.unconfirmed() != "" {
			return DriverProviderRepair, "The provider acknowledged the ticket; its repair is now the limiting phase."
		}
		if provider {
			return DriverProviderRepair, who + "-owned seam isolated; the provider repair clock is now the limiting phase."
		}
		return DriverMitigation, "Acknowledged; mitigation in progress."
	}
	if !recovered {
		if !ctx.WorkflowConnected {
			return DriverWorkflow, "Mitigation recorded; a service recovery signal is required to confirm recovery."
		}
		return DriverRecovery, "Mitigated; awaiting a service recovery signal."
	}
	if !has(EvClosed) {
		if rec.Source == SrcInferred {
			return DriverClosure, recoveredPrefix(rec) + " — awaiting ticket closure."
		}
		return DriverClosure, "Service recovered; waiting for ticket closure."
	}
	return DriverResolved, "Incident resolved and closed."
}

// recoveredPrefix renders the recovery half of a closure-phase message, NAMING the
// source when the stamp was inferred by the engine rather than confirmed by a
// workflow. The honesty rule (types.go) applies to copy as much as to the metric:
// an operator must never read a proxy as a measurement.
func recoveredPrefix(rec EventStamp) string {
	if rec.Source == SrcInferred {
		return "No longer observed (case closed; recovery not measured)"
	}
	return "Service recovered"
}

// providerOwners are seam owners outside the customer's repair control — once the
// owner is identified as one of these and the service has not recovered, the
// remaining time is provider repair, not Correlix or operator delay.
func isProviderOwner(owner string) bool {
	switch strings.ToLower(strings.TrimSpace(owner)) {
	case "isp", "carrier", "cloud_provider", "saas", "sdwan_vendor", "colo_provider", "wan_provider", "provider":
		return true
	}
	return false
}

// DeriveTimeLossDriver is the phase-consistent bottleneck (kept name for callers).
// It is exactly DeriveCurrentBottleneck — the per-incident current bottleneck, which
// the fleet rollup also aggregates as its "top time-loss phase".
func DeriveTimeLossDriver(lc Lifecycle, ctx DriverContext) (TimeLossDriver, string) {
	return DeriveCurrentBottleneck(lc, ctx)
}
