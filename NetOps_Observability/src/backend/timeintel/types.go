// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package timeintel is the pure core of RCA Time Intelligence (Incident Time
// Decomposition): it turns an incident's lifecycle events into source-attributed,
// honestly-incomplete time-phase metrics and a "where did the time go" driver.
//
// Product principle (owner): this is NOT a "MTTR dashboard" and NEVER claims
// "Correlix cut MTTR 80%". It decomposes every incident into measurable phases and
// shows exactly WHERE time was saved or lost — detection, correlation, root-domain
// isolation (MTTI, the differentiator), owner identification, evidence readiness,
// acknowledgement, mitigation, recovery, resolution.
//
// Honesty rules (hard): a missing start/end event yields an INCOMPLETE metric (named
// missing event), never a bogus zero. An inferred timestamp (e.g. impact-start
// inferred from the earliest customer-impacting signal) flags the metric is_inferred
// and propagates the lowest constituent confidence. Pure stdlib; no DB, no I/O.
package timeintel

import "time"

// EventType is a point on the incident lifecycle. The set mirrors the
// detect→respond→recover lifecycle with post-incident learning.
type EventType string

const (
	EvImpactStarted        EventType = "impact_started"
	EvFirstSignal          EventType = "first_signal"
	EvDetected             EventType = "detected"
	EvCorrelationStarted   EventType = "correlation_started"
	EvCorrelationCompleted EventType = "correlation_completed"
	EvRcaCandidate         EventType = "rca_candidate_generated"
	EvRootDomainIdentified EventType = "root_domain_identified"
	EvOwnerIdentified      EventType = "owner_identified"
	EvEvidenceReady        EventType = "evidence_ready"
	EvTicketCreated        EventType = "ticket_created"
	EvAcknowledged         EventType = "acknowledged"
	EvMitigationStarted    EventType = "mitigation_started"
	EvMitigated            EventType = "mitigated"
	EvRecovered            EventType = "recovered"
	EvResolved             EventType = "resolved"
	EvClosed               EventType = "closed"
	EvPostmortemCompleted  EventType = "postmortem_completed"

	// Telemetry outage boundaries (governance policy 5). Correlix stamps them
	// ONLY from the case's reconciled recovery (rca.CaseRecoveryOf), never from
	// a window end, and no operator or import can set them: the operator's
	// times stay on impact_started / recovered, a separate family.
	//
	// EvFirstObserved is the first qualifying anomaly: the telemetry onset.
	EvFirstObserved EventType = "first_observed"
	// EvServiceRestored: incident-level recovery confirmed AND verified end to
	// end (an end-to-end check that failed was seen to recover).
	EvServiceRestored EventType = "service_restored"
	// EvComponentRecovered: the failed components were seen to recover. It
	// bounds the component outage, never the service's.
	EvComponentRecovered EventType = "component_recovered"
	// EvLastObserved is the last anomalous evidence of a closed case that has
	// no measured recovery. It is a fact about observation, never a recovery,
	// and no metric ends on it.
	EvLastObserved EventType = "last_observed"
)

// TimestampSource records HOW a lifecycle timestamp was obtained — central to the
// honesty bar: an inferred or synthetic stamp must never read as ground truth.
type TimestampSource string

const (
	SrcObserved    TimestampSource = "observed"     // measured directly (signal/engine)
	SrcInferred    TimestampSource = "inferred"     // derived/approximated (e.g. impact from earliest signal)
	SrcUserEntered TimestampSource = "user_entered" // a human typed it (audited)
	SrcITSM        TimestampSource = "itsm"         // from ServiceNow/Jira/PagerDuty/Slack
	SrcSynthetic   TimestampSource = "synthetic"    // generated (lab/test)
	SrcImported    TimestampSource = "imported"     // backfilled from an external system
)

// MetricName is a decomposed time phase. MTBF/MTTF are reliability rollups computed
// separately (over many incidents), not per-incident phases.
type MetricName string

const (
	MetricTTD           MetricName = "ttd"            // time to detect:        detected − impact_started
	MetricTTC           MetricName = "ttc"            // time to correlate:     correlation_completed − first_signal
	MetricTTI           MetricName = "tti"            // time to ISOLATE:        root_domain_identified − first_signal  (the differentiator)
	MetricTTE           MetricName = "tte"            // time to evidence:      evidence_ready − first_signal
	MetricTTA           MetricName = "tta"            // time to acknowledge:   acknowledged − ticket_created
	MetricTTM           MetricName = "ttm"            // time to mitigate:      mitigated − detected
	MetricTTRRecovery   MetricName = "ttr_recovery"   // recovered − impact_started (operator / ITSM times; P5-4 separates it)
	MetricTTRResolution MetricName = "ttr_resolution" // closed − impact_started
	// The telemetry MTTR family (governance policy 5): from the qualifying
	// onset to a reconciled recovery of the right scope. No inferred start,
	// no window end.
	MetricTTRService   MetricName = "ttr_service"   // service_restored − first_observed
	MetricTTRComponent MetricName = "ttr_component" // component_recovered − first_observed
)

// AllMetrics is the canonical compute order (detect → … → resolve).
var AllMetrics = []MetricName{
	MetricTTD, MetricTTC, MetricTTI, MetricTTE, MetricTTA, MetricTTM, MetricTTRRecovery, MetricTTRResolution,
	MetricTTRService, MetricTTRComponent,
}

// EventStamp is one resolved lifecycle timestamp with its provenance.
type EventStamp struct {
	At         time.Time       `json:"at"`
	Source     TimestampSource `json:"timestamp_source"`
	Confidence float64         `json:"confidence"` // 0..1; 1 = certain
	// Kind says how the time was measured (provenance.go); with Source it
	// decides the stamp's provenance class.
	Kind MeasurementKind `json:"measurement_kind,omitempty"`
	// Actor is who entered a user_entered time (the audited operator).
	Actor string `json:"actor,omitempty"`
}

// Lifecycle is the best-known stamp per event type for one incident (the latest /
// highest-trust per type is resolved upstream before calculation).
type Lifecycle map[EventType]EventStamp

// TimeMetric is one computed phase. An INCOMPLETE metric (Complete=false) names the
// MissingEvent and carries no duration — never a fabricated zero.
type TimeMetric struct {
	Name       MetricName `json:"metric_name"`
	Complete   bool       `json:"complete"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	DurationMs int64      `json:"duration_ms"` // meaningful only when Complete
	StartEvent EventType  `json:"start_event_type"`
	EndEvent   EventType  `json:"end_event_type"`
	Confidence float64    `json:"confidence"`
	IsInferred bool       `json:"is_inferred"`
	// StartSource / EndSource say how each end was obtained (RCA v3 R2c):
	// IsInferred cannot tell an inferred start (the first signal standing in for
	// impact — an observed time) from an inferred END (the case window closing —
	// not a measured recovery). Empty on rows computed before they existed.
	StartSource TimestampSource `json:"start_source,omitempty"`
	EndSource   TimestampSource `json:"end_source,omitempty"`
	// StartClass / EndClass are the provenance classes of the two ends
	// (governance policy 5, provenance.go ClassOf). Empty on older rows.
	StartClass         ProvenanceClass `json:"start_class,omitempty"`
	EndClass           ProvenanceClass `json:"end_class,omitempty"`
	BlockedBy          string          `json:"blocked_by,omitempty"`    // why incomplete (human hint)
	MissingEvent       string          `json:"missing_event,omitempty"` // the absent lifecycle event
	CalculatedAt       time.Time       `json:"calculated_at"`
	CalculationVersion string          `json:"calculation_version"`
}

// TimeLossDriver is the incident's CURRENT BOTTLENECK — the earliest incomplete
// lifecycle phase (per-incident), or the most common bottleneck across a window
// (fleet "top time-loss phase"). Phase-consistent by construction: a later phase
// (e.g. provider_repair) can never be the bottleneck while an earlier one (evidence,
// ticket, acknowledgement) is still unmet — which is the contradiction this replaces.
type TimeLossDriver string

const (
	DriverResolved        TimeLossDriver = "resolved"               // closed — no open bottleneck
	DriverDetection       TimeLossDriver = "detection"              // not yet detected (rare)
	DriverCorrelation     TimeLossDriver = "correlation"            // signals not yet correlated
	DriverRootIsolation   TimeLossDriver = "root_isolation"         // root domain/seam not yet isolated
	DriverOwnerAssignment TimeLossDriver = "owner_assignment"       // owner not yet assigned
	DriverEvidence        TimeLossDriver = "evidence_bundle"        // evidence bundle not yet ready
	DriverTicketCreation  TimeLossDriver = "ticket_creation"        // ticket/escalation not yet created
	DriverAcknowledgement TimeLossDriver = "acknowledgement"        // ticket not yet acknowledged
	DriverProviderRepair  TimeLossDriver = "provider_repair"        // acknowledged; provider repair clock
	DriverMitigation      TimeLossDriver = "mitigation"             // acknowledged; mitigation in progress
	DriverRecovery        TimeLossDriver = "recovery"               // mitigated; awaiting recovery signal
	DriverClosure         TimeLossDriver = "closure"                // recovered; awaiting ticket closure
	DriverWorkflow        TimeLossDriver = "workflow_not_connected" // ITSM/recovery evidence not connected
	DriverUnknown         TimeLossDriver = "unknown"
)
