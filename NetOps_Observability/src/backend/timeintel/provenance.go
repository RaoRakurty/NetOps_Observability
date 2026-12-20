// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

// MTTR provenance (owner governance policy 5, 2026-12-20).
//
// A lifecycle time is only as good as how it was obtained. The policy names
// seven classes, and these rules follow from them:
//   - Telemetry MTTR uses only a qualifying onset and recovery of the right
//     scope, measured by Correlix.
//   - Operator-reported MTTR is kept separate.
//   - An imported time counts as measured only with verifiable original
//     provenance.
//   - A last anomaly, a closure or a ticket resolution is never a restoration.
//
// TimestampSource says WHERE a time came from. ProvenanceClass says what it
// is worth. ClassOf is the one mapping from the first to the second.

// ProvenanceClass is how much a lifecycle time can be trusted as a
// measurement.
type ProvenanceClass string

const (
	// ProvTelemetryVerified: Correlix measured it from telemetry. For onset and
	// recovery, only from qualifying evidence of the right scope.
	ProvTelemetryVerified ProvenanceClass = "telemetry_verified"
	// ProvExternallyMeasured: another system measured it and says how
	// (a monitor, a paging system's acknowledgement time).
	ProvExternallyMeasured ProvenanceClass = "externally_measured"
	// ProvOperatorConfirmed: a named operator recorded it.
	ProvOperatorConfirmed ProvenanceClass = "operator_confirmed"
	// ProvAdministrative: a process step (ticket resolved, case closed). It
	// says when the paperwork moved, not when the service did.
	ProvAdministrative ProvenanceClass = "administrative"
	// ProvInferred: Correlix derived it from indirect evidence (the last
	// anomaly, the end of a quiet window).
	ProvInferred ProvenanceClass = "inferred"
	// ProvEstimated: generated or approximated (synthetic, defaults).
	ProvEstimated ProvenanceClass = "estimated"
	// ProvUnknown: nobody can say how it was obtained.
	ProvUnknown ProvenanceClass = "unknown"
)

// AllProvenanceClasses lists every class, most trusted first. The frontend
// mirror (src/frontend/src/lib/provenance.ts) is checked against it through
// testdata/provenance-classes.json.
var AllProvenanceClasses = []ProvenanceClass{
	ProvTelemetryVerified, ProvExternallyMeasured, ProvOperatorConfirmed,
	ProvAdministrative, ProvInferred, ProvEstimated, ProvUnknown,
}

// MTTR families: which MTTR a measured time may feed. They are never mixed.
const (
	FamilyTelemetry = "telemetry"
	FamilyExternal  = "external"
	FamilyOperator  = "operator"
)

// Family is the MTTR family this class may feed, or "" when the time is
// excluded from every MTTR (administrative, inferred, estimated, unknown).
func (c ProvenanceClass) Family() string {
	switch c {
	case ProvTelemetryVerified:
		return FamilyTelemetry
	case ProvExternallyMeasured:
		return FamilyExternal
	case ProvOperatorConfirmed:
		return FamilyOperator
	default:
		return ""
	}
}

// Measured reports whether the class is a measurement (it has a family).
func (c ProvenanceClass) Measured() bool { return c.Family() != "" }

// Valid reports whether c is one of the seven classes.
func (c ProvenanceClass) Valid() bool {
	for _, k := range AllProvenanceClasses {
		if c == k {
			return true
		}
	}
	return false
}

// MeasurementKind says what produced a time, as far as the caller knows.
type MeasurementKind string

const (
	KindNone MeasurementKind = ""
	// KindRecoveryReconciled: rca.ReconcileRecovery found qualifying
	// recovery evidence of the right scope.
	KindRecoveryReconciled MeasurementKind = "recovery_reconciled"
	// KindOnsetQualified: the first qualifying anomaly of the incident's scope.
	KindOnsetQualified MeasurementKind = "onset_qualified"
	// KindRestorationField: a field whose only meaning is "service restored
	// at" (ServiceNow u_correlix_recovered_at).
	KindRestorationField MeasurementKind = "restoration_field"
	// KindMonitor: an external monitor's measurement.
	KindMonitor MeasurementKind = "monitor"
	// KindLastAnomaly / KindQuietWindowEnd: the last thing Correlix saw, or
	// the end of a quiet window. Never a restoration.
	KindLastAnomaly    MeasurementKind = "last_anomaly"
	KindQuietWindowEnd MeasurementKind = "quiet_window_end"
	// KindTicketResolution / KindCaseClosure: paperwork.
	KindTicketResolution MeasurementKind = "ticket_resolution"
	KindCaseClosure      MeasurementKind = "case_closure"
)

// MeasurementRef is what the caller knows about how a time was produced.
type MeasurementRef struct {
	Kind MeasurementKind
	// Actor is the operator who recorded a user-entered time.
	Actor string
	// OriginalClass and OriginRef carry an imported time's provenance in the
	// system it came from. Without both, an import is unknown.
	OriginalClass ProvenanceClass
	OriginRef     string
}

// Events whose time Correlix itself measures as it processes telemetry. An
// observed stamp on these is telemetry_verified without further proof.
var engineMeasuredEvents = map[EventType]bool{
	EvFirstSignal: true, EvDetected: true, EvCorrelationStarted: true,
	EvCorrelationCompleted: true, EvRcaCandidate: true, EvRootDomainIdentified: true,
	EvOwnerIdentified: true, EvEvidenceReady: true,
}

// Events that open or close an outage: their time is telemetry_verified
// only with qualifying evidence of the right scope.
var outageBoundaryEvents = map[EventType]bool{
	EvImpactStarted: true, EvRecovered: true,
	EvFirstObserved: true, EvServiceRestored: true, EvComponentRecovered: true,
}

// Paperwork events: whoever stamps them, they are administrative.
var administrativeEvents = map[EventType]bool{
	EvResolved: true, EvClosed: true, EvPostmortemCompleted: true,
}

// ClassOf is the one mapping from where a time came from to what it is
// worth. It errs low: when the evidence for a higher class is missing, the
// time gets the lower class.
func ClassOf(ev EventType, src TimestampSource, ref MeasurementRef) ProvenanceClass {
	switch ref.Kind {
	case KindTicketResolution, KindCaseClosure:
		return ProvAdministrative
	case KindLastAnomaly, KindQuietWindowEnd:
		return ProvInferred
	}
	if administrativeEvents[ev] {
		return ProvAdministrative
	}
	switch src {
	case SrcObserved:
		if engineMeasuredEvents[ev] {
			return ProvTelemetryVerified
		}
		if outageBoundaryEvents[ev] {
			if ((ev == EvImpactStarted || ev == EvFirstObserved) && ref.Kind == KindOnsetQualified) ||
				((ev == EvRecovered || ev == EvServiceRestored || ev == EvComponentRecovered) && ref.Kind == KindRecoveryReconciled) {
				return ProvTelemetryVerified
			}
			return ProvInferred
		}
		return ProvInferred
	case SrcInferred:
		return ProvInferred
	case SrcUserEntered:
		if ref.Actor != "" {
			return ProvOperatorConfirmed
		}
		return ProvUnknown
	case SrcITSM:
		switch {
		case ev == EvRecovered && ref.Kind == KindRestorationField:
			return ProvOperatorConfirmed
		case ref.Kind == KindMonitor:
			return ProvExternallyMeasured
		case ev == EvTicketCreated || ev == EvAcknowledged:
			return ProvExternallyMeasured // the paging system timed the act itself
		default:
			return ProvAdministrative
		}
	case SrcSynthetic:
		return ProvEstimated
	case SrcImported:
		if ref.OriginRef != "" && ref.OriginalClass.Valid() {
			return ref.OriginalClass
		}
		return ProvUnknown
	default:
		return ProvUnknown
	}
}
