// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"strings"
	"time"
)

// timeintel_derive.go — derive an incident's lifecycle (RCA Time Intelligence) from
// what Correlix ALREADY records, WITHOUT modifying the Python engine. The correlation
// object carries the engine-side timestamps; ITSM carries the human/ticket ones. Each
// derived stamp is honestly source-attributed (observed vs inferred vs itsm) so the
// UI never reads an approximation as ground truth.
//
// Mapping (v1, documented so it can be refined): first_signal = window_start (min
// signal onset); detected = earliest ingest (Correlix's detection latency), and it is
// ABSENT — never defaulted to the onset — when that ingest time is unknown, because a
// detection stamped at the onset makes time-to-detect a fabricated 0 ms; correlation
// _completed = object persist time; root_domain_identified = persist time once the
// verdict is grounded (suspected/confirmed); owner_identified = same instant (owner is
// intrinsic to the grounded hypothesis → timing INFERRED); evidence_ready = persist
// time once evidence_missing is empty. impact_started is left ABSENT — the true onset
// is unobservable, so the calculator infers it from first_signal and flags it.
//
// Mapping (v3, governance policy 5, 2026-12-20 — RECOVERY). Correlix stamps an
// outage boundary ONLY from the case's reconciled recovery (Recovery, filled from
// rca.CaseRecoveryOf — the same computation the RCA report states):
//
//	first_observed      = the first qualifying anomaly        (onset_qualified)
//	service_restored    = the incident-level recovery, only
//	                      when it is verified end to end      (recovery_reconciled)
//	component_recovered = the confirmed component recovery    (recovery_reconciled)
//
// A CLOSED object with no measured recovery gets last_observed = window_end,
// source=inferred: the engine saw no further symptoms and closed the window. That
// is a fact about observation and NEVER a restoration (policy 5), so no metric
// ends on it. (v2 stamped it as `recovered`; that is gone.) A merged object gets
// nothing: it recovers only in its survivor. `recovered` itself is now only the
// operator's and ITSM's time (ServiceNow's restoration field), a separate family.

// inferredRecoveryMaxConfidence caps the last_observed stamp. A window close is
// evidence of silence, never of a restore, so however confident the verdict was,
// the timing it implies is not.
const inferredRecoveryMaxConfidence = 0.7

// CorrTimeFacts are the engine-side facts pulled from a correlation object.
type CorrTimeFacts struct {
	WindowStart time.Time // min signal ts (onset) — first_signal
	// FirstIngest is the min signal ingest_ts — the detection instant. ZERO means
	// UNKNOWN: no `detected` stamp is produced and ttd/ttm report INCOMPLETE. It is
	// never defaulted to WindowStart, which would fabricate a complete 0 ms detection.
	FirstIngest     time.Time
	CreatedAt       time.Time // object persisted — correlation completed
	VerdictTier     string    // undetermined | suspected | confirmed
	Owner           string    // seam owner from the top hypothesis (may be "")
	EvidenceMissing bool      // evidence_missing non-empty → evidence not yet ready
	Confidence      float64   // top_confidence 0..1
	// State is the engine lifecycle state of the object: open | closed | merged.
	// Only "closed" can imply recovery (see the v2 mapping above).
	State string
	// WindowEnd is the object's last WRITTEN evidence time — the last observed
	// symptom, NOT the instant the engine closed the window. Zero if unknown.
	WindowEnd time.Time
	// Recovery is the case's reconciled recovery. nil = not reconciled (the
	// bulk path, or a read that failed): no telemetry boundary is stamped.
	Recovery *RecoveryFacts
}

// RecoveryFacts are a case's reconciled recovery, as rca.CaseRecoveryOf states
// it. timeintel cannot import internal/rca (rca imports timeintel), so the
// caller copies the fields.
type RecoveryFacts struct {
	// FirstObserved is the first qualifying anomaly. Zero = no dated onset.
	FirstObserved time.Time
	// RecoveredAt is the incident-level recovery; zero unless confirmed.
	RecoveredAt time.Time
	// ServiceVerified: the recovery includes an end-to-end check seen to
	// recover. Only then is it a service restoration.
	ServiceVerified bool
	// ComponentRecoveredAt is the component recovery, stamped only with
	// ComponentConfirmed.
	ComponentRecoveredAt time.Time
	ComponentConfirmed   bool
	// Incident, State and Basis are the report's lifecycle, recovery
	// assessment and its sentence, carried to the response.
	Incident, State, Basis string
}

// ITSMTimeFacts are the human/ticket-side facts (ServiceNow/Jira/PagerDuty/Slack).
// Any zero time means the event has not occurred / is not linked yet.
type ITSMTimeFacts struct {
	TicketCreated     time.Time
	Acknowledged      time.Time
	MitigationStarted time.Time
	Mitigated         time.Time
	Recovered         time.Time
	Resolved          time.Time
	Closed            time.Time
}

func verdictGrounded(tier string) bool {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "suspected", "confirmed":
		return true
	}
	return false
}

func ownerKnown(owner string) bool {
	o := strings.ToLower(strings.TrimSpace(owner))
	return o != "" && o != "unknown"
}

// DeriveLifecycle builds the lifecycle map from engine + ITSM facts. Pure and
// testable. Confidence floors at 0.5 when the object reports none, so a grounded
// verdict never claims certainty it didn't have.
func DeriveLifecycle(c CorrTimeFacts, t ITSMTimeFacts) Lifecycle {
	lc := Lifecycle{}
	conf := c.Confidence
	if conf <= 0 || conf > 1 {
		conf = 0.5
	}
	put := func(ev EventType, at time.Time, src TimestampSource, cf float64) {
		if at.IsZero() {
			return
		}
		lc[ev] = EventStamp{At: at.UTC(), Source: src, Confidence: cf}
	}
	putKind := func(ev EventType, at time.Time, src TimestampSource, cf float64, kind MeasurementKind) {
		if at.IsZero() {
			return
		}
		lc[ev] = EventStamp{At: at.UTC(), Source: src, Confidence: cf, Kind: kind}
	}

	if !c.WindowStart.IsZero() {
		put(EvFirstSignal, c.WindowStart, SrcObserved, 1)
		// Detection = when Correlix first INGESTED the onset.
		//
		// When the ingest time is UNKNOWN (FirstIngest zero — the caller's
		// minIngestTS could not read the signal archive, or the object has no
		// archived signals; it logs the fault and returns the zero time, which it
		// documents as "left INCOMPLETE, never zero") detection is NOT stamped.
		// Falling back to the onset used to look harmless, but the onset IS the
		// start of time-to-detect: detected = first_signal makes ttd compute as a
		// COMPLETE 0 ms — a fabricated measurement rendered exactly like a real
		// one (§10 no silent failures; unknown is null, never zero).
		//
		// Absent from the Lifecycle map is this package's ONE way of saying "not
		// measured" (see the honesty rules in types.go): ComputeTimeMetrics then
		// reports ttd as Complete=false with missing_event=detected, and every
		// consumer that keys on Complete / on the presence of the stamp shows the
		// phase as unmeasured instead of instantaneous.
		if det := c.FirstIngest; !det.IsZero() {
			// Clock-skew guard: a real ingest stamp that predates the onset is
			// clamped to the onset. A measurement EXISTS here — only its ordering
			// is corrupt — so it stays complete, unlike the unknown case above.
			if det.Before(c.WindowStart) {
				det = c.WindowStart
			}
			put(EvDetected, det, SrcObserved, 1)
		}
	}
	if !c.CreatedAt.IsZero() {
		put(EvCorrelationCompleted, c.CreatedAt, SrcObserved, 1)
		if verdictGrounded(c.VerdictTier) {
			put(EvRootDomainIdentified, c.CreatedAt, SrcObserved, conf)
			if ownerKnown(c.Owner) {
				// Owner is intrinsic to the grounded hypothesis (no separate timestamp),
				// so its timing is INFERRED at the grounding instant.
				put(EvOwnerIdentified, c.CreatedAt, SrcInferred, conf)
			}
		}
		if !c.EvidenceMissing {
			put(EvEvidenceReady, c.CreatedAt, SrcObserved, conf)
		}
	}

	// Human / ticket lifecycle — all source=itsm.
	put(EvTicketCreated, t.TicketCreated, SrcITSM, 1)
	put(EvAcknowledged, t.Acknowledged, SrcITSM, 1)
	put(EvMitigationStarted, t.MitigationStarted, SrcITSM, 1)
	put(EvMitigated, t.Mitigated, SrcITSM, 1)
	// ServiceNow's u_correlix_recovered_at: an operator's restoration time.
	putKind(EvRecovered, t.Recovered, SrcITSM, 1, KindRestorationField)
	put(EvResolved, t.Resolved, SrcITSM, 1)
	put(EvClosed, t.Closed, SrcITSM, 1)

	// TELEMETRY OUTAGE BOUNDARIES (v3 mapping in the header). Only from the
	// reconciled recovery; a recovery that precedes the onset is a corrupt row
	// and is not stamped (a negative outage is not a measurement).
	if r := c.Recovery; r != nil && !engineMerged(c.State) {
		putKind(EvFirstObserved, r.FirstObserved, SrcObserved, 1, KindOnsetQualified)
		valid := func(at time.Time) bool {
			return !at.IsZero() && !r.FirstObserved.IsZero() && !at.Before(r.FirstObserved)
		}
		if r.ServiceVerified && valid(r.RecoveredAt) {
			putKind(EvServiceRestored, r.RecoveredAt, SrcObserved, 1, KindRecoveryReconciled)
		}
		if r.ComponentConfirmed && valid(r.ComponentRecoveredAt) {
			putKind(EvComponentRecovered, r.ComponentRecoveredAt, SrcObserved, 1, KindRecoveryReconciled)
		}
	}
	// A closed case without a measured service restoration: the last
	// observation, stated as such. Never a recovery.
	if _, restored := lc[EvServiceRestored]; !restored && engineClosed(c.State) && !c.WindowEnd.IsZero() {
		end := c.WindowEnd
		if !c.WindowStart.IsZero() && end.Before(c.WindowStart) {
			end = c.WindowStart // clock skew: clamp, as `detected` does
		}
		putKind(EvLastObserved, end, SrcInferred, min(conf, inferredRecoveryMaxConfidence), KindQuietWindowEnd)
	}
	return lc
}

// engineMerged reports a merged (or superseded) object: it recovers only in its
// survivor, so it carries no outage boundary of its own.
func engineMerged(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "merged", "superseded":
		return true
	}
	return false
}

// engineClosed reports whether the correlation object's state is the ONE state that
// implies the incident stopped producing symptoms. "merged" is deliberately excluded:
// a merged object was folded into another, whose lifecycle carries the real recovery.
func engineClosed(state string) bool {
	return strings.EqualFold(strings.TrimSpace(state), "closed")
}
