// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secbus

// episode.go — the finding-episode stamp (owner decision D2, 2026-11-11): a
// standing finding has an episode that APPEARS, CHANGES or CLEARS, and every
// verdict record carries where it sits in its episode (attrs.transition,
// first_seen, first_seen_basis).
//
// ONE TOPIC (owner decision 2026-12-03, INVARIANTS §48). Security is
// self-contained: no security verdict is correlation evidence. Every record —
// transitions, re-confirmed verdicts, non-failing verdicts — is produced onto
// netops.security.audit, which the router indexes into the findings store
// (netops-secfindings-<seg>-*); the router drops `*_clear` records before
// indexing, as it always did. The correlation engine reads none of it. Until
// that date transitions travelled on netops.security for the engine
// (TopicSecurityRetired); that topic now carries nothing.
//
// The episodes stay because the transition stream (appear / change / clear) is
// what a security notification will trigger on — a later change.
//
// ONLY A FAILING VERDICT IS AN EPISODE (owner decision 2026-12-02): Fail and
// Warning open or change an episode; a Pass, Unknown, NotApplicable or Error
// verdict is stamped `transition=not_evidence` and never opens one.

import (
	"strings"
	"time"

	"netops/backend/internal/secfindings"
)

// TopicSecurityAudit is the findings store's topic and, since 2026-12-03, the
// ONLY topic any security record is produced onto. The correlation engine never
// subscribes to it; the router indexes it into netops-secfindings-<seg>-*.
// kafka-init pre-creates it and the router holds Read on it (apply-acls.sh);
// producing rides the aggregator's prefixed netops.* bus-bridge grant.
const TopicSecurityAudit = "netops.security.audit"

// Transition values carried in attrs.transition.
const (
	TransitionAppear    = "appear"    // a new open episode
	TransitionChange    = "change"    // a material field moved inside an open episode
	TransitionClear     = "clear"     // an open finding is no longer reported
	TransitionUnchanged = "unchanged" // re-confirmed inside an open episode
	// TransitionNotEvidence marks a verdict that is not a failure (Pass, Unknown,
	// NotApplicable, Error): stored, and never an episode of its own (owner
	// decision 2026-12-02).
	TransitionNotEvidence = "not_evidence"
	// TransitionUnclassified marks a verdict stored while the lane's episode
	// state was unreadable: it says nothing about the finding's episode (a
	// later seed skips it).
	TransitionUnclassified = "unclassified"
)

// First-seen basis values carried in attrs.first_seen_basis.
const (
	// BasisObserved: this lane saw the episode open, so first_seen is the verdict
	// instant of the scan that opened it.
	BasisObserved = "observed"
	// BasisSeed: the episode was already open when change tracking started (an
	// upgrade, or lost state re-seeded from the findings index). first_seen is
	// the earliest RETAINED verdict for the identity, so it can predate the
	// current episode if the finding cleared and re-opened inside retention.
	BasisSeed = "seed"
)

// Attribute keys the episode stamp writes.
const (
	AttrTransition     = "transition"
	AttrFirstSeen      = "first_seen"
	AttrFirstSeenBasis = "first_seen_basis"
)

// ClearSuffix is the recovery-kind convention (`<kind>_clear`) a clear record
// carries. The router skips every *_clear record before indexing (a clear is
// not a verdict), so a clear lives only in the transition stream.
const ClearSuffix = "_clear"

// ClearKind returns the recovery kind for a security lane kind.
func ClearKind(kind string) string { return kind + ClearSuffix }

// IsClearKind reports whether kind is a recovery kind.
func IsClearKind(kind string) bool { return strings.HasSuffix(kind, ClearSuffix) }

// IsEvidenceStatus reports whether a verdict states a failure: a Fail or a
// Warning. Everything else — Pass, Unknown, NotApplicable, Error — states that
// nothing is failing (or that nothing could be assessed) and never opens an
// episode.
func IsEvidenceStatus(id secfindings.StatusID) bool {
	return id == secfindings.StatusFail || id == secfindings.StatusWarning
}

// IsFailingVerdict reports whether an event is a verdict whose attrs.status_id
// is Fail or Warning. A clear is not a verdict (false); a verdict with no
// status_id is Unknown (attrsOf omits the zero id) and is not failing.
func IsFailingVerdict(ev EvidenceEvent) bool {
	if IsClearKind(ev.Kind) {
		return false
	}
	return IsEvidenceStatus(secfindings.StatusID(statusIDOf(ev.Attrs)))
}

// statusIDOf reads attrs.status_id whether it was built here (int) or read back
// from JSON (float64).
func statusIDOf(attrs map[string]any) int {
	switch v := attrs["status_id"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

// StampEpisode writes the episode attrs onto an event. It never touches ts,
// native_id or the verdict fields: the event stays the same verdict it was, now
// annotated with where it sits in its episode.
func StampEpisode(ev *EvidenceEvent, transition string, firstSeen time.Time, basis string) {
	if ev.Attrs == nil {
		ev.Attrs = map[string]any{}
	}
	ev.Attrs[AttrTransition] = transition
	if !firstSeen.IsZero() {
		ev.Attrs[AttrFirstSeen] = firstSeen.UTC().Format(time.RFC3339Nano)
	}
	if basis != "" {
		ev.Attrs[AttrFirstSeenBasis] = basis
	}
}

// ClearSubject is what a clear event is built from: the identity and the
// classification of the finding that stopped being reported. The finding itself
// is absent from the clearing scan, so the lane keeps this snapshot per open
// episode.
type ClearSubject struct {
	TenantID       string
	Kind           string // the ONSET kind (security_posture|_exposure)
	NativeID       string
	EntityID       string
	EntityType     string
	EntityTokens   []string
	EvidenceClass  string
	ControlID      string
	RawRuleID      string
	ProviderSource string
	Category       string
	SeamID         string
	SeamType       string
}

// ClearEvent builds the recovery event for an episode that closed at `at`, in
// the scan `scanID`. The native_id is the finding's own, so a reader of the
// transition stream can pair the clear with its onset on the same identity; severity is info,
// the convention every recovery uses. No verdict (status) is carried — the
// finding was not reported, so there is no verdict to state.
func ClearEvent(s ClearSubject, at time.Time, scanID string, firstSeen time.Time, basis string) EvidenceEvent {
	attrs := map[string]any{"evidence_class": s.EvidenceClass}
	put := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			attrs[k] = v
		}
	}
	put("provider_source", s.ProviderSource)
	put("control_id", s.ControlID)
	put("raw_rule_id", s.RawRuleID)
	put("category", s.Category)
	put("scan_id", scanID)
	put("seam_id", s.SeamID)
	put("seam_type", s.SeamType)
	entityType := s.EntityType
	if entityType == "" {
		entityType = EntityTypeDevice
	}
	ev := EvidenceEvent{
		SchemaVersion: SchemaVersion,
		TenantID:      s.TenantID,
		TS:            at.UTC().Format(time.RFC3339Nano),
		Kind:          ClearKind(s.Kind),
		EntityID:      s.EntityID,
		EntityType:    entityType,
		EntityTokens:  append([]string(nil), s.EntityTokens...),
		Severity:      "info",
		NativeID:      s.NativeID,
		SeamID:        s.SeamID,
		SeamType:      s.SeamType,
		Attrs:         attrs,
	}
	StampEpisode(&ev, TransitionClear, firstSeen, basis)
	return ev
}
