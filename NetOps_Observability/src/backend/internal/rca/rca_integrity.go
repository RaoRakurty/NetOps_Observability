// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_integrity.go — the pure half of Phase 1 report immutability (postmortem
// spec "Additional mandatory" + §7): the integrity block a generated document
// embeds and its derivation. The per-case, tenant-scoped revision REGISTER
// (file-backed store + HTTP) stays with the integrator in package main.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// ReportPolicyVersion names the honesty/derivation policy that produced the
// report — bump when promotion criteria or state-derivation rules change.
const ReportPolicyVersion = "rca-policy-2026.12.21-claims"

// ReportIntegrity is the immutability block a generated document embeds.
type ReportIntegrity struct {
	// AnalysisSnapshotHash: sha256 over the canonical report JSON with
	// volatile generation-time display fields normalized — it identifies the
	// ANALYSIS the document was generated from.
	AnalysisSnapshotHash string `json:"analysis_snapshot_hash"`
	PolicyVersion        string `json:"policy_version"`
	TemplateVersion      string `json:"template_version"`
	// ContentHash: sha256 of the rendered DETERMINISTIC document bytes. Set
	// only when a document was actually rendered. For html this is the served
	// bytes; for pdf it is the HTML SOURCE document fed to the converter — a
	// pdf revision attests the source document, because converter output
	// (Chromium print: random /ID, CreationDate) is nondeterministic and would
	// defeat revision dedupe.
	ContentHash string `json:"content_hash,omitempty"`
	GeneratedAt string `json:"generated_at"`
	// StatusAsOf: the workflow states AT generation time — a published
	// document is a snapshot "as of", never a live view.
	StatusAsOf string `json:"status_as_of"`
}

// ComputeReportIntegrity derives the integrity block from a finished report.
// Volatile fields that change with the wall clock but not the analysis
// (generated-at, freshness strings, still-active elapsed duration) are
// normalized so re-rendering an unchanged analysis yields the same hash.
func ComputeReportIntegrity(rep Report) (ReportIntegrity, error) {
	cp := rep
	cp.GeneratedAt = ""
	cp.Integrity = nil
	cp.Evidence.LastObservation = ""
	// The NOC document is a pure projection of fields hashed elsewhere in the
	// report (states, hypotheses, times, ownership, background) and carries the
	// ticking elapsed duration of a still-active case — hashed, it would re-leak
	// the wall clock and add no analysis discrimination.
	cp.Document = NocDocument{}
	// The quality gate's evaluation stamp is generation-time metadata, exactly
	// like GeneratedAt. Unnormalized it broke the revision register's
	// idempotency whenever two identical renders straddled a second boundary
	// (latent since Phase 1; surfaced by the wave-2 move's test runs).
	cp.Quality.EvaluatedAt = ""
	// A confirmed case stamps its escalation trigger with the GENERATION clock
	// (buildDecision: EscalationAt = generatedAt) — same class of volatile field
	// as GeneratedAt/EvaluatedAt. Hashed, it minted a new snapshot on every
	// render of every confirmed case (revision spam per view).
	cp.Decision.EscalationAt = ""
	// Symptom freshness ("9m ago") is agoShort(now, ·) display, sibling of
	// Evidence.LastObservation — hashed, the snapshot drifted every minute.
	// The semantics block projects the same strings (rcaSemanticSymptom.Last).
	// cp is a SHALLOW copy — the slices must be copied before normalizing or
	// the caller's report (which still renders these strings) would be mutated.
	if len(cp.Evidence.Symptoms) > 0 {
		syms := make([]rcaSymptomRow, len(cp.Evidence.Symptoms))
		copy(syms, cp.Evidence.Symptoms)
		for i := range syms {
			syms[i].Last = ""
		}
		cp.Evidence.Symptoms = syms
	}
	if len(cp.Semantics.Symptoms) > 0 {
		syms := make([]rcaSemanticSymptom, len(cp.Semantics.Symptoms))
		copy(syms, cp.Semantics.Symptoms)
		for i := range syms {
			syms[i].Last = ""
		}
		cp.Semantics.Symptoms = syms
	}
	// Topology freshness (RCA v2 §2): last-seen / observed-at stamps follow the
	// poll and reconcile clock, not the analysis (TopologyContextForHash).
	cp.TopologyContext = TopologyContextForHash(cp.TopologyContext)
	if cp.Times.DurationBasis == "elapsed_still_active" {
		cp.Times.DurationMS = 0
		// The still-ticking elapsed duration also appears FORMATTED in the
		// derived presentation projections (management summary sentence, NOC
		// quick-read "Duration" row). Both are deterministic projections of
		// fields hashed elsewhere in the report, so normalizing them loses no
		// analysis discrimination — keeping them would re-leak the wall clock
		// the DurationMS normalization exists to remove.
		cp.Summary.Management = ""
		cp.Summary.Noc = nil
		// The promotion gate's "duration" criterion prints the same ticking
		// elapsed value ("801h 29m observed; auto-promotion requires ≥ 2m 00s").
		// Its Met verdict stays hashed — crossing PromotionMinDuration IS an
		// analysis change and must mint a new revision — but the Detail string is
		// pure presentation over the DurationMS normalized just above, so leaving
		// it re-leaked the wall clock and drifted the snapshot every minute.
		// Same shallow-copy caution as the symptom slices above.
		if len(cp.Promotion.Criteria) > 0 {
			crit := make([]PromotionCriterion, len(cp.Promotion.Criteria))
			copy(crit, cp.Promotion.Criteria)
			for i := range crit {
				if crit[i].Name == "duration" {
					crit[i].Detail = ""
				}
			}
			cp.Promotion.Criteria = crit
		}
	}
	b, err := json.Marshal(cp)
	if err != nil {
		return ReportIntegrity{}, fmt.Errorf("integrity snapshot marshal: %w", err)
	}
	sum := sha256.Sum256(b)
	return ReportIntegrity{
		AnalysisSnapshotHash: "sha256:" + hex.EncodeToString(sum[:]),
		PolicyVersion:        ReportPolicyVersion,
		TemplateVersion:      ReportTemplateVersion,
		GeneratedAt:          rep.GeneratedAt,
		StatusAsOf: fmt.Sprintf("incident %s · analysis %s · impact %s · ticket %s · promotion %s · class %s",
			rep.States.Incident, rep.States.Analysis, rep.States.Impact,
			rep.States.Ticket, orDefault(rep.Promotion.Basis, "not_promoted"), rep.Maturity.Class),
	}, nil
}

// HashContent hashes rendered artifact bytes for the ContentHash slot.
func HashContent(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
