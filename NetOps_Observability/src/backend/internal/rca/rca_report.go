// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_report.go — the canonical, server-side RCA report view model (owner
// directive 2026-07-12; design: docs/design/rca-report-overhaul.md).
//
// The report is a PURE derivation over the same tenant-scoped slice the
// timeline and rca-path-view read (loadCorrSlice + mergeTimelineEvidence) plus
// the ticket link — no engine re-decision, no stored prose. Honesty rules are
// enforced HERE, in the builder, not in the template:
//
//   unknown is not zero · missing is not healthy · correlated is not caused ·
//   a recovered signal is not a resolved root cause · one evidence class never
//   confirms · a recovery time that was not captured is said so, never invented.
//
// Four INDEPENDENT state dimensions replace the old single "RCA state" badge:
// incident (lifecycle), analysis (evidence maturity), impact (customer effect,
// telemetry-qualified), ticket (workflow). "Recovered" applies to the incident,
// never to the analysis.

import (
	"encoding/json"
	"fmt"
	"net"
	"netops/backend/internal/noclabel"
	"netops/backend/internal/ticketing"
	"sort"
	"strings"
	"time"

	"netops/backend/timeintel"
)

// ---- typed view model --------------------------------------------------------

type Report struct {
	ReportID      string `json:"report_id"`
	CorrelationID string `json:"correlation_id"`
	DisplayID     string `json:"display_id"` // P-XXXXXX (noclabel.ProblemDisplayID)
	Version       int    `json:"version"`
	ReportType    string `json:"report_type"` // see reportTypeFor
	Title         string `json:"title"`
	Subtitle      string `json:"subtitle,omitempty"`
	// Validation: every anomalous signal declares a non-production purpose —
	// the document watermarks itself and claims no production severity (§11/§24).
	Validation  bool   `json:"validation"`
	GeneratedAt string `json:"generated_at"` // UTC, canonical

	// Maturity — the postmortem spec's explicit ARTIFACT CLASS (operational /
	// validation / preliminary / interim / final), derived honestly and
	// re-stamped once promotion is known (StampReportMaturity). Independent of
	// ReportType, which stays about evidence maturity.
	Maturity rcaReportMaturity `json:"maturity"`
	// Semantics — trigger, root cause, contributing factors, symptoms and
	// impact as SEPARATE concepts + the detection-milestone set with source
	// lineage (spec §1). "Not determined" is stated, never filled.
	Semantics rcaSemantics `json:"semantics"`
	// ImpactProvenance — every impact value with value/unit/scope/denominator/
	// source/coverage/confidence/basis (spec §2). Missing = "not measured",
	// never zero; user counts are never derived from synthetic/flow evidence.
	ImpactProvenance rcaImpactProvenance `json:"impact_provenance"`
	// LessonsLearned — spec-§6 schema; editing exists only for promoted
	// classes (Phase 3 workflow). Correlix never authors subjective lessons.
	LessonsLearned rcaLessonsLearned `json:"lessons_learned"`
	// CausalChain — Phase 2 (spec §4): the internal causal graph rendered as a
	// numbered primary sequence + alternative-hypothesis branches, every step
	// carrying claim, causal role, interval, epistemic state, evidence and
	// contradictions. Temporal language only where only timing connects steps.
	CausalChain rcaCausalChainView `json:"causal_chain"`
	// Timeline — Phase 2: the detailed chronological merge of every stamp that
	// has BOTH a timestamp and source lineage. Nothing unsourced ever lands here.
	Timeline []rcaTimelineEntry `json:"detailed_timeline"`
	// Glossary — Phase 2 (spec §5): dynamic — only terms this report instance
	// actually uses; report-semantics terms always defined when present.
	Glossary []rcaGlossaryEntry `json:"glossary"`
	// Integrity — the immutability block (analysis snapshot hash, policy +
	// template versions, status-as-of; content hash lives in the revision
	// register). Set by the HTTP layer at generation time; a published
	// document embeds it and never mutates.
	Integrity *ReportIntegrity `json:"integrity,omitempty"`

	// AtAGlance (#113 point 2): the document's FIRST section — where it
	// happened · what possibly happened · possible owner(s) — rendered above
	// the management summary together with the causality path (broken areas
	// red). Composed from fault localization / scope / hypotheses / ownership;
	// it never introduces a claim those sections don't already make.
	AtAGlance AtAGlance `json:"at_a_glance"`

	States ReportStates `json:"states"`
	// Claims: the canonical claim model (rca_claims.go, governance policies 2
	// and 4) — fault, localization, mechanism, cause, observation, recovery,
	// service and case, each with its basis, and the headline generated from
	// them. C1 carries them beside States; C2 moves the wording onto them.
	Claims Claims         `json:"claims"`
	Times  rcaReportTimes `json:"times"`
	Scope  rcaReportScope `json:"scope"`
	// IssueContext: the resolved interpretation context (IssueContextResolver)
	// — issue family, classifications, prohibited claims, applicable actions.
	IssueContext rcaIssueContext    `json:"issue_context"`
	Summary      rcaReportSummaries `json:"summary"`
	Signals      rcaSignalSummary   `json:"signal_summary"`
	// Evidence: the NOC evidence read (owner directive 2026-07-18) — symptoms ·
	// independent sources · density, verdict reason in operator words; the raw
	// observation count demoted to a muted trailing fact.
	Evidence rcaEvidenceSummary `json:"evidence_summary"`
	// Accounting: the derived evidence-accounting presentation block (Phase D) —
	// canonical evidence groups, classified sources, independent confirming
	// sources, and the operator lineage ladder. Derived once from the Phase B
	// EvidenceAccounting; every renderer consumes it, none recomputes a count.
	Accounting rcaAccountingView `json:"evidence_accounting"`
	Coverage   []rcaEvidenceLane `json:"evidence_coverage"`
	// Cloud change events observed in/near the window. Empty = none observed
	// (the section is omitted, not rendered as healthy).
	CloudChanges []rcaCloudChange `json:"cloud_changes,omitempty"`
	Hypotheses   []rcaHypothesis  `json:"hypotheses"`
	// Cascade: the top hypothesis's causal propagation ladder (§ epic D2 — the
	// workspace had it; the exported report, a terminal consumer, did not).
	Cascade []rcaCascadeStage `json:"cascade,omitempty"`
	// SingleHypothesis: render "Current hypothesis", not "Hypothesis ranking".
	SingleHypothesis bool `json:"single_hypothesis"`
	// Phases: the generic incident phase ladder (P1.2) — detection through
	// component recovery, residual degradation, service recovery, monitoring.
	Phases []IncidentPhase `json:"phases,omitempty"`
	// FaultLocalization is WHERE the evidence converges (a domain/seam/object
	// boundary). It is never the root cause: localization narrows, cause explains.
	FaultLocalization FaultLocalization `json:"fault_localization"`
	RootCause         RootCause         `json:"root_cause"`
	Ownership         Ownership         `json:"ownership"`
	Decision          rcaDecision       `json:"decision"`
	Actions           []rcaAction       `json:"next_actions"`
	// Promotion (#113 point 3): whether this case is a PROMOTED real outage —
	// only then does the endpoint render the html/pdf DOCUMENT. Set by the HTTP
	// layer (it owns the manual-promotion store); candidates keep full JSON
	// access, so the workspace tier is unaffected.
	Promotion PromotionStatus `json:"promotion"`
	// Quality: the StateConsistencyValidator's record for this document. Errors
	// downgrade the report type — a contradictory document never ships as final.
	Quality rcaReportQuality `json:"quality"`
	// Merge: present ONLY when this is a merged/superseded source case. It carries
	// the surviving incident id, the transferred side-effect responsibilities and
	// the authoritative-state record (P1 merged-incident lifecycle).
	Merge  *rcaIncidentMerge `json:"merge,omitempty"`
	Ticket map[string]any    `json:"ticket,omitempty"` // ticketStatusView passthrough
	// The §7 ordered spine block (rcaPathBlock passthrough) — the topology
	// section renders ONLY measured/declared structure, never invented paths.
	Path any `json:"path,omitempty"`
	// Topology is the report-facing projection of the measured spine (§15):
	// service/vantage names primary, addresses secondary, seam + state per hop.
	// Available=false renders as an honest absence, never an invented diagram.
	Topology TopologyView `json:"topology"`
	// TopologyContext is the ONE topology model of the case (RCA document v2
	// §2, topology_context.go): known topology + measured fault overlay +
	// causal overlay, in one of four states. The document's topology section
	// renders it (the "topologyContext" partial); Topology above stays the
	// measured spine only, carried inside it as Spine when present. Set by the
	// HTTP layer, which owns the topology stores; the path view embeds the same
	// builder output. omitzero: a report built without the HTTP layer (pure
	// BuildReport, the library's summary build) carries no unbuilt block.
	TopologyContext TopologyContext `json:"topology_context,omitzero"`
	// PathAttribution is the path-causality RCA P2 on-path device attribution
	// (design §2.4): the named upstream-most on-path cause, its verdict lift, the
	// explained-away/discounted faults, the honesty-cap reason, and the discovered
	// typed path the cause sits on. nil (omitted) when the engine attributed no
	// on-path cause — an honest absence, never an invented one.
	PathAttribution *PathAttribution `json:"path_attribution,omitempty"`

	// Background (owner D1, 2026-11-11): context stories, standing security
	// findings and unrelated in-window changes. Shown in its own band — "on this
	// device, not a cause" — never the headline, never impact, never a break.
	Background []rcaBackgroundItem `json:"background"`
	// ConfirmingPair: the headline verdict's independent confirming pair and
	// whether both members are MEASUREMENT planes (security and the management
	// plane are verdict planes: they support, they never anchor). Read by the
	// promotion gate, the decision wording and the real-user impact axis.
	ConfirmingPair rcaConfirmingPair `json:"confirming_pair"`
	// Eligibility: the facts the RCA-document triggers read (owner D3).
	Eligibility rcaDocEligibility `json:"document_eligibility"`
	// Recurrence: how often the same headline cause hit the same primary device
	// in the last 7 days — stamped by the HTTP layer (it owns the tenant-scoped
	// read); Known=false until then.
	Recurrence rcaRecurrence `json:"recurrence"`
	// Document: the NOC RCA document (owner 2026-11-11) — the ten sections in
	// reading order plus the "How to read this RCA" guide. A pure projection of
	// the fields above, so it is excluded from the integrity hash.
	Document NocDocument `json:"document"`

	// mgmtTrimmed: the management summary exceeded the word cap and dropped
	// lower-priority sentences — surfaced as a P2 quality warning.
	mgmtTrimmed bool

	// ownerTenant: the OBJECT's owning tenant (canonical), stamped by the HTTP
	// layer for tenant-keyed store writes (revision register). Kept unexported
	// ON PURPOSE: an unexported field is structurally unserializable, so no
	// JSON tag mistake can ever leak it. The integrator reaches it through
	// SetOwnerTenant/OwnerTenant.
	ownerTenant string

	// accounting: the canonical EvidenceAccounting for this case (Phase B). Not
	// rendered this phase — Phases D/E consume it (presentation + quality gate).
	accounting EvidenceAccounting
	// accountingErr: non-nil when the accounting model derived contradictory counts
	// (an invariant violation). The Phase E gate blocks a report carrying this.
	accountingErr error
}

// rcaObserverRegistry is the package-level observer classification registry
// (env-driven global defaults; per-tenant structured policy injected when wired).
var rcaObserverRegistry = NewObserverRegistry(nil)

// evidenceAccounting exposes the derived accounting (and any invariant error) for
// the quality gate and tests. Kept a method so the unexported fields have a reader.
func (r *Report) evidenceAccounting() (EvidenceAccounting, error) {
	return r.accounting, r.accountingErr
}

// SetOwnerTenant stamps the object's owning tenant for tenant-keyed store
// writes. The field stays unexported so it is structurally unserializable.
func (r *Report) SetOwnerTenant(t string) { r.ownerTenant = t }

// OwnerTenant returns the owning tenant stamped by SetOwnerTenant.
func (r *Report) OwnerTenant() string { return r.ownerTenant }

type SpineHopView struct {
	Index    int    `json:"index"`
	Label    string `json:"label"`
	Address  string `json:"address,omitempty"`
	Kind     string `json:"kind"`
	Boundary string `json:"boundary,omitempty"`
	State    string `json:"state"`
	SeamID   string `json:"seam_id,omitempty"`
	// Fault marks the verdict-gated drop point (broken|suspected) — the path's
	// causality, rendered red in the document exactly as on the canvas.
	Fault    string `json:"fault,omitempty"`
	Provider string `json:"provider,omitempty"`
}

type TopologyView struct {
	Available  bool   `json:"available"`
	Reason     string `json:"reason,omitempty"`
	VantageID  string `json:"vantage_id,omitempty"`
	ObservedAt string `json:"observed_at,omitempty"`
	Stale      bool   `json:"stale"`
	// RelationToIncident (P1.8): pre_incident | incident_time |
	// post_recovery_validation | historical_context | unknown. A path captured
	// after recovery is recovery VALIDATION — it can never establish
	// incident-time root cause; the note states so explicitly.
	RelationToIncident string         `json:"relation_to_incident,omitempty"`
	TemporalNote       string         `json:"temporal_note,omitempty"`
	Hops               []SpineHopView `json:"hops,omitempty"`
	// DropPoint: the path's own causality sentence (set when a fault hop exists).
	DropPoint string `json:"drop_point,omitempty"`
}

// StampTopologyTemporalRole classifies the attached path observation's
// temporal role against the incident window (P1.8, audit D9).
func StampTopologyTemporalRole(rep *Report) {
	// The topology arrives after BuildReport: keep the document's section 6 in
	// step with what will be drawn.
	defer func() { rep.Document.Path = buildPathSection(rep) }()
	t := &rep.Topology
	if !t.Available || t.ObservedAt == "" {
		return
	}
	obs, ok := parseChTS(strings.TrimSuffix(t.ObservedAt, " UTC"))
	if !ok {
		t.RelationToIncident = "unknown"
		return
	}
	first, okF := parseChTS(strings.TrimSuffix(rep.Times.FirstObserved, " UTC"))
	last, okL := parseChTS(strings.TrimSuffix(rep.Times.LastAnomalous, " UTC"))
	switch {
	case okF && obs.Before(first):
		t.RelationToIncident = "pre_incident"
		t.TemporalNote = "This path was measured BEFORE the incident began — historical context, not incident-time evidence."
	case okL && obs.After(last):
		t.RelationToIncident = "post_recovery_validation"
		t.TemporalNote = "This path was measured AFTER the last anomalous observation — it validates the current/recovered state and cannot establish incident-time root cause."
	case okF:
		t.RelationToIncident = "incident_time"
	default:
		t.RelationToIncident = "unknown"
	}
}

type ReportStates struct {
	// Incident lifecycle is separate from recovery assessment (§1/§17 of the
	// truthfulness spec): signals aging out of the window is NOT recovery.
	Incident string `json:"incident"` // active | recovering | recovered | no_longer_observed | closed | merged | superseded
	// Lifecycle is the canonical lifecycle state (rcaCanonicalLifecycles). It is
	// the same value as Incident today; the field exists so "merged" is a first-
	// class lifecycle, never free-text prose (P1 merged-incident lifecycle).
	Lifecycle string `json:"lifecycle"`
	// Recovery is asserted ONLY from observed recovery evidence, reconciled
	// across scopes (P1.1): component recovery never recovers the service.
	Recovery      string `json:"recovery"`       // explicitly_confirmed | component_only | partial | failed_validation | inferred | not_observed
	RecoveryBasis string `json:"recovery_basis"` // human sentence: what (if anything) proved recovery
	// Per-scope recovery assessments (RecoveryReconciler output).
	RecoveryComponent RecoveryScopeState `json:"recovery_component"`
	RecoveryService   RecoveryScopeState `json:"recovery_service"`
	// RecoveryTraffic: real-traffic volume (an indicator, never service
	// verification — RCA v3 R2d); state not_applicable when no flow took part.
	RecoveryTraffic RecoveryScopeState `json:"recovery_traffic"`
	Analysis        string             `json:"analysis"` // retained for API compat: observed | suspected | probable | confirmed | inconclusive
	// Dimensional analysis states (owner feedback: no single umbrella flag).
	Symptom        string `json:"symptom"`          // observed | confirmed
	FaultDomain    string `json:"fault_domain"`     // not_localized | suspected | probable | confirmed
	Mechanism      string `json:"mechanism"`        // unknown | under_investigation | confirmed
	RootCauseState string `json:"root_cause_state"` // not_identified | under_investigation | confirmed
	Impact         string `json:"impact"`           // confirmed | detected | none_detected | not_observable | unknown
	// §5 impact axes: a failed synthetic proves the SYNTHETIC transaction failed;
	// real-user impact needs real-traffic evidence (flow collapse, LB/app errors).
	ImpactSynthetic string `json:"impact_synthetic"` // confirmed (a check failed) | degraded | none_detected | not_observable
	// Real-user impact is observability-aware (P1.5): a flow-volume change is an
	// INDICATOR, never confirmation; "none_detected" requires sufficient coverage.
	ImpactRealUser string `json:"impact_real_user"` // confirmed | detected | indicator_detected | none_detected | not_observable
	Ticket         string `json:"ticket"`           // not_opened | held | opened | resolved | failed
	// Severity is the peak ATTACHED-EVIDENCE severity (a fact about signals).
	Severity string `json:"severity"` // info|warn|high|crit|unknown
	// SeverityIncident is the INCIDENT severity (P1.11): policy-derived from
	// corroboration, impact and confidence — never bare max-signal severity.
	SeverityIncident    string   `json:"severity_incident"` // info|warn|high|crit|not_applicable|unknown
	SeverityReasonCodes []string `json:"severity_reason_codes,omitempty"`
	// §19: severity is never a bare adjective — what carried it and how much.
	// SeverityBasis describes the EVIDENCE-peak severity (a fact about signals).
	SeverityBasis string `json:"severity_basis"`
	// SeverityIncidentBasis explains the INCIDENT severity from policy inputs
	// (environment, impact, corroboration, recovery/residual state) — never the
	// circular "peak of the attached evidence" (P1 severity basis).
	SeverityIncidentBasis string `json:"severity_incident_basis"`
	// Monitoring is evaluated against report-generation time — never described
	// as running past its own end — and an ended window from evidence (R2b).
	Monitoring string `json:"monitoring"` // not_started | active | completed_no_recurrence | recurred | not_verified
	// MonitoringBasis says what the monitoring state rests on.
	MonitoringBasis string `json:"monitoring_basis,omitempty"`
	// Confidence carries its basis so "Medium" is never a bare adjective.
	Confidence      string `json:"confidence"` // High | Medium | Low
	ConfidenceBasis string `json:"confidence_basis"`
}

type rcaReportTimes struct {
	FirstObserved string `json:"first_observed,omitempty"` // earliest anomalous evidence
	LastAnomalous string `json:"last_anomalous,omitempty"` // latest anomalous evidence
	// RecoveredAt is set ONLY when the incident-level recovery gate passed:
	// observed recovery evidence at/after the last qualifying anomaly in every
	// participating scope. A component-up time never lands here (P1.1).
	RecoveredAt       string `json:"recovered_at,omitempty"`
	RecoveredCaptured bool   `json:"recovered_captured"`
	// ServiceVerified: the recovery above includes an end-to-end check that was
	// itself seen to recover. False with RecoveredCaptured = every failed
	// component recovered, the service was not checked (RCA v3 R2).
	ServiceVerified bool `json:"service_verified"`
	// ComponentRecoveredAt: the last observed component-status recovery. It is
	// reported separately and never presented as incident recovery.
	ComponentRecoveredAt string `json:"component_recovered_at,omitempty"`
	DurationMS           int64  `json:"duration_ms,omitempty"`
	// DurationBasis states what the duration measures:
	// to_recovery | to_last_observation | elapsed_still_active | unknown
	DurationBasis   string `json:"duration_basis"`
	MonitoringUntil string `json:"monitoring_until,omitempty"`
	WindowStart     string `json:"window_start"`
	WindowEnd       string `json:"window_end"`
}

// classifyServiceScope derives the §12 service classification from what the
// targets themselves are — an operator-actionable split, never a guess about
// unobserved infrastructure: private address → customer-managed internal;
// public address → public endpoint; DNS name → external / third-party service.
func classifyServiceScope(targets []string) string {
	if len(targets) == 0 {
		return ""
	}
	t := targets[0]
	if ip := net.ParseIP(strings.Split(t, ":")[0]); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() {
			return "customer-managed internal application"
		}
		return "public endpoint"
	}
	if strings.Contains(t, ".") {
		return "external / third-party service"
	}
	return ""
}

type rcaReportScope struct {
	Services []string `json:"services,omitempty"` // named apps/services (operator identifiers)
	// §12: what KIND of service the subject is — ownership and next actions
	// differ between a customer-managed app and a third-party SaaS.
	ServiceClassification string   `json:"service_classification,omitempty"`
	Targets               []string `json:"targets,omitempty"` // probe/impact targets (service name first, IP secondary)
	Devices               []string `json:"devices,omitempty"`
	Sites                 []string `json:"sites,omitempty"`
	Regions               []string `json:"regions,omitempty"`
	Accounts              []string `json:"accounts,omitempty"`
	Vantages              []string `json:"vantages,omitempty"` // observing vantages that saw anomalies
	Seams                 []string `json:"seams,omitempty"`    // provider boundaries in the grounding context
	PathsCount            int      `json:"paths_count,omitempty"`
}

type rcaReportSummaries struct {
	// Management: what happened / still happening / duration / impact
	// (telemetry-qualified) / cause status / decision / next. ~100-140 words.
	Management string `json:"management"`
	// NOC quick-read: structured fields, 30-second scan.
	Noc []rcaKV `json:"noc"`
	// WhySuspected / WhyNotConfirmed: evidence-specific, never circular.
	WhySuspected    string   `json:"why_suspected,omitempty"`
	WhyNotConfirmed []string `json:"why_not_confirmed,omitempty"`
	RequiredConfirm string   `json:"required_confirmation,omitempty"`
}

type rcaCascadeStage struct {
	Stage     string `json:"stage"`
	Witnessed bool   `json:"witnessed"`
	Root      bool   `json:"root"`
	Note      string `json:"note"`
}

type rcaKV struct {
	K string `json:"k"`
	V string `json:"v"`
}

// rcaEvidenceSummary — the NOC evidence read (docs/design/rca-evidence-summary.md):
// distinct SYMPTOMS · INDEPENDENT SOURCES · duration are the headline; each
// symptom carries a render-side time-density series (repetition made visible,
// never counted as evidence); the verdict names its reason in operator words;
// the raw observation total is the LAST, muted line. A raw count never appears
// without its unit of meaning, and the word "signals" never reaches the UI.
type rcaEvidenceSummary struct {
	SymptomCount       int             `json:"symptom_count"`
	IndependentSources int             `json:"independent_sources"`
	SourceNames        []string        `json:"source_names,omitempty"`
	VerdictReason      string          `json:"verdict_reason"`
	Symptoms           []rcaSymptomRow `json:"symptoms"`
	Observations       int             `json:"observations"`     // raw rows collected — muted, collapsed
	LastObservation    string          `json:"last_observation"` // freshness, e.g. "18s ago"
}

// rcaSymptomRow is one distinct manifestation: NOC label + which source class
// saw it + onset/latest + a bucketed observation-density series for the bar.
type rcaSymptomRow struct {
	Label        string `json:"label"`
	Kind         string `json:"kind"`
	Source       string `json:"source"`
	First        string `json:"first"`
	Last         string `json:"last"`
	Observations int    `json:"observations"`
	Buckets      []int  `json:"buckets"`
	// standing: a posture/exposure finding with no first-seen time — a standing
	// property, not an event. It stays in the evidence appendix but never
	// enters the detailed timeline (owner review 2026-11-11, gap 5).
	standing bool
}

type rcaSignalSummary struct {
	Total     int `json:"total"`
	Attached  int `json:"attached"`
	Anomalous int `json:"anomalous"` // attached, non-clear
	Clears    int `json:"clears"`
	// EvidenceGroups (P1.7): distinct (observer, entity) groups among the
	// anomalous evidence — derived signals from one measurement source count
	// once. Signal counts are volume; groups are the deduplicated evidence.
	EvidenceGroups  int    `json:"evidence_group_count"`
	UniqueObservers int    `json:"unique_observers"`
	PeakSeverity    string `json:"peak_severity"`
	// Probe detail — present only when active-probe evidence exists. Values are
	// included only when actually measured; absent means unknown, not zero.
	Probe *rcaProbeSummary `json:"probe,omitempty"`
}

type rcaProbeSummary struct {
	Observations     int      `json:"observations"` // the case's attached check results (anomalies, not every run)
	Failed           int      `json:"failed"`       // results that failed outright (rcaProbeOutcome)
	Degraded         int      `json:"degraded"`     // results that answered worse than usual
	HTTPErrors       int      `json:"http_errors,omitempty"`
	AffectedVantages []string `json:"affected_vantages,omitempty"`
	FailureStages    []string `json:"failure_stages,omitempty"`
	PeakLossPct      *float64 `json:"peak_loss_pct,omitempty"`
	BaselineRttMs    *float64 `json:"baseline_rtt_ms,omitempty"`
	PeakRttMs        *float64 `json:"peak_rtt_ms,omitempty"`
	FirstFailed      string   `json:"first_failed,omitempty"`
	LastFailed       string   `json:"last_failed,omitempty"`
	// Independence is stated only when known (verdict gate); never assumed.
	IndependenceNote string `json:"independence_note,omitempty"`
	// LastTransaction: the most recent FAILED synthetic check's per-phase
	// results — the actual protocol outcome, not just "it failed".
	LastTransaction *rcaProbeTransaction `json:"last_transaction,omitempty"`
}

// rcaProbeTransaction is one measured check transaction (per-phase timings and
// outcome). Absent fields were not measured — never zero.
type rcaProbeTransaction struct {
	Target     string   `json:"target,omitempty"`
	Method     string   `json:"method,omitempty"`
	StatusCode int      `json:"status_code,omitempty"`
	FailClass  string   `json:"fail_class,omitempty"`
	DNSMs      *float64 `json:"dns_ms,omitempty"`
	TCPMs      *float64 `json:"tcp_ms,omitempty"`
	TLSMs      *float64 `json:"tls_ms,omitempty"`
	TTFBMs     *float64 `json:"ttfb_ms,omitempty"`
	TotalMs    *float64 `json:"total_ms,omitempty"`
	At         string   `json:"at,omitempty"`
}

type rcaEvidenceLane struct {
	Class string `json:"class"` // engine modality key
	Label string `json:"label"` // NOC label
	// Availability: available | no_data. State: anomalous | normal | no_data |
	// not_applicable. "No data" is coverage ABSENCE — it never reads as healthy
	// and never contributes to confidence.
	Availability string `json:"availability"`
	State        string `json:"state"`
	Observations int    `json:"observations"`
	Anomalous    int    `json:"anomalous"`
	Finding      string `json:"finding"`
	From         string `json:"from,omitempty"`
	To           string `json:"to,omitempty"`
	// Coverage quality (P1): full | partial | none | not_applicable. A lane that
	// observed cleanly but did not span the full incident window is PARTIAL —
	// "no anomaly observed during available coverage", never a clean green Normal.
	Coverage        string `json:"coverage"`
	MissingInterval string `json:"missing_interval,omitempty"`
	// CountsTowardConfidence: this lane is among the verdict gate's trusted /
	// covering modalities for the top hypothesis.
	CountsTowardConfidence bool `json:"counts_toward_confidence"`
	// Assessment is the canonical Phase C coverage verdict for this lane (quality
	// state, overlap/ratio, leading/trailing/internal gaps, cadence provenance,
	// eligibility + reason codes). The legacy State/Coverage/MissingInterval fields
	// above are DERIVED from it; Phase D renders the richer struct directly.
	Assessment *CoverageAssessment `json:"assessment,omitempty"`
}

type rcaCloudChange struct {
	Kind        string `json:"kind"` // cloud_change | cloud_audit | security_policy_change
	Provider    string `json:"provider,omitempty"`
	EventSource string `json:"event_source,omitempty"`
	RequestID   string `json:"request_id,omitempty"` // provider event key
	Account     string `json:"account,omitempty"`
	Region      string `json:"region,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Actor       string `json:"actor,omitempty"`
	At          string `json:"at"`
	// DeltaSeconds: change time minus first anomalous observation (negative =
	// change preceded the symptom). Present only when both times are known.
	DeltaSeconds *int64 `json:"delta_seconds,omitempty"`
	// Relationship: same_resource | same_service | same_account_region |
	// temporal_only. Never a causal claim.
	Relationship string `json:"relationship"`
	Attached     bool   `json:"attached"`
	Explanation  string `json:"explanation"`
}

type rcaHypothesis struct {
	// Type separates a symptom classification from a causal hypothesis (§15).
	Type string `json:"type"`
	// Taxonomy (P1.9): the observation and the causal role are INDEPENDENT
	// axes — a condition can be confirmed as observed AND ruled out as origin.
	ObservationState string   `json:"observation_state"` // not_observed | observed | confirmed
	CausalRole       string   `json:"causal_role"`       // possible_origin | probable_origin | downstream_consequence | symptom | ruled_out_as_origin
	CandidacyState   string   `json:"candidacy_state"`   // active | ruled_out | not_ranked_as_cause
	Rank             int      `json:"rank"`
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	Problem          string   `json:"problem"` // what the possible problem is → the suspect
	Domain           string   `json:"domain,omitempty"`
	Confidence       float64  `json:"confidence"`
	Label            string   `json:"label"` // engine confidence_label
	Supporting       []string `json:"supporting,omitempty"`
	Contradicted     bool     `json:"contradicted"`
	Contradicting    []string `json:"contradicting,omitempty"`
	Missing          []string `json:"missing,omitempty"`
	ConfirmWhen      []string `json:"confirm_when,omitempty"`
	Owner            string   `json:"owner,omitempty"`
	// Evidence (RCA v3 E6): the signals behind Supporting / Contradicting, by id.
	// Absent when the engine recorded none for this version — never "none".
	Evidence *rcaHypothesisEvidence `json:"evidence,omitempty"`
}

// FaultLocalization (P1.3/P1.4): where the evidence converges — a seam,
// domain or object boundary. Localization NARROWS the fault; it never names
// the cause. The seam/locus that used to be presented as "root cause" lives
// here now.
type FaultLocalization struct {
	Localized  bool     `json:"localized"`
	Statement  string   `json:"statement"`
	Object     string   `json:"object,omitempty"`
	ObjectType string   `json:"object_type,omitempty"` // e.g. "ipsec seam (localization domain)"
	Evidence   []string `json:"evidence,omitempty"`
}

// RootCause may claim identification ONLY when a causal mechanism AND a
// causal object are established (P1.3). A confirmed fault condition, a
// confirmed signature, seam grounding or high confidence never set it.
type RootCause struct {
	Identified bool     `json:"identified"`
	Statement  string   `json:"statement"` // best-hypothesis "possibly because of X" wording when false
	Mechanism  string   `json:"mechanism,omitempty"`
	Object     string   `json:"object,omitempty"`
	ObjectType string   `json:"object_type,omitempty"`
	Owner      string   `json:"owner,omitempty"`
	Evidence   []string `json:"evidence,omitempty"`
	// #113 point 4 cause honesty: an unidentified root cause never renders as a
	// bare "not identified" — the best live hypothesis is named as "possibly
	// because of X" together with its evidence STATE: what is in hand and what
	// is still missing (hypothesis gaps + the object's own evidence_missing).
	// All empty when no hypothesis has supporting evidence (honest absence).
	PossibleCause   string   `json:"possible_cause,omitempty"`
	EvidenceKnown   []string `json:"evidence_known,omitempty"`
	EvidenceMissing []string `json:"evidence_missing,omitempty"`
}

type rcaOwnerCandidate struct {
	Team   string `json:"team"`
	Reason string `json:"reason"`
}

// AtAGlance — the owner-mandated first section (#113 point 2): where · what
// possibly happened · possible owner(s). The causality path renders alongside it
// from Report.Topology (broken areas red, rcaPathGraphSVG). Wording rules:
// "possible owner(s)" whenever the root cause is unconfirmed; "possibly because
// of X" for an unconfirmed best hypothesis — never a bare claim, never a bare
// "not identified".
type AtAGlance struct {
	Where      string `json:"where"`
	WhereBasis string `json:"where_basis,omitempty"` // localization | scope | none
	What       string `json:"what"`                  // what (possibly) happened
	// OwnersLabel: "Owner" only when the root cause is identified with an
	// owner; otherwise "Possible owner(s)".
	OwnersLabel  string   `json:"owners_label"`
	Owners       []string `json:"owners"`
	OwnersReason string   `json:"owners_reason,omitempty"`
}

type Ownership struct {
	TriageOwner     string              `json:"triage_owner"` // NOC unless evidence says otherwise
	TriageReason    string              `json:"triage_reason"`
	SuspectedDomain string              `json:"suspected_domain"` // Undetermined until evidence
	Candidates      []rcaOwnerCandidate `json:"candidates,omitempty"`
	// TechnicalOwner: the internal team investigating. An external provider is
	// never handed accountability without demarcation (P1.10).
	TechnicalOwner    string `json:"technical_owner,omitempty"`
	ExternalCandidate string `json:"external_candidate,omitempty"`
	// Demarcation: not_started | local_checks_pending | provider_boundary_confirmed
	Demarcation      string `json:"demarcation,omitempty"`
	DemarcationBasis string `json:"demarcation_basis,omitempty"`
	EscalationOwner  string `json:"escalation_owner"`
	EscalationReason string `json:"escalation_reason"`
}

type rcaDecision struct {
	Decision   string `json:"decision"` // Open incident | Investigate | Monitor | Hold
	Reason     string `json:"reason"`
	PolicyID   string `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	// Explicit, policy-driven mechanics — never vague prose.
	OpenThreshold    string `json:"open_threshold"`
	MonitoringWindow string `json:"monitoring_window"`
	AutoCloseWhen    string `json:"auto_close_when"`
	ReopenWhen       string `json:"reopen_when"`
	EscalateWhen     string `json:"escalate_when"`
	// Escalation as an EXECUTED state, never future-tense prose when its
	// conditions already hold at report time (owner feedback).
	EscalationState string `json:"escalation_state"` // triggered | armed
	EscalationAt    string `json:"escalation_at,omitempty"`
	// Auto-close eligibility evaluated at report time: monitoring completed
	// without recurrence ⇒ eligible even when historical impact was confirmed.
	AutoCloseEligible bool `json:"auto_close_eligible"`
	// Ticket RECOMMENDATION vs EXECUTION are separate states (P1.12): the
	// policy's recommendation, its reason, and — when they disagree with the
	// executed ticket state — an explicit explanation. Never a silent split.
	TicketRecommended     string `json:"ticket_recommended"` // open | hold
	TicketRecommendReason string `json:"ticket_recommend_reason"`
	TicketExecutionNote   string `json:"ticket_execution_note,omitempty"`
}

type rcaAction struct {
	Priority int    `json:"priority"`
	Action   string `json:"action"`
	Owner    string `json:"owner"`
	// OperationalPriority (P1 model): "P1" = immediate restoration/containment,
	// must be worked now; "P2" = diagnostic/corrective/prevention after
	// stabilization. Labelled separately from incident severity by design.
	OperationalPriority string `json:"operational_priority"`
	Purpose             string `json:"purpose,omitempty"` // restoration | discrimination | validation | monitoring
	ExpectedResult      string `json:"expected_result,omitempty"`
	EscalateWhen        string `json:"escalate_when,omitempty"`
}

// ---- vocabulary --------------------------------------------------------------

// Lane labels — the Go mirror of frontend MODALITY_META (labels.ts). When a
// mapping is added on one side, add it on the other.
var rcaLaneLabel = map[string]string{
	"device_telemetry": "Device health",
	"control_plane":    "Routing & link events",
	"passive_flow":     "Traffic flow",
	"active_probe":     "Active checks",
	"management_plane": "Controller / management plane",
	"security":         "Security findings",
}

var rcaLaneOrder = []string{"device_telemetry", "control_plane", "passive_flow", "active_probe", "management_plane"}

// rcaRoutingLinkTokens — kind substrings that make an observation a routing or
// link event. Anything else riding the control-plane lane (a generic
// device_alarm, a syslog "major alarm") is not one (RCA v2 §3.7).
var rcaRoutingLinkTokens = []string{
	"bgp", "ospf", "isis", "adjacency", "route", "routing", "link_state", "lldp",
	"cdp", "stp", "vrrp", "hsrp", "fhrp", "mac_flap", "if_oper", "interface_state",
	"tunnel", "bfd", "omp", "control_connection", "sdwan_control",
}

// rcaIsRoutingOrLinkKind reports whether an engine kind is a routing/link event.
func rcaIsRoutingOrLinkKind(kind string) bool {
	k := strings.ToLower(strings.TrimSuffix(kind, "_clear"))
	for _, t := range rcaRoutingLinkTokens {
		if strings.Contains(k, t) {
			return true
		}
	}
	return false
}

// rcaLaneHasRoutingOrLinkKind reports whether any anomalous observation on the
// lane is a routing/link event. A lane with no anomalous observation reports
// true, so its generic label stands.
func rcaLaneHasRoutingOrLinkKind(anomalous []map[string]any, lane string) bool {
	seen := false
	for _, sig := range anomalous {
		if asString(sig["modality_class"]) != lane {
			continue
		}
		seen = true
		if rcaIsRoutingOrLinkKind(asString(sig["kind"])) {
			return true
		}
	}
	return !seen
}

// rcaLaneLabelIn labels an evidence lane by what actually rode it (RCA v2 §3.7):
// the control-plane lane reads "Routing & link events" only when a routing or
// link event is among its anomalous observations; a lane carrying only device
// alarms says so.
func rcaLaneLabelIn(lane string, anomalous []map[string]any) string {
	if lane == "control_plane" && !rcaLaneHasRoutingOrLinkKind(anomalous, lane) {
		return "Device alarms"
	}
	return rcaLaneLabel[lane]
}

// Owner tokens (catalog verdict.owner) → team language. Mirror of OWNER_LABEL
// in labels.ts.
var OwnerTeam = map[string]string{
	"netops": "NetOps", "network_ops": "NetOps", "isp": "ISP / carrier",
	"carrier": "Carrier", "cloud_provider": "Cloud provider", "app_team": "Application team",
	"colo_provider": "Colo provider", "sdwan_vendor": "SD-WAN vendor", "platform": "Platform operations",
}

// Failure stage from probe/synthetic signal kinds — the NOC's "where in the
// transaction did it die" axis. Derived, since no stage column exists.
func rcaFailureStage(kind string) string {
	switch {
	case strings.Contains(kind, "dns"):
		return "DNS"
	case strings.Contains(kind, "tcp"):
		return "TCP connect"
	case strings.Contains(kind, "tls"), strings.Contains(kind, "cert"):
		return "TLS"
	case strings.Contains(kind, "http"):
		return "HTTP"
	case strings.Contains(kind, "timeout"):
		return "Timeout"
	case strings.Contains(kind, "icmp"), kind == "probe_loss":
		return "Packet loss"
	case strings.Contains(kind, "rtt"), strings.Contains(kind, "latency"):
		return "Latency"
	default:
		return ""
	}
}

// App-impact / customer-facing evidence kinds (mirror of the confirmability
// audit's APP_GROUNDABLE set, display side).
// rcaStateUp buffers a semantic up-state event until firstObs is known.
type rcaStateUp struct {
	sig map[string]any
	ts  time.Time
}

// rcaIsRecoveryStateSignal reports whether a signal is semantic recovery
// evidence (§17): a *_status kind asserting the resource came back
// (state up/established/…, severity info) — e.g. ipsec_tunnel_status up.
// Status lanes signal recovery this way rather than with *_clear kinds.
func rcaIsRecoveryStateSignal(sig map[string]any) bool {
	kind := fmt.Sprintf("%v", sig["kind"])
	if !strings.HasSuffix(kind, "_status") {
		return false
	}
	if strings.ToLower(fmt.Sprintf("%v", sig["severity"])) != "info" {
		return false
	}
	a, _ := sig["attrs"].(string)
	if a == "" {
		return false
	}
	var at struct {
		State string `json:"state"`
	}
	if json.Unmarshal([]byte(a), &at) != nil {
		return false
	}
	switch strings.ToLower(at.State) {
	case "up", "established", "reachable", "healthy", "ok":
		return true
	}
	return false
}

// rcaIsRealUserImpactKind: evidence produced by REAL user sessions or the
// serving infrastructure itself (§5) — the only kinds that may support a
// real-user impact CLAIM. A failed synthetic check is never in this set, and
// neither is a flow-volume delta (see rcaIsRealUserIndicatorKind).
func rcaIsRealUserImpactKind(kind, entityType string) bool {
	switch kind {
	case "lb_5xx", "lb_target_unhealthy", "app_error_rate_high", "app_latency_high", "lb_4xx_high":
		return true
	case "cloud_health":
		return entityType == "app"
	}
	return false
}

// rcaIsRealUserIndicatorKind: real-traffic INDICATORS (P1.5). A traffic-volume
// change shows real traffic behaved differently; it does not prove failed user
// transactions — demand shifts, routing changes and collection loss all
// produce the same delta. Indicator, never confirmation.
func rcaIsRealUserIndicatorKind(kind string) bool {
	switch kind {
	case "flow_volume_anomaly", "flow_reset_anomaly", "flow_completion_anomaly":
		return true
	}
	return strings.HasPrefix(kind, "flow_") && !strings.HasSuffix(kind, "_clear")
}

// rcaIsSyntheticImpactKind: a customer-path synthetic/probe failure — proves
// the configured transaction failed from that vantage, nothing more (§5).
func rcaIsSyntheticImpactKind(kind, probeScope string) bool {
	if strings.HasPrefix(kind, "synthetic_") || strings.HasPrefix(kind, "probe_") {
		return probeScope == "customer_path"
	}
	return false
}

var rcaCloudChangeKinds = map[string]bool{
	"cloud_change": true, "cloud_audit": true, "security_policy_change": true,
}

// FmtDur renders a duration for operators ("3m 15s", "1h 04m").
func FmtDur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	switch {
	case h > 0:
		return fmt.Sprintf("%dh %02dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm %02ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

// ---- hypotheses blob decoding --------------------------------------------------

// rcaHypEntry is one ranked hypothesis as the engine persisted it.
type rcaHypEntry struct {
	ID         string  `json:"id"`
	Title      string  `json:"title"`
	Confidence float64 `json:"confidence"`
	// Coverage is the engine's PRE-penalty clause coverage (required share +
	// optional bonus); nil on blobs persisted before the engine wrote it.
	Coverage        *float64 `json:"coverage,omitempty"`
	ConfidenceLabel string   `json:"confidence_label"`
	Contradicted    bool     `json:"contradicted"`
	Contradictions  []string `json:"contradictions"`
	Satisfied       []string `json:"satisfied"`
	Missing         []string `json:"missing"`
	BlastRadius     string   `json:"blast_radius"`
	OperatorPhrase  string   `json:"operator_phrase"`
	// ContextStory (owner D1, engine contract 2026-11-11): the hypothesis is a
	// BACKGROUND story about the device (a standing posture or exposure finding
	// co-occurring with a fault), never a cause. Objects persisted before the
	// engine emitted the flag are caught by noclabel.IsContextStory's id list.
	ContextStory bool `json:"context_story"`
	CausalChain  []struct {
		Stage     string   `json:"stage"`
		Witnessed bool     `json:"witnessed"`
		Root      bool     `json:"root"`
		Note      string   `json:"note"`
		Kinds     []string `json:"kinds"`
	} `json:"causal_chain"`
	Verdict struct {
		Tier              string   `json:"verdict_tier"`
		Owner             string   `json:"owner"`
		Layer             string   `json:"layer"`
		Reasons           []string `json:"reasons"`
		FirstSteps        []string `json:"first_steps"`
		IndependentPair   []string `json:"independent_pair"`
		ModalityCoverage  []string `json:"modality_coverage"`
		ObserverCoverage  []string `json:"observer_coverage"`
		TrustedModalities []string `json:"trusted_modalities"`
	} `json:"verdict"`
}

type rcaHypBlob struct {
	Ranking struct {
		Hypotheses []rcaHypEntry `json:"hypotheses"`
	} `json:"ranking"`
	GroundingContext struct {
		Seams []struct {
			SeamID   string `json:"seam_id"`
			SeamType string `json:"seam_type"`
		} `json:"seams"`
	} `json:"grounding_context"`
}

// cascadeStages projects the TOP hypothesis's causal chain for the report.
// Witnessed rungs carry evidence; unwitnessed rungs stay visible and honest
// ("not observed" is part of the propagation story, not a claim).
// rcaHypothesisType classifies a hypothesis for the report (§15): an
// experience/degradation signature is a SYMPTOM CLASSIFICATION — it names what
// was observed, never a cause. Everything else proposes a causal domain.
func rcaHypothesisType(id string) string {
	l := strings.ToLower(id)
	if strings.Contains(l, "experience") || strings.Contains(l, "degraded") {
		return "symptom classification"
	}
	return "causal hypothesis"
}

// providerChangeNoun renders "An AWS" / "An Azure" / "A cloud" with the right
// article and brand casing for the change-correlation sentences.
func providerChangeNoun(p string) string {
	switch strings.ToLower(p) {
	case "aws":
		return "An AWS"
	case "azure":
		return "An Azure"
	case "gcp":
		return "A GCP"
	case "":
		return "A cloud"
	}
	return "A " + p
}

// rcaSignalWordSweep rewrites the engine noun "signal(s)" into the operator
// noun wherever data-carried prose (catalog notes) reaches a rendered document.
var rcaSignalWordSweep = strings.NewReplacer(
	"signals", "evidence", "Signals", "Evidence", "signal", "evidence", "Signal", "Evidence",
)

func cascadeStages(hb rcaHypBlob) []rcaCascadeStage {
	if len(hb.Ranking.Hypotheses) == 0 {
		return nil
	}
	var out []rcaCascadeStage
	for _, c := range hb.Ranking.Hypotheses[0].CausalChain {
		// Catalog notes speak engine ("No routing-protocol signals seen") — the
		// rendered document speaks operator (2026-07-18 terminology rule: the
		// word "signals" reads as independent clues and never reaches the UI).
		note := rcaSignalWordSweep.Replace(c.Note)
		if note == "" && len(c.Kinds) > 0 {
			parts := make([]string, 0, len(c.Kinds))
			for _, k := range c.Kinds {
				parts = append(parts, strings.ReplaceAll(k, "_", " "))
			}
			note = strings.Join(parts, " · ")
		}
		out = append(out, rcaCascadeStage{Stage: c.Stage, Witnessed: c.Witnessed, Root: c.Root, Note: note})
	}
	return out
}

func decodeHypotheses(meta map[string]any) rcaHypBlob {
	var hb rcaHypBlob
	if h, ok := meta["hypotheses"].(string); ok && h != "" {
		// best-effort: absent/malformed blob → empty ranking (renders honestly)
		_ = json.Unmarshal([]byte(h), &hb)
	}
	return hb
}

// ---- the builder ---------------------------------------------------------------

type ReportInput struct {
	ID      string
	Meta    map[string]any
	Signals []map[string]any // AFTER mergeTimelineEvidence (attached/link_status stamped)
	// Evidence: the version's corr_evidence rows as read (caller scope, owner
	// clause). Only subject_kind=hypothesis rows are used, per hypothesis (E6).
	Evidence []map[string]any
	// LaterRecoveries: recoveries of this case's own entities seen after its window
	// (LaterRecoveryQuery). LaterRecoveriesUnread: that read failed, so the report
	// must not present its silence as "no recovery".
	LaterRecoveries       []map[string]any
	LaterRecoveriesUnread bool
	// Monitoring: what the monitoring check read (PlanMonitoring); nil = not
	// read, which leaves an ended window "not verified" (RCA v3 R2b).
	Monitoring *MonitoringEvidence
	Edges      []map[string]any
	Ticket     map[string]any // ticketStatusView output ("state": …)
	Policy     ticketing.IncidentPolicy
	// PolicyConfigured: false → Policy is the platform default, and the report
	// says so instead of implying tenant intent.
	PolicyConfigured bool
	Path             any // rcaPathBlock output (may be nil)
	Now              time.Time
	// SurvivingIncidentID: for a merged/superseded source case, the terminal
	// surviving correlation id the handler resolved (resolveMergeChain, tenant-
	// scoped). Empty in unit tests → the builder falls back to meta["merged_into"].
	SurvivingIncidentID string
	// Lifecycle: the caller-tenant's manual/ITSM lifecycle stamps (acknowledged,
	// mitigation, recovered …) loaded by the HTTP layer. nil = none — the
	// corresponding detection milestones stay honestly absent.
	Lifecycle timeintel.Lifecycle
}

const laterRecoveriesUnreadNote = "Recoveries after the case window could not be read."

func BuildReport(in ReportInput) Report {
	meta := in.Meta
	// Owner D1 (2026-11-11): background stories leave the causal ranking before
	// anything is worded. Every downstream reader (title, analysis, ownership,
	// actions, hypotheses, accounting) sees the CAUSAL blob; the stories go to
	// the background band. When the persisted top was a background story, the
	// headline verdict is the causal leader's own gate, capped at the object's.
	hbAll := decodeHypotheses(meta)
	hb, ctxStories := splitContextStories(hbAll)
	verdict := headlineVerdict(fmt.Sprintf("%v", meta["verdict_tier"]), hbAll, hb)
	state := strings.ToLower(fmt.Sprintf("%v", meta["state"]))
	// The ranking blob is the live analysis; the scalar column can lag it
	// (Phase 0 finding D1b: report title disagreed with the workspace on the
	// same case). Prefer the ranking's leader whenever it is present.
	topHyp := fmt.Sprintf("%v", meta["top_hypothesis"])
	switch {
	case len(hb.Ranking.Hypotheses) > 0 && hb.Ranking.Hypotheses[0].ID != "":
		topHyp = hb.Ranking.Hypotheses[0].ID
	case len(hbAll.Ranking.Hypotheses) > 0:
		topHyp = "undetermined" // only background stories ranked — no cause leads
	}
	// The confirming pair of the headline verdict (D3): read once, used by the
	// real-user impact axis, the decision wording and the promotion gate.
	pair := buildConfirmingPair(hb, in.Signals)
	version := int(asFloat(meta["version"]))

	// ---- classify the slice ----------------------------------------------------
	var (
		anomalous, clears        []map[string]any
		observers                = map[string]bool{}
		anomObservers            = map[string]bool{}
		laneTotal, laneAnomalous = map[string]int{}, map[string]int{}
		laneMin, laneMax         = map[string]time.Time{}, map[string]time.Time{}
		// laneObs: the full per-observation timestamp series per lane, feeding the
		// Phase C coverage engine's rich path (internal-gap + inter-arrival cadence).
		laneObs = map[string][]time.Time{}
		// laneSeriesBy: the same observations split per (entity, metric) — the
		// only honest base for a cadence (RCA v2 §3.6).
		laneSeriesBy            = map[string]map[string][]time.Time{}
		firstObs, lastObs       time.Time
		firstRealUserTS         time.Time
		peakSevRank             int
		peakSev                 = "unknown"
		peakSevKind             string
		sevCounts               = map[string]int{}
		impactAnomalies         int
		impactSynthetic         int // customer-path check results that FAILED
		impactSynDegraded       int // … that were degraded (latency, partial loss)
		impactRealUser          int
		impactRealUserIndicator int
		realUserLanesPresent    bool
		changes                 []rcaCloudChange
		stateUps                []rcaStateUp
	)
	sevRank := map[string]int{"info": 1, "warn": 2, "high": 3, "crit": 4}
	for _, sig := range in.Signals {
		kind := fmt.Sprintf("%v", sig["kind"])
		lane := fmt.Sprintf("%v", sig["modality_class"])
		attached, _ := sig["attached"].(bool)
		ts, tsOK := parseChTS(fmt.Sprintf("%v", sig["ts"]))
		if tsOK {
			if laneMin[lane].IsZero() || ts.Before(laneMin[lane]) {
				laneMin[lane] = ts
			}
			if ts.After(laneMax[lane]) {
				laneMax[lane] = ts
			}
			laneObs[lane] = append(laneObs[lane], ts)
			if laneSeriesBy[lane] == nil {
				laneSeriesBy[lane] = map[string][]time.Time{}
			}
			sk := rcaSeriesKey(sig)
			laneSeriesBy[lane][sk] = append(laneSeriesBy[lane][sk], ts)
		}
		laneTotal[lane]++
		// Semantic recovery evidence (§17): status lanes signal recovery as
		// state=up/established events, not *_clear kinds. Buffer them — only
		// an up observed AFTER the first anomaly is recovery (a healthy
		// assertion from before the fault proves nothing about it).
		if rcaIsRecoveryStateSignal(sig) {
			if tsOK {
				stateUps = append(stateUps, rcaStateUp{sig: sig, ts: ts})
			}
			continue
		}
		if strings.HasSuffix(kind, "_clear") {
			// observed recovery evidence; the RecoveryReconciler reads clear_ts/ts
			clears = append(clears, sig)
			continue
		}
		if o := fmt.Sprintf("%v", sig["observer_id"]); o != "" && o != "<nil>" {
			observers[o] = true
		}
		if !attached {
			continue
		}
		anomalous = append(anomalous, sig)
		laneAnomalous[lane]++
		// Corroboration for incident severity counts MEASUREMENT observers only:
		// a security rule is evidence about the device, never a second witness
		// of the fault (owner D3, 2026-11-11).
		if o := fmt.Sprintf("%v", sig["observer_id"]); o != "" && o != "<nil>" && lane != "security" {
			anomObservers[o] = true
		}
		// A standing security finding (posture / exposure) is re-sent with a
		// fresh timestamp on every scan: it has no onset, so it never dates the
		// incident (first observed, duration) unless it carries its own
		// first-seen time (owner review 2026-11-11, gap 5).
		if tsOK && !(rcaIsStandingFindingKind(kind) && rcaFindingFirstSeen(sig) == "") {
			if firstObs.IsZero() || ts.Before(firstObs) {
				firstObs = ts
			}
			if ts.After(lastObs) {
				lastObs = ts
			}
		}
		sev := strings.ToLower(fmt.Sprintf("%v", sig["severity"]))
		sevCounts[sev]++
		if sevRank[sev] > peakSevRank {
			peakSevRank, peakSev = sevRank[sev], sev
			peakSevKind = kind
		}
		entityType := fmt.Sprintf("%v", sig["entity_type"])
		probeScope := fmt.Sprintf("%v", sig["probe_scope"])
		switch {
		case rcaIsRealUserImpactKind(kind, entityType):
			impactAnomalies++
			impactRealUser++
			if tsOK && (firstRealUserTS.IsZero() || ts.Before(firstRealUserTS)) {
				firstRealUserTS = ts
			}
		case rcaIsRealUserIndicatorKind(kind):
			impactAnomalies++
			impactRealUserIndicator++
		case rcaIsSyntheticImpactKind(kind, probeScope):
			impactAnomalies++
			switch rcaProbeOutcome(kind, fmt.Sprintf("%v", sig["metric_name"]), asFloat(sig["value"])) {
			case rcaProbeFailed:
				impactSynthetic++
			case rcaProbeDegraded:
				impactSynDegraded++
			}
		}
		if rcaCloudChangeKinds[kind] {
			changes = append(changes, decodeCloudChange(sig, true))
		}
	}
	// unattached cloud changes in the window still matter (§8) — temporal context
	for _, sig := range in.Signals {
		kind := fmt.Sprintf("%v", sig["kind"])
		attached, _ := sig["attached"].(bool)
		if rcaCloudChangeKinds[kind] && !attached && !strings.HasSuffix(kind, "_clear") {
			changes = append(changes, decodeCloudChange(sig, false))
		}
	}
	// real-user impact is observable only where real-traffic telemetry exists:
	// the passive-flow lane, or LB/app-edge kinds (they ride device_telemetry).
	realUserLanesPresent = laneTotal["passive_flow"] > 0 || impactRealUser > 0
	for _, sig := range in.Signals {
		switch fmt.Sprintf("%v", sig["kind"]) {
		case "lb_5xx", "lb_target_unhealthy", "app_error_rate_high", "app_latency_high", "lb_4xx_high":
			realUserLanesPresent = true
		}
	}

	// ---- evidence coverage (Phase C/D) --------------------------------------------
	// Built here — BEFORE the impact axes — so the impact renderers are DRIVEN by the
	// same per-lane CoverageAssessment (impact_eligible) instead of an ad-hoc min/max
	// slack test. Both impact axes and both renderers read one assessment, so they can
	// never disagree (kills the false "none detected" on insufficient coverage).
	tenant := fmt.Sprintf("%v", meta["tenant_id"])
	laneSeries := map[string][][]time.Time{}
	for lane, bySeries := range laneSeriesBy {
		keys := make([]string, 0, len(bySeries))
		for k := range bySeries {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			laneSeries[lane] = append(laneSeries[lane], bySeries[k])
		}
	}
	coverage := buildEvidenceCoverage(tenant, laneTotal, laneAnomalous, laneObs, laneSeries, laneMin, laneMax, hb, anomalous, firstObs, lastObs, in.Now)

	// ---- states -------------------------------------------------------------------
	// Recovery is an ASSESSMENT, not a synonym for "the window closed": an
	// object that quiesced because its signals aged out has merely stopped
	// being observed (§17 — "no additional data" is not "successful recovery").
	// Merge buffered semantic up-events: only those after the first anomaly
	// are recovery evidence for THIS fault.
	for _, su := range stateUps {
		if !firstObs.IsZero() && su.ts.After(firstObs) {
			clears = append(clears, su.sig)
		}
	}
	// RecoveryReconciler (P1.1): component recovery vs service recovery are
	// reconciled per scope; incident-level recovery exists only when the last
	// recovery evidence is at/after the last qualifying anomaly in every
	// participating scope. A tunnel-up while probes keep failing is component
	// recovery + residual degradation, never incident recovery.
	// An undated standing finding has no lifecycle — it never opens, holds or
	// closes a recovery scope (owner review 2026-11-11, gap 5).
	// Tracker 443: only a recovery about one of those dated anomalies' own
	// entities is this incident's — the slice carries every clear in the
	// object's time bounds tenant-wide, so another port's link-up is in it.
	dated := rcaDatedAnomalies(anomalous)
	clears = append(clears, in.LaterRecoveries...)
	recoveries := RecoveryEvidenceForIncident(dated, clears)
	ra := ReconcileRecovery(dated, recoveries)
	recovered := ra.At // zero unless the incident-level gate passed
	recoveryState, recoveryBasis := "not_observed", "No recovery evidence was captured."
	orderUnknown := ra.Component.State == "not_observed" && !ra.componentAt.IsZero() ||
		ra.Service.State == "not_observed" && !ra.serviceAt.IsZero() ||
		ra.Traffic.State == "not_observed" && !ra.trafficAt.IsZero()
	if orderUnknown {
		recoveryBasis = ra.Component.Basis
		if ra.Traffic.State == "not_observed" && !ra.trafficAt.IsZero() {
			recoveryBasis = ra.Traffic.Basis
		}
		if !ra.serviceAt.IsZero() {
			recoveryBasis = ra.Service.Basis
		}
	}
	switch {
	case ra.Confirmed:
		recoveryState = "explicitly_confirmed"
		recoveryBasis = fmt.Sprintf("%s; last recovery evidence observed %s, at/after the final qualifying anomaly in every participating scope.",
			CountNoun(len(recoveries), "recovery observation"), FmtUTC(ra.At))
		if !ra.ServiceVerified() {
			recoveryBasis += " " + ra.serviceNotVerified()
		}
	case ra.Service.State == "failed_validation":
		recoveryState = "failed_validation"
		recoveryBasis = ra.Service.Basis
	case ra.Service.State == "partial":
		recoveryState = "partial"
		recoveryBasis = ra.Service.Basis
	case ra.Traffic.State == "failed_validation":
		recoveryState = "failed_validation"
		recoveryBasis = ra.Traffic.Basis
	case ra.Traffic.State == "partial":
		recoveryState = "partial"
		recoveryBasis = ra.Traffic.Basis
	case ra.Component.State == "explicitly_confirmed":
		recoveryState = "component_only"
		recoveryBasis = ra.Component.Basis + " End-to-end service recovery is not confirmed."
	case ra.Component.State == "failed_validation":
		recoveryState = "failed_validation"
		recoveryBasis = ra.Component.Basis
	case ra.Component.State == "partial":
		recoveryState = "partial"
		recoveryBasis = ra.Component.Basis
	}
	if in.LaterRecoveriesUnread && !ra.Confirmed {
		recoveryBasis += " " + laterRecoveriesUnreadNote
	}
	incident := "active"
	mergedLifecycle, isMerged := MergeIncidentState(state)
	switch {
	case isMerged:
		// A merged/superseded source is a TOMBSTONE, never "closed": lifecycle,
		// monitoring, ticketing and restoration transfer to the surviving
		// incident. Recovery is NOT overridden to "not applicable" — the
		// reconciled service-recovery state at merge time is a fact the survivor
		// inherits and the report must state (P1 merged-incident lifecycle).
		incident = mergedLifecycle
	case state == "closed" && ra.Confirmed:
		incident = "recovered"
	case state == "closed":
		incident = "no_longer_observed"
		// Ending only by time is an INFERENCE, stated as one — never "recovered".
		// Partial (component-only / failed-validation) recovery keeps its more
		// specific basis; pure silence is stated as inference.
		if recoveryState == "not_observed" {
			recoveryState = "inferred"
			if orderUnknown {
				recoveryBasis = "Inferred from quiescence: the anomalous observations stopped and the window closed. " + recoveryBasis
				break
			}
			recoveryBasis = "Inferred from quiescence: the anomalous observations stopped and the window closed; no explicit recovery evidence was captured."
			if in.LaterRecoveriesUnread {
				recoveryBasis = "Inferred from quiescence: the anomalous observations stopped and the window closed. " + laterRecoveriesUnreadNote
			}
		}
	case ra.Confirmed:
		incident = "recovering"
		// Recovery evidence exists but anomalies continued after it, or a scope's
		// validation failed → the incident is STILL FAILING; it stays active.
	}

	analysis := "observed"
	label := ""
	contradictedTop := false
	if len(hb.Ranking.Hypotheses) > 0 {
		h0 := hb.Ranking.Hypotheses[0]
		label = strings.ToLower(h0.ConfidenceLabel)
		contradictedTop = h0.Contradicted
	}
	switch {
	case verdict == "confirmed":
		analysis = "confirmed"
	case label == "likely":
		analysis = "probable"
	case verdict == "suspected":
		analysis = "suspected"
	}
	if contradictedTop && analysis != "confirmed" {
		// leading cause ruled out and nothing confirmed → the analysis is honest
		// about being inconclusive, not "suspected" of a dead hypothesis.
		alive := false
		for _, h := range hb.Ranking.Hypotheses {
			if !h.Contradicted && (h.Confidence > 0 || len(h.Satisfied) > 0) {
				alive = true
				break
			}
		}
		if !alive {
			analysis = "inconclusive"
		}
	}

	// Coverage sufficiency (P1.6, Phase D): "no anomaly detected" is a claim about
	// the whole window — valid ONLY when the lane's CoverageAssessment is
	// impact-eligible (complete coverage across the incident, no scope/health veto).
	// This replaces the old min/max slack test with the SAME per-lane assessment
	// every renderer reads, so the axes and the renderers can never disagree.
	// §5 axes. A failed configured check IS the synthetic-transaction impact —
	// a fact, not a hypothesis. Real-user impact needs real-traffic evidence,
	// and a flow-volume delta is an INDICATOR, never confirmation (P1.5).
	impactSyn := "not_observable"
	switch {
	case impactSynthetic > 0:
		impactSyn = "confirmed"
	case impactSynDegraded > 0:
		// Measured, but the checks answered: latency or partial loss is a
		// degradation, never "the configured checks failed" (RCA v3 R5).
		impactSyn = "degraded"
	case laneTotal["active_probe"] > 0 && laneAnomalous["active_probe"] == 0 &&
		coverageImpactEligible(coverage, "active_probe"):
		impactSyn = "none_detected"
	}
	impactRU := "not_observable"
	switch {
	case impactRealUser > 0 && analysis == "confirmed" && !pair.Refutes():
		// Real-user evidence is upgraded to confirmed only when the fault itself
		// was confirmed by two MEASUREMENT sources (D3): a security rule or a
		// controller's statement in the pair never turns an indicator into
		// confirmed impact.
		impactRU = "confirmed"
	case impactRealUser > 0:
		impactRU = "detected"
	case impactRealUserIndicator > 0 || laneAnomalous["passive_flow"] > 0:
		// P1.5: ANY anomalous real-traffic observation is an INDICATOR — the
		// classification is lane-based, never kind-name-based, so provider flow
		// kinds (cloud_flow_log, …) can never fall through to a no-impact claim.
		// One uncorroborated traffic class from one observer NEVER grounds
		// "none detected": the lane that raised the case cannot also clear it.
		impactRU = "indicator_detected"
	case realUserLanesPresent && coverageImpactEligible(coverage, "passive_flow"):
		// A definitive real-user "none detected" needs impact-eligible flow coverage
		// (complete). A partial lane (P-027379: 78.8% + 2m13s trailing gap) is NOT
		// eligible → stays not_observable, killing the false "none detected".
		impactRU = "none_detected"
	}
	// Overall impact summarizes the axes; it never claims more than the
	// strongest axis. "Missing evidence is not evidence of no impact."
	// A "none detected" CLAIM additionally requires sufficient multi-class
	// coverage (P1.6): both the synthetic and the real-traffic axis observed
	// the window and neither carried an anomaly. A single covering class is
	// partial coverage — it can honestly report its own axis, never the claim.
	var impact string
	switch {
	case impactRU == "confirmed":
		impact = "confirmed"
	case impactSyn == "confirmed" || impactSyn == "degraded" || impactRU == "detected":
		impact = "detected"
	case impactRU == "indicator_detected":
		impact = "indicator_detected"
	case impactSyn == "none_detected" && impactRU == "none_detected":
		impact = "none_detected"
	case impactSyn == "none_detected" || impactRU == "none_detected":
		impact = "unknown" // partial coverage — cannot ground a no-impact claim
	default:
		impact = "not_observable"
	}

	// §11/§24: a case whose every anomalous signal declares a non-production
	// purpose is a VALIDATION scenario — watermarked, production severity N/A.
	validation := len(anomalous) > 0
	for _, sig := range anomalous {
		if !IsValidationSignal(sig) {
			validation = false
			break
		}
	}

	// §19: severity carries its basis — the signal kind at the peak plus the
	// severity mix, so a single loud probe is visibly a single loud probe.
	sevBasis := "no anomalous evidence attached"
	if peakSevKind != "" {
		mix := []string{}
		for _, lv := range []string{"crit", "high", "warn"} {
			if sevCounts[lv] > 0 {
				mix = append(mix, fmt.Sprintf("%d %s", sevCounts[lv], lv))
			}
		}
		sevBasis = fmt.Sprintf("peak of the attached evidence, carried by %s (%s of %d anomalous observations)",
			strings.ReplaceAll(peakSevKind, "_", " "), strings.Join(mix, " / "), len(anomalous))
	}
	if validation {
		sevBasis += "; validation scenario — production severity not applicable"
	}

	// Incident severity (P1.11): NEVER the bare maximum of attached signal
	// severities. Derived from corroboration (evidence classes + observers),
	// analysis maturity and impact; capped with explicit reason codes when a
	// single uncorroborated signal carries the peak. Evidence-peak severity
	// stays reported separately as a fact about the signals.
	sevIncident := peakSev
	var sevCodes []string
	anomLanes := 0
	for lane, n := range laneAnomalous {
		if n > 0 && lane != "security" { // a verdict plane never corroborates severity
			anomLanes++
		}
	}
	switch {
	case validation:
		sevIncident = "not_applicable"
		sevCodes = append(sevCodes, "validation_scenario_production_severity_suppressed")
	case len(anomalous) == 0:
		sevIncident = "unknown"
		sevCodes = append(sevCodes, "no_anomalous_evidence")
	default:
		sevCodes = append(sevCodes, "peak_signal_severity_"+peakSev)
		corroborated := anomLanes >= 2 && len(anomObservers) >= 2
		// only CONFIRMED real-user impact exempts from the single-stream cap; a
		// synthetic failure is one uncorroborated stream like any other
		impactBacked := impactRU == "confirmed"
		switch {
		case corroborated || analysis == "confirmed":
			sevCodes = append(sevCodes, "corroborated_evidence")
		case sevRank[peakSev] >= sevRank["crit"] && !impactBacked:
			// one uncorroborated signal stream cannot declare a production CRIT
			sevIncident = "high"
			sevCodes = append(sevCodes, "capped_single_stream_uncorroborated")
			if anomLanes <= 1 {
				sevCodes = append(sevCodes, "single_evidence_class")
			}
			if len(anomObservers) <= 1 {
				sevCodes = append(sevCodes, "single_observer")
			}
			if anomLanes <= 1 && len(anomObservers) <= 1 && analysis != "probable" {
				sevIncident = "warn"
				sevCodes = append(sevCodes, "capped_pending_validation")
			}
		case anomLanes <= 1 && len(anomObservers) <= 1 && sevRank[peakSev] >= sevRank["high"] &&
			analysis != "probable" && !impactBacked:
			sevIncident = "warn"
			sevCodes = append(sevCodes, "single_evidence_class", "single_observer", "capped_pending_validation")
		}
	}
	// Incident-severity basis (P1): policy inputs, never "peak of the evidence".
	sevIncidentBasis := rcaSeverityIncidentBasis(sevIncident, validation, impactSyn, impactRU, analysis, len(anomObservers), anomLanes, ra)

	// ---- scope + issue context (the single resolver) ----------------------------
	// The IssueContextResolver consolidates what used to be distributed across
	// the action-family table, classifyServiceScope and rcaHypothesisType: one
	// resolved context every downstream consumer reads.
	scope := buildRcaScope(meta, anomalous, hb)
	kindCounts := map[string]int{}
	kindObservers := map[string]map[string]bool{}
	for _, sig := range anomalous {
		k := fmt.Sprintf("%v", sig["kind"])
		kindCounts[k]++
		if kindObservers[k] == nil {
			kindObservers[k] = map[string]bool{}
		}
		if o := fmt.Sprintf("%v", sig["observer_id"]); o != "" && o != "<nil>" {
			kindObservers[k][o] = true
		}
	}
	ictx := resolveIssueContext(rcaIssueContextInput{
		Analysis: analysis, RecoveryState: recoveryState, ImpactRU: impactRU,
		Validation: validation, Hyp: hb, Targets: scope.Targets,
		LaneAnomalous: laneAnomalous, KindCounts: kindCounts,
		Anomalous: anomalous, Changes: changes,
	})
	scope.ServiceClassification = ictx.ServiceClassification

	// ── merged-incident lifecycle (P1) ──────────────────────────────────────
	// A merged/superseded source is a tombstone that transfers every operational
	// side effect to the surviving incident. The merge record is derived here so
	// downstream wording (decision, ownership, actions, NOC) reads one resolved
	// authority instead of re-deriving fragments.
	var merge *rcaIncidentMerge
	if isMerged {
		evidenceIDs := make([]string, 0, len(anomalous))
		for _, sig := range anomalous {
			if sid := fmt.Sprintf("%v", sig["signal_id"]); sid != "" && sid != "<nil>" {
				evidenceIDs = append(evidenceIDs, sid)
			}
		}
		merge = buildIncidentMerge(in.ID, asString(meta["merged_into"]), in.SurvivingIncidentID,
			ra.Service.State, scope, evidenceIDs)
		if mv := asString(meta["merged_at"]); mv != "" {
			merge.MergedAt = mv
		}
		if mv := asString(meta["merge_reason"]); mv != "" {
			merge.MergeReason = mv
		}
	}

	// ── dimensional analysis states ──
	symptom := "observed"
	if len(anomalous) > 0 {
		symptom = "confirmed" // the anomaly itself is a fact once evidence exists
	}
	topIsSymptom := ictx.topIsSymptom
	faultDomain := "not_localized"
	switch {
	case analysis == "confirmed" && !topIsSymptom:
		faultDomain = "confirmed"
	case analysis == "probable" && !topIsSymptom:
		faultDomain = "probable"
	case analysis == "suspected" && !topIsSymptom:
		faultDomain = "suspected"
	}
	// P1.3: a confirmed fault CONDITION or DOMAIN never confirms the failure
	// mechanism — "tunnel down" is confirmed; WHY it went down (auth, rekey,
	// peer outage, underlay…) requires its own causal evidence, which the
	// engine does not yet collect. Mechanism therefore caps at investigation.
	mechanism := "unknown"
	switch {
	case analysis == "confirmed" && !topIsSymptom:
		mechanism = "under_investigation"
	case analysis == "suspected" || analysis == "probable":
		mechanism = "under_investigation"
	}
	rootState := "not_identified"

	// Ticket EXECUTION state — what actually happened (the persisted link).
	ticketState := "not_opened"
	if in.Ticket != nil {
		switch fmt.Sprintf("%v", in.Ticket["state"]) {
		case "open", "updated", "pending":
			ticketState = "opened"
		case "resolved":
			ticketState = "resolved"
		case "failed":
			ticketState = "failed"
		default:
			ticketState = "not_opened"
		}
	}
	// Ticket state after a merge (P1): responsibility transfers to the surviving
	// incident. The source report never shows an ambiguous "Not opened" — the
	// meaning is "ticket responsibility transferred", an explicit execution state.
	if isMerged && ticketState != "opened" && ticketState != "resolved" {
		ticketState = "transferred_to_survivor"
	}
	// Ticket RECOMMENDATION (P1.12) — the same pure policy decision the sweeper
	// uses, evaluated on this report's facts, so recommendation and execution
	// are reconciled ON the document instead of contradicting each other.
	probeOnly := len(anomalous) > 0
	for _, sig := range anomalous {
		if fmt.Sprintf("%v", sig["modality_class"]) != "active_probe" {
			probeOnly = false
			break
		}
	}
	wStart, _ := parseChTS(fmt.Sprintf("%v", meta["window_start"]))
	wEnd, _ := parseChTS(fmt.Sprintf("%v", meta["window_end"]))
	// The policy consumes the RECONCILED incident severity (P1.11) — a capped
	// single-stream anomaly must not open tickets as if it were CRIT.
	ticketRec := ticketing.EvalDecision(ticketing.CorrFacts{
		Verdict: verdict, Validation: validation, ProbeOnly: probeOnly,
		PeakSeverity: sevIncident, HasAffectedEntity: len(anomalous) > 0,
		WindowStart: wStart, WindowEnd: wEnd,
	}, in.Policy, nil, in.Now)
	ticketRecommended, ticketRecReason := "hold", ticketRec.Reason
	if ticketRec.Create {
		ticketRecommended = "open"
	}
	ticketExecNote := ""
	switch {
	case ticketState == "not_opened" && ticketRecommended == "hold" && len(anomalous) > 0:
		ticketState = "held" // policy hold, with the policy's own reason below
	case ticketState == "not_opened" && ticketRecommended == "open":
		ticketExecNote = "Policy recommends opening a ticket, but no ticket exists yet — creation is pending execution or the ticketing integration is not connected for this tenant."
	}

	// ---- confidence (engine-derived, basis stated) -------------------------------
	confidence, basis := "Low", "single evidence class; no independent corroboration"
	if len(hb.Ranking.Hypotheses) > 0 {
		v := hb.Ranking.Hypotheses[0].Verdict
		nMod, nObs := len(v.ModalityCoverage), len(v.ObserverCoverage)
		switch {
		case analysis == "confirmed":
			confidence = "High"
			basis = fmt.Sprintf("independent confirmation across %d evidence classes and %d observers", nMod, nObs)
		case nMod >= 2 && nObs >= 2:
			confidence = "Medium"
			basis = fmt.Sprintf("%d evidence classes from %d observers align, but no fully independent confirming pair", nMod, nObs)
		default:
			basis = fmt.Sprintf("evidence rests on %s from %s", CountNoun(max(nMod, 1), "evidence class"), strings.ToLower(CountNoun(max(nObs, 1), "observer")))
		}
	}

	// ---- times -------------------------------------------------------------------
	times := rcaReportTimes{
		WindowStart:   fmt.Sprintf("%v", meta["window_start"]),
		WindowEnd:     fmt.Sprintf("%v", meta["window_end"]),
		DurationBasis: "unknown",
	}
	if !firstObs.IsZero() {
		times.FirstObserved = FmtUTC(firstObs)
	}
	if !lastObs.IsZero() {
		times.LastAnomalous = FmtUTC(lastObs)
	}
	if !recovered.IsZero() && (incident == "recovered" || incident == "recovering" || incident == "closed") {
		times.RecoveredAt = FmtUTC(recovered)
		times.RecoveredCaptured = true
		times.ServiceVerified = ra.ServiceVerified()
	}
	// Component recovery time is reported SEPARATELY (P1.1) — it bounds the
	// component outage, never the incident.
	times.ComponentRecoveredAt = ra.Component.At
	switch {
	case times.RecoveredCaptured && !firstObs.IsZero():
		times.DurationMS = recovered.Sub(firstObs).Milliseconds()
		times.DurationBasis = "to_recovery"
	case incident == "active" && !firstObs.IsZero():
		times.DurationMS = in.Now.Sub(firstObs).Milliseconds()
		times.DurationBasis = "elapsed_still_active"
	case !firstObs.IsZero() && !lastObs.IsZero():
		times.DurationMS = lastObs.Sub(firstObs).Milliseconds()
		times.DurationBasis = "to_last_observation"
	}
	if !firstObs.IsZero() && firstObs.Equal(lastObs) && !times.RecoveredCaptured &&
		incident != "active" && incident != "recovering" {
		// §9: a closed window holding ONE failed observation bounds nothing —
		// never fabricate a zero duration. (An open incident keeps its honest
		// elapsed-since-first-observation figure.)
		times.DurationBasis = "single_observation"
		times.DurationMS = 0
	}
	monitorWindow := MonitoringWindow(in.Policy)
	// Monitoring is judged at report-generation time (§17) and from evidence
	// (RCA v3 R2b): a window that ended is "completed, no recurrence" only when
	// the devices kept answering and no recovered fault came back; otherwise it
	// is "recurred" or "not verified", with the reason.
	monitoring, monitoringBasis := MonitoringNotStarted, ""
	if times.RecoveredCaptured {
		until := recovered.Add(monitorWindow)
		times.MonitoringUntil = FmtUTC(until)
		monitoring, monitoringBasis = assessMonitoring(in.Monitoring, recovered, until, in.Now, dated, recoveries)
	}

	// ---- signal summary ------------------------------------------------------------
	sigSummary := buildSignalSummary(in.Signals, anomalous, clears, observers, peakSev, hb)

	// ---- evidence accounting (Phase B) ---------------------------------------------
	// Derive the canonical evidence counts ONCE from the stored records (window
	// slice + verdict blob + observer registry). Its invariant error feeds the Phase
	// E quality gate; the Phase D renderers consume `accountingView` (derived below),
	// the coverage lanes were built earlier (before the impact axes).
	accounting, accountingErr := buildEvidenceAccounting(accountingInput{
		TenantID:      tenant,
		CorrelationID: in.ID,
		Signals:       in.Signals,
		Hyp:           hb,
		Registry:      rcaObserverRegistry,
	})
	// The single evidence-accounting presentation block (Phase D): customer view +
	// operator lineage ladder, derived — never recomputed by a renderer.
	accountingView := buildAccountingView(accounting, coverage)

	// ---- cloud change correlation -----------------------------------------------------
	for i := range changes {
		classifyCloudChange(&changes[i], firstObs, scope)
	}
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].At < changes[j].At })

	// ---- hypotheses --------------------------------------------------------------------
	hyps := buildHypothesesView(hb, kindCounts, kindObservers)
	attachHypothesisEvidence(hyps, in.Evidence, in.Signals, fmt.Sprintf("%v", in.Meta["tenant_id"]))

	// ---- fault localization vs root cause (P1.3/P1.4, audit D2) -------------------
	// The seam/locus the evidence converges on is the FAULT LOCALIZATION DOMAIN.
	// It narrows where the fault lives; it never names the cause. Root cause
	// stays unidentified until a causal mechanism AND causal object are
	// established — which a signature verdict alone can never do.
	// RCA v2 §3.4: one localisation sentence everywhere — where the evidence
	// concentrates, and that this is not a localisation.
	obsCond := buildObservedCondition(hb, scope, anomalous)
	loc := FaultLocalization{Statement: noclabel.LocalisationSentence(noclabel.Entity(obsCond.Device), false)}
	if obsCond.Device == "" {
		loc.Statement = noclabel.LocalisationSentence("", false)
	}
	if analysis == "confirmed" {
		locus := groundedLocus(in.Edges)
		// §16: a transport-family fault (underlay/tunnel/ipsec) localizes to the
		// SEAM — the tunnel/VPN resource — never to the application endpoint the
		// probes happened to target. The seam is declared grounding context, so
		// naming it is evidence, not inference.
		if len(hb.Ranking.Hypotheses) > 0 && len(hb.GroundingContext.Seams) > 0 {
			topID := hb.Ranking.Hypotheses[0].ID
			if strings.Contains(topID, "underlay") || strings.Contains(topID, "tunnel") || strings.Contains(topID, "ipsec") {
				// Pick the seam the anomalous evidence itself names (attrs.seam_id
				// on the ipsec signals) — a merged window can ground several
				// seams, and only one of them died.
				evidenceSeams := map[string]int{}
				for _, sig := range anomalous {
					if a, ok := sig["attrs"].(string); ok && a != "" {
						var at struct {
							SeamID string `json:"seam_id"`
						}
						if json.Unmarshal([]byte(a), &at) == nil && at.SeamID != "" {
							evidenceSeams[at.SeamID]++
						}
					}
				}
				// A merged window can carry faults on several seams — the one
				// with the MOST anomalous evidence is the case's subject.
				sm, best := hb.GroundingContext.Seams[0], 0
				for _, cand := range hb.GroundingContext.Seams {
					if n := evidenceSeams[cand.SeamID]; n > best {
						sm, best = cand, n
					}
				}
				locus = sm.SeamID
				loc = FaultLocalization{
					Localized:  true,
					Statement:  fmt.Sprintf("Fault localized to the %s seam %s by independent evidence. The seam is a localization domain — it narrows the fault; it is not the root-cause object.", sm.SeamType, sm.SeamID),
					Object:     sm.SeamID,
					ObjectType: strings.ToLower(orDefault(sm.SeamType, "seam")) + " seam (localization domain)",
					// P1: render the ACTUAL matched case evidence (kinds + signal /
					// observer counts), never the humanized signature CLAUSE — a
					// Boolean rule expression ("Packet loss or … or Cloud health") is
					// the matching rule, not evidence.
					Evidence: supportingCaseEvidence(hb.Ranking.Hypotheses[0].Satisfied, kindCounts, kindObservers),
				}
			}
		}
		if !loc.Localized && locus != "" {
			loc = FaultLocalization{
				Localized:  true,
				Statement:  noclabel.LocalisationSentence(noclabel.Entity(locus), true),
				Object:     locus,
				ObjectType: "grounded entity (localization boundary)",
			}
			if len(hb.Ranking.Hypotheses) > 0 {
				loc.Evidence = supportingCaseEvidence(hb.Ranking.Hypotheses[0].Satisfied, kindCounts, kindObservers)
			}
		}
		if !loc.Localized {
			loc.Statement = "The fault condition is confirmed, but the evidence does not converge on a single fault object."
		}
	}
	root := RootCause{Identified: false, Statement: "Root cause has not been identified."}
	// #113 point 4 cause honesty: pair every unidentified root cause with the
	// best live hypothesis ("possibly because of X") and its evidence state —
	// what is in hand, what is still missing (hypothesis gaps + the object's own
	// evidence_missing shortfalls). A bare "not identified" is a dead end for the
	// reader; an honest hypothesis with named gaps is actionable. When NO
	// hypothesis has evidence, the absence itself is stated — never a guess.
	if top := firstLiveCauseHypothesis(hyps); top != nil {
		root.PossibleCause = orDefault(top.Problem, top.Title)
		root.EvidenceKnown = firstN(top.Supporting, 4)
		root.EvidenceMissing = firstN(top.Missing, 4)
		for _, m := range decodeEvidenceMissing(meta) {
			if len(root.EvidenceMissing) >= 6 {
				break
			}
			root.EvidenceMissing = appendUnique(root.EvidenceMissing, rcaHumanEvidenceMissing(m, hb))
		}
		root.Statement = fmt.Sprintf(
			"Root cause has not been identified — possibly because of %s (unconfirmed best hypothesis).",
			rcaMidSentence(strings.TrimRight(root.PossibleCause, ".")))
	}
	switch {
	case analysis == "confirmed" && loc.Localized:
		root.Statement = fmt.Sprintf("The fault condition is confirmed and localized to %s. The underlying root cause — the causal mechanism and originating object — remains under investigation.", loc.Object)
	case analysis == "confirmed":
		root.Statement = "The fault condition is confirmed. The underlying root cause remains under investigation."
	}

	// ---- ownership ---------------------------------------------------------------------------
	// Root-cause state may reach "confirmed" ONLY via an identified mechanism +
	// causal object (root.Identified). Fault-domain confirmation, seam
	// grounding and verdict tier all cap at under_investigation (P1.3).
	switch {
	case root.Identified && root.Mechanism != "" && root.Object != "":
		rootState = "confirmed"
	case analysis == "confirmed" || analysis == "suspected" || analysis == "probable":
		rootState = "under_investigation"
	}
	// The canonical claims: the same verdict rule ClaimsFromMeta applies to
	// the object row, completed with this report's evidence.
	claims := verdictClaims(hb, verdict)
	claims.Case = caseClaim(state)
	claims.Observation = observationClaim(claims.Case.State)
	claims = finishClaims(claims, claimInputs{loc: loc, rootIdentified: rootState == "confirmed",
		topIsSymptom: topIsSymptom, ra: ra, recoveryState: recoveryState})
	ownership := buildOwnership(analysis, loc.Localized, ictx.ServiceClassification, hb, sigSummary, kindCounts)

	// ---- decision (policy-driven) ---------------------------------------------------------------
	decision := buildDecision(analysis, incident, recoveryState, impact, monitoring, FmtUTC(in.Now), in.Policy, in.PolicyConfigured, monitorWindow, !pair.Refutes(), serviceNotVerifiedText(ra))
	decision.TicketRecommended = ticketRecommended
	decision.TicketRecommendReason = ticketRecReason
	if isMerged {
		// A merged source neither monitors nor tickets nor escalates on its own —
		// every side effect is the surviving incident's (P1 merge ownership). The
		// decision, ticket recommendation and escalation are all TRANSFERRED, never
		// left as ambiguous local states.
		applyMergeToDecision(&decision, merge)
	} else {
		if ticketExecNote == "" && decision.EscalationState == "triggered" &&
			(ticketState == "not_opened" || ticketState == "held") {
			// Escalation and ticketing reached different states — say why, never
			// leave "Ticket: not opened / Escalation: TRIGGERED" unexplained.
			ticketExecNote = "Escalation conditions are met while the ticket is " + strings.ReplaceAll(ticketState, "_", " ") +
				": " + orDefault(ticketRecReason, "the ticket decision is governed by the ticketing policy shown above") + "."
		}
		decision.TicketExecutionNote = ticketExecNote
	}

	// ---- incident phases (P1.2) ----------------------------------------------------------------
	phases := BuildIncidentPhases(firstObs, ra, times.MonitoringUntil)

	// ---- wording ----------------------------------------------------------------------------------
	title, subtitle, problemNoun := buildRcaTitle(hb, topHyp, incident, scope, laneAnomalous, anomalous, changes)
	if validation {
		// Postmortem spec: a validation artifact must never resemble a
		// production postmortem — the TITLE carries the class, not just a pill.
		title = "Validation scenario — " + title
	}
	whySusp, whyNot, required := buildWhyWording(analysis, hb, sigSummary, laneAnomalous, anomalous)

	mgmt, mgmtTrimmed := buildManagementSummary(problemNoun, scope, times, incident, analysis, impact, impactSyn, impactRU, monitoring, decision, sigSummary, monitorWindow, ra, merge)

	// ---- actions (contextual planner, P1.13) --------------------------------------------------------
	actions := planActions(rcaActionInput{
		Analysis: analysis, Incident: incident, Hyp: hb, Signals: sigSummary,
		Decision: decision, Ownership: ownership, Ctx: ictx,
		LaneAnomalous: laneAnomalous, KindCounts: kindCounts,
		Residual: ra.ResidualAfterComponent, ServiceScope: ra.servicePresent, ResidualScope: ra.residualScope(), Validation: validation,
		Merge: merge,
	})

	// ---- NOC quick-read -------------------------------------------------------------------------------
	noc := buildNocQuickRead(incident, recoveryState, analysis, impact, impactSyn, impactRU, ticketState, monitoring, times, scope, sigSummary, coverage, ownership, actions, ra, merge)

	rep := Report{
		Claims:        claims,
		ReportID:      "rr-" + strings.ReplaceAll(in.ID, "-", "")[:12] + fmt.Sprintf("-v%d", version),
		CorrelationID: in.ID,
		DisplayID:     noclabel.ProblemDisplayID(in.ID),
		Version:       version,
		ReportType:    reportTypeFor(rootState, analysis, incident, validation),
		Title:         title,
		Subtitle:      subtitle,
		Validation:    validation,
		GeneratedAt:   FmtUTC(in.Now),
		Merge:         merge,
		States: ReportStates{
			Incident: incident, Lifecycle: incident, Recovery: recoveryState, RecoveryBasis: recoveryBasis,
			RecoveryComponent: ra.Component, RecoveryService: ra.Service, RecoveryTraffic: ra.Traffic,
			Analysis: analysis,
			Symptom:  symptom, FaultDomain: faultDomain, Mechanism: mechanism, RootCauseState: rootState,
			Impact:          impact,
			ImpactSynthetic: impactSyn, ImpactRealUser: impactRU,
			Ticket:   ticketState,
			Severity: peakSev, SeverityIncident: sevIncident, SeverityReasonCodes: sevCodes,
			SeverityBasis: sevBasis, SeverityIncidentBasis: sevIncidentBasis, Monitoring: monitoring, MonitoringBasis: monitoringBasis,
			Confidence: confidence, ConfidenceBasis: basis,
		},
		AtAGlance:         buildAtAGlance(loc, scope, hyps, ownership, root, analysis),
		Times:             times,
		Scope:             scope,
		IssueContext:      ictx,
		Summary:           rcaReportSummaries{Management: mgmt, Noc: noc, WhySuspected: whySusp, WhyNotConfirmed: whyNot, RequiredConfirm: required},
		Signals:           sigSummary,
		Evidence:          buildEvidenceSummary(anomalous, laneAnomalous, accountingView, analysis, sigSummary, firstObs, lastObs, in.Now),
		Accounting:        accountingView,
		Coverage:          coverage,
		CloudChanges:      changes,
		Hypotheses:        hyps,
		SingleHypothesis:  len(hyps) <= 1,
		Cascade:           cascadeStages(hb),
		Phases:            phases,
		FaultLocalization: loc,
		RootCause:         root,
		Ownership:         ownership,
		Decision:          decision,
		Actions:           actions,
		Ticket:            in.Ticket,
		Path:              in.Path,
		mgmtTrimmed:       mgmtTrimmed,
		accounting:        accounting,
		accountingErr:     accountingErr,
	}
	// Path-causality RCA P2: the on-path device attribution the engine wrote to the
	// attribution column (design §2.4). Pure passthrough decode — nil when no
	// on-path cause was attributed, so the section is omitted, never invented.
	rep.PathAttribution = DecodePathAttribution(meta)

	// ---- Phase 1 postmortem semantics (spec §1/§2) ------------------------------
	// Separated concepts + detection milestones, projected from the SAME derived
	// locals — no re-decision, "not determined" stated rather than filled.
	rep.Semantics = buildRcaSemantics(rcaSemanticsInput{
		Root: root, Evidence: rep.Evidence, Impact: impact, ImpactSyn: impactSyn, ImpactRU: impactRU,
		FirstObs: firstObs, FirstRealUserTS: firstRealUserTS,
		TriggerSignalID: asString(meta["trigger_signal"]), Signals: in.Signals,
		FirstDetectionAt: rcaFirstVersionCreatedAt(meta),
		Times:            times, Monitoring: monitoring, Lifecycle: in.Lifecycle,
	})
	// Provenance-carrying impact values (spec §2): real-user counts are never
	// derived from synthetic/flow evidence; missing = "not measured", never zero.
	rep.ImpactProvenance = buildImpactProvenance(rcaImpactInput{
		Scope: scope, Probe: sigSummary.Probe, SyntheticFailures: impactSynthetic,
		FlowAnomalies:   max(laneAnomalous["passive_flow"], impactRealUserIndicator),
		RealUserSignals: impactRealUser,
		ImpactRU:        impactRU, Validation: validation,
	})
	// ---- Phase 2 postmortem rendering blocks (spec §1/§4/§5) --------------------
	// Causal chain: numbered primary sequence + branches, epistemic state per
	// step — a projection of the SAME ranking blob and classified observations.
	rep.CausalChain = buildCausalChainView(hb, hyps, anomalous)
	// Detailed timeline: chronological merge of every stamp that carries both a
	// timestamp and source lineage (milestones, phases, symptom onsets, changes).
	rep.Timeline = buildDetailedTimeline(&rep)
	// Glossary: dynamic — derived from what THIS report actually uses.
	rep.Glossary = buildRcaGlossary(&rep)

	// ---- the NOC document (owner D1/D3/D4, 2026-11-11) --------------------------
	rep.ConfirmingPair = pair
	rep.Background = buildBackground(ctxStories, in.Signals, changes)
	headline := firstLiveCauseHypothesis(hyps)
	rep.Eligibility = rcaDocEligibility{
		CausalHeadline:   headline != nil && strings.HasPrefix(topHyp, "sig."),
		ContextOnly:      len(ctxStories) > 0 && headline == nil,
		NeverEstablished: rcaNeverEstablishedOnly(anomalous, clears),
		ControllerOrHub:  rcaIsControllerOrHub(anomalous),
		Sites:            len(scope.Sites),
	}
	if len(scope.Devices) > 0 {
		rep.Eligibility.PrimaryDevice = scope.Devices[0]
	}
	if rep.Eligibility.CausalHeadline {
		rep.Eligibility.HeadlineID = topHyp
	}
	rep.Document = buildNocDocument(rcaDocInput{
		Rep: &rep, Headline: headline, HB: hb, Anomalous: anomalous,
		Required: required, WhyNot: whyNot, Lanes: laneAnomalous,
		Observed: obsCond, TopMissing: rcaTopRequiredMissing(hb),
	})
	// Artifact-class pre-stamp: promotion is unknown at build time (the HTTP
	// layer re-stamps once evaluated) — the honest default is unpromoted, which
	// yields operational assessment (or validation assessment for a validation
	// scenario, promotion-independent).
	StampReportMaturity(&rep, "")

	// ReportQualityGate: the StateConsistencyValidator runs on the FINISHED
	// document. Errors downgrade the report type — a contradictory document is
	// never emitted as a final assessment (P1 gate).
	applyReportQualityGate(&rep, in.Now)
	return rep
}

// rcaHumanEvidenceMissing turns one engine evidence_missing line
// ("sig.ent.access.local-link-fault: needs link_state_change") into operator
// words ("Link up/down"): the leader's own id prefix is dropped (the section is
// already about it), another template is named by its NOC title, a "needs"
// clause is humanized like every other clause, and a gate reason goes through
// the same reason language as "why it is not firmer". No raw template id or
// kind token reaches the document.
func rcaHumanEvidenceMissing(line string, hb rcaHypBlob) string {
	prefix, rest := "", strings.TrimSpace(line)
	if id, tail, ok := strings.Cut(rest, ": "); ok && strings.HasPrefix(id, "sig.") {
		rest = strings.TrimSpace(tail)
		if len(hb.Ranking.Hypotheses) == 0 || hb.Ranking.Hypotheses[0].ID != id {
			title := ""
			for _, h := range hb.Ranking.Hypotheses {
				if h.ID == id {
					title = h.Title
				}
			}
			prefix = noclabel.HypothesisTitle(id, title) + ": "
		}
	}
	switch {
	case strings.HasPrefix(rest, "needs "):
		rest = humanizeClause(strings.TrimPrefix(rest, "needs "))
	default:
		rest = strings.Join(FriendlyReasons([]string{rest}), "")
	}
	return strings.Join(noclabel.HumanizeMissing([]string{prefix + rest}), "")
}

// rcaFirstVersionCreatedAt reads when Correlix created the case: the meta field
// first_version_created_at (the version-1 row's created_at, loaded with the
// object under the same tenant scope), or the object's own created_at when the
// loaded row IS version 1. Anything else — not loaded, not retained, the epoch
// a ClickHouse min() over no rows returns — is zero: absent, never estimated.
func rcaFirstVersionCreatedAt(meta map[string]any) time.Time {
	parse := func(v string) time.Time {
		v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), " UTC"))
		if v == "" || v == "<nil>" {
			return time.Time{}
		}
		t, ok := parseChTS(v)
		if !ok || t.Year() < 2000 {
			return time.Time{}
		}
		return t
	}
	if t := parse(asString(meta["first_version_created_at"])); !t.IsZero() {
		return t
	}
	if int(asFloat(meta["version"])) == 1 {
		return parse(asString(meta["created_at"]))
	}
	return time.Time{}
}

// reportTypeFor — the document may only call itself an RCA when the ROOT CAUSE
// actually concluded (mechanism + causal object, P1.3). A confirmed fault
// condition alone yields a fault-confirmed incident analysis, never an "RCA".
// A validation scenario never carries a production artifact type (postmortem
// spec: it must never resemble a production postmortem — type, title and
// watermark all say so).
func reportTypeFor(rootState, analysis, incident string, validation bool) string {
	if validation {
		return "Validation Incident Assessment — Nonproduction"
	}
	if incident == "merged" || incident == "superseded" {
		// A merged source report is an incident analysis handed to the survivor —
		// it names the merge in its type so the state is unmissable (P1 header).
		switch analysis {
		case "confirmed":
			return "Incident Analysis — Merged / Fault Confirmed"
		default:
			return "Incident Analysis — Merged"
		}
	}
	switch {
	case rootState == "confirmed":
		return "Root Cause Analysis"
	case analysis == "confirmed":
		return "Incident Analysis — Fault Confirmed"
	case analysis == "probable":
		return "Preliminary Incident Analysis"
	case analysis == "inconclusive":
		return "Incident Analysis — Cause Inconclusive"
	default:
		return "Incident Assessment"
	}
}

// groundedLocus — the entity the grounded topo edges converge on (same rule the
// rca-path-view uses; duplicated intentionally small to stay pure/local).
func groundedLocus(edges []map[string]any) string {
	shareCount := map[string]int{}
	for _, e := range edges {
		if fmt.Sprintf("%v", e["grounding_kind"]) == "topo" {
			if ref := fmt.Sprintf("%v", e["grounding_ref"]); strings.HasPrefix(ref, "shared:") {
				shareCount[strings.TrimPrefix(ref, "shared:")]++
			}
		}
	}
	locus, best := "", 0
	for k, n := range shareCount {
		if n > best || (n == best && (locus == "" || k < locus)) {
			best, locus = n, k
		}
	}
	return locus
}

func decodeCloudChange(sig map[string]any, attached bool) rcaCloudChange {
	attrs := map[string]any{}
	if a, ok := sig["attrs"].(string); ok && a != "" {
		_ = json.Unmarshal([]byte(a), &attrs) // best-effort: malformed attrs yields empty
	}
	str := func(k string) string {
		if v, ok := attrs[k]; ok && v != nil {
			return fmt.Sprintf("%v", v)
		}
		return ""
	}
	provider := str("provider")
	if provider == "" {
		src := str("event_source")
		switch {
		case strings.Contains(src, "amazonaws"), strings.Contains(src, "aws"):
			provider = "AWS"
		case strings.Contains(src, "azure"), strings.Contains(src, "microsoft"):
			provider = "Azure"
		case strings.Contains(src, "google"), strings.Contains(src, "gcp"):
			provider = "GCP"
		}
	}
	at := ""
	if t, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok {
		at = FmtUTC(t)
	}
	res := str("resource_id")
	if res == "" {
		res = fmt.Sprintf("%v", sig["entity_id"])
	}
	return rcaCloudChange{
		Kind: fmt.Sprintf("%v", sig["kind"]), Provider: provider,
		EventSource: str("event_source"), RequestID: str("request_id"),
		Account: str("account"), Region: str("region"),
		Resource: res, Actor: str("actor"), At: at, Attached: attached,
	}
}

func classifyCloudChange(c *rcaCloudChange, firstObs time.Time, scope rcaReportScope) {
	if t, ok := parseChTS(strings.TrimSuffix(c.At, " UTC")); ok && !firstObs.IsZero() {
		d := int64(t.Sub(firstObs).Seconds())
		c.DeltaSeconds = &d
	}
	inScope := func(list []string, v string) bool {
		for _, s := range list {
			if v != "" && (s == v || strings.Contains(s, v) || strings.Contains(v, s)) {
				return true
			}
		}
		return false
	}
	switch {
	case inScope(scope.Services, c.Resource) || inScope(scope.Targets, c.Resource):
		c.Relationship = "same_resource"
	case c.Attached:
		c.Relationship = "same_service"
	case inScope(scope.Regions, c.Region) || inScope(scope.Accounts, c.Account):
		c.Relationship = "same_account_region"
	default:
		c.Relationship = "temporal_only"
	}
	// Honest, non-causal explanation (§8: temporal proximity never confirms).
	when := "in the incident window"
	if c.DeltaSeconds != nil {
		d := *c.DeltaSeconds
		if d <= 0 {
			when = fmt.Sprintf("%s before the first anomalous observation", FmtDur(time.Duration(-d)*time.Second))
		} else {
			when = fmt.Sprintf("%s after the first anomalous observation", FmtDur(time.Duration(d)*time.Second))
		}
	}
	switch c.Relationship {
	case "same_resource":
		c.Explanation = fmt.Sprintf("%s change occurred %s and touched a resource mapped to the affected service. The timing and resource relationship support investigation, but causation is not confirmed.", providerChangeNoun(c.Provider), when)
	case "same_service":
		c.Explanation = fmt.Sprintf("%s change occurred %s and is correlated into this case as evidence. Causation is not confirmed.", providerChangeNoun(c.Provider), when)
	case "same_account_region":
		c.Explanation = fmt.Sprintf("%s change occurred %s in the same account/region. No direct resource relationship to the affected service was demonstrated.", providerChangeNoun(c.Provider), when)
	default:
		c.Explanation = fmt.Sprintf("%s change occurred %s. Only temporal proximity relates it to this incident — no resource or service relationship was demonstrated.", providerChangeNoun(c.Provider), when)
	}
}
