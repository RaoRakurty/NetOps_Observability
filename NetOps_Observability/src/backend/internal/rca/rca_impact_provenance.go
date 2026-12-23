// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_impact_provenance.go — Phase 1 quantified impact (spec §2,
// docs/design/rca-postmortem-enhancements-spec.md).
//
// Every impact value retains: value · unit · scope+denominator · source ·
// coverage · confidence · measured/estimated/inferred status. The full measure
// vocabulary is ALWAYS listed so absence is visible: a measure the platform
// cannot source is "not measured" — never zero, never invented. Synthetic
// failures, flow changes and network events are NEVER converted into
// affected-user counts without a valid identity or transaction mapping.

import (
	"encoding/json"
	"fmt"
	"math"
)

// Impact-measure status vocabulary.
const (
	impactMeasured    = "measured"
	impactEstimated   = "estimated"
	impactInferred    = "inferred"
	impactNotMeasured = "not_measured"
)

// rcaImpactMeasure is one provenance-carrying impact value.
type rcaImpactMeasure struct {
	Measure string `json:"measure"`
	Label   string `json:"label"`
	// Status: measured | estimated | inferred | not_measured. A value is
	// present ONLY when status is not not_measured.
	Status      string   `json:"status"`
	Value       *float64 `json:"value,omitempty"`
	Unit        string   `json:"unit,omitempty"`
	Scope       string   `json:"scope,omitempty"`
	Denominator string   `json:"denominator,omitempty"`
	Source      string   `json:"source,omitempty"`
	Coverage    string   `json:"coverage,omitempty"`
	Confidence  string   `json:"confidence,omitempty"`
	// Basis: the honest sentence — what this number is, or why it is absent.
	Basis string `json:"basis"`
}

// rcaImpactProvenance is the report's impact block: the complete measure
// vocabulary with per-measure provenance, plus the derivation rule it enforces.
type rcaImpactProvenance struct {
	Rule     string             `json:"rule"`
	Measures []rcaImpactMeasure `json:"measures"`
}

const rcaImpactRule = "Impact values carry provenance and are never derived across evidence classes: synthetic failures, flow-volume changes and network events are never converted into affected-user counts without a valid identity or transaction mapping. A missing measure is stated as not measured — never zero."

// The supported measure vocabulary (spec §2), canonical order.
var rcaImpactMeasureOrder = []struct{ key, label string }{
	{"affected_applications", "Affected applications"},
	{"affected_sites", "Affected sites"},
	{"wireless_clients", "Wireless clients affected"},
	{"active_users", "Active users affected"},
	{"sessions", "Sessions affected"},
	{"transactions", "Transactions affected"},
	{"user_minutes", "User-minutes lost"},
	{"site_minutes", "Site-minutes lost"},
	{"transaction_failures", "Transaction failures (real users)"},
	{"synthetic_checks_failed", "Failed synthetic check results"},
	{"synthetic_http_errors", "Synthetic HTTP errors"},
	{"synthetic_loss_peak", "Synthetic peak packet loss"},
	{"synthetic_latency_vs_baseline", "Synthetic response time vs baseline"},
	{"flow_volume_change", "Flow-volume change"},
	{"voice_impairment", "Voice impairment"},
	{"slo_error_budget", "SLO / error-budget consumption"},
}

// rcaImpactInput carries the builder's already-derived locals — provenance is a
// PROJECTION of what was measured, never a re-measurement.
type rcaImpactInput struct {
	Scope             rcaReportScope
	Probe             *rcaProbeSummary // nil when no active-probe evidence
	SyntheticFailures int              // customer-path synthetic failure observations
	FlowAnomalies     int              // anomalous passive-flow observations
	RealUserSignals   int              // real-user impact-kind observations
	ImpactRU          string           // real-user impact axis state
	Validation        bool
	// WirelessClients is the engine's own count of wireless clients with their
	// own failure evidence in the case (governance policy 6 W2, the corr_objects
	// `counts` column). Zero value = the column said nothing.
	WirelessClients CaseCounts
}

// CaseCountsRev is the `counts` rules revision this reader understands
// (engine COUNTS_REV). A column of another revision is not read.
const CaseCountsRev = 1

// CaseCounts is the engine's `counts` column, read fail-closed.
type CaseCounts struct {
	// Present: the column held a body this reader understands.
	Present bool
	// Unread: the column held something, but not a body this reader can trust
	// (another revision, malformed, a negative or fractional count).
	Unread bool
	// Clients: identified wireless clients with their own failure evidence.
	Clients int
	// Unattributed: failed sessions whose client has no stable identity
	// (randomized MAC) — never a client count.
	Unattributed int
}

// DecodeCaseCounts reads the corr_objects `counts` column. ” and '{}' are
// "not measured"; anything this reader cannot trust whole is Unread, never
// partly used.
func DecodeCaseCounts(meta map[string]any) CaseCounts {
	raw, _ := meta["counts"].(string)
	if raw == "" || raw == "{}" {
		return CaseCounts{}
	}
	var body map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &body) != nil {
		return CaseCounts{Unread: true}
	}
	count := func(key string) (int, bool) {
		v, ok := body[key]
		if !ok {
			return 0, true
		}
		var f float64
		if json.Unmarshal(v, &f) != nil || f < 1 || f != math.Trunc(f) || f > 1e9 {
			return 0, false // absent is the only way to say "none": 0 is never written
		}
		return int(f), true
	}
	for k := range body {
		switch k {
		case "rev", "wireless_clients_confirmed", "wireless_sessions_unattributed":
		default:
			return CaseCounts{Unread: true} // a key this reader does not know: not read at all
		}
	}
	rev, okRev := count("rev")
	clients, okC := count("wireless_clients_confirmed")
	unattr, okU := count("wireless_sessions_unattributed")
	if !okRev || !okC || !okU || rev != CaseCountsRev {
		return CaseCounts{Unread: true}
	}
	if clients == 0 && unattr == 0 {
		return CaseCounts{Unread: true}
	}
	return CaseCounts{Present: true, Clients: clients, Unattributed: unattr}
}

func fptr(v float64) *float64 { return &v }

// buildImpactProvenance derives the provenance block from the builder's locals.
func buildImpactProvenance(in rcaImpactInput) rcaImpactProvenance {
	byKey := map[string]rcaImpactMeasure{}

	// -- population measures the platform can genuinely count -----------------
	if n := len(in.Scope.Services); n > 0 {
		byKey["affected_applications"] = rcaImpactMeasure{
			Status: impactMeasured, Value: fptr(float64(n)), Unit: "applications",
			Scope:      "applications named by the attached evidence",
			Source:     "attached evidence scope (service identifiers on the correlated observations)",
			Coverage:   "only applications with attached evidence — unobserved applications are not counted absent",
			Confidence: "High",
			Basis:      fmt.Sprintf("%d application(s) appear in the attached evidence. This counts observed applications, not all potentially affected ones.", n),
		}
	}
	if n := len(in.Scope.Sites); n > 0 {
		byKey["affected_sites"] = rcaImpactMeasure{
			Status: impactMeasured, Value: fptr(float64(n)), Unit: "sites",
			Scope:      "sites named by the attached evidence",
			Source:     "attached evidence scope (site identifiers on the correlated observations)",
			Coverage:   "only sites with attached evidence",
			Confidence: "High",
			Basis:      fmt.Sprintf("%d site(s) appear in the attached evidence.", n),
		}
	}

	// -- wireless clients (governance policy 6 W2/W5) -------------------------
	// Devices ≠ clients ≠ sessions ≠ users. Only a client the controller
	// reported its OWN failed or degraded onboarding for is counted; a client
	// merely associated to an access point that failed is not. A session whose
	// client has no stable identity is never a client.
	wc := in.WirelessClients
	switch {
	case wc.Present && wc.Clients > 0:
		basis := fmt.Sprintf("%s had their own failed or degraded onboarding in this case. Clients associated to an affected access point without a failure of their own are not counted, and a client is not a user.", countOf(wc.Clients, "identified wireless client"))
		if wc.Unattributed > 0 {
			basis += fmt.Sprintf(" A further %s came from clients with no stable identity (randomized MAC); they are not counted as clients.", countOf(wc.Unattributed, "failed session"))
		}
		byKey["wireless_clients"] = rcaImpactMeasure{
			Status: impactMeasured, Value: fptr(float64(wc.Clients)), Unit: "clients",
			Scope:      "wireless clients with their own failure evidence in this case",
			Source:     "wireless controller onboarding episodes (correlation engine)",
			Coverage:   "clients the controller reported a failure for; it is a lower bound — clients that saw no failure of their own are not counted",
			Confidence: "High",
			Basis:      basis,
		}
	case wc.Present:
		byKey["wireless_clients"] = rcaImpactMeasure{Status: impactNotMeasured,
			Basis: fmt.Sprintf("%s in this case, but their clients have no stable identity (randomized MAC), so no client count can be stated.", countOf(wc.Unattributed, "failed onboarding session"))}
	case wc.Unread:
		byKey["wireless_clients"] = rcaImpactMeasure{Status: impactNotMeasured,
			Basis: "The engine recorded a client count this report cannot read (another rules revision or a malformed value), so it is not stated."}
	default:
		byKey["wireless_clients"] = rcaImpactMeasure{Status: impactNotMeasured,
			Basis: "No wireless client's own failure is part of this case. Clients associated to an affected access point are not counted as affected."}
	}

	// -- synthetic axis (RCA v3 R5) --------------------------------------------
	// The case holds the check ANOMALIES the platform emitted, not every run, so
	// no failure rate exists: each measure is a count or a measured value, and a
	// value the checks did not report is not measured.
	syn := func(v float64, unit, basis string) rcaImpactMeasure {
		return rcaImpactMeasure{
			Status: impactMeasured, Value: fptr(v), Unit: unit,
			Scope:      "the configured synthetic checks that took part in this case",
			Source:     "active-probe observers (customer-path checks)",
			Coverage:   "the configured check targets and vantages only — a check result proves what that transaction did from that vantage, nothing more",
			Confidence: "High",
			Basis:      basis,
		}
	}
	if p := in.Probe; p != nil {
		if p.Failed > 0 || p.Degraded > 0 {
			byKey["synthetic_checks_failed"] = syn(float64(p.Failed), "failed check results", rcaProbeCountBasis(p))
		}
		if p.HTTPErrors > 0 {
			byKey["synthetic_http_errors"] = syn(float64(p.HTTPErrors), "HTTP error results",
				fmt.Sprintf("Check results with an HTTP 4xx or 5xx status: %d.", p.HTTPErrors))
		}
		if p.PeakLossPct != nil {
			byKey["synthetic_loss_peak"] = syn(*p.PeakLossPct, "%",
				fmt.Sprintf("Peak packet loss the checks measured: %s%%.", trimFloat(*p.PeakLossPct)))
		}
		if p.PeakRttMs != nil && p.BaselineRttMs != nil {
			byKey["synthetic_latency_vs_baseline"] = syn(*p.PeakRttMs, "ms",
				fmt.Sprintf("Peak response time %s ms against a baseline of %s ms.", trimFloat(*p.PeakRttMs), trimFloat(*p.BaselineRttMs)))
		}
	} else if in.SyntheticFailures > 0 {
		byKey["synthetic_checks_failed"] = syn(float64(in.SyntheticFailures), "failed check results",
			fmt.Sprintf("Failed outright: %s. Counted, never a rate.", countOf(in.SyntheticFailures, "customer-path check result")))
	}

	// -- real-traffic indicator ------------------------------------------------
	if in.FlowAnomalies > 0 {
		byKey["flow_volume_change"] = rcaImpactMeasure{
			Status: impactMeasured, Value: fptr(float64(in.FlowAnomalies)), Unit: "anomalous flow observations",
			Scope:      "the exporters/interfaces that raised flow anomalies",
			Source:     "passive-flow telemetry",
			Coverage:   "observed flow telemetry only",
			Confidence: "Medium",
			Basis:      "A flow-volume change shows real traffic behaved differently; it is an INDICATOR — demand shifts, routing changes and collection loss produce the same delta. It is never converted into a user or transaction count.",
		}
	}

	// -- real-user measures: honest by construction ----------------------------
	// Real-user quantities require identity/transaction mapping the platform
	// does not have. Even when real-user impact EVIDENCE exists, the counts
	// stay "not measured" — detection is not quantification.
	realUserBasis := "No identity or transaction mapping exists for this case; this value is not measured. It is never derived from synthetic failures, flow deltas or network events."
	if in.RealUserSignals > 0 || in.ImpactRU == "confirmed" || in.ImpactRU == "detected" {
		realUserBasis = "Real-user impact evidence exists (see the impact axes), but no identity or transaction mapping quantifies it — the count is not measured, and is never derived from synthetic failures or flow deltas."
	}
	for _, key := range []string{"active_users", "sessions", "transactions", "user_minutes", "site_minutes", "transaction_failures"} {
		byKey[key] = rcaImpactMeasure{Status: impactNotMeasured, Basis: realUserBasis}
	}

	// -- not yet sourced -------------------------------------------------------
	byKey["voice_impairment"] = rcaImpactMeasure{
		Status: impactNotMeasured,
		Basis:  "No voice-quality telemetry (MOS/jitter/loss scoring) is attached to this case.",
	}
	byKey["slo_error_budget"] = rcaImpactMeasure{
		Status: impactNotMeasured,
		Basis:  "No SLO is linked to this incident; error-budget consumption is not measured.",
	}

	out := rcaImpactProvenance{Rule: rcaImpactRule}
	for _, m := range rcaImpactMeasureOrder {
		row, ok := byKey[m.key]
		if !ok {
			row = rcaImpactMeasure{Status: impactNotMeasured, Basis: "Not measured — no evidence source for this measure took part in the case."}
		}
		row.Measure, row.Label = m.key, m.label
		if in.Validation && row.Status != impactNotMeasured {
			row.Basis += " Validation scenario: the value describes the injected/validation condition, never production impact."
		}
		out.Measures = append(out.Measures, row)
	}
	return out
}
