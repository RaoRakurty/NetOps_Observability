// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_actions.go — the contextual ActionPlanner (P1.13, audit D5).
//
// Actions are selected from the PARTICIPATING EVIDENCE and the current
// analytical state, never from the report title alone. Before an action
// renders, the planner validates that the evidence family the action
// interrogates actually took part in this incident: an IKE/child-SA step never
// appears on a flow-only SaaS case, and a Direct Connect/BGP step never
// appears when the only evidence is a cloud-flow anomaly.
//
// Expected outputs are matched by whole-word protocol tokens — never by raw
// substring (the old code matched "sa" inside "SaaS" and emitted IKE/child-SA
// output on application cases).
//
// Operational priority (owner's priority model): P1 = immediate restoration /
// containment, worked now; P2 = diagnostic confirmation, validation, coverage
// or prevention work that can follow stabilization. It is labelled separately
// from incident severity by design.

import (
	"fmt"
	"slices"
	"strings"

	"netops/backend/internal/casebrief"
)

// ---- evidence families -----------------------------------------------------------

// rcaActionFamily is one protocol/evidence family an action can interrogate.
type rcaActionFamily struct {
	Name string
	// StepTokens: whole-word tokens in an action's text that place it in this
	// family (lower-case; matched against tokenized words, never substrings).
	StepTokens []string
	// EvidenceKinds: participating signal-kind prefixes/tokens that prove this
	// family's evidence took part in the incident.
	EvidenceKinds []string
	// Lanes: participating anomalous lanes that also satisfy the family.
	Lanes []string
	// ExpectedOutput: the concrete observable a step in this family yields.
	ExpectedOutput string
}

// The family table is data — extending a playbook means adding a row, never a
// case-specific conditional.
var rcaActionFamilies = []rcaActionFamily{
	{
		Name:           "ipsec",
		StepTokens:     []string{"ike", "ipsec", "dpd", "rekey", "sa", "selector"},
		EvidenceKinds:  []string{"ipsec", "tunnel"},
		ExpectedOutput: "IKE/child-SA state, last DPD result, and rekey timestamps from the gateway",
	},
	{
		Name:           "bgp",
		StepTokens:     []string{"bgp", "prefix", "prefixes", "adjacency", "neighbor", "neighbour"},
		EvidenceKinds:  []string{"bgp", "route", "routing"},
		ExpectedOutput: "session state, last reset reason, and prefix counts for the affected peer/session",
	},
	{
		Name:           "dns",
		StepTokens:     []string{"dns", "resolver", "resolution"},
		EvidenceKinds:  []string{"dns"},
		ExpectedOutput: "the DNS response code, answer set and resolved addresses from the configured resolver, plus an alternate-resolver comparison",
	},
	{
		Name:           "tls",
		StepTokens:     []string{"tls", "cert", "certificate", "handshake", "sni"},
		EvidenceKinds:  []string{"tls", "cert"},
		ExpectedOutput: "the TLS handshake result, certificate validity window, issuer and negotiated protocol version",
	},
	{
		Name:           "http",
		StepTokens:     []string{"http", "5xx", "url", "status"},
		EvidenceKinds:  []string{"http", "5xx"},
		ExpectedOutput: "the HTTP status code, response time, and the result of the same request from another location",
	},
	{
		Name:           "lb",
		StepTokens:     []string{"balancer", "lb", "backend", "target"},
		EvidenceKinds:  []string{"lb_"},
		ExpectedOutput: "target-health states and backend error rates on the load balancer",
	},
	{
		Name:           "flow",
		StepTokens:     []string{"flow", "flows", "netflow", "traffic", "sampling", "collector"},
		EvidenceKinds:  []string{"flow"},
		Lanes:          []string{"passive_flow"},
		ExpectedOutput: "source/destination/application breakdown, observed volume versus baseline, sampling rate, and collector health for the affected flows",
	},
	{
		Name:           "interface",
		StepTokens:     []string{"interface", "link", "port", "errors", "optic"},
		EvidenceKinds:  []string{"interface", "link", "port"},
		Lanes:          []string{"control_plane", "device_telemetry"},
		ExpectedOutput: "interface admin/oper state, error and discard counters, and the active route toward the target",
	},
	{
		Name:           "device",
		StepTokens:     []string{"cpu", "memory", "device", "reboot", "process"},
		EvidenceKinds:  []string{"cpu", "memory", "device"},
		Lanes:          []string{"device_telemetry"},
		ExpectedOutput: "device reachability, CPU/memory utilisation versus baseline, and recent restart/process events",
	},
	{
		Name:           "path",
		StepTokens:     []string{"trace", "traceroute", "hop", "vantage", "ping", "reachability", "synthetic", "probe"},
		EvidenceKinds:  []string{"probe", "synthetic", "path"},
		Lanes:          []string{"active_probe"},
		ExpectedOutput: "the last hop that replied, and the address and loss of each hop",
	},
	{
		Name:           "cloud_route",
		StepTokens:     []string{"vpc", "vnet", "transit", "propagated", "blackhole"},
		EvidenceKinds:  []string{"cloud", "route"},
		ExpectedOutput: "the route-table entries for the affected prefix, next-hop/attachment state, and any recent route changes",
	},
	{
		// Security family (owner review 2026-11-11): a security finding's own
		// steps (open the exposure, compare the capture time with the fault
		// onset) apply only when security evidence took part.
		Name:           "security",
		StepTokens:     []string{"exposure", "advisory", "hardening", "posture", "telnet"},
		EvidenceKinds:  []string{"security_"},
		Lanes:          []string{"security"},
		ExpectedOutput: "the finding's rule, the configuration evidence it cites, and when the finding was first seen compared with the fault onset",
	},
}

// rcaTokenize splits an action step into lower-case word tokens (letters and
// digits only) so family matching is whole-word: "SaaS" ≠ "sa".
func rcaTokenize(s string) map[string]bool {
	out := map[string]bool{}
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			out[b.String()] = true
			b.Reset()
		}
	}
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// changeVerbs start a step that alters the network. Cases closed by an older engine still
// carry such steps in their stored text ("Dampen the session or pin the route").
var changeVerbs = []string{"dampen", "pin", "disable", "shut", "clear", "reset", "restart", "reload", "roll", "stage", "fail", "replace", "withdraw", "block"}

// rcaStepChangesNetwork is true when a step tells the reader to change something, not to read it.
func rcaStepChangesNetwork(step string) bool {
	first, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(step)), " ")
	return slices.Contains(changeVerbs, first)
}

// rcaStepFamilies returns the families a step's own wording places it in.
func rcaStepFamilies(step string) []rcaActionFamily {
	tokens := rcaTokenize(step)
	var out []rcaActionFamily
	for _, f := range rcaActionFamilies {
		for _, t := range f.StepTokens {
			if tokens[t] {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// rcaFamilyEvidencePresent reports whether the family's evidence participated.
func rcaFamilyEvidencePresent(f rcaActionFamily, kindCounts map[string]int, laneAnomalous map[string]int) bool {
	for kind := range kindCounts {
		for _, tok := range f.EvidenceKinds {
			if strings.Contains(kind, tok) {
				return true
			}
		}
	}
	for _, lane := range f.Lanes {
		if laneAnomalous[lane] > 0 {
			return true
		}
	}
	return false
}

// rcaStepAnchoredByLeader reports whether a first step that names no evidence
// family may still be shown: the step then speaks for the leading template's
// own evidence, so at least one of that template's REQUIRED clauses must have
// been satisfied in this incident. Satisfied holds required ∪ optional hits;
// rcaNoRequiredClauseSatisfied separates an optional-only match (k = 0).
func rcaStepAnchoredByLeader(h rcaHypEntry) bool {
	return len(h.Satisfied) > 0 && !rcaNoRequiredClauseSatisfied(h)
}

// ---- the planner ------------------------------------------------------------------

type rcaActionInput struct {
	Analysis      string // observed | suspected | probable | confirmed | inconclusive
	Incident      string // active | recovering | recovered | no_longer_observed | closed
	Hyp           rcaHypBlob
	Signals       rcaSignalSummary
	Decision      rcaDecision
	Ownership     Ownership
	Ctx           rcaIssueContext // resolved issue context (applicable families)
	LaneAnomalous map[string]int
	KindCounts    map[string]int
	Residual      bool // anomalies continued after a component recovery
	// ServiceScope: service-scope (end-to-end) evidence took part in the
	// incident. Without it no action may speak of end-to-end checks (§3.8).
	ServiceScope bool
	// ResidualScope: what kept failing after the component recovered —
	// "service", "traffic" or "component" (RecoveryAssessment.residualScope).
	ResidualScope string
	Validation    bool
	// Merge: set on a merged/superseded source case. A merged source must NOT
	// continue issuing restoration actions — they belong to the surviving
	// incident (P1 merge ownership of side effects).
	Merge *rcaIncidentMerge
}

// planActions builds the ordered action list. Every emitted action passed the
// evidence-applicability gate; expected outputs are family-derived.
func planActions(in rcaActionInput) []rcaAction {
	// A merged source case issues no independent restoration/diagnostic work —
	// the surviving incident owns every action. The only action is coordination:
	// track the incident on the survivor (P1 merge ownership of side effects).
	if in.Merge != nil {
		survivor := "the surviving incident"
		if in.Merge.SurvivorResolved {
			survivor = "surviving incident " + in.Merge.SurvivingDisplayID
		}
		return []rcaAction{{
			Priority: 1, Action: "Track restoration, monitoring and ticketing on " + survivor,
			Owner: "NOC (incident coordination)", OperationalPriority: "P2", Purpose: "monitoring",
			ExpectedResult: "the surviving incident carries the transferred evidence, current phase, service-recovery state and ticket/escalation ownership from this merge forward",
		}}
	}
	stillFailing := in.Incident == "active" || in.Residual
	// P1 only for restoration work on a live, evidence-backed fault.
	runbookPriority := "P2"
	runbookPurpose := "discrimination"
	if stillFailing && (in.Analysis == "confirmed" || in.Analysis == "probable") {
		runbookPriority, runbookPurpose = "P1", "restoration"
	}

	var out []rcaAction
	add := func(a rcaAction) {
		a.Priority = len(out) + 1
		if a.OperationalPriority == "" {
			a.OperationalPriority = "P2"
		}
		out = append(out, a)
	}

	// (a) engine runbook first-steps — evidence-gated (P1.13 rule 1-3):
	// a step whose wording interrogates a protocol family requires that
	// family's evidence to have participated in THIS incident.
	if len(in.Hyp.Ranking.Hypotheses) > 0 {
		leader := in.Hyp.Ranking.Hypotheses[0]
		for _, step := range leader.Verdict.FirstSteps {
			if len(out) >= 3 {
				break
			}
			// Strict gate: EVERY family the step's wording interrogates must
			// have participating evidence. A step that mixes a present family
			// with an absent one (e.g. "examine the flow … verify IKE output")
			// is cross-issue contamination and is dropped whole.
			fams := rcaStepFamilies(step)
			// Cases kept from engines before 3.15 call every change a flap.
			step = strings.Replace(step, "the flap trigger (", "what changed it (", 1)
			if leader.Contradicted || rcaNoRequiredClauseSatisfied(leader) || in.Analysis != "confirmed" && rcaStepChangesNetwork(step) {
				continue // nothing it requires was seen, or it would change the network on an unproven fault
			}
			if len(fams) == 0 && !rcaStepAnchoredByLeader(leader) {
				// A step that names no family in the table is about the
				// template's OWN evidence (a MAC-move, VLAN, RF or DHCP step —
				// 56 % of the catalog's first steps name no family). It is
				// shown only when that evidence was seen: the leader has a
				// satisfied required clause. A leader none of whose required
				// evidence was seen (§3.3) never instructs (tracker 533; the
				// lab's OSPF template on a configuration read).
				continue
			}
			applicable := true
			expected := ""
			for _, f := range fams {
				// the resolved issue context is the single applicability
				// authority (IssueContextResolver.applicable_actions)
				if !in.Ctx.familyApplicable(f.Name) {
					applicable = false
					break
				}
				if expected == "" {
					expected = f.ExpectedOutput
				}
			}
			if !applicable {
				continue // evidence for this step's family did not participate
			}
			if expected == "" {
				expected = "the state or counter this step names, with its time. Abnormal: act on that object. Normal: continue with the next step"
			}
			add(rcaAction{
				Action: step, Owner: in.Ownership.TriageOwner,
				OperationalPriority: runbookPriority, Purpose: runbookPurpose,
				ExpectedResult: expected,
			})
		}
	}

	// (b) flow-anomaly validation playbook — when passive-flow evidence
	// participated and no active-check evidence corroborates, the FIRST work is
	// validating the observation itself (playbook G): scope, baseline,
	// collection health, then independent corroboration.
	flowOnly := in.LaneAnomalous["passive_flow"] > 0 && in.LaneAnomalous["active_probe"] == 0 &&
		in.LaneAnomalous["control_plane"] == 0 && in.LaneAnomalous["device_telemetry"] == 0
	if flowOnly {
		add(rcaAction{
			Action:              "List the flows that changed: source, destination, application, port and direction",
			Owner:               "NOC",
			OperationalPriority: "P2", Purpose: "validation",
			ExpectedResult: "which traffic changed. One application: ask its owner about a planned change. Many: check the shared link or route",
		})
		add(rcaAction{
			Action:              "Compare the flow volume with its baseline for the same hour",
			Owner:               "NOC",
			OperationalPriority: "P2", Purpose: "validation",
			ExpectedResult: "Same as usual: record the comparison, no action. Lower: check for loss or a route change. Higher: check for new demand",
		})
		add(rcaAction{
			Action:              "Check that the flow collector still receives this device's records and that the sampling rate did not change",
			Owner:               "Platform operations",
			OperationalPriority: "P2", Purpose: "validation",
			ExpectedResult: "Export gap or new sampling rate: the traffic change may not be real. Neither: treat the traffic change as real",
		})
		add(rcaAction{
			Action:              "Run a check of the affected service, or read its error rate, for the same period",
			Owner:               "NOC",
			OperationalPriority: "P2", Purpose: "discrimination",
			ExpectedResult: "Failures in the same period: the service failed too, so ask its owner which users it reached. None: only the traffic volume changed, which does not show an effect on users",
			EscalateWhen:   "a check, a device or the application shows a failure in the same period",
		})
	}

	// (c) probe forensics when the evidence is active-check-shaped
	// A failed check has a transaction to inspect; a degraded one (latency,
	// partial loss — RCA v3 R5) is compared against its baseline instead.
	if p := in.Signals.Probe; p != nil && (p.Failed > 0 || p.Degraded > 0) {
		if p.Failed == 0 {
			add(rcaAction{
				Action:              "Compare the degraded check results with their baseline and with other locations",
				Owner:               "NOC",
				OperationalPriority: "P2",
				Purpose:             "discrimination",
				ExpectedResult:      "which stage is slow: DNS, TCP, TLS or HTTP. Slow from one location: check its path. Slow from all: check the service",
			})
		} else {
			add(rcaAction{
				Action:              "Open the last failed check result" + fromVantages(p.AffectedVantages) + " and find the stage that failed",
				Owner:               "NOC",
				OperationalPriority: map[bool]string{true: "P1", false: "P2"}[stillFailing],
				Purpose:             "discrimination",
				ExpectedResult:      "the first stage that failed: DNS, TCP, TLS or HTTP. DNS: check the resolver. TCP: check the path and the firewall. TLS or HTTP: check the service",
			})
		}
		if in.Signals.Probe.IndependenceNote != "" && !strings.Contains(in.Signals.Probe.IndependenceNote, "established by the verdict gate") {
			add(rcaAction{
				Action:              "Confirm that the reporting check locations do not share a site, provider or resolver",
				Owner:               "Platform operations",
				OperationalPriority: "P2", Purpose: "validation",
				ExpectedResult: "site, DNS resolver, upstream provider and path of each location. If they share one, the failure may be there and not at the checked service",
			})
		}
		add(rcaAction{
			Action:              "Compare user traffic, load-balancer target health and application errors before and during the failure",
			Owner:               "NOC",
			OperationalPriority: "P2", Purpose: "discrimination",
			ExpectedResult: "whether the failure reached real use. Failed user requests: record how many and from where. Only lower traffic or more errors: a sign, not proof, so ask the application owner or the service desk. No change: only the check is known to have failed",
			EscalateWhen:   "users, traffic or the application show the same failure",
		})
	}

	// (d) residual-degradation gate: while end-to-end checks still fail after a
	// component recovery, closing/monitoring is blocked by a P1 validation task.
	if in.Residual && stillFailing && !in.ServiceScope && in.ResidualScope == "traffic" {
		// RCA v3 R2d: real traffic stayed away from its baseline — an indicator,
		// so the task is to measure the service, not to "validate the checks".
		add(rcaAction{
			Action:              "Find out why traffic did not return to its pre-incident level: compare the current flows and routes on the path with those before the failure",
			Owner:               in.Ownership.TriageOwner,
			OperationalPriority: "P1", Purpose: "restoration",
			ExpectedResult: "Flows moved to another path: confirm that it is the intended one. Flows are missing: trace one of them. Same flows, lower volume: compare with demand for the same hour",
			EscalateWhen:   "traffic stays away from its baseline after the component recovery",
		})
	} else if in.Residual && stillFailing && !in.ServiceScope {
		// RCA v2 §3.8: no service-scope evidence took part — the residual is on
		// the component; never ask to "validate end-to-end service recovery".
		add(rcaAction{
			Action:              "Find out why the component did not stay recovered: read its state history and the reason given for each change",
			Owner:               in.Ownership.TriageOwner,
			OperationalPriority: "P1", Purpose: "restoration",
			ExpectedResult: "Repeated down and up events: check its link, power or peer for an unstable part. One state change only: compare its counters now with those before the failure",
			EscalateWhen:   "the component reports another fault after its recovery",
		})
	} else if in.Residual && stillFailing {
		add(rcaAction{
			Action:              "Validate end-to-end service recovery: repeat every failed check from each location",
			Owner:               in.Ownership.TriageOwner,
			OperationalPriority: "P1", Purpose: "restoration",
			ExpectedResult: "All pass: record the recovery time. Some fail: trace those paths and compare them with a path that passes",
			EscalateWhen:   "service checks are still failing after component recovery",
		})
	}

	if in.Analysis != "confirmed" {
		add(rcaAction{
			Action:              monitorAction,
			Owner:               "NOC",
			OperationalPriority: "P2", Purpose: "monitoring",
			ExpectedResult: "the case closes after a stable period and reopens if the fault returns",
			EscalateWhen:   in.Decision.EscalateWhen,
		})
	}

	// (e) differential control (§13): a single-vantage failure needs an
	// independent vantage before any target-side conclusion firms up.
	if in.Signals.Probe != nil && len(in.Signals.Probe.AffectedVantages) == 1 {
		add(rcaAction{
			Action:              fmt.Sprintf("Run the same check from a second location; only %s has recorded the failure", in.Signals.Probe.AffectedVantages[0]),
			Owner:               "NOC",
			OperationalPriority: "P2", Purpose: "discrimination",
			ExpectedResult: "It fails there too: check the service. It passes there: check the first location and its path",
		})
	}
	return out
}

// fromVantages names the locations whose checks failed ("" when none is known).
func fromVantages(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return " from " + names[0]
	case 2:
		return " from " + names[0] + " and " + names[1]
	}
	return fmt.Sprintf(" from %s and %d other locations", names[0], len(names)-1)
}

// monitorAction is the planner's text before the case is worded.
const monitorAction = "Watch for recovery or a repeat of the fault"

// nameMonitoredFault says which fault to watch, and for what.
func nameMonitoredFault(actions []rcaAction, b casebrief.Brief) []rcaAction {
	if b.Headline.Text == "" {
		return actions
	}
	want := "Check for the recovery of this fault: "
	if b.Incident.State == "recovered" || b.Incident.State == "event" {
		want = "Check for a repeat of this fault: "
	}
	for i := range actions {
		if actions[i].Action == monitorAction {
			actions[i].Action = want + b.Headline.Text
		}
	}
	return actions
}
