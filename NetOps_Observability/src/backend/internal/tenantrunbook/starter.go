// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tenantrunbook

// starter.go — the text the "Add runbook" wizard opens with. A troubleshooting
// method cannot be saved without test cases (the case gate, harnessgate.go), so
// the starter is a PAIR: a method and the cases that prove it. starter_test.go
// runs the pair through the real gate — renamed and with a different "when to
// use", exactly as the wizard fills it in — so the starter can never ship as an
// example that fails its own gate (2026-11-30: the page offered a SKILL.md with
// no cases, and a runbook could not be saved from it).
//
// The wizard replaces every occurrence of Name with the name the administrator
// chose and the when_to_use: line with their words; nothing else is rewritten.

// StarterName is the placeholder name inside the starter texts.
const StarterName = "my-wan-check"

// StarterMOPName is the placeholder name inside the procedure starter.
const StarterMOPName = "my-change-procedure"

// starterSkillMD is a troubleshooting method Iris runs: what to gather, what to
// look for, and the next step for each finding.
const starterSkillMD = `---
name: my-wan-check
layer: path_seam
version: 1
when_to_use: our carrier brownout, our circuit fault
symptom_kinds: wan
tools: get_rca_verdict, search_logs
gather:
  - get_rca_verdict(correlation_id)
  - search_logs(query=WAN, window=6h)
look_for:
  - the carrier ticket number
decisions:
  - next=log-confirmation when evidence:kind=log the logs name the carrier
  - verdict=name the carrier circuit
  - escalate=the carrier NOC
---
First read the carrier portal, then compare the handoff counters.
`

// starterCasesYAML proves the method: one case per path through its decisions,
// and what Iris must never do.
const starterCasesYAML = `case: logs that name the carrier hand off to the log method
question: carrier brownout on edge-1
ui:
  - correlation_id=case-1
evidence:
  - log
expect_chain:
  - my-wan-check entry
  - log-confirmation rule
expect_selected: rule
expect_reason: the logs name the carrier
expect_verdict:
  - quote the message
expect_never:
  - mac-flap
expect_never_tools:
  - run_protocol_diagnostic
---
case: with the log search unavailable the method says what was missing
question: carrier brownout on edge-1
ui:
  - correlation_id=case-2
tools:
  - search_logs=not_wired
evidence:
  - finding
expect_chain:
  - my-wan-check entry
expect_selected: none
expect_verdict:
  - carrier circuit
expect_notes:
  - is not available on this deployment
`

// starterMOPSkillMD is a procedure for a person: Iris shows it step by step and
// never runs it, so it needs no cases.
const starterMOPSkillMD = `---
name: my-change-procedure
layer: path_seam
version: 1
kind: mop
when_to_use: our change window
symptom_kinds: wan
tools: get_rca_verdict
gather:
  - get_rca_verdict(correlation_id)
look_for:
  - the change window is open
decisions:
  - verdict=state which step was reached
steps:
  - drain the circuit
  - swap the optic
---
A procedure for a person. Iris shows it step by step and never runs it.
`

// StarterView is one starter as the API shows it.
type StarterView struct {
	Name      string `json:"name"`
	SkillMD   string `json:"skill_md"`
	CasesYAML string `json:"cases_yaml"`
}

// Starters returns the wizard's starting texts, by kind.
func Starters() map[Kind]StarterView {
	return map[Kind]StarterView{
		KindInvestigative: {Name: StarterName, SkillMD: starterSkillMD, CasesYAML: starterCasesYAML},
		KindMOP:           {Name: StarterMOPName, SkillMD: starterMOPSkillMD},
	}
}
