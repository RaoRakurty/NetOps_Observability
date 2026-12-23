// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package prioritypolicy turns a technical level (internal/casepriority: how
// much is broken, and how widely) into a business priority (governance policy
// 3). It is a pure function; it reads nothing and knows no tenant.
//
//   - The technical level is never changed or hidden. The policy adds a second
//     answer beside it.
//   - Without measured impact there is no automatic P1: the business priority
//     stops at P2 and says why. "Not measured" is never read as "no impact".
//   - A flow-volume change is an indicator and a slow check is a degradation;
//     neither is measured impact.
//
// The exception for critical infrastructure a tenant configured is P3-3.
package prioritypolicy

import (
	"netops/backend/internal/casepriority"
	"netops/backend/internal/rca"
)

// Rev names this revision of the policy; it is written with every decision.
const Rev = "2026-12-23.1"

// Basis says what is known about impact, a closed set (stored and a metric label).
type Basis string

const (
	RealUserConfirmed Basis = "real_user_confirmed"
	RealUserDetected  Basis = "real_user_detected"
	CheckFailed       Basis = "customer_path_check_failed"
	CheckDegraded     Basis = "customer_path_check_degraded"
	TrafficIndicator  Basis = "traffic_indicator"
	NoneDetected      Basis = "none_detected"
	NotMeasured       Basis = "not_measured"
)

// Bases lists every basis, the strongest first.
func Bases() []Basis {
	return []Basis{RealUserConfirmed, RealUserDetected, CheckFailed, CheckDegraded, TrafficIndicator, NoneDetected, NotMeasured}
}

// Measured reports whether the basis is measured impact, which is what an
// automatic P1 needs.
func (b Basis) Measured() bool {
	return b == RealUserConfirmed || b == RealUserDetected || b == CheckFailed
}

// Decision is the business priority and what it rests on.
type Decision struct {
	Level  casepriority.Level `json:"level"`
	Basis  Basis              `json:"impact_basis"`
	Reason string             `json:"reason"`
	Rev    string             `json:"policy_rev"`
	// Held is true when the technical level is P1 and the policy stopped it.
	Held bool `json:"held,omitempty"`
}

// BasisOf reads the report's impact states. The zero value (an incident with
// no case behind it) is not measured.
func BasisOf(s rca.ImpactStates) Basis {
	switch {
	case s.RealUser == rca.ImpactConfirmed:
		return RealUserConfirmed
	case s.RealUser == rca.ImpactDetected:
		return RealUserDetected
	case s.Synthetic == rca.ImpactConfirmed:
		return CheckFailed
	case s.Synthetic == rca.ImpactDegraded:
		return CheckDegraded
	case s.RealUser == rca.ImpactIndicator:
		return TrafficIndicator
	case s.Overall == rca.ImpactNoneDetected:
		return NoneDetected
	}
	return NotMeasured
}

var known = map[Basis]string{
	RealUserConfirmed: "Real users are affected.",
	RealUserDetected:  "Errors were seen in real traffic.",
	CheckFailed:       "A customer-path check is failing.",
	CheckDegraded:     "A customer-path check is slow or losing packets, but still answers.",
	TrafficIndicator:  "Traffic changed, which does not show that users are affected.",
	NoneDetected:      "Checks and real traffic show no impact.",
	NotMeasured:       "Whether customers are affected is not measured.",
}

// Decide returns the business priority for one assessed subject.
func Decide(technical casepriority.Result, impact rca.ImpactStates) Decision {
	b := BasisOf(impact)
	d := Decision{Level: technical.Level, Basis: b, Reason: known[b], Rev: Rev}
	if technical.Level == casepriority.P1 && !b.Measured() {
		d.Level, d.Held = casepriority.P2, true
		d.Reason += " An automatic P1 needs measured impact, so this is P2. The technical level stays P1."
	}
	return d
}
