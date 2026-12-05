// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

import (
	"context"
	"time"
)

// exposure.go — the FEATURE-PRESENCE stage (PSIRT plan A4): for an advisory
// whose affected versions include the device's version, is the vulnerable
// feature actually configured on the device?
//
// The register only knows the SEAM. The checker that answers it lives in
// internal/advisory/exposure (curated predicates over the device's latest
// backed-up running configuration, and rule-validated read-only show commands);
// it is injected, optional, and when absent every affected row stays
// affected_exposure_not_checked exactly as before.
//
// Honesty rules (owner, 2026-12-03):
//   - no predicate, or no configuration to read → affected_exposure_not_checked,
//     NEVER affected_feature_not_configured;
//   - a check that could not run now (config store down, SSH refused, budget
//     spent) never downgrades a row: the previous exposed / not-configured
//     verdict is kept and marked stale;
//   - rows are written only when the verdict or its evidence changes.

// Exposure outcomes a checker returns for one candidate.
const (
	// ExposureExposed: the predicate read the device and the vulnerable
	// feature is configured (or the vendor states the issue applies whatever
	// the configuration).
	ExposureExposed = "exposed"
	// ExposureNotConfigured: the predicate read the device and the feature is
	// not configured.
	ExposureNotConfigured = "not_configured"
	// ExposureNotAssessed: a definitive "cannot tell" — no curated predicate,
	// no configuration backup, a configuration that could not be parsed.
	ExposureNotAssessed = "not_assessed"
	// ExposureTransient: the check could not run NOW (a store or device error).
	// The previous verdict is kept and marked stale.
	ExposureTransient = "transient"
	// ExposureDeferred: the check was not attempted this pass (per-pass budget
	// or per-device rate). The previous verdict is kept; the device is retried.
	ExposureDeferred = "deferred"
)

// Exposure methods (Exposure.Method).
const (
	MethodConfig          = "config"
	MethodShowCommand     = "show_command"
	MethodVendorStatement = "vendor_statement"
)

// Bounds on the persisted exposure evidence.
const (
	MaxExposureEvidence     = 8
	maxEvidenceTextBytes    = 256
	maxExposureFieldBytes   = 128
	maxExposureCommandBytes = 256
)

// EvidenceLine is one REDACTED line that decided an exposure verdict: a
// configuration line (with its line number in the backed-up version) or a line
// of a read-only show command's output (Line 0).
type EvidenceLine struct {
	Line int    `json:"line,omitempty"`
	Text string `json:"text"`
}

// Exposure is how a row's exposure verdict was reached. It never carries raw
// configuration: Evidence lines have been through the configuration redactor,
// the key-material masks and truncation before they reach this struct.
type Exposure struct {
	// Method is config | show_command | vendor_statement ("" = no check ran).
	Method           string `json:"method,omitempty"`
	PredicateID      string `json:"predicate_id,omitempty"`
	PredicateVersion int    `json:"predicate_version,omitempty"`
	// Confidence is the curator's confidence in the predicate (high | medium).
	Confidence string `json:"confidence,omitempty"`
	// Command is the read-only show command that decided it; CommandID is its
	// vendor-profile shortcut id when it was named by one ("" for command text).
	CommandID string `json:"command_id,omitempty"`
	Command   string `json:"command,omitempty"`
	// ConfigSHA / ConfigCapturedAt name the backed-up configuration version read.
	ConfigSHA        string         `json:"config_sha,omitempty"`
	ConfigCapturedAt *time.Time     `json:"config_captured_at,omitempty"`
	Evidence         []EvidenceLine `json:"evidence,omitempty"`
	// CheckedAt is when this verdict was first reached. It is NOT part of the
	// "write only on change" comparison (a re-check that confirms the same
	// evidence is not a change).
	CheckedAt *time.Time `json:"checked_at,omitempty"`
}

// IsZero reports an empty exposure.
func (e Exposure) IsZero() bool {
	return e.Method == "" && e.PredicateID == "" && e.CommandID == "" && e.ConfigSHA == "" && len(e.Evidence) == 0
}

// sameExposure compares two exposures, CheckedAt excluded.
func sameExposure(a, b Exposure) bool {
	if a.Method != b.Method || a.PredicateID != b.PredicateID || a.PredicateVersion != b.PredicateVersion ||
		a.Confidence != b.Confidence || a.CommandID != b.CommandID || a.Command != b.Command ||
		a.ConfigSHA != b.ConfigSHA || len(a.Evidence) != len(b.Evidence) {
		return false
	}
	if (a.ConfigCapturedAt == nil) != (b.ConfigCapturedAt == nil) ||
		(a.ConfigCapturedAt != nil && !a.ConfigCapturedAt.Equal(*b.ConfigCapturedAt)) {
		return false
	}
	for i := range a.Evidence {
		if a.Evidence[i] != b.Evidence[i] {
			return false
		}
	}
	return true
}

// normalizeExposure bounds every field before it is stored or compared.
func normalizeExposure(e Exposure) Exposure {
	e.Method = clip(e.Method, 32)
	e.PredicateID = clip(e.PredicateID, maxExposureFieldBytes)
	e.Confidence = clip(e.Confidence, 16)
	e.CommandID = clip(e.CommandID, maxExposureFieldBytes)
	e.Command = clip(e.Command, maxExposureCommandBytes)
	e.ConfigSHA = clip(e.ConfigSHA, maxExposureFieldBytes)
	if e.PredicateVersion < 0 {
		e.PredicateVersion = 0
	}
	if len(e.Evidence) > MaxExposureEvidence {
		e.Evidence = e.Evidence[:MaxExposureEvidence]
	}
	if len(e.Evidence) > 0 {
		ev := make([]EvidenceLine, 0, len(e.Evidence))
		for _, l := range e.Evidence {
			if l.Line < 0 {
				l.Line = 0
			}
			l.Text = clip(l.Text, maxEvidenceTextBytes)
			ev = append(ev, l)
		}
		e.Evidence = ev
	} else {
		e.Evidence = nil
	}
	if e.ConfigCapturedAt != nil {
		t := e.ConfigCapturedAt.UTC()
		e.ConfigCapturedAt = &t
	}
	if e.CheckedAt != nil {
		t := e.CheckedAt.UTC()
		e.CheckedAt = &t
	}
	return e
}

// ExposureResult is a checker's answer for one candidate.
type ExposureResult struct {
	Outcome string
	// Reason is a fixed, operator-facing phrase. It never contains
	// configuration or device output text.
	Reason   string
	Exposure Exposure
}

// ExposureChecker answers the feature-presence question for a device's
// version-matched candidates. internal/advisory/exposure implements it.
type ExposureChecker interface {
	// Stamp changes whenever the checker's curated data or switches change.
	Stamp() string
	// DeviceStamp changes whenever something the device's checks read changes
	// (a new configuration version, a show-command cache cycle). It must be
	// cheap: the evaluator asks it for every device on every pass.
	DeviceStamp(d Device) string
	// Check answers for the given candidates (all of one device), keyed
	// source+"\x00"+advisory id. A candidate absent from the result has no
	// curated predicate.
	Check(ctx context.Context, d Device, cands []Candidate) map[string]ExposureResult
}

// Row reasons the exposure stage writes.
const (
	ReasonNoPredicate      = "no feature check is curated for this advisory yet; compare the advisory's conditions with the device configuration"
	ReasonExposedDefault   = "the vulnerable feature is configured on the device"
	ReasonNotConfigDefault = "the vulnerable feature is not configured on the device"
	ReasonCheckPending     = "the feature check has not run yet"
)
