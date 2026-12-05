// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secoverview

// sources.go — the slice of each source's JSON the overview reads. Only the
// fields used are decoded; every other field is ignored, so a source adding a
// field cannot break the overview. The vocabulary values below mirror the
// owning packages (advmatch, hardening); root tests assert they still match,
// because importing those domains here would be a cross-domain import.

import (
	"net/http"
	"time"
)

// Advisory match states (advmatch.State*).
const (
	StateExposed       = "affected_exposed"
	StateNotConfigured = "affected_feature_not_configured"
	StateNotChecked    = "affected_exposure_not_checked"
)

// Device assessments (advmatch.Verdict*) and the version-unknown reason.
const (
	AssessUnassessed   = "unassessed"
	AssessNotEvaluated = "not_evaluated"
	ReasonNoVersion    = "device software version unknown"
)

// Hardening coverage rule ids (hardening.Rule*): device-level "nothing was
// checked" findings, never verdicts.
const (
	RuleNoRulesForPlatform = "no-rules-for-platform"
	RulePlatformUnresolved = "platform-unresolved"
	RuleDialectNotLicensed = "dialect-not-licensed"
)

// Advisory sync source states that mean "not reachable" (advsync.Status*).
var unreachableStates = map[string]bool{"unreachable": true, "error": true}

// AdvSource is GET /api/advisories?view=device.
type AdvSource struct {
	Summary struct {
		Devices            int            `json:"devices"`
		Unassessed         int            `json:"unassessed"`
		VersionUnknown     int            `json:"version_unknown"`
		AffectedDevices    int            `json:"affected_devices"`
		CriticalAdvisories int            `json:"critical_advisories"`
		KEVAdvisories      int            `json:"kev_advisories"`
		ByExposure         map[string]int `json:"by_exposure"`
		ExposedDevices     int            `json:"exposed_devices"`
	} `json:"summary"`
	Sync struct {
		Enabled     bool       `json:"enabled"`
		State       string     `json:"state"`
		LastSuccess *time.Time `json:"last_success"`
		Sources     []struct {
			ID      string   `json:"id"`
			Vendors []string `json:"vendors"`
			State   string   `json:"state"`
		} `json:"sources"`
	} `json:"sync"`
	Devices []AdvDevice `json:"devices"`
	Page    struct {
		Total int `json:"total"`
	} `json:"page"`
}

// AdvDevice is one device of the advisory device view.
type AdvDevice struct {
	DeviceID   string     `json:"device_id"`
	DeviceName string     `json:"device_name"`
	Assessment string     `json:"assessment"`
	Reason     string     `json:"reason"`
	Matches    []AdvMatch `json:"matches"`
}

// AdvMatch is one (device, advisory) row.
type AdvMatch struct {
	Source     string  `json:"source"`
	AdvisoryID string  `json:"advisory_id"`
	State      string  `json:"state"`
	Severity   string  `json:"severity"`
	CVSS       float64 `json:"cvss"`
	KEV        bool    `json:"kev"`
	Critical   bool    `json:"critical"`
	Title      string  `json:"title"`
}

// AdvDetail is GET /api/advisories/detail (the remediation half).
type AdvDetail struct {
	URL          string `json:"url"`
	Remediations []struct {
		Category string `json:"category"`
		Text     string `json:"text"`
		URL      string `json:"url"`
	} `json:"remediations"`
}

// DriftPage is one page of GET /api/config/drift.
type DriftPage struct {
	Items []struct {
		DeviceID    string     `json:"device_id"`
		State       string     `json:"state"`
		LastCapture *time.Time `json:"last_capture_at"`
		LastChecked *time.Time `json:"last_checked_at"`
		LastError   string     `json:"last_error"`
		DriftSince  *time.Time `json:"drift_since"`
	} `json:"items"`
	NextCursor *string `json:"next_cursor"`
	Total      int     `json:"total"`
}

// LoginView is GET /api/config/backup-login (never carries a secret).
type LoginView struct {
	Effective string `json:"effective"`
}

// FindingsPage is one page of GET /api/security/findings.
type FindingsPage struct {
	Items []Finding `json:"items"`
	// NextCursor is advertised only on a full page.
	NextCursor *string `json:"next_cursor"`
	Total      int64   `json:"total"`
}

// Finding is the slice of a security finding the overview reads.
type Finding struct {
	Time         time.Time `json:"time"`
	Control      string    `json:"control"`
	ControlTitle string    `json:"control_title"`
	Severity     string    `json:"severity"`
	StatusID     int       `json:"status_id"`
	Remediation  string    `json:"remediation"`
	RawRuleID    string    `json:"raw_rule_id"`
	Resource     struct {
		UID      string `json:"uid"`
		Name     string `json:"name"`
		Platform string `json:"platform"`
	} `json:"resource"`
}

// PostureView is GET /api/security/posture.
type PostureView struct {
	Coverage struct {
		Assessed int `json:"assessed_assets"`
		Total    int `json:"total_assets"`
	} `json:"coverage"`
	LastScan struct {
		Time string `json:"time"`
	} `json:"last_scan"`
}

// EpisodeList is GET /api/security/notifications/episodes.
type EpisodeList struct {
	Episodes []Episode `json:"episodes"`
}

// Episode is the slice of a notification episode the overview reads.
type Episode struct {
	ID         string    `json:"id"`
	Type       string    `json:"type"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	Severity   string    `json:"severity"`
	Summary    string    `json:"summary"`
	State      string    `json:"state"`
	OpenedAt   time.Time `json:"opened_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Notified   string    `json:"notified"`
	AckedBy    string    `json:"acked_by"`
	AckedAt    time.Time `json:"acked_at"`
}

// Inputs are the decoded sources and whether each was read.
type Inputs struct {
	Adv      *AdvSource
	AdvState string

	Drift      []DriftPage
	DriftState string

	Login      *LoginView
	LoginState string

	Failing      []Finding
	FailingState string
	// FailingPartial: the failing walk stopped at its page bound.
	FailingPartial bool

	NonVerdicts      []Finding
	NonVerdictsState string

	Posture      *PostureView
	PostureState string

	Episodes      []Episode
	EpisodesState string
}

// stateOf maps a source's HTTP answer onto an availability state.
func stateOf(status int, err error) string {
	switch {
	case err != nil:
		return SourceUnavailable
	case status == http.StatusOK:
		return SourceOK
	case status == http.StatusPaymentRequired:
		return SourceUnlicensed
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return SourceDenied
	case status == http.StatusNotFound || status == http.StatusNotImplemented:
		return SourceOff
	default:
		return SourceUnavailable
	}
}
