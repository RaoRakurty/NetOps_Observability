// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package secoverview is the Security Overview's read model (owner, 2026-12-03:
// "go ahead with security overview redesign"): what needs attention now, the
// advisory and configuration picture, one ranked list of fixes, the recent
// security notifications and what Correlix could not check — in one GET.
//
// It is a pure READ-SIDE AGGREGATION over existing tenant-scoped APIs (see
// fetch.go for how they are read). Its honesty rules:
//   - counts only — never "% compliant", never "secure";
//   - a source that could not be read makes its section UNAVAILABLE with the
//     reason; it never becomes a zero;
//   - an item whose producer does not exist yet is "coming", never a zero;
//   - vendor text (advisory titles, fixes) and device-derived text are DATA,
//     returned as plain strings for the page to render escaped (§15).
//
// Security is self-contained (owner decision 2026-12-03): nothing here is
// correlation evidence, and nothing here is sent to the engine.
package secoverview

import "time"

// PathOverview is this view's own route.
const PathOverview = "/api/security/overview"

// The source routes the overview composes. Each is an existing read API with
// its own §3a isolation test; the root coverage test asserts every one of them
// is a registered route.
const (
	PathAdvisories     = "/api/advisories"
	PathAdvisoryDetail = "/api/advisories/detail"
	PathDrift          = "/api/config/drift"
	PathBackupLogin    = "/api/config/backup-login"
	PathFindings       = "/api/security/findings"
	PathPosture        = "/api/security/posture"
	PathEpisodes       = "/api/security/notifications/episodes"
)

// SourcePaths lists every route the overview reads.
func SourcePaths() []string {
	return []string{PathAdvisories, PathAdvisoryDetail, PathDrift, PathBackupLogin, PathFindings, PathPosture, PathEpisodes}
}

// Bounds (§9).
const (
	// AdvisoryDeviceLimit is the device page the advisory source is read with
	// (its own maximum). A larger estate is summarised from the first page and
	// declared partial; the headline counts come from the source's summary,
	// which always covers every device.
	AdvisoryDeviceLimit = 1000
	// DriftPageLimit / DriftMaxPages bound the drift walk.
	DriftPageLimit = 500
	DriftMaxPages  = 10
	// FindingsPageLimit / FindingsMaxPages bound the failing-findings walk.
	FindingsPageLimit = 500
	FindingsMaxPages  = 4
	// EpisodeLimit is how many recent notification episodes are read.
	EpisodeLimit = 200
	// MaxFixes / MaxTopAdvisories / MaxNotifications / MaxReasons bound the
	// lists the page renders.
	MaxFixes         = 10
	MaxTopAdvisories = 5
	MaxNotifications = 10
	MaxReasons       = 3
	// MaxFixText bounds one fix line.
	MaxFixText = 180
)

// Source availability states. Anything other than "ok" means the section's
// numbers are absent — never zero.
const (
	SourceOK          = "ok"
	SourceOff         = "off"         // the feature is not enabled on this server (404/501)
	SourceDenied      = "denied"      // the caller's role cannot read it (401/403)
	SourceUnlicensed  = "unlicensed"  // not in this licence (402)
	SourceUnavailable = "unavailable" // the source failed or timed out
)

// Availability says whether a section's source was read.
type Availability struct {
	State string `json:"state"`
}

// OK reports a readable source.
func (a Availability) OK() bool { return a.State == SourceOK }

// Attention item states.
const (
	ItemOK          = "ok"
	ItemUnavailable = "unavailable"
	ItemComing      = "coming"
)

// Attention item keys (the page owns the words and the links).
const (
	KeyCriticalAdvisories    = "critical_advisories"
	KeyCriticalNotifications = "critical_notifications"
	KeyCriticalControls      = "critical_controls"
	KeyDrifted               = "drifted_devices"
	KeyConfigRegressions     = "config_regressions"
	KeyCertExpiry            = "certificate_expiry"
	KeyTelemetryStopped      = "telemetry_stopped"
)

// AttentionItem is one open CRITICAL item: a count and a deep link, or the
// reason it has no count.
type AttentionItem struct {
	Key   string `json:"key"`
	State string `json:"state"`
	// Count / Devices are set only when State is "ok".
	Count   *int `json:"count,omitempty"`
	Devices *int `json:"devices,omitempty"`
	// Source is the unavailable source's state (off, denied, …).
	Source string `json:"source,omitempty"`
	// ComingWith names the feature that will produce a "coming" item.
	ComingWith string `json:"coming_with,omitempty"`
}

// AdvisoryRow is one advisory in the top list.
type AdvisoryRow struct {
	Source     string  `json:"source"`
	AdvisoryID string  `json:"advisory_id"`
	Title      string  `json:"title"`
	Severity   string  `json:"severity"`
	CVSS       float64 `json:"cvss"`
	KEV        bool    `json:"kev"`
	Critical   bool    `json:"critical"`
	Devices    int     `json:"devices"`
	Exposed    int     `json:"exposed"`
}

// Feed is the advisory sources' freshness (public-feed health only).
type Feed struct {
	State       string     `json:"state"`
	LastSuccess *time.Time `json:"last_success"`
	Sources     int        `json:"sources"`
	Unreachable []string   `json:"unreachable"`
}

// Exposure splits the affected (device, advisory) matches by exposure state.
type Exposure struct {
	Exposed       int `json:"exposed"`
	NotConfigured int `json:"not_configured"`
	NotChecked    int `json:"not_checked"`
}

// AdvisoryPanel is the advisory picture.
type AdvisoryPanel struct {
	Availability
	Critical        int           `json:"critical"`
	KEV             int           `json:"kev"`
	AffectedDevices int           `json:"affected_devices"`
	ExposedDevices  int           `json:"exposed_devices"`
	Devices         int           `json:"devices"`
	Exposure        Exposure      `json:"exposure"`
	Top             []AdvisoryRow `json:"top"`
	Feed            Feed          `json:"feed"`
	// Partial: the top list was built from the first AdvisoryDeviceLimit devices.
	Partial bool `json:"partial"`
}

// ReasonCount is one reason and how many devices it covers.
type ReasonCount struct {
	Reason  string `json:"reason"`
	Devices int    `json:"devices"`
}

// DriftSummary is the Sync picture: drifted from golden, and check coverage.
type DriftSummary struct {
	Availability
	Drifted        int           `json:"drifted"`
	OldestDrift    *time.Time    `json:"oldest_drift_since"`
	InSync         int           `json:"in_sync"`
	NoBaseline     int           `json:"no_baseline"`
	Unknown        int           `json:"unknown"`
	LastChecked    *time.Time    `json:"last_checked"`
	UnknownReasons []ReasonCount `json:"unknown_reasons"`
	Partial        bool          `json:"partial"`
}

// HardeningSummary is the failing hardening/compliance controls picture.
type HardeningSummary struct {
	Availability
	FailingControls  int        `json:"failing_controls"`
	DevicesAffected  int        `json:"devices_affected"`
	CriticalControls int        `json:"critical_controls"`
	CriticalDevices  int        `json:"critical_devices"`
	LastAssessed     *time.Time `json:"last_assessed"`
	// Assessed / Total come from the posture source; nil when it was not read.
	Assessed *int `json:"assessed,omitempty"`
	Total    *int `json:"total,omitempty"`
	Partial  bool `json:"partial"`
}

// ConfigPanel is the configuration picture.
type ConfigPanel struct {
	Drift     DriftSummary     `json:"drift"`
	Hardening HardeningSummary `json:"hardening"`
}

// Fix kinds and what the fix line is.
const (
	FixAdvisory  = "advisory"
	FixHardening = "hardening"
	FixDrift     = "drift"

	FixTextUpgrade    = "upgrade"    // the vendor's fixed release
	FixTextWorkaround = "workaround" // the vendor's workaround / mitigation
	FixTextVendor     = "vendor"     // no fix text: see the vendor advisory
	FixTextConfigure  = "configure"  // the rule's per-platform remediation
	FixTextReview     = "review"     // compare with golden, restore or re-baseline
)

// Fix is one row of the ranked fix list.
type Fix struct {
	Kind     string  `json:"kind"`
	Title    string  `json:"title"`
	Severity string  `json:"severity"`
	KEV      bool    `json:"kev"`
	Exposed  bool    `json:"exposed"`
	Devices  int     `json:"devices"`
	CVSS     float64 `json:"cvss,omitempty"`
	FixKind  string  `json:"fix_kind"`
	FixText  string  `json:"fix,omitempty"`
	// Source / ID identify an advisory fix (for the deep link).
	Source string `json:"source,omitempty"`
	ID     string `json:"id,omitempty"`
	// Rank is the tier the row was ranked in (0 = critical and exposed).
	Rank int `json:"rank"`
}

// FixList is the merged, ranked list plus the sources it could not include.
type FixList struct {
	Items []Fix `json:"items"`
	// Missing lists the fix sources that could not be read, so the list is
	// known to be incomplete (advisory, hardening, drift).
	Missing []string `json:"missing"`
}

// Delivery codes for a notification row (the page owns the words).
const (
	DeliveredSent     = "sent"
	DeliveredDigest   = "digest"
	DeliveredDigested = "digested"
	DeliveredShown    = "shown"
	DeliveredHeld     = "held"
	DeliveredPending  = "pending"
	DeliveredFlapping = "flapping"
	DeliveredDropped  = "dropped"
)

// MaskedActor is what a caller behind the username gate reads for a person.
const MaskedActor = "a user"

// NotificationRow is one recent security notification episode.
type NotificationRow struct {
	ID        string     `json:"id"`
	When      time.Time  `json:"when"`
	What      string     `json:"what"`
	Device    string     `json:"device,omitempty"`
	Severity  string     `json:"severity"`
	State     string     `json:"state"`
	Delivered string     `json:"delivered"`
	AckedBy   string     `json:"acked_by,omitempty"`
	AckedAt   *time.Time `json:"acked_at,omitempty"`
}

// NotificationsPanel is the recent notifications list.
type NotificationsPanel struct {
	Availability
	OpenCriticalUnacked int               `json:"open_critical_unacked"`
	Items               []NotificationRow `json:"items"`
}

// Coverage row keys.
const (
	CovNoBackupLogin       = "no_backup_login"
	CovBackupOff           = "config_backup_off"
	CovNoConfigBackup      = "no_config_backup"
	CovVersionUnknown      = "os_version_unknown"
	CovAdvisoryUnassessed  = "advisory_unassessed"
	CovNoHardeningRules    = "no_hardening_rules"
	CovPlatformUnresolved  = "platform_unresolved"
	CovDialectNotLicensed  = "dialect_not_licensed"
	CovSourcesUnreachable  = "advisory_sources_unreachable"
	CovBackupLoginUnknown  = "backup_login_unknown"
	CovConfigBackupUnknown = "config_backup_unknown"
	CovAdvisoryUnknown     = "advisory_coverage_unknown"
	CovHardeningUnknown    = "hardening_coverage_unknown"
)

// CoverageRow is one thing Correlix could not check, and why.
type CoverageRow struct {
	Key string `json:"key"`
	// Devices / Sources: the count the row is about (one of them, or neither
	// for an unknown row).
	Devices *int `json:"devices,omitempty"`
	Sources *int `json:"sources,omitempty"`
	// Detail is the source's own reason text or names (DATA, render escaped).
	Detail string `json:"detail,omitempty"`
	// Source is set on an *_unknown row: the state of the source that could
	// not be read.
	Source string `json:"source,omitempty"`
}

// Overview is the whole payload.
type Overview struct {
	GeneratedAt   time.Time          `json:"generated_at"`
	Attention     []AttentionItem    `json:"attention"`
	Advisories    AdvisoryPanel      `json:"advisories"`
	Configuration ConfigPanel        `json:"configuration"`
	Fixes         FixList            `json:"fixes"`
	Notifications NotificationsPanel `json:"notifications"`
	Coverage      []CoverageRow      `json:"coverage"`
}
