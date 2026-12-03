// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"errors"
	"strings"
	"time"
)

// Capture statuses stored on a version row. A FAILED capture is stored too —
// "we tried and could not reach the device" is information an operator needs,
// and silently keeping only successes would render an unreachable device as
// merely stale (§10 no silent failures).
const (
	StatusOK     = "ok"
	StatusFailed = "failed"
)

// Drift words. TWO vocabularies share these constants, and keeping them apart
// is the point of the 2026-12-02 sync redesign:
//
// The VERSION TIMELINE (a version row's drift column — what this capture was):
//
//	in_sync — the capture matched the previous version and (if one is set) the
//	          golden baseline.
//	changed — the capture differs from the previous version.
//	drifted — the capture differs from the GOLDEN baseline (outranks changed).
//	unknown — a failed capture.
//
// The SYNC VERDICT (the device's state, internal/configdrift — is the running
// configuration the golden one?) is in_sync | drifted | no_baseline | unknown.
// It never says `changed`: a device restored to its golden IS in sync, however
// different it is from the backup before.
const (
	DriftInSync     = "in_sync"
	DriftChanged    = "changed"
	DriftDrifted    = "drifted"
	DriftUnknown    = "unknown"
	DriftNoBaseline = "no_baseline"
)

// Device is the minimal device projection this module captures from. It is this
// package's OWN type (the seclane/hardening precedent) so the module never
// depends on the core inventory model — deleting it touches nothing else.
type Device struct {
	ID       string
	Name     string
	Address  string
	Vendor   string
	OS       string
	Model    string
	TenantID string // the owning tenant, from the inventory row (§3a)
	Port     int    // 0 = the integrator's default
}

// Platform renders the free-form platform token the vendor normalizer reads.
func (d Device) Platform() string {
	return strings.TrimSpace(strings.Join(strings.Fields(d.Vendor+" "+d.OS+" "+d.Model), " "))
}

// Version is ONE stored configuration version — METADATA ONLY. The config text
// itself lives sealed under BlobRef and is never carried on this struct, so a
// version row can be logged, listed and joined without any risk of spilling a
// device's secrets (§8).
//
// It is a STORE ROW, not a response body: the JSON tags below are the file
// backend's on-disk format, and NO handler ever marshals this type. Every
// response is projected explicitly in http.go (versionItem and friends), which
// is what keeps TenantID and BlobRef — the owner stamp and a filesystem path —
// off the wire while still round-tripping through the state file.
type Version struct {
	// TenantID is the owning tenant, stamped from the DEVICE row (never a
	// request body, §3a rule 2).
	TenantID   string    `json:"tenant_id"`
	DeviceID   string    `json:"device_id"`
	SHA        string    `json:"sha"` // sha256 of the NORMALIZED config, hex
	CapturedAt time.Time `json:"captured_at"`
	SizeBytes  int64     `json:"size_bytes"` // normalized plaintext size
	// BlobRef is the sealed blob's key inside the blob store.
	BlobRef string `json:"blob_ref,omitempty"`
	Vendor  string `json:"vendor,omitempty"`
	Status  string `json:"status"`          // ok | failed
	Error   string `json:"error,omitempty"` // scrubbed capture error (failed only)
	Golden  bool   `json:"golden,omitempty"`
	// GoldenAuto is true when the golden mark was set AUTOMATICALLY — the
	// device's first successful capture after it had no golden became its
	// baseline (owner decision 2026-12-01, SetAutoGolden). It is meaningful only
	// while Golden is true. A manual SetGolden always clears it, so an operator's
	// choice is never reported as an automatic one.
	GoldenAuto bool `json:"golden_auto,omitempty"`
	// Drift/Added/Removed are the drift verdict this capture produced, filled in
	// by internal/configdrift through RecordDrift. They ride the version row so
	// the versions list can render the timeline without a second store.
	Drift   string `json:"drift,omitempty"`
	Added   int    `json:"added,omitempty"`
	Removed int    `json:"removed,omitempty"`
	// Trigger is what started the capture that wrote this row: TriggerScheduled,
	// TriggerManual, or ManualTrigger(subject) — "manual:<principal id>". It is
	// the provenance the change ledger's actor is derived from, stored on the row
	// so it outlives the audit log's retention (Iris N-D2). "" on rows written
	// before migration 0052, whose trigger was never recorded here.
	Trigger string `json:"trigger,omitempty"`
}

// Capture triggers. A trigger is a small closed prefix plus, for a manual
// capture, the Correlix principal that asked for it.
const (
	TriggerScheduled = "scheduled"
	TriggerManual    = "manual"
)

// maxTriggerBytes bounds a stored trigger (prefix + principal id).
const maxTriggerBytes = 160

// ManualTrigger is the trigger for a capture an operator asked for. The subject
// is the authenticated principal id (never a request body field); an empty one
// degrades to the bare TriggerManual rather than inventing an actor.
func ManualTrigger(subject string) string {
	subject = strings.Map(func(r rune) rune {
		if r < 0x21 || r == 0x7f {
			return -1 // no whitespace or control characters in a stored label
		}
		return r
	}, subject)
	if subject == "" {
		return TriggerManual
	}
	t := TriggerManual + ":" + subject
	if len(t) > maxTriggerBytes {
		// Never cut a principal id in half: a truncated id names someone else.
		return TriggerManual
	}
	return t
}

// SplitTrigger returns a trigger's kind (scheduled | manual | the raw value for
// anything else) and the principal id a manual trigger carries ("" otherwise).
func SplitTrigger(trigger string) (kind, subject string) {
	if trigger == TriggerManual {
		return TriggerManual, ""
	}
	if s, ok := strings.CutPrefix(trigger, TriggerManual+":"); ok {
		return TriggerManual, s
	}
	return trigger, ""
}

// Errors the HTTP layer maps onto status codes. They are values, not strings
// compared at the boundary, so a rename cannot silently change a status code.
var (
	// ErrNotFound is the 404 condition — including EVERY cross-tenant id, which
	// must never be distinguishable from a non-existent one (§3a rule 1).
	ErrNotFound = errors.New("not found")
	// ErrInFlight is the 429 condition: a capture for this device is already
	// queued or running.
	ErrInFlight = errors.New("a configuration backup is already running for this device")
	// ErrCheckInFlight is the 429 a backup or a sync check gets while a SYNC
	// CHECK of the device holds its claim.
	ErrCheckInFlight = errors.New("a configuration check is running for this device; try again in a moment")
	// ErrNoVendor is the honest refusal for a device whose platform this module
	// has no capture command for. Guessing a command at a device CLI is exactly
	// the "invent an API" failure mode CLAUDE.md §7 forbids.
	ErrNoVendor = errors.New("no configuration-capture command is bound for this device's platform")
	// ErrNoAddress is a device with nothing to dial.
	ErrNoAddress = errors.New("device has no address")
	// ErrTooLarge is the MaxCaptureBytes refusal.
	ErrTooLarge = errors.New("configuration exceeded the capture size cap")
	// ErrDisabled is returned by a nil/dormant manager.
	ErrDisabled = errors.New("config backup is not enabled")
)

// NormTenant is the canonical tenant-id spelling used by the store keys, the
// RLS GUC and the metric segments. One spelling, one place.
func NormTenant(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

// Seg renders a tenant id as a bounded, label-safe metric/path segment. Same
// intent as seclane.TenantSeg, kept local so this package stays a leaf.
func Seg(tenant string) string {
	t := NormTenant(tenant)
	if t == "" {
		return "global"
	}
	var b strings.Builder
	for _, r := range t {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
		if b.Len() >= 64 {
			break
		}
	}
	out := b.String()
	if out == "" {
		return "global"
	}
	return out
}

// visible reports whether a caller scoped to `tenant` (or cross-tenant) may see
// rows owned by `owner`. The ONE place the file backend answers that question.
func visible(tenant string, cross bool, owner string) bool {
	return cross || owner == NormTenant(tenant)
}
