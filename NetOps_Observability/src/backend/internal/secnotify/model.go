// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"

	"netops/backend/internal/owner"
)

// Bounds on what one observation may carry (§9: producer text is still
// untrusted, and it is stored and sent).
const (
	maxTypeLen     = 64
	maxSubjectLen  = 256
	maxTextLen     = 512
	maxDetails     = 32
	maxDetailLen   = 256
	maxGroupKeyLen = 128
)

// Observation is what a producer reports. Tenant MUST be the server-stamped
// owner of the thing observed (the producer's own loop tenant, the inventory
// row's tenant) — never a value from device text or a request body.
//
// There is deliberately NO username field. A producer that knows a device
// account did it sets ByDeviceUser; the message then says "by a device user —
// open Correlix", and the account stays in the product behind its role gate.
type Observation struct {
	Tenant string
	Type   string
	// Subject identifies the observation within its type for this tenant: the
	// device and the control ("edge-1|telnet"), the advisory and device. One
	// open episode per (tenant, type, subject).
	Subject string

	DeviceID   string
	DeviceName string
	Site       string
	// Control is the fleet key inside the type: the same control on N devices
	// is one fleet message. Defaults to the type.
	Control string

	// Summary is one plain sentence about this observation; Details are the
	// lines a message lists. Both are redacted before they are stored or sent.
	Summary string
	Details []string

	// ChangeID groups every regression one configuration change introduced
	// into one message; AdvisoryID groups every device one advisory affects.
	ChangeID   string
	AdvisoryID string

	// Escalated selects the type's escalated class; Severity is a producer's
	// own severity for BySeverity types (a hardening rule's).
	Escalated bool
	Severity  string

	ByDeviceUser bool
	At           time.Time
}

// Episode states.
const (
	StateOpen     = "open"
	StateResolved = "resolved"
)

// Notified records what the notifier did with an episode.
const (
	NotePending  = "pending"  // immediate, inside the gather window
	NoteSent     = "sent"     // delivered (alone, or as part of a group message)
	NoteHeld     = "held"     // a change inside a maintenance window
	NoteDigest   = "digest"   // waiting for the daily digest
	NoteDigested = "digested" // carried by a digest
	NoteShown    = "shown"    // in the product only
	NoteFlapping = "flapping" // folded into the one flapping message
	NoteDropped  = "dropped"  // resolved before anything was sent (fixed inside the window, or inside the gather)
)

// Why an episode went to the digest instead of out immediately.
const (
	DigestReasonClass      = "class"
	DigestReasonQuietHours = "quiet_hours"
	DigestReasonCap        = "hourly_cap"
	DigestReasonPersistent = "persistent"
	DigestReasonFleet      = "fleet"
)

// Episode is one (tenant, observation) from open to resolve, and what was done
// about it. It is reopened in place, so state is bounded by distinct
// observations, not by history.
type Episode struct {
	TenantID string `json:"tenant_id"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Subject  string `json:"subject"`

	DeviceID   string `json:"device_id,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	Site       string `json:"site,omitempty"`
	Control    string `json:"control,omitempty"`
	GroupKey   string `json:"group_key,omitempty"` // change:<id> | advisory:<id>

	Severity string   `json:"severity"`
	Delivery string   `json:"delivery"`
	Summary  string   `json:"summary,omitempty"`
	Details  []string `json:"details,omitempty"`
	ByUser   bool     `json:"by_device_user,omitempty"`

	State      string    `json:"state"`
	OpenedAt   time.Time `json:"opened_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ResolvedAt time.Time `json:"resolved_at,omitempty"`
	Opens      int       `json:"opens"`
	// Flips are the open instants inside the flap window (bounded).
	Flips    []time.Time `json:"flips,omitempty"`
	Flapping bool        `json:"flapping,omitempty"`

	Notified      string    `json:"notified"`
	NotifiedAt    time.Time `json:"notified_at,omitempty"`
	PendingSince  time.Time `json:"pending_since,omitempty"`
	PendingDigest bool      `json:"pending_digest,omitempty"`
	DigestReason  string    `json:"digest_reason,omitempty"`
	DigestedAt    time.Time `json:"digested_at,omitempty"`
	DigestWindows int       `json:"digest_windows,omitempty"`
	LeftBehind    bool      `json:"left_behind,omitempty"`
	// MessageID is the delivered message this episode rode: its own, or a
	// group's (change, advisory, fleet). Resolve closes it when the last
	// member resolves.
	MessageID       string `json:"message_id,omitempty"`
	MessageSeverity string `json:"message_severity,omitempty"`

	AckedBy string    `json:"acked_by,omitempty"`
	AckedAt time.Time `json:"acked_at,omitempty"`
	// AckNote is the acknowledger's note ("patched in tonight's window"). It is
	// shown in Correlix only and never sent.
	AckNote string `json:"ack_note,omitempty"`
}

// TenantState is the per-tenant digest bookkeeping.
type TenantState struct {
	LastDigestAt time.Time `json:"last_digest_at"`
}

// Filter narrows a List. Zero fields do not filter.
type Filter struct {
	State         string
	Notified      []string
	PendingDigest bool
	Limit         int
}

// ErrNotFound is the typed miss.
var ErrNotFound = errors.New("secnotify: no such episode")

// Store persists episode state. §3a: every call names ONE tenant (cross only on
// reads, for the platform operator); a store never returns or touches another
// tenant's rows.
type Store interface {
	Get(ctx context.Context, tenant string, cross bool, id string) (Episode, bool, error)
	Put(ctx context.Context, tenant string, ep Episode) error
	List(ctx context.Context, tenant string, cross bool, f Filter) ([]Episode, error)
	// PruneResolved deletes resolved episodes last seen before cutoff.
	PruneResolved(ctx context.Context, tenant string, before time.Time) (int, error)
	TenantState(ctx context.Context, tenant string) (TenantState, error)
	PutTenantState(ctx context.Context, tenant string, st TenantState) error
}

// customerTenant is the default-closed tenant check: a concrete customer id —
// never the platform realm in either spelling, never a wildcard or an internal
// scope token.
func customerTenant(t string) (string, bool) {
	t = strings.ToLower(strings.TrimSpace(t))
	if t == "" || owner.IsPlatform(t) || strings.HasPrefix(t, "__") || strings.ContainsAny(t, "*\x00") || len(t) > 128 {
		return "", false
	}
	return t, true
}

// EpisodeID is the stable id of a (tenant, type, subject). The tenant is part
// of the hash, so two tenants never share an id.
func EpisodeID(tenant, typ, subject string) string {
	h := sha256.Sum256([]byte(tenant + "\x1f" + typ + "\x1f" + subject))
	return "sn-" + hex.EncodeToString(h[:16])
}

// validEpisodeID reports the id shape (also the PG CHECK).
func validEpisodeID(id string) bool {
	if len(id) != 35 || !strings.HasPrefix(id, "sn-") {
		return false
	}
	for _, r := range id[3:] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// clean strips control characters and bounds a producer string.
func clean(s string, limit int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}
