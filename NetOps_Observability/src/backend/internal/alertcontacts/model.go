// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package alertcontacts is a tenant's own NOTIFICATION CONTACTS: the email
// addresses and phone numbers (E.164) its administrators want security and
// alert notifications sent to (A5, owner policy 2026-12-03: critical alerts go
// out "in all the possible ways the customer configures — SMS, email, Slack,
// Teams and other integrations").
//
// A contact is a RECIPIENT, never a provider: the SMTP relay, the Twilio
// account and the SNS credential stay platform-global and sealed under
// Platform → Notifications. A tenant chooses who is told; the platform owner's
// provider carries it (notify/tenant_contacts.go).
//
// Tenancy (§3a): tenant data. Every store call names ONE tenant (cross only on
// reads, for the platform operator); the owner is stamped from the caller's
// token, never the body; another tenant's id answers 404. PG: migration 0087,
// tenant_iso FORCE RLS. The non-PG backends keep the rows in the platform kv
// keyed by tenant.
//
// Contacts are personal data: they are shown to the tenant's own
// administrators, sent to by the notifier, and NEVER logged or put in a metric
// label.
package alertcontacts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode"

	"netops/backend/internal/owner"
)

// Contact kinds.
const (
	KindEmail = "email"
	KindSMS   = "sms"
)

// Per-tenant caps (§9): a contact list is a team's on-call roster, not a
// mailing list. The PG table and the kv store enforce them on create.
const (
	MaxEmail = 25
	MaxSMS   = 10
)

const (
	maxLabel   = 64
	maxEmail   = 254
	idPrefix   = "ac-"
	idHexBytes = 12
)

// Limit is the cap for a kind.
func Limit(kind string) int {
	if kind == KindSMS {
		return MaxSMS
	}
	return MaxEmail
}

// Contact is one recipient.
type Contact struct {
	TenantID   string     `json:"tenant_id"`
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Address    string     `json:"address"`
	Label      string     `json:"label,omitempty"`
	Enabled    bool       `json:"enabled"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	LastTestAt *time.Time `json:"last_test_at,omitempty"`
	// LastTest is "sent" or "failed" — never the provider's error text, which
	// can echo the address or account detail.
	LastTest string `json:"last_test,omitempty"`
}

// Input is what a caller may set. There is deliberately no tenant field: the
// owner is the caller's token tenant.
type Input struct {
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Label   string `json:"label"`
	Enabled *bool  `json:"enabled"`
}

// Typed outcomes.
var (
	ErrNotFound  = errors.New("no such contact")
	ErrLimit     = errors.New("this workspace already has the maximum number of contacts of this kind")
	ErrDuplicate = errors.New("this address is already a contact")
	ErrTenant    = errors.New("choose a workspace before adding contacts")
)

// ValidationError is a refused input, safe to show the caller.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(msg string) error { return &ValidationError{Msg: msg} }

// Unavailable is a refusal the caller can act on (no provider for this kind):
// the API answers 409 with msg.
func Unavailable(msg string) error { return &ValidationError{Msg: msg} }

// e164 is + then 7–15 digits, no leading zero.
var e164 = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// NormalizeAddress validates and canonicalises one address of a kind. Email:
// a bare addr-spec (no display name, no comments, no line breaks), lowercased,
// at most 254 bytes, with a dotted domain. SMS: E.164 after removing spaces,
// dashes, dots and parentheses.
func NormalizeAddress(kind, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.ContainsFunc(raw, unicode.IsControl) {
		return "", invalid("the address contains a control character")
	}
	switch kind {
	case KindEmail:
		if raw == "" || len(raw) > maxEmail {
			return "", invalid("an email address is 3 to 254 characters")
		}
		a, err := mail.ParseAddress(raw)
		if err != nil || a.Name != "" || a.Address != raw || strings.ContainsAny(raw, " <>,;\"") {
			return "", invalid("enter one plain email address, such as noc@example.com")
		}
		at := strings.LastIndexByte(raw, '@')
		if at < 1 || !strings.Contains(raw[at+1:], ".") || strings.HasSuffix(raw, ".") {
			return "", invalid("the email address needs a full domain, such as example.com")
		}
		return strings.ToLower(raw), nil
	case KindSMS:
		n := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '-', '.', '(', ')':
				return -1
			}
			return r
		}, raw)
		if !e164.MatchString(n) {
			return "", invalid("enter the phone number in international form, such as +14155550123")
		}
		return n, nil
	}
	return "", invalid(`kind must be "email" or "sms"`)
}

// cleanLabel strips control characters and bounds the label.
func cleanLabel(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if r := []rune(s); len(r) > maxLabel {
		s = string(r[:maxLabel])
	}
	return s
}

// FromInput validates a create. The kind is fixed at create.
func FromInput(in Input) (Contact, error) {
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	addr, err := NormalizeAddress(kind, in.Address)
	if err != nil {
		return Contact{}, err
	}
	c := Contact{Kind: kind, Address: addr, Label: cleanLabel(in.Label), Enabled: true}
	if in.Enabled != nil {
		c.Enabled = *in.Enabled
	}
	return c, nil
}

// ApplyInput applies an update to an existing contact. The kind cannot change
// (delete and add instead); an empty address keeps the current one.
func ApplyInput(cur Contact, in Input) (Contact, error) {
	if k := strings.ToLower(strings.TrimSpace(in.Kind)); k != "" && k != cur.Kind {
		return Contact{}, invalid("a contact's kind cannot be changed; remove it and add a new one")
	}
	if strings.TrimSpace(in.Address) != "" {
		addr, err := NormalizeAddress(cur.Kind, in.Address)
		if err != nil {
			return Contact{}, err
		}
		cur.Address = addr
	}
	cur.Label = cleanLabel(in.Label)
	if in.Enabled != nil {
		cur.Enabled = *in.Enabled
	}
	return cur, nil
}

// NewID mints a contact id.
func NewID() (string, error) {
	b := make([]byte, idHexBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return idPrefix + hex.EncodeToString(b), nil
}

// ValidID reports the id shape (also the PG CHECK).
func ValidID(id string) bool {
	if len(id) != len(idPrefix)+2*idHexBytes || !strings.HasPrefix(id, idPrefix) {
		return false
	}
	for _, r := range id[len(idPrefix):] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// CustomerTenant is the default-closed tenant check for a WRITE: a concrete
// customer id — never the platform realm, a wildcard or an internal token.
func CustomerTenant(t string) (string, bool) {
	t = strings.ToLower(strings.TrimSpace(t))
	if t == "" || owner.IsPlatform(t) || strings.HasPrefix(t, "__") || strings.ContainsAny(t, "*\x00") || len(t) > 128 {
		return "", false
	}
	return t, true
}

// Store persists contacts. §3a: every call names ONE tenant; cross is honoured
// on reads only (the platform operator); a store never returns or touches
// another tenant's rows.
type Store interface {
	List(ctx context.Context, tenant string, cross bool) ([]Contact, error)
	Get(ctx context.Context, tenant string, cross bool, id string) (Contact, bool, error)
	// Create inserts c under tenant, refusing ErrLimit past the kind's cap and
	// ErrDuplicate for an address the tenant already has.
	Create(ctx context.Context, tenant string, c Contact) error
	// Update rewrites an existing contact of tenant (false = not found).
	Update(ctx context.Context, tenant string, c Contact) (bool, error)
	Delete(ctx context.Context, tenant, id string) (bool, error)
	RecordTest(ctx context.Context, tenant, id string, at time.Time, ok bool) error
}

// Recipients returns a tenant's ENABLED addresses by kind, for delivery.
func Recipients(ctx context.Context, s Store, tenant string) (emails, phones []string, err error) {
	t, ok := CustomerTenant(tenant)
	if !ok || s == nil {
		return nil, nil, nil
	}
	cs, err := s.List(ctx, t, false)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range cs {
		if !c.Enabled || c.TenantID != t {
			continue
		}
		switch c.Kind {
		case KindEmail:
			emails = append(emails, c.Address)
		case KindSMS:
			phones = append(phones, c.Address)
		}
	}
	return emails, phones, nil
}
