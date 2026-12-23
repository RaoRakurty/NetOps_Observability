// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package prioritystore keeps the incident priority of each case and
// alert-born incident: what Correlix decided (internal/casepriority), what a
// person set instead, and the history of both (RCA v3 R4/R10, tracker 551,
// migration 0090).
//
// Two rules are structural, not checks:
//
//   - The evaluator writes only the automatic columns (Record). Nothing it does
//     can change, clear or overwrite a person's choice; only Set and Clear do.
//   - Every call names one tenant. A scoped call never reads or writes another
//     tenant's row; cross (the platform operator) is honoured on reads only.
//
// The store never decides a priority. casepriority does; this package keeps
// the answer so every surface shows the same one.
package prioritystore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"netops/backend/internal/casepriority"
	"netops/backend/internal/owner"
	"netops/backend/internal/prioritypolicy"
)

// Subject kinds: an RCA case (a correlation object) or an incident born from an
// alert rule (DeviceUnreachable, SiteCollectionLost).
const (
	KindCase     = "case"
	KindIncident = "incident"
)

// Change sources.
const (
	SourceAuto   = "auto"   // the evaluator's level changed
	SourcePerson = "person" // a person set or cleared a level
)

// Limits. The API refuses longer text; the store refuses it too so a caller
// that skips the API cannot store more.
const (
	MaxIDLen         = 128
	MaxAutoReason    = 600
	MaxPolicyReason  = 400
	MaxPersonReason  = 200
	MaxWhere         = 200
	MaxInputs        = 16 << 10
	MaxHistory       = 200 // newest changes returned per subject
	maxListSubjects  = 500
	kvMaxChangesSubj = 200 // the kv store keeps this many per subject
)

// Errors.
var (
	ErrNotFound = errors.New("prioritystore: no priority for this subject")
	ErrStale    = errors.New("prioritystore: the priority changed since it was read")
	ErrInvalid  = errors.New("prioritystore: invalid input")
)

// Subject names what the priority belongs to.
type Subject struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

func (s Subject) key() string { return s.Kind + "/" + s.ID }

// Validate checks the kind and the id's shape. Ids are engine UUIDs or incident
// ids; anything else (a path, a quote, a control byte) is refused.
func (s Subject) Validate() error {
	if s.Kind != KindCase && s.Kind != KindIncident {
		return fmt.Errorf("%w: subject kind %q", ErrInvalid, s.Kind)
	}
	if s.ID == "" || len(s.ID) > MaxIDLen {
		return fmt.Errorf("%w: subject id length", ErrInvalid)
	}
	for _, r := range s.ID {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == ':') {
			return fmt.Errorf("%w: subject id character %q", ErrInvalid, r)
		}
	}
	return nil
}

// Auto is one evaluation: the core's Result plus when and under which rules.
type Auto struct {
	Level      casepriority.Level  `json:"level"`
	Reason     string              `json:"reason"`
	Result     casepriority.Result `json:"result"`
	RulesRev   string              `json:"rules_rev"`
	ComputedAt time.Time           `json:"computed_at"`
	// Business is the business priority the policy derived from Level and the
	// measured impact (P3-2). Shadow: Effective does not read it yet. Its Rev is
	// "" on a row written before the policy existed.
	Business prioritypolicy.Decision `json:"business"`
}

// FromResult builds the evaluator's write from the core's answer.
func FromResult(r casepriority.Result, business prioritypolicy.Decision, rulesRev string, at time.Time) Auto {
	return Auto{Level: r.Level, Reason: r.Reason, Result: r, RulesRev: rulesRev, ComputedAt: at.UTC(), Business: business}
}

func (a Auto) validate() error {
	if a.Level < casepriority.NotAssessed || a.Level > casepriority.P4 {
		return fmt.Errorf("%w: level %d", ErrInvalid, a.Level)
	}
	if a.Result.Level != a.Level {
		return fmt.Errorf("%w: level %d does not match the result's %d", ErrInvalid, a.Level, a.Result.Level)
	}
	if err := text(a.Reason, MaxAutoReason, "reason"); err != nil {
		return err
	}
	if err := text(a.Result.Where, MaxWhere, "where"); err != nil {
		return err
	}
	if err := text(a.RulesRev, 64, "rules revision"); err != nil {
		return err
	}
	if a.ComputedAt.IsZero() {
		return fmt.Errorf("%w: computed_at is required", ErrInvalid)
	}
	if err := validBusiness(a.Business); err != nil {
		return err
	}
	b, err := json.Marshal(a.Result)
	if err != nil {
		return fmt.Errorf("%w: result: %w", ErrInvalid, err)
	}
	if len(b) > MaxInputs {
		return fmt.Errorf("%w: result is %d bytes", ErrInvalid, len(b))
	}
	return nil
}

// validBusiness accepts a decision of the policy, or none at all.
func validBusiness(d prioritypolicy.Decision) error {
	if d == (prioritypolicy.Decision{}) {
		return nil
	}
	if d.Level < casepriority.NotAssessed || d.Level > casepriority.P4 {
		return fmt.Errorf("%w: business level %d", ErrInvalid, d.Level)
	}
	if d.Rev == "" || !slices.Contains(prioritypolicy.Bases(), d.Basis) {
		return fmt.Errorf("%w: a business level needs its policy revision and a known impact basis", ErrInvalid)
	}
	if err := text(d.Rev, 64, "policy revision"); err != nil {
		return err
	}
	return text(d.Reason, MaxPolicyReason, "policy reason")
}

// Choice is a person's level for one subject.
type Choice struct {
	Level  casepriority.Level `json:"level"`
	By     string             `json:"by"`
	Reason string             `json:"reason"`
	At     time.Time          `json:"at"`
}

func (c Choice) validate() error {
	if c.Level < casepriority.P1 || c.Level > casepriority.P4 {
		return fmt.Errorf("%w: a person sets P1 to P4, not %d", ErrInvalid, c.Level)
	}
	if strings.TrimSpace(c.By) == "" {
		return fmt.Errorf("%w: who set it is required", ErrInvalid)
	}
	if err := text(c.By, 256, "by"); err != nil {
		return err
	}
	if err := text(c.Reason, MaxPersonReason, "reason"); err != nil {
		return err
	}
	if c.At.IsZero() {
		return fmt.Errorf("%w: at is required", ErrInvalid)
	}
	return nil
}

func text(s string, max int, what string) error {
	if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return fmt.Errorf("%w: %s is not text", ErrInvalid, what)
	}
	if len(s) > max {
		return fmt.Errorf("%w: %s is longer than %d bytes", ErrInvalid, what, max)
	}
	return nil
}

// Row is a subject's stored priority.
type Row struct {
	TenantID string  `json:"tenant_id"`
	Subject  Subject `json:"subject"`
	// Auto is the evaluator's latest answer; zero until it has run.
	Auto Auto `json:"auto"`
	// Set is the person's choice; nil when the level is automatic.
	Set *Choice `json:"set,omitempty"`
	// AutoWhenSet is the automatic level when the person chose, so the case can
	// say "You set P3. Correlix now says P1" when the facts got worse.
	AutoWhenSet casepriority.Level `json:"auto_when_set,omitempty"`
	// Revision counts changes of the effective or automatic level and of the
	// person's choice. A write naming an older revision is refused (ErrStale).
	Revision int64     `json:"revision"`
	Updated  time.Time `json:"updated_at"`
}

// Effective is the level every surface shows: the person's, else Correlix's.
func (r Row) Effective() casepriority.Level {
	if r.Set != nil {
		return r.Set.Level
	}
	return r.Auto.Level
}

// Change is one entry in a subject's history, newest first when listed.
type Change struct {
	TenantID string             `json:"tenant_id"`
	Subject  Subject            `json:"subject"`
	Source   string             `json:"source"`
	From     casepriority.Level `json:"from"`
	To       casepriority.Level `json:"to"`
	// Auto is the automatic level at the time (the learning cell's "Correlix
	// said"); Class, Role and Width are the cell itself.
	Auto   casepriority.Level `json:"auto"`
	Class  string             `json:"class,omitempty"`
	Role   string             `json:"role,omitempty"`
	Width  string             `json:"width,omitempty"`
	Actor  string             `json:"actor,omitempty"`
	Reason string             `json:"reason,omitempty"`
	At     time.Time          `json:"at"`
}

// Store keeps priorities. §3a: every call names one tenant; writes are always
// scoped; cross is honoured on reads only.
type Store interface {
	// Record writes the evaluator's answer to the automatic columns only. It
	// returns the row and whether the automatic level changed; an unchanged
	// level refreshes the reason and time without a new revision.
	Record(ctx context.Context, tenant string, s Subject, a Auto) (Row, bool, error)
	// Get returns a subject's row.
	Get(ctx context.Context, tenant string, cross bool, s Subject) (Row, bool, error)
	// List returns the rows of the named subjects that exist (at most 500).
	List(ctx context.Context, tenant string, cross bool, subjects []Subject) ([]Row, error)
	// Set records a person's level. revision must be the row's current one (0
	// when the subject has no row yet); otherwise ErrStale.
	Set(ctx context.Context, tenant string, s Subject, c Choice, revision int64) (Row, error)
	// Clear returns the subject to the automatic level. ErrNotFound when there
	// is no row, ErrStale on an old revision; clearing an automatic row is a
	// no-op that returns it.
	Clear(ctx context.Context, tenant string, s Subject, by string, at time.Time, revision int64) (Row, error)
	// History returns the subject's changes, newest first, at most MaxHistory.
	History(ctx context.Context, tenant string, cross bool, s Subject) ([]Change, error)
}

// Tenant canonicalises a row owner: lower-case, "" is the platform realm. A
// cross marker, a NUL or an over-long id is refused.
func Tenant(t string) (string, error) {
	c := owner.Of(t)
	if c == "*" || strings.HasPrefix(c, "__") || strings.ContainsAny(c, "*\x00") || len(c) > 128 {
		return "", fmt.Errorf("%w: tenant", ErrInvalid)
	}
	return c, nil
}

func validSubjects(subjects []Subject) error {
	if len(subjects) > maxListSubjects {
		return fmt.Errorf("%w: at most %d subjects", ErrInvalid, maxListSubjects)
	}
	for _, s := range subjects {
		if err := s.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// autoChange is the history row for an automatic level change.
func autoChange(tenant string, s Subject, from Auto, to Auto) Change {
	return Change{TenantID: tenant, Subject: s, Source: SourceAuto, From: from.Level, To: to.Level, Auto: to.Level,
		Class: string(to.Result.Class), Role: to.Result.Role, Width: string(to.Result.Width), At: to.ComputedAt}
}

// personChange is the history row for a person's set or clear.
func personChange(tenant string, s Subject, before Row, to casepriority.Level, actor, reason string, at time.Time) Change {
	return Change{TenantID: tenant, Subject: s, Source: SourcePerson, From: before.Effective(), To: to, Auto: before.Auto.Level,
		Class: string(before.Auto.Result.Class), Role: before.Auto.Result.Role, Width: string(before.Auto.Result.Width),
		Actor: actor, Reason: reason, At: at.UTC()}
}
