// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secapi

// store.go — the MUTABLE control-plane state behind the Security surface: which
// catalog rules a tenant runs, and the filter sets it saved. Two backends behind
// ONE interface (the rcafeedback/maintenance convention): FileStore for the
// default non-Postgres build and tests, pgStore for the Postgres build
// (migration 0037, tenant_iso FORCE-RLS through the injected WithTenant seam).
//
// Isolation is enforced IN the store (CLAUDE.md §3a rule 4): Postgres by the RLS
// policy, the file backend by a tenant-keyed map. There is deliberately no
// unscoped "list all" on either — not even an internal one — so a future caller
// cannot reach for the wrong method.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/platformdb"
)

// MaxRuleWrites bounds one rule-state write (§9 bounded, §3 zero trust).
//
// The saved-views register (security_saved_views, migration 0037) was removed
// with the Saved Views page on 2026-12-02: it held no rows on any install we
// know of and nothing else read it. The table is left in place (no destructive
// migration); nothing reads or writes it.
const MaxRuleWrites = 500

// RuleState is one stored enable/disable override.
type RuleState struct {
	RuleID    string    `json:"rule_id"`
	Enabled   bool      `json:"enabled"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// Store is the control-plane register. `cross` is the platform-owner
// cross-tenant flag from principalTenant(claims); a non-cross caller can never
// observe or mutate another tenant's rows through any method here.
type Store interface {
	// RuleStates returns the caller-visible overrides as rule id → enabled.
	// It takes the whole Principal, not tenant+cross, because "visible" is two
	// rules now: the tenant boundary AND the operator-visibility restriction.
	RuleStates(ctx context.Context, p Principal) (map[string]bool, error)
	// SetRuleStates upserts overrides. owner is the tenant the rows are stamped
	// with — derived from the authenticated principal by the handler, NEVER
	// from the request body.
	SetRuleStates(ctx context.Context, tenant string, cross bool, owner string, states []RuleState) error
}

// NormTenant is the single tenant-key normalization this package uses, matching
// the API boundary's (lowercase, trimmed).
func NormTenant(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

// visible reports whether a caller scoped to `tenant` (or cross-tenant) may see
// rows owned by `owner`. The ONE place the file backend answers the TENANT
// question; it is what the write paths ask.
func visible(tenant string, cross bool, owner string) bool {
	return cross || owner == NormTenant(tenant)
}

// visibleTo is the READ rule, and it is two rules in this order:
//
//  1. the OPERATOR-VISIBILITY restriction (compliance). A restricted tenant's
//     rows are invisible even to a cross-tenant principal. A DENIED principal
//     needs nothing here: it arrives scoped to RestrictedScope, which owns no
//     row, so the tenant test below already answers nothing.
//  2. the tenant boundary, default-closed.
func visibleTo(p Principal, owner string) bool {
	if p.Excluded(owner) {
		return false
	}
	return visible(p.Tenant, p.Cross, owner)
}

// ---- file backend (default build; tenant-filtered IN the store) -------------

// The on-disk shape. fileRule carries the tenant explicitly. A file written
// before 2026-12-02 may also hold a `views` array (the removed saved-views
// register); it is ignored on read and dropped by the next write.
type fileRule struct {
	TenantID  string    `json:"tenant_id"`
	RuleID    string    `json:"rule_id"`
	Enabled   bool      `json:"enabled"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

type filePayload struct {
	Rules []fileRule `json:"rules"`
}

// FileStore is the non-Postgres backend. Path "" keeps it purely in memory
// (tests); a real path is loaded at construction and rewritten on every write.
type FileStore struct {
	mu   sync.RWMutex
	path string
	// loadErr records a FAILED read of the state file. It exists because "the
	// file could not be read" and "there is nothing configured" are different
	// facts that would otherwise render identically: a tenant whose disabled
	// rules failed to load would see the full shipped catalog and have no way
	// to know its configuration was not applied (§10 no silent failures).
	loadErr error
	rules   map[string]map[string]fileRule // tenant → rule id → override
}

// LoadErr reports why the persisted state could not be read, or nil. The
// caller surfaces it at boot; a store that failed to load still SERVES (the
// shipped defaults), because refusing to boot over an unreadable preferences
// file would be worse — but the fact is never swallowed.
func (s *FileStore) LoadErr() error { return s.loadErr }

// NewFileStore loads persisted state; a missing or corrupt file starts empty
// (the maintenance/episode convention — this state is operator input, and a
// parse failure must not block boot).
func NewFileStore(path string) *FileStore {
	s := &FileStore{
		path:  path,
		rules: map[string]map[string]fileRule{},
	}
	if path == "" {
		return s
	}
	b, err := platformdb.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// NOT an error: the file has simply never been written. First boot with
		// nothing configured is the normal state, and logging it would train
		// operators to ignore this line — which is how the real failure below
		// gets missed.
		return s
	case err != nil:
		// A READ FAILURE (permissions, IO, a truncated volume), recorded —
		// never folded into "empty".
		s.loadErr = fmt.Errorf("read security control-plane state %s: %w", path, err)
		return s
	case len(b) == 0:
		// A zero-length file: nothing configured, nothing broken.
		return s
	}
	var p filePayload
	if uerr := json.Unmarshal(b, &p); uerr != nil {
		// A CORRUPT file is likewise a failure, not an empty store.
		s.loadErr = fmt.Errorf("parse security control-plane state %s: %w", path, uerr)
		return s
	}
	for _, r := range p.Rules {
		s.putRuleLocked(r)
	}
	return s
}

func (s *FileStore) putRuleLocked(r fileRule) {
	t := NormTenant(r.TenantID)
	if s.rules[t] == nil {
		s.rules[t] = map[string]fileRule{}
	}
	r.TenantID = t
	s.rules[t][r.RuleID] = r
}

// flushLocked persists the full set (call with mu held). A marshal or write
// failure is RETURNED, never swallowed — the caller answers 500 rather than
// reporting state that was not stored (§10 no silent failures).
func (s *FileStore) flushLocked() error {
	if s.path == "" {
		return nil
	}
	p := filePayload{Rules: []fileRule{}}
	for _, byRule := range s.rules {
		for _, r := range byRule {
			p.Rules = append(p.Rules, r)
		}
	}
	sort.Slice(p.Rules, func(i, j int) bool {
		if p.Rules[i].TenantID != p.Rules[j].TenantID {
			return p.Rules[i].TenantID < p.Rules[j].TenantID
		}
		return p.Rules[i].RuleID < p.Rules[j].RuleID
	})
	b, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode security control-plane state: %w", err)
	}
	return platformdb.Save(s.path, b)
}

func (s *FileStore) RuleStates(_ context.Context, p Principal) (map[string]bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]bool{}
	for owner, byRule := range s.rules {
		if !visibleTo(p, owner) {
			continue
		}
		for id, r := range byRule {
			// UNION, explicitly — the same fold FrameworkStates does and says it
			// does. A cross-tenant (platform) view spans several owners, and
			// assigning here made the answer last-writer-wins over an UNORDERED
			// map: with two tenants disagreeing about one rule, the platform
			// view flipped between refreshes. For a scoped caller only one
			// owner is visible, so this is identity.
			out[id] = out[id] || r.Enabled
		}
	}
	return out, nil
}

func (s *FileStore) SetRuleStates(_ context.Context, _ string, _ bool, owner string, states []RuleState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot := s.snapshotRulesLocked()
	for _, st := range states {
		s.putRuleLocked(fileRule{
			TenantID: owner, RuleID: st.RuleID, Enabled: st.Enabled,
			UpdatedBy: st.UpdatedBy, UpdatedAt: st.UpdatedAt,
		})
	}
	if err := s.flushLocked(); err != nil {
		// Roll back so the store never reports state the file does not hold.
		s.rules = snapshot
		return err
	}
	return nil
}

// snapshotRulesLocked deep-copies the rule index for rollback (call with mu
// held). Cheap: the map holds only deliberate overrides.
func (s *FileStore) snapshotRulesLocked() map[string]map[string]fileRule {
	out := make(map[string]map[string]fileRule, len(s.rules))
	for t, byRule := range s.rules {
		inner := make(map[string]fileRule, len(byRule))
		for id, r := range byRule {
			inner[id] = r
		}
		out[t] = inner
	}
	return out
}

// excludeSQL appends the operator-visibility exclusion to a read, and returns
// the arguments that go with it.
//
// The RLS policy cannot express this rule: a cross-tenant principal unlocks
// every tenant by design, which is exactly the view a restricted tenant must not
// appear in. So the exclusion is a predicate on the row's own tenant_id — the
// same column the policy keys on and the same one logs.go names in its must_not
// clause — bound as a parameter, never interpolated.
//
// It APPENDS a WHERE, so the statement handed in must not already carry one, and
// any ORDER BY / LIMIT is appended by the caller AFTER this returns. Both call
// sites are shaped that way.
func excludeSQL(sql string, p Principal) (string, []any) {
	hidden := p.hiddenTenants()
	if len(hidden) == 0 {
		return sql, nil
	}
	return sql + ` WHERE tenant_id <> ALL($1::text[])`, []any{hidden}
}

// ---- Postgres backend (tenant_iso FORCE-RLS via WithTenant, migration 0037) --

// DB is the injected relational seam (the rcafeedback idiom): run fn inside a
// transaction whose row-level security is scoped to tenant.
type DB interface {
	WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error
}

type pgStore struct{ db DB }

// NewPGStore builds the Postgres-backed control-plane register.
func NewPGStore(db DB) Store { return &pgStore{db: db} }

func (p *pgStore) RuleStates(ctx context.Context, pr Principal) (map[string]bool, error) {
	out := map[string]bool{}
	sql, args := excludeSQL(`SELECT rule_id, enabled FROM security_rule_state`, pr)
	err := p.db.WithTenant(ctx, pr.Tenant, pr.Cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id      string
				enabled bool
			)
			if err := rows.Scan(&id, &enabled); err != nil {
				return err
			}
			// The same explicit union the file backend applies: an unordered
			// SQL read must not decide a platform answer by which row came last.
			out[id] = out[id] || enabled
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (p *pgStore) SetRuleStates(ctx context.Context, tenant string, cross bool, owner string, states []RuleState) error {
	return p.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		for _, st := range states {
			at := st.UpdatedAt
			if at.IsZero() {
				at = time.Now().UTC()
			}
			if _, err := tx.Exec(ctx, `INSERT INTO security_rule_state
			        (tenant_id, rule_id, enabled, updated_by, updated_at)
			    VALUES ($1,$2,$3,$4,$5)
			    ON CONFLICT (tenant_id, rule_id) DO UPDATE
			        SET enabled = EXCLUDED.enabled,
			            updated_by = EXCLUDED.updated_by,
			            updated_at = EXCLUDED.updated_at`,
				NormTenant(owner), st.RuleID, st.Enabled, st.UpdatedBy, at); err != nil {
				return err
			}
		}
		return nil
	})
}

var _ Store = (*FileStore)(nil)
var _ Store = (*pgStore)(nil)
