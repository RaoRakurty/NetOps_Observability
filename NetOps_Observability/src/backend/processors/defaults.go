// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

// defaults.go — the secret and credential detectors every workspace starts with
// (owner decision 13, 2026-12-14/19: on for new installs, new tenants and
// existing installs alike, with a release note).
//
// They are ordinary rules: an administrator sees, disables or deletes them on the
// Processors page like any other. Each workspace is seeded ONCE per defaults
// revision, recorded in a marker, so a rule an administrator deleted never comes
// back. A later revision adds only detectors it names that the workspace does not
// already run on that lane.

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
)

// DefaultsRev is the revision of the default set. Bump it when a detector is
// added to DefaultDetectorIDs; workspaces seeded at an earlier revision then get
// the new detector only.
const DefaultsRev = 1

// DefaultsActor is recorded as the creator of a seeded rule.
const DefaultsActor = "system:defaults"

// defaultDetectors are the secret and credential detectors (categories secret
// and auth). Personal data, health and card detectors stay opt-in: what counts as
// personal data a network team must not read is the customer's call.
var defaultDetectors = []string{
	"password_field", "secret_in_text", "device_secret", "snmp_community", "private_key",
	"aws_access_key", "service_token", "jwt", "bearer_token", "basic_auth_url",
}

// DefaultDetectorIDs returns the default set in the order the rules run.
func DefaultDetectorIDs() []string { return append([]string(nil), defaultDetectors...) }

// DefaultLanes are the lanes a workspace's defaults run on. Flow records carry no
// free text. applogs is Correlix's own application log, which only the platform
// has.
func DefaultLanes(platform bool) []string {
	lanes := []string{"syslog", "snmptrap", "cloudlogs", "security"}
	if platform {
		lanes = append([]string{"applogs"}, lanes...)
	}
	return lanes
}

// SeedReport says what one seeding did.
type SeedReport struct {
	Added   int `json:"added"`
	Present int `json:"present"` // already run on that lane (any state)
	// Capped are the detector/lane pairs left out because the workspace reached
	// MaxPerTenant rules.
	Capped []string `json:"capped,omitempty"`
}

// SeedDefaults gives tenant every default detector on every default lane it does
// not already run there, enabled, ordered after nothing it already has. A
// detector the workspace runs on a lane in any state — even disabled — counts as
// present: switching one off is a choice. Idempotent; stops at the rule cap and
// reports what did not fit.
func SeedDefaults(ctx context.Context, st Store, tenant string, platform bool) (SeedReport, error) {
	var rep SeedReport
	existing, err := st.List(ctx, tenant, false)
	if err != nil {
		return rep, fmt.Errorf("list rules: %w", err)
	}
	have := map[string]bool{}
	for _, r := range existing {
		if r.ManagedRuleID != "" {
			have[r.Lane+"\x00"+r.ManagedRuleID] = true
		}
	}
	count := len(existing)
	for _, lane := range DefaultLanes(platform) {
		for i, id := range defaultDetectors {
			if have[lane+"\x00"+id] {
				rep.Present++
				continue
			}
			if count >= MaxPerTenant {
				rep.Capped = append(rep.Capped, lane+"/"+id)
				continue
			}
			r, ok := CloneManagedRule(id, lane, "")
			if !ok {
				return rep, fmt.Errorf("default detector %q is not in the catalog", id)
			}
			r.Order = (i + 1) * 10
			r.CreatedBy = DefaultsActor
			if err := r.Validate(); err != nil {
				return rep, fmt.Errorf("default %s on %s: %w", id, lane, err)
			}
			if _, err := st.Create(ctx, tenant, false, r); err != nil {
				if errors.Is(err, ErrLimit) {
					rep.Capped = append(rep.Capped, lane+"/"+id)
					count = MaxPerTenant
					continue
				}
				return rep, fmt.Errorf("create %s on %s: %w", id, lane, err)
			}
			rep.Added++
			count++
		}
	}
	return rep, nil
}

// DefaultsMarker records, per workspace, the defaults revision it was seeded at.
// It lives in the platform key-value store: platform plumbing no API returns.
type DefaultsMarker struct {
	load func(key string) ([]byte, error)
	save func(key string, data []byte) error
	key  string
	mu   sync.Mutex
}

// MarkerEntry is one workspace's record.
type MarkerEntry struct {
	Rev    int        `json:"rev"`
	At     time.Time  `json:"at"`
	Report SeedReport `json:"report"`
}

// NewDefaultsMarker wraps the key-value seam (platformdb.Load / Save).
func NewDefaultsMarker(load func(string) ([]byte, error), save func(string, []byte) error, key string) (*DefaultsMarker, error) {
	if load == nil || save == nil || strings.TrimSpace(key) == "" {
		return nil, errors.New("processors: defaults marker needs load, save and a key")
	}
	return &DefaultsMarker{load: load, save: save, key: key}, nil
}

func (m *DefaultsMarker) read() (map[string]MarkerEntry, error) {
	b, err := m.load(m.key)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]MarkerEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]MarkerEntry{}
	if len(b) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(b, &out); err != nil {
		// Unreadable: seeding now could bring back rules people deleted.
		return nil, fmt.Errorf("defaults marker is unreadable: %w", err)
	}
	return out, nil
}

// SeedAll seeds every workspace whose marker is below DefaultsRev and records
// it. A failure for one workspace leaves its marker unchanged, so the next run
// tries again (seeding is idempotent); an unreadable marker seeds nothing.
// platform names the platform's own workspace.
func (m *DefaultsMarker) SeedAll(ctx context.Context, st Store, tenants []string, platform string, now time.Time) (map[string]SeedReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	marks, err := m.read()
	if err != nil {
		return nil, err
	}
	sort.Strings(tenants)
	done := map[string]SeedReport{}
	var errs []error
	for _, t := range tenants {
		t = normTenant(t)
		if t == "" || marks[t].Rev >= DefaultsRev {
			continue
		}
		rep, err := SeedDefaults(ctx, st, t, t == normTenant(platform))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t, err))
			continue
		}
		marks[t] = MarkerEntry{Rev: DefaultsRev, At: now.UTC(), Report: rep}
		done[t] = rep
	}
	if len(done) > 0 {
		b, err := json.Marshal(marks)
		if err != nil {
			return done, err
		}
		if err := m.save(m.key, b); err != nil {
			// The rules exist; the next run finds them present and adds nothing.
			errs = append(errs, fmt.Errorf("save defaults marker: %w", err))
		}
	}
	return done, errors.Join(errs...)
}
