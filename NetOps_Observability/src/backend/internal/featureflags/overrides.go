// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package featureflags

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"
)

// overrides.go — telling the operator, once, that an "off" they set no longer
// applies because the feature is now always on (owner D1, 2026-12-09).

// Override is one always-on feature whose saved or installed "off" is ignored.
type Override struct {
	Env   string
	Label string
	// From is where the ignored "off" came from: SourceConsole (saved on the
	// Features page) or SourceInstall (the install's environment).
	From Source
	// By and At are the saved record's author and time; empty for an install
	// value.
	By string
	At time.Time
}

// Overrides lists every always-on feature whose saved or installed value says
// off, in spec order. A saved value wins over the install value, as it did
// while the feature was a switch.
func (r *Registry) Overrides() []Override {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Override
	for _, s := range r.specs {
		if !s.Fixed {
			continue
		}
		if rec, ok := r.saved[s.Env]; ok {
			if !rec.Value {
				out = append(out, Override{Env: s.Env, Label: s.Label, From: SourceConsole, By: rec.UpdatedBy, At: rec.UpdatedAt})
			}
			continue
		}
		if v := r.install[s.Env]; v != nil && !*v {
			out = append(out, Override{Env: s.Env, Label: s.Label, From: SourceInstall})
		}
	}
	return out
}

// ReportOverrides calls report for each override not reported before, then
// records them in notified so the next start stays quiet. It reports nothing
// while the saved settings were unreadable (the overrides are then unknown)
// and nothing when notified cannot be read (better one late notice than a
// notice on every start). A failure to record is returned; the reports
// already made stand.
func (r *Registry) ReportOverrides(notified Store, report func(Override)) error {
	if r == nil || report == nil {
		return nil
	}
	if r.LoadError() != nil {
		return ErrStoreUnread
	}
	seen := map[string]bool{}
	b, err := notified.Load()
	switch {
	case errors.Is(err, os.ErrNotExist) || (err == nil && len(b) == 0):
	case err != nil:
		return fmt.Errorf("featureflags: read reported overrides: %w", err)
	default:
		var list []string
		if jerr := json.Unmarshal(b, &list); jerr != nil {
			return fmt.Errorf("featureflags: decode reported overrides: %w", jerr)
		}
		for _, e := range list {
			seen[e] = true
		}
	}
	fresh := false
	for _, o := range r.Overrides() {
		if seen[o.Env] {
			continue
		}
		report(o)
		seen[o.Env], fresh = true, true
	}
	if !fresh {
		return nil
	}
	list := make([]string, 0, len(seen))
	for e := range seen {
		list = append(list, e)
	}
	sort.Strings(list)
	out, jerr := json.Marshal(list)
	if jerr != nil {
		return fmt.Errorf("featureflags: encode reported overrides: %w", jerr)
	}
	if serr := notified.Save(out); serr != nil {
		return fmt.Errorf("featureflags: record reported overrides: %w", serr)
	}
	return nil
}
