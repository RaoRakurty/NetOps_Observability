// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"
)

// settings.go — the sync cadence: GET / PUT /api/config/sync-settings.
//
// Owner decision 2026-12-02 (3): the cadence is a platform-admin setting opened
// from the "Configuration sync" row of the Features page (the page itself is
// on/off switches only). It is PLATFORM-GLOBAL plumbing — how often Correlix
// logs in to every device of every tenant — so writing it is platform-owner only
// (§3a rule 3: a tenant admin holds full administration:admin and must not set
// how hard other tenants' devices are polled). Reading it is harmless (a number)
// and open to infrastructure:read, so a device page can say "checked every 30
// min".
//
// A CLOSED SET of cadences (5, 15, 30, 60 minutes). Anything else is a 400, and
// a stored value outside the set reads as the default — never "every
// millisecond".

// AllowedCadenceMinutes is the closed set of full-pull periods.
var AllowedCadenceMinutes = []int{5, 15, 30, 60}

// DefaultCadenceMinutes is the shipped full-pull period.
const DefaultCadenceMinutes = 30

// settingsCacheTTL is how long a read settings document is reused: the
// scheduler asks every tick, and a stored change applies within this bound.
const settingsCacheTTL = 30 * time.Second

// maxSettingsBody bounds a PUT body (§9).
const maxSettingsBody = 1 << 10

// ErrInvalidCadence is the closed-set refusal.
var ErrInvalidCadence = errors.New("cadence_minutes must be one of 5, 15, 30, 60")

// SettingsKV is the platform key-value seam (the backup-login store's shape).
type SettingsKV interface {
	Load(key string) ([]byte, error)
	Save(key string, b []byte) error
}

// Settings is the stored document.
type Settings struct {
	CadenceMinutes int       `json:"cadence_minutes"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

// ValidCadence reports whether minutes is in the closed set.
func ValidCadence(minutes int) bool {
	for _, m := range AllowedCadenceMinutes {
		if m == minutes {
			return true
		}
	}
	return false
}

// SettingsStore reads and writes the cadence document.
type SettingsStore struct {
	kv  SettingsKV
	key string
	now func() time.Time

	mu       sync.Mutex
	cached   Settings
	cachedAt time.Time
	loadErr  error
}

// NewSettingsStore validates its collaborators.
func NewSettingsStore(kv SettingsKV, key string, now func() time.Time) (*SettingsStore, error) {
	switch {
	case kv == nil:
		return nil, errors.New("configdrift: settings store needs a KV")
	case strings.TrimSpace(key) == "":
		return nil, errors.New("configdrift: settings store needs a key")
	case now == nil:
		return nil, errors.New("configdrift: settings store needs a clock")
	}
	return &SettingsStore{kv: kv, key: key, now: now}, nil
}

// Get returns the settings (cached for settingsCacheTTL). An absent document is
// the default; an unreadable one is the default AND an error, so a caller can
// say so.
func (s *SettingsStore) Get() (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !s.cachedAt.IsZero() && now.Sub(s.cachedAt) < settingsCacheTTL {
		return s.cached, s.loadErr
	}
	st, err := s.readLocked()
	s.cached, s.cachedAt, s.loadErr = st, now, err
	return st, err
}

func (s *SettingsStore) readLocked() (Settings, error) {
	def := Settings{CadenceMinutes: DefaultCadenceMinutes}
	b, err := s.kv.Load(s.key)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(b) == 0) {
		return def, nil
	}
	if err != nil {
		return def, fmt.Errorf("configdrift: sync settings could not be read: %w", err)
	}
	var st Settings
	if err := json.Unmarshal(b, &st); err != nil {
		return def, fmt.Errorf("configdrift: sync settings could not be parsed: %w", err)
	}
	if !ValidCadence(st.CadenceMinutes) {
		st.CadenceMinutes = DefaultCadenceMinutes
	}
	return st, nil
}

// Cadence is the live full-pull period for the scheduler. A read failure
// degrades to the stored-or-default value; it never stops the scheduler.
func (s *SettingsStore) Cadence() time.Duration {
	st, _ := s.Get() // the error is surfaced on the settings page; the default is safe here
	return time.Duration(st.CadenceMinutes) * time.Minute
}

// Set stores a new cadence from the closed set.
func (s *SettingsStore) Set(minutes int, by string) (Settings, error) {
	if !ValidCadence(minutes) {
		return Settings{}, ErrInvalidCadence
	}
	st := Settings{CadenceMinutes: minutes, UpdatedBy: by, UpdatedAt: s.now().UTC()}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return Settings{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.kv.Save(s.key, b); err != nil {
		return Settings{}, fmt.Errorf("configdrift: sync settings were not saved: %w", err)
	}
	s.cached, s.cachedAt, s.loadErr = st, s.now(), nil
	return st, nil
}

// SettingsPrincipal is the caller as the composition root resolved it.
type SettingsPrincipal struct {
	Subject string
	// CanWrite is true only for the platform owner (§3a rule 3); the
	// composition root folds that rule in.
	CanWrite bool
}

// SettingsAPIDeps are the HTTP surface's collaborators (§5).
type SettingsAPIDeps struct {
	Store *SettingsStore
	// Authz authorizes a READ and resolves whether the caller may write. It
	// writes the refusal itself and returns ok=false.
	Authz func(w http.ResponseWriter, r *http.Request) (SettingsPrincipal, bool)
	// Audit records a write. Optional but expected.
	Audit      func(r *http.Request, tenant, action string, detail map[string]any)
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	LogError   func(msg string, fields map[string]any)
}

// SettingsAPI serves /api/config/sync-settings.
type SettingsAPI struct{ d SettingsAPIDeps }

// NewSettingsAPI validates the deps.
func NewSettingsAPI(d SettingsAPIDeps) (*SettingsAPI, error) {
	if d.Store == nil || d.Authz == nil || d.WriteJSON == nil || d.WriteError == nil || d.LogError == nil {
		return nil, errors.New("configdrift: settings API deps incomplete")
	}
	return &SettingsAPI{d: d}, nil
}

type settingsView struct {
	CadenceMinutes int        `json:"cadence_minutes"`
	Allowed        []int      `json:"allowed"`
	CanEdit        bool       `json:"can_edit"`
	UpdatedBy      string     `json:"updated_by,omitempty"`
	UpdatedAt      *time.Time `json:"updated_at"`
}

func view(st Settings, canEdit bool) settingsView {
	v := settingsView{CadenceMinutes: st.CadenceMinutes, Allowed: append([]int(nil), AllowedCadenceMinutes...),
		CanEdit: canEdit, UpdatedBy: st.UpdatedBy, UpdatedAt: timePtr(st.UpdatedAt)}
	return v
}

// ServeHTTP implements the route.
func (a *SettingsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodPut:
	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, ok := a.d.Authz(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		st, err := a.d.Store.Get()
		if err != nil {
			a.d.LogError("sync settings could not be read; showing the default", map[string]any{"error": err.Error()})
		}
		a.d.WriteJSON(w, http.StatusOK, view(st, p.CanWrite))
		return
	}
	if !p.CanWrite {
		a.d.WriteError(w, http.StatusForbidden, errors.New("only the platform administrator can change how often configurations are checked"))
		return
	}
	var in struct {
		CadenceMinutes int `json:"cadence_minutes"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSettingsBody))
	dec.DisallowUnknownFields() // a tenant_id (or anything else) in the body is a 400
	if err := dec.Decode(&in); err != nil {
		a.d.WriteError(w, http.StatusBadRequest, errors.New(`body must be {"cadence_minutes": 5 | 15 | 30 | 60}`))
		return
	}
	before, err := a.d.Store.Get()
	if err != nil {
		a.d.LogError("sync settings could not be read", map[string]any{"error": err.Error()})
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the setting was not saved"))
		return
	}
	st, err := a.d.Store.Set(in.CadenceMinutes, p.Subject)
	if errors.Is(err, ErrInvalidCadence) {
		a.d.WriteError(w, http.StatusBadRequest, err)
		return
	}
	if err != nil {
		a.d.LogError("sync settings write failed", map[string]any{"error": err.Error()})
		a.d.WriteError(w, http.StatusInternalServerError, errors.New("the setting was not saved"))
		return
	}
	if a.d.Audit != nil {
		// Platform-global: audited against the global scope, not a tenant.
		a.d.Audit(r, "", "config_sync_settings_set", map[string]any{
			"cadence_minutes": st.CadenceMinutes, "from": before.CadenceMinutes, "to": st.CadenceMinutes})
	}
	a.d.WriteJSON(w, http.StatusOK, view(st, p.CanWrite))
}
