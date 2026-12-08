// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

// copilot_config.go — the platform assistant's runtime configuration custody
// (extracted P2 RA.7). The provider/model/system are operator-configurable at
// runtime; the provider API KEY is a reversible secret held plaintext
// in-memory and SEALED at rest through the injected SecretSealer (platform
// DEK), never returned to clients. Env defaults (COPILOT_PROVIDER /
// COPILOT_MODEL) stay with the entrypoint and arrive as an injected defaults
// func, mirroring tenant_config.go's defaultModel seam.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"netops/backend/internal/applog"
	"netops/backend/internal/platformdb"
)

// FieldCopilotKey is the Vault AAD field-id the platform assistant key is
// sealed under. PINNED: existing sealed blobs decrypt only under this label.
const FieldCopilotKey = "copilot.apikey" // #nosec G101 -- AAD field-id (a config key name), not a credential value

// CopilotConfig is the operator-tunable assistant settings. Key is a
// reversible secret (in-memory plaintext, sealed at rest); the rest are
// non-secret.
type CopilotConfig struct {
	Provider string `json:"provider"` // "anthropic" | "openai" | "gemini"
	Model    string `json:"model"`    // e.g. claude-sonnet-4-6, claude-opus-4-8, gpt-4o
	// ModelFast / ModelStrong are the OPTIONAL §10 model-router overrides: the
	// cheap model for grounded headlines and chain routing, the reasoning model
	// for multi-fact RCA narratives. Both blank (the default, and what every
	// existing stored config is) means every tier resolves to Model, so the
	// deployment calls exactly the model it called before — see ai.TierModels.
	// Same provider and same key for both: a tier is a model choice within one
	// provider account, not a second provider chain.
	ModelFast   string `json:"model_fast,omitempty"`
	ModelStrong string `json:"model_strong,omitempty"`
	// System (a platform-wide persona override) was RETIRED by tracker 337
	// N-F1: customer knowledge now lives in the per-tenant, two-person-approved
	// Network context store. A stored legacy value is ignored and reported once
	// at load (legacySystemNotice); the next save drops it.
	Key string `json:"key,omitempty"` // provider API key — sealed at rest, never sent to clients
}

// Models projects the stored config onto the router's tier→model mechanism.
func (c CopilotConfig) Models() TierModels {
	return TierModels{Default: c.Model, Fast: c.ModelFast, Strong: c.ModelStrong}
}

// CopilotConfigStore holds the platform assistant config (one row, kv-backed).
type CopilotConfigStore struct {
	mu       sync.RWMutex
	cfg      CopilotConfig
	path     string
	sealer   SecretSealer
	defaults func() (provider, model string) // env resolution stays with the caller
	// lastTest is the most recent "Test connection" verdict (C3/C6 "last
	// tested"). In memory only: a verdict is about the moment it was taken, and
	// it never holds the key.
	lastTest *ProbeResult
}

// SetLastTest records the latest connection-test verdict.
func (s *CopilotConfigStore) SetLastTest(r ProbeResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastTest = &r
}

// LastTest returns the latest connection-test verdict, or nil.
func (s *CopilotConfigStore) LastTest() *ProbeResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.lastTest == nil {
		return nil
	}
	r := *s.lastTest
	return &r
}

// NewCopilotConfigStore opens the store; sealer nil = passthrough (dormant
// vault), defaults nil = empty defaults.
func NewCopilotConfigStore(path string, sealer SecretSealer, defaults func() (provider, model string)) *CopilotConfigStore {
	if defaults == nil {
		defaults = func() (string, string) { return "", "" }
	}
	s := &CopilotConfigStore{path: path, sealer: sealer, defaults: defaults}
	if err := s.load(); err != nil {
		applog.Error("copilot.config", "stored assistant config unreadable — the assistant falls back to env defaults", map[string]any{"error": err.Error()})
	}
	return s
}

func (s *CopilotConfigStore) seal(val string) (string, error) {
	if s.sealer == nil || val == "" {
		return val, nil
	}
	return s.sealer.Encrypt("", FieldCopilotKey, val)
}

func (s *CopilotConfigStore) open(val string) (string, error) {
	if s.sealer == nil || val == "" {
		return val, nil
	}
	return s.sealer.Decrypt("", FieldCopilotKey, val)
}

// load reads the stored assistant config. THREE states, never two: the store
// did not answer (error) / it answered with nothing (absent key or empty blob
// — env defaults apply) / loaded.
func (s *CopilotConfigStore) load() error {
	b, err := platformdb.Load(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // absent key = never configured; env defaults apply
	}
	if err != nil {
		return fmt.Errorf("read copilot config: %w", err)
	}
	if len(b) == 0 {
		return nil // present but empty = never configured
	}
	var c CopilotConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return fmt.Errorf("decode copilot config: %w", err)
	}
	legacySystemNotice(b)
	// Decrypt the key (no-op when the sealer is dormant / nil). A failed unseal
	// must NOT leave the sealed bytes in place as the API key: every provider
	// call would then fail authentication and read as "the provider rejected
	// us" rather than "we never opened the envelope".
	key, derr := s.open(c.Key)
	if derr != nil {
		c.Key = ""
		s.cfg = c
		return fmt.Errorf("unseal copilot API key: %w", derr)
	}
	c.Key = key
	s.cfg = c
	return nil
}

// Get returns the effective config: stored values where set, else the injected
// env-var defaults so behaviour matches the historical env-driven resolution
// when nothing has been saved yet.
func (s *CopilotConfigStore) Get() CopilotConfig {
	s.mu.RLock()
	c := s.cfg
	s.mu.RUnlock()
	defProvider, defModel := s.defaults()
	if c.Provider == "" {
		c.Provider = strings.ToLower(defProvider)
	}
	// The env model default applies ONLY to the provider it was configured
	// for. COPILOT_MODEL names one provider's model; handing it to another
	// provider (a Claude model id sent to Gemini) was the plan's C1 defect.
	if c.Model == "" && strings.EqualFold(strings.TrimSpace(defProvider), c.Provider) {
		c.Model = defModel
	}
	return c
}

// Set normalizes and persists the assistant config (key sealed at rest).
func (s *CopilotConfigStore) Set(c CopilotConfig) CopilotConfig {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	if c.Provider != "openai" && c.Provider != "anthropic" {
		c.Provider = "gemini" // default (owner D6, 2026-11-09); supported: anthropic | openai | gemini
	}
	c.Model = strings.TrimSpace(c.Model)
	// The tier overrides are normalized but NOT defaulted: blank means "this tier
	// uses Model", which is the property that keeps an existing deployment on one
	// model at one price until an operator deliberately splits them.
	c.ModelFast = strings.TrimSpace(c.ModelFast)
	c.ModelStrong = strings.TrimSpace(c.ModelStrong)
	c.Key = strings.TrimSpace(c.Key)
	s.mu.Lock()
	// A blank key on save preserves the stored one — the GET form is redacted and
	// never round-trips the secret, so "save settings" mustn't wipe the key.
	// EXCEPT when the PROVIDER changes: an API key is provider-specific, and
	// silently re-using the old provider's key against the new provider produces
	// baffling 401s (live incident 2026-07-02: the Gemini key rode along to
	// OpenAI). Provider switch without a new key ⇒ key cleared, UI shows "not set".
	if c.Key == "" {
		if s.cfg.Provider == "" || c.Provider == s.cfg.Provider {
			c.Key = s.cfg.Key
		}
	}
	s.cfg = c                                        // in-memory stays plaintext
	if sealedKey, err := s.seal(c.Key); err == nil { // encrypt at rest
		sealed := c
		sealed.Key = sealedKey
		if b, err := json.MarshalIndent(sealed, "", "  "); err == nil {
			if serr := platformdb.Save(s.path, b); serr != nil {
				applog.Error("copilot.config", "assistant config not persisted — settings revert on restart", map[string]any{"error": serr.Error()})
			}
		}
	}
	s.mu.Unlock()
	return s.Get()
}

// APIKey returns the UI-configured provider key (decrypted), or "" if none was
// stored. A stored key is the platform key for the configured provider and
// wins over any env break-glass key (the caller's platformProviderKeys).
func (s *CopilotConfigStore) APIKey() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return strings.TrimSpace(s.cfg.Key)
}

// legacySystemNotice reports a retired persona override still present in a
// stored config. It is not applied: a platform-wide free-text prompt is what
// N-F1 replaced (it reached every tenant, with no author, approver or history).
func legacySystemNotice(b []byte) {
	var legacy struct {
		System string `json:"system"`
	}
	if json.Unmarshal(b, &legacy) == nil && strings.TrimSpace(legacy.System) != "" {
		applog.Warn("copilot.config", "a stored assistant persona override is no longer used; write the knowledge as facts (Administration → Iris → Knowledge → Facts)",
			map[string]any{"chars": len(legacy.System)})
	}
}
