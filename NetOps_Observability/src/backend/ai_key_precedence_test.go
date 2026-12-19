// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ai_key_precedence_test.go — owner rule 2026-12-07: a value set in the UI
// wins; an env value is a hidden support/TAC break-glass only. For model
// provider keys the precedence is
//
//	tenant's own saved key (that tenant only) → platform key saved in the UI
//	→ env break-glass (only when nothing is saved) → none (key-free mode)
//
// Before this change an env key was resolved FIRST and shadowed the key saved
// in the Connect-model wizard. The invariants under test:
//   - the UI-saved platform key beats every env key, for the chain, the
//     connection test and the key_source the UI shows;
//   - when a UI key is saved, no env key is consulted at all (no extra
//     provider rides along);
//   - env is used only when nothing is saved; nothing set → no candidate;
//   - a tenant's own key serves that tenant only (§3a), never another tenant
//     or the platform principal;
//   - no key appears in any response body or log line.

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"netops/backend/ai"
)

// fixtureKey builds a key-shaped value at run time (never a committed literal:
// gitleaks scans the whole history). Each call is unique.
func fixtureKey(t *testing.T, tag string) string {
	t.Helper()
	return strings.Join([]string{"fixture", tag, strconv.FormatInt(time.Now().UnixNano(), 36)}, "-")
}

func TestPlatformKeyPrecedenceTable(t *testing.T) {
	type env map[string]string
	type want struct{ name, keyTag, source string }
	cases := []struct {
		name     string
		env      env    // env var → key tag (the value is built at run time)
		provider string // the platform provider saved in the UI
		stored   string // tag of the key saved in the UI ("" = none)
		chain    []want
		source   string // key_source the config view reports
	}{
		{name: "nothing set: no candidate, existing key-free behaviour",
			provider: "gemini", chain: nil, source: keySourceNone},
		{name: "env only: break-glass is used",
			env: env{"GEMINI_API_KEY": "env-gemini"}, provider: "gemini",
			chain: []want{{"gemini", "env-gemini", keySourceEnv}}, source: keySourceEnv},
		{name: "UI key beats the same provider's env key",
			env: env{"GEMINI_API_KEY": "env-gemini"}, provider: "gemini", stored: "ui",
			chain: []want{{"gemini", "ui", keySourceStored}}, source: keySourceStored},
		{name: "UI key beats GOOGLE_API_KEY",
			env: env{"GOOGLE_API_KEY": "env-google"}, provider: "gemini", stored: "ui",
			chain: []want{{"gemini", "ui", keySourceStored}}, source: keySourceStored},
		{name: "UI key beats the legacy COPILOT_API_KEY",
			env: env{"COPILOT_API_KEY": "env-legacy", "COPILOT_PROVIDER": "anthropic"}, provider: "anthropic", stored: "ui",
			chain: []want{{"anthropic", "ui", keySourceStored}}, source: keySourceStored},
		{name: "UI key is the whole chain: other providers' env keys are not consulted",
			env:      env{"OPENAI_API_KEY": "env-openai", "GEMINI_API_KEY": "env-gemini", "COPILOT_PROVIDER_CHAIN": "openai,gemini,anthropic"},
			provider: "anthropic", stored: "ui",
			chain: []want{{"anthropic", "ui", keySourceStored}}, source: keySourceStored},
		{name: "env chain order applies only without a UI key",
			env:      env{"OPENAI_API_KEY": "env-openai", "ANTHROPIC_API_KEY": "env-anthropic", "COPILOT_PROVIDER_CHAIN": "anthropic,openai"},
			provider: "gemini",
			chain:    []want{{"anthropic", "env-anthropic", keySourceEnv}, {"openai", "env-openai", keySourceEnv}}, source: keySourceEnv},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAIEnv(t)
			keys := map[string]string{}
			val := func(tag string) string {
				if keys[tag] == "" {
					keys[tag] = fixtureKey(t, tag)
				}
				return keys[tag]
			}
			for k, tag := range tc.env {
				if strings.HasSuffix(k, "_API_KEY") {
					t.Setenv(k, val(tag))
				} else {
					t.Setenv(k, tag)
				}
			}
			s := aiCfgTestServer(t)
			cfg := copilotConfig{Provider: tc.provider}
			if tc.stored != "" {
				cfg.Key = val(tc.stored)
			}
			s.copilotCfg.Set(cfg)

			got := platformProviderKeys(s.copilotCfg.Get(), s.copilotCfg.APIKey())
			if len(got) != len(tc.chain) {
				t.Fatalf("chain length %d, want %d (%d candidates)", len(got), len(tc.chain), len(got))
			}
			for i, w := range tc.chain {
				if got[i].name != w.name || got[i].key != val(w.keyTag) || got[i].source != w.source {
					t.Fatalf("chain[%d] = %s/%s, want %s/%s (key tag %s)", i, got[i].name, got[i].source, w.name, w.source, w.keyTag)
				}
			}
			// The runtime chain the assistant actually calls agrees.
			cands := primaries(t, s.providerCandidates(aiPlatformOwn))
			if len(cands) != len(tc.chain) {
				t.Fatalf("providerCandidates: %d candidates, want %d", len(cands), len(tc.chain))
			}
			for i, w := range tc.chain {
				if cands[i].name != w.name || cands[i].key != val(w.keyTag) || cands[i].source != "platform" {
					t.Fatalf("candidate[%d] = %s/%s, want %s (key tag %s)", i, cands[i].name, cands[i].source, w.name, w.keyTag)
				}
			}
			// The config view says where the key comes from — and never carries one.
			code, m, raw := doJSON(t, s.handleCopilotConfig, http.MethodGet, "/api/copilot/config", "", aiPlatformOwn)
			if code != http.StatusOK || m["key_source"] != tc.source || m["key_present"] != (tc.source != keySourceNone) {
				t.Fatalf("config view: %d key_source=%v key_present=%v, want %s", code, m["key_source"], m["key_present"], tc.source)
			}
			for tag, k := range keys {
				if strings.Contains(raw, k) {
					t.Fatalf("SECRET IN RESPONSE: key %q echoed by the config view", tag)
				}
			}
		})
	}
}

// The blank-key connection test probes the key the platform would actually
// use: the UI-saved key, not an env key; env only when nothing is saved.
func TestCopilotConfigTestBlankKeyPrefersUIKey(t *testing.T) {
	clearAIEnv(t)
	envKey, uiKey := fixtureKey(t, "env"), fixtureKey(t, "ui")
	t.Setenv("GEMINI_API_KEY", envKey)
	s := aiCfgTestServer(t)
	g := startFakeGemini(t, 200, geminiOK)
	logs := captureProviderLogs(t)

	test := func() (int, string) {
		code, _, raw := doJSON(t, s.handleCopilotConfigTest, http.MethodPost, "/api/copilot/config/test", `{"provider":"gemini"}`, aiPlatformOwn)
		return code, raw
	}
	// Nothing saved: the env break-glass key is what the platform uses.
	if code, raw := test(); code != http.StatusOK || g.hits() == 0 {
		t.Fatalf("env-only test: %d %s", code, raw)
	}
	for _, k := range g.keys {
		if k != envKey {
			t.Fatal("with nothing saved the env break-glass key must be tested")
		}
	}
	// A key saved in the UI wins over env from now on.
	s.copilotCfg.Set(copilotConfig{Provider: "gemini", Key: uiKey})
	before := g.hits()
	code, raw := test()
	if code != http.StatusOK || g.hits() <= before {
		t.Fatalf("UI-key test: %d %s", code, raw)
	}
	for _, k := range g.keys[before:] {
		if k != uiKey {
			t.Fatal("the UI-saved key must win over the env key")
		}
	}
	if strings.Contains(raw, uiKey) || strings.Contains(raw, envKey) {
		t.Fatal("SECRET IN RESPONSE: the connection test echoed a key")
	}
	// A provider the UI did not pick has no platform key while one is saved:
	// the env key for it is not tested (it would never be used either).
	t.Setenv("OPENAI_API_KEY", fixtureKey(t, "env-openai"))
	if code, _, _ := doJSON(t, s.handleCopilotConfigTest, http.MethodPost, "/api/copilot/config/test", `{"provider":"openai"}`, aiPlatformOwn); code != http.StatusBadRequest {
		t.Fatalf("openai with a gemini UI key saved: %d, want 400 (no key)", code)
	}
	logs.mustNotContain(t, uiKey, envKey)
}

// End to end through the model call path: the UI-saved platform key is the
// one sent to the provider even with an env key set; a tenant's own key is
// sent for that tenant only.
func TestModelCallsUseUIKeyOverEnvAndTenantKeyOnlyForItsTenant(t *testing.T) {
	clearAIEnv(t)
	envKey, uiKey, tenantKey := fixtureKey(t, "env"), fixtureKey(t, "ui"), fixtureKey(t, "tenant-a")
	t.Setenv("GEMINI_API_KEY", envKey)
	t.Setenv("COPILOT_API_KEY", fixtureKey(t, "legacy"))
	t.Setenv("COPILOT_PROVIDER", "gemini")
	s := aiCfgTestServer(t)
	s.copilotCfg.Set(copilotConfig{Provider: "gemini", Key: uiKey})
	if _, err := s.aiTenantCfg.SetTenantSettings("t-a", ai.TenantSettings{Provider: "gemini", Key: tenantKey}); err != nil {
		t.Fatal(err)
	}
	g := startFakeGemini(t, 200, geminiOK)
	logs := captureProviderLogs(t)

	call := func(c jwtClaims) []string {
		t.Helper()
		before := g.hits()
		l := aiLLM{srv: s, claims: c}
		if _, _, _, err := l.CompleteTierWithUsage(context.Background(), ai.TierFast, "sys", []ai.LLMMessage{{Role: "user", Content: "q"}}); err != nil {
			t.Fatalf("%s: model call failed: %v", c.Tenant, err)
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		return append([]string(nil), g.keys[before:]...)
	}
	expect := func(who string, got []string, want string) {
		t.Helper()
		if len(got) == 0 {
			t.Fatalf("%s: no provider call", who)
		}
		for _, k := range got {
			if k != want {
				t.Fatalf("%s: wrong key sent to the provider (%d calls)", who, len(got))
			}
		}
	}
	expect("tenant A (own key beats the platform key)", call(jwtClaims{Role: "viewer", Tenant: "t-a", Sub: "u-a"}), tenantKey)
	expect("tenant B (platform UI key, never A's)", call(jwtClaims{Role: "viewer", Tenant: "t-b", Sub: "u-b"}), uiKey)
	expect("platform owner (platform UI key)", call(aiPlatformOwn), uiKey)

	// Removing the UI key falls back to the env break-glass — for tenant B and
	// the platform; tenant A still uses only its own key.
	// (A provider switch without a new key clears the saved key — the store's
	// provider-switch rule — which is how an admin removes it today.)
	s.copilotCfg.Set(copilotConfig{Provider: "openai"})
	if s.copilotCfg.APIKey() != "" {
		t.Fatal("setup: the UI key should be gone")
	}
	expect("tenant B after the UI key is removed (env break-glass)", call(jwtClaims{Role: "viewer", Tenant: "t-b", Sub: "u-b"}), envKey)
	expect("tenant A after the UI key is removed", call(jwtClaims{Role: "viewer", Tenant: "t-a", Sub: "u-a"}), tenantKey)
	logs.mustNotContain(t, envKey, uiKey, tenantKey)
}

// §3a: tenant A's own key never resolves for tenant B, for a strict tenant B,
// or for the platform principal — whatever platform key or env is present.
func TestTenantKeyNeverServesAnotherTenant(t *testing.T) {
	for _, platform := range []string{"none", "env", "ui", "env+ui"} {
		t.Run(platform, func(t *testing.T) {
			clearAIEnv(t)
			tenantKey := fixtureKey(t, "tenant-a")
			if strings.Contains(platform, "env") {
				t.Setenv("OPENAI_API_KEY", fixtureKey(t, "env"))
			}
			s := aiCfgTestServer(t)
			if strings.Contains(platform, "ui") {
				s.copilotCfg.Set(copilotConfig{Provider: "anthropic", Key: fixtureKey(t, "ui")})
			}
			if _, err := s.aiTenantCfg.SetTenantSettings("t-a", ai.TenantSettings{Provider: "gemini", Key: tenantKey}); err != nil {
				t.Fatal(err)
			}
			a := primaries(t, s.providerCandidates(jwtClaims{Role: "viewer", Tenant: "t-a"}))
			if len(a) != 1 || a[0].key != tenantKey || a[0].source != "tenant" {
				t.Fatalf("tenant A must use only its own key: %d candidates", len(a))
			}
			for _, c := range []jwtClaims{{Role: "viewer", Tenant: "t-b"}, {Role: "admin", Tenant: "t-b"}, aiPlatformOwn} {
				for _, cand := range s.providerCandidates(c) {
					if cand.key == tenantKey {
						t.Fatalf("CROSS-TENANT LEAK: tenant A's key resolved for %s/%s", c.Tenant, c.Role)
					}
				}
			}
			// A strict tenant B gets nothing at all, never A's key or the platform's.
			if _, err := s.aiTenantCfg.SetTenantSettings("t-b", ai.TenantSettings{NoPlatformKey: true}); err != nil {
				t.Fatal(err)
			}
			if cands := s.providerCandidates(jwtClaims{Role: "viewer", Tenant: "t-b"}); cands != nil {
				t.Fatalf("strict tenant B must get no provider: %d candidates", len(cands))
			}
			// Neither tenant's view nor the platform view carries a key.
			for _, c := range []jwtClaims{aiTenantAdminA, aiTenantAdminB} {
				_, _, raw := doJSON(t, s.handleAITenantConfig, http.MethodGet, "/api/ai/tenant-config", "", c)
				if strings.Contains(raw, tenantKey) {
					t.Fatalf("SECRET IN RESPONSE: tenant config view for %s", c.Tenant)
				}
			}
			_, _, raw := doJSON(t, s.handleCopilotConfig, http.MethodGet, "/api/copilot/config", "", aiPlatformOwn)
			if strings.Contains(raw, tenantKey) {
				t.Fatal("SECRET IN RESPONSE: platform config view")
			}
		})
	}
}
