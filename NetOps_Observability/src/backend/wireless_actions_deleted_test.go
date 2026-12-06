// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// wireless_actions_deleted_test.go — guard for the owner's 2026-12-06 decision
// to DELETE the dormant guarded wireless remediation framework (#128 Phase 8):
// it was the only device-write-shaped code path, and the platform never writes
// to devices. This test keeps it from quietly coming back — the route must not
// exist (404 for every verb, even for the platform owner and even with the old
// switch set) and the switch must not reappear on the Features page.

import (
	"testing"

	"netops/backend/internal/featureflags"
)

func TestWirelessActionsRouteDeleted(t *testing.T) {
	// The old switch name, set as an operator might have left it in .env: it
	// must have no effect because nothing reads it any more.
	t.Setenv("FEATURE_WIRELESS_ACTIONS", "true")
	srv, _ := newTestServerState(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	cases := []struct{ method, path string }{
		{"GET", "/api/wireless/actions"},
		{"POST", "/api/wireless/actions"},
		{"GET", "/api/wireless/actions/wa-1"},
		{"POST", "/api/wireless/actions/wa-1/approve"},
		{"POST", "/api/wireless/actions/wa-1/reject"},
		{"POST", "/api/wireless/actions/wa-1/execute"},
	}
	for _, c := range cases {
		var body any
		if c.method == "POST" {
			body = map[string]any{"kind": "ap_radio_reset", "target": "ap-abc", "reason": "x"}
		}
		if st, b := do(t, srv, c.method, c.path, admin, body); st != 404 {
			t.Errorf("%s %s must be 404 (wireless remediation deleted 2026-12-06), got %d %s", c.method, c.path, st, b)
		}
	}
}

func TestWirelessActionsSwitchDeleted(t *testing.T) {
	for _, sp := range featureflags.PlatformSpecs() {
		if sp.Env == "FEATURE_WIRELESS_ACTIONS" {
			t.Fatal("FEATURE_WIRELESS_ACTIONS is back on the Features page; wireless remediation was deleted 2026-12-06 (owner: no device writes)")
		}
	}
}
