// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"testing"
	"time"

	"netops/backend/internal/configstore"
)

// Lab 2026-12-05: our own pull made the cEdge emit a config trap, the trap
// hinted another pull, and the loop ran once a minute per device. A change
// reported inside one of our sessions' echo window is a self-echo: counted,
// never another check; a change after the window still schedules one.
func TestHintChangeIgnoresTheEchoOfOurOwnSession(t *testing.T) {
	sf := hintFixture(t)
	k := stateKey{"acme", "edge-1-aa11"}
	start := sf.now
	end := start.Add(3 * time.Second)
	sf.syncer.eval.own.note(k, start, end)

	// The trap our read caused, arriving ~1 s after the session, and a relay
	// stamped a little before it (clock skew).
	if sf.syncer.HintChange("acme", "edge-1-aa11", "trap", end.Add(time.Second)) {
		t.Fatal("our own session's config trap scheduled another pull")
	}
	if sf.syncer.HintChange("acme", "EDGE-1", "syslog", start.Add(-5*time.Second)) {
		t.Fatal("a skewed echo scheduled another pull")
	}
	snap := sf.syncer.Metrics().Snapshot()
	if snap["hints:trap:self_echo"] != 1 || snap["hints:syslog:self_echo"] != 1 {
		t.Fatalf("hint counters = %v", snap)
	}
	// Another device is unaffected by edge-1's session.
	if !sf.syncer.HintChange("acme", "edge-2-bb22", "trap", end.Add(time.Second)) {
		t.Fatal("a session on edge-1 suppressed edge-2's change")
	}
	// A genuine change after the window earns a check.
	if !sf.syncer.HintChange("acme", "edge-1-aa11", "trap", end.Add(ownEchoAfter+time.Second)) {
		t.Fatal("a change after the echo window was ignored")
	}
}

// A backup capture is also our own session: Observe records it.
func TestBackupCaptureIsAnOwnSession(t *testing.T) {
	sf := hintFixture(t)
	at := sf.now
	sf.syncer.eval.Observe(t.Context(), configstore.CaptureEvent{
		Tenant: "acme", Device: configstore.Device{ID: "edge-1-aa11", TenantID: "acme"},
		CapturedAt: at, SHA: "x", Current: "hostname edge-1\n",
	})
	if !sf.syncer.eval.own.echoes(stateKey{"acme", "edge-1-aa11"}, at.Add(30*time.Second)) {
		t.Fatal("a change right after our backup capture was not attributed to it")
	}
	// Tenants never share sessions (§3a).
	if sf.syncer.eval.own.echoes(stateKey{"globex", "edge-1-aa11"}, at.Add(30*time.Second)) {
		t.Fatal("acme's session suppressed a globex change")
	}
}

func TestOwnSessionsAreBounded(t *testing.T) {
	var o ownSessions
	base := time.Unix(1_800_000_000, 0)
	for i := 0; i < maxOwnSessions+10; i++ {
		o.note(stateKey{"t", string(rune(i))}, base, base)
	}
	if len(o.m) > maxOwnSessions {
		t.Fatalf("own sessions grew to %d, cap %d", len(o.m), maxOwnSessions)
	}
	if o.echoes(stateKey{"t", "x"}, time.Time{}) {
		t.Fatal("a zero time must never be an echo")
	}
}
