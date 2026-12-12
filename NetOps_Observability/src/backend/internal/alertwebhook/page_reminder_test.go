// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertwebhook

// page_reminder_test.go — owner decision D4 (2026-12-12): while a `tier: page`
// condition stays firing, the phone is reminded every 30 minutes.
//
// In THIS layer (delivery, layer 2) the reminder is not new code: vmalert
// re-sends every still-firing alert on every evaluation (v1.101,
// `-rule.resendDelay` unset = 0), and the receiver's cool-down
// (VMALERT_WEBHOOK_COOLDOWN, install default 30m) admits the same firing
// alert again once per window. This file pins that behaviour as the layer-2
// reminder contract so a later change to the cool-down cannot silently turn a
// standing page into a one-shot. The external watchdog (layer 3) carries its
// own, independent reminder for when this layer is the thing that is down
// (scripts/stack-watchdog.sh, tests/test_watchdog_transitions.py).

import (
	"testing"
	"time"

	"netops/backend/notify"
)

func TestAStillFiringPageIsRemindedOncePerCooldown(t *testing.T) {
	p := newFakePusher()
	r := newHostRig(t, 30*time.Minute, p)

	postPage(t, r) // the page
	p.await(t, 1)

	// vmalert resends every evaluation (30 s): none of them may buzz inside
	// the window.
	for i := 0; i < 59; i++ {
		r.clock.advance(30 * time.Second)
		postPage(t, r)
	}
	p.quiet(t)

	// 30 minutes after the page: the first reminder, then silence again.
	r.clock.advance(30 * time.Second)
	postPage(t, r)
	got := p.await(t, 1)
	if got[0].Priority != notify.NtfyPriorityHigh {
		t.Fatalf("a reminder of a page must keep the page's priority, got %q", got[0].Priority)
	}
	postPage(t, r)
	p.quiet(t)

	// And again 30 minutes later: it keeps reminding while it keeps firing.
	r.clock.advance(30 * time.Minute)
	postPage(t, r)
	p.await(t, 1)
	waitForMetric(t, r.mx, `netops_alert_webhook_pushed_total{route="host_monitoring",tier="page"} 3`)
}
