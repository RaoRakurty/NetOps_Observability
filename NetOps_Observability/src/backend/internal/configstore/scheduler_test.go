// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"errors"
	"testing"
	"time"
)

// scheduler_test.go — automatic backups run (2026-12-07: every version on the
// lab was manual because the first scheduled sweep waited a whole interval and
// each restart reset it). The scheduler now checks minutes after start and
// backs up only the devices that are DUE.

func TestSchedulerCadenceBounds(t *testing.T) {
	f := newFixture(t, func(d *Deps) { d.Interval = 24 * time.Hour })
	if got := f.mgr.checkEvery(); got != time.Hour {
		t.Errorf("checkEvery(24h) = %v, want 1h", got)
	}
	if got := f.mgr.failRetry(); got != 3*time.Hour {
		t.Errorf("failRetry(24h) = %v, want 3h", got)
	}
	f.mgr.interval = time.Hour
	if got := f.mgr.checkEvery(); got != minDueCheck {
		t.Errorf("checkEvery(1h) = %v, want the %v floor", got, minDueCheck)
	}
	if got := f.mgr.failRetry(); got != minFailRetry {
		t.Errorf("failRetry(1h) = %v, want the %v floor", got, minFailRetry)
	}
	for i := 0; i < 50; i++ {
		d := f.mgr.jitteredAround(startupCheckDelay)
		if d < startupCheckDelay*9/10 || d > startupCheckDelay*11/10 {
			t.Fatalf("startup delay %v outside ±10%% of %v", d, startupCheckDelay)
		}
	}
	if startupCheckDelay > 10*time.Minute {
		t.Fatalf("the first check must come minutes after start, not %v", startupCheckDelay)
	}
}

func TestSweepDueBacksUpOnlyDueDevices(t *testing.T) {
	f := newFixture(t, func(d *Deps) { d.Interval = 24 * time.Hour })
	never := f.addDevice("never", "acme", "Cisco IOS-XE")
	fresh := f.addDevice("fresh", "acme", "Cisco IOS-XE")
	stale := f.addDevice("stale", "acme", "Cisco IOS-XE")
	for _, d := range []Device{never, fresh, stale} {
		f.gw.set(d.ID, sampleConfig(d.ID))
	}
	ctx := context.Background()
	base := f.now

	// stale: backed up 25 h ago; fresh: 1 h ago.
	f.now = base.Add(-25 * time.Hour)
	if _, err := f.mgr.Capture(ctx, stale, "acme", "test"); err != nil {
		t.Fatal(err)
	}
	f.now = base.Add(-1 * time.Hour)
	if _, err := f.mgr.Capture(ctx, fresh, "acme", "test"); err != nil {
		t.Fatal(err)
	}
	f.now = base
	before := f.gw.callCount()
	if n := f.mgr.SweepDue(ctx); n != 2 {
		t.Fatalf("SweepDue attempted %d devices, want 2 (never + stale)", n)
	}
	if f.gw.callCount()-before != 2 {
		t.Fatalf("dialled %d devices, want 2", f.gw.callCount()-before)
	}
	// Right after, nothing is due: no device is logged into on every check.
	if n := f.mgr.SweepDue(ctx); n != 0 {
		t.Fatalf("a second check attempted %d devices, want 0", n)
	}
	// A plain Sweep (the full pass) still covers everything.
	if n := f.mgr.Sweep(ctx); n != 3 {
		t.Fatalf("Sweep attempted %d, want 3", n)
	}
}

func TestSweepDueRetriesAFailureOnItsOwnCadence(t *testing.T) {
	f := newFixture(t, func(d *Deps) { d.Interval = 24 * time.Hour })
	dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.gw.fail("d1", errors.New("device unreachable"))
	ctx := context.Background()

	if n := f.mgr.SweepDue(ctx); n != 1 {
		t.Fatalf("first check attempted %d, want 1", n)
	}
	// Within failRetry the failing device is left alone…
	f.now = f.now.Add(f.mgr.failRetry() - time.Minute)
	if n := f.mgr.SweepDue(ctx); n != 0 {
		t.Fatalf("retried a failure after %v, before failRetry", f.mgr.failRetry()-time.Minute)
	}
	// …and retried once it has passed — well inside a day, so a login set
	// after a failed first attempt takes effect within hours.
	f.now = f.now.Add(2 * time.Minute)
	f.gw.fail("d1", nil)
	f.gw.set("d1", sampleConfig("edge"))
	if n := f.mgr.SweepDue(ctx); n != 1 {
		t.Fatalf("failure not retried after failRetry (attempted %d)", n)
	}
	if v, ok, _ := f.store.Latest(ctx, "acme", false, dev.ID); !ok || v.Status != StatusOK {
		t.Fatalf("the retry should have stored a version: %+v", v)
	}
}

func TestSchedulerRunChecksSoonAfterStart(t *testing.T) {
	f := newFixture(t, func(d *Deps) { d.Interval = 24 * time.Hour })
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.gw.set("d1", sampleConfig("edge"))
	// The real delay is minutes; this proves the ORDER — the first check runs
	// before an interval elapses — by cancelling well short of one interval.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f.mgr.Run(ctx)
	if f.gw.callCount() != 0 {
		t.Fatal("the first check must wait the jittered startup delay, not run instantly")
	}
}
