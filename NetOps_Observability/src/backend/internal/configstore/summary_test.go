// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"testing"
	"time"
)

// summary_test.go — the fleet-wide capture summary the Data Protection page
// reads (newest success, newest failure, devices failing). The same assertions
// run against the Postgres store in summary_pg_test.go.

// seedCaptureFleet writes three devices across two tenants:
//
//	acme/d1   ok 09:00, ok 11:00 (unchanged re-stamp)   → healthy
//	acme/d2   ok 08:00, failed 12:00                     → failing (newest failed)
//	globex/d1 failed 10:00, ok 10:30                     → healthy (recovered)
func seedCaptureFleet(t *testing.T, s Store, at time.Time) {
	t.Helper()
	ctx := context.Background()
	put := func(tenant, device, seed string, when time.Time, ok bool) {
		v := Version{TenantID: tenant, DeviceID: device, CapturedAt: when, Drift: DriftUnknown, Vendor: string(VendorCisco)}
		if ok {
			v.SHA, v.Status = SHA256Hex(seed), StatusOK
			v.SizeBytes, v.BlobRef = int64(len(seed)), tenant+"/"+device+"/"+SHA256Hex(seed)
		} else {
			v.SHA, v.Status, v.Error = failureSHA(device, when), StatusFailed, "unreachable"
		}
		if err := s.Put(ctx, tenant, false, v); err != nil {
			t.Fatalf("Put %s/%s: %v", tenant, device, err)
		}
	}
	put("acme", "d1", "cfg-1", at.Add(9*time.Hour), true)
	put("acme", "d1", "cfg-1b", at.Add(11*time.Hour), true)
	put("acme", "d2", "cfg-2", at.Add(8*time.Hour), true)
	put("acme", "d2", "", at.Add(12*time.Hour), false)
	put("globex", "d1", "", at.Add(10*time.Hour), false)
	put("globex", "d1", "cfg-3", at.Add(10*time.Hour+30*time.Minute), true)
}

func checkCaptureSummary(t *testing.T, s Store) {
	t.Helper()
	at := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	cs, ok := s.(captureSummarizer)
	if !ok {
		t.Fatalf("%T does not answer the capture summary", s)
	}
	empty, err := cs.CaptureSummary(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !empty.LastSuccess.IsZero() || !empty.LastFailure.IsZero() || empty.Devices != 0 || empty.DevicesFailing != 0 {
		t.Errorf("an empty register is all-never: %+v", empty)
	}
	seedCaptureFleet(t, s, at)
	got, err := cs.CaptureSummary(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastSuccess.Equal(at.Add(11 * time.Hour)) {
		t.Errorf("last success %v, want 11:00", got.LastSuccess)
	}
	if !got.LastFailure.Equal(at.Add(12 * time.Hour)) {
		t.Errorf("last failure %v, want 12:00", got.LastFailure)
	}
	if got.Devices != 3 || got.DevicesFailing != 1 {
		t.Errorf("devices=%d failing=%d, want 3 and 1 (a recovered device is not failing)", got.Devices, got.DevicesFailing)
	}
}

func TestCaptureSummaryFileStore(t *testing.T) {
	checkCaptureSummary(t, NewFileStore(""))
}

// A store that cannot answer is "not measured", never "never captured".
type storeWithoutSummary struct{ Store }

func TestManagerCaptureSummaryWithoutSupportIsNotMeasured(t *testing.T) {
	m := &Manager{deps: Deps{Store: storeWithoutSummary{Store: NewFileStore("")}}}
	if _, ok, err := m.CaptureSummary(context.Background()); ok || err != nil {
		t.Errorf("ok=%v err=%v, want ok=false and no error", ok, err)
	}
	var nilM *Manager
	if _, ok, err := nilM.CaptureSummary(context.Background()); ok || err == nil {
		t.Errorf("a disabled manager must say so: ok=%v err=%v", ok, err)
	}
	real := &Manager{deps: Deps{Store: NewFileStore("")}}
	if _, ok, err := real.CaptureSummary(context.Background()); !ok || err != nil {
		t.Errorf("the file store answers: ok=%v err=%v", ok, err)
	}
}
