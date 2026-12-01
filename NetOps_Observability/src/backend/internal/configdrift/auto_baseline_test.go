// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/configstore"
)

// auto_baseline_test.go — the drift verdict for the capture that became the
// device's AUTOMATIC golden baseline (owner decision 2026-12-01). It is in_sync,
// because it IS the baseline, and config_drift_state.golden_sha names it — so
// the inventory Sync column stops reading "No baseline" after the first backup.
// A change since the previous capture is still evidence and is still emitted.

func baselineEvent(ev configstore.CaptureEvent) configstore.CaptureEvent {
	ev.BaselineSet, ev.HasGolden, ev.Golden, ev.GoldenSHA = true, true, ev.Current, ev.SHA
	return ev
}

func TestTheCaptureThatSetsTheBaselineIsInSync(t *testing.T) {
	base := cfgText("edge-01")
	changed := cfgText("edge-02")

	cases := []struct {
		name        string
		ev          configstore.CaptureEvent
		wantChurn   bool
		wantEmitted bool
	}{
		{name: "first capture of a device", ev: baselineEvent(event("acme", "d1", base))},
		{name: "same as the previous capture", ev: baselineEvent(withPrevious(event("acme", "d1", base), base))},
		{
			name:      "differs from the previous capture (history from before the rule)",
			ev:        baselineEvent(withPrevious(event("acme", "d1", changed), base)),
			wantChurn: true, wantEmitted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			got := f.eval.Observe(context.Background(), tc.ev)
			if got.State != StateInSync {
				t.Fatalf("state = %q, want in_sync: the capture IS the baseline", got.State)
			}
			if churn := got.Added + got.Removed; tc.wantChurn != (churn > 0) {
				t.Fatalf("churn = +%d/-%d, want churn=%v", got.Added, got.Removed, tc.wantChurn)
			}
			st, ok, err := f.store.Get(context.Background(), "acme", false, "d1")
			if err != nil || !ok {
				t.Fatalf("state row missing: ok=%v err=%v", ok, err)
			}
			if st.State != StateInSync || st.GoldenSHA != tc.ev.SHA || st.LastSHA != tc.ev.SHA {
				t.Fatalf("stored state = %+v, want in_sync with golden_sha = this capture", st)
			}
			if tc.wantChurn != !st.ChangedAt.IsZero() {
				t.Fatalf("changed_at = %v, want set=%v", st.ChangedAt, tc.wantChurn)
			}
			recs := f.bus.records()
			if !tc.wantEmitted {
				if len(recs) != 0 {
					t.Fatalf("a baseline with no change since the previous capture emitted %d records", len(recs))
				}
				return
			}
			if len(recs) != 1 {
				t.Fatalf("a real change since the previous capture emitted %d records, want 1", len(recs))
			}
			// Asserted on the wire shape, so this test does not import the
			// security producer (security_lane_removability_test.go).
			raw, merr := json.Marshal(recs[0].Value)
			if merr != nil {
				t.Fatal(merr)
			}
			wire := string(raw)
			if !strings.Contains(wire, `"config-drift/`+StateChanged+`"`) || strings.Contains(wire, "config-drift/"+StateInSync) {
				t.Fatalf("the emitted record is not the `changed` finding: %s", wire)
			}
			if !strings.Contains(wire, "Device configuration drift (+") {
				t.Fatalf("the change summary is missing from the finding: %s", wire)
			}
		})
	}
}

// TestAutoBaselineEndToEnd wires the REAL capture manager to the REAL evaluator
// (the composition main.go makes): the first backup leaves the device in_sync
// with its golden named, on both the drift row and the version row.
func TestAutoBaselineEndToEnd(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	dev := configstore.Device{ID: "d1", Name: "acme-edge-01", Address: "10.0.0.9",
		Vendor: "Cisco IOS-XE", TenantID: "acme"}
	gw := &scriptGateway{out: "hostname edge-01\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n"}
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	mgr, err := configstore.New(configstore.Deps{
		Now:          func() time.Time { return now },
		Tenants:      func() []string { return []string{"acme"} },
		Devices:      func(string) []configstore.Device { return []configstore.Device{dev} },
		LookupDevice: func(string) (configstore.Device, bool) { return dev, true },
		Gateway:      gw, Sealer: plainSealer{}, Blobs: f.blobs, Store: f.vers,
		OnCapture: f.eval.Observe,
		Authz: func(http.ResponseWriter, *http.Request, configstore.Gate) (configstore.Principal, bool) {
			return configstore.Principal{}, false
		},
		WriteJSON:  testWriteJSON,
		WriteError: testWriteError,
		LogWarn:    func(string, map[string]any) {},
		LogError:   func(string, map[string]any) {},
		Scrub:      func(s string) string { return s },
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := mgr.Capture(ctx, dev, "acme", configstore.TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}
	st, ok, err := f.store.Get(ctx, "acme", false, "d1")
	if err != nil || !ok {
		t.Fatalf("no drift row: ok=%v err=%v", ok, err)
	}
	if st.State != StateInSync || st.GoldenSHA != v.SHA {
		t.Fatalf("drift row after the first backup = %+v, want in_sync with golden_sha %s", st, v.SHA)
	}
	row, err := f.vers.Get(ctx, "acme", false, "d1", v.SHA)
	if err != nil {
		t.Fatal(err)
	}
	if !row.Golden || !row.GoldenAuto || row.Drift != configstore.DriftInSync {
		t.Fatalf("version row = %+v, want the auto baseline stamped in_sync", row)
	}
	if n := len(f.bus.records()); n != 0 {
		t.Fatalf("a first backup emitted %d drift findings, want 0", n)
	}

	// The next backup with a change is measured against that baseline.
	now = now.Add(time.Hour)
	gw.out = "hostname edge-01\ninterface Gi0/0\n ip address 10.0.0.2 255.255.255.0\n"
	if _, err := mgr.Capture(ctx, dev, "acme", configstore.TriggerScheduled); err != nil {
		t.Fatal(err)
	}
	st, _, _ = f.store.Get(ctx, "acme", false, "d1")
	if st.State != StateDrifted || st.GoldenSHA != v.SHA {
		t.Fatalf("drift row after a change = %+v, want drifted against %s", st, v.SHA)
	}
}

type scriptGateway struct{ out string }

func (g *scriptGateway) Run(context.Context, configstore.Device, string, int64) (string, error) {
	return g.out, nil
}

// plainSealer matches memBlobs' "seal:" framing; tenant/field binding is the
// configstore fixture's concern, not this test's.
type plainSealer struct{}

func (plainSealer) Seal(_, _, plaintext string) (string, error) { return seal(plaintext), nil }
func (plainSealer) Open(_, _, sealed string) (string, error)    { return unseal(sealed) }
func (plainSealer) Active() bool                                { return true }
func (plainSealer) Marker() string                              { return "seal:" }
