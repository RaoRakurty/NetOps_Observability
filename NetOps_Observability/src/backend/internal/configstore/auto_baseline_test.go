// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

// auto_baseline_test.go — the AUTOMATIC golden baseline (owner decision
// 2026-12-01: "it should automatically set the first copy it backs up … also
// keep the manual option too").
//
// The rules proven here:
//   - a device with no golden gets its first successful capture as the baseline,
//     flagged golden_auto, audited once, and handed to the drift consumer as the
//     baseline (BaselineSet), so the verdict can be in_sync;
//   - later captures, identical or not, never move an automatic baseline;
//   - the operator's SetGolden always wins: it replaces an auto baseline and
//     clears the flag, and an auto baseline never replaces it — including when
//     the two race;
//   - a device that already had versions but no golden gets its baseline on its
//     NEXT capture — no older version is picked for it;
//   - a failure to set the baseline never fails the capture.

// goldenRows returns every golden row the scope can see for one device.
func goldenRows(t *testing.T, s Store, tenant, device string) []Version {
	t.Helper()
	rows, err := s.List(context.Background(), tenant, false, device)
	if err != nil {
		t.Fatal(err)
	}
	out := []Version{}
	for _, r := range rows {
		if r.Golden {
			out = append(out, r)
		}
	}
	return out
}

// forgetGolden puts a register into the pre-rule state: versions, no golden.
func forgetGolden(s *FileStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.rows {
		for i := range s.rows[k] {
			s.rows[k][i].Golden, s.rows[k][i].GoldenAuto = false, false
		}
	}
}

func (f *fixture) lastEvent(t *testing.T) CaptureEvent {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.captured) == 0 {
		t.Fatal("the drift consumer was never called")
	}
	return f.captured[len(f.captured)-1]
}

func countAction(acts []string, action string) int {
	n := 0
	for _, a := range acts {
		if a == action {
			n++
		}
	}
	return n
}

func TestFirstCaptureBecomesTheAutomaticBaseline(t *testing.T) {
	f := newFixture(t, nil)
	dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.gw.set("d1", sampleConfig("edge-01"))

	v, err := f.mgr.Capture(context.Background(), dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Golden || !v.GoldenAuto {
		t.Fatalf("the returned version is not the automatic baseline: %+v", v)
	}
	g, ok, err := f.store.Golden(context.Background(), "acme", false, "d1")
	if err != nil || !ok || g.SHA != v.SHA || !g.GoldenAuto {
		t.Fatalf("Golden() = %+v ok=%v err=%v, want the first capture, auto", g, ok, err)
	}
	ev := f.lastEvent(t)
	if !ev.BaselineSet || !ev.HasGolden || ev.GoldenSHA != v.SHA || ev.Golden != ev.Current {
		t.Fatalf("the drift consumer was not told this capture IS the baseline: set=%v has=%v golden=%s",
			ev.BaselineSet, ev.HasGolden, ev.GoldenSHA)
	}
	if ev.HasPrevious {
		t.Fatal("a first capture reported a previous version")
	}
	if n := countAction(f.auditActions(), "config_backup_auto_baseline"); n != 1 {
		t.Fatalf("auto baseline audited %d times, want 1", n)
	}
	f.mu.Lock()
	var detail map[string]any
	for _, a := range f.audits {
		if a["action"] == "config_backup_auto_baseline" {
			detail = a
		}
	}
	f.mu.Unlock()
	if detail["sha"] != v.SHA || detail["device"] != "d1" || detail["tenant"] != "acme" {
		t.Fatalf("auto baseline audit detail = %v", detail)
	}
}

func TestLaterCapturesNeverMoveTheAutomaticBaseline(t *testing.T) {
	f := newFixture(t, nil)
	dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
	ctx := context.Background()
	f.gw.set("d1", sampleConfig("edge-01"))
	v1, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}

	// Identical second capture: the unchanged path re-stamps the same row.
	f.now = f.now.Add(time.Hour)
	again, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}
	if again.SHA != v1.SHA || !again.Golden || !again.GoldenAuto {
		t.Fatalf("an identical capture lost the automatic baseline: %+v", again)
	}
	if ev := f.lastEvent(t); ev.BaselineSet || !ev.HasGolden || ev.GoldenSHA != v1.SHA {
		t.Fatalf("an identical capture re-announced the baseline: %+v", ev.BaselineSet)
	}

	// A changed capture is measured against the baseline, it does not become it.
	f.now = f.now.Add(time.Hour)
	f.gw.set("d1", sampleConfig("edge-02"))
	v2, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}
	if v2.Golden || v2.GoldenAuto {
		t.Fatalf("a changed capture became golden: %+v", v2)
	}
	if ev := f.lastEvent(t); ev.BaselineSet || ev.GoldenSHA != v1.SHA {
		t.Fatalf("the changed capture was not measured against the baseline: %+v", ev.GoldenSHA)
	}
	gs := goldenRows(t, f.store, "acme", "d1")
	if len(gs) != 1 || gs[0].SHA != v1.SHA || !gs[0].GoldenAuto {
		t.Fatalf("golden rows = %+v, want exactly the first capture, auto", gs)
	}
	if n := countAction(f.auditActions(), "config_backup_auto_baseline"); n != 1 {
		t.Fatalf("auto baseline audited %d times over three captures, want 1", n)
	}
}

func TestManualGoldenReplacesTheAutomaticBaselineAndClearsTheFlag(t *testing.T) {
	f := newFixture(t, nil)
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.principal = Principal{Tenant: "acme", Subject: "ops@acme"}
	shas := seedVersions(t, f, "d1", "acme", 2) // shas[0] is the auto baseline
	ctx := context.Background()

	w := f.do(http.MethodPost, "/api/devices/d1/config/golden", `{"sha":"`+shas[1]+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST golden = %d: %s", w.Code, w.Body)
	}
	if body := f.decode(w); body["golden_sha"] != shas[1] || body["golden_auto"] != false {
		t.Fatalf("POST golden body = %v", body)
	}
	gs := goldenRows(t, f.store, "acme", "d1")
	if len(gs) != 1 || gs[0].SHA != shas[1] || gs[0].GoldenAuto {
		t.Fatalf("golden rows = %+v, want exactly the operator's choice, not auto", gs)
	}
	old, err := f.store.Get(ctx, "acme", false, "d1", shas[0])
	if err != nil || old.Golden || old.GoldenAuto {
		t.Fatalf("the replaced auto baseline kept a mark: %+v err=%v", old, err)
	}

	// Confirming the version that WAS the auto baseline makes it a manual one.
	f2 := newFixture(t, nil)
	f2.addDevice("d1", "acme", "Cisco IOS-XE")
	s2 := seedVersions(t, f2, "d1", "acme", 1)
	if err := f2.store.SetGolden(ctx, "acme", false, "d1", s2[0]); err != nil {
		t.Fatal(err)
	}
	if g, ok, _ := f2.store.Golden(ctx, "acme", false, "d1"); !ok || g.SHA != s2[0] || g.GoldenAuto {
		t.Fatalf("confirming the auto baseline left it automatic: %+v", g)
	}
}

func TestAutomaticBaselineNeverOverridesAManualGolden(t *testing.T) {
	f := newFixture(t, nil)
	dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
	ctx := context.Background()
	shas := seedVersions(t, f, "d1", "acme", 2)
	if err := f.store.SetGolden(ctx, "acme", false, "d1", shas[1]); err != nil {
		t.Fatal(err)
	}
	before := len(f.auditActions())

	// Store level: refused, and nothing changed.
	set, err := f.store.SetAutoGolden(ctx, "acme", false, "d1", shas[0])
	if err != nil || set {
		t.Fatalf("SetAutoGolden over a manual golden = (%v, %v), want (false, nil)", set, err)
	}
	// Capture level: a new version is measured against the operator's choice.
	f.now = f.now.Add(time.Hour)
	f.gw.set("d1", sampleConfig("edge-new"))
	v, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}
	if v.Golden {
		t.Fatalf("a capture took the golden from the operator: %+v", v)
	}
	if ev := f.lastEvent(t); ev.BaselineSet || ev.GoldenSHA != shas[1] {
		t.Fatalf("drift was not measured against the operator's golden: %s", ev.GoldenSHA)
	}
	gs := goldenRows(t, f.store, "acme", "d1")
	if len(gs) != 1 || gs[0].SHA != shas[1] || gs[0].GoldenAuto {
		t.Fatalf("golden rows = %+v, want the operator's choice untouched", gs)
	}
	if n := countAction(f.auditActions()[before:], "config_backup_auto_baseline"); n != 0 {
		t.Fatalf("an automatic baseline was audited over a manual golden (%d)", n)
	}
}

// TestADeviceWithHistoryButNoGoldenGetsItsNextCapture — the lab's cEDGE-40
// shape: successful versions from before the rule, no golden. Nothing old is
// picked; the next successful capture becomes the baseline.
func TestADeviceWithHistoryButNoGoldenGetsItsNextCapture(t *testing.T) {
	ctx := context.Background()

	t.Run("changed configuration", func(t *testing.T) {
		f := newFixture(t, nil)
		dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
		f.gw.set("d1", sampleConfig("edge-before-the-rule"))
		old, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
		if err != nil {
			t.Fatal(err)
		}
		forgetGolden(f.store)
		f.now = f.now.Add(time.Hour)
		f.gw.set("d1", sampleConfig("edge-01"))
		v, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
		if err != nil {
			t.Fatal(err)
		}
		gs := goldenRows(t, f.store, "acme", "d1")
		if len(gs) != 1 || gs[0].SHA != v.SHA || !gs[0].GoldenAuto || gs[0].SHA == old.SHA {
			t.Fatalf("golden rows = %+v, want the NEW capture (%s), auto", gs, v.SHA)
		}
		ev := f.lastEvent(t)
		if !ev.BaselineSet || !ev.HasPrevious || ev.PreviousSHA != old.SHA {
			t.Fatalf("event = set:%v prev:%v %s, want a baseline-setting capture with its previous",
				ev.BaselineSet, ev.HasPrevious, ev.PreviousSHA)
		}
	})

	t.Run("unchanged configuration", func(t *testing.T) {
		f := newFixture(t, nil)
		dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
		f.gw.set("d1", sampleConfig("edge-01"))
		first, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
		if err != nil {
			t.Fatal(err)
		}
		forgetGolden(f.store) // the version exists, the golden does not

		f.now = f.now.Add(time.Hour)
		again, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
		if err != nil {
			t.Fatal(err)
		}
		if again.SHA != first.SHA || !again.Golden || !again.GoldenAuto {
			t.Fatalf("the next (identical) capture did not become the baseline: %+v", again)
		}
		if ev := f.lastEvent(t); !ev.BaselineSet || ev.GoldenSHA != first.SHA {
			t.Fatalf("event = %+v", ev.BaselineSet)
		}
	})
}

// racingStore lets an "operator" win the race: its SetAutoGolden first runs the
// manual SetGolden, then the real conditional set.
type racingStore struct {
	*FileStore
	manualSHA string
	autoErr   error
}

func (r *racingStore) SetAutoGolden(ctx context.Context, tenant string, cross bool, deviceID, sha string) (bool, error) {
	if r.autoErr != nil {
		return false, r.autoErr
	}
	if r.manualSHA != "" {
		if err := r.SetGolden(ctx, tenant, cross, deviceID, r.manualSHA); err != nil {
			return false, err
		}
	}
	return r.FileStore.SetAutoGolden(ctx, tenant, cross, deviceID, sha)
}

func TestCaptureThatLosesTheRaceUsesTheOperatorsBaseline(t *testing.T) {
	ctx := context.Background()
	rs := &racingStore{FileStore: NewFileStore("")}
	f := newFixture(t, func(d *Deps) { d.Store = rs })
	f.store = rs.FileStore
	dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.gw.set("d1", sampleConfig("edge-chosen"))
	chosen, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}
	forgetGolden(rs.FileStore)
	auditsBefore := len(f.auditActions())
	rs.manualSHA = chosen.SHA // the operator clicks while the next capture runs
	f.now = f.now.Add(time.Hour)

	f.gw.set("d1", sampleConfig("edge-01"))
	v, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}
	if v.Golden || v.GoldenAuto {
		t.Fatalf("the capture claimed a baseline it lost: %+v", v)
	}
	ev := f.lastEvent(t)
	if ev.BaselineSet || !ev.HasGolden || ev.GoldenSHA != chosen.SHA {
		t.Fatalf("drift not measured against the operator's choice: set=%v golden=%s", ev.BaselineSet, ev.GoldenSHA)
	}
	gs := goldenRows(t, rs, "acme", "d1")
	if len(gs) != 1 || gs[0].SHA != chosen.SHA || gs[0].GoldenAuto {
		t.Fatalf("golden rows = %+v", gs)
	}
	if n := countAction(f.auditActions()[auditsBefore:], "config_backup_auto_baseline"); n != 0 {
		t.Fatalf("a lost race was audited as an automatic baseline (%d)", n)
	}
}

func TestAutoBaselineFailureDoesNotFailTheCapture(t *testing.T) {
	rs := &racingStore{FileStore: NewFileStore(""), autoErr: errors.New("database unavailable")}
	var warned []string
	var mu sync.Mutex
	f := newFixture(t, func(d *Deps) {
		d.Store = rs
		d.LogWarn = func(msg string, _ map[string]any) {
			mu.Lock()
			warned = append(warned, msg)
			mu.Unlock()
		}
	})
	dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.gw.set("d1", sampleConfig("edge-01"))
	v, err := f.mgr.Capture(context.Background(), dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatalf("an auto-baseline failure failed the capture: %v", err)
	}
	if v.Golden {
		t.Fatalf("a failed auto baseline was reported as set: %+v", v)
	}
	if ev := f.lastEvent(t); ev.BaselineSet || ev.HasGolden {
		t.Fatalf("event claims a baseline that was never set: %+v", ev.BaselineSet)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(warned) == 0 {
		t.Fatal("the auto-baseline failure was silent (§10)")
	}
	if n := countAction(f.auditActions(), "config_backup_auto_baseline"); n != 0 {
		t.Fatal("a failed auto baseline was audited as set")
	}
}

// TestConcurrentManualAndAutoGoldenOnFileStore: whatever order the two land in,
// the operator's choice is THE golden and it is not marked automatic. Run under
// -race in CI.
func TestConcurrentManualAndAutoGoldenOnFileStore(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 200; i++ {
		s := NewFileStore("")
		auto := seedRow(t, s, "acme", "d1", "captured", at)
		manual := seedRow(t, s, "acme", "d1", "chosen", at.Add(-time.Hour))
		start := make(chan struct{})
		var wg sync.WaitGroup
		var autoErr, manErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, autoErr = s.SetAutoGolden(ctx, "acme", false, "d1", auto.SHA)
		}()
		go func() {
			defer wg.Done()
			<-start
			manErr = s.SetGolden(ctx, "acme", false, "d1", manual.SHA)
		}()
		close(start)
		wg.Wait()
		if autoErr != nil || manErr != nil {
			t.Fatalf("iteration %d: auto=%v manual=%v", i, autoErr, manErr)
		}
		gs := goldenRows(t, s, "acme", "d1")
		if len(gs) != 1 || gs[0].SHA != manual.SHA || gs[0].GoldenAuto {
			t.Fatalf("iteration %d: golden rows = %+v, want only the manual choice", i, gs)
		}
	}
}

func TestSetAutoGoldenRefusals(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC)
	s := NewFileStore("")
	own := seedRow(t, s, "acme", "d1", "acme-cfg", at)
	foreign := seedRow(t, s, "globex", "d2", "globex-cfg", at)
	failed := Version{TenantID: "acme", DeviceID: "d1", SHA: failureSHA("d1", at), CapturedAt: at,
		Status: StatusFailed, Error: "unreachable"}
	if err := s.Put(ctx, "acme", false, failed); err != nil {
		t.Fatal(err)
	}

	if _, err := s.SetAutoGolden(ctx, "acme", false, "d2", foreign.SHA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant SetAutoGolden = %v, want ErrNotFound", err)
	}
	if g, _ := s.Get(ctx, "globex", false, "d2", foreign.SHA); g.Golden {
		t.Fatal("a refused cross-tenant auto baseline still marked the row")
	}
	if _, err := s.SetAutoGolden(ctx, "acme", false, "d1", failed.SHA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetAutoGolden on a failed capture = %v, want ErrNotFound", err)
	}
	if _, err := s.SetAutoGolden(ctx, "acme", false, "d1", SHA256Hex("absent")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetAutoGolden on an absent sha = %v, want ErrNotFound", err)
	}
	if gs := goldenRows(t, s, "acme", "d1"); len(gs) != 0 {
		t.Fatalf("a refusal changed the golden: %+v", gs)
	}

	// The same device id in another tenant, with ITS golden, does not count as
	// this tenant's golden.
	collide := seedRow(t, s, "globex", "d1", "globex-same-id", at)
	if err := s.SetGolden(ctx, "globex", false, "d1", collide.SHA); err != nil {
		t.Fatal(err)
	}
	set, err := s.SetAutoGolden(ctx, "acme", false, "d1", own.SHA)
	if err != nil || !set {
		t.Fatalf("another tenant's golden blocked this tenant's baseline: (%v, %v)", set, err)
	}
	if g, ok, _ := s.Golden(ctx, "globex", false, "d1"); !ok || g.SHA != collide.SHA || g.GoldenAuto {
		t.Fatalf("tenant acme's auto baseline touched globex's golden: %+v", g)
	}
}

func TestAutomaticBaselineSurvivesARegisterReload(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/config_backup_versions.json"
	s := NewFileStore(path)
	v := seedRow(t, s, "acme", "d1", "cfg", time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC))
	if set, err := s.SetAutoGolden(ctx, "acme", false, "d1", v.SHA); err != nil || !set {
		t.Fatalf("SetAutoGolden = (%v, %v)", set, err)
	}
	g, ok, err := NewFileStore(path).Golden(ctx, "acme", false, "d1")
	if err != nil || !ok || g.SHA != v.SHA || !g.GoldenAuto {
		t.Fatalf("after reload Golden() = %+v ok=%v err=%v, want the auto baseline", g, ok, err)
	}
}

// TestAStaleCopyCannotRemarkAMovedBaseline: the unchanged-capture path writes a
// copy of the row it read before the write. If the operator moved the baseline
// in between, that copy must not put the mark back (two goldens, the operator's
// choice shadowed).
func TestAStaleCopyCannotRemarkAMovedBaseline(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC)
	s := NewFileStore("")
	a := seedRow(t, s, "acme", "d1", "cfg-a", at)
	b := seedRow(t, s, "acme", "d1", "cfg-b", at.Add(-time.Hour))
	if set, err := s.SetAutoGolden(ctx, "acme", false, "d1", a.SHA); err != nil || !set {
		t.Fatalf("SetAutoGolden = (%v, %v)", set, err)
	}
	stale, err := s.Get(ctx, "acme", false, "d1", a.SHA)
	if err != nil || !stale.Golden {
		t.Fatalf("stale copy = %+v err=%v", stale, err)
	}
	if err := s.SetGolden(ctx, "acme", false, "d1", b.SHA); err != nil {
		t.Fatal(err)
	}
	stale.CapturedAt = at.Add(time.Hour)
	if err := s.Put(ctx, "acme", false, stale); err != nil {
		t.Fatal(err)
	}
	gs := goldenRows(t, s, "acme", "d1")
	if len(gs) != 1 || gs[0].SHA != b.SHA || gs[0].GoldenAuto {
		t.Fatalf("golden rows = %+v, want only the operator's choice", gs)
	}
}

func TestVersionsListCarriesGoldenAuto(t *testing.T) {
	f := newFixture(t, nil)
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.principal = Principal{Tenant: "acme", Subject: "ops@acme"}
	shas := seedVersions(t, f, "d1", "acme", 2)

	body := f.decode(f.do(http.MethodGet, "/api/devices/d1/config/versions", ""))
	if body["golden_sha"] != shas[0] || body["golden_auto"] != true {
		t.Fatalf("golden_sha=%v golden_auto=%v, want %s and true", body["golden_sha"], body["golden_auto"], shas[0])
	}
	items := body["items"].([]any)
	for _, it := range items {
		row := it.(map[string]any)
		auto, present := row["golden_auto"]
		if !present {
			t.Fatalf("item is missing golden_auto: %v", row)
		}
		if want := row["sha"] == shas[0]; auto != want {
			t.Fatalf("item %v golden_auto = %v, want %v", row["sha"], auto, want)
		}
	}
	text := f.decode(f.do(http.MethodGet, "/api/devices/d1/config/versions/"+shas[0], ""))
	if text["golden"] != true || text["golden_auto"] != true {
		t.Fatalf("version text golden=%v golden_auto=%v", text["golden"], text["golden_auto"])
	}

	if w := f.do(http.MethodPost, "/api/devices/d1/config/golden", `{"sha":"`+shas[1]+`"}`); w.Code != http.StatusOK {
		t.Fatalf("POST golden = %d", w.Code)
	}
	body = f.decode(f.do(http.MethodGet, "/api/devices/d1/config/versions", ""))
	if body["golden_sha"] != shas[1] || body["golden_auto"] != false {
		t.Fatalf("after a manual choice golden_sha=%v golden_auto=%v", body["golden_sha"], body["golden_auto"])
	}
}
