// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package featureflags

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

var fixedSpecs = []Spec{
	{Env: "ALWAYS_TRUEONLY", Label: "always (true-only)", Apply: ApplyRestart, Fixed: true},
	{Env: "ALWAYS_UNLESSFALSE", Label: "always (on unless false)", Apply: ApplyLive, Semantics: OnUnlessFalse, Fixed: true},
	{Env: "ALWAYS_UNTOUCHED", Label: "always (nobody set it)", Apply: ApplyLive, Fixed: true},
	{Env: "STILL_A_SWITCH", Label: "switch", Apply: ApplyRestart},
}

func savedOff(envs ...string) *fakeStore {
	m := map[string]record{}
	for _, e := range envs {
		m[e] = record{Value: false, UpdatedBy: "ops", UpdatedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return &fakeStore{b: b}
}

// The matrix the plan asks for: saved on/off/none × install on/off/none. An
// always-on feature runs in every cell; a switch beside it is untouched.
func TestFixedRunsWhateverWasSavedOrInstalled(t *testing.T) {
	for _, saved := range []string{"on", "off", "none"} {
		for _, install := range []string{"true", "false", ""} {
			t.Run(saved+"/"+install, func(t *testing.T) {
				st := &fakeStore{}
				switch saved {
				case "on":
					st.b = []byte(`{"ALWAYS_TRUEONLY":{"value":true},"ALWAYS_UNLESSFALSE":{"value":true}}`)
				case "off":
					st = savedOff("ALWAYS_TRUEONLY", "ALWAYS_UNLESSFALSE")
				}
				env := newEnv("STILL_A_SWITCH", "false")
				if install != "" {
					env = newEnv("ALWAYS_TRUEONLY", install, "ALWAYS_UNLESSFALSE", install, "STILL_A_SWITCH", "false")
				}
				r := New(fixedSpecs, env, st)
				if err := r.Load(); err != nil {
					t.Fatal(err)
				}
				for _, e := range []string{"ALWAYS_TRUEONLY", "ALWAYS_UNLESSFALSE", "ALWAYS_UNTOUCHED"} {
					if v, _ := env.Lookup(e); v != "true" {
						t.Errorf("%s env = %q, want true", e, v)
					}
					s := get(t, r, e)
					if !s.Running || !s.Desired || s.RestartPending || s.Source == SourceConsole {
						t.Errorf("%s state = %+v", e, s)
					}
					if !r.Enabled(e) {
						t.Errorf("%s not enabled", e)
					}
				}
				if v, _ := env.Lookup("STILL_A_SWITCH"); v != "false" {
					t.Errorf("a real switch changed: %q", v)
				}
			})
		}
	}
}

// An unreadable store still leaves always-on features on, and reports nothing
// (what was saved is unknown).
func TestFixedSurvivesAnUnreadableStore(t *testing.T) {
	env := newEnv("ALWAYS_TRUEONLY", "false")
	r := New(fixedSpecs, env, &fakeStore{loadErr: errors.New("disk gone")})
	if err := r.Load(); err == nil {
		t.Fatal("want the load error reported")
	}
	if v, _ := env.Lookup("ALWAYS_TRUEONLY"); v != "true" {
		t.Errorf("env = %q", v)
	}
	called := 0
	if err := r.ReportOverrides(&fakeStore{}, func(Override) { called++ }); !errors.Is(err, ErrStoreUnread) || called != 0 {
		t.Errorf("ReportOverrides = %v, %d reports; want ErrStoreUnread and none", err, called)
	}
}

func TestFixedCannotBeSetOrSeeded(t *testing.T) {
	st := savedOff("ALWAYS_TRUEONLY")
	r := New(fixedSpecs, newEnv(), st)
	if err := r.Load(); err != nil {
		t.Fatal(err)
	}
	saves := st.saves
	for _, v := range []bool{false, true} {
		if _, _, err := r.Set("ALWAYS_TRUEONLY", v, "ALWAYS_TRUEONLY", "root", time.Now()); !errors.Is(err, ErrFixed) {
			t.Errorf("Set(%v) = %v, want ErrFixed", v, err)
		}
	}
	if _, err := r.Seed("ALWAYS_UNTOUCHED", false, "upgrade", time.Now()); !errors.Is(err, ErrFixed) {
		t.Errorf("Seed = %v, want ErrFixed", err)
	}
	if st.saves != saves {
		t.Error("a refused change wrote the store")
	}
	// The saved record is kept for a rollback.
	var m map[string]record
	if err := json.Unmarshal(st.b, &m); err != nil || m["ALWAYS_TRUEONLY"].UpdatedBy != "ops" {
		t.Errorf("saved record lost: %s (%v)", st.b, err)
	}
}

func TestOverridesAreReportedOnceAndSavedWinsOverInstall(t *testing.T) {
	// TRUEONLY: saved off (reported as console). UNLESSFALSE: install off
	// (reported as install). UNTOUCHED: nothing set (not reported). A saved
	// ON with an install OFF is not an override: the operator wanted it on.
	st := savedOff("ALWAYS_TRUEONLY")
	env := newEnv("ALWAYS_UNLESSFALSE", "false", "ALWAYS_TRUEONLY", "false")
	r := New(fixedSpecs, env, st)
	if err := r.Load(); err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(r.Overrides())
	want := fmt.Sprint([]Override{
		{Env: "ALWAYS_TRUEONLY", Label: "always (true-only)", From: SourceConsole, By: "ops", At: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)},
		{Env: "ALWAYS_UNLESSFALSE", Label: "always (on unless false)", From: SourceInstall},
	})
	if got != want {
		t.Fatalf("Overrides = %s\nwant %s", got, want)
	}

	notified := &fakeStore{}
	var reported []string
	report := func(o Override) { reported = append(reported, o.Env) }
	if err := r.ReportOverrides(notified, report); err != nil {
		t.Fatal(err)
	}
	if err := r.ReportOverrides(notified, report); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(reported) != "[ALWAYS_TRUEONLY ALWAYS_UNLESSFALSE]" {
		t.Errorf("reported %v, want each once", reported)
	}
	if notified.saves != 1 {
		t.Errorf("notified saved %d times, want 1 (nothing new the second time)", notified.saves)
	}

	on := &fakeStore{b: []byte(`{"ALWAYS_TRUEONLY":{"value":true}}`)}
	r2 := New(fixedSpecs, newEnv("ALWAYS_TRUEONLY", "false"), on)
	if err := r2.Load(); err != nil {
		t.Fatal(err)
	}
	if o := r2.Overrides(); len(o) != 0 {
		t.Errorf("saved on + install off reported as an override: %v", o)
	}
}

func TestReportOverridesNeverRepeatsOrGuesses(t *testing.T) {
	r := New(fixedSpecs, newEnv(), savedOff("ALWAYS_TRUEONLY"))
	if err := r.Load(); err != nil {
		t.Fatal(err)
	}
	called := 0
	count := func(Override) { called++ }
	// Unreadable notice store: say nothing rather than repeat on every start.
	if err := r.ReportOverrides(&fakeStore{loadErr: errors.New("x")}, count); err == nil || called != 0 {
		t.Errorf("unreadable notices: err %v, %d reports", err, called)
	}
	if err := r.ReportOverrides(&fakeStore{b: []byte("{not json")}, count); err == nil || called != 0 {
		t.Errorf("corrupt notices: err %v, %d reports", err, called)
	}
	// Already reported in an earlier release: quiet.
	if err := r.ReportOverrides(&fakeStore{b: []byte(`["ALWAYS_TRUEONLY"]`)}, count); err != nil || called != 0 {
		t.Errorf("already reported: err %v, %d reports", err, called)
	}
	// A failed save is returned; the report already went out.
	if err := r.ReportOverrides(&fakeStore{saveErr: errors.New("full")}, count); err == nil || called != 1 {
		t.Errorf("failed save: err %v, %d reports", err, called)
	}
	var nilReg *Registry
	if err := nilReg.ReportOverrides(&fakeStore{}, count); err != nil || nilReg.Overrides() != nil {
		t.Error("nil registry must be inert")
	}
}

func TestFixedSpecShapeIsEnforced(t *testing.T) {
	for _, bad := range []Spec{
		{Env: "A", Apply: ApplyLive, Fixed: true, Risky: true},
		{Env: "B", Apply: ApplyLive, Fixed: true, ConsoleOnly: true},
		{Env: "C", Apply: ApplyLive, Fixed: true, ConsoleOnly: true, Requires: "iris_model"},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%+v: want a panic", bad)
				}
			}()
			New([]Spec{bad}, newEnv(), &fakeStore{})
		}()
	}
}

// The platform table: what is always on, and NETCONF is gone.
func TestThePlatformAlwaysOnSet(t *testing.T) {
	want := map[string]bool{
		"ENABLE_SNMP_COLLECTION": true, "ENABLE_SNMP_METRICS": true, "ENABLE_GNMI_COLLECTION": true,
		"ENABLE_VENDOR_DETECTION": true, "ENABLE_TUNNEL_DISCOVERY": true, "ENABLE_SDWAN_OVERLAY": true,
		"ENABLE_VRF_COLLECTION": true, "FEATURE_NMS_INTEGRATIONS": true, "FEATURE_PROCESSORS": true,
		"FEATURE_ACTIVE_VERIFICATION": true,
	}
	for _, s := range PlatformSpecs() {
		if s.Env == "ENABLE_NETCONF_COLLECTION" {
			t.Error("NETCONF polling was removed (D3)")
		}
		if s.Fixed != want[s.Env] {
			t.Errorf("%s Fixed = %v, want %v", s.Env, s.Fixed, want[s.Env])
		}
		delete(want, s.Env)
	}
	if len(want) != 0 {
		t.Errorf("missing from the table: %v", want)
	}
	New(PlatformSpecs(), newEnv(), &fakeStore{}) // the shape rules hold
}
