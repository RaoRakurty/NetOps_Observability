// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/featureflags"
	"netops/backend/internal/probercontrol"
)

type memEnv struct {
	mu sync.Mutex
	m  map[string]string
}

func (e *memEnv) Lookup(k string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.m[k]
	return v, ok
}

func (e *memEnv) Set(k, v string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.m[k] = v
	return nil
}

type memStore struct{ b []byte }

func (m *memStore) Load() ([]byte, error) {
	if m.b == nil {
		return nil, fmt.Errorf("absent: %w", os.ErrNotExist)
	}
	return m.b, nil
}
func (m *memStore) Save(b []byte) error { m.b = append([]byte(nil), b...); return nil }

// The spec table is the page's contract: every entry must be a flag the
// backend actually reads, none may be a CONTROL (a switch that could stop the
// boot or remove a protection), and none may be a flag another container
// reads (the api cannot apply it) UNLESS it is delivered to that container —
// today the prober's measurement switches (internal/probercontrol).
func TestFeatureSpecsAreReadAndSafe(t *testing.T) {
	forbidden := map[string]string{
		"FEATURE_SEALED_FIELDS":   "boot-fatal and turning it off stops encrypting",
		"AI_TOOLS_ALL_TENANTS":    "cross-tenant reach",
		"ENABLE_REPORT_SCHEDULER": "flag-gated log.Fatalf at start",
		"FEATURE_DEM":             "read by the prober container too, and not delivered",
		"FEATURE_STAMP_REFLECTOR": "read by the prober container, and not delivered",
		"ENABLE_FLOW_CORRELATION": "read by the correlation engine",
	}
	delivered := map[string]bool{}
	for _, env := range probercontrol.Delivered() {
		delivered[env] = true
	}
	onPage := map[string]featureflags.Spec{}
	for _, sp := range featureflags.PlatformSpecs() {
		onPage[sp.Env] = sp
	}
	// Every switch delivered to the prober is on the page, Live (the prober
	// applies it within a check), risky (ADR 0001: it sends test packets from
	// this server) and never console-only (the install value stays the
	// fallback for hand-made installs).
	for env := range delivered {
		sp, ok := onPage[env]
		if !ok {
			t.Errorf("%s is delivered to the prober but has no switch on the page", env)
			continue
		}
		if sp.Apply != featureflags.ApplyLive || !sp.Risky || sp.ConsoleOnly {
			t.Errorf("%s must be Live, Risky and not console-only: %+v", env, sp)
		}
	}
	src := readGoSources(t)
	seen := map[string]bool{}
	for _, sp := range featureflags.PlatformSpecs() {
		if why, bad := forbidden[sp.Env]; bad {
			t.Errorf("%s must not be on the Features page: %s", sp.Env, why)
		}
		if seen[sp.Env] {
			t.Errorf("duplicate %s", sp.Env)
		}
		seen[sp.Env] = true
		if !strings.Contains(src, `"`+sp.Env+`"`) {
			t.Errorf("%s is on the page but no backend code reads it", sp.Env)
		}
		if sp.Label == "" || sp.Help == "" || sp.Group == "" {
			t.Errorf("%s needs a label, a group and one line of help", sp.Env)
		}
		if sp.Apply != featureflags.ApplyLive && sp.Apply != featureflags.ApplyRestart {
			t.Errorf("%s has no apply class", sp.Env)
		}
	}
}

// The api's own collector pool must never run the prober's measurement
// collectors: Set writes a saved switch into the api's environment, so a pool
// that read FEATURE_TRACEROUTE / FEATURE_ACTIVE_PROBE would start a second,
// unprivileged vantage in the api the moment the page turned one on. The
// prober gates them through internal/probercontrol instead (Paths P2).
func TestAPIPoolNeverRunsProberMeasurement(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, name := range []string{"traceroute", "stamp-sender", "dem"} {
		if !strings.Contains(src, `pool.Enable("`+name+`", false)`) {
			t.Errorf("the api pool must pin %s off", name)
		}
		if strings.Contains(src, `pool.Enable("`+name+`", os.Getenv`) {
			t.Errorf("%s is still enabled from the environment somewhere in main.go", name)
		}
	}
	for _, gate := range []string{"probercontrol.EnvTraceroute", "probercontrol.EnvActiveProbe", "pool.Gate(name"} {
		if !strings.Contains(src, gate) {
			t.Errorf("the prober must gate its measurement collectors (missing %s)", gate)
		}
	}
}

// readGoSources concatenates the non-test Go files of the module.
func readGoSources(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	var walk func(dir string)
	walk = func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			p := dir + "/" + e.Name()
			switch {
			case e.IsDir():
				if e.Name() != "vendor" && e.Name() != "testdata" && !strings.HasPrefix(e.Name(), ".") {
					walk(p)
				}
			case strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") && p != "./internal/featureflags/specs.go":
				data, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				b.Write(data)
			}
		}
	}
	walk(".")
	return b.String()
}

type featureFixture struct {
	t     *testing.T
	ts    *httptest.Server
	s     *server
	env   *memEnv
	admin string
}

func newFeatureFixture(t *testing.T) *featureFixture {
	t.Helper()
	ts, s := newTestServerState(t)
	env := &memEnv{m: map[string]string{"ENABLE_LLDP_DISCOVERY": "true"}}
	s.features = featureflags.New(featureflags.PlatformSpecs(), env, &memStore{})
	if err := s.features.Load(); err != nil {
		t.Fatal(err)
	}
	s.restart = featureflags.NewRestartGate(5 * time.Minute)
	return &featureFixture{t: t, ts: ts, s: s, env: env, admin: login(t, ts, "admin", "Passw0rd!2345").Token}
}

func (f *featureFixture) call(method, path, token string, body any) (int, []byte) {
	return do(f.t, f.ts, method, path, token, body)
}

func (f *featureFixture) row(env string) map[string]any {
	f.t.Helper()
	st, b := f.call("GET", "/api/platform/features", f.admin, nil)
	if st != 200 {
		f.t.Fatalf("GET = %d %s", st, b)
	}
	var out struct {
		Features []map[string]any `json:"features"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		f.t.Fatal(err)
	}
	for _, r := range out.Features {
		if r["env"] == env {
			return r
		}
	}
	f.t.Fatalf("%s not listed", env)
	return nil
}

// Tenant and org admins hold full administration rights inside their scope;
// feature switches are platform-global, so they are refused (§3a.3).
func TestFeaturesAreOwnerOnly(t *testing.T) {
	f := newFeatureFixture(t)
	if st, b := f.call("POST", "/api/orgs", f.admin, map[string]any{"name": "Acme Corp"}); st != 201 {
		t.Fatalf("create org: %d %s", st, b)
	}
	if st, _ := f.call("POST", "/api/tenants", f.admin, map[string]any{"name": "Acme Prod", "org_id": "acme-corp"}); st != 201 {
		t.Fatal("create tenant")
	}
	for _, u := range []map[string]any{
		{"username": "orgboss", "password": "Passw0rd!2345", "role": "org-admin", "tenant_id": "acme-prod"},
		{"username": "tadmin", "password": "Passw0rd!2345", "role": "super-admin", "tenant_id": "acme-prod"},
	} {
		if st, _ := f.call("POST", "/api/users", f.admin, u); st != 201 {
			t.Fatal("create user")
		}
	}
	for _, who := range []string{"orgboss", "tadmin"} {
		tok := login(t, f.ts, who, "Passw0rd!2345").Token
		if st, _ := f.call("GET", "/api/platform/features", tok, nil); st != 403 {
			t.Errorf("%s GET = %d, want 403", who, st)
		}
		if st, _ := f.call("PUT", "/api/platform/features", tok, map[string]any{"env": "FEATURE_PORT_DOM", "value": true}); st != 403 {
			t.Errorf("%s PUT = %d, want 403", who, st)
		}
		if st, _ := f.call("POST", "/api/platform/restart", tok, nil); st != 403 {
			t.Errorf("%s restart = %d, want 403", who, st)
		}
		if st, _ := f.call("GET", "/api/platform/features?as_tenant=acme-prod", tok, nil); st != 403 {
			t.Errorf("%s as_tenant GET = %d, want 403", who, st)
		}
	}
	if v, _ := f.env.Lookup("FEATURE_PORT_DOM"); v == "true" {
		t.Fatal("a refused caller changed a feature")
	}
}

func TestFeatureChangesLiveRestartAckAndAudit(t *testing.T) {
	f := newFeatureFixture(t)
	if r := f.row("ENABLE_LLDP_DISCOVERY"); r["running"] != true || r["source"] != "install" {
		t.Fatalf("install value: %v", r)
	}
	// Live: in force immediately.
	if st, b := f.call("PUT", "/api/platform/features", f.admin, map[string]any{"env": "FEATURE_PORT_DOM", "value": true}); st != 200 {
		t.Fatalf("live PUT = %d %s", st, b)
	}
	if v, _ := f.env.Lookup("FEATURE_PORT_DOM"); v != "true" {
		t.Fatal("live flag not applied")
	}
	// Restart: desired, not running, and the page says so.
	if st, b := f.call("PUT", "/api/platform/features", f.admin, map[string]any{"env": "ENABLE_LLDP_DISCOVERY", "value": false}); st != 200 {
		t.Fatalf("restart PUT = %d %s", st, b)
	}
	if r := f.row("ENABLE_LLDP_DISCOVERY"); r["running"] != true || r["desired"] != false || r["restart_pending"] != true || r["source"] != "console" {
		t.Fatalf("restart-class change: %v", r)
	}
	// Risky: refused without the acknowledgement, accepted with it.
	if st, _ := f.call("PUT", "/api/platform/features", f.admin, map[string]any{"env": "FEATURE_DEVICE_SSH", "value": true}); st != 400 {
		t.Errorf("risky without ack = %d, want 400", st)
	}
	if st, _ := f.call("PUT", "/api/platform/features", f.admin, map[string]any{"env": "FEATURE_DEVICE_SSH", "value": true, "acknowledge": "FEATURE_DEVICE_SSH"}); st != 200 {
		t.Errorf("risky with ack = %d, want 200", st)
	}
	// Never on the page: a control, an unknown key, a malformed body.
	for _, body := range []map[string]any{
		{"env": "FEATURE_SEALED_FIELDS", "value": false},
		{"env": "NOT_A_FLAG", "value": true},
		{"env": "FEATURE_PORT_DOM"},
		{"env": "FEATURE_PORT_DOM", "value": "yes"},
		{"env": "FEATURE_PORT_DOM", "value": true, "extra": 1},
	} {
		if st, _ := f.call("PUT", "/api/platform/features", f.admin, body); st != 400 {
			t.Errorf("%v = %d, want 400", body, st)
		}
	}
	// Each accepted change wrote an audit row naming the flag, from and to.
	evs, err := f.s.audit.List("", true, auditQuery{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for _, e := range evs {
		if e.Detail["action"] == "feature_flag_set" && e.Status == 200 {
			found[fmt.Sprint(e.Detail["flag"])]++
			if _, ok := e.Detail["from"]; !ok {
				t.Errorf("audit row lacks from/to: %v", e.Detail)
			}
		}
	}
	for _, flag := range []string{"FEATURE_PORT_DOM", "ENABLE_LLDP_DISCOVERY", "FEATURE_DEVICE_SSH"} {
		if found[flag] != 1 {
			t.Errorf("audit rows for %s = %d, want 1 (%v)", flag, found[flag], found)
		}
	}
}

// Restart: refused when nothing supervises the process, then accepted once,
// then rate-limited; the request reaches Run's channel.
func TestPlatformRestartIsSupervisedAndRateLimited(t *testing.T) {
	f := newFeatureFixture(t)
	t.Setenv("CORRELIX_SUPERVISED", "")
	if st, _ := f.call("POST", "/api/platform/restart", f.admin, nil); st != 409 {
		t.Fatalf("unsupervised restart = %d, want 409", st)
	}
	t.Setenv("CORRELIX_SUPERVISED", "true")
	if st, _ := f.call("GET", "/api/platform/restart", f.admin, nil); st != 405 {
		t.Errorf("GET restart = %d, want 405", st)
	}
	if st, b := f.call("POST", "/api/platform/restart", f.admin, nil); st != 202 {
		t.Fatalf("restart = %d %s", st, b)
	}
	select {
	case <-f.s.restart.C:
	default:
		t.Fatal("the restart request did not reach Run")
	}
	if st, _ := f.call("POST", "/api/platform/restart", f.admin, nil); st != 429 {
		t.Errorf("second restart within five minutes = %d, want 429", st)
	}
}

// Features page removal step 1 (owner D1, 2026-12-09): an always-on feature is
// on whatever was saved or installed, is not on the page, cannot be switched,
// and an "off" that no longer applies is reported once — a log line and one
// audit row — and never again.
func TestAlwaysOnFeaturesRunAndAreReportedOnce(t *testing.T) {
	ts, s := newTestServerState(t)
	saved := &memStore{}
	saved.b = []byte(`{"ENABLE_SNMP_COLLECTION":{"value":false,"updated_by":"ops","updated_at":"2026-11-01T00:00:00Z"}}`)
	env := &memEnv{m: map[string]string{"FEATURE_PROCESSORS": "false", "ENABLE_LLDP_DISCOVERY": "false"}}
	s.features = featureflags.New(featureflags.PlatformSpecs(), env, saved)
	if err := s.features.Load(); err != nil {
		t.Fatal(err)
	}
	s.restart = featureflags.NewRestartGate(5 * time.Minute)
	admin := login(t, ts, "admin", "Passw0rd!2345").Token

	for _, flag := range []string{"ENABLE_SNMP_COLLECTION", "FEATURE_PROCESSORS", "ENABLE_VRF_COLLECTION"} {
		if v, _ := env.Lookup(flag); v != "true" {
			t.Errorf("%s = %q in the environment, want true", flag, v)
		}
		if st, b := do(t, ts, "PUT", "/api/platform/features", admin, map[string]any{"env": flag, "value": false}); st != 409 {
			t.Errorf("PUT %s off = %d %s, want 409", flag, st, b)
		}
	}
	// A switch that is still a switch keeps its install value.
	if v, _ := env.Lookup("ENABLE_LLDP_DISCOVERY"); v != "false" {
		t.Errorf("LLDP = %q, want the install value false", v)
	}
	st, b := do(t, ts, "GET", "/api/platform/features", admin, nil)
	if st != 200 {
		t.Fatalf("GET = %d %s", st, b)
	}
	for _, gone := range []string{"ENABLE_SNMP_COLLECTION", "FEATURE_PROCESSORS", "ENABLE_NETCONF_COLLECTION"} {
		if strings.Contains(string(b), `"`+gone+`"`) {
			t.Errorf("%s is still listed on the page", gone)
		}
	}
	if !strings.Contains(string(b), `"ENABLE_LLDP_DISCOVERY"`) {
		t.Error("a real switch disappeared from the page")
	}

	notified := &memStore{}
	s.reportAlwaysOn(notified)
	s.reportAlwaysOn(notified) // a second start says nothing new
	evs, err := s.audit.List("", true, auditQuery{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, e := range evs {
		if e.Detail["action"] == "feature_always_on" {
			got[fmt.Sprint(e.Detail["flag"])]++
			if e.Detail["to"] != true {
				t.Errorf("audit row: %v", e.Detail)
			}
		}
	}
	want := map[string]int{"ENABLE_SNMP_COLLECTION": 1, "FEATURE_PROCESSORS": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("always-on audit rows = %v, want %v", got, want)
	}
	// The operator's saved record is kept, so a rollback restores it.
	if !strings.Contains(string(saved.b), `"ENABLE_SNMP_COLLECTION"`) {
		t.Error("the saved record was deleted")
	}
}
