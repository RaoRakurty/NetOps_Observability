// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package exposure

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/vendorprofile"
)

// fakeGateway records every command it is asked to run.
type fakeGateway struct {
	mu          sync.Mutex
	family      string
	familyErr   error
	out         map[string]string
	err         error
	block       bool // wait for the context (a stuck device)
	calls       []string
	interactive []bool
	maxBytes    []int64
}

func (g *fakeGateway) Family(_ context.Context, _, _ string) (string, error) {
	return g.family, g.familyErr
}

func (g *fakeGateway) Run(ctx context.Context, _, _ string, command string, interactive bool, maxBytes int64) (string, error) {
	g.mu.Lock()
	g.calls = append(g.calls, command)
	g.interactive = append(g.interactive, interactive)
	g.maxBytes = append(g.maxBytes, maxBytes)
	g.mu.Unlock()
	if g.block {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if g.err != nil {
		return "", g.err
	}
	return g.out[command], nil
}

func (g *fakeGateway) count(cmd string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, c := range g.calls {
		if c == cmd {
			n++
		}
	}
	return n
}

type auditLog struct {
	mu  sync.Mutex
	evs []ShowAuditEvent
}

func (a *auditLog) record(e ShowAuditEvent) {
	a.mu.Lock()
	a.evs = append(a.evs, e)
	a.mu.Unlock()
}

func newRunner(t *testing.T, gw ShowGateway, enabled bool, audit *auditLog) *ShowRunner {
	t.Helper()
	deps := ShowDeps{Gateway: gw, Commands: vendorprofile.Default(), Enabled: func() bool { return enabled }}
	if audit != nil {
		deps.Audit = audit.record
	}
	r, err := NewShowRunner(deps)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// fakeCommands lets a test add an allowlist row the shipped profiles do not
// carry (an interactive family, a smuggled bad row).
type fakeCommands struct {
	rows        map[string]vendorprofile.AdvisoryShowCommand
	interactive map[string]string
}

func (f fakeCommands) AdvisoryShowCommand(id string) (vendorprofile.AdvisoryShowCommand, bool) {
	c, ok := f.rows[id]
	return c, ok
}

func (f fakeCommands) ConfigCaptureInteractive(family string) (bool, string) {
	s, ok := f.interactive[family]
	return ok, s
}

func TestShowRunnerRunsOnlyAllowlistedCommands(t *testing.T) {
	gw := &fakeGateway{family: "cisco", out: map[string]string{"show snmp user": "User name: a\n"}}
	audit := &auditLog{}
	r := newRunner(t, gw, true, audit)
	if _, err := r.Run(context.Background(), "acme", "d1", "show running-config"); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("raw command text as an id: %v", err)
	}
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.reload"); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("unknown id: %v", err)
	}
	if len(gw.calls) != 0 {
		t.Fatalf("a refused command reached the gateway: %v", gw.calls)
	}
	res, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user")
	if err != nil || res.Text != "User name: a\n" || res.Command != "show snmp user" {
		t.Fatalf("allowlisted run = %+v %v", res, err)
	}
	if gw.calls[0] != "show snmp user" || gw.interactive[0] {
		t.Fatalf("sent %q interactive=%v", gw.calls[0], gw.interactive[0])
	}
	if gw.maxBytes[0] != 65536+1 {
		t.Fatalf("output cap passed to the gateway = %d", gw.maxBytes[0])
	}
	// Audited: command id, device, tenant, outcome — and nothing that could
	// carry output.
	var ok bool
	for _, e := range audit.evs {
		if e.CommandID == "cisco.snmp-user" && e.Outcome == "ok" && e.DeviceID == "d1" && e.Tenant == "acme" {
			ok = true
		}
	}
	if !ok || len(audit.evs) != 3 {
		t.Fatalf("audit = %+v", audit.evs)
	}
}

func TestShowRunnerRefusesAFamilyTheRowDoesNotName(t *testing.T) {
	gw := &fakeGateway{family: "juniper"}
	r := newRunner(t, gw, true, nil)
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user"); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("a Cisco command for a Junos device: %v", err)
	}
	gw2 := &fakeGateway{familyErr: errors.New("device not in tenant")}
	r2 := newRunner(t, gw2, true, nil)
	if _, err := r2.Run(context.Background(), "acme", "foreign", "cisco.snmp-user"); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("an unresolvable device: %v", err)
	}
	if len(gw.calls)+len(gw2.calls) != 0 {
		t.Fatal("a refused run reached the gateway")
	}
}

func TestShowRunnerRevalidatesTheCommandAtRunTime(t *testing.T) {
	gw := &fakeGateway{family: "cisco"}
	cmds := fakeCommands{rows: map[string]vendorprofile.AdvisoryShowCommand{
		"x.bad": {ID: "x.bad", Command: "show running-config | redirect flash:x", Families: []string{"cisco"}},
		"x.cfg": {ID: "x.cfg", Command: "configure terminal", Families: []string{"cisco"}},
	}}
	r, err := NewShowRunner(ShowDeps{Gateway: gw, Commands: cmds, Enabled: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"x.bad", "x.cfg"} {
		if _, err := r.Run(context.Background(), "acme", "d1", id); !errors.Is(err, ErrShowRefused) {
			t.Errorf("%s: %v", id, err)
		}
	}
	if len(gw.calls) != 0 {
		t.Fatalf("an unsafe command reached the gateway: %v", gw.calls)
	}
}

func TestShowRunnerInteractiveFamilyGetsOnlyThePagerSuffix(t *testing.T) {
	gw := &fakeGateway{family: "viptela", out: map[string]string{"show version | nomore": "x\n"}}
	cmds := fakeCommands{
		rows:        map[string]vendorprofile.AdvisoryShowCommand{"v.ver": {ID: "v.ver", Command: "show version", Families: []string{"viptela"}}},
		interactive: map[string]string{"viptela": "| nomore"},
	}
	r, _ := NewShowRunner(ShowDeps{Gateway: gw, Commands: cmds, Enabled: func() bool { return true }})
	if _, err := r.Run(context.Background(), "acme", "v1", "v.ver"); err != nil {
		t.Fatal(err)
	}
	if gw.calls[0] != "show version | nomore" || !gw.interactive[0] {
		t.Fatalf("sent %q interactive=%v", gw.calls[0], gw.interactive[0])
	}
}

func TestShowRunnerIsBoundedByItsTimeout(t *testing.T) {
	gw := &fakeGateway{family: "cisco", block: true}
	audit := &auditLog{}
	r, _ := NewShowRunner(ShowDeps{Gateway: gw, Commands: vendorprofile.Default(), Enabled: func() bool { return true },
		Audit: audit.record, Options: ShowOptions{Timeout: 50 * time.Millisecond}})
	start := time.Now()
	_, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user")
	if err == nil || errors.Is(err, ErrShowRefused) || errors.Is(err, ErrShowDeferred) {
		t.Fatalf("a stuck device = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the timeout did not bound the run")
	}
	if len(audit.evs) != 1 || audit.evs[0].Outcome != "error" {
		t.Fatalf("audit = %+v", audit.evs)
	}
}

func TestShowRunnerOutputCapAndUnsupported(t *testing.T) {
	gw := &fakeGateway{family: "cisco", out: map[string]string{
		"show version | include operating mode": strings.Repeat("x", 5000), // row cap is 4096
		"show snmp user":                        "            ^\n% Invalid input detected at '^' marker.\n",
	}}
	audit := &auditLog{}
	r := newRunner(t, gw, true, audit)
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.version-operating-mode"); !errors.Is(err, ErrShowOverCap) {
		t.Fatalf("over cap: %v", err)
	}
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user"); !errors.Is(err, ErrShowUnsupported) {
		t.Fatalf("unsupported: %v", err)
	}
	// Definitive answers are cached for the cycle too.
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user"); !errors.Is(err, ErrShowUnsupported) || gw.count("show snmp user") != 1 {
		t.Fatalf("unsupported not cached: %v (%d runs)", err, gw.count("show snmp user"))
	}
	outs := map[string]bool{}
	for _, e := range audit.evs {
		outs[e.Outcome] = true
	}
	if !outs["over_cap"] || !outs["unsupported"] {
		t.Fatalf("audit outcomes = %v", outs)
	}
}

func TestShowRunnerRateLimits(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	gw := &fakeGateway{family: "cisco", out: map[string]string{}}
	r, _ := NewShowRunner(ShowDeps{Gateway: gw, Commands: vendorprofile.Default(), Enabled: func() bool { return true },
		Now: func() time.Time { return now }, Options: ShowOptions{MaxPerMinute: 2, MaxPerDevicePerCycle: 2}})
	ids := []string{"cisco.snmp-user", "cisco.ip-http-server-status", "cisco.version-operating-mode"}
	if _, err := r.Run(context.Background(), "acme", "d1", ids[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(context.Background(), "acme", "d1", ids[1]); err != nil {
		t.Fatal(err)
	}
	// Per-device cap (2 per cycle) — and the global rate (2/min) — both bite.
	if _, err := r.Run(context.Background(), "acme", "d1", ids[2]); !errors.Is(err, ErrShowDeferred) {
		t.Fatalf("third command on one device: %v", err)
	}
	if _, err := r.Run(context.Background(), "acme", "d2", ids[0]); !errors.Is(err, ErrShowDeferred) {
		t.Fatalf("third command in a minute: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := r.Run(context.Background(), "acme", "d2", ids[0]); err != nil {
		t.Fatalf("after the minute: %v", err)
	}
	if len(gw.calls) != 3 {
		t.Fatalf("gateway calls = %d", len(gw.calls))
	}
}

func TestShowRunnerDisabledRunsNothing(t *testing.T) {
	gw := &fakeGateway{family: "cisco"}
	r := newRunner(t, gw, false, nil)
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user"); !errors.Is(err, ErrShowDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if len(gw.calls) != 0 {
		t.Fatal("a disabled runner reached the gateway")
	}
	var nilRunner *ShowRunner
	if nilRunner.Enabled() {
		t.Fatal("nil runner reports enabled")
	}
}

func TestShowRunnerCacheCycles(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	gw := &fakeGateway{family: "cisco", out: map[string]string{"show snmp user": "User name: a\n"}}
	r, _ := NewShowRunner(ShowDeps{Gateway: gw, Commands: vendorprofile.Default(), Enabled: func() bool { return true },
		Now: func() time.Time { return now }, Options: ShowOptions{CacheTTL: time.Hour}})
	for i := 0; i < 3; i++ {
		if _, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user"); err != nil {
			t.Fatal(err)
		}
	}
	c0 := r.Cycle()
	now = now.Add(61 * time.Minute)
	if r.Cycle() == c0 {
		t.Fatal("cycle did not advance")
	}
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user"); err != nil {
		t.Fatal(err)
	}
	if n := gw.count("show snmp user"); n != 2 {
		t.Fatalf("runs = %d, want 2 (one per cycle)", n)
	}
	// Tenant is part of the cache key.
	if _, err := r.Run(context.Background(), "globex", "d1", "cisco.snmp-user"); err != nil || gw.count("show snmp user") != 3 {
		t.Fatalf("another tenant's same device id reused the cache (%d runs, %v)", gw.count("show snmp user"), err)
	}
}

func TestShowRunnerNoLoginIsRefusedNotRetried(t *testing.T) {
	gw := &fakeGateway{family: "cisco", err: errors.Join(ErrShowRefused, errors.New("no capture credentials configured"))}
	audit := &auditLog{}
	r := newRunner(t, gw, true, audit)
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user"); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("no login: %v", err)
	}
	// Not a back-off: the next command is attempted (and refused) again, and
	// the audit says refused, not error.
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.ip-http-server-status"); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("second: %v", err)
	}
	if len(audit.evs) != 2 || audit.evs[0].Outcome != "refused" {
		t.Fatalf("audit = %+v", audit.evs)
	}
}
