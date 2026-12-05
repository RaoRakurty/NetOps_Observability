// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package exposure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/cfgparse"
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

// fakeCommands lets a test add a shortcut row the shipped profiles do not
// carry (an interactive family, a smuggled bad row).
type fakeCommands struct {
	rows        map[string]vendorprofile.AdvisoryShowCommand
	interactive map[string]string
	dialects    map[string]string
}

func (f fakeCommands) AdvisoryShowCommand(id string) (vendorprofile.AdvisoryShowCommand, bool) {
	c, ok := f.rows[id]
	return c, ok
}

func (f fakeCommands) ConfigCaptureInteractive(family string) (bool, string) {
	s, ok := f.interactive[family]
	return ok, s
}

func (f fakeCommands) ConfigParseDialect(family string) (string, bool) {
	d, ok := f.dialects[family]
	return d, ok
}

func TestShowRunnerRunsOnlyKnownShortcuts(t *testing.T) {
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

// ── commands given as TEXT (owner 2026-12-03: any read-only show command) ────

var iosOnly = []cfgparse.Dialect{cfgparse.DialectIOS}

func TestShowRunnerRunCommandByText(t *testing.T) {
	const cmd = "show running-config | include ip http"
	gw := &fakeGateway{family: "cisco", out: map[string]string{cmd: "ip http server\n", "show snmp user": "User name: a\n"}}
	audit := &auditLog{}
	r := newRunner(t, gw, true, audit)
	res, err := r.RunCommand(context.Background(), "acme", "d1", cmd, iosOnly)
	if err != nil || res.Command != cmd || res.Family != "cisco" || res.Text != "ip http server\n" {
		t.Fatalf("text run = %+v %v", res, err)
	}
	if len(gw.calls) != 1 || gw.calls[0] != cmd || gw.interactive[0] {
		t.Fatalf("sent %v", gw.calls)
	}
	// The default output cap (64 KiB) — a text command has no per-row cap.
	if gw.maxBytes[0] != 64<<10+1 {
		t.Fatalf("output cap passed to the gateway = %d", gw.maxBytes[0])
	}
	// Cached per device per cycle, keyed by the command TEXT.
	if _, err := r.RunCommand(context.Background(), "acme", "d1", cmd, iosOnly); err != nil || gw.count(cmd) != 1 {
		t.Fatalf("second run not cached: %v (%d runs)", err, gw.count(cmd))
	}
	// A shortcut and the same text share one cache entry: one login.
	if _, err := r.Run(context.Background(), "acme", "d1", "cisco.snmp-user"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RunCommand(context.Background(), "acme", "d1", "show snmp user", iosOnly); err != nil || gw.count("show snmp user") != 1 {
		t.Fatalf("shortcut and text did not share the cache: %v (%d runs)", err, gw.count("show snmp user"))
	}
	// Audited with the command text and its stable hash — no id, no output.
	if len(audit.evs) != 2 {
		t.Fatalf("audit = %+v (cache hits are not runs)", audit.evs)
	}
	e := audit.evs[0]
	if e.Command != cmd || e.CommandHash != CommandHash(cmd) || len(e.CommandHash) != 64 || e.CommandID != "" ||
		e.Outcome != "ok" || e.DeviceID != "d1" || e.Tenant != "acme" {
		t.Fatalf("audit event = %+v", e)
	}
	// Stable (SHA-256 of the text, hex — computed here, never a committed
	// hash literal) and distinct per command.
	sum := sha256.Sum256([]byte(cmd))
	if h := CommandHash(cmd); h != hex.EncodeToString(sum[:]) || h == CommandHash("show snmp user") {
		t.Fatal("command hash is not stable and distinct")
	}
	if a := audit.evs[1]; a.CommandID != "cisco.snmp-user" || a.Command != "show snmp user" || a.CommandHash != CommandHash("show snmp user") {
		t.Fatalf("shortcut audit event = %+v", a)
	}
}

// TestShowRunnerRunCommandRevalidatesBeforeExecution — the validator runs
// again immediately before the command is sent, so text that never passed the
// predicate loader (a refactor, a smuggled value) still never reaches a device.
func TestShowRunnerRunCommandRevalidatesBeforeExecution(t *testing.T) {
	gw := &fakeGateway{family: "cisco"}
	audit := &auditLog{}
	r := newRunner(t, gw, true, audit)
	bad := []string{
		"conf t", "write mem", "copy run start", "reload", "show run ; reload",
		"show run | redirect flash:x", "show run | tee x", "show run | append x",
		"show run | include a | include b", "show tech-support", "show tech",
		"display diagnostic-information", "show version \"x\"", "show version\nreload", " show version", "show  version",
	}
	for _, cmd := range bad {
		if _, err := r.RunCommand(context.Background(), "acme", "d1", cmd, iosOnly); !errors.Is(err, ErrShowRefused) {
			t.Errorf("%q: %v", cmd, err)
		}
	}
	if len(gw.calls) != 0 {
		t.Fatalf("a refused command reached the gateway: %v", gw.calls)
	}
	if len(audit.evs) != len(bad) {
		t.Fatalf("audit = %d events, want one refusal per command", len(audit.evs))
	}
	for i, e := range audit.evs {
		if e.Outcome != "refused" || e.Command != bad[i] || e.CommandHash != CommandHash(bad[i]) {
			t.Errorf("audit[%d] = %+v", i, e)
		}
	}
}

func TestShowRunnerRunCommandRefusesAPlatformOutsideTheCheckGrammars(t *testing.T) {
	gw := &fakeGateway{family: "juniper"}
	r := newRunner(t, gw, true, nil)
	if _, err := r.RunCommand(context.Background(), "acme", "d1", "show snmp user", iosOnly); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("an IOS check on a Junos device: %v", err)
	}
	gw2 := &fakeGateway{family: "cisco"}
	r2 := newRunner(t, gw2, true, nil)
	if _, err := r2.RunCommand(context.Background(), "acme", "d1", "show snmp user", nil); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("no grammar at all must refuse (default-closed): %v", err)
	}
	// A family the registry gives no grammar is refused too.
	gw3 := &fakeGateway{family: "acme"}
	r3, _ := NewShowRunner(ShowDeps{Gateway: gw3, Commands: fakeCommands{}, Enabled: func() bool { return true }})
	if _, err := r3.RunCommand(context.Background(), "acme", "d1", "show snmp user", iosOnly); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("a family with no grammar: %v", err)
	}
	gw4 := &fakeGateway{familyErr: errors.New("device not in tenant")}
	r4 := newRunner(t, gw4, true, nil)
	if _, err := r4.RunCommand(context.Background(), "acme", "foreign", "show snmp user", iosOnly); !errors.Is(err, ErrShowRefused) {
		t.Fatalf("an unresolvable device: %v", err)
	}
	if len(gw.calls)+len(gw2.calls)+len(gw3.calls)+len(gw4.calls) != 0 {
		t.Fatal("a refused run reached the gateway")
	}
}

// TestShowRunnerRunCommandHasTheSameBounds — timeout, output cap, the
// platform-wide rate, the per-device count, the failure back-off, the
// disabled switch and the interactive pager suffix apply to text exactly as
// they do to a shortcut.
func TestShowRunnerRunCommandHasTheSameBounds(t *testing.T) {
	ctx := context.Background()
	t.Run("timeout", func(t *testing.T) {
		gw := &fakeGateway{family: "cisco", block: true}
		audit := &auditLog{}
		r, _ := NewShowRunner(ShowDeps{Gateway: gw, Commands: vendorprofile.Default(), Enabled: func() bool { return true },
			Audit: audit.record, Options: ShowOptions{Timeout: 50 * time.Millisecond}})
		start := time.Now()
		if _, err := r.RunCommand(ctx, "acme", "d1", "show snmp user", iosOnly); err == nil || errors.Is(err, ErrShowRefused) {
			t.Fatalf("a stuck device = %v", err)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("the timeout did not bound the run")
		}
		if len(audit.evs) != 1 || audit.evs[0].Outcome != "error" || audit.evs[0].Command != "show snmp user" {
			t.Fatalf("audit = %+v", audit.evs)
		}
		// Back-off: the next text command on the device is deferred, not run.
		if _, err := r.RunCommand(ctx, "acme", "d1", "show version", iosOnly); !errors.Is(err, ErrShowDeferred) || len(gw.calls) != 1 {
			t.Fatalf("during back-off: %v (%d calls)", err, len(gw.calls))
		}
	})
	t.Run("output cap and unsupported", func(t *testing.T) {
		gw := &fakeGateway{family: "cisco", out: map[string]string{
			"show running-config | section interface": strings.Repeat("x", 200),
			"show ip http server status":              "% Invalid input detected at '^' marker.\n",
		}}
		audit := &auditLog{}
		r, _ := NewShowRunner(ShowDeps{Gateway: gw, Commands: vendorprofile.Default(), Enabled: func() bool { return true },
			Audit: audit.record, Options: ShowOptions{DefaultOutputBytes: 100}})
		if _, err := r.RunCommand(ctx, "acme", "d1", "show running-config | section interface", iosOnly); !errors.Is(err, ErrShowOverCap) {
			t.Fatalf("over cap: %v", err)
		}
		if gw.maxBytes[0] != 101 {
			t.Fatalf("cap passed = %d", gw.maxBytes[0])
		}
		if _, err := r.RunCommand(ctx, "acme", "d1", "show ip http server status", iosOnly); !errors.Is(err, ErrShowUnsupported) {
			t.Fatalf("unsupported: %v", err)
		}
		if audit.evs[0].Outcome != "over_cap" || audit.evs[1].Outcome != "unsupported" {
			t.Fatalf("audit = %+v", audit.evs)
		}
	})
	t.Run("rate and per-device count", func(t *testing.T) {
		now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
		gw := &fakeGateway{family: "cisco", out: map[string]string{}}
		r, _ := NewShowRunner(ShowDeps{Gateway: gw, Commands: vendorprofile.Default(), Enabled: func() bool { return true },
			Now: func() time.Time { return now }, Options: ShowOptions{MaxPerMinute: 2, MaxPerDevicePerCycle: 2}})
		for _, c := range []string{"show snmp user", "show version"} {
			if _, err := r.RunCommand(ctx, "acme", "d1", c, iosOnly); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.RunCommand(ctx, "acme", "d1", "show clock", iosOnly); !errors.Is(err, ErrShowDeferred) {
			t.Fatalf("third command on one device: %v", err)
		}
		if _, err := r.RunCommand(ctx, "acme", "d2", "show clock", iosOnly); !errors.Is(err, ErrShowDeferred) {
			t.Fatalf("third command in a minute: %v", err)
		}
		now = now.Add(2 * time.Minute)
		if _, err := r.RunCommand(ctx, "acme", "d2", "show clock", iosOnly); err != nil {
			t.Fatalf("after the minute: %v", err)
		}
		if len(gw.calls) != 3 {
			t.Fatalf("gateway calls = %d", len(gw.calls))
		}
	})
	t.Run("disabled", func(t *testing.T) {
		gw := &fakeGateway{family: "cisco"}
		r := newRunner(t, gw, false, nil)
		if _, err := r.RunCommand(ctx, "acme", "d1", "show snmp user", iosOnly); !errors.Is(err, ErrShowDisabled) || len(gw.calls) != 0 {
			t.Fatalf("disabled: %v", err)
		}
	})
	t.Run("interactive pager suffix", func(t *testing.T) {
		gw := &fakeGateway{family: "viptela", out: map[string]string{"show version | nomore": "x\n"}}
		cmds := fakeCommands{interactive: map[string]string{"viptela": "| nomore"}, dialects: map[string]string{"viptela": "viptela-confd"}}
		r, _ := NewShowRunner(ShowDeps{Gateway: gw, Commands: cmds, Enabled: func() bool { return true }})
		res, err := r.RunCommand(ctx, "acme", "v1", "show version", []cfgparse.Dialect{cfgparse.DialectViptela})
		if err != nil || res.Command != "show version" {
			t.Fatalf("interactive = %+v %v", res, err)
		}
		if gw.calls[0] != "show version | nomore" || !gw.interactive[0] {
			t.Fatalf("sent %q interactive=%v", gw.calls[0], gw.interactive[0])
		}
	})
	t.Run("tenant is part of the cache key", func(t *testing.T) {
		gw := &fakeGateway{family: "cisco", out: map[string]string{"show snmp user": "User name: a\n"}}
		r := newRunner(t, gw, true, nil)
		for _, tenant := range []string{"acme", "globex"} {
			if _, err := r.RunCommand(ctx, tenant, "d1", "show snmp user", iosOnly); err != nil {
				t.Fatal(err)
			}
		}
		if gw.count("show snmp user") != 2 {
			t.Fatalf("another tenant's same device id reused the cache (%d runs)", gw.count("show snmp user"))
		}
	})
}
