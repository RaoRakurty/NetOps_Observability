// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// ── fixture ─────────────────────────────────────────────────────────────────

type sent struct {
	op     string // fire | resolve | notice
	tenant string
	msg    Message
}

type fakeDelivery struct {
	mu   sync.Mutex
	sent []sent
}

func (f *fakeDelivery) Fire(t string, m Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sent{"fire", t, m})
}
func (f *fakeDelivery) Update(t string, m Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sent{"update", t, m})
}
func (f *fakeDelivery) Resolve(t string, m Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sent{"resolve", t, m})
}
func (f *fakeDelivery) Notice(t string, m Message) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sent{"notice", t, m})
	return 1
}

func (f *fakeDelivery) take() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.sent
	f.sent = nil
	return out
}

// testRedact stands in for the production username masker (ai.RedactUsernames,
// wired by the composition root and exercised by the root routing test).
var testUserRe = regexp.MustCompile(`fixture-[a-z]+`)

func testRedact(s string) string { return testUserRe.ReplaceAllString(s, "***") }

type fx struct {
	t       *testing.T
	n       *Notifier
	store   *MemStore
	del     *fakeDelivery
	now     time.Time
	covered map[string]bool // device → inside a window
	tenants []string
}

func newFx(t *testing.T, tune func(*Config)) *fx {
	t.Helper()
	f := &fx{t: t, store: NewMemStore(), del: &fakeDelivery{}, covered: map[string]bool{},
		now:     time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		tenants: []string{"acme", "globex"}}
	cfg := Config{}
	if tune != nil {
		tune(&cfg)
	}
	n, err := New(Deps{
		Store: f.store, Delivery: f.del,
		Tenants: func() []string { return f.tenants },
		Covered: func(_, device, _, _ string, _ time.Time) bool { return f.covered[device] },
		Redact:  testRedact,
		Now:     func() time.Time { return f.now },
		Config:  cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.n = n
	return f
}

func (f *fx) observe(o Observation) {
	f.t.Helper()
	if o.Tenant == "" {
		o.Tenant = "acme"
	}
	if err := f.n.Observe(context.Background(), o); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) resolve(tenant, typ, subject string) {
	f.t.Helper()
	if err := f.n.Resolve(context.Background(), tenant, typ, subject, time.Time{}); err != nil {
		f.t.Fatal(err)
	}
}

// advance moves the clock and sweeps.
func (f *fx) advance(d time.Duration) []sent {
	f.now = f.now.Add(d)
	f.n.Tick(context.Background())
	return f.del.take()
}

func telnet(device string) Observation {
	return Observation{Type: "telnet_enabled", Subject: device + "|telnet", DeviceID: device, DeviceName: strings.ToUpper(device)}
}

func fires(ss []sent) []sent {
	out := []sent{}
	for _, s := range ss {
		if s.op == "fire" {
			out = append(out, s)
		}
	}
	return out
}

// ── tests ───────────────────────────────────────────────────────────────────

func TestRegistryContract(t *testing.T) {
	if err := validateRegistry(Registry()); err != nil {
		t.Fatal(err)
	}
	idx := newRegistryIndex()
	// The five security regressions are critical, immediate, held in windows.
	for _, id := range []string{"telnet_enabled", "http_without_tls_enabled", "snmp_default_or_rw_community_added", "logging_host_removed", "aaa_removed"} {
		ty, ok := idx[id]
		if !ok || ty.Severity != SevCritical || ty.Delivery != DeliverImmediate || !ty.Change {
			t.Errorf("%s = %+v, want a critical immediate change type", id, ty)
		}
	}
	// Owner-dropped types stay out of the registry.
	for _, id := range []string{"vlan_removed", "routing_protocol_changed", "copp_changed", "route_map_changed", "route_churn"} {
		if _, ok := idx[id]; ok {
			t.Errorf("%s is registered but the owner dropped it", id)
		}
	}
	// Escalation and producer severity are data.
	fw := idx["firewall_reported_threat"]
	if c := fw.ClassFor(false, ""); c.Severity != SevWarning {
		t.Errorf("blocked threat = %+v", c)
	}
	if c := fw.ClassFor(true, ""); c.Severity != SevCritical {
		t.Errorf("allowed threat = %+v", c)
	}
	h := idx["hardening_control_failing"]
	for sev, want := range map[string]Class{"critical": imm(SevCritical), "high": imm(SevWarning), "medium": dig(SevWarning), "low": shown(), "nonsense": dig(SevWarning)} {
		if got := h.ClassFor(false, sev); got != want {
			t.Errorf("hardening %s = %+v, want %+v", sev, got, want)
		}
	}
	// A broken registry is refused.
	bad := []ObservationType{{ID: "x", Category: CatAuth, Title: "x", Source: "x", Class: dig(SevCritical)}}
	if validateRegistry(bad) == nil {
		t.Error("a critical digest type was accepted")
	}
}

// One episode per (tenant, observation): repeats while open send nothing; the
// resolve closes the message; a later reopen is a NEW message.
func TestDedupOneEpisodeOpenToResolve(t *testing.T) {
	f := newFx(t, nil)
	for i := 0; i < 5; i++ {
		f.observe(telnet("edge-1"))
	}
	if got := f.advance(30 * time.Second); len(got) != 0 {
		t.Fatalf("sent inside the gather window: %+v", got)
	}
	got := f.advance(31 * time.Second)
	if fs := fires(got); len(fs) != 1 || fs[0].msg.Severity != SevCritical || fs[0].tenant != "acme" {
		t.Fatalf("first fire = %+v", got)
	}
	first := fires(got)[0].msg.ID
	f.observe(telnet("edge-1"))
	if got := f.advance(2 * time.Minute); len(got) != 0 {
		t.Fatalf("a repeat inside the open episode was re-sent: %+v", got)
	}
	f.resolve("acme", "telnet_enabled", "edge-1|telnet")
	got = f.del.take()
	if len(got) != 1 || got[0].op != "resolve" || got[0].msg.ID != first {
		t.Fatalf("resolve = %+v, want the same message id %s closed", got, first)
	}
	f.observe(telnet("edge-1"))
	got = f.advance(2 * time.Minute)
	if fs := fires(got); len(fs) != 1 || fs[0].msg.ID == first {
		t.Fatalf("reopen = %+v, want a new message", got)
	}
	if f.n.Metrics().Snapshot()["suppressed:duplicate"] != 5 {
		t.Fatalf("duplicates = %v", f.n.Metrics().Snapshot())
	}
}

// A regression fixed inside the gather window never goes out.
func TestResolvedInsideGatherIsDropped(t *testing.T) {
	f := newFx(t, nil)
	f.observe(telnet("edge-1"))
	f.resolve("acme", "telnet_enabled", "edge-1|telnet")
	if got := f.advance(5 * time.Minute); len(got) != 0 {
		t.Fatalf("sent a regression fixed inside the gather: %+v", got)
	}
}

// One change → one message listing every regression it introduced.
func TestOneMessagePerChange(t *testing.T) {
	f := newFx(t, nil)
	for _, ty := range []string{"telnet_enabled", "aaa_removed", "logging_host_removed"} {
		f.observe(Observation{Type: ty, Subject: "edge-1|" + ty, DeviceID: "edge-1", DeviceName: "EDGE-1", ChangeID: "chg-42", ByDeviceUser: true})
	}
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 {
		t.Fatalf("messages = %+v, want one for the change", got)
	}
	m := got[0].msg
	if m.Kind != KindChange || len(m.Lines) != 4 || !strings.Contains(m.Title, "3 security regressions") {
		t.Fatalf("change message = %+v", m)
	}
	if !strings.Contains(strings.Join(m.Lines, "\n"), deviceUserNote) {
		t.Fatalf("a change by a device user does not say so: %+v", m.Lines)
	}
	// The group message closes with its LAST member.
	f.resolve("acme", "telnet_enabled", "edge-1|telnet_enabled")
	f.resolve("acme", "aaa_removed", "edge-1|aaa_removed")
	if got := f.del.take(); len(got) != 0 {
		t.Fatalf("the change message closed while a regression is still open: %+v", got)
	}
	f.resolve("acme", "logging_host_removed", "edge-1|logging_host_removed")
	if got := f.del.take(); len(got) != 1 || got[0].op != "resolve" || got[0].msg.ID != m.ID {
		t.Fatalf("last resolve = %+v", got)
	}
}

// One advisory → one message listing its devices.
func TestOneMessagePerAdvisory(t *testing.T) {
	f := newFx(t, nil)
	for i := 0; i < 3; i++ {
		d := fmt.Sprintf("edge-%d", i)
		f.observe(Observation{Type: "psirt_advisory_exposed", Subject: "cisco-sa-1|" + d, DeviceID: d, DeviceName: d, AdvisoryID: "cisco-sa-1"})
	}
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 || got[0].msg.Kind != KindAdvisory || !strings.Contains(got[0].msg.Title, "affects 3 devices") {
		t.Fatalf("advisory messages = %+v", got)
	}
}

// The same control on N+ devices within the window is ONE fleet message, and a
// late arrival inside the fleet window folds into it.
func TestFleetGrouping(t *testing.T) {
	f := newFx(t, func(c *Config) { c.FleetThreshold = 3 })
	for i := 0; i < 4; i++ {
		f.observe(telnet(fmt.Sprintf("edge-%d", i)))
	}
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 || got[0].msg.Kind != KindFleet || !strings.Contains(got[0].msg.Title, "on 4 devices") {
		t.Fatalf("fleet = %+v", got)
	}
	f.observe(telnet("edge-9"))
	if got := f.advance(2 * time.Minute); len(got) != 0 {
		t.Fatalf("a late device inside the fleet window was sent separately: %+v", got)
	}
	// Past the fleet window a new device is its own message again.
	f.now = f.now.Add(15 * time.Minute)
	f.observe(telnet("edge-10"))
	if got := fires(f.advance(2 * time.Minute)); len(got) != 1 || got[0].msg.Kind != KindSingle {
		t.Fatalf("after the fleet window = %+v", got)
	}
	// Below the threshold: one message per device.
	g := newFx(t, func(c *Config) { c.FleetThreshold = 3 })
	g.observe(telnet("a"))
	g.observe(telnet("b"))
	if got := fires(g.advance(2 * time.Minute)); len(got) != 2 {
		t.Fatalf("below threshold = %+v", got)
	}
}

// More than three re-opens in 24 h is ONE flapping message; later flips are
// folded.
func TestFlapping(t *testing.T) {
	f := newFx(t, nil)
	var all []sent
	for i := 0; i < 7; i++ {
		f.observe(telnet("edge-1"))
		all = append(all, f.advance(2*time.Minute)...)
		f.resolve("acme", "telnet_enabled", "edge-1|telnet")
		all = append(all, f.del.take()...)
		f.now = f.now.Add(10 * time.Minute)
	}
	var fireN, flapN, resolveN int
	for _, s := range all {
		switch {
		case s.op == "fire":
			fireN++
		case s.op == "notice" && s.msg.Kind == KindFlapping:
			flapN++
		case s.op == "resolve":
			resolveN++
		}
	}
	// opens 1..4 (0..3 re-opens) are messages; the 5th open (4 re-opens) is
	// the one flapping note; opens 6 and 7 are folded.
	if fireN != 4 || resolveN != 4 || flapN != 1 {
		t.Fatalf("fire=%d resolve=%d flapping=%d (all=%+v)", fireN, resolveN, flapN, all)
	}
	// A quiet day ends it: the next open is a normal message again.
	f.now = f.now.Add(25 * time.Hour)
	f.observe(telnet("edge-1"))
	if got := fires(f.advance(2 * time.Minute)); len(got) != 1 {
		t.Fatalf("after a quiet day = %+v", got)
	}
}

// A change inside a maintenance window is held; when the window closes only
// what is still failing goes out, as "left behind after the window".
func TestMaintenanceWindowHold(t *testing.T) {
	f := newFx(t, nil)
	f.covered["edge-1"], f.covered["edge-2"] = true, true
	f.observe(telnet("edge-1"))
	f.observe(telnet("edge-2"))
	f.observe(Observation{Type: "unexpected_reboot", Subject: "edge-1|reboot", DeviceID: "edge-1"})  // a one-shot event
	f.observe(Observation{Type: "bgp_hijack_signal", Subject: "203.0.113.0/24", DeviceID: "edge-1"}) // not a change type
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 || got[0].msg.Type != "bgp_hijack_signal" {
		t.Fatalf("inside the window = %+v, want only the non-change alert", got)
	}
	f.resolve("acme", "telnet_enabled", "edge-2|telnet") // fixed inside the window
	if got := f.advance(10 * time.Minute); len(got) != 0 {
		t.Fatalf("held changes leaked while the window is open: %+v", got)
	}
	f.covered["edge-1"], f.covered["edge-2"] = false, false
	got = fires(f.advance(time.Minute))
	if len(got) != 1 || got[0].msg.Kind != KindLeftBehind || !strings.Contains(got[0].msg.Title, "Left behind after the maintenance window") ||
		got[0].msg.DeviceID != "edge-1" {
		t.Fatalf("after the window = %+v, want one left-behind for edge-1 only", got)
	}
	if f.n.Metrics().Snapshot()["suppressed:maintenance"] != 3 {
		t.Fatalf("held = %v", f.n.Metrics().Snapshot())
	}
}

// Quiet hours hold warnings to the next digest; critical bypasses. Off by
// default.
func TestQuietHours(t *testing.T) {
	warn := Observation{Type: "cert_expiring_7d", Subject: "edge-1|cert", DeviceID: "edge-1"}
	off := newFx(t, nil)
	off.now = time.Date(2026, 12, 3, 23, 0, 0, 0, time.UTC)
	off.observe(warn)
	if got := fires(off.advance(2 * time.Minute)); len(got) != 1 {
		t.Fatalf("quiet hours are off by default, yet: %+v", got)
	}
	f := newFx(t, func(c *Config) { c.QuietHours = QuietHours{Enabled: true, StartHour: 22, EndHour: 6} })
	f.now = time.Date(2026, 12, 3, 23, 0, 0, 0, time.UTC)
	f.observe(warn)
	f.observe(telnet("edge-1"))
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 || got[0].msg.Severity != SevCritical {
		t.Fatalf("during quiet hours = %+v, want the critical only", got)
	}
	// The next digest (08:00) carries the held warning.
	f.now = time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	got = f.advance(time.Second)
	if len(got) != 1 || got[0].op != "notice" || got[0].msg.Kind != KindDigest || !strings.Contains(strings.Join(got[0].msg.Lines, "\n"), "7 days") {
		t.Fatalf("digest = %+v", got)
	}
}

// The hourly per-tenant cap: overflow goes to the digest with a count; critical
// may spend the reserve warnings cannot; another tenant's budget is its own.
func TestHourlyCapOverflowToDigest(t *testing.T) {
	f := newFx(t, func(c *Config) { c.HourlyCap, c.CapReserve, c.FleetThreshold = 4, 2, 100 })
	for i := 0; i < 5; i++ {
		f.observe(Observation{Type: "cert_expiring_7d", Subject: fmt.Sprintf("d%d|cert", i), DeviceID: fmt.Sprintf("d%d", i)})
	}
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 2 {
		t.Fatalf("warnings sent = %d, want 2 (cap 4, reserve 2)", len(got))
	}
	f.observe(telnet("edge-1"))
	f.observe(telnet("edge-2"))
	f.observe(telnet("edge-3"))
	got = fires(f.advance(2 * time.Minute))
	if len(got) != 2 {
		t.Fatalf("criticals sent = %d, want the 2 reserve tokens", len(got))
	}
	f.observe(Observation{Tenant: "globex", Type: "cert_expiring_7d", Subject: "g|cert", DeviceID: "g"})
	if got := fires(f.advance(2 * time.Minute)); len(got) != 1 || got[0].tenant != "globex" {
		t.Fatalf("another tenant's budget was spent: %+v", got)
	}
	f.now = time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	got = f.advance(time.Second)
	var digest *Message
	for i := range got {
		if got[i].msg.Kind == KindDigest && got[i].tenant == "acme" {
			digest = &got[i].msg
		}
	}
	if digest == nil || !strings.Contains(strings.Join(digest.Lines, "\n"), "4 alerts went over the hourly limit") {
		t.Fatalf("digest = %+v", got)
	}
	if f.n.Metrics().Snapshot()["suppressed:hourly_cap"] != 4 {
		t.Fatalf("cap counter = %v", f.n.Metrics().Snapshot())
	}
}

// The digest is daily and only when there is something new.
func TestDigestOnlyWhenNew(t *testing.T) {
	f := newFx(t, nil)
	if got := f.advance(time.Minute); len(got) != 0 {
		t.Fatalf("an empty digest was sent: %+v", got)
	}
	f.observe(Observation{Type: "config_drift_from_golden", Subject: "edge-1", DeviceID: "edge-1"})
	if got := f.advance(time.Minute); len(got) != 0 {
		t.Fatalf("a digest item went out before the digest hour: %+v", got)
	}
	f.now = time.Date(2026, 12, 4, 8, 0, 30, 0, time.UTC)
	got := f.advance(time.Second)
	if len(got) != 1 || got[0].msg.Kind != KindDigest {
		t.Fatalf("digest = %+v", got)
	}
	if got := f.advance(time.Hour); len(got) != 0 {
		t.Fatalf("a second digest the same day: %+v", got)
	}
	f.now = time.Date(2026, 12, 5, 8, 0, 30, 0, time.UTC)
	if got := f.advance(time.Second); len(got) != 0 {
		t.Fatalf("a digest with nothing new: %+v", got)
	}
}

// Info observations are shown only; they reach the digest when they persist
// three digest windows, or span N devices.
func TestShownOnlyPersistenceAndFleet(t *testing.T) {
	f := newFx(t, func(c *Config) { c.FleetThreshold = 3 })
	f.observe(Observation{Type: "leftover_config", Subject: "edge-1|x", DeviceID: "edge-1"})
	f.advance(time.Minute)
	for day := 4; day <= 5; day++ {
		f.now = time.Date(2026, 12, day, 8, 0, 30, 0, time.UTC)
		if got := f.advance(time.Second); len(got) != 0 {
			t.Fatalf("day %d: an info observation reached a digest before persisting: %+v", day, got)
		}
	}
	f.now = time.Date(2026, 12, 6, 8, 0, 30, 0, time.UTC)
	got := f.advance(time.Second)
	if len(got) != 1 || !strings.Contains(strings.Join(got[0].msg.Lines, "\n"), "Leftover configuration") {
		t.Fatalf("third window = %+v", got)
	}
	f.now = time.Date(2026, 12, 7, 8, 0, 30, 0, time.UTC)
	if got := f.advance(time.Second); len(got) != 0 {
		t.Fatalf("a persistent observation was digested twice: %+v", got)
	}
	g := newFx(t, func(c *Config) { c.FleetThreshold = 3 })
	for i := 0; i < 3; i++ {
		g.observe(Observation{Type: "anomaly_unusual_for_device", Subject: fmt.Sprintf("d%d|cpu", i), DeviceID: fmt.Sprintf("d%d", i)})
	}
	g.advance(time.Minute) // the first sweep starts the daily rhythm
	g.now = time.Date(2026, 12, 4, 8, 0, 30, 0, time.UTC)
	got = g.advance(time.Second)
	if len(got) != 1 || !strings.Contains(strings.Join(got[0].msg.Lines, "\n"), "seen on 3 devices") {
		t.Fatalf("fleet-wide info = %+v", got)
	}
	if len(fires(got)) != 0 {
		t.Fatalf("an info observation was sent immediately: %+v", got)
	}
	g.now = time.Date(2026, 12, 5, 8, 0, 30, 0, time.UTC)
	if got := g.advance(time.Second); len(got) != 0 {
		t.Fatalf("the same fleet-wide info was digested again: %+v", got)
	}
}

// Usernames never reach outbound text: a device user is named as such, and a
// producer's summary carrying an account is redacted.
func TestUsernamesNeverInOutboundText(t *testing.T) {
	f := newFx(t, nil)
	f.observe(Observation{Type: "telnet_enabled", Subject: "edge-1|telnet", DeviceID: "edge-1",
		Summary: "Telnet enabled on EDGE-1 by fixture-person", Details: []string{"line vty 0 4 by fixture-person"}, ByDeviceUser: true})
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	m := got[0].msg
	text := m.Title + "\n" + m.Summary + "\n" + strings.Join(m.Lines, "\n")
	if strings.Contains(text, "fixture-person") {
		t.Fatalf("a username reached outbound text: %q", text)
	}
	if !strings.Contains(m.Summary, deviceUserNote) {
		t.Fatalf("the message does not say a device user did it: %q", m.Summary)
	}
	ep, _, _ := f.store.Get(context.Background(), "acme", false, EpisodeID("acme", "telnet_enabled", "edge-1|telnet"))
	if strings.Contains(ep.Summary+strings.Join(ep.Details, ""), "fixture-person") {
		t.Fatalf("a username was stored: %+v", ep)
	}
}

// §3a at the notifier: the platform realm, wildcards and blanks are refused,
// and one tenant's observation is delivered to that tenant only.
func TestTenantStampAndRefusals(t *testing.T) {
	f := newFx(t, nil)
	for _, tenant := range []string{"global", "*", "__all__", "  "} {
		if err := f.n.Observe(context.Background(), Observation{Tenant: tenant, Type: "telnet_enabled", Subject: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	f.observe(Observation{Type: "nope", Subject: "x"})
	if got := f.advance(2 * time.Minute); len(got) != 0 {
		t.Fatalf("refused observations were sent: %+v", got)
	}
	snap := f.n.Metrics().Snapshot()
	if snap["suppressed:no_tenant"] != 4 || snap["suppressed:unknown_type"] != 1 {
		t.Fatalf("refusals = %v", snap)
	}
	f.observe(Observation{Tenant: "GLOBEX", Type: "telnet_enabled", Subject: "g|telnet", DeviceID: "g"})
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 || got[0].tenant != "globex" || got[0].msg.Tenant != "globex" {
		t.Fatalf("delivery = %+v", got)
	}
	if eps, _ := f.store.List(context.Background(), "acme", false, Filter{}); len(eps) != 0 {
		t.Fatalf("globex's observation landed in acme's state: %+v", eps)
	}
}

// A one-shot event closes silently after its quiet period; the next one is new.
func TestEventsCloseQuietly(t *testing.T) {
	f := newFx(t, nil)
	ev := Observation{Type: "bpdu_guard_trip", Subject: "sw-1|Gi0/1", DeviceID: "sw-1"}
	f.observe(ev)
	if got := fires(f.advance(2 * time.Minute)); len(got) != 1 {
		t.Fatalf("event = %+v", got)
	}
	if got := f.advance(2 * time.Hour); len(got) != 0 {
		t.Fatalf("closing a quiet event announced something: %+v", got)
	}
	f.observe(ev)
	if got := fires(f.advance(2 * time.Minute)); len(got) != 1 {
		t.Fatalf("the next event after the quiet close = %+v", got)
	}
}

// The two producers that exist today.
func TestProducers(t *testing.T) {
	f := newFx(t, nil)
	ctx := context.Background()
	if err := f.n.DriftTransition(ctx, "acme", "edge-1", "in_sync", "drifted", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := f.n.DriftTransition(ctx, "acme", "edge-1", "drifted", "unknown", time.Time{}); err != nil {
		t.Fatal(err)
	}
	id := EpisodeID("acme", "config_drift_from_golden", "edge-1")
	ep, ok, _ := f.store.Get(ctx, "acme", false, id)
	if !ok || ep.State != StateOpen || !ep.PendingDigest {
		t.Fatalf("drift episode = %+v (unknown must not resolve it)", ep)
	}
	if err := f.n.DriftTransition(ctx, "acme", "edge-1", "unknown", "in_sync", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if ep, _, _ = f.store.Get(ctx, "acme", false, id); ep.State != StateResolved {
		t.Fatalf("in_sync did not resolve: %+v", ep)
	}
	for _, sev := range []string{"critical", "medium", "low"} {
		if err := f.n.HardeningFailing(ctx, HardeningFinding{Tenant: "acme", EntityID: "edge-" + sev, ControlID: "NR-" + sev, Severity: sev}); err != nil {
			t.Fatal(err)
		}
	}
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 || got[0].msg.Severity != SevCritical {
		t.Fatalf("hardening immediates = %+v, want only the critical rule", got)
	}
	if err := f.n.HardeningCleared(ctx, HardeningFinding{Tenant: "acme", EntityID: "edge-critical", ControlID: "NR-critical"}); err != nil {
		t.Fatal(err)
	}
	if got := f.del.take(); len(got) != 1 || got[0].op != "resolve" {
		t.Fatalf("hardening clear = %+v", got)
	}
}

type contextT = context.Context

func ctxBG() context.Context { return context.Background() }

func telnetFor(tenant string) Observation {
	o := telnet("edge-1")
	o.Tenant = tenant
	return o
}
