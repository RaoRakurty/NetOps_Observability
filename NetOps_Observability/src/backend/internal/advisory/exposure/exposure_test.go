// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package exposure

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"netops/backend/internal/advisory/advmatch"
	"netops/backend/internal/advisory/predicates"
	"netops/backend/internal/configstore"
	"netops/backend/internal/vendorprofile"
)

// ── fixtures ─────────────────────────────────────────────────────────────────

// secrets are generated per run: no literal credential or key material is
// committed (gitleaks scans every branch), and the redaction assertions below
// prove none of them reaches an evidence line.
type secrets map[string]string

func genSecrets(t *testing.T) secrets {
	t.Helper()
	r := func(n int) string {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	return secrets{
		"{{COMMUNITY}}": "c" + r(6),
		"{{SECRET9}}":   "$9$" + r(8) + "$" + r(20),
		"{{TYPE7}}":     "0" + strings.ToUpper(r(9)),
		"{{PSK}}":       "k" + r(10),
		"{{SERIAL}}":    "9" + strings.ToUpper(r(5)),
		"{{CERTHEX}}":   strings.ToUpper(r(32)),
	}
}

func fixture(t *testing.T, name string, s secrets) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	txt := string(b)
	for k, v := range s {
		txt = strings.ReplaceAll(txt, k, v)
	}
	if strings.Contains(txt, "{{") {
		t.Fatalf("%s: unfilled placeholder", name)
	}
	return txt
}

type fakeConfigs struct {
	cfg   map[string]Config // tenant/device → config
	err   error
	reads int
}

func (f *fakeConfigs) Latest(_ context.Context, tenant, deviceID string) (Config, bool, error) {
	f.reads++
	if f.err != nil {
		return Config{}, false, f.err
	}
	c, ok := f.cfg[tenant+"/"+deviceID]
	return c, ok, nil
}

func redactCisco(family, line string) string {
	return configstore.RedactLine(configstore.Vendor(family), line)
}

func shipped(t *testing.T) *predicates.Set {
	t.Helper()
	reg := vendorprofile.Default()
	s, err := predicates.LoadShipped(predicates.LoadOptions{CommandExists: func(id string) bool {
		_, ok := reg.AdvisoryShowCommand(id)
		return ok
	}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newChecker(t *testing.T, cfgs ConfigReader, shows *ShowRunner) *Checker {
	t.Helper()
	c, err := New(Deps{Predicates: shipped(t), Configs: cfgs, Dialects: vendorprofile.Default(),
		Redact: redactCisco, Shows: shows})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// candidates are every curated advisory as an IOS-XE match.
func candidates(s *predicates.Set) []advmatch.Candidate {
	var out []advmatch.Candidate
	for _, p := range s.All() {
		out = append(out, advmatch.Candidate{Source: "cisco-csaf", AdvisoryID: p.AdvisoryIDs[0], Platform: "iosxe"})
	}
	return out
}

func outcomeOf(t *testing.T, res map[string]advmatch.ExposureResult, id string) advmatch.ExposureResult {
	t.Helper()
	r, ok := res["cisco-csaf\x00"+id]
	if !ok {
		t.Fatalf("%s: no result", id)
	}
	return r
}

func evidenceHas(r advmatch.ExposureResult, sub string) bool {
	for _, e := range r.Exposure.Evidence {
		if strings.Contains(e.Text, sub) {
			return true
		}
	}
	return false
}

var dev = advmatch.Device{ID: "cedge-40", TenantID: "acme", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"}

func assertNoSecrets(t *testing.T, res map[string]advmatch.ExposureResult, s secrets) {
	t.Helper()
	for k, r := range res {
		for _, e := range r.Exposure.Evidence {
			for name, v := range s {
				if strings.Contains(e.Text, v) {
					t.Errorf("%s: evidence line %q carries the %s secret", k, e.Text, name)
				}
			}
		}
		if strings.Contains(r.Reason, "snmp-server") || strings.Contains(r.Reason, "username") {
			t.Errorf("%s: reason carries configuration text: %q", k, r.Reason)
		}
	}
}

// ── the shipped predicates over lab-like configurations ─────────────────────

func TestShippedPredicatesOverALabLikeCEdge(t *testing.T) {
	s := genSecrets(t)
	cfgs := &fakeConfigs{cfg: map[string]Config{"acme/cedge-40": {Text: fixture(t, "cedge_sdwan_17_3.cfg", s),
		SHA: "a1b2c3", CapturedAt: time.Date(2026, 12, 3, 6, 0, 0, 0, time.UTC), Family: "cisco"}}}
	c := newChecker(t, cfgs, nil)
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	if cfgs.reads != 1 {
		t.Fatalf("the configuration was read %d times for one device check, want 1", cfgs.reads)
	}
	want := map[string]string{
		"cisco-sa-iosxe-webui-privesc-j22SaA4z": advmatch.ExposureExposed, // ip http secure-server
		"cisco-sa-hardening-iosxe-V8NMuMZJ":     advmatch.ExposureExposed, // vendor statement
		"cisco-sa-snmp-x4LPhte":                 advmatch.ExposureExposed, // community
		"cisco-sa-ios-xe-sdwan-VQAhEjYw":        advmatch.ExposureExposed, // tunnel mode sdwan
		"cisco-sa-xesdwpinj-V4weeqzU":           advmatch.ExposureExposed,
		"cisco-sa-alg-dos-KU9Z8kFX":             advmatch.ExposureExposed, // ip nat outside
		"cisco-sa-getvpn-rce-g8qR68sx":          advmatch.ExposureNotConfigured,
		"cisco-sa-http-code-exec-WmfP3h3O":      advmatch.ExposureNotConfigured, // no crypto ssl policy
		"cisco-sa-httpsrvr-dos-yOZThut":         advmatch.ExposureNotConfigured, // no telephony-service
		"cisco-sa-webui-csrf-ycUYxkKO":          advmatch.ExposureNotConfigured, // no service internal
		"cisco-sa-lldp-dos-sBnuHSjT":            advmatch.ExposureNotConfigured,
		"cisco-sa-isis-sGjyOUHX":                advmatch.ExposureNotConfigured, // no router isis
		"cisco-sa-ratenat-pYVLA7wM":             advmatch.ExposureNotConfigured,
		// A lobby account can come from RADIUS/TACACS+; HTTP on + no local
		// lobby account is NOT proof of "not configured".
		"cisco-sa-webui-cmdij-FzZAeXAy": advmatch.ExposureNotAssessed,
	}
	for id, w := range want {
		if got := outcomeOf(t, res, id); got.Outcome != w {
			t.Errorf("%s: %s (%s), want %s", id, got.Outcome, got.Reason, w)
		}
	}
	j22 := outcomeOf(t, res, "cisco-sa-iosxe-webui-privesc-j22SaA4z")
	if !evidenceHas(j22, "ip http secure-server") || evidenceHas(j22, "no ip http server") {
		t.Errorf("web UI evidence = %+v", j22.Exposure.Evidence)
	}
	if j22.Exposure.Method != advmatch.MethodConfig || j22.Exposure.ConfigSHA != "a1b2c3" || j22.Exposure.ConfigCapturedAt == nil ||
		j22.Exposure.PredicateVersion < 1 || j22.Exposure.Confidence != predicates.ConfidenceHigh {
		t.Errorf("web UI exposure record = %+v", j22.Exposure)
	}
	if ev := j22.Exposure.Evidence; len(ev) == 0 || ev[0].Line == 0 {
		t.Errorf("config evidence carries no line numbers: %+v", ev)
	}
	sdw := outcomeOf(t, res, "cisco-sa-ios-xe-sdwan-VQAhEjYw")
	if !evidenceHas(sdw, "tunnel mode sdwan") {
		t.Errorf("SD-WAN evidence = %+v", sdw.Exposure.Evidence)
	}
	snmp := outcomeOf(t, res, "cisco-sa-snmp-x4LPhte")
	if !evidenceHas(snmp, "snmp-server community "+configstore.Mask) {
		t.Errorf("SNMP evidence is not the masked community line: %+v", snmp.Exposure.Evidence)
	}
	hard := outcomeOf(t, res, "cisco-sa-hardening-iosxe-V8NMuMZJ")
	if hard.Exposure.Method != advmatch.MethodVendorStatement || len(hard.Exposure.Evidence) != 0 {
		t.Errorf("vendor statement exposure = %+v", hard.Exposure)
	}
	assertNoSecrets(t, res, s)
}

func TestShippedPredicatesWithEverythingOff(t *testing.T) {
	s := genSecrets(t)
	cfgs := &fakeConfigs{cfg: map[string]Config{"acme/cedge-40": {Text: fixture(t, "iosxe_autonomous_http_off.cfg", s), SHA: "ff", Family: "cisco"}}}
	c := newChecker(t, cfgs, nil)
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	for _, id := range []string{"cisco-sa-iosxe-webui-privesc-j22SaA4z", "cisco-sa-snmp-x4LPhte", "cisco-sa-ios-xe-sdwan-VQAhEjYw",
		"cisco-sa-webui-cmdij-FzZAeXAy", "cisco-sa-alg-dos-KU9Z8kFX", "cisco-sa-isis-sGjyOUHX"} {
		if got := outcomeOf(t, res, id); got.Outcome != advmatch.ExposureNotConfigured {
			t.Errorf("%s: %s (%s), want not_configured", id, got.Outcome, got.Reason)
		}
	}
	// The vendor statement holds whatever the configuration says.
	if got := outcomeOf(t, res, "cisco-sa-hardening-iosxe-V8NMuMZJ"); got.Outcome != advmatch.ExposureExposed {
		t.Errorf("vendor statement: %s", got.Outcome)
	}
	assertNoSecrets(t, res, s)
}

func TestSessionModulesNoneIsNotExposed(t *testing.T) {
	s := genSecrets(t)
	cfgs := &fakeConfigs{cfg: map[string]Config{"acme/cedge-40": {Text: fixture(t, "iosxe_http_sessions_none.cfg", s), Family: "cisco"}}}
	c := newChecker(t, cfgs, nil)
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	j22 := outcomeOf(t, res, "cisco-sa-iosxe-webui-privesc-j22SaA4z")
	if j22.Outcome != advmatch.ExposureNotConfigured || !evidenceHas(j22, "active-session-modules none") {
		t.Errorf("web UI with session modules none = %s %+v", j22.Outcome, j22.Exposure.Evidence)
	}
	// IS-IS without is-type level-2-only is a Level 1-2 router: exposed.
	if got := outcomeOf(t, res, "cisco-sa-isis-sGjyOUHX"); got.Outcome != advmatch.ExposureExposed {
		t.Errorf("isis: %s", got.Outcome)
	}
	for _, id := range []string{"cisco-sa-lldp-dos-sBnuHSjT", "cisco-sa-scp-dos-duAdXtCg"} {
		if got := outcomeOf(t, res, id); got.Outcome != advmatch.ExposureExposed {
			t.Errorf("%s: %s", id, got.Outcome)
		}
	}
}

// ── honesty: nothing to read is never "not configured" ──────────────────────

func TestNoBackupIsNotCheckedNeverNotConfigured(t *testing.T) {
	c := newChecker(t, &fakeConfigs{cfg: map[string]Config{}}, nil)
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	for k, r := range res {
		if r.Outcome == advmatch.ExposureNotConfigured {
			t.Errorf("%s: not_configured with no configuration backup", k)
		}
		if strings.HasSuffix(k, "hardening-iosxe-V8NMuMZJ") {
			if r.Outcome != advmatch.ExposureExposed {
				t.Errorf("vendor statement: %s", r.Outcome)
			}
			continue
		}
		if r.Outcome != advmatch.ExposureNotAssessed || r.Reason != reasonNoBackup && r.Reason != reasonShowOff {
			t.Errorf("%s: %s (%s), want not_assessed / no backup", k, r.Outcome, r.Reason)
		}
	}
	// A nil reader is the same answer.
	c2 := newChecker(t, nil, nil)
	r := c2.Check(context.Background(), dev, candidates(c2.deps.Predicates))
	if got := outcomeOf(t, r, "cisco-sa-getvpn-rce-g8qR68sx"); got.Outcome != advmatch.ExposureNotAssessed {
		t.Errorf("nil reader: %s", got.Outcome)
	}
}

func TestUnparseableBackupIsNotChecked(t *testing.T) {
	junos := "set system host-name r1\nset system services ssh\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n"
	c := newChecker(t, &fakeConfigs{cfg: map[string]Config{"acme/cedge-40": {Text: junos, Family: "cisco"}}}, nil)
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	got := outcomeOf(t, res, "cisco-sa-getvpn-rce-g8qR68sx")
	if got.Outcome != advmatch.ExposureNotAssessed || got.Reason != reasonUnparseable {
		t.Fatalf("a foreign-grammar backup = %s (%s)", got.Outcome, got.Reason)
	}
	// An unknown family has no grammar: not assessed, never guessed.
	c2 := newChecker(t, &fakeConfigs{cfg: map[string]Config{"acme/cedge-40": {Text: "hostname x\n", Family: "nosuch"}}}, nil)
	r2 := c2.Check(context.Background(), dev, candidates(c2.deps.Predicates))
	if got := outcomeOf(t, r2, "cisco-sa-getvpn-rce-g8qR68sx"); got.Reason != reasonNoGrammar {
		t.Fatalf("unknown family = %s (%s)", got.Outcome, got.Reason)
	}
}

func TestConfigStoreErrorIsTransient(t *testing.T) {
	c := newChecker(t, &fakeConfigs{err: errors.New("pg: connection refused")}, nil)
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	got := outcomeOf(t, res, "cisco-sa-getvpn-rce-g8qR68sx")
	if got.Outcome != advmatch.ExposureTransient {
		t.Fatalf("store error = %s, want transient", got.Outcome)
	}
}

func TestPlatformGateAndUnknownAdvisory(t *testing.T) {
	c := newChecker(t, &fakeConfigs{cfg: map[string]Config{}}, nil)
	res := c.Check(context.Background(), dev, []advmatch.Candidate{
		{Source: "cisco-csaf", AdvisoryID: "cisco-sa-http-code-exec-WmfP3h3O", Platform: "iosxr"}, // XR: predicate is IOS-XE only
		{Source: "cisco-csaf", AdvisoryID: "cisco-sa-not-curated-ZZZ", Platform: "iosxe"},
		{Source: "cisco-csaf", AdvisoryID: "cisco-sa-getvpn-rce-g8qR68sx", Platform: ""},
	})
	if len(res) != 0 {
		t.Fatalf("results for uncovered candidates: %+v", res)
	}
}

// ── show-command fallback ────────────────────────────────────────────────────

func TestSNMPv3OnlyFallsBackToShowSNMPUser(t *testing.T) {
	s := genSecrets(t)
	cfgs := &fakeConfigs{cfg: map[string]Config{"acme/cedge-40": {Text: fixture(t, "iosxe_autonomous_http_snmpv3.cfg", s), Family: "cisco"}}}
	// Show checks off: the config cannot settle SNMPv3 → not assessed.
	c := newChecker(t, cfgs, nil)
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	if got := outcomeOf(t, res, "cisco-sa-snmp-x4LPhte"); got.Outcome != advmatch.ExposureNotAssessed || got.Reason != reasonShowOff {
		t.Fatalf("SNMPv3 without show checks = %s (%s)", got.Outcome, got.Reason)
	}
	gw := &fakeGateway{family: "cisco", out: map[string]string{
		"show snmp user": "\nUser name: netops-ro\nEngine ID: 800000090300AABBCCDDEEFF\nstorage-type: nonvolatile\tactive\nGroup-name: NETOPS-V3\n",
	}}
	runner := newRunner(t, gw, true, nil)
	c = newChecker(t, cfgs, runner)
	res = c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	got := outcomeOf(t, res, "cisco-sa-snmp-x4LPhte")
	if got.Outcome != advmatch.ExposureExposed || got.Exposure.Method != advmatch.MethodShowCommand ||
		got.Exposure.CommandID != "cisco.snmp-user" || got.Exposure.Command != "show snmp user" || !evidenceHas(got, "User name:") {
		t.Fatalf("SNMPv3 via show = %+v", got)
	}
	// The web UI is decided by the CONFIG first — no show command for it.
	if got := outcomeOf(t, res, "cisco-sa-iosxe-webui-privesc-j22SaA4z"); got.Exposure.Method != advmatch.MethodConfig {
		t.Errorf("web UI decided by %s, want config", got.Exposure.Method)
	}
	// Only the curated checks' commands ran, each at most once (cached per cycle).
	seen := map[string]bool{}
	for _, call := range gw.calls {
		switch call {
		case "show snmp user", "show version | include operating mode", "show ip http server status":
		default:
			t.Errorf("unexpected command run: %q", call)
		}
		if seen[call] {
			t.Errorf("%q ran twice in one cycle", call)
		}
		seen[call] = true
	}
	// The device's checks now follow the show cache cycle.
	if st := c.DeviceStamp(dev); !strings.Contains(st, ":") {
		t.Errorf("device stamp %q does not carry the show cycle", st)
	}
	assertNoSecrets(t, res, s)
}

func TestShowCommandAnswersWhenThereIsNoBackup(t *testing.T) {
	gw := &fakeGateway{family: "cisco", out: map[string]string{
		"show ip http server status":            "HTTP server status: Disabled\nHTTP server port: 80\nHTTP secure server capability: Present\nHTTP secure server status: Enabled\n",
		"show version | include operating mode": "Router operating mode: Controller-Managed\n",
	}}
	c := newChecker(t, &fakeConfigs{cfg: map[string]Config{}}, newRunner(t, gw, true, nil))
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	j22 := outcomeOf(t, res, "cisco-sa-iosxe-webui-privesc-j22SaA4z")
	if j22.Outcome != advmatch.ExposureExposed || j22.Exposure.Method != advmatch.MethodShowCommand || !evidenceHas(j22, "HTTP secure server status: Enabled") {
		t.Fatalf("web UI via show = %+v", j22)
	}
	if sdw := outcomeOf(t, res, "cisco-sa-sd-wan-rhpbE34A"); sdw.Outcome != advmatch.ExposureExposed {
		t.Fatalf("controller mode via show = %+v", sdw)
	}
	// A show check that can only prove "off" cannot prove "on": with HTTP on,
	// the telephony advisory stays not assessed (no backup to read).
	if tel := outcomeOf(t, res, "cisco-sa-httpsrvr-dos-yOZThut"); tel.Outcome != advmatch.ExposureNotAssessed {
		t.Fatalf("telephony advisory = %s", tel.Outcome)
	}
	// One login per command per device per cycle, however many advisories use it.
	if n := gw.count("show ip http server status"); n != 1 {
		t.Fatalf("show ip http server status ran %d times, want 1 (cached)", n)
	}
}

func TestFailedShowCommandIsTransient(t *testing.T) {
	gw := &fakeGateway{family: "cisco", err: errors.New("ssh: handshake failed: Router#banner text")}
	c := newChecker(t, &fakeConfigs{cfg: map[string]Config{}}, newRunner(t, gw, true, nil))
	res := c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	got := outcomeOf(t, res, "cisco-sa-iosxe-webui-privesc-j22SaA4z")
	if got.Outcome != advmatch.ExposureTransient {
		t.Fatalf("failed show = %s (%s)", got.Outcome, got.Reason)
	}
	if strings.Contains(got.Reason, "banner") {
		t.Fatal("device text leaked into the reason")
	}
	// The back-off defers the next attempt instead of logging in again.
	before := len(gw.calls)
	res = c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	if got := outcomeOf(t, res, "cisco-sa-iosxe-webui-privesc-j22SaA4z"); got.Outcome != advmatch.ExposureDeferred {
		t.Fatalf("during back-off = %s", got.Outcome)
	}
	if len(gw.calls) != before {
		t.Fatal("the gateway was called during the failure back-off")
	}
}

func TestConfigChangedBumpsTheDeviceStampAndDropsTheCache(t *testing.T) {
	gw := &fakeGateway{family: "cisco", out: map[string]string{"show ip http server status": "HTTP server status: Enabled\n"}}
	runner := newRunner(t, gw, true, nil)
	c := newChecker(t, &fakeConfigs{cfg: map[string]Config{}}, runner)
	s0 := c.DeviceStamp(dev)
	c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	c.ConfigChanged("ACME", dev.ID) // tenant folding
	if c.DeviceStamp(dev) == s0 {
		t.Fatal("a new configuration version did not change the device stamp")
	}
	c.Check(context.Background(), dev, candidates(c.deps.Predicates))
	if n := gw.count("show ip http server status"); n != 2 {
		t.Fatalf("command ran %d times; a new config version must drop the cached output", n)
	}
	other := advmatch.Device{ID: dev.ID, TenantID: "globex"}
	if c.DeviceStamp(other) != "0" {
		t.Fatalf("another tenant's device with the same id shares the stamp: %q", c.DeviceStamp(other))
	}
}

func TestStampFollowsTheShowSwitch(t *testing.T) {
	on := true
	gw := &fakeGateway{family: "cisco"}
	runner, err := NewShowRunner(ShowDeps{Gateway: gw, Commands: vendorprofile.Default(), Enabled: func() bool { return on }})
	if err != nil {
		t.Fatal(err)
	}
	c := newChecker(t, nil, runner)
	a := c.Stamp()
	on = false
	if c.Stamp() == a {
		t.Fatal("switching show checks off did not change the checker stamp")
	}
}

// TestShowCheckGivenAsTextRunsThroughTheChecker — a curated predicate that
// carries the command TEXT (no vendor-profile shortcut) is loaded, run through
// RunCommand on a device whose grammar the check covers, and decides the row;
// the exposure names the command text and no shortcut id.
func TestShowCheckGivenAsTextRunsThroughTheChecker(t *testing.T) {
	const cmd = "show running-config | include ip http"
	doc := `{"schema_version":1,"id":"acme-sa-text","advisory_ids":["acme-sa-text"],"predicate_version":1,
"platforms":["iosxe"],"confidence":"high","summary":"Affected when the HTTP server is on.",
"provenance":{"source":"cisco-csaf","document":"x.json","note":"Vulnerable Products","excerpt":"ip http server"},
"checks":[{"method":"show_command","show":"` + cmd + `","dialects":["cisco-ios"],
"exposed_when":{"present":{"pattern":"^ip http (secure-)?server$","top_level":true}},
"not_configured_when":{"absent":{"pattern":"^ip http (secure-)?server$","top_level":true}}}]}`
	set, err := predicates.Load(fstest.MapFS{"p/acme-sa-text.json": &fstest.MapFile{Data: []byte(doc)}}, "p", predicates.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	gw := &fakeGateway{family: "cisco", out: map[string]string{cmd: "ip http server\n"}}
	audit := &auditLog{}
	c, err := New(Deps{Predicates: set, Configs: &fakeConfigs{cfg: map[string]Config{}}, Dialects: vendorprofile.Default(),
		Redact: redactCisco, Shows: newRunner(t, gw, true, audit)})
	if err != nil {
		t.Fatal(err)
	}
	res := c.Check(context.Background(), dev, []advmatch.Candidate{{Source: "cisco-csaf", AdvisoryID: "acme-sa-text", Platform: "iosxe"}})
	got := outcomeOf(t, res, "acme-sa-text")
	if got.Outcome != advmatch.ExposureExposed || got.Exposure.Method != advmatch.MethodShowCommand ||
		got.Exposure.Command != cmd || got.Exposure.CommandID != "" || !evidenceHas(got, "ip http server") {
		t.Fatalf("text show check = %+v", got)
	}
	if len(gw.calls) != 1 || gw.calls[0] != cmd {
		t.Fatalf("sent %v", gw.calls)
	}
	if len(audit.evs) != 1 || audit.evs[0].Command != cmd || audit.evs[0].CommandHash != CommandHash(cmd) {
		t.Fatalf("audit = %+v", audit.evs)
	}
	// A device outside the check's grammar never gets the command.
	gwJ := &fakeGateway{family: "juniper", out: map[string]string{cmd: "ip http server\n"}}
	cJ, _ := New(Deps{Predicates: set, Configs: &fakeConfigs{cfg: map[string]Config{}}, Dialects: vendorprofile.Default(),
		Redact: redactCisco, Shows: newRunner(t, gwJ, true, nil)})
	resJ := cJ.Check(context.Background(), dev, []advmatch.Candidate{{Source: "cisco-csaf", AdvisoryID: "acme-sa-text", Platform: "iosxe"}})
	if g := outcomeOf(t, resJ, "acme-sa-text"); g.Outcome != advmatch.ExposureNotAssessed || g.Reason != reasonShowRefused || len(gwJ.calls) != 0 {
		t.Fatalf("wrong grammar = %s (%s), %d calls", g.Outcome, g.Reason, len(gwJ.calls))
	}
}
