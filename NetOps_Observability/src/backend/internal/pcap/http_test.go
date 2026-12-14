// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// http_test.go — the §3a rule-5 cross-org test for the pcap subtree, plus the
// gate-choice and audit assertions. A PCAP is customer payload, so "another
// tenant cannot reach it" is the single most important property in this module.

// seed stores one finished capture for a tenant/device and returns its id.
func (f *fixture) seed(t *testing.T, tenant, device, id, iface string) Capture {
	t.Helper()
	sealed, err := f.sealer.Seal(tenant, BlobField(device, id), string(samplePCAP(2)))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := f.blobs.Put(tenant, device, id, sealed)
	if err != nil {
		t.Fatal(err)
	}
	ended := f.now
	c := Capture{
		TenantID: tenant, DeviceID: device, ID: id, Interface: iface,
		DurationSec: 30, MaxPackets: 100, StartedAt: f.now.Add(-time.Minute),
		ExpiresAt: f.now, EndedAt: &ended, Status: StatusStored,
		Packets: 2, Bytes: int64(len(samplePCAP(2))), BlobRef: ref, Actor: "u@" + tenant,
	}
	if err := f.store.Put(context.Background(), tenant, false, c); err != nil {
		t.Fatal(err)
	}
	return c
}

const (
	acmeCap   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
	globexCap = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2"
)

func seededFixture(t *testing.T) *fixture {
	t.Helper()
	fx := newFixture(t, nil)
	fx.seed(t, "acme", "acme-core", acmeCap, "Ethernet1/1")
	fx.seed(t, "globex", "globex-core", globexCap, "Ethernet1/1")
	return fx
}

func TestPcapListIsOwnTenantOnly(t *testing.T) {
	fx := seededFixture(t)

	w := fx.as("acme", false).do(http.MethodGet, "/api/devices/acme-core/pcap", "")
	if w.Code != http.StatusOK {
		t.Fatalf("own list = %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), acmeCap) {
		t.Fatalf("acme's own capture is missing — the guard would be vacuous: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), globexCap) || strings.Contains(w.Body.String(), "globex") {
		t.Fatalf("TENANT LEAK: acme's list carried globex data: %s", w.Body.String())
	}

	w = fx.as("globex", false).do(http.MethodGet, "/api/devices/globex-core/pcap", "")
	if !strings.Contains(w.Body.String(), globexCap) || strings.Contains(w.Body.String(), acmeCap) {
		t.Fatalf("globex's list is wrong: %s", w.Body.String())
	}
}

func TestPcapForeignDeviceIsAlways404(t *testing.T) {
	fx := seededFixture(t)
	fx.as("acme", false)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/devices/globex-core/pcap"},
		{http.MethodPost, "/api/devices/globex-core/pcap"},
		{http.MethodGet, "/api/devices/globex-core/pcap/" + globexCap},
		{http.MethodGet, "/api/devices/globex-core/pcap/" + globexCap + "/download"},
		{http.MethodDelete, "/api/devices/globex-core/pcap/" + globexCap},
	} {
		w := fx.do(tc.method, tc.path, `{`+loginJSON+`,"interface":"Ethernet1/1"}`)
		if w.Code != http.StatusNotFound {
			t.Errorf("cross-tenant %s %s = %d, want 404 (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), globexCap) {
			t.Errorf("TENANT LEAK: the 404 body named the foreign capture: %s", w.Body.String())
		}
	}
	// An id that exists NOWHERE answers identically — absent and foreign must be
	// indistinguishable or the subtree is an existence oracle.
	w := fx.do(http.MethodGet, "/api/devices/no-such-device/pcap", "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("absent device = %d, want the same 404 a foreign device gets", w.Code)
	}
}

func TestPcapForeignCaptureIDUnderOwnDeviceIs404(t *testing.T) {
	fx := seededFixture(t)
	fx.as("acme", false)
	// The DEVICE is acme's, so the device gate passes; the store's tenant filter
	// is what must refuse the other tenant's capture id.
	for _, path := range []string{
		"/api/devices/acme-core/pcap/" + globexCap,
		"/api/devices/acme-core/pcap/" + globexCap + "/download",
	} {
		w := fx.do(http.MethodGet, path, "")
		if w.Code != http.StatusNotFound {
			t.Errorf("foreign capture id at %s = %d, want 404 (%s)", path, w.Code, w.Body.String())
		}
	}
	// A malformed id gets the SAME answer: a different refusal would be an
	// oracle for the id format.
	w := fx.do(http.MethodGet, "/api/devices/acme-core/pcap/not-a-capture-id", "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("malformed id = %d, want 404", w.Code)
	}
}

func TestPcapCrossTenantWriteIsRefused(t *testing.T) {
	fx := seededFixture(t)
	fx.as("acme", false)
	w := fx.do(http.MethodDelete, "/api/devices/globex-core/pcap/"+globexCap, "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant DELETE = %d, want 404", w.Code)
	}
	// globex's capture is untouched.
	if _, err := fx.store.Get(context.Background(), "globex", false, "globex-core", globexCap); err != nil {
		t.Fatalf("a cross-tenant DELETE removed another tenant's capture: %v", err)
	}
}

func TestPcapPlatformOwnerReadsCrossTenant(t *testing.T) {
	fx := seededFixture(t)
	w := fx.as("", true).do(http.MethodGet, "/api/devices/globex-core/pcap", "")
	if w.Code != http.StatusOK {
		t.Fatalf("platform owner = %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), globexCap) {
		t.Fatalf("the platform owner must read cross-tenant: %s", w.Body.String())
	}
}

func TestPcapStartStampsTheDeviceOwnerNotTheCaller(t *testing.T) {
	// §3a rule 2: the row's tenant comes from the DEVICE, never the principal or
	// the body. A cross-tenant platform owner capturing on globex-core must
	// produce a globex-owned row.
	fx := newFixture(t, nil)
	fx.as("", true)
	rec, err := fx.mgr.Start(context.Background(), fx.principal, fx.devices["globex-core"],
		StartRequest{Login: testLogin, Interface: "Ethernet1/1", DurationSec: 1}, "root")
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if rec.TenantID != "globex" {
		t.Fatalf("row tenant = %q, want the DEVICE's owner (globex)", rec.TenantID)
	}
	// And a scoped globex caller can see it — the row landed in globex's scope.
	if _, err := fx.store.Get(context.Background(), "globex", false, "globex-core", rec.ID); err != nil {
		t.Fatalf("the row was not stamped into the device's tenant: %v", err)
	}
	if _, err := fx.store.Get(context.Background(), "acme", false, "globex-core", rec.ID); err == nil {
		t.Fatal("TENANT LEAK: acme can read a globex-owned capture row")
	}
}

func TestPcapDownloadIsWriteGatedAndAudited(t *testing.T) {
	fx := seededFixture(t)
	fx.as("acme", false)
	fx.gates = nil
	w := fx.do(http.MethodGet, "/api/devices/acme-core/pcap/"+acmeCap+"/download", "")
	if w.Code != http.StatusOK {
		t.Fatalf("download = %d (%s)", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != pcapContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, pcapContentType)
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), acmeCap) {
		t.Fatalf("Content-Disposition = %q", w.Header().Get("Content-Disposition"))
	}
	if got := w.Body.String(); got != string(samplePCAP(2)) {
		t.Fatal("the streamed bytes are not the unsealed capture")
	}
	// A download REVEALS customer payload, so it takes the WRITE gate.
	if len(fx.gates) != 1 || fx.gates[0] != GateWrite {
		t.Fatalf("download asked for gates %v, want exactly [GateWrite]", fx.gates)
	}
	// …and it is audited with the sensitive tag.
	recs := fx.auditsFor("pcap_capture_downloaded")
	if len(recs) != 1 {
		t.Fatalf("download audits = %d, want 1", len(recs))
	}
	if recs[0].Detail["sensitive"] != true {
		t.Fatalf("the download audit is not tagged sensitive: %+v", recs[0].Detail)
	}
	if recs[0].Tenant != "acme" || recs[0].Detail["capture"] != acmeCap {
		t.Fatalf("the download audit does not identify what was revealed: %+v", recs[0])
	}
	if got := fx.metrics.Snapshot()["downloads_total"]; got != 1 {
		t.Fatalf("downloads_total = %d, want 1", got)
	}
}

func TestPcapStartAndDeleteAreWriteGatedAndAudited(t *testing.T) {
	fx := newFixture(t, nil)
	fx.as("acme", false)
	fx.gates = nil
	w := fx.do(http.MethodPost, "/api/devices/acme-core/pcap",
		`{`+loginJSON+`,"interface":"Ethernet1/1","duration_s":1,"filter":"tcp and port 22"}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("start = %d (%s)", w.Code, w.Body.String())
	}
	if len(fx.gates) != 1 || fx.gates[0] != GateWrite {
		t.Fatalf("start asked for gates %v, want [GateWrite]", fx.gates)
	}
	recs := fx.auditsFor("pcap_capture_started")
	if len(recs) != 1 || recs[0].Detail["sensitive"] != true {
		t.Fatalf("start audit = %+v, want exactly one tagged sensitive", recs)
	}
	if recs[0].Detail["filter"] != "tcp and port 22" || recs[0].Detail["interface"] != "Ethernet1/1" {
		t.Fatalf("the start audit does not record WHAT was captured: %+v", recs[0].Detail)
	}

	var accepted struct {
		CaptureID string `json:"capture_id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &accepted)
	fx.gates = nil
	w = fx.do(http.MethodDelete, "/api/devices/acme-core/pcap/"+accepted.CaptureID, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete = %d (%s)", w.Code, w.Body.String())
	}
	if len(fx.gates) != 1 || fx.gates[0] != GateWrite {
		t.Fatalf("delete asked for gates %v, want exactly [GateWrite]", fx.gates)
	}
	if len(fx.auditsFor("pcap_capture_deleted")) != 1 {
		t.Fatal("the delete was not audited")
	}
}

func TestPcapListAndStatusAreReadGated(t *testing.T) {
	fx := seededFixture(t)
	fx.as("acme", false)
	fx.gates = nil
	fx.do(http.MethodGet, "/api/devices/acme-core/pcap", "")
	fx.do(http.MethodGet, "/api/devices/acme-core/pcap/"+acmeCap, "")
	for _, g := range fx.gates {
		if g != GateRead {
			t.Fatalf("a read route asked for %v, want GateRead", fx.gates)
		}
	}
}

func TestPcapResponsesNeverCarryOwnerOrPathFields(t *testing.T) {
	fx := seededFixture(t)
	fx.as("acme", false)
	for _, path := range []string{
		"/api/devices/acme-core/pcap",
		"/api/devices/acme-core/pcap/" + acmeCap,
	} {
		body := fx.do(http.MethodGet, path, "").Body.String()
		for _, leak := range []string{"tenant_id", "blob_ref", "remote_path", "actor"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s leaked %q onto the wire: %s", path, leak, body)
			}
		}
	}
}

func TestPcapFlagOffClaimsNothing(t *testing.T) {
	// A nil API (the flag-off deployment) must DECLINE every path so the device
	// router keeps its existing behaviour and a prober cannot enumerate a
	// dormant, highly-privileged feature.
	var api *API
	for _, path := range []string{
		"/api/devices/acme-core/pcap",
		"/api/devices/acme-core/pcap/" + acmeCap,
		"/api/devices/acme-core/pcap/" + acmeCap + "/download",
	} {
		w := httptest.NewRecorder()
		if api.ServeDeviceSubroute(w, httptest.NewRequest(http.MethodGet, path, nil)) {
			t.Errorf("a nil API claimed %s", path)
		}
	}
	// And an API over a nil manager is equally inert.
	if NewAPI(nil).ServeDeviceSubroute(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/api/devices/acme-core/pcap", nil)) {
		t.Fatal("an API over a nil manager claimed a path")
	}
}

func TestPcapSubtreeDeclinesForeignPaths(t *testing.T) {
	fx := newFixture(t, nil)
	for _, path := range []string{
		"/api/devices/acme-core/config/versions",
		"/api/devices/acme-core",
		"/api/devices",
		"/api/devices/acme-core/pcapfoo",
		"/api/devices/acme-core/pcap/aaaa/bbbb/cccc",
	} {
		w := httptest.NewRecorder()
		if fx.api.ServeDeviceSubroute(w, httptest.NewRequest(http.MethodGet, path, nil)) {
			t.Errorf("the pcap subtree wrongly claimed %s", path)
		}
	}
}

func TestPcapDownloadOfAnUnfinishedCaptureIsNotAnEmptyFile(t *testing.T) {
	fx := newFixture(t, func(d *Deps) { d.Run = func(func()) {} })
	fx.as("acme", false)
	w := fx.do(http.MethodPost, "/api/devices/acme-core/pcap", `{`+loginJSON+`,"interface":"Ethernet1/1","duration_s":5}`)
	var accepted struct {
		CaptureID string `json:"capture_id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &accepted)
	w = fx.do(http.MethodGet, "/api/devices/acme-core/pcap/"+accepted.CaptureID+"/download", "")
	if w.Code != http.StatusConflict {
		t.Fatalf("download of a running capture = %d, want 409 (an empty pcap would read as a capture that saw nothing)", w.Code)
	}
}

// A capture signs in as the person who starts it, and what they typed stays in
// memory: the password is in no answer, no audit record and no stored row.
func TestACaptureUsesTheLoginOfTheUserAndKeepsNoneOfIt(t *testing.T) {
	fx := newFixture(t, nil)
	for body, want := range map[string]string{
		`{"interface":"Ethernet1/1"}`:                                                                      "your device login is needed for a packet capture: a username is required",
		`{"interface":"Ethernet1/1","login":{"username":"jdoe"}}`:                                          "a password or private key is required",
		`{"interface":"Ethernet1/1","login":{"username":"jdoe","password":"typed-secret-1","enable":"x"}}`: "invalid capture request body",
	} {
		w := fx.do(http.MethodPost, "/api/devices/acme-core/pcap", body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || strings.Contains(w.Body.String(), "typed-secret") {
			t.Errorf("%s = %d %s", body, w.Code, w.Body.String())
		}
	}
	if len(fx.gw.logins) != 0 {
		t.Fatal("a capture without a login reached the device")
	}

	w := fx.do(http.MethodPost, "/api/devices/acme-core/pcap",
		`{"interface":"Ethernet1/1","duration_s":1,"login":{"username":" jdoe ","key":"typed-key-2","passphrase":"typed-secret-3"}}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("start = %d %s", w.Code, w.Body.String())
	}
	if want := (Credential{Username: "jdoe", PrivateKey: "typed-key-2", Passphrase: "typed-secret-3"}); len(fx.gw.logins) != 1 || !reflect.DeepEqual(fx.gw.logins[0], want) {
		t.Error("the device was not offered the login that was typed")
	}
	started := fx.auditsFor("pcap_capture_started")
	if len(started) != 1 || started[0].Detail["device_login"] != "jdoe" {
		t.Errorf("the audit record does not say who signed in to the device: %+v", started)
	}
	rows, err := fx.store.List(t.Context(), "acme", false, "acme-core", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, kept := range []string{w.Body.String(), fmt.Sprintf("%+v", fx.audits), fmt.Sprintf("%+v", rows), fmt.Sprintf("%v %+v %#v", fx.gw.logins, fx.gw.logins, fx.gw.logins)} {
		if strings.Contains(kept, "typed-") {
			t.Errorf("kept: %s", kept)
		}
	}
}

// TestPcapListReportsTheDeviceCapability: the list answer says whether THIS
// device's platform has a capture command set, from the same Supports check
// Start makes — so the console offers "Capture packets" only where it can work
// and names the platform when it cannot (owner, 2026-12-12: capture differs
// from device to device). It rides on the list route, so it is gated and
// tenant-resolved exactly like the device read: a foreign device's capability
// is a 404 like everything else under it.
func TestPcapListReportsTheDeviceCapability(t *testing.T) {
	fx := seededFixture(t)
	fx.devices["acme-vedge"] = Device{ID: "acme-vedge", Name: "acme-vedge", Address: "10.1.0.40",
		Vendor: "cisco", OS: "viptela", Model: "vedge-cloud", TenantID: "acme"}
	fx.devices["acme-asa"] = Device{ID: "acme-asa", Name: "acme-asa", Address: "10.1.0.41",
		Vendor: "cisco", OS: "asa", Model: "asav", TenantID: "acme"}
	fx.as("acme", false)

	type resp struct {
		Capability captureCapability `json:"capability"`
	}
	read := func(device string) captureCapability {
		t.Helper()
		w := fx.do(http.MethodGet, "/api/devices/"+device+"/pcap", "")
		if w.Code != http.StatusOK {
			t.Fatalf("list %s = %d (%s)", device, w.Code, w.Body.String())
		}
		var r resp
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatalf("list %s: %v", device, err)
		}
		return r.Capability
	}

	want := []string{"Arista EOS", "Cisco IOS-XE", "Cisco NX-OS", "Cisco SD-WAN vEdge (Viptela OS)", "Fortinet FortiOS", "Juniper Junos"}
	nx := read("acme-core")
	if !nx.Supported || !nx.FilterSupported || nx.Platform != "Cisco NX-OS" || nx.Format != "pcap" {
		t.Fatalf("NX-OS capability = %+v, want supported with a filter, labelled Cisco NX-OS", nx)
	}
	if strings.Join(nx.SupportedPlatforms, "|") != strings.Join(want, "|") {
		t.Fatalf("supported platforms = %v, want %v (the profiles that carry capture commands)", nx.SupportedPlatforms, want)
	}

	if ve := read("acme-vedge"); !ve.Supported || ve.Format != "text" {
		t.Fatalf("vEdge capability = %+v: it captures, as text", ve)
	}
	asa := read("acme-asa")
	if asa.Supported || asa.FilterSupported {
		t.Fatalf("ASA capability = %+v: no profile carries an ASA capture command set", asa)
	}
	if !strings.Contains(asa.Platform, "ASA") {
		t.Fatalf("an unsupported device must be named by its profile, got %q", asa.Platform)
	}
	// And the capability is the SAME answer Start gives: a capture on it is refused.
	w := fx.do(http.MethodPost, "/api/devices/acme-asa/pcap", `{`+loginJSON+`,"interface":"ge0/0","duration_s":5,"max_packets":10}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), ErrNoPlatform.Error()) {
		t.Fatalf("start on an unsupported platform = %d (%s), want the ErrNoPlatform 400", w.Code, w.Body.String())
	}

	unknown := read("acme-mystery")
	if unknown.Supported || unknown.Platform != "" {
		t.Fatalf("an unrecognised platform = %+v, want unsupported and unnamed (never a guessed label)", unknown)
	}

	// Cross-tenant: the capability of a foreign device is not readable at all.
	w = fx.do(http.MethodGet, "/api/devices/globex-core/pcap", "")
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "capability") {
		t.Fatalf("foreign device capability = %d (%s), want the plain 404", w.Code, w.Body.String())
	}
}

type savedLogin struct {
	login Credential
	ok    bool
	err   error
}

func (s savedLogin) Name(Principal, Device) (string, string, bool) {
	return s.login.Username, LoginSaved, s.ok
}
func (s savedLogin) Open(Principal, Device) (Credential, string, bool, error) {
	return s.login, LoginSaved, s.ok, s.err
}
func (s savedLogin) Keeps(Principal, Device) bool                          { return false }
func (s savedLogin) SignedIn(Principal, Device, Credential, string, error) {}

// The saved account is used only when the user typed nothing. A typed login, even
// half of one, is never replaced by it.
func TestTheSavedAccountIsUsedOnlyWhenNothingWasTyped(t *testing.T) {
	account := Credential{Username: "capture-svc", Password: "saved-secret-9"}
	start := func(s SavedLogin, login string) (*fixture, *httptest.ResponseRecorder) {
		fx := newFixture(t, func(d *Deps) { d.SavedLogin = s })
		return fx, fx.do(http.MethodPost, "/api/devices/acme-core/pcap", `{"interface":"Ethernet1/1","duration_s":1`+login+`}`)
	}
	for name, tc := range map[string]struct {
		login  string
		want   Credential
		source string
	}{
		"nothing typed": {"", account, "saved"},
		"a typed login": {"," + loginJSON, testLogin, "typed"},
	} {
		fx, w := start(savedLogin{login: account, ok: true}, tc.login)
		if w.Code != http.StatusAccepted || len(fx.gw.logins) != 1 || !reflect.DeepEqual(fx.gw.logins[0], tc.want) {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body.String())
		}
		rec := fx.auditsFor("pcap_capture_started")[0].Detail
		if rec["device_login"] != tc.want.Username || rec["login_source"] != tc.source {
			t.Errorf("%s: audit = %v", name, rec)
		}
		b, err := json.Marshal(rec)
		if err != nil || strings.Contains(string(b)+w.Body.String(), "secret") {
			t.Errorf("%s: a secret left the server (%v)", name, err)
		}
	}
	if fx, w := start(savedLogin{login: account, ok: true}, `,"login":{"username":"jdoe"}`); w.Code != http.StatusBadRequest || len(fx.gw.logins) != 0 {
		t.Errorf("half a login = %d: it must not be replaced by the saved account", w.Code)
	}
	if fx, w := start(savedLogin{}, ""); w.Code != http.StatusBadRequest || len(fx.gw.logins) != 0 {
		t.Errorf("no account saved = %d, want the login asked for", w.Code)
	}
	fx, w := start(savedLogin{err: errors.New("unseal: vault detail")}, "")
	if w.Code != http.StatusServiceUnavailable || len(fx.gw.logins) != 0 || strings.Contains(w.Body.String(), "vault detail") {
		t.Errorf("an account that does not open = %d %s", w.Code, w.Body.String())
	}

	fx, _ = start(savedLogin{login: account, ok: true}, "")
	if w := fx.do(http.MethodGet, "/api/devices/acme-core/pcap", ""); !strings.Contains(w.Body.String(), `"saved_login":"capture-svc"`) {
		t.Errorf("the page is not told a login is saved: %s", w.Body.String())
	}
}
