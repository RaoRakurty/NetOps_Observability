// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// memLoad returns a Load over an in-memory kv (nil = absent).
func memLoad(kv map[string][]byte) func(string) ([]byte, error) {
	return func(k string) ([]byte, error) {
		if b, ok := kv[k]; ok {
			return b, nil
		}
		return nil, fs.ErrNotExist
	}
}

type fixture struct {
	t       *testing.T
	kv      map[string][]byte
	store   *Store
	m       *Manager
	api     *API
	mu      sync.Mutex
	audit   []AuditEntry
	auditOK bool
	caller  Caller
	allow   bool
}

func newFixture(t *testing.T, p *Prober) *fixture {
	t.Helper()
	f := &fixture{t: t, kv: map[string][]byte{}, auditOK: true, caller: Caller{Subject: "platform-admin"}, allow: true}
	f.m = NewManager(Options{SystemRoots: emptyRoots})
	seal := func(_, v string) (string, error) {
		if v == "" {
			return "", nil
		}
		return "sealed:" + v, nil
	}
	open := func(_, v string) (string, error) { return strings.TrimPrefix(v, "sealed:"), nil }
	f.store = NewStore(StoreDeps{Load: memLoad(f.kv), Save: func(k string, b []byte) error { f.kv[k] = b; return nil },
		Seal: seal, Open: open, OnChange: f.m.Apply})
	if p != nil {
		p.M = f.m
	}
	f.api = NewAPI(f.store, f.m, Deps{
		Authz: func(w http.ResponseWriter, _ *http.Request) (Caller, bool) {
			if !f.allow {
				http.Error(w, "forbidden", http.StatusForbidden)
				return Caller{}, false
			}
			return f.caller, true
		},
		AuditStrict: func(e AuditEntry) error {
			if !f.auditOK {
				return errors.New("audit down")
			}
			f.mu.Lock()
			f.audit = append(f.audit, e)
			f.mu.Unlock()
			return nil
		},
		Audit: func(e AuditEntry) { f.mu.Lock(); f.audit = append(f.audit, e); f.mu.Unlock() },
		WriteJSON: func(w http.ResponseWriter, status int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		},
		WriteErr: func(w http.ResponseWriter, status int, err error) { http.Error(w, err.Error(), status) },
		Prober:   p,
	})
	return f
}

func (f *fixture) do(h http.HandlerFunc, method, path string, body any) (int, string) {
	f.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			f.t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(method, path, &buf))
	return rec.Code, rec.Body.String()
}

func TestSettingsPutGetPasswordWriteOnlyAndSealed(t *testing.T) {
	f := newFixture(t, nil)
	st, b := f.do(f.api.HandleSettings, http.MethodPut, Path, Update{Mode: ModeManual, ProxyURL: "http://proxy.corp:3128",
		ProxyUsername: "svc", ProxyPassword: "hunter2-secret", NoProxy: []string{".corp.example"}})
	if st != 200 {
		t.Fatalf("PUT: %d %s", st, b)
	}
	if strings.Contains(b, "hunter2-secret") {
		t.Fatal("the proxy password came back in the response")
	}
	var v View
	if err := json.Unmarshal([]byte(b), &v); err != nil {
		t.Fatal(err)
	}
	if !v.ProxyPasswordSet || v.InForce.ProxySource != "settings" || !strings.Contains(v.InForce.ProxyInUse, "proxy.corp:3128") ||
		strings.Contains(v.InForce.ProxyInUse, "hunter2") {
		t.Fatalf("view: %+v", v)
	}
	if !bytes.Contains(f.kv[DefaultKey], []byte("sealed:hunter2-secret")) {
		t.Fatalf("the password must be sealed at rest: %s", f.kv[DefaultKey])
	}
	// An empty password keeps the stored one; clearing is explicit.
	if st, _ := f.do(f.api.HandleSettings, http.MethodPut, Path, Update{Mode: ModeManual, ProxyURL: "http://proxy.corp:3128", ProxyUsername: "svc"}); st != 200 {
		t.Fatal("PUT keep")
	}
	if f.store.Current().ProxyPassword != "hunter2-secret" {
		t.Fatal("an omitted password must keep the stored one")
	}
	if len(f.audit) != 2 || f.audit[0].Detail["action"] != "outbound_network_set" {
		t.Fatalf("audit: %+v", f.audit)
	}
	for _, e := range f.audit {
		if strings.Contains(fmtAny(e.Detail), "hunter2") {
			t.Fatal("the password reached the audit trail")
		}
	}
	// Reload from the store (another replica) sees the same record.
	again := NewStore(StoreDeps{Load: memLoad(f.kv), Open: func(_, v string) (string, error) { return strings.TrimPrefix(v, "sealed:"), nil }})
	if again.Current().ProxyPassword != "hunter2-secret" || again.Current().Mode != ModeManual {
		t.Fatalf("re-read: %+v", again.Current())
	}
}

func fmtAny(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestSettingsRefusals(t *testing.T) {
	f := newFixture(t, nil)
	if st, _ := f.do(f.api.HandleSettings, http.MethodPut, Path, Update{Mode: ModeManual, ProxyURL: "socks5://x:1"}); st != 400 {
		t.Fatalf("bad proxy = %d", st)
	}
	f.auditOK = false
	if st, _ := f.do(f.api.HandleSettings, http.MethodPut, Path, Update{Mode: ModeDirect}); st != 500 {
		t.Fatal("no audit → no change")
	}
	if f.store.Current().Mode != ModeInstall {
		t.Fatal("a change the audit trail could not record was made")
	}
	f.auditOK = true
	f.caller.APIKey = true
	if st, _ := f.do(f.api.HandleSettings, http.MethodPut, Path, Update{Mode: ModeDirect}); st != 403 {
		t.Fatal("an API key must not change the settings")
	}
	if st, _ := f.do(f.api.HandleSettings, http.MethodGet, Path, nil); st != 200 {
		t.Fatal("an API key may read")
	}
	f.allow = false
	for _, h := range []http.HandlerFunc{f.api.HandleSettings, f.api.HandleCAs, f.api.HandleTest, f.api.HandleTrust} {
		if st, _ := f.do(h, http.MethodPost, Path, map[string]any{}); st != 403 {
			t.Fatalf("an unauthorized caller got %d", st)
		}
	}
	f.allow, f.caller.APIKey = true, false
	if st, _ := f.do(f.api.HandleSettings, http.MethodDelete, Path, nil); st != 405 {
		t.Fatal("405")
	}
	var raw bytes.Buffer
	raw.WriteString(`{"mode":"direct","surprise":1}`)
	rec := httptest.NewRecorder()
	f.api.HandleSettings(rec, httptest.NewRequest(http.MethodPut, Path, &raw))
	if rec.Code != 400 {
		t.Fatal("unknown fields must be refused")
	}
}

func TestCAUploadListRemove(t *testing.T) {
	f := newFixture(t, nil)
	insp := newInspection(t, "127.0.0.1")
	leaf, key := mkLeaf(t, insp.inter, "x.example")
	if st, b := f.do(f.api.HandleCAs, http.MethodPost, CAPath, CAAdd{PEM: pemOf(leaf)}); st != 400 || !strings.Contains(b, "not a certificate authority") {
		t.Fatalf("leaf upload = %d %s", st, b)
	}
	if st, b := f.do(f.api.HandleCAs, http.MethodPost, CAPath, CAAdd{PEM: pemOf(insp.root.cert) + keyPEM(t, key)}); st != 400 || !strings.Contains(b, "PRIVATE KEY") {
		t.Fatalf("key upload = %d %s", st, b)
	}
	st, b := f.do(f.api.HandleCAs, http.MethodPost, CAPath, CAAdd{PEM: pemOf(insp.root.cert) + pemOf(insp.inter.cert), Label: "Versa lab"})
	if st != 200 {
		t.Fatalf("upload = %d %s", st, b)
	}
	var v View
	if err := json.Unmarshal([]byte(b), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.CAs) != 2 || v.CAs[0].SubjectCN != "Versa Root CA" || v.CAs[0].State != "ok" || v.CAs[0].AddedBy != "platform-admin" || v.CAs[0].Via != "upload" {
		t.Fatalf("CAs: %+v", v.CAs)
	}
	if strings.Contains(b, "BEGIN CERTIFICATE") {
		t.Fatal("the view carries identities, not PEM")
	}
	// The manager trusts it now (applied live by the store).
	if err := get(t, f.m.Client(5*time.Second, Open("t")), insp.srv.URL); err != nil {
		t.Fatalf("uploaded CA not in force: %v", err)
	}
	if st, _ := f.do(f.api.HandleCAs, http.MethodPost, CAPath, CAAdd{PEM: pemOf(insp.root.cert)}); st != 400 {
		t.Fatal("a duplicate must be refused")
	}
	if st, _ := f.do(f.api.HandleCAs, http.MethodDelete, CAPath, CARemove{Fingerprint: strings.Repeat("AB", 32)}); st != 404 {
		t.Fatal("unknown fingerprint = 404")
	}
	st, _ = f.do(f.api.HandleCAs, http.MethodDelete, CAPath, CARemove{Fingerprint: v.CAs[0].FingerprintSHA256})
	if st != 200 || len(f.store.Current().CAs) != 1 {
		t.Fatalf("remove = %d, left %d", st, len(f.store.Current().CAs))
	}
	actions := []string{}
	for _, e := range f.audit {
		actions = append(actions, e.Detail["action"].(string))
	}
	if strings.Join(actions, ",") != "outbound_network_ca_add,outbound_network_ca_remove" {
		t.Fatalf("audit actions: %v", actions)
	}
}

// The trust flow over HTTP: Test → untrusted with a candidate → Trust with
// the confirmed fingerprint (audited) → Test → OK. A free-form URL outside
// the allowlist is refused.
func TestHTTPTestAndTrustFlow(t *testing.T) {
	insp := newInspection(t, "www.cisco.com")
	p := &Prober{Lookup: localLookup, Dial: redirectDial(insp.addr()), Timeout: 5 * time.Second}
	f := newFixture(t, p)
	if st, _ := f.do(f.api.HandleTest, http.MethodPost, TestPath, TestRequest{URL: "https://intranet.corp:8443/"}); st != 400 {
		t.Fatal("a non-allowlisted URL must be refused")
	}
	if st, _ := f.do(f.api.HandleTest, http.MethodPost, TestPath, TestRequest{DestinationID: "nope"}); st != 400 {
		t.Fatal("an unknown destination must be refused")
	}
	st, b := f.do(f.api.HandleTest, http.MethodPost, TestPath, TestRequest{DestinationID: "cisco-www"})
	if st != 200 {
		t.Fatalf("test = %d %s", st, b)
	}
	var res ProbeResult
	if err := json.Unmarshal([]byte(b), &res); err != nil {
		t.Fatal(err)
	}
	if res.Kind != KindTLSUntrusted || !res.InspectionDetected || len(res.TrustCandidates) != 1 {
		t.Fatalf("result: %+v", res)
	}
	f.auditOK = false
	if st, _ := f.do(f.api.HandleTrust, http.MethodPost, TrustPath, TrustRequest{DestinationID: "cisco-www", Fingerprint: res.TrustCandidates[0].FingerprintSHA256}); st != 500 {
		t.Fatal("trust without an audit row must not happen")
	}
	f.auditOK = true
	if st, _ := f.do(f.api.HandleTrust, http.MethodPost, TrustPath, TrustRequest{DestinationID: "cisco-www", Fingerprint: res.Chain[0].FingerprintSHA256}); st != 409 {
		t.Fatal("the leaf's fingerprint must be refused")
	}
	st, b = f.do(f.api.HandleTrust, http.MethodPost, TrustPath, TrustRequest{URL: "https://www.cisco.com", Fingerprint: res.TrustCandidates[0].FingerprintSHA256})
	if st != 200 {
		t.Fatalf("trust = %d %s", st, b)
	}
	cas := f.store.Current().CAs
	if len(cas) != 1 || cas[0].Via != "trust" || !strings.Contains(cas[0].Label, "www.cisco.com") {
		t.Fatalf("stored: %+v", cas)
	}
	_, b = f.do(f.api.HandleTest, http.MethodPost, TestPath, TestRequest{DestinationID: "cisco-www"})
	if err := json.Unmarshal([]byte(b), &res); err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.TrustedBy != "inspection" {
		t.Fatalf("after trust: %+v", res)
	}
	var trustAudit *AuditEntry
	for i := range f.audit {
		if f.audit[i].Detail["via"] == "trust" {
			trustAudit = &f.audit[i]
		}
	}
	if trustAudit == nil || trustAudit.Detail["host"] != "www.cisco.com" {
		t.Fatalf("trust audit: %+v", f.audit)
	}
}

func TestStoreUnreadableRefusesSaveAndKeepsLastGood(t *testing.T) {
	broken := true
	kv := map[string][]byte{}
	load := func(k string) ([]byte, error) {
		if broken {
			return nil, errors.New("postgres down")
		}
		return memLoad(kv)(k)
	}
	applied := 0
	s := NewStore(StoreDeps{Load: load, Save: func(k string, b []byte) error { kv[k] = b; return nil }, OnChange: func(Config) { applied++ }})
	if ok, ever := s.Health(); ok || ever {
		t.Fatal("health must report the failed first read")
	}
	if _, err := s.Update(false, func(c Config) (Config, error) { c.Mode = ModeDirect; return c, nil }); !errors.Is(err, ErrStoreUnreadable) {
		t.Fatalf("save over an unread record: %v", err)
	}
	if _, err := s.Update(true, func(c Config) (Config, error) { c.Mode = ModeDirect; return c, nil }); err != nil {
		t.Fatalf("explicit replace: %v", err)
	}
	if applied != 1 || s.Current().Mode != ModeDirect {
		t.Fatal("the replaced record must be applied")
	}
	if err := s.Refresh(); err == nil {
		t.Fatal("refresh must report the failure")
	}
	if s.Current().Mode != ModeDirect {
		t.Fatal("a failed refresh must keep the last good record")
	}
	broken = false
	kv[DefaultKey] = []byte(`{"mode":"manual","proxy_url":"not a url"}`)
	if err := s.Refresh(); err == nil {
		t.Fatal("an invalid stored record must be refused as a whole")
	}
}
