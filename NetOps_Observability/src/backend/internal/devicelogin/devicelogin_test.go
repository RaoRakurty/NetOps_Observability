// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicelogin

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/audit"
)

type memKV struct {
	b   []byte
	err error
}

func (m *memKV) Load(string) ([]byte, error) {
	if m.err == nil && m.b == nil {
		return nil, fs.ErrNotExist
	}
	return m.b, m.err
}

func (m *memKV) Save(_ string, b []byte) error {
	if m.err == nil {
		m.b = b
	}
	return m.err
}

func clock() time.Time { return time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC) }

func newStore(t *testing.T, kv KV) *Store {
	t.Helper()
	s, err := NewStore(kv, "k", clock)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAWorkspaceThatSetNothingAsks(t *testing.T) {
	kv := &memKV{}
	s := newStore(t, kv)
	if _, err := s.Set("acme", ModeSaved, AccountDevice, "adm"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(" ACME "); err != nil || got.Mode != ModeSaved || got.CaptureAccount != AccountDevice || got.UpdatedBy != "adm" {
		t.Errorf("acme = %+v, %v", got, err)
	}
	if got, err := s.Get("globex"); err != nil || got.Mode != ModeAsk {
		t.Errorf("TENANT LEAK: globex = %+v, %v", got, err)
	}
	// In doubt, ask: a value this version does not know, or an unreadable store.
	kv.b = []byte(`{"workspaces":{"acme":{"mode":"later","capture_account":"device"}}}`)
	if got, err := s.Get("acme"); err != nil || got.Mode != ModeAsk {
		t.Errorf("an unknown mode = %+v, %v", got, err)
	}
	for _, bad := range []*memKV{{b: []byte("{")}, {err: errors.New("away")}} {
		s := newStore(t, bad)
		if got, err := s.Get("acme"); err == nil || got.Mode != ModeAsk {
			t.Errorf("an unreadable store = %+v, %v", got, err)
		}
		if _, err := s.Set("acme", ModeSaved, AccountDevice, "adm"); err == nil {
			t.Error("a write over an unreadable store was accepted")
		}
	}
	if _, err := s.Set(" ", ModeAsk, AccountDevice, "adm"); err == nil {
		t.Error("a write without a workspace was accepted")
	}
}

func TestTheAPI(t *testing.T) {
	var p Principal
	var audits []map[string]any
	kv := &memKV{}
	directory, elevated := false, false
	api, err := NewAPI(APIDeps{
		Directory: func() bool { return directory },
		Elevated: func(w http.ResponseWriter, _ *http.Request) bool {
			if !elevated {
				w.WriteHeader(http.StatusForbidden)
			}
			return elevated
		},
		Store:     newStore(t, kv),
		Authz:     func(http.ResponseWriter, *http.Request) (Principal, bool) { return p, true },
		Encrypted: func(r *http.Request) bool { return r.Header.Get("X-Forwarded-Proto") == "https" },
		Audit: func(_ *http.Request, tenant, action string, d map[string]any) {
			d["tenant"], d["action"] = tenant, action
			audits = append(audits, d)
		},
		WriteJSON: func(w http.ResponseWriter, status int, body any) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body) // best-effort: a recorder does not fail
		},
		WriteError: func(w http.ResponseWriter, status int, err error) { http.Error(w, err.Error(), status) },
		LogError:   func(string, map[string]any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, body string) (int, string) {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest(method, "/api/config/device-signin", strings.NewReader(body)))
		return w.Code, w.Body.String()
	}
	const saved = `{"mode":"saved","capture_account":"capture"}`
	if code, body := do(http.MethodGet, ""); code != 200 || !strings.Contains(body, `"workspace":false`) || !strings.Contains(body, `"can_edit":false`) {
		t.Errorf("the platform view = %d %s", code, body)
	}
	p = Principal{Subject: "root", CanWrite: true}
	if code, _ := do(http.MethodPut, saved); code != http.StatusBadRequest {
		t.Errorf("a write without a workspace = %d", code)
	}
	p = Principal{Tenant: "acme", Subject: "op"}
	if code, _ := do(http.MethodPut, saved); code != http.StatusForbidden {
		t.Errorf("a write without the right = %d", code)
	}
	p.CanWrite = true
	for _, bad := range []string{`{"mode":"never","capture_account":"capture"}`, `{"mode":"saved"}`, `{"mode":"ask","capture_account":"device","tenant":"globex"}`, ``} {
		if code, _ := do(http.MethodPut, bad); code != http.StatusBadRequest {
			t.Errorf("%s = %d", bad, code)
		}
	}
	if len(audits) != 0 || kv.b != nil {
		t.Fatal("a refused write left something behind")
	}
	if code, body := do(http.MethodPut, saved); code != 200 || !strings.Contains(body, `"mode":"saved"`) || !strings.Contains(body, `"updated_by":"op"`) {
		t.Errorf("PUT = %d %s", code, body)
	}
	changes, _ := audits[0]["changes"].([]audit.Change)
	if len(audits) != 1 || audits[0]["tenant"] != "acme" || len(changes) != 1 || changes[0].Old != "ask" || changes[0].New != "saved" {
		t.Errorf("audit = %+v", audits)
	}
	const session = `{"mode":"session","capture_account":"capture"}`
	if code, body := do(http.MethodPut, session); code != http.StatusBadRequest || !strings.Contains(body, "HTTPS") {
		t.Errorf("once per session without HTTPS = %d %s", code, body)
	}
	r := httptest.NewRequest(http.MethodPut, "/api/config/device-signin", strings.NewReader(session))
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	if api.ServeHTTP(w, r); w.Code != 200 || !strings.Contains(w.Body.String(), `"mode":"session"`) {
		t.Errorf("once per session = %d %s", w.Code, w.Body.String())
	}
	correlix := func(proto string) (int, string) {
		r := httptest.NewRequest(http.MethodPut, "/api/config/device-signin", strings.NewReader(`{"mode":"correlix","capture_account":"capture"}`))
		r.Header.Set("X-Forwarded-Proto", proto)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := correlix("https"); code != http.StatusBadRequest || !strings.Contains(body, "TACACS+") {
		t.Errorf("the Correlix sign-in without a directory = %d %s", code, body)
	}
	directory = true
	if code, _ := correlix("http"); code != http.StatusBadRequest {
		t.Errorf("the Correlix sign-in without HTTPS = %d", code)
	}
	if code, _ := correlix("https"); code != http.StatusForbidden {
		t.Errorf("the Correlix sign-in without the step-up = %d", code)
	}
	elevated = true
	if code, body := correlix("https"); code != 200 || !strings.Contains(body, `"mode":"correlix"`) || !strings.Contains(body, `"directory":true`) {
		t.Errorf("the Correlix sign-in = %d %s", code, body)
	}
	if code, _ := do(http.MethodDelete, ""); code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE = %d", code)
	}
	kv.err = errors.New("dial tcp 10.0.0.9: refused")
	if code, body := do(http.MethodGet, ""); code != 500 || strings.Contains(body, "10.0.0.9") {
		t.Errorf("an unreadable store = %d %s", code, body)
	}
}
