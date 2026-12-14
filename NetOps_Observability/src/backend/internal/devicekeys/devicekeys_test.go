// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicekeys

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type memKV struct {
	b       []byte
	loadErr error
	saveErr error
}

func (m *memKV) Load(string) ([]byte, error) {
	if m.loadErr != nil {
		return nil, m.loadErr
	}
	if m.b == nil {
		return nil, fs.ErrNotExist
	}
	return m.b, nil
}

func (m *memKV) Save(_ string, b []byte) error {
	if m.saveErr == nil {
		m.b = b
	}
	return m.saveErr
}

var at = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func store(t *testing.T, kv KV) *Store {
	t.Helper()
	s, err := NewStore(kv, "k", func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type harness struct {
	kv       *memKV
	who      Principal
	elevated bool
	devices  map[string][]Device
	devErr   error
	audited  []string
	api      *API
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{kv: &memKV{}, who: Principal{Tenant: "acme", Subject: "alice", CanWrite: true}, elevated: true,
		devices: map[string][]Device{
			"acme": {
				{ID: "a1", Name: "core", Address: "10.0.0.1", Fingerprint: "SHA256:a"},
				{ID: "a2", Name: "edge", Address: "10.0.0.2", Fingerprint: "SHA256:b"},
				{ID: "a3", Name: "new", Address: "10.0.0.3"},
			},
			"globex": {{ID: "g1", Name: "core", Address: "10.0.0.1", Fingerprint: "SHA256:a"}},
		}}
	api, err := NewAPI(APIDeps{
		Store: store(t, h.kv),
		Authz: func(http.ResponseWriter, *http.Request) (Principal, bool) { return h.who, true },
		Elevated: func(w http.ResponseWriter, _ *http.Request) bool {
			if !h.elevated {
				w.WriteHeader(http.StatusForbidden)
			}
			return h.elevated
		},
		Devices: func(tenant string) ([]Device, error) { return h.devices[tenant], h.devErr },
		Audit: func(_ *http.Request, tenant, action string, d map[string]any) {
			h.audited = append(h.audited, fmt.Sprint(tenant, " ", action, " ", d["device"], " ", d["fingerprint"]))
		},
		WriteJSON: func(w http.ResponseWriter, code int, v any) {
			w.WriteHeader(code)
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		},
		WriteError: func(w http.ResponseWriter, code int, err error) { http.Error(w, err.Error(), code) },
		LogError:   func(string, map[string]any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.api = api
	return h
}

func (h *harness) do(method, target, body string) (int, view, string) {
	w := httptest.NewRecorder()
	h.api.ServeHTTP(w, httptest.NewRequest(method, target, strings.NewReader(body)))
	var v view
	raw := w.Body.String()
	if w.Code == http.StatusOK {
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			raw = err.Error()
		}
	}
	return w.Code, v, raw
}

const path = "/api/config/device-keys"

func TestConfirmNamesTheExactKeyTheAdministratorSaw(t *testing.T) {
	h := newHarness(t)
	code, v, raw := h.do("POST", path, `{"devices":[{"id":"a1","fingerprint":"SHA256:a"}]}`)
	if code != 200 || v.Counts[StateConfirmed] != 1 || v.Counts[StateUnconfirmed] != 1 || v.Counts[StateNone] != 1 {
		t.Fatalf("confirm = %d %s", code, raw)
	}
	last := v.Devices[len(v.Devices)-1]
	if last.ID != "a1" || last.ConfirmedBy != "alice" || last.ConfirmedAt == nil || !last.ConfirmedAt.Equal(at) {
		t.Errorf("the confirmed row = %+v, want it last and naming alice", last)
	}
	if len(h.audited) != 1 || h.audited[0] != "acme ssh_host_key_confirmed a1 SHA256:a" {
		t.Errorf("audited = %v", h.audited)
	}

	// The saved key changes: the confirmation does not follow it.
	h.devices["acme"][0].Fingerprint = "SHA256:z"
	_, v, _ = h.do("GET", path, "")
	if v.Devices[0].ID != "a1" || v.Devices[0].State != StateChanged || v.Devices[0].ConfirmedBy != "" {
		t.Errorf("after the key changed = %+v", v.Devices[0])
	}
	if code, _, _ := h.do("POST", path, `{"devices":[{"id":"a1","fingerprint":"SHA256:a"}]}`); code != 409 {
		t.Errorf("confirming the old key = %d, want 409", code)
	}
}

func TestOneBadRowConfirmsNothing(t *testing.T) {
	h := newHarness(t)
	for body, want := range map[string]int{
		`{"devices":[{"id":"a1","fingerprint":"SHA256:a"},{"id":"a2","fingerprint":"SHA256:x"}]}`: 409,
		`{"devices":[{"id":"a1","fingerprint":"SHA256:a"},{"id":"a3","fingerprint":""}]}`:         409,
		`{"devices":[{"id":"a1","fingerprint":"SHA256:a"},{"id":"g1","fingerprint":"SHA256:a"}]}`: 404,
		`{"devices":[]}`:              400,
		`{"devices":[],"tenant":"g"}`: 400,
		`nope`:                        400,
		`{"devices":[` + strings.Repeat(`{"id":"a1"},`, maxConfirm) + `{"id":"a1"}]}`: 400,
	} {
		if code, _, raw := h.do("POST", path, body); code != want {
			t.Errorf("%.80s = %d %s, want %d", body, code, raw, want)
		}
	}
	if _, v, _ := h.do("GET", path, ""); v.Counts[StateConfirmed] != 0 || len(h.audited) != 0 {
		t.Errorf("confirmed %d, audited %v after refusals only", v.Counts[StateConfirmed], h.audited)
	}
}

func TestWhoMayConfirm(t *testing.T) {
	const body = `{"devices":[{"id":"a1","fingerprint":"SHA256:a"}]}`
	h := newHarness(t)
	h.who.CanWrite = false
	if code, _, _ := h.do("POST", path, body); code != 403 {
		t.Errorf("not an administrator = %d", code)
	}
	if code, v, _ := h.do("GET", path, ""); code != 200 || v.CanEdit || !v.Workspace {
		t.Errorf("reader = %d %+v", code, v)
	}
	h.who.CanWrite, h.elevated = true, false
	if code, _, _ := h.do("POST", path, body); code != 403 {
		t.Errorf("without the step-up = %d", code)
	}
	h.elevated, h.who.Tenant = true, " "
	if code, _, _ := h.do("POST", path, body); code != 400 {
		t.Errorf("no workspace = %d", code)
	}
	if code, v, _ := h.do("GET", path, ""); code != 200 || v.Workspace || len(v.Devices) != 0 {
		t.Errorf("no workspace read = %d %+v", code, v)
	}
	if code, _, _ := h.do("DELETE", path, ""); code != 405 {
		t.Errorf("DELETE = %d", code)
	}
}

func TestWorkspacesNeverShareAConfirmation(t *testing.T) {
	h := newHarness(t)
	if code, _, raw := h.do("POST", path, `{"devices":[{"id":"a1","fingerprint":"SHA256:a"}]}`); code != 200 {
		t.Fatal(raw)
	}
	h.who.Tenant = "globex" // the same address and the same key
	_, v, _ := h.do("GET", path, "")
	if len(v.Devices) != 1 || v.Devices[0].ID != "g1" || v.Devices[0].State != StateUnconfirmed {
		t.Errorf("globex sees %+v", v.Devices)
	}
}

func TestFilterAndLimit(t *testing.T) {
	h := newHarness(t)
	if _, v, _ := h.do("GET", path+"?q=EDGE", ""); v.Matching != 1 || v.Devices[0].ID != "a2" || v.Counts[StateUnconfirmed] != 2 {
		t.Errorf("by name = %+v", v)
	}
	if _, v, _ := h.do("GET", path+"?state=none", ""); v.Matching != 1 || v.Devices[0].ID != "a3" {
		t.Errorf("by state = %+v", v)
	}
	for i := range maxRows + 5 {
		h.devices["acme"] = append(h.devices["acme"], Device{ID: fmt.Sprint("x", i), Name: fmt.Sprint("x", i), Address: fmt.Sprint("x", i)})
	}
	if _, v, _ := h.do("GET", path, ""); len(v.Devices) != maxRows || v.Matching != maxRows+8 {
		t.Errorf("rows = %d of %d", len(v.Devices), v.Matching)
	}
}

func TestAStoreThatCannotBeReadConfirmsNothing(t *testing.T) {
	h := newHarness(t)
	h.kv.loadErr = errors.New("disk 7")
	for _, m := range []string{"GET", "POST"} {
		code, _, raw := h.do(m, path, `{"devices":[{"id":"a1","fingerprint":"SHA256:a"}]}`)
		if code != 500 || strings.Contains(raw, "disk 7") {
			t.Errorf("%s = %d %s", m, code, raw)
		}
	}
	h.kv.loadErr, h.kv.saveErr = nil, errors.New("full")
	if code, _, _ := h.do("POST", path, `{"devices":[{"id":"a1","fingerprint":"SHA256:a"}]}`); code != 500 || len(h.audited) != 0 {
		t.Errorf("failed save = %d, audited %v", code, h.audited)
	}
	h.devErr = errors.New("pins")
	if code, _, _ := h.do("GET", path, ""); code != 500 {
		t.Errorf("unreadable saved keys = %d", code)
	}
	bad := store(t, &memKV{b: []byte("{")})
	if _, err := bad.All("acme"); err == nil {
		t.Error("a broken document read as nothing confirmed, without an error")
	}
}

func TestDrop(t *testing.T) {
	kv := &memKV{}
	s := store(t, kv)
	if err := s.Confirm("Acme ", "alice", map[string]string{"10.0.0.1": "SHA256:a", "10.0.0.2": "SHA256:b"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Drop("acme", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Drop("globex", "10.0.0.2"); err != nil {
		t.Fatal(err)
	}
	all, err := store(t, kv).All("acme")
	if err != nil || len(all) != 1 || all["10.0.0.2"].Fingerprint != "SHA256:b" {
		t.Errorf("left = %v %v", all, err)
	}
	if s.Confirm("", "alice", map[string]string{"a": "b"}) == nil || s.Confirm("acme", "alice", map[string]string{"a": ""}) == nil {
		t.Error("an empty workspace or fingerprint was accepted")
	}
	if _, err := NewStore(nil, "k", time.Now); err == nil {
		t.Error("a store without a KV")
	}
	if _, err := NewAPI(APIDeps{}); err == nil {
		t.Error("an API without deps")
	}
}
