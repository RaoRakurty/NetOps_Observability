// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertcontacts

// alertcontacts_test.go — validation, the kv store and the API, including the
// §3a isolation contract: own-only list, cross-tenant get/put/delete/test →
// 404, a body tenant ignored, the owner stamped from the token.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeAddress(t *testing.T) {
	good := []struct{ kind, in, want string }{
		{KindEmail, "NOC@Example.COM", "noc@example.com"},
		{KindEmail, "  sec.team+psirt@corp.example.org ", "sec.team+psirt@corp.example.org"},
		{KindSMS, "+1 (415) 555-0123", "+14155550123"},
		{KindSMS, "+44.20.7946.0958", "+442079460958"},
	}
	for _, c := range good {
		got, err := NormalizeAddress(c.kind, c.in)
		if err != nil || got != c.want {
			t.Errorf("%s %q → %q, %v; want %q", c.kind, c.in, got, err, c.want)
		}
	}
	bad := []struct{ kind, in string }{
		{KindEmail, ""},
		{KindEmail, "Name <noc@example.com>"},
		{KindEmail, "noc@example.com, other@example.com"},
		{KindEmail, "noc@localhost"},
		{KindEmail, "noc@example.com\r\nBcc: x@evil.example"},
		{KindEmail, strings.Repeat("a", 250) + "@example.com"},
		{KindEmail, "not-an-address"},
		{KindSMS, "4155550123"},
		{KindSMS, "+0123456789"},
		{KindSMS, "+1415555012345678"},
		{KindSMS, "+1415abc0123"},
		{"pager", "+14155550123"},
	}
	for _, c := range bad {
		if got, err := NormalizeAddress(c.kind, c.in); err == nil {
			t.Errorf("%s %q accepted as %q", c.kind, c.in, got)
		}
	}
}

func TestApplyInputKeepsKindAndAddress(t *testing.T) {
	cur := Contact{ID: "ac-000000000000000000000001", Kind: KindSMS, Address: "+14155550123", Enabled: true}
	if _, err := ApplyInput(cur, Input{Kind: KindEmail}); err == nil {
		t.Fatal("kind change must be refused")
	}
	off := false
	next, err := ApplyInput(cur, Input{Label: "on-call\x07 phone", Enabled: &off})
	if err != nil || next.Address != cur.Address || next.Enabled || next.Label != "on-call phone" {
		t.Fatalf("next = %+v, %v", next, err)
	}
}

func TestIDsAndTenantGuard(t *testing.T) {
	id, err := NewID()
	if err != nil || !ValidID(id) {
		t.Fatalf("id %q %v", id, err)
	}
	for _, bad := range []string{"", "ac-XYZ", "sn-000000000000000000000001", id + "0"} {
		if ValidID(bad) {
			t.Errorf("%q valid", bad)
		}
	}
	for _, bad := range []string{"", "global", "*", "__all__"} {
		if _, ok := CustomerTenant(bad); ok {
			t.Errorf("tenant %q accepted for a write", bad)
		}
	}
}

// memKV is an in-memory kv.
type memKV struct {
	mu   sync.Mutex
	data map[string][]byte
	err  error
}

func (m *memKV) kv() KV {
	return KV{Key: "/data/alert_contacts.json",
		Load: func(k string) ([]byte, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.err != nil {
				return nil, m.err
			}
			b, ok := m.data[k]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return b, nil
		},
		Save: func(k string, b []byte) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.data[k] = append([]byte(nil), b...)
			return nil
		}}
}

func newKV(t *testing.T) (*KVStore, *memKV) {
	t.Helper()
	m := &memKV{data: map[string][]byte{}}
	s, err := NewKVStore(m.kv())
	if err != nil {
		t.Fatal(err)
	}
	return s, m
}

func mk(t *testing.T, kind, addr string) Contact {
	t.Helper()
	c, err := FromInput(Input{Kind: kind, Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	c.ID, _ = NewID()
	c.CreatedAt = time.Now().UTC()
	return c
}

func TestKVStoreCapsDuplicatesAndTenantKeys(t *testing.T) {
	s, _ := newKV(t)
	ctx := context.Background()
	for i := 0; i < MaxSMS; i++ {
		if err := s.Create(ctx, "acme", mk(t, KindSMS, fmt.Sprintf("+1415555%04d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Create(ctx, "acme", mk(t, KindSMS, "+14155559999")); !errors.Is(err, ErrLimit) {
		t.Fatalf("over the cap: %v", err)
	}
	if err := s.Create(ctx, "globex", mk(t, KindSMS, "+14155559999")); err != nil {
		t.Fatalf("the cap is per tenant: %v", err)
	}
	if err := s.Create(ctx, "globex", mk(t, KindSMS, "+14155559999")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	if err := s.Create(ctx, "global", mk(t, KindEmail, "a@b.example")); !errors.Is(err, ErrTenant) {
		t.Fatalf("platform realm write: %v", err)
	}
	g, _ := s.List(ctx, "globex", false)
	if len(g) != 1 || g[0].TenantID != "globex" {
		t.Fatalf("globex sees %+v", g)
	}
	all, _ := s.List(ctx, "", true)
	if len(all) != MaxSMS+1 {
		t.Fatalf("cross read = %d", len(all))
	}
	// Another tenant's id is invisible, unchangeable, undeletable.
	if _, found, _ := s.Get(ctx, "acme", false, g[0].ID); found {
		t.Fatal("acme read globex's contact")
	}
	if ok, _ := s.Update(ctx, "acme", g[0]); ok {
		t.Fatal("acme updated globex's contact")
	}
	if ok, _ := s.Delete(ctx, "acme", g[0].ID); ok {
		t.Fatal("acme deleted globex's contact")
	}
}

func TestKVStoreUnreadableIsAnErrorNotEmpty(t *testing.T) {
	s, m := newKV(t)
	m.err = errors.New("permission denied")
	if _, err := s.List(context.Background(), "acme", false); err == nil {
		t.Fatal("an unreadable blob must not read as an empty contact list")
	}
	if err := s.Create(context.Background(), "acme", mk(t, KindEmail, "a@b.example")); err == nil {
		t.Fatal("a save over an unreadable blob must be refused")
	}
}

func TestRecipientsAreEnabledOnlyAndOwnTenant(t *testing.T) {
	s, _ := newKV(t)
	ctx := context.Background()
	on := mk(t, KindEmail, "noc@acme.example")
	off := mk(t, KindEmail, "old@acme.example")
	off.Enabled = false
	ph := mk(t, KindSMS, "+14155550100")
	for _, c := range []Contact{on, off, ph} {
		if err := s.Create(ctx, "acme", c); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Create(ctx, "globex", mk(t, KindEmail, "noc@globex.example")); err != nil {
		t.Fatal(err)
	}
	em, phones, err := Recipients(ctx, s, "ACME")
	if err != nil || len(em) != 1 || em[0] != "noc@acme.example" || len(phones) != 1 {
		t.Fatalf("emails=%v phones=%v err=%v", em, phones, err)
	}
	if em, ph, _ := Recipients(ctx, s, "global"); em != nil || ph != nil {
		t.Fatal("the platform realm has no recipients")
	}
}

// ── API ──────────────────────────────────────────────────────────────────────

type apiFix struct {
	api   *API
	store *KVStore
	sent  []string
	audit []map[string]any
	fail  error
}

func newAPI(t *testing.T) *apiFix {
	t.Helper()
	s, _ := newKV(t)
	f := &apiFix{store: s}
	api, err := NewAPI(APIDeps{
		Store: s,
		Authz: func(w http.ResponseWriter, r *http.Request, write bool) (Principal, bool) {
			// The test principal: X-Tenant is the TOKEN tenant (the real authz
			// derives it from the JWT). An empty header is the platform owner's
			// all-tenants scope.
			tn := r.Header.Get("X-Tenant")
			if tn == "" {
				return Principal{Tenant: "global", Cross: true, Subject: "owner"}, true
			}
			return Principal{Tenant: tn, Subject: "admin@" + tn}, true
		},
		Providers: func() Providers { return Providers{Email: true, SMS: "twilio"} },
		Test: func(_ context.Context, tenant string, c Contact) error {
			if f.fail != nil {
				return f.fail
			}
			f.sent = append(f.sent, tenant+"|"+c.Address)
			return nil
		},
		Audit:     func(_ *http.Request, action string, d map[string]any) { f.audit = append(f.audit, d) },
		WriteJSON: writeJSONT,
		WriteError: func(w http.ResponseWriter, st int, err error) {
			writeJSONT(w, st, map[string]string{"error": err.Error()})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.api = api
	return f
}

func writeJSONT(w http.ResponseWriter, st int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(st)
	_ = json.NewEncoder(w).Encode(v) // test helper
}

func (f *apiFix) do(t *testing.T, tenant, method, path, body string) (int, map[string]any) {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if tenant != "" {
		r.Header.Set("X-Tenant", tenant)
	}
	w := httptest.NewRecorder()
	if r.URL.Path == PathBase {
		f.api.HandleCollection(w, r)
	} else {
		f.api.HandleItem(w, r)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out) // test helper
	return w.Code, out
}

func TestAPIIsolationAcrossTenants(t *testing.T) {
	f := newAPI(t)
	// A body tenant is ignored: the owner is the token's.
	code, a := f.do(t, "acme", http.MethodPost, PathBase, `{"kind":"email","address":"noc@acme.example","tenant_id":"globex","as_tenant":"globex"}`)
	if code != http.StatusCreated || a["tenant_id"] != "acme" {
		t.Fatalf("create: %d %v", code, a)
	}
	acmeID := a["id"].(string)
	code, g := f.do(t, "globex", http.MethodPost, PathBase, `{"kind":"sms","address":"+14155550199"}`)
	if code != http.StatusCreated {
		t.Fatalf("create globex: %d %v", code, g)
	}
	globexID := g["id"].(string)

	// Own-only list.
	_, l := f.do(t, "acme", http.MethodGet, PathBase+"?as_tenant=globex&tenant=globex", "")
	cs := l["contacts"].([]any)
	if len(cs) != 1 || cs[0].(map[string]any)["id"] != acmeID {
		t.Fatalf("acme list = %v", cs)
	}
	// Cross-tenant get / put / delete / test → 404, and nothing changed.
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, PathBase + "/" + globexID, ""},
		{http.MethodPut, PathBase + "/" + globexID, `{"label":"pwned","enabled":false}`},
		{http.MethodDelete, PathBase + "/" + globexID, ""},
		{http.MethodPost, PathBase + "/" + globexID + "/test", ""},
	} {
		if code, _ := f.do(t, "acme", c.method, c.path, c.body); code != http.StatusNotFound {
			t.Fatalf("%s %s by acme = %d, want 404", c.method, c.path, code)
		}
	}
	code, gg := f.do(t, "globex", http.MethodGet, PathBase+"/"+globexID, "")
	if code != http.StatusOK || gg["label"] != nil || gg["enabled"] != true {
		t.Fatalf("globex's contact was touched: %d %v", code, gg)
	}
	if len(f.sent) != 0 {
		t.Fatalf("a cross-tenant test reached a recipient: %v", f.sent)
	}
	// The platform owner's all-tenants scope reads both but cannot write.
	_, all := f.do(t, "", http.MethodGet, PathBase, "")
	if len(all["contacts"].([]any)) != 2 {
		t.Fatalf("cross read = %v", all)
	}
	if code, _ := f.do(t, "", http.MethodPost, PathBase, `{"kind":"email","address":"x@y.example"}`); code != http.StatusBadRequest {
		t.Fatalf("a write with no workspace = %d, want 400", code)
	}
	if code, _ := f.do(t, "", http.MethodDelete, PathBase+"/"+acmeID, ""); code != http.StatusNotFound {
		t.Fatalf("an all-tenants delete = %d, want 404", code)
	}
	// Audit carries the id and kind, never the address.
	for _, d := range f.audit {
		for _, v := range d {
			if s, ok := v.(string); ok && strings.Contains(s, "@") {
				t.Fatalf("an address reached the audit detail: %v", d)
			}
		}
	}
}

func TestAPIValidationCapsAndTestSend(t *testing.T) {
	f := newAPI(t)
	if code, out := f.do(t, "acme", http.MethodPost, PathBase, `{"kind":"sms","address":"555-0123"}`); code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "international") {
		t.Fatalf("bad number: %d %v", code, out)
	}
	if code, _ := f.do(t, "acme", http.MethodPost, PathBase, `not json`); code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", code)
	}
	for i := 0; i < MaxEmail; i++ {
		if code, out := f.do(t, "acme", http.MethodPost, PathBase, fmt.Sprintf(`{"kind":"email","address":"u%d@acme.example"}`, i)); code != http.StatusCreated {
			t.Fatalf("create %d: %d %v", i, code, out)
		}
	}
	if code, _ := f.do(t, "acme", http.MethodPost, PathBase, `{"kind":"email","address":"one-more@acme.example"}`); code != http.StatusConflict {
		t.Fatalf("over the cap = %d, want 409", code)
	}
	_, l := f.do(t, "acme", http.MethodGet, PathBase, "")
	id := l["contacts"].([]any)[0].(map[string]any)["id"].(string)
	if code, _ := f.do(t, "acme", http.MethodPost, PathBase+"/"+id+"/test", ""); code != http.StatusOK || len(f.sent) != 1 {
		t.Fatalf("test send: %d %v", code, f.sent)
	}
	if code, _ := f.do(t, "acme", http.MethodPost, PathBase+"/"+id+"/test", ""); code != http.StatusTooManyRequests {
		t.Fatalf("an immediate second test = %d, want 429", code)
	}
	_, c := f.do(t, "acme", http.MethodGet, PathBase+"/"+id, "")
	if c["last_test"] != "sent" {
		t.Fatalf("test outcome not stamped: %v", c)
	}
	// A provider failure never surfaces the provider's text.
	f.fail = errors.New("smtp 550 <u1@acme.example> rejected, account AC123")
	id2 := l["contacts"].([]any)[1].(map[string]any)["id"].(string)
	code, out := f.do(t, "acme", http.MethodPost, PathBase+"/"+id2+"/test", "")
	if code != http.StatusBadGateway || strings.Contains(out["error"].(string), "@") || strings.Contains(out["error"].(string), "AC123") {
		t.Fatalf("failure: %d %v", code, out)
	}
	f.fail = Unavailable("this platform has no SMS provider")
	id3 := l["contacts"].([]any)[2].(map[string]any)["id"].(string)
	if code, out := f.do(t, "acme", http.MethodPost, PathBase+"/"+id3+"/test", ""); code != http.StatusConflict || !strings.Contains(out["error"].(string), "no SMS provider") {
		t.Fatalf("unavailable: %d %v", code, out)
	}
}

func TestAPITenantTestBudget(t *testing.T) {
	f := newAPI(t)
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	f.api.d.Now = func() time.Time { return now }
	for i := 0; i < testPerTenantHour; i++ {
		if !f.api.allowTest("acme", fmt.Sprintf("c%d", i), now) {
			t.Fatalf("test %d refused", i)
		}
	}
	if f.api.allowTest("acme", "c-next", now) {
		t.Fatal("the tenant's hourly test budget is not enforced")
	}
	if !f.api.allowTest("globex", "c-g", now) {
		t.Fatal("the budget is per tenant")
	}
	if !f.api.allowTest("acme", "c-later", now.Add(61*time.Minute)) {
		t.Fatal("the budget must refill after an hour")
	}
}
