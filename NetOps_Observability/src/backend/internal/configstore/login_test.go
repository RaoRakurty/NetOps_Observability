// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// login_test.go — the backup login: sealed at rest, keyed by scope with no
// cross-scope read, resolved tenant → platform → install, and served without
// ever returning a secret.

// memKV is the platformdb Load/Save contract in memory (missing = ErrNotExist).
type memKV struct {
	mu   sync.Mutex
	data map[string][]byte
	err  error
}

func newMemKV() *memKV { return &memKV{data: map[string][]byte{}} }

func (m *memKV) Load(key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	b, ok := m.data[key]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: key, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), b...), nil
}

func (m *memKV) Save(key string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.data[key] = append([]byte(nil), b...)
	return nil
}

func (m *memKV) raw(key string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return string(m.data[key])
}

const (
	loginKey       = "/data/config_backup_logins.json"
	canaryPassword = "S3cr3t-Backup-Pw!"
)

func newLoginStore(t *testing.T, kv *memKV, active bool) *LoginStore {
	t.Helper()
	st, err := NewLoginStore(kv, loginKey, &fakeSealer{active: active},
		func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatalf("NewLoginStore: %v", err)
	}
	return st
}

func testPrivateKeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk))
}

func TestNewLoginStoreRefusesMissingSeams(t *testing.T) {
	now := func() time.Time { return time.Time{} }
	s := &fakeSealer{active: true}
	for name, fn := range map[string]func() (*LoginStore, error){
		"kv":     func() (*LoginStore, error) { return NewLoginStore(nil, loginKey, s, now) },
		"key":    func() (*LoginStore, error) { return NewLoginStore(newMemKV(), " ", s, now) },
		"sealer": func() (*LoginStore, error) { return NewLoginStore(newMemKV(), loginKey, nil, now) },
		"clock":  func() (*LoginStore, error) { return NewLoginStore(newMemKV(), loginKey, s, nil) },
	} {
		if _, err := fn(); err == nil {
			t.Errorf("missing %s was accepted", name)
		}
	}
}

func TestLoginIsSealedAtRestAndNeverInTheInfo(t *testing.T) {
	kv := newMemKV()
	st := newLoginStore(t, kv, true)
	info, err := st.Set("acme", LoginInput{Username: "backup-ro", Password: canaryPassword}, "ops@acme")
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !info.Configured || info.Username != "backup-ro" || info.Method != "password" || info.UpdatedBy != "ops@acme" {
		t.Fatalf("info = %+v", info)
	}
	if strings.Contains(kv.raw(loginKey), canaryPassword) {
		t.Fatal("§8: the password reached storage in cleartext")
	}
	if !strings.Contains(kv.raw(loginKey), fakeMarker) {
		t.Fatal("the stored password does not carry the sealer's marker")
	}
	b, _ := json.Marshal(info)
	if strings.Contains(string(b), canaryPassword) {
		t.Fatal("the public info carried the password")
	}
	cred, src, err := st.Resolve("acme", nil)
	if err != nil || src != LoginFromTenant || cred.Password != canaryPassword || cred.Username != "backup-ro" {
		t.Fatalf("Resolve = %+v %v %v", cred, src, err)
	}
}

func TestLoginRefusesToStoreWhileSealingIsDormant(t *testing.T) {
	kv := newMemKV()
	st := newLoginStore(t, kv, false)
	_, err := st.Set("acme", LoginInput{Username: "u", Password: canaryPassword}, "x")
	if !errors.Is(err, ErrSealingDormant) {
		t.Fatalf("err = %v, want ErrSealingDormant", err)
	}
	if kv.raw(loginKey) != "" {
		t.Fatal("something was written while sealing was dormant")
	}
}

func TestLoginValidation(t *testing.T) {
	st := newLoginStore(t, newMemKV(), true)
	key := testPrivateKeyPEM(t)
	for name, tc := range map[string]struct {
		in   LoginInput
		want error
	}{
		"empty user":       {LoginInput{Password: "p"}, ErrLoginUsername},
		"space in user":    {LoginInput{Username: "a b", Password: "p"}, ErrLoginUsername},
		"control in user":  {LoginInput{Username: "a\x01", Password: "p"}, ErrLoginUsername},
		"long user":        {LoginInput{Username: strings.Repeat("u", 65), Password: "p"}, ErrLoginUsername},
		"no secret":        {LoginInput{Username: "u"}, ErrLoginIncomplete},
		"newline password": {LoginInput{Username: "u", Password: "a\nb"}, ErrLoginPassword},
		"long password":    {LoginInput{Username: "u", Password: strings.Repeat("p", 257)}, ErrLoginPassword},
		"garbage key":      {LoginInput{Username: "u", PrivateKey: "not a key"}, ErrLoginKey},
		"huge key":         {LoginInput{Username: "u", PrivateKey: strings.Repeat("k", maxLoginPrivateKey+1)}, ErrLoginKey},
	} {
		if _, err := st.Set("acme", tc.in, "x"); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	info, err := st.Set("acme", LoginInput{Username: "u", PrivateKey: key}, "x")
	if err != nil || info.Method != "key" {
		t.Fatalf("a valid key was refused: %+v %v", info, err)
	}
	if _, err := st.Set("", LoginInput{Username: "u", Password: "p"}, "x"); !errors.Is(err, ErrLoginScope) {
		t.Errorf("empty scope err = %v", err)
	}
}

func TestLoginUpdateWithoutSecretKeepsTheStoredOne(t *testing.T) {
	st := newLoginStore(t, newMemKV(), true)
	if _, err := st.Set("acme", LoginInput{Username: "old", Password: canaryPassword}, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Set("acme", LoginInput{Username: "renamed"}, "y"); err != nil {
		t.Fatalf("rename without retyping the password: %v", err)
	}
	cred, _, err := st.Resolve("acme", nil)
	if err != nil || cred.Username != "renamed" || cred.Password != canaryPassword {
		t.Fatalf("after rename: %+v %v", cred, err)
	}
}

// §3a: one scope's login is never read for another; the platform default is
// the only shared fallback, and a tenant's own login beats it.
func TestLoginScopesAreIsolatedAndResolveInOrder(t *testing.T) {
	st := newLoginStore(t, newMemKV(), true)
	if _, err := st.Set("acme", LoginInput{Username: "acme-ro", Password: "acme-pw"}, "x"); err != nil {
		t.Fatal(err)
	}
	if info, _ := st.Info("globex"); info.Configured {
		t.Fatalf("TENANT LEAK: globex sees acme's login: %+v", info)
	}
	if _, src, err := st.Resolve("globex", nil); !errors.Is(err, ErrNoCredential) || src != LoginNone {
		t.Fatalf("globex must resolve to nothing, got %v %v", src, err)
	}

	if _, err := st.Set(PlatformLoginScope, LoginInput{Username: "platform-ro", Password: "plat-pw"}, "root"); err != nil {
		t.Fatal(err)
	}
	cred, src, err := st.Resolve("globex", nil)
	if err != nil || src != LoginFromPlatform || cred.Username != "platform-ro" {
		t.Fatalf("globex should fall back to the platform default: %+v %v %v", cred, src, err)
	}
	cred, src, _ = st.Resolve("acme", nil)
	if src != LoginFromTenant || cred.Username != "acme-ro" {
		t.Fatalf("acme's own login must win: %+v %v", cred, src)
	}
	install := func() (Credential, bool, error) { return Credential{Username: "env-ro", Password: "env"}, true, nil }
	if removed, err := st.Clear(PlatformLoginScope); err != nil || !removed {
		t.Fatalf("Clear platform: %v %v", removed, err)
	}
	cred, src, err = st.Resolve("globex", install)
	if err != nil || src != LoginFromInstall || cred.Username != "env-ro" {
		t.Fatalf("the install default is the last fallback: %+v %v %v", cred, src, err)
	}
	if removed, _ := st.Clear("globex"); removed {
		t.Fatal("clearing a scope with no login reported a removal")
	}
}

func TestLoginRecordCopiedToAnotherScopeDoesNotOpen(t *testing.T) {
	kv := newMemKV()
	st := newLoginStore(t, kv, true)
	if _, err := st.Set("acme", LoginInput{Username: "acme-ro", Password: canaryPassword}, "x"); err != nil {
		t.Fatal(err)
	}
	var doc loginDoc
	if err := json.Unmarshal([]byte(kv.raw(loginKey)), &doc); err != nil {
		t.Fatal(err)
	}
	doc.Logins["globex"] = doc.Logins["acme"]
	b, _ := json.Marshal(doc)
	if err := kv.Save(loginKey, b); err != nil {
		t.Fatal(err)
	}
	cred, _, err := st.Resolve("globex", nil)
	if err == nil && cred.Password == canaryPassword {
		t.Fatal("a sealed login copied between scopes opened under the wrong scope")
	}
}

func TestLoginStoreSurfacesBackendErrors(t *testing.T) {
	kv := newMemKV()
	st := newLoginStore(t, kv, true)
	kv.err = errors.New("disk on fire")
	if _, err := st.Info("acme"); err == nil {
		t.Error("Info swallowed a backend error")
	}
	if _, err := st.Set("acme", LoginInput{Username: "u", Password: "p"}, "x"); err == nil {
		t.Error("Set swallowed a backend error")
	}
	if _, _, err := st.Resolve("acme", nil); err == nil || errors.Is(err, ErrNoCredential) {
		t.Errorf("Resolve must report the backend error, not 'no login': %v", err)
	}
	kv.err = nil
	if err := kv.Save(loginKey, []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Info("acme"); err == nil {
		t.Error("a corrupt register was read as empty")
	}
}

func TestEffectiveSource(t *testing.T) {
	st := newLoginStore(t, newMemKV(), true)
	for _, tc := range []struct {
		owner   string
		install bool
		want    LoginSource
	}{{"acme", false, LoginNone}, {"acme", true, LoginFromInstall}, {PlatformLoginScope, true, LoginFromInstall}} {
		if got, err := st.EffectiveSource(tc.owner, tc.install); err != nil || got != tc.want {
			t.Errorf("EffectiveSource(%q,%v) = %v %v, want %v", tc.owner, tc.install, got, err, tc.want)
		}
	}
	if _, err := st.Set(PlatformLoginScope, LoginInput{Username: "p", Password: "p"}, "root"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.EffectiveSource("acme", true); got != LoginFromPlatform {
		t.Errorf("acme with only a platform default = %v", got)
	}
	if _, err := st.Set("acme", LoginInput{Username: "a", Password: "a"}, "x"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.EffectiveSource("acme", true); got != LoginFromTenant {
		t.Errorf("acme with its own login = %v", got)
	}
}

// ── the HTTP surface ────────────────────────────────────────────────────────

type loginFixture struct {
	t      *testing.T
	api    *LoginAPI
	store  *LoginStore
	kv     *memKV
	p      LoginPrincipal
	deny   bool
	audits []map[string]any
}

func newLoginFixture(t *testing.T) *loginFixture {
	t.Helper()
	f := &loginFixture{t: t, kv: newMemKV()}
	f.store = newLoginStore(t, f.kv, true)
	api, err := NewLoginAPI(LoginAPIDeps{
		Store: f.store,
		Authz: func(w http.ResponseWriter, _ *http.Request) (LoginPrincipal, bool) {
			if f.deny {
				http.Error(w, "forbidden", http.StatusForbidden)
				return LoginPrincipal{}, false
			}
			return f.p, true
		},
		Audit: func(_ *http.Request, tenant, action string, detail map[string]any) {
			cp := map[string]any{"tenant": tenant, "action": action}
			for k, v := range detail {
				cp[k] = v
			}
			f.audits = append(f.audits, cp)
		},
		WriteJSON:  testWriteJSON,
		WriteError: testWriteError,
		LogError:   func(string, map[string]any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.api = api
	return f
}

func (f *loginFixture) do(method, body string) (*httptest.ResponseRecorder, map[string]any) {
	f.t.Helper()
	r := httptest.NewRequest(method, "/api/config/backup-login", strings.NewReader(body))
	w := httptest.NewRecorder()
	f.api.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestNewLoginAPIRefusesIncompleteDeps(t *testing.T) {
	if _, err := NewLoginAPI(LoginAPIDeps{}); err == nil {
		t.Fatal("incomplete deps accepted")
	}
}

func TestLoginAPIContractNeverReturnsTheSecret(t *testing.T) {
	f := newLoginFixture(t)
	f.p = LoginPrincipal{Scope: "acme", Subject: "ops@acme", CanWrite: true}

	w, body := f.do(http.MethodGet, "")
	if w.Code != 200 || body["scope"] != "tenant" || body["effective"] != string(LoginNone) || body["can_edit"] != true {
		t.Fatalf("empty GET = %d %v", w.Code, body)
	}
	if login, _ := body["login"].(map[string]any); login["configured"] != false {
		t.Fatalf("login = %v", body["login"])
	}
	if body["where"] != LoginPlaceHint {
		t.Errorf("where = %v", body["where"])
	}

	w, body = f.do(http.MethodPut, `{"username":"backup-ro","password":"`+canaryPassword+`"}`)
	if w.Code != 200 {
		t.Fatalf("PUT = %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), canaryPassword) {
		t.Fatal("§8: the PUT response echoed the password")
	}
	login, _ := body["login"].(map[string]any)
	if login["configured"] != true || login["username"] != "backup-ro" || body["effective"] != string(LoginFromTenant) {
		t.Fatalf("after PUT = %v", body)
	}
	if len(f.audits) != 1 || f.audits[0]["action"] != "config_backup_login_set" || f.audits[0]["tenant"] != "acme" {
		t.Fatalf("audits = %v", f.audits)
	}
	if b, _ := json.Marshal(f.audits); strings.Contains(string(b), canaryPassword) {
		t.Fatal("§8: the audit detail carried the password")
	}

	w, _ = f.do(http.MethodGet, "")
	if strings.Contains(w.Body.String(), canaryPassword) {
		t.Fatal("§8: GET returned the password")
	}

	w, body = f.do(http.MethodDelete, "")
	if w.Code != 200 || body["effective"] != string(LoginNone) {
		t.Fatalf("DELETE = %d %v", w.Code, body)
	}
	if len(f.audits) != 2 || f.audits[1]["action"] != "config_backup_login_cleared" {
		t.Fatalf("audits after delete = %v", f.audits)
	}
}

func TestLoginAPIRefusesBodyTenantAndBadInput(t *testing.T) {
	f := newLoginFixture(t)
	f.p = LoginPrincipal{Scope: "acme", Subject: "ops@acme", CanWrite: true}
	for _, body := range []string{
		`{"username":"u","password":"p","tenant_id":"globex"}`, // §3a rule 2: no tenant in a body
		`{"username":"u"}`,
		`{"username":"has space","password":"p"}`,
		`not json`,
	} {
		if w, _ := f.do(http.MethodPut, body); w.Code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400", body, w.Code)
		}
	}
	if info, _ := f.store.Info("globex"); info.Configured {
		t.Fatal("TENANT LEAK: a body tenant_id wrote globex's login")
	}
	big := `{"username":"u","password":"` + strings.Repeat("p", MaxLoginBody) + `"}`
	if w, _ := f.do(http.MethodPut, big); w.Code != http.StatusBadRequest {
		t.Errorf("oversized body = %d, want 400", w.Code)
	}
}

func TestLoginAPIWriteGateAndMethods(t *testing.T) {
	f := newLoginFixture(t)
	f.p = LoginPrincipal{Scope: "acme", Subject: "ro@acme", CanWrite: false}
	if w, _ := f.do(http.MethodPut, `{"username":"u","password":"p"}`); w.Code != http.StatusForbidden {
		t.Fatalf("read-only PUT = %d", w.Code)
	}
	if w, _ := f.do(http.MethodDelete, ""); w.Code != http.StatusForbidden {
		t.Fatalf("read-only DELETE = %d", w.Code)
	}
	if w, _ := f.do(http.MethodGet, ""); w.Code != http.StatusOK {
		t.Fatalf("read-only GET = %d", w.Code)
	}
	if w, _ := f.do(http.MethodPost, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d", w.Code)
	}
	f.p = LoginPrincipal{Scope: "", CanWrite: true}
	if w, _ := f.do(http.MethodGet, ""); w.Code != http.StatusForbidden {
		t.Fatalf("no scope = %d", w.Code)
	}
	f.deny = true
	if w, _ := f.do(http.MethodGet, ""); w.Code != http.StatusForbidden {
		t.Fatalf("authz refusal = %d", w.Code)
	}
}

func TestLoginAPIPlatformScope(t *testing.T) {
	f := newLoginFixture(t)
	f.p = LoginPrincipal{Scope: PlatformLoginScope, Subject: "root", CanWrite: true}
	w, body := f.do(http.MethodPut, `{"username":"plat","password":"p"}`)
	if w.Code != 200 || body["scope"] != "platform" || body["effective"] != string(LoginFromPlatform) {
		t.Fatalf("platform PUT = %d %v", w.Code, body)
	}
	// A tenant now sees the platform default as its effective source, but not
	// as its own login.
	f.p = LoginPrincipal{Scope: "acme", Subject: "ops@acme"}
	_, body = f.do(http.MethodGet, "")
	login, _ := body["login"].(map[string]any)
	if login["configured"] != false || body["effective"] != string(LoginFromPlatform) {
		t.Fatalf("tenant view of a platform default = %v", body)
	}
}

func TestLoginAPISealingDormantIs503(t *testing.T) {
	f := newLoginFixture(t)
	f.store.sealer = &fakeSealer{active: false}
	f.p = LoginPrincipal{Scope: "acme", CanWrite: true}
	if w, _ := f.do(http.MethodPut, `{"username":"u","password":"p"}`); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("dormant sealing PUT = %d", w.Code)
	}
}

func TestLoginAPIBackendFailureIs500(t *testing.T) {
	f := newLoginFixture(t)
	f.p = LoginPrincipal{Scope: "acme", CanWrite: true}
	f.kv.err = os.ErrPermission
	if w, _ := f.do(http.MethodGet, ""); w.Code != http.StatusInternalServerError {
		t.Fatalf("GET with a broken backend = %d", w.Code)
	}
	if w, _ := f.do(http.MethodPut, `{"username":"u","password":"p"}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("PUT with a broken backend = %d", w.Code)
	}
	if w, _ := f.do(http.MethodDelete, ""); w.Code != http.StatusInternalServerError {
		t.Fatalf("DELETE with a broken backend = %d", w.Code)
	}
}

// The account for captures is its own: a sealed value copied from one store into
// the other does not open, and neither store falls back to the platform login.
func TestTheCaptureAccountIsSeparate(t *testing.T) {
	// Longer than the text both field names share: the fake sealer is a keystream.
	const long = canaryPassword + "-0123456789-0123456789"
	kv := newMemKV()
	device := newLoginStore(t, kv, true)
	capture, err := NewCaptureLoginStore(kv, "/data/capture.json", &fakeSealer{active: true}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{PlatformLoginScope, "acme"} {
		if _, err := device.Set(scope, LoginInput{Username: scope + "-ro", Password: long}, "ops"); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := device.Own("globex"); ok || err != nil {
		t.Errorf("globex has no login of its own: ok=%v, %v", ok, err)
	}
	if c, ok, err := device.Own("acme"); !ok || err != nil || c.Username != "acme-ro" {
		t.Errorf("acme = %q, %v, %v", c.Username, ok, err)
	}
	if err := kv.Save("/data/capture.json", []byte(kv.raw(loginKey))); err != nil {
		t.Fatal(err)
	}
	if c, _, err := capture.Own("acme"); err == nil && c.Password == long {
		t.Error("a device login opened as a capture account")
	}
	if _, err := capture.Set("acme", LoginInput{Username: "cap", Password: long}, "ops"); err != nil {
		t.Fatal(err)
	}
	if c, ok, err := capture.Own("acme"); !ok || err != nil || c.Password != long {
		t.Errorf("capture = %q, %v, %v", c.Username, ok, err)
	}
}
