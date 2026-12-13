// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"
	"unicode"

	"netops/backend/internal/devicessh"
)

// login.go — the BACKUP LOGIN: the read-only SSH account configuration backup
// logs in with, set from the product instead of from deployment/docker/.env.
//
// Until this file the capture identity could only come from the
// CONFIG_BACKUP_SSH_* environment variables. A customer never edits .env (owner
// rule), so on a real install there was no way at all to give the feature a
// login: every capture failed with "no config-capture credential configured"
// and "Back up now" did nothing visible (owner report 2026-11-30).
//
// SCOPE. A login belongs to a SCOPE, which is a tenant id: a tenant's own
// devices are logged into with that tenant's login. One extra scope, "global",
// holds the PLATFORM DEFAULT, used for any tenant that has not set its own —
// on a single-tenant install (most on-prem boxes) the one login the operator
// sets. Resolution for a device is, in order:
//
//	1. the device's OWNING tenant's login (the inventory row's tenant — never a
//	   request field, §3a rule 2);
//	2. the platform default ("global");
//	3. the install-time default (the legacy CONFIG_BACKUP_SSH_* variables),
//	   supplied by the composition root;
//	4. none → ErrNoCredential, which the operator reads as "set a backup login".
//
// §3a. The store is keyed by scope and has NO list operation: every read and
// write names exactly one scope, which the HTTP layer derives from the caller's
// principal. Writing the platform default is platform-owner only (§3a rule 3:
// it applies to every tenant's devices); the gate is the composition root's.
//
// §8. The password, private key and passphrase are SEALED with the platform
// vault under the scope's own DEK before they are written, the store refuses to
// write at all while sealing is dormant, and no response, log line or audit
// detail ever carries one — the API reports only the username, the method and
// who set it when.

// PlatformLoginScope is the scope of the platform-default login. It equals the
// platform's global tenant id, so the platform owner's own scope maps onto it.
const PlatformLoginScope = "global"

// Bounds on a submitted login (§3: every input is hostile, §9: bounded).
const (
	maxLoginUsername   = 64
	maxLoginPassword   = 256
	maxLoginPrivateKey = 16 << 10
	maxLoginPassphrase = 256
	// MaxLoginBody bounds the PUT body (a 4096-bit RSA key in PEM is ~3.3 KiB).
	MaxLoginBody = 32 << 10
)

// Vault field ids for the sealed secrets (AAD-bound per field and per scope).
// The prefix says which account a secret belongs to, so a sealed value copied
// from one store into the other does not open.
const (
	loginFieldsDevice    = "configstore.login."         // the device login
	loginFieldsCapture   = "configstore.capture_login." // the account for packet captures
	loginFieldPassword   = "password"                   // #nosec G101 -- vault field id, not a credential
	loginFieldPrivateKey = "key"                        // #nosec G101 -- vault field id, not a credential
	loginFieldPassphrase = "passphrase"                 // #nosec G101 -- vault field id, not a credential
)

// Login errors. Each is a 400 at the API except ErrSealingDormant (503).
var (
	ErrLoginUsername   = errors.New("username is required: 1–64 characters, no spaces or control characters")
	ErrLoginIncomplete = errors.New("a password or a private key is required")
	ErrLoginPassword   = errors.New("password must be at most 256 characters, with no control characters")
	ErrLoginKey        = errors.New("private key is not a readable OpenSSH/PEM private key (or the passphrase is wrong)")
	ErrLoginScope      = errors.New("no login scope")
	ErrSealingDormant  = errors.New("the platform sealing provider is off, so a device login cannot be stored safely")
)

// LoginSource says where the login a device would use comes from.
type LoginSource string

// The login sources, in resolution order.
const (
	LoginFromTenant   LoginSource = "tenant"
	LoginFromPlatform LoginSource = "platform"
	LoginFromInstall  LoginSource = "install"
	LoginNone         LoginSource = "none"
)

// LoginKV is the persistence seam: the platform's Load/Save blob contract
// (platformdb), where a missing key is an fs.ErrNotExist-wrapped error.
type LoginKV interface {
	Load(key string) ([]byte, error)
	Save(key string, data []byte) error
}

// LoginInput is a login as submitted. Empty secret fields on an UPDATE keep the
// stored ones (so changing the username does not force retyping the password).
type LoginInput struct {
	Username   string `json:"username"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

// LoginInfo is the PUBLIC view of one scope's login. It never carries a secret.
type LoginInfo struct {
	Configured bool       `json:"configured"`
	Username   string     `json:"username,omitempty"`
	Method     string     `json:"method,omitempty"` // password | key | key+password
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
	UpdatedBy  string     `json:"updated_by,omitempty"`
}

// loginRecord is one scope's stored login; the three secrets are SEALED.
type loginRecord struct {
	Username   string    `json:"username"`
	Password   string    `json:"password,omitempty"`
	PrivateKey string    `json:"private_key,omitempty"`
	Passphrase string    `json:"passphrase,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
	UpdatedBy  string    `json:"updated_by,omitempty"`
}

type loginDoc struct {
	Version int                    `json:"version"`
	Logins  map[string]loginRecord `json:"logins"`
}

// LoginStore holds the backup logins, one per scope.
//
// It re-reads the backing key on every call rather than caching: logins are
// read once per capture and written by a human, and a cache would let a
// rotation on one API replica go unseen on another.
type LoginStore struct {
	mu     sync.Mutex
	kv     LoginKV
	key    string
	sealer Sealer
	now    func() time.Time
	fields string // the vault field prefix
}

// NewLoginStore builds the store over its injected seams (§5).
func NewLoginStore(kv LoginKV, key string, sealer Sealer, now func() time.Time) (*LoginStore, error) {
	switch {
	case kv == nil:
		return nil, errors.New("configstore: login store needs a KV")
	case strings.TrimSpace(key) == "":
		return nil, errors.New("configstore: login store needs a key")
	case sealer == nil:
		return nil, errors.New("configstore: login store needs a sealer")
	case now == nil:
		return nil, errors.New("configstore: login store needs a clock")
	}
	return &LoginStore{kv: kv, key: key, sealer: sealer, now: now, fields: loginFieldsDevice}, nil
}

// NewCaptureLoginStore is the same store for the separate account a workspace
// may keep for packet captures, which needs more rights than reading does.
func NewCaptureLoginStore(kv LoginKV, key string, sealer Sealer, now func() time.Time) (*LoginStore, error) {
	s, err := NewLoginStore(kv, key, sealer, now)
	if err != nil {
		return nil, err
	}
	s.fields = loginFieldsCapture
	return s, nil
}

func (s *LoginStore) read() (loginDoc, error) {
	doc := loginDoc{Version: 1, Logins: map[string]loginRecord{}}
	b, err := s.kv.Load(s.key)
	if errors.Is(err, fs.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, fmt.Errorf("configstore: backup logins could not be read: %w", err)
	}
	if len(b) == 0 {
		return doc, nil
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("configstore: backup logins could not be parsed: %w", err)
	}
	if doc.Logins == nil {
		doc.Logins = map[string]loginRecord{}
	}
	return doc, nil
}

func (s *LoginStore) write(doc loginDoc) error {
	doc.Version = 1
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return s.kv.Save(s.key, b)
}

func normScope(scope string) (string, error) {
	sc := NormTenant(scope)
	if sc == "" {
		return "", ErrLoginScope
	}
	return sc, nil
}

func (r loginRecord) info() LoginInfo {
	method := "password"
	switch {
	case r.PrivateKey != "" && r.Password != "":
		method = "key+password"
	case r.PrivateKey != "":
		method = "key"
	}
	at := r.UpdatedAt.UTC()
	return LoginInfo{Configured: true, Username: r.Username, Method: method, UpdatedAt: &at, UpdatedBy: r.UpdatedBy}
}

// Info returns one scope's public login view (Configured=false when none).
func (s *LoginStore) Info(scope string) (LoginInfo, error) {
	sc, err := normScope(scope)
	if err != nil {
		return LoginInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.read()
	if err != nil {
		return LoginInfo{}, err
	}
	rec, ok := doc.Logins[sc]
	if !ok {
		return LoginInfo{}, nil
	}
	return rec.info(), nil
}

// validUsername: 1–64 characters, no whitespace, no control characters.
func validUsername(u string) bool {
	if u == "" || len(u) > maxLoginUsername {
		return false
	}
	for _, r := range u {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

func noControl(v string) bool {
	for _, r := range v {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// validate checks a submitted login. The key is PARSED, so a typo is refused
// at save time rather than surfacing as a failed backup a day later.
func (in LoginInput) validate() error {
	if !validUsername(in.Username) {
		return ErrLoginUsername
	}
	if len(in.Password) > maxLoginPassword || !noControl(in.Password) {
		return ErrLoginPassword
	}
	if len(in.Passphrase) > maxLoginPassphrase || !noControl(in.Passphrase) {
		return ErrLoginKey
	}
	if in.PrivateKey != "" {
		if len(in.PrivateKey) > maxLoginPrivateKey {
			return ErrLoginKey
		}
		if _, err := devicessh.ParsePrivateKey(in.PrivateKey, in.Passphrase); err != nil {
			return ErrLoginKey
		}
	}
	return nil
}

func (s *LoginStore) seal(scope, field, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	sealed, err := s.sealer.Seal(scope, s.fields+field, plaintext)
	if err != nil {
		return "", fmt.Errorf("configstore: device login could not be sealed: %w", err)
	}
	// Prove the value really is sealed before it reaches storage (§8) — a
	// passthrough sealer must never write a cleartext password.
	if !strings.HasPrefix(sealed, s.sealer.Marker()) {
		return "", ErrSealingDormant
	}
	return sealed, nil
}

// Set stores one scope's login. actor is the authenticated principal (never a
// body field). Empty secrets on an existing scope keep the stored ones; on a
// new scope at least one secret is required.
func (s *LoginStore) Set(scope string, in LoginInput, actor string) (LoginInfo, error) {
	sc, err := normScope(scope)
	if err != nil {
		return LoginInfo{}, err
	}
	in.Username = strings.TrimSpace(in.Username)
	if err := in.validate(); err != nil {
		return LoginInfo{}, err
	}
	if !s.sealer.Active() {
		return LoginInfo{}, ErrSealingDormant
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.read()
	if err != nil {
		return LoginInfo{}, err
	}
	rec := loginRecord{Username: in.Username, UpdatedAt: s.now().UTC(), UpdatedBy: actor}
	if in.Password == "" && in.PrivateKey == "" {
		prev, ok := doc.Logins[sc]
		if !ok || (prev.Password == "" && prev.PrivateKey == "") {
			return LoginInfo{}, ErrLoginIncomplete
		}
		rec.Password, rec.PrivateKey, rec.Passphrase = prev.Password, prev.PrivateKey, prev.Passphrase
	} else {
		if rec.Password, err = s.seal(sc, loginFieldPassword, in.Password); err != nil {
			return LoginInfo{}, err
		}
		if rec.PrivateKey, err = s.seal(sc, loginFieldPrivateKey, in.PrivateKey); err != nil {
			return LoginInfo{}, err
		}
		if in.PrivateKey != "" {
			if rec.Passphrase, err = s.seal(sc, loginFieldPassphrase, in.Passphrase); err != nil {
				return LoginInfo{}, err
			}
		}
	}
	doc.Logins[sc] = rec
	if err := s.write(doc); err != nil {
		return LoginInfo{}, fmt.Errorf("configstore: device login was not saved: %w", err)
	}
	return rec.info(), nil
}

// Clear removes one scope's login. removed=false when there was none.
func (s *LoginStore) Clear(scope string) (bool, error) {
	sc, err := normScope(scope)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.read()
	if err != nil {
		return false, err
	}
	if _, ok := doc.Logins[sc]; !ok {
		return false, nil
	}
	delete(doc.Logins, sc)
	if err := s.write(doc); err != nil {
		return false, fmt.Errorf("configstore: device login was not removed: %w", err)
	}
	return true, nil
}

// Own opens the login saved for exactly this scope: no platform default and no
// support login. ok=false when the scope has none.
func (s *LoginStore) Own(scope string) (Credential, bool, error) { return s.credential(scope) }

// credential opens one scope's login. ok=false when the scope has none.
func (s *LoginStore) credential(scope string) (Credential, bool, error) {
	sc := NormTenant(scope)
	if sc == "" {
		return Credential{}, false, nil // an empty scope simply has no login
	}
	s.mu.Lock()
	doc, err := s.read()
	s.mu.Unlock()
	if err != nil {
		return Credential{}, false, err
	}
	rec, ok := doc.Logins[sc]
	if !ok {
		return Credential{}, false, nil
	}
	cred, err := s.open(sc, rec)
	if err != nil {
		return Credential{}, false, err
	}
	return cred, true, nil
}

// open unseals one record under the scope it was saved for.
func (s *LoginStore) open(scope string, rec loginRecord) (Credential, error) {
	cred := Credential{Username: rec.Username}
	for _, f := range []struct {
		field, sealed string
		into          *string
	}{
		{loginFieldPassword, rec.Password, &cred.Password},
		{loginFieldPrivateKey, rec.PrivateKey, &cred.PrivateKey},
		{loginFieldPassphrase, rec.Passphrase, &cred.Passphrase},
	} {
		if f.sealed == "" {
			continue
		}
		plain, err := s.sealer.Open(scope, s.fields+f.field, f.sealed)
		if err != nil {
			return Credential{}, fmt.Errorf("configstore: device login could not be unsealed: %w", err)
		}
		*f.into = plain
	}
	return cred, nil
}

// InstallLogin yields the install-time default login (the legacy environment
// variables); ok=false when none is configured. Supplied by the composition
// root, which owns the environment.
type InstallLogin func() (Credential, bool, error)

// Resolve returns the login a capture of a device owned by `owner` uses, and
// where it came from. ErrNoCredential (wrapped) when nothing resolves.
func (s *LoginStore) Resolve(owner string, install InstallLogin) (Credential, LoginSource, error) {
	scopes := []struct {
		scope string
		src   LoginSource
	}{{NormTenant(owner), LoginFromTenant}, {PlatformLoginScope, LoginFromPlatform}}
	for i, sc := range scopes {
		if sc.scope == "" || (i == 0 && sc.scope == PlatformLoginScope) {
			continue // the platform scope is tried once, as the default
		}
		cred, ok, err := s.credential(sc.scope)
		if err != nil {
			return Credential{}, LoginNone, err
		}
		if ok {
			return cred, sc.src, nil
		}
	}
	if install != nil {
		cred, ok, err := install()
		if err != nil {
			return Credential{}, LoginNone, err
		}
		if ok {
			return cred, LoginFromInstall, nil
		}
	}
	return Credential{}, LoginNone, ErrNoCredential
}

// EffectiveSource reports which source a device owned by `owner` would use,
// without opening any secret. It answers the UI's "will backup work here?".
func (s *LoginStore) EffectiveSource(owner string, installConfigured bool) (LoginSource, error) {
	s.mu.Lock()
	doc, err := s.read()
	s.mu.Unlock()
	if err != nil {
		return LoginNone, err
	}
	if o := NormTenant(owner); o != "" && o != PlatformLoginScope {
		if _, ok := doc.Logins[o]; ok {
			return LoginFromTenant, nil
		}
	}
	if _, ok := doc.Logins[PlatformLoginScope]; ok {
		return LoginFromPlatform, nil
	}
	if installConfigured {
		return LoginFromInstall, nil
	}
	return LoginNone, nil
}
