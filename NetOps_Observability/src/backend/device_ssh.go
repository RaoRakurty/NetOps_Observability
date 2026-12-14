// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_ssh.go — opt-in, zero-trust browser SSH gateway for the
// Infrastructure → Devices page. The browser runs an xterm.js terminal; this
// file authorizes it and bridges it to a real SSH session on the target device
// over one of two transports that share ONE core (internal/devicessh: admission
// caps, dial, host-key policy, PTY, bounds, audit, metrics):
//
//   - WebSocket (primary): GET /api/devices/{id}/ssh?ticket=…
//   - HTTPS streaming (automatic fallback for proxies/VPNs/TLS-inspection
//     gateways that drop the WebSocket Upgrade): POST …/ssh/sessions, then a
//     text/event-stream GET for output and POSTs for input/resize.
//
// Security posture (CLAUDE.md §3/§8/§9):
//   - Dormant unless FEATURE_DEVICE_SSH=true (a 404 otherwise — don't reveal it).
//   - Authenticated by a ONE-TIME WebSocket ticket (internal/wsticket): the
//     browser POSTs /api/devices/{id}/ssh-ticket over ordinary authenticated
//     HTTPS and opens the socket with ?ticket=<opaque, ~30s, single-use,
//     scope-bound>. The session JWT never enters a URL — it used to ride
//     ?token= and was written verbatim into the nginx access log. Then
//     authorized (at BOTH issuance and connect, via one shared primitive): the
//     caller must be able to SEE the device (tenant/visibility) AND hold an
//     operator/admin role. Read-only principals and API-key machine clients
//     are refused.
//   - SSH credentials are supplied per-connection by the operator and are NEVER
//     persisted — the operator authenticates to the device as themselves, which
//     also gives honest audit attribution. (A stored-SSH-credential vault keyed
//     off credential_ref is a clean future add; the SNMP cred store today only
//     holds SNMP secrets.)
//   - Host keys are verified TOFU: the first key seen for an address is recorded;
//     a later mismatch is refused (possible MITM) — never blindly accepted.
//   - Bounded IO: dial timeout, idle timeout, and a hard max session duration;
//     per-user and global concurrent-session caps shared by both transports.
//   - Audited: SSH_OPEN / SSH_CLOSE events (actor, device, tenant, fingerprint,
//     bytes, duration). Session CONTENT (keystrokes/output) is never logged.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/changeledger"
	"netops/backend/internal/configstore"
	"netops/backend/internal/devicekeys"
	"netops/backend/internal/devicelogin"
	"netops/backend/internal/devicessh"
	"netops/backend/internal/pcap"
	"netops/backend/internal/platformdb"
	"netops/backend/internal/protocoldiag"
	"netops/backend/internal/users"
	"netops/backend/internal/ws"
	"netops/backend/internal/wsticket"
	"netops/backend/models"
)

// ---- tunables (env-overridable; all fail safe to sane bounds) ---------------

func sshDialTimeout() time.Duration { return secEnvDuration("DEVICE_SSH_DIAL_TIMEOUT_SEC", 10, 1, 60) }
func sshIdleTimeout() time.Duration {
	return secEnvDuration("DEVICE_SSH_IDLE_TIMEOUT_SEC", 900, 30, 7200)
}
func sshMaxSession() time.Duration {
	return secEnvDuration("DEVICE_SSH_MAX_SESSION_SEC", 3600, 60, 86400)
}

// ---- host-key TOFU store ----------------------------------------------------

// sshHostStore persists the first SSH host-key fingerprint seen per (owning
// tenant, address) and refuses a later change (trust on first use). Backed by the
// same platformdb.Backend as the other small config stores; bounded (one row per
// device address).
//
// The tenant is part of the key because private addresses repeat: keyed by
// address alone, two tenants each with a 10.0.0.1 shared one pin, so whoever
// connected second was refused and learned that somebody else has that address
// (§3a). A pin written before 2026-12-13 carries no tenant. It still binds every
// tenant that has not connected since, and becomes the tenant's own pin when the
// key matches — an upgrade never re-arms trust on first use.
type sshHostStore struct {
	mu   sync.Mutex
	path string
	// hosts maps sshPinKey(tenant, address) — or a bare address, for a pin older
	// than per-tenant keys — to a "SHA256:base64" fingerprint. An empty value is
	// a pin this tenant forgot: the next key is trusted, whatever an old pin says.
	hosts  map[string]string
	loaded bool
	// loadErr is set when the pin file EXISTS but its contents could not be
	// established — an I/O or permission failure, or JSON we could not parse.
	// It is NOT set for an absent file, which is a genuine first run.
	//
	// This one FAILS CLOSED rather than merely refusing to write. Folding an
	// unreadable pin file into "no pins yet" re-armed trust-on-first-use for
	// EVERY device at once: whatever key answered next was accepted as the
	// first one seen and then written over the pins nobody read. That is a
	// silent MITM window, not a data-loss inconvenience. While this is set we
	// cannot verify a host key against what was pinned, so we do not pretend to
	// — every connection is refused and nothing is written.
	loadErr error
}

func newSSHHostStore(path string) *sshHostStore {
	if path == "" {
		path = "/data/ssh_known_hosts.json"
	}
	s := &sshHostStore{path: path, hosts: map[string]string{}}
	b, err := platformdb.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Genuine first run: nothing has been pinned yet, so TOFU is correct.
	case err != nil:
		s.loadErr = fmt.Errorf("the SSH host-key pin file could not be read: %w", err)
		logError("device-ssh", "SSH host-key pins could not be read; trust-on-first-use CANNOT be verified, so every SSH session is refused until the file is repaired or removed",
			map[string]any{"error": err.Error(), "path": path})
	case len(b) == 0:
		// Present but empty: nothing pinned yet, nothing broken.
	default:
		// Decode into a SEPARATE map: unmarshalling straight into s.hosts leaves
		// it half-filled when the document is only partly valid, and a missing
		// pin is exactly what re-arms TOFU for that address.
		var hosts map[string]string
		if uerr := json.Unmarshal(b, &hosts); uerr != nil {
			s.loadErr = fmt.Errorf("the SSH host-key pin file could not be parsed: %w", uerr)
			logError("device-ssh", "SSH host-key pins could not be parsed; trust-on-first-use CANNOT be verified, so every SSH session is refused until the file is repaired or removed",
				map[string]any{"error": uerr.Error(), "path": path})
		} else if hosts != nil {
			s.hosts = hosts
		}
	}
	s.loaded = true
	return s
}

// unreadable reports why the pin file could not be read, or nil. A host-key
// callback consults it so the operator is told the truth — the pins are
// unreadable — rather than the misleading "recorded fingerprint differs".
func (s *sshHostStore) unreadable() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadErr
}

// check implements TOFU. Returns (firstSeen, ok): ok=false means the connection
// must be refused — either a recorded fingerprint exists and DIFFERS, or the pin
// file could not be read at all, in which case there is nothing to check against
// and nothing is recorded either. firstSeen=true means the key was just recorded
// (surface it to the operator).
func (s *sshHostStore) check(tenant, addr, fp string) (firstSeen, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		// FAIL CLOSED. We do not know what was pinned for this address, so we
		// can neither confirm this key nor safely record it as the first one.
		return false, false
	}
	key := sshPinKey(tenant, addr)
	prev, own := s.hosts[key]
	if own && prev != "" {
		return false, prev == fp
	}
	old, inherited := s.hosts[addr]
	inherited = inherited && !own
	if inherited && old != fp {
		return false, false
	}
	s.hosts[key] = fp
	if err := s.saveLocked(); err != nil {
		// A TOFU pin that fails to persist re-trusts WHATEVER key the host
		// presents after a restart — a silent MITM window. Loudly visible.
		logError("device-ssh", "host-key pin not persisted; TOFU trust resets on restart", map[string]any{
			"err": err.Error()})
	}
	return !inherited, true
}

// sshPinKey names one tenant's pin for one address. The tenant is escaped, so no
// tenant id can spell another tenant's key.
func sshPinKey(tenant, addr string) string {
	return "tenant/" + url.PathEscape(strings.ToLower(strings.TrimSpace(tenant))) + "|" + addr
}

func (s *sshHostStore) saveLocked() error {
	b, err := json.MarshalIndent(s.hosts, "", "  ")
	if err != nil {
		return err
	}
	return platformdb.Save(s.path, b)
}

// pinned returns the fingerprint a connection for this tenant is checked
// against, or "" when the next key will be trusted.
func (s *sshHostStore) pinned(tenant, addr string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fp, own := s.hosts[sshPinKey(tenant, addr)]; own {
		return fp
	}
	return s.hosts[addr]
}

// forget drops one tenant's pin, so the next key the device presents is trusted
// and recorded. It returns the forgotten fingerprint ("" when there was none).
// Other tenants' pins for the same address are untouched. Nothing changes when
// the result cannot be saved: a restart would bring the old pin back unannounced.
func (s *sshHostStore) forget(tenant, addr string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return "", s.loadErr
	}
	key := sshPinKey(tenant, addr)
	own, hadOwn := s.hosts[key]
	old, inherited := s.hosts[addr]
	was := own
	if !hadOwn {
		was = old
	}
	if was == "" {
		return "", nil
	}
	if inherited {
		s.hosts[key] = "" // keeps the pre-tenant pin from binding this tenant again
	} else {
		delete(s.hosts, key)
	}
	if err := s.saveLocked(); err != nil {
		if hadOwn {
			s.hosts[key] = own
		} else {
			delete(s.hosts, key)
		}
		return "", fmt.Errorf("the saved device keys could not be written: %w", err)
	}
	return was, nil
}

// handleDeviceSSHHostKey serves /api/devices/{id}/ssh-host-key: GET the saved
// fingerprint, DELETE it after a device was replaced or re-keyed. The pin acted
// on is the one of the device's OWNING tenant, resolved from the inventory row.
func (s *server) handleDeviceSSHHostKey(w http.ResponseWriter, r *http.Request) {
	level := LevelWrite
	switch r.Method {
	case http.MethodGet:
		level = LevelRead
	case http.MethodDelete:
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET or DELETE"))
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", level)
	if !ok {
		return
	}
	tenant, cross := principalTenant(claims)
	dev, found := s.discovery.Get(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/devices/"), sshHostKeySuffix))
	if !found || !canSeeDevice(dev, tenant, cross) {
		http.NotFound(w, r)
		return
	}
	if err := s.sshHosts.unreadable(); err != nil {
		logError("device-ssh", "saved device keys requested while unreadable", map[string]any{"error": err.Error()})
		writeError(w, http.StatusServiceUnavailable, errors.New("the saved device keys cannot be read"))
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"fingerprint": s.sshHosts.pinned(deviceTenant(dev), dev.Address)})
		return
	}
	// Trusting a new key is as sensitive as opening a terminal: same step-up.
	if _, ok := s.requireElevated(w, r); !ok {
		return
	}
	// The confirmation goes first: if the key then cannot be removed, the device is
	// merely unconfirmed, never confirmed without an administrator looking again.
	if s.deviceKeys != nil {
		if err := s.deviceKeys.Drop(deviceTenant(dev), dev.Address); err != nil {
			logError("device-ssh", "a device key's confirmation was not removed", map[string]any{"device": dev.ID, "error": err.Error()})
			writeError(w, http.StatusInternalServerError, errors.New("the saved device key was not removed"))
			return
		}
	}
	was, err := s.sshHosts.forget(deviceTenant(dev), dev.Address)
	if err != nil {
		logError("device-ssh", "saved device key not forgotten", map[string]any{"device": dev.ID, "error": err.Error()})
		writeError(w, http.StatusInternalServerError, errors.New("the saved device key was not removed"))
		return
	}
	changeledger.SetTarget(r.Context(), "device", dev.ID)
	s.configAudit(r, deviceTenant(dev), "ssh_host_key_forgotten", map[string]any{
		"device": dev.ID, "address": dev.Address, "fingerprint": was,
	})
	writeJSON(w, http.StatusOK, map[string]any{"fingerprint": ""})
}

// savedDeviceKeys lists one workspace's own devices with the key saved for each
// address (§3a: exactly that workspace's, whoever asks).
func (s *server) savedDeviceKeys(tenant string) ([]devicekeys.Device, error) {
	if s.sshHosts == nil {
		return nil, errors.New("no SSH host-key pin store is configured")
	}
	if err := s.sshHosts.unreadable(); err != nil {
		return nil, err
	}
	var out []devicekeys.Device
	for _, d := range s.discovery.Devices() {
		if owner := deviceTenant(d); owner != "" && owner == normTenant(tenant) && d.Address != "" {
			out = append(out, devicekeys.Device{ID: d.ID, Name: d.Name, Address: d.Address, Fingerprint: s.sshHosts.pinned(owner, d.Address)})
		}
	}
	return out, nil
}

const sshHostKeySuffix = "/ssh-host-key"

// ---- a login typed once per session (owner, 2026-12-13) -----------------------

// codeLoginNeeded tells the page to ask for the device login.
const codeLoginNeeded = "DEVICE_LOGIN_REQUIRED"

var errLoginNeeded = errors.New("enter your login for this device")

// sessionLoginChoice is the connect request's way to use the login typed earlier
// in this session instead of sending one.
type sessionLoginChoice struct {
	UseSessionLogin bool `json:"use_session_login"`
}

// browserEncrypted reports whether the browser reached Correlix over HTTPS. The
// front nginx always says so in X-Forwarded-Proto; r.TLS alone is not proof,
// because the hop from nginx to here is TLS of its own.
func browserEncrypted(r *http.Request) bool {
	if xf := r.Header.Get("X-Forwarded-Proto"); xf != "" {
		return strings.EqualFold(xf, "https")
	}
	return r.TLS != nil
}

// deviceLoginWho names whose held login this request may use or leave behind:
// this browser session, this person, the workspace that owns the device. Without
// a session (an API key) or HTTPS it names nobody, and nothing is held.
func (s *server) deviceLoginWho(r *http.Request, owner string) devicelogin.Who {
	claims, ok := userFrom(r.Context())
	if !ok || !browserEncrypted(r) {
		return devicelogin.Who{}
	}
	return s.heldFor(claims.Sid, claims.Sub, owner)
}

// heldFor names the one login a session may use on a workspace's devices: the
// one the person typed or, where that workspace chose so, their Correlix sign-in.
func (s *server) heldFor(session, user, owner string) devicelogin.Who {
	who := devicelogin.Who{Session: session, User: user, Tenant: normTenant(owner)}
	if s.deviceSignIn == nil || who.Tenant == "" {
		return who
	}
	if set, err := s.deviceSignIn.Get(who.Tenant); err == nil && set.Mode == devicelogin.ModeCorrelix {
		who.Kind = devicelogin.KindCorrelix
	}
	return who // an unreadable setting is logged, and refused, by deviceLoginAlive
}

// heldSource is login_source in the audit record for a held login.
func heldSource(who devicelogin.Who) string {
	if who.Kind == devicelogin.KindCorrelix {
		return pcap.LoginCorrelix
	}
	return pcap.LoginSession
}

// directorySignIn reports whether people can sign in to Correlix with a password
// that devices may know too. A one-time code or a local password never is one.
func (s *server) directorySignIn() bool {
	return (s.ldap != nil && s.ldap.effective().Enabled) || (s.tacacs != nil && s.tacacs.effective().client().Enabled())
}

// holdSignIn keeps the password a directory has just accepted, where the person's
// OWN workspace uses the Correlix sign-in on its devices. Their workspace comes
// from the stored account, so somebody who can open several workspaces is asked
// on the devices of the others.
func (s *server) holdSignIn(r *http.Request, user User, session string, typed loginRequest) {
	if s.heldLogins == nil || !browserEncrypted(r) {
		return
	}
	who := devicelogin.Who{Session: session, User: user.ID, Tenant: normTenant(user.TenantID), Kind: devicelogin.KindCorrelix}
	s.heldLogins.Hold(who, devicelogin.Login{Username: typed.Username, Password: typed.Password})
}

// confirmedKey is the fingerprint an administrator confirmed for a workspace's
// device, if it is still the saved one; "" otherwise.
func (s *server) confirmedKey(tenant, device string) string {
	dev, found := s.discovery.Get(device)
	if !found || tenant == "" || deviceTenant(dev) != tenant || s.deviceKeys == nil || s.sshHosts == nil || s.sshHosts.unreadable() != nil {
		return ""
	}
	confirmed, err := s.deviceKeys.All(tenant)
	if err != nil {
		logError("device.login", "the confirmed device keys could not be read; the Correlix sign-in is not used", map[string]any{"error": err.Error()})
		return ""
	}
	fp := s.sshHosts.pinned(tenant, dev.Address)
	if devicekeys.State(fp, confirmed[dev.Address]) != devicekeys.StateConfirmed {
		return ""
	}
	return fp
}

// heldLogin returns the held login for a device. The Correlix sign-in comes
// without its password: askSignIn releases that to the device itself.
func (s *server) heldLogin(who devicelogin.Who, device string) (l devicelogin.Login, ok bool) {
	if who.Kind == devicelogin.KindCorrelix {
		name, ok := s.heldLoginName(who, device)
		if !ok {
			return l, false
		}
		return devicelogin.Login{Username: name, Ask: s.askSignIn(who, device)}, true
	}
	if s.heldLogins == nil {
		return l, false
	}
	return s.heldLogins.Use(who, device)
}

// askSignIn releases a person's Correlix password to one device at the moment it
// asks, if everything still holds THEN: the session, the account, the workspace's
// choice, and a key an administrator confirmed that is the one the device has just
// shown. A job may run for most of an hour, and a sign-out must end it.
func (s *server) askSignIn(who devicelogin.Who, device string) devicessh.AskFunc {
	return func(ctx context.Context, fingerprint string) (string, func(error), error) {
		pw, done, err := s.heldLogins.Release(ctx, who, device)
		if err != nil {
			return "", nil, err
		}
		released := false
		defer func() {
			if !released {
				done()
			}
		}()
		if fingerprint == "" || s.confirmedKey(who.Tenant, device) != fingerprint {
			return "", nil, devicessh.ErrKeyNotConfirmed
		}
		released = true
		return pw, func(err error) {
			defer done()
			switch {
			case err == nil:
				s.heldLogins.Accepted(who, device)
			case devicessh.LoginRefused(err):
				s.heldLogins.Refused(who, device, devicessh.SignInResult(err) == devicessh.SignInRefused)
			}
		}, nil
	}
}

// heldLoginName is heldLogin for a screen: the username only.
func (s *server) heldLoginName(who devicelogin.Who, device string) (string, bool) {
	if s.heldLogins == nil || (who.Kind == devicelogin.KindCorrelix && s.confirmedKey(who.Tenant, device) == "") {
		return "", false
	}
	return s.heldLogins.Username(who, device)
}

// whyAsked is what the person is told when they have to type a device login.
func (s *server) whyAsked(who devicelogin.Who, device string) error {
	switch {
	case who.Kind != devicelogin.KindCorrelix:
		return errLoginNeeded
	case s.confirmedKey(who.Tenant, device) == "":
		return errKeyUnconfirmed
	}
	return errSignInUnusable
}

// The reasons a Correlix sign-in is not used on a device.
var (
	errKeyUnconfirmed = errors.New("an administrator has not confirmed this device's fingerprint, so your Correlix sign-in is not used; enter your login for this device")
	errSignInUnusable = errors.New("your Correlix sign-in cannot be used on this device; enter your login for it")
)

// deviceLoginAlive is asked on every use: the session is open and within its time
// limits, the account is enabled, and the workspace still asks once per session.
func (s *server) deviceLoginAlive(who devicelogin.Who) bool {
	if s.sessions == nil || s.deviceSignIn == nil {
		return false
	}
	sess, ok := s.sessions.Get(who.Session)
	if !ok || sess.UserID != who.User || !sess.Open(time.Now()) {
		return false
	}
	u, ok := s.users.Get(who.User)
	if !ok || u.Status == "disabled" {
		return false
	}
	want := devicelogin.ModeSession
	if who.Kind == devicelogin.KindCorrelix {
		want = devicelogin.ModeCorrelix
		// Their own workspace only, and still the directory's account.
		if normTenant(u.TenantID) != who.Tenant || (u.AuthSource != users.ProtocolLDAP && u.AuthSource != users.ProtocolTACACS) {
			return false
		}
	}
	set, err := s.deviceSignIn.Get(who.Tenant)
	if err != nil {
		logError("device.login", "the device sign-in setting could not be read; held logins are dropped", map[string]any{"error": err.Error()})
	}
	return err == nil && set.Mode == want
}

// deviceLoginKept reports whether a login typed now would be held.
func (s *server) deviceLoginKept(who devicelogin.Who) bool {
	return who.Kind == devicelogin.KindTyped && who.Session != "" && who.Tenant != "" && s.deviceLoginAlive(who)
}

// fillSessionLogin puts the held login into creds.
func (s *server) fillSessionLogin(who devicelogin.Who, device string, creds *devicessh.Credentials) (source string, err error) {
	l, ok := s.heldLogin(who, device)
	if !ok {
		return "", s.whyAsked(who, device)
	}
	creds.Username, creds.Password, creds.PrivateKey, creds.Passphrase, creds.Ask = l.Username, l.Password, l.PrivateKey, l.Passphrase, l.Ask
	return heldSource(who), nil
}

// deviceLoginAnswered learns from how a device answered a login: one it accepted
// is held, where the workspace asks once per session; a held one it rejected is
// not offered to that device again. Any other failure says nothing about a login.
// A Correlix sign-in has been accounted for already, by askSignIn.
func (s *server) deviceLoginAnswered(who devicelogin.Who, device string, l devicelogin.Login, source string, err error) {
	if s.heldLogins == nil {
		return
	}
	held := source == pcap.LoginSession
	switch {
	case err == nil && source == pcap.LoginTyped && who.Kind == devicelogin.KindTyped:
		s.heldLogins.Hold(who, l)
	case err == nil && held:
		s.heldLogins.Accepted(who, device)
	case held && (errors.Is(err, pcap.ErrLoginRefused) || devicessh.LoginRefused(err)):
		said := errors.Is(err, pcap.ErrLoginRefused) || devicessh.SignInResult(err) == devicessh.SignInRefused
		s.heldLogins.Refused(who, device, said)
	}
}

// jobLogin settles how a job a person starts signs in to their workspace's
// devices (owner, 2026-12-14): with the saved login, silently; without one, with
// the login the person typed now or earlier in this session; else it answers 409
// so the page asks. ok is false when it has answered. A nil lease means the saved
// login, or, when the person chose to go on without, none.
//
// saved is the outcome of looking the saved login up. One that is there but
// cannot be read is not "no login": the job reports that itself.
func (s *server) jobLogin(w http.ResponseWriter, r *http.Request, owner, device string, saved error, req devicelogin.Request) (lease *devicelogin.Lease, ok bool) {
	if !errors.Is(saved, configstore.ErrNoCredential) {
		return nil, true
	}
	login, typed, err := req.Typed()
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return nil, false
	}
	who, source := s.deviceLoginWho(r, owner), pcap.LoginTyped
	if !typed {
		if req.WithoutLogin {
			return nil, true
		}
		held := false
		if login, held = s.heldLogin(who, device); !held {
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusConflict, map[string]any{"error": s.whyAsked(who, device).Error(), "code": codeLoginNeeded,
				"login_kept": s.deviceLoginKept(who)})
			return nil, false
		}
		source = heldSource(who)
	}
	lease = &devicelogin.Lease{
		Login: login, Source: source,
		Answered: func(device string, err error) { s.deviceLoginAnswered(who, device, login, source, err) },
		Refused:  devicessh.LoginRefused,
	}
	if source != pcap.LoginTyped {
		lease.For = func(device string) (devicelogin.Login, bool) { return s.heldLogin(who, device) }
	}
	return lease, true
}

// diagLogin is jobLogin for one device read through the diagnostics gateway
// (protocol diagnostics and TAC collection). The returned context carries the
// login; audit says whose it is.
func (s *server) diagLogin(w http.ResponseWriter, r *http.Request, tenant, deviceID string, req devicelogin.Request) (ctx context.Context, audit map[string]any, ok bool) {
	dev, found := s.discovery.Get(deviceID)
	if !found {
		return r.Context(), nil, true // the collection says so itself
	}
	_, saved := s.deviceLogin(tenant, s.protocolDiagBreakGlass)
	lease, ok := s.jobLogin(w, r, deviceTenant(dev), dev.ID, saved, req)
	if !ok || lease == nil {
		return r.Context(), nil, ok
	}
	l := lease.Login
	ctx = protocoldiag.WithLogin(r.Context(), protocoldiag.Device{ID: dev.ID, TenantID: tenant},
		protocoldiag.Credential{Username: l.Username, Password: l.Password, PrivateKey: l.PrivateKey, Passphrase: l.Passphrase, Ask: l.Ask},
		func(err error) { lease.Answer(dev.ID, err) })
	return ctx, map[string]any{"device_login": l.Username, "login_source": lease.Source}, true
}

const deviceLoginSuffix = "/device-login"

// handleDeviceLogin serves /api/devices/{id}/device-login: GET says whether
// Connect and a capture on this device can use the login this user typed earlier
// in this session, or their Correlix sign-in; DELETE forgets a typed one. It answers about the caller's own session
// only, and never with a secret.
func (s *server) handleDeviceLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, DELETE")
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET or DELETE"))
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return
	}
	tenant, cross := principalTenant(claims)
	dev, found := s.discovery.Get(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/devices/"), deviceLoginSuffix))
	if !found || !canSeeDevice(dev, tenant, cross) {
		http.NotFound(w, r)
		return
	}
	who := s.deviceLoginWho(r, deviceTenant(dev))
	out := struct {
		// OncePerSession: a login typed now is held until the user signs out.
		OncePerSession bool   `json:"once_per_session"`
		Username       string `json:"username,omitempty"`
		// Correlix: Username is the Correlix sign-in of this person. Reason says why
		// it is not used here, where the workspace chose it.
		Correlix bool   `json:"correlix,omitempty"`
		Reason   string `json:"reason,omitempty"`
	}{}
	if s.heldLogins != nil {
		// The Correlix sign-in stays: it was not typed for a device, and typing
		// another login for one connection must not switch it off until the next
		// sign-in to Correlix.
		if r.Method == http.MethodDelete && who.Kind == devicelogin.KindTyped {
			s.heldLogins.Forget(who)
		}
		out.OncePerSession = s.deviceLoginKept(who)
		out.Username, ok = s.heldLoginName(who, dev.ID)
		if who.Kind == devicelogin.KindCorrelix {
			if out.Correlix = ok; !ok {
				out.Reason = s.whyAsked(who, dev.ID).Error()
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// ---- handler ----------------------------------------------------------------

// sshRoleAllowed gates the gateway to write-capable human roles. SSH into a
// device is an operator action; read-only principals (and machine API keys,
// whose role is derived from scopes) are refused.
func sshRoleAllowed(role string) bool {
	return role == RoleOperator || isSuperAdminRole(role)
}

// authorizeDeviceSSH is THE single authorization primitive for the SSH gateway.
// Ticket issuance, WebSocket redemption and every HTTPS-streaming request call
// it (via authorizeDeviceSSHID), so the paths can
// never drift — the ticket endpoint cannot become a weaker door than the socket
// it opens. It writes the HTTP error and returns ok=false on refusal.
//
// Order matters and mirrors the original handler: feature gate (404, do not
// disclose a dormant capability) → id shape → authenticated principal → role
// (api-key principals are refused outright; SSH is a human operator action) →
// tenant visibility (404, never reveal another tenant's device) → usable
// address.
func (s *server) authorizeDeviceSSH(w http.ResponseWriter, r *http.Request, suffix string) (id string, claims jwtClaims, tenant string, cross bool, dev models.Device, ok bool) {
	return s.authorizeDeviceSSHID(w, r, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/devices/"), suffix))
}

// authorizeDeviceSSHID is authorizeDeviceSSH for an already-parsed device id —
// the HTTPS streaming transport's paths carry more segments after the id.
func (s *server) authorizeDeviceSSHID(w http.ResponseWriter, r *http.Request, rawID string) (id string, claims jwtClaims, tenant string, cross bool, dev models.Device, ok bool) {
	if os.Getenv("FEATURE_DEVICE_SSH") != "true" {
		http.NotFound(w, r) // dormant: don't disclose the capability
		return
	}
	id = rawID
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	claims, found := userFrom(r.Context())
	if !found {
		writeError(w, http.StatusUnauthorized, errors.New("authentication required"))
		return
	}
	if strings.HasPrefix(claims.Sub, "apikey:") || !sshRoleAllowed(claims.Role) {
		writeError(w, http.StatusForbidden, errors.New("device SSH requires an operator or admin session"))
		return
	}
	tenant, cross = principalTenant(claims)
	dev, found = s.discovery.Get(id)
	if !found || !canSeeDevice(dev, tenant, cross) {
		http.NotFound(w, r) // out-of-tenant: don't reveal existence
		return
	}
	if strings.TrimSpace(dev.Address) == "" {
		writeError(w, http.StatusBadRequest, errors.New("device has no address"))
		return
	}
	return id, claims, tenant, cross, dev, true
}

// handleDeviceSSHTicket mints a one-time WebSocket ticket:
// POST /api/devices/{id}/ssh-ticket.
//
// This is an ORDINARY authenticated HTTPS request, so the session credential
// rides the Authorization header where it belongs and never reaches a URL. The
// browser then opens the WebSocket with ?ticket=<opaque>, which is single-use,
// device/tenant/user/purpose-bound and expires in ~30s — worthless in a log.
//
// Full SSH authorization runs HERE, not only at connect: a caller who may not
// SSH must not be able to obtain a ticket at all.
func (s *server) handleDeviceSSHTicket(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, claims, tenant, _, _, ok := s.authorizeDeviceSSH(w, r, "/ssh-ticket")
	if !ok {
		return
	}
	raw, err := s.wsTickets.Issue(wsticket.Ticket{
		TenantID: tenant, UserID: claims.Sub, Role: claims.Role,
		DeviceID: id, Purpose: wsticket.PurposeDeviceSSH, SessionID: claims.Sid,
	}, time.Now())
	if err != nil {
		// Capacity refusal is a real condition, not silence (§16.1 in spirit).
		logWarn("device-ssh", "ws ticket not issued", map[string]any{
			"device_id": id, "tenant": tenant, "error": err.Error()})
		writeError(w, http.StatusServiceUnavailable, errors.New("too many terminal sessions starting — retry shortly"))
		return
	}
	// Fingerprint only — the raw ticket is a credential and never enters a log.
	logInfo("device-ssh", "ws ticket issued", map[string]any{
		"device_id": id, "tenant": tenant, "user": claims.Sub,
		"purpose": wsticket.PurposeDeviceSSH, "ticket_fp": wsticket.Fingerprint(raw)})
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket": raw, "expires_in_seconds": int(wsticket.TTL.Seconds()),
	})
}

// handleDeviceSSH upgrades to a WebSocket and bridges it to an SSH shell on the
// device named in the path: GET /api/devices/{id}/ssh?ticket=<one-time ticket>.
//
// The ticket was already consumed by withAuth (which is where the request's
// principal comes from). What remains here is the scope check that binds the
// ticket to THIS device, plus the same authorization the issuer applied — the
// ticket is a transport credential, never a substitute for authorization.
func (s *server) handleDeviceSSH(w http.ResponseWriter, r *http.Request) {
	id, claims, tenant, cross, dev, ok := s.authorizeDeviceSSH(w, r, "/ssh")
	if !ok {
		return
	}
	// Ticket scope: the consumed ticket must have been minted for this device
	// and this purpose. A ticket for device-A presented at device-B is refused
	// even though both are visible to the caller.
	if tkt, seen := wsTicketFrom(r.Context()); seen {
		if tkt.DeviceID != id || tkt.Purpose != wsticket.PurposeDeviceSSH {
			logWarn("device-ssh", "ws ticket scope mismatch", map[string]any{
				"device_id": id, "ticket_device_id": tkt.DeviceID,
				"purpose": tkt.Purpose, "tenant": tenant})
			writeError(w, http.StatusForbidden, errors.New("ticket is not valid for this device"))
			return
		}
	} else if r.URL.Query().Get("ticket") != "" {
		// A ticket was supplied but did not survive redemption (expired, already
		// used, or unknown). Never fall through to another credential.
		writeError(w, http.StatusUnauthorized, errors.New("websocket ticket invalid, expired or already used"))
		return
	}

	conn, err := ws.Upgrade(w, r, wsOriginAllowed)
	if err != nil {
		return // wsUpgrade already wrote the error if it could
	}
	defer conn.Close()

	s.bridgeSSH(conn, claims, tenant, cross, dev, s.deviceLoginWho(r, deviceTenant(dev)))
}

// bridgeSSH reads the connect frame, opens the session through the shared
// core (internal/devicessh — the same admission, host-key policy, bounds,
// audit and metrics the HTTPS streaming transport uses) and pumps bytes both
// ways until either side closes or a bound is hit.
func (s *server) bridgeSSH(sock *ws.Conn, claims jwtClaims, tenant string, cross bool, dev models.Device, who devicelogin.Who) {
	// First frame: the connect request (creds + initial window). Bounded read.
	_ = sock.SetReadDeadline(time.Now().Add(60 * time.Second)) // best-effort: a failed deadline set surfaces as a read/write error
	op, payload, err := sock.ReadMessage()
	if err != nil || op == ws.OpClose {
		return
	}
	var frame struct {
		devicessh.Credentials
		sessionLoginChoice
	}
	err = json.Unmarshal(payload, &frame)
	creds, source := frame.Credentials, pcap.LoginTyped
	frame.Wipe()
	if err == nil && frame.UseSessionLogin {
		if source, err = s.fillSessionLogin(who, dev.ID, &creds); err != nil {
			_ = sock.WriteJSON(map[string]any{"type": "error", "code": codeLoginNeeded, "message": err.Error()}) // best-effort: error report to a client that may be gone
			return
		}
	}
	if err != nil || strings.TrimSpace(creds.Username) == "" {
		creds.Wipe()
		_ = sock.WriteJSON(map[string]any{"type": "error", "message": "first message must be a JSON connect request with a username"}) // best-effort: error report to a client that may be gone
		return
	}
	if verr := creds.Validate(); verr != nil {
		creds.Wipe()
		_ = sock.WriteJSON(map[string]any{"type": "error", "message": verr.Error()}) // best-effort: error report to a client that may be gone
		return
	}
	gw := s.sshGW
	if gw == nil {
		creds.Wipe()
		_ = sock.WriteJSON(map[string]any{"type": "error", "message": "the terminal gateway is unavailable"}) // best-effort: error report to a client that may be gone
		return
	}
	used := devicelogin.Login{Username: creds.Username, Password: creds.Password, PrivateKey: creds.PrivateKey, Passphrase: creds.Passphrase}
	live, err := gw.Open(context.Background(), devicessh.OpenParams{
		Owner: devicessh.Owner{Tenant: tenant, User: claims.Sub, DeviceID: dev.ID}, Cross: cross,
		DeviceTenant: deviceTenant(dev),
		Address:      dev.Address, Transport: devicessh.TransportWebSocket, Creds: &creds, LoginSource: source,
		Output: wsOutput{sock: sock},
		OnHostKey: func(fp string, first bool) {
			_ = sock.WriteJSON(map[string]any{"type": "hostkey", "fingerprint": fp, "first_seen": first}) // best-effort: informational frame; the session proceeds
		},
	})
	s.deviceLoginAnswered(who, dev.ID, used, source, err)
	used.Wipe() // the terminal may stay open for an hour
	if err != nil {
		_ = sock.WriteJSON(map[string]any{"type": "error", "message": err.Error()}) // best-effort: error report to a client that may be gone
		return
	}
	// Tell the console what it is talking to (its status bar shows the server
	// banner). Informational and additive: older clients ignore unknown types.
	_ = sock.WriteJSON(map[string]any{"type": "connected", "server_version": live.ServerVersion()}) // best-effort: informational frame; the session proceeds

	// Client → device pump. Binary frames = stdin; text frames = control JSON
	// (resize). Ends the session when the socket ends.
	go func() {
		defer live.Close(devicessh.ReasonClientClosed)
		for {
			_ = sock.SetReadDeadline(time.Now().Add(sshIdleTimeout() + 30*time.Second)) // best-effort: a failed deadline set surfaces as a read/write error
			op, data, rerr := sock.ReadMessage()
			if rerr != nil || op == ws.OpClose {
				return
			}
			switch op {
			case ws.OpBinary:
				if _, werr := live.Write(data); werr != nil {
					live.Close(devicessh.ReasonInputError)
					return
				}
			case ws.OpText:
				var ctl struct {
					Type string `json:"type"`
					Cols int    `json:"cols"`
					Rows int    `json:"rows"`
				}
				if json.Unmarshal(data, &ctl) == nil && ctl.Type == "resize" {
					_ = live.Resize(ctl.Cols, ctl.Rows) // best-effort: a failed resize keeps the old PTY size
				}
			}
		}
	}()
	go func() {
		select {
		case <-sock.Closed():
			live.Close(devicessh.ReasonClientClosed)
		case <-live.Done():
		}
	}()

	switch reason := live.Serve(nil); reason {
	case devicessh.ReasonIdle, devicessh.ReasonMaxDuration, devicessh.ReasonFeatureOff, devicessh.ReasonShutdown:
		_ = sock.WriteJSON(map[string]any{"type": "status", "message": devicessh.ReasonMessage(reason)}) // best-effort: status frame; teardown follows
	}
}

// wsOutput frames device output to the browser as binary WebSocket messages.
type wsOutput struct{ sock *ws.Conn }

func (w wsOutput) Write(p []byte) (int, error) {
	if err := w.sock.WriteBinary(p); err != nil {
		return 0, devicessh.ErrClientGone
	}
	return len(p), nil
}

// ---- shared core wiring ------------------------------------------------------

// sshMaxPerUser / sshMaxTotal are the concurrent-session caps, shared by the
// WebSocket and HTTPS-streaming transports (read live on every session start).
func sshMaxPerUser() int {
	return int(secEnvDuration("DEVICE_SSH_MAX_SESSIONS_PER_USER", 8, 1, 64) / time.Second)
}
func sshMaxTotal() int {
	return int(secEnvDuration("DEVICE_SSH_MAX_SESSIONS", 64, 1, 1024) / time.Second)
}

// newDeviceSSHGateway builds the transport-agnostic SSH core for this server.
func newDeviceSSHGateway(s *server) *devicessh.Gateway {
	return devicessh.NewGateway(
		devicessh.NewLimiter(sshMaxPerUser, sshMaxTotal),
		s.sshHosts.policy,
		sshAuditHooks{s: s},
		func() devicessh.Bounds {
			return devicessh.Bounds{DialTimeout: sshDialTimeout(), Idle: sshIdleTimeout(), Max: sshMaxSession()}
		},
		func() bool { return os.Getenv("FEATURE_DEVICE_SSH") == "true" },
		devicessh.HTTPConfig{
			DetachGrace: secEnvDuration("DEVICE_SSH_HTTP_DETACH_SEC", 120, 15, 900),
		},
	)
}

// sshHostPolicy is one tenant's view of the TOFU pin store: the tenant that OWNS
// the device being connected to, never the one the caller signed in to.
type sshHostPolicy struct {
	store  *sshHostStore
	tenant string
}

func (s *sshHostStore) policy(deviceTenant string) devicessh.HostKeyPolicy {
	return sshHostPolicy{store: s, tenant: deviceTenant}
}

func (p sshHostPolicy) Unreadable() error {
	if p.store == nil {
		return errors.New("no SSH host-key pin store is configured")
	}
	return p.store.unreadable()
}

func (p sshHostPolicy) Check(addr, fp string) (bool, bool) {
	return p.store.check(p.tenant, addr, fp)
}

// sshAuditHooks records SSH_OPEN / SSH_DENY / SSH_CLOSE and the matching log
// lines, identically for both transports. Byte counts only — session content
// and credentials never reach either.
type sshAuditHooks struct{ s *server }

func (h sshAuditHooks) record(ev AuditEvent) {
	if h.s.audit != nil {
		h.s.audit.Record(ev)
	}
}

func (h sshAuditHooks) Opened(i devicessh.Info) {
	h.record(sshAudit(i, "allow", "", 0, 0, 0))
	logInfo("device.ssh", "session opened", map[string]any{
		"actor": i.User, "tenant": i.Tenant, "device": i.DeviceID, "address": i.Address,
		"fingerprint": i.HostFingerprint, "transport": i.Transport, "session_fp": i.SessionFP,
	})
}

func (h sshAuditHooks) Denied(i devicessh.Info, err error) {
	h.record(sshAudit(i, "deny", "", 0, 0, 0))
	logWarn("device.ssh", "session refused by the device", map[string]any{
		"actor": i.User, "tenant": i.Tenant, "device": i.DeviceID, "address": i.Address,
		"transport": i.Transport, "error": err.Error(),
	})
}

func (h sshAuditHooks) Closed(i devicessh.Info, reason string, bytesIn, bytesOut int64, dur time.Duration) {
	h.record(sshAudit(i, "close", reason, bytesIn, bytesOut, int(dur.Seconds())))
	logInfo("device.ssh", "session closed", map[string]any{
		"actor": i.User, "device": i.DeviceID, "transport": i.Transport, "reason": reason,
		"bytes_in": bytesIn, "bytes_out": bytesOut, "duration_s": int(dur.Seconds()), "session_fp": i.SessionFP,
	})
}

func sshAudit(i devicessh.Info, decision, reason string, bytesIn, bytesOut int64, durSec int) AuditEvent {
	method := "SSH_OPEN"
	switch decision {
	case "close":
		method = "SSH_CLOSE"
	case "deny":
		method = "SSH_DENY"
	}
	detail := map[string]any{
		"device": i.DeviceID, "address": i.Address, "host_fingerprint": i.HostFingerprint,
		"bytes_in": bytesIn, "bytes_out": bytesOut, "duration_s": durSec, "transport": i.Transport,
	}
	if i.LoginSource != "" {
		detail["login_source"] = i.LoginSource
	}
	if reason != "" {
		detail["reason"] = reason
	}
	return AuditEvent{
		Time: time.Now().UTC(), Actor: i.User, Tenant: i.Tenant, Cross: i.Cross,
		Method: method, Path: "/api/devices/" + i.DeviceID + "/ssh", Decision: decision,
		Detail: detail,
	}
}

// ---- HTTPS streaming transport (the WebSocket fallback) ----------------------
//
// Same authorization as the WebSocket path on EVERY request: the feature gate,
// an authenticated operator/admin session (bearer header — the SPA never uses
// cookies for the API, so there is no ambient credential to forge a request
// with), tenant visibility of the device. On top of that the session answers
// only to the (tenant, user, device) that opened it. Opening is step-up
// (elevation) gated, exactly like minting a ticket; the established session's
// input/stream/resize/close are not re-gated, matching an open WebSocket,
// which also outlives an elevation grant.

const sshSessionsSeg = "/ssh/sessions"

// isDeviceSSHSessionsPath reports /api/devices/{id}/ssh/sessions[/stream|/input|/resize].
func isDeviceSSHSessionsPath(p string) bool {
	_, _, ok := splitDeviceSSHSessionsPath(p)
	return ok
}

func splitDeviceSSHSessionsPath(p string) (id, sub string, ok bool) {
	rest, found := strings.CutPrefix(p, "/api/devices/")
	if !found {
		return "", "", false
	}
	i := strings.Index(rest, sshSessionsSeg)
	if i <= 0 {
		return "", "", false
	}
	id, sub = rest[:i], rest[i+len(sshSessionsSeg):]
	if strings.Contains(id, "/") {
		return "", "", false
	}
	switch sub {
	case "", "/stream", "/input", "/resize":
		return id, sub, true
	}
	return "", "", false
}

// handleDeviceSSHSessions routes the HTTPS streaming transport.
func (s *server) handleDeviceSSHSessions(w http.ResponseWriter, r *http.Request) {
	id, sub, ok := splitDeviceSSHSessionsPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	method := func(m string) bool {
		if r.Method == m {
			return true
		}
		w.Header().Set("Allow", m)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	switch sub {
	case "":
		switch r.Method {
		case http.MethodPost:
			s.elevatedOnly(func(w http.ResponseWriter, r *http.Request) { s.sshSessionCreate(w, r, id) })(w, r)
		case http.MethodDelete:
			s.sshSessionClose(w, r, id)
		default:
			w.Header().Set("Allow", "POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	case "/stream":
		if method(http.MethodGet) {
			s.sshSessionStream(w, r, id)
		}
	case "/input":
		if method(http.MethodPost) {
			s.sshSessionInput(w, r, id)
		}
	case "/resize":
		if method(http.MethodPost) {
			s.sshSessionResize(w, r, id)
		}
	}
}

// sshSessionPrincipal authorizes one HTTP-transport request and returns the
// owner key the session must match.
func (s *server) sshSessionPrincipal(w http.ResponseWriter, r *http.Request, id string) (devicessh.Owner, bool, models.Device, *devicessh.Gateway, bool) {
	_, claims, tenant, cross, dev, ok := s.authorizeDeviceSSHID(w, r, id)
	if !ok {
		return devicessh.Owner{}, false, models.Device{}, nil, false
	}
	if s.sshGW == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the terminal gateway is unavailable"))
		return devicessh.Owner{}, false, models.Device{}, nil, false
	}
	return devicessh.Owner{Tenant: tenant, User: claims.Sub, DeviceID: dev.ID}, cross, dev, s.sshGW, true
}

// writeSSHSessionError maps the core's errors onto status codes. Unknown and
// foreign sessions are the SAME 404.
func writeSSHSessionError(w http.ResponseWriter, err error) {
	var de *devicessh.DialError
	switch {
	case errors.Is(err, devicessh.ErrNotFound):
		writeError(w, http.StatusNotFound, errors.New("not found"))
	case errors.Is(err, devicessh.ErrSessionClosed):
		writeError(w, http.StatusGone, err)
	case errors.Is(err, devicessh.ErrInputTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, err)
	case errors.Is(err, devicessh.ErrSequence):
		writeError(w, http.StatusConflict, err)
	case errors.Is(err, devicessh.ErrBusy):
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, err)
	case errors.Is(err, devicessh.ErrBadOffset):
		writeError(w, http.StatusBadRequest, err)
	case errors.Is(err, devicessh.ErrUserLimit), errors.Is(err, devicessh.ErrGlobalLimit):
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, err)
	case errors.As(err, &de):
		if de.Stage == devicessh.StageCredentials {
			writeError(w, http.StatusBadRequest, err)
		} else {
			writeError(w, http.StatusBadGateway, err)
		}
	default:
		logError("device-ssh", "terminal session request failed", map[string]any{"error": err.Error()})
		writeError(w, http.StatusServiceUnavailable, errors.New("the terminal session could not be started"))
	}
}

// sshSessionCreateMaxBody bounds the open request: a ticket, a username, a
// password or an OpenSSH private key (≤ 16 KiB) and a few integers.
const sshSessionCreateMaxBody = 64 << 10

// sshSessionCreate opens an HTTP-transport session:
// POST /api/devices/{id}/ssh/sessions {ticket, username, password|key+passphrase, port, cols, rows, fallback}.
//
// It consumes the SAME one-time ticket the WebSocket would have (same store,
// purpose, TTL and single use), and the ticket must have been minted for THIS
// caller and THIS device.
func (s *server) sshSessionCreate(w http.ResponseWriter, r *http.Request, id string) {
	owner, cross, dev, gw, ok := s.sshSessionPrincipal(w, r, id)
	if !ok {
		return
	}
	var body struct {
		devicessh.Credentials
		sessionLoginChoice
		Ticket   string `json:"ticket"`
		Fallback string `json:"fallback"`
	}
	defer body.Wipe()
	if err := decodeJSONBody(w, r, sshSessionCreateMaxBody, &body); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("the request must be a JSON object with a ticket and credentials"))
		return
	}
	if body.Ticket == "" || s.wsTickets == nil {
		writeError(w, http.StatusUnauthorized, errors.New("a one-time terminal ticket is required"))
		return
	}
	ticketFP := wsticket.Fingerprint(body.Ticket)
	tkt, err := s.wsTickets.Redeem(body.Ticket, owner.DeviceID, wsticket.PurposeDeviceSSH, time.Now())
	body.Ticket = ""
	switch {
	case errors.Is(err, wsticket.ErrScope):
		logWarn("device-ssh", "ws ticket scope mismatch", map[string]any{
			"device_id": owner.DeviceID, "tenant": owner.Tenant, "ticket_fp": ticketFP, "transport": devicessh.TransportHTTPStream})
		writeError(w, http.StatusForbidden, errors.New("ticket is not valid for this device"))
		return
	case err != nil:
		writeError(w, http.StatusUnauthorized, errors.New("terminal ticket invalid, expired or already used"))
		return
	}
	if tkt.UserID != owner.User || tkt.TenantID != owner.Tenant {
		// A ticket minted for someone else: burned, and refused exactly like an
		// unknown one — the caller learns nothing about whose it was.
		logWarn("device-ssh", "ws ticket presented by a different principal", map[string]any{
			"device_id": owner.DeviceID, "tenant": owner.Tenant, "user": owner.User, "ticket_fp": ticketFP})
		writeError(w, http.StatusUnauthorized, errors.New("terminal ticket invalid, expired or already used"))
		return
	}
	who, source := s.deviceLoginWho(r, deviceTenant(dev)), pcap.LoginTyped
	if body.UseSessionLogin {
		if source, err = s.fillSessionLogin(who, dev.ID, &body.Credentials); err != nil {
			writeJSONError(w, http.StatusConflict, err.Error(), codeLoginNeeded)
			return
		}
	}
	if verr := body.Validate(); verr != nil {
		writeError(w, http.StatusBadRequest, verr)
		return
	}
	creds := body.Credentials
	used := devicelogin.Login{Username: creds.Username, Password: creds.Password, PrivateKey: creds.PrivateKey, Passphrase: creds.Passphrase}
	body.Wipe()
	created, err := gw.CreateHTTP(r.Context(), devicessh.CreateParams{
		Owner: owner, Cross: cross, DeviceTenant: deviceTenant(dev), Address: dev.Address, Creds: &creds,
		Fallback: body.Fallback, TicketFP: ticketFP, LoginSource: source,
	})
	s.deviceLoginAnswered(who, dev.ID, used, source, err)
	if err != nil {
		writeSSHSessionError(w, err)
		return
	}
	logInfo("device-ssh", "http terminal session opened", map[string]any{
		"device_id": owner.DeviceID, "tenant": owner.Tenant, "user": owner.User,
		"ticket_fp": ticketFP, "session_fp": devicessh.SessionFingerprint(created.SessionID),
		"fallback": devicessh.NormalizeFallback(body.Fallback),
	})
	writeJSON(w, http.StatusCreated, created)
}

// sshSessionStream attaches the output stream:
// GET /api/devices/{id}/ssh/sessions/stream?since=<offset>, X-SSH-Session.
func (s *server) sshSessionStream(w http.ResponseWriter, r *http.Request, id string) {
	owner, _, _, gw, ok := s.sshSessionPrincipal(w, r, id)
	if !ok {
		return
	}
	var since uint64
	if v := r.URL.Query().Get("since"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("since must be a non-negative integer offset"))
			return
		}
		since = n
	}
	st, err := gw.AttachHTTPStream(owner, r.Header.Get(devicessh.HeaderSession), since)
	if err != nil {
		writeSSHSessionError(w, err)
		return
	}
	st.Serve(w, r)
}

// sshSessionInputMaxBody bounds one input request: base64 of the per-request
// input cap plus the envelope.
const sshSessionInputMaxBody = 64 << 10

// sshSessionInput delivers one ordered batch of keystrokes:
// POST /api/devices/{id}/ssh/sessions/input {seq, data(base64)}, X-SSH-Session.
func (s *server) sshSessionInput(w http.ResponseWriter, r *http.Request, id string) {
	owner, _, _, gw, ok := s.sshSessionPrincipal(w, r, id)
	if !ok {
		return
	}
	var body struct {
		Seq  uint64 `json:"seq"`
		Data string `json:"data"`
	}
	if err := decodeJSONBody(w, r, sshSessionInputMaxBody, &body); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, devicessh.ErrInputTooLarge)
			return
		}
		writeError(w, http.StatusBadRequest, errors.New("the request must be a JSON object {seq, data}"))
		return
	}
	data, err := base64.StdEncoding.DecodeString(body.Data)
	if err != nil {
		writeError(w, http.StatusBadRequest, errors.New("data must be base64"))
		return
	}
	if err := gw.Input(owner, r.Header.Get(devicessh.HeaderSession), body.Seq, data); err != nil {
		writeSSHSessionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"seq": body.Seq})
}

// sshSessionResize changes the PTY window:
// POST /api/devices/{id}/ssh/sessions/resize {cols, rows}, X-SSH-Session.
func (s *server) sshSessionResize(w http.ResponseWriter, r *http.Request, id string) {
	owner, _, _, gw, ok := s.sshSessionPrincipal(w, r, id)
	if !ok {
		return
	}
	var body struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	}
	if err := decodeJSONBody(w, r, 1<<10, &body); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("the request must be a JSON object {cols, rows}"))
		return
	}
	if err := gw.Resize(owner, r.Header.Get(devicessh.HeaderSession), body.Cols, body.Rows); err != nil {
		writeSSHSessionError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// sshSessionClose ends the session: DELETE /api/devices/{id}/ssh/sessions, X-SSH-Session.
func (s *server) sshSessionClose(w http.ResponseWriter, r *http.Request, id string) {
	owner, _, _, gw, ok := s.sshSessionPrincipal(w, r, id)
	if !ok {
		return
	}
	if err := gw.CloseHTTP(owner, r.Header.Get(devicessh.HeaderSession)); err != nil {
		writeSSHSessionError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- compatibility shims for callers outside this file -----------------------

func clampDim(v, def int) int { return devicessh.ClampDim(v, def) }

// sshServerBanner bounds the device-supplied SSH identification string before
// it is echoed to the browser (printable ASCII, ≤ 64 characters).
func sshServerBanner(b []byte) string { return devicessh.ServerBanner(b) }

// wsTicketCtxKey carries the redeemed WebSocket ticket from withAuth (which
// consumes it) to the handler (which checks its scope). Distinct from
// userCtxKey so a ticket can never be mistaken for a session principal.
type wsTicketKey struct{}

var wsTicketCtxKey = wsTicketKey{}

// wsTicketFrom returns the ticket redeemed for this request, if any.
func wsTicketFrom(ctx context.Context) (wsticket.Ticket, bool) {
	t, ok := ctx.Value(wsTicketCtxKey).(wsticket.Ticket)
	return t, ok
}
