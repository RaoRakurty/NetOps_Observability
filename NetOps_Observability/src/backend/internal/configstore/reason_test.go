// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"netops/backend/internal/devicessh"
)

// reason_test.go — a failed capture reaches the operator as a sentence that
// says what is wrong and where to fix it, and "Back up now" refuses at the click
// a capture that cannot start (owner report 2026-11-30).

func TestFailureReasonClassifiesTheActionableFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"no login":         {fmt.Errorf("capture credentials unavailable: %w", ErrNoCredential), reasonNoLogin},
		"pins unreadable":  {fmt.Errorf("ssh handshake: host key for 10.0.0.1 %w: disk", devicessh.ErrHostKeyUnverified), reasonPinsUnreadable},
		"host key":         {fmt.Errorf("ssh handshake: %w for 10.0.0.1", ErrHostKeyMismatch), reasonHostKey},
		"no vendor":        {ErrNoVendor, reasonNoVendor},
		"no address":       {ErrNoAddress, reasonNoAddress},
		"too large":        {ErrTooLarge, reasonTooLarge},
		"cli refused":      {fmt.Errorf("%w: %% Invalid input", ErrCLIRefused), reasonRefused},
		"empty":            {ErrEmptyConfig, reasonEmpty},
		"bad key":          {fmt.Errorf("%w: asn1", devicessh.ErrInvalidKey), reasonBadKey},
		"auth":             {errors.New("ssh handshake: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password]"), reasonAuth},
		"deadline":         {fmt.Errorf("capture aborted: %w", context.DeadlineExceeded), reasonUnreachable},
		"net unreachable":  {fmt.Errorf("connect: %w", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}), reasonNoRoute},
		"host unreachable": {fmt.Errorf("connect: %w", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}), reasonNoRoute},
		"dial timeout":     {fmt.Errorf("connect: %w", &net.OpError{Op: "dial", Err: timeoutErr{}}), reasonUnreachable},
	} {
		got, known := FailureReason(tc.err)
		if !known || got != tc.want {
			t.Errorf("%s: FailureReason = %q (%v), want %q", name, got, known, tc.want)
		}
	}
	if _, known := FailureReason(errors.New("something nobody anticipated")); known {
		t.Error("an unrecognised error must fall back to the raw text")
	}
	if _, known := FailureReason(nil); known {
		t.Error("nil is not a failure")
	}
	// The no-login sentence names the place the login is set.
	if !strings.Contains(reasonNoLogin, LoginPlaceHint) {
		t.Errorf("the no-login reason must say where to fix it: %q", reasonNoLogin)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// The REAL gateway errors classify — not only hand-built ones.
func TestFailureReasonOnRealGatewayErrors(t *testing.T) {
	srv := newTestSSHServer(t, "correct", sampleConfig("edge-01"))

	gw := newGatewayFor(srv, func(string, string) (bool, bool) { return true, true })
	gw.Credentials = func(context.Context, Device) (Credential, error) {
		return Credential{Username: "capture-ro", Password: "wrong"}, nil
	}
	_, err := gw.Run(context.Background(), deviceFor(srv), "show running-config", MaxCaptureBytes)
	if got, _ := FailureReason(err); got != reasonAuth {
		t.Errorf("bad password → %q (err %v), want the auth sentence", got, err)
	}

	gw = newGatewayFor(srv, func(string, string) (bool, bool) { return false, false })
	_, err = gw.Run(context.Background(), deviceFor(srv), "show running-config", MaxCaptureBytes)
	if got, _ := FailureReason(err); got != reasonHostKey {
		t.Errorf("host-key mismatch → %q (err %v)", got, err)
	}

	gw = newGatewayFor(srv, func(string, string) (bool, bool) { return true, true })
	gw.Credentials = func(context.Context, Device) (Credential, error) { return Credential{}, nil }
	_, err = gw.Run(context.Background(), deviceFor(srv), "show running-config", MaxCaptureBytes)
	if got, _ := FailureReason(err); got != reasonNoLogin {
		t.Errorf("incomplete login → %q (err %v)", got, err)
	}

	// A closed port: connection refused.
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	host, port := splitAddr(t, ln.Addr().String())
	_ = ln.Close()
	gw = newGatewayFor(srv, func(string, string) (bool, bool) { return true, true })
	gw.retryBackoff = time.Millisecond
	_, err = gw.Run(context.Background(), Device{ID: "d1", Address: host, Port: port}, "show running-config", MaxCaptureBytes)
	if got, _ := FailureReason(err); got != reasonConnRefused {
		t.Errorf("closed port → %q (err %v)", got, err)
	}
}

func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(p, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return h, port
}

func TestCheckCredentials(t *testing.T) {
	ok := func(string, string) (bool, bool) { return true, true }
	dev := Device{ID: "d1", Address: "10.0.0.1"}
	gw := &SSHGateway{HostKeyCheck: ok, Credentials: func(context.Context, Device) (Credential, error) {
		return Credential{Username: "u", Password: "p"}, nil
	}}
	if err := gw.CheckCredentials(context.Background(), dev); err != nil {
		t.Fatalf("a complete login was refused: %v", err)
	}
	gw.Credentials = func(context.Context, Device) (Credential, error) { return Credential{}, ErrNoCredential }
	if err := gw.CheckCredentials(context.Background(), dev); !errors.Is(err, ErrNoCredential) {
		t.Errorf("no login: %v", err)
	}
	gw.Credentials = func(context.Context, Device) (Credential, error) { return Credential{Username: "u"}, nil }
	if err := gw.CheckCredentials(context.Background(), dev); !errors.Is(err, ErrNoCredential) {
		t.Errorf("incomplete login: %v", err)
	}
	if err := gw.CheckCredentials(context.Background(), Device{ID: "d1"}); !errors.Is(err, ErrNoAddress) {
		t.Errorf("no address: %v", err)
	}
	gw.Credentials = nil
	if err := gw.CheckCredentials(context.Background(), dev); !errors.Is(err, ErrNoCredential) {
		t.Errorf("nil resolver: %v", err)
	}
	gw.HostKeyCheck = nil
	if err := gw.CheckCredentials(context.Background(), dev); err == nil {
		t.Error("no host-key policy must refuse")
	}
}

// checkingGateway is a fakeGateway that also implements CredentialChecker.
type checkingGateway struct {
	*fakeGateway
	check error
}

func (c *checkingGateway) CheckCredentials(context.Context, Device) error { return c.check }

// The defect: "Back up now" answered 202 and the capture failed out of sight.
// With no login it is now a 409 carrying the sentence and the code, and NOTHING
// is dialled or queued.
func TestBackupWithoutLoginIs409AtTheClick(t *testing.T) {
	cg := &checkingGateway{fakeGateway: newFakeGateway(), check: fmt.Errorf("unavailable: %w", ErrNoCredential)}
	f := newFixture(t, func(d *Deps) { d.Gateway = cg })
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.principal = Principal{Tenant: "acme", Subject: "ops@acme"}

	w := f.do(http.MethodPost, "/api/devices/d1/config/backup", "")
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409: %s", w.Code, w.Body)
	}
	body := f.decode(w)
	if body["error"] != reasonNoLogin || body["code"] != CodeBackupLoginMissing {
		t.Fatalf("body = %v", body)
	}
	time.Sleep(50 * time.Millisecond)
	if cg.callCount() != 0 || f.mgr.InFlight("d1") {
		t.Fatal("a refused backup must not dial or hold a claim")
	}
	for _, a := range f.auditActions() {
		if a == "config_backup_trigger" {
			t.Fatal("a refused backup must not be audited as triggered")
		}
	}

	// An unbound platform is refused the same way, without the login code.
	f.addDevice("d2", "acme", "Commodore 64")
	w = f.do(http.MethodPost, "/api/devices/d2/config/backup", "")
	if w.Code != http.StatusConflict {
		t.Fatalf("unbound platform = %d", w.Code)
	}
	body = f.decode(w)
	if body["error"] != reasonNoVendor || body["code"] != nil {
		t.Fatalf("unbound platform body = %v", body)
	}

	// A login that resolves lets the capture through (202).
	cg.check = nil
	cg.set("d1", sampleConfig("edge-01"))
	if w = f.do(http.MethodPost, "/api/devices/d1/config/backup", ""); w.Code != http.StatusAccepted {
		t.Fatalf("with a login = %d: %s", w.Code, w.Body)
	}
	deadline := time.Now().Add(3 * time.Second)
	for f.mgr.InFlight("d1") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}

// "Back up now" polls /status for `capturing` to learn when its capture ends.
func TestStatusReportsCapturing(t *testing.T) {
	f := newFixture(t, nil)
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.principal = Principal{Tenant: "acme", Subject: "ops@acme"}
	f.gw.set("d1", sampleConfig("edge-01"))
	f.gw.delay = 300 * time.Millisecond

	if body := f.decode(f.do(http.MethodGet, "/api/devices/d1/config/status", "")); body["capturing"] != false {
		t.Fatalf("idle capturing = %v", body["capturing"])
	}
	if w := f.do(http.MethodPost, "/api/devices/d1/config/backup", ""); w.Code != http.StatusAccepted {
		t.Fatalf("backup = %d", w.Code)
	}
	if body := f.decode(f.do(http.MethodGet, "/api/devices/d1/config/status", "")); body["capturing"] != true {
		t.Fatalf("in-flight capturing = %v", body["capturing"])
	}
	deadline := time.Now().Add(3 * time.Second)
	for f.mgr.InFlight("d1") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if body := f.decode(f.do(http.MethodGet, "/api/devices/d1/config/status", "")); body["capturing"] != false {
		t.Fatalf("after capture capturing = %v", body["capturing"])
	}
}

// The stored failure reason is the full sentence even when the log scrubber
// truncates — the truncated "…credential co…" was what the operator saw.
func TestRecordedFailureKeepsTheWholeSentence(t *testing.T) {
	f := newFixture(t, func(d *Deps) {
		d.Scrub = func(s string) string {
			if len(s) > 64 {
				return s[:64] + "…"
			}
			return s
		}
	})
	dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.gw.fail("d1", fmt.Errorf("capture credentials unavailable: %w", ErrNoCredential))
	if _, err := f.mgr.Capture(context.Background(), dev, "acme", "test"); err == nil {
		t.Fatal("the capture should have failed")
	}
	rows, err := f.store.List(context.Background(), "acme", false, "d1")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %v %v", rows, err)
	}
	if rows[0].Error != reasonNoLogin {
		t.Fatalf("stored reason = %q, want the whole sentence", rows[0].Error)
	}
	if len(f.failures) != 1 || f.failures[0].Reason != reasonNoLogin {
		t.Fatalf("the drift consumer was told %v", f.failures)
	}

	// An unclassified failure still goes through the scrubber.
	f.gw.fail("d1", errors.New(strings.Repeat("x", 200)))
	f.now = f.now.Add(time.Minute)
	if _, err := f.mgr.Capture(context.Background(), dev, "acme", "test"); err == nil {
		t.Fatal("the capture should have failed")
	}
	if got := f.failures[len(f.failures)-1].Reason; len(got) > 70 {
		t.Fatalf("an unclassified reason bypassed the scrubber: %d bytes", len(got))
	}
}

func TestPreflightWithoutCheckerOnlyChecksThePlatform(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.mgr.Preflight(context.Background(), f.addDevice("d1", "acme", "Cisco IOS-XE")); err != nil {
		t.Fatalf("bound platform: %v", err)
	}
	if err := f.mgr.Preflight(context.Background(), f.addDevice("d2", "acme", "Commodore 64")); !errors.Is(err, ErrNoVendor) {
		t.Fatalf("unbound platform: %v", err)
	}
}
