// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

// held_test.go — one connection per capture, and what happens when the device
// does not keep it open.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"netops/backend/internal/devicessh/sshtest"
)

// line is the client end of a connection whose device can go silent.
type line struct {
	net.Conn
	silent atomic.Bool
}

func (l *line) Write(p []byte) (int, error) {
	if l.silent.Load() {
		return len(p), nil // lost on the way, as a firewall that forgot the flow does
	}
	return l.Conn.Write(p)
}

// heldDevice is a fake device that records what it ran and over how many
// connections.
type heldDevice struct {
	gw    *SSHGateway
	srv   *sshtest.Server
	dev   Device
	mu    sync.Mutex
	ran   []string
	lines []*line
	// during runs inside a command, before it answers.
	during func(cmd string)
	// status, when set, answers instead.
	status func(cmd string, ch ssh.Channel) uint32
}

func (d *heldDevice) commands() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.ran)
}
func (d *heldDevice) last() *line { d.mu.Lock(); defer d.mu.Unlock(); return d.lines[len(d.lines)-1] }
func (d *heldDevice) dials() int  { d.mu.Lock(); defer d.mu.Unlock(); return len(d.lines) }

// heldLogin is the login the test device accepts.
var heldLogin = Credential{Username: "jdoe", Password: "pw"}

func newHeldDevice(t *testing.T, payload []byte) *heldDevice {
	t.Helper()
	srv, err := sshtest.Start("pw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	d := &heldDevice{srv: srv, dev: Device{ID: "acme-core", Name: "acme-core", Address: srv.Host, Port: srv.Port,
		Vendor: "cisco", OS: "NX-OS", TenantID: "acme"}}
	srv.Exec = func(cmd string, ch ssh.Channel) uint32 {
		d.mu.Lock()
		d.ran = append(d.ran, cmd)
		d.mu.Unlock()
		if d.during != nil {
			d.during(cmd)
		}
		if d.status != nil {
			return d.status(cmd, ch)
		}
		if !strings.HasPrefix(cmd, "scp -f ") {
			_, _ = io.WriteString(ch, "ok "+cmd)
			return 0
		}
		br := bufio.NewReader(ch)
		_, _ = br.ReadByte()
		_, _ = fmt.Fprintf(ch, "C0644 %d c.pcap\n", len(payload))
		if _, err := br.ReadByte(); err != nil {
			return 1
		}
		_, _ = ch.Write(append(slices.Clone(payload), 0))
		_, _ = br.ReadByte()
		return 0
	}
	d.gw = &SSHGateway{
		HostKeys:    pins(func(string, string) (bool, bool) { return true, true }),
		DialTimeout: 5 * time.Second,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			l := &line{Conn: c}
			d.mu.Lock()
			d.lines = append(d.lines, l)
			d.mu.Unlock()
			return l, nil
		},
	}
	return d
}

func TestAWholeCaptureSignsInOnce(t *testing.T) {
	d := newHeldDevice(t, samplePCAP(3))
	fx := newFixture(t, func(deps *Deps) { deps.Gateway = d.gw })
	rec, err := fx.mgr.Start(t.Context(), fx.principal, d.dev, StartRequest{Login: heldLogin, Interface: "Ethernet1/1", DurationSec: 1}, "a@acme")
	if err != nil {
		t.Fatal(err)
	}
	got, err := fx.store.Get(t.Context(), "acme", false, d.dev.ID, rec.ID)
	if err != nil || got.Status != StatusStored || got.Packets != 3 {
		t.Fatalf("capture = %+v, %v", got, err)
	}
	ran := d.commands()
	if len(ran) < 3 || d.dials() != 1 {
		t.Errorf("%d sign-ins for %d commands, want one: %q", d.dials(), len(ran), ran)
	}
	if _, err := d.last().Conn.Write([]byte{0}); err == nil {
		t.Error("the connection was left open after the capture")
	}
}

func TestADroppedConnectionIsReopenedAndNothingRunsTwice(t *testing.T) {
	d := newHeldDevice(t, nil)
	h := d.gw.Hold(heldLogin, nil)
	defer h.Close()
	for _, cmd := range []string{"one", "two"} {
		// Each command has its own context; its end does not cost the connection.
		ctx, cancel := context.WithCancel(t.Context())
		if out, err := h.Exec(ctx, d.dev, cmd, 100); err != nil || out != "ok "+cmd {
			t.Fatalf("%s = %q, %v", cmd, out, err)
		}
		before := d.dials()
		cancel()
		if out, err := h.Exec(t.Context(), d.dev, cmd+" more", 100); err != nil || out != "ok "+cmd+" more" || d.dials() != before {
			t.Fatalf("%s more = %q, %v over %d connections, want %d", cmd, out, err, d.dials(), before)
		}
		_ = d.last().Close() // then the device hangs up
	}
	if got := d.commands(); !slices.Equal(got, []string{"one", "one more", "two", "two more"}) || d.dials() != 2 {
		t.Errorf("ran %q over %d connections", got, d.dials())
	}
}

// When the connection dies while a command runs, nobody knows how far it got.
func TestACommandThatMayHaveRunIsNotSentAgain(t *testing.T) {
	d := newHeldDevice(t, nil)
	h := d.gw.Hold(heldLogin, nil)
	defer h.Close()
	if _, err := h.Exec(t.Context(), d.dev, "first", 100); err != nil {
		t.Fatal(err)
	}
	d.during = func(string) { _ = d.last().Close() }
	if _, err := h.Exec(t.Context(), d.dev, "start capture", 100); err == nil {
		t.Fatal("a command cut off half way reported success")
	}
	if got := d.commands(); !slices.Equal(got, []string{"first", "start capture"}) {
		t.Errorf("ran %q", got)
	}
}

// A firewall may forget an idle connection: writes vanish and nothing answers.
func TestASilentConnectionIsReplacedAfterTheCaptureWindow(t *testing.T) {
	d := newHeldDevice(t, nil)
	h, ok := d.gw.Hold(heldLogin, nil).(*heldConn)
	if !ok {
		t.Fatal("not a held connection")
	}
	defer h.Close()
	if _, err := h.Exec(t.Context(), d.dev, "start", 100); err != nil {
		t.Fatal(err)
	}
	d.last().silent.Store(true)
	h.used = time.Now().Add(-time.Minute)
	began := time.Now()
	if out, err := h.Exec(t.Context(), d.dev, "stop", 100); err != nil || out != "ok stop" {
		t.Fatalf("stop = %q, %v", out, err)
	}
	if took := time.Since(began); took > aliveWait+2*time.Second || d.dials() != 2 {
		t.Errorf("took %s over %d connections", took, d.dials())
	}
}

// The device goes silent WHILE a command runs: its own bound must still end it,
// although the connection is allowed to live longer.
func TestACommandOnASilentConnectionEndsWithItsContext(t *testing.T) {
	d := newHeldDevice(t, nil)
	release := make(chan struct{})
	defer close(release)
	d.during = func(string) {
		d.last().silent.Store(true) // the request to stop never arrives
		<-release
	}
	h := d.gw.Hold(heldLogin, nil)
	defer h.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := h.Exec(ctx, d.dev, "stop", 100); done <- err }()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("the command outlived its context")
	}
}

// Cleanup has its own context and must reach the device after the capture ran
// out of time.
func TestCleanupStillRunsWhenTheCaptureRanOutOfTime(t *testing.T) {
	d := newHeldDevice(t, nil)
	release := make(chan struct{})
	defer close(release)
	d.during = func(cmd string) {
		if cmd == "stuck" {
			<-release
		}
	}
	h := d.gw.Hold(heldLogin, nil)
	defer h.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := h.Exec(ctx, d.dev, "stuck", 100); err == nil {
		t.Fatal("a command past the bound reported success")
	}
	if _, err := h.Exec(ctx, d.dev, "late", 100); err == nil {
		t.Fatal("a command ran on an ended context")
	}
	if _, err := h.Exec(t.Context(), d.dev, "cleanup", 100); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if got := d.commands(); !slices.Contains(got, "cleanup") || slices.Contains(got, "late") {
		t.Errorf("ran %q", got)
	}
}

// Every try with a wrong password counts against the user's TACACS account, so a
// refused login is offered once: not again for the cleanup, or for anything else.
func TestARefusedLoginIsOfferedOnce(t *testing.T) {
	d := newHeldDevice(t, samplePCAP(1))
	fx := newFixture(t, func(deps *Deps) { deps.Gateway = d.gw })
	rec, err := fx.mgr.Start(t.Context(), fx.principal, d.dev, StartRequest{Login: testLogin, Interface: "Ethernet1/1", DurationSec: 1}, "a@acme")
	if err != nil {
		t.Fatal(err)
	}
	got, err := fx.store.Get(t.Context(), "acme", false, d.dev.ID, rec.ID)
	if err != nil || got.Status != StatusFailed || !strings.Contains(got.Error, ErrLoginRefused.Error()) {
		t.Errorf("capture = %+v, %v", got, err)
	}
	if d.dials() != 1 || len(d.commands()) != 0 {
		t.Errorf("%d sign-ins and %q, want one sign-in and no command", d.dials(), d.commands())
	}
}

// A device that took the login for this capture and then drops one sign-in gets
// another try: the cleanup has to reach it. A second drop ends it.
func TestOneDroppedSignInDoesNotStopTheCleanup(t *testing.T) {
	d := newHeldDevice(t, nil)
	d.srv.HangUp = true // on a wrong password: no answer, only the end of the connection
	h, ok := d.gw.Hold(heldLogin, nil).(*heldConn)
	if !ok {
		t.Fatal("not a held connection")
	}
	defer h.Close()
	run := func(password, cmd string) error {
		h.Close()
		h.login.Password = password
		_, err := h.Exec(t.Context(), d.dev, cmd, 100)
		return err
	}
	if err := run("pw", "start"); err != nil {
		t.Fatal(err)
	}
	if err := run("wrong", "stop"); err == nil {
		t.Fatal("the dropped sign-in reported success")
	}
	if err := run("pw", "cleanup"); err != nil || !slices.Contains(d.commands(), "cleanup") {
		t.Errorf("cleanup after one drop: %v", err)
	}
	if err := run("wrong", "again"); !errors.Is(err, ErrLoginRefused) {
		t.Errorf("second drop = %v", err)
	}
	dials := d.dials()
	if err := run("pw", "more"); !errors.Is(err, ErrLoginRefused) || d.dials() != dials {
		t.Errorf("after two drops = %v, over %d more connections", err, d.dials()-dials)
	}
}
