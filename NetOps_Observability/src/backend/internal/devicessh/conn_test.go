// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// conn_test.go — the shared connection against a real in-process SSH server.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"netops/backend/internal/devicessh/sshtest"
)

func connDevice(t *testing.T, exec func(string, ssh.Channel) uint32) (*sshtest.Server, ConnParams) {
	t.Helper()
	srv, err := sshtest.Start("pw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srv.Exec = exec
	return srv, ConnParams{
		Address: srv.Host, Creds: &Credentials{Username: "ro", Password: "pw", Port: srv.Port},
		HostKeys: PinCheck{CheckFunc: func(string, string) (bool, bool) { return true, true }}, DialTimeout: 5 * time.Second,
	}
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestOneConnectionRunsSeveralCommands(t *testing.T) {
	_, p := connDevice(t, func(cmd string, ch ssh.Channel) uint32 {
		_, _ = io.WriteString(ch, "out:"+cmd)
		_, _ = io.WriteString(ch.Stderr(), "err:"+cmd)
		if cmd == "bad" {
			return 1
		}
		return 0
	})
	creds := p.Creds
	var dials atomic.Int32
	p.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	ctx := testCtx(t)
	c, err := Connect(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if creds.Password != "" {
		t.Error("the password outlived the sign-in")
	}
	for _, cmd := range []string{"one", "two"} {
		out := &CapBuffer{Max: 100}
		if err := c.Exec(ctx, cmd, out, ExecOptions{}); err != nil || out.String() != "out:"+cmd {
			t.Errorf("%s = %q, %v; the error stream must be left out", cmd, out.String(), err)
		}
	}
	var stderr bytes.Buffer
	if err := c.Exec(ctx, "three", io.Discard, ExecOptions{Stderr: &stderr}); err != nil || stderr.String() != "err:three" {
		t.Errorf("error stream = %q, %v", stderr.String(), err)
	}
	if err := c.Exec(ctx, "bad", io.Discard, ExecOptions{}); err == nil || !strings.Contains(err.Error(), `command "bad" failed`) {
		t.Errorf("a refused command = %v", err)
	}
	if dials.Load() != 1 {
		t.Errorf("%d connections for four commands, want 1", dials.Load())
	}
}

// A device that never stops sending must be cut off at the cap, not read until
// the caller's budget runs out.
func TestAnEndlessAnswerIsCutOffAtTheCap(t *testing.T) {
	_, p := connDevice(t, func(_ string, ch ssh.Channel) uint32 {
		chunk := bytes.Repeat([]byte("x"), 32<<10)
		for {
			if _, err := ch.Write(chunk); err != nil {
				return 0
			}
		}
	})
	ctx := testCtx(t)
	c, err := Connect(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	if err := c.Exec(ctx, "show log", &CapBuffer{Max: 64 << 10}, ExecOptions{}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("cut off after %s", took)
	}
}

func TestACommandIsBoundedByItsOwnContext(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	_, p := connDevice(t, func(cmd string, ch ssh.Channel) uint32 {
		if cmd == "hang" {
			<-release
		}
		_, _ = io.WriteString(ch, "ok")
		return 0
	})
	ctx := testCtx(t)
	c, err := Connect(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err := c.Exec(short, "hang", io.Discard, ExecOptions{}); err == nil {
		t.Error("a command past its deadline reported success")
	}
	out := &CapBuffer{Max: 10}
	if err := c.Exec(ctx, "next", out, ExecOptions{}); err != nil || out.String() != "ok" {
		t.Errorf("the connection did not survive one slow command: %q, %v", out.String(), err)
	}
}

// Only a command the device certainly did not start may be sent again.
func TestErrNotRunIsOnlyClaimedWhenTheDeviceSaidNo(t *testing.T) {
	srv, p := connDevice(t, nil) // refuses every command
	var line net.Conn
	p.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		line = c
		return c, err
	}
	ctx := testCtx(t)
	c, err := Connect(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Exec(ctx, "x", io.Discard, ExecOptions{}); !errors.Is(err, ErrNotRun) || !strings.Contains(err.Error(), `command "x" failed`) {
		t.Errorf("a refused command = %v, want ErrNotRun", err)
	}
	if _, err := c.FetchSCP(ctx, "f", 10); !errors.Is(err, ErrNotRun) {
		t.Errorf("a refused copy = %v, want ErrNotRun", err)
	}
	if !c.Alive(ctx) {
		t.Error("a working connection reads as dead")
	}
	srv.Exec = func(string, ssh.Channel) uint32 { _ = line.Close(); return 0 }
	if err := c.Exec(ctx, "y", io.Discard, ExecOptions{}); err == nil || errors.Is(err, ErrNotRun) {
		t.Errorf("a connection lost while running = %v, must not claim the command did not run", err)
	}
	if c.Alive(ctx) {
		t.Error("a lost connection reads as alive")
	}
	if err := c.Exec(ctx, "z", io.Discard, ExecOptions{}); !errors.Is(err, ErrNotRun) {
		t.Errorf("a command on a lost connection = %v, want ErrNotRun", err)
	}
}

type muteConn struct {
	net.Conn
	mute atomic.Bool
}

func (m *muteConn) Write(p []byte) (int, error) {
	if m.mute.Load() {
		return len(p), nil
	}
	return m.Conn.Write(p)
}

// The library can wait for ever for a command to be accepted when the connection
// ends at that moment (seen 2026-12-13, about one run in six of the capture
// tests). The moment cannot be staged, so this stages its two halves: a device
// that never answers, and a connection reported gone. The context has no
// deadline, so only that report can end the wait.
func TestOpeningACommandEndsWhenTheConnectionIsGone(t *testing.T) {
	_, p := connDevice(t, func(string, ssh.Channel) uint32 { return 0 })
	var line *muteConn
	p.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		line = &muteConn{Conn: c}
		return line, err
	}
	c, err := Connect(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.Exec(over, "late", io.Discard, ExecOptions{}); !errors.Is(err, ErrNotRun) {
		t.Fatalf("a command on an ended context = %v, want ErrNotRun", err)
	}
	if !c.Alive(testCtx(t)) {
		t.Fatal("a command that never started cost the connection")
	}

	line.mute.Store(true)
	gone := make(chan struct{})
	same := &Conn{client: c.client, stop: c.stop, ended: gone}
	done := make(chan error, 1)
	go func() { done <- same.Exec(t.Context(), "x", io.Discard, ExecOptions{}) }()
	select {
	case err := <-done:
		t.Fatalf("returned before the connection was gone: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(gone)
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRun) {
			t.Errorf("err = %v, want ErrNotRun", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("still waiting on a connection that is gone")
	}
}

// `monitor traffic` on Junos has no time limit: Ctrl-C is how it ends.
func TestACommandWithoutAnEndIsStoppedWithCtrlC(t *testing.T) {
	srv, p := connDevice(t, nil)
	srv.Banner = "ro@edge1> "
	ctx := testCtx(t)
	c, err := Connect(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	out, err := c.RunPromptFor(ctx, "run-until-interrupt", 200*time.Millisecond, 1000)
	if err != nil || !strings.Contains(out, "12 packets") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if !strings.Contains(srv.Input(), "\x03") {
		t.Error("no Ctrl-C was sent")
	}
	short, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	if _, err := c.RunPrompt(short, "run-until-interrupt", 1000); !errors.Is(err, ErrNoPrompt) {
		t.Errorf("without a limit: %v, want it to run until the context ends", err)
	}
}

func TestPromptsOfTheCLIsWeType(t *testing.T) {
	for line, want := range map[string]bool{
		"vEdge-51#": true, "ro@edge1>": true, "FGT-1 #": true, "FGT-1 $": true, "FGT-1 (root) #": true,
		"Welcome to Viptela CLI": false, "10:00:00 IP 1.1.1.1.22 >": false, "Password:": false, "": false, "#": false,
		"two words here #": false,
	} {
		if got := promptRe.MatchString(line); got != want {
			t.Errorf("prompt %q = %v, want %v", line, got, want)
		}
	}
}

// A capture prints far more than the tail that is looked at on every poll.
func TestALongAnswerIsReturnedWhole(t *testing.T) {
	out := &CapBuffer{Max: 4 << 20}
	body := strings.Repeat("10:00:00 IP 1.1.1.1 > 2.2.2.2: ICMP\r\n", 40000)
	if _, err := out.Write([]byte("FGT #")); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		s, err := waitPrompt(testCtx(t), out, 5, make(chan struct{}), func(s string) bool { return lastLine(s) == "FGT #" })
		if err != nil {
			s = err.Error()
		}
		got <- s
	}()
	for _, part := range []string{" sniff\r\n", body[:len(body)/2], body[len(body)/2:], "FGT # "} {
		if _, err := out.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * shellPoll)
	}
	if s := <-got; strings.Count(s, "ICMP") != 40000 {
		t.Errorf("%d bytes came back: %.80q", len(s), s)
	}
}

func TestTheHostKeyDecision(t *testing.T) {
	for name, tc := range map[string]struct {
		keys HostKeyPolicy
		want error
		not  error
	}{
		"changed key":     {PinCheck{CheckFunc: func(string, string) (bool, bool) { return false, false }}, ErrHostKeyMismatch, ErrHostKeyUnverified},
		"unreadable pins": {PinCheck{CheckFunc: func(string, string) (bool, bool) { return false, false }, UnreadableFunc: func() error { return errors.New("disk") }}, ErrHostKeyUnverified, ErrHostKeyMismatch},
		"no policy":       {nil, ErrNoHostKeyPolicy, nil},
		"empty policy":    {PinCheck{}, ErrNoHostKeyPolicy, ErrHostKeyMismatch},
	} {
		_, p := connDevice(t, nil)
		var dials atomic.Int32
		p.HostKeys = tc.keys
		p.Retry = Retry{Attempts: 3, Base: time.Millisecond, Ceiling: time.Millisecond}
		p.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		c, err := Connect(testCtx(t), p)
		if c != nil || !errors.Is(err, tc.want) || (tc.not != nil && errors.Is(err, tc.not)) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
		if dials.Load() > 1 {
			t.Errorf("%s: dialled %d times; a refused key must never be retried", name, dials.Load())
		}
	}
}

func TestARefusedLoginIsNotRetriedAndADeadDialIs(t *testing.T) {
	_, p := connDevice(t, nil)
	p.Retry = Retry{Attempts: 3, Base: time.Millisecond, Ceiling: 2 * time.Millisecond}
	var dials atomic.Int32
	p.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	p.Creds.Password = "wrong"
	if _, err := Connect(testCtx(t), p); err == nil || dials.Load() != 1 {
		t.Errorf("wrong password: %v after %d dials, want one refusal", err, dials.Load())
	}
	dials.Store(0)
	p.Creds = &Credentials{Username: "ro", Password: "pw", Port: 22}
	p.Dialer = func(context.Context, string, string) (net.Conn, error) { dials.Add(1); return nil, errors.New("reset") }
	if _, err := Connect(testCtx(t), p); err == nil || dials.Load() != 3 {
		t.Errorf("dead dial: %v after %d dials, want three", err, dials.Load())
	}
}

func TestTheConnectionEndsWithItsContext(t *testing.T) {
	_, p := connDevice(t, func(string, ssh.Channel) uint32 { return 0 })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, err := Connect(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel()
	deadline := time.Now().Add(3 * time.Second)
	for c.Exec(t.Context(), "x", io.Discard, ExecOptions{}) == nil {
		if time.Now().After(deadline) {
			t.Fatal("the connection outlived its context")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConnectRefusesWhatItCannotUse(t *testing.T) {
	keys := PinCheck{CheckFunc: func(string, string) (bool, bool) { return true, true }}
	for name, tc := range map[string]struct {
		p    ConnParams
		want error
	}{
		"no address":  {ConnParams{HostKeys: keys, Creds: &Credentials{Username: "u", Password: "p"}}, ErrNoAddress},
		"no login":    {ConnParams{HostKeys: keys, Address: "192.0.2.1"}, ErrIncompleteLogin},
		"no username": {ConnParams{HostKeys: keys, Address: "192.0.2.1", Creds: &Credentials{Password: "p"}}, ErrIncompleteLogin},
		"no secret":   {ConnParams{HostKeys: keys, Address: "192.0.2.1", Creds: &Credentials{Username: "u"}}, ErrIncompleteLogin},
		"bad key":     {ConnParams{HostKeys: keys, Address: "192.0.2.1", Creds: &Credentials{Username: "u", PrivateKey: "nope"}}, ErrInvalidKey},
	} {
		tc.p.Dialer = func(context.Context, string, string) (net.Conn, error) {
			t.Errorf("%s: dialled", name)
			return nil, errors.New("no")
		}
		if _, err := Connect(testCtx(t), tc.p); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

func TestFetchSCPOverARealConnection(t *testing.T) {
	body := strings.Repeat("pcap", 1000)
	_, p := connDevice(t, func(cmd string, ch ssh.Channel) uint32 {
		if cmd != "scp -f flash:x.pcap" {
			return 1
		}
		ack := make([]byte, 1)
		_, _ = io.ReadFull(ch, ack)
		_, _ = io.WriteString(ch, "C0644 4000 x.pcap\n")
		if _, err := io.ReadFull(ch, ack); err != nil {
			return 1
		}
		_, _ = io.WriteString(ch, body+"\x00")
		_, _ = io.ReadFull(ch, ack)
		return 0
	})
	ctx := testCtx(t)
	c, err := Connect(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := c.FetchSCP(ctx, "flash:x.pcap", 4000); err != nil || string(got) != body {
		t.Errorf("fetched %d bytes, %v", len(got), err)
	}
	if got, err := c.FetchSCP(ctx, "flash:x.pcap", 3999); !errors.Is(err, ErrTooLarge) || got != nil {
		t.Errorf("a file over the cap = %d bytes, %v", len(got), err)
	}
	if _, err := c.FetchSCP(ctx, "x; reload", 10); err == nil {
		t.Error("an unsafe path reached the device")
	}
}

func TestRetryDelayIsBoundedAndJittered(t *testing.T) {
	r := Retry{Base: 500 * time.Millisecond, Ceiling: 4 * time.Second}
	seen := map[time.Duration]bool{}
	for range 40 {
		d := r.Delay(1)
		if d < r.Base/2 || d >= r.Base {
			t.Fatalf("first delay %v outside [%v,%v)", d, r.Base/2, r.Base)
		}
		seen[d] = true
	}
	if len(seen) < 2 {
		t.Error("no jitter — replicas would re-dial in step")
	}
	for attempt := 1; attempt <= 12; attempt++ {
		if d := r.Delay(attempt); d >= r.Ceiling {
			t.Errorf("attempt %d delay %v reached the ceiling", attempt, d)
		}
	}
	if d := (Retry{}).Delay(3); d != 0 {
		t.Errorf("a zero retry waits %v", d)
	}
}

func TestExtractInteractiveRefusesPartialOutput(t *testing.T) {
	if _, err := extractInteractive("show running-config | nomore\nsystem\n", "show running-config | nomore", "vEdge-51#"); !errors.Is(err, ErrNoPrompt) {
		t.Fatalf("no returning prompt must be an error, got %v", err)
	}
	if _, err := extractInteractive("system\nvEdge-51#", "show running-config | nomore", "vEdge-51#"); !errors.Is(err, ErrNoPrompt) {
		t.Fatalf("no echo must be an error, got %v", err)
	}
	if got := cleanTerminal([]byte("a\x1b[?7hb\r\nc\x1b[0m")); got != "ab\nc" {
		t.Fatalf("cleanTerminal = %q", got)
	}
}

// ask is a release that records what it was told.
type ask struct {
	pw    string
	err   error
	keys  []string
	ended []error
}

func (a *ask) release(_ context.Context, fingerprint string) (string, func(error), error) {
	a.keys = append(a.keys, fingerprint)
	return a.pw, func(err error) { a.ended = append(a.ended, err) }, a.err
}

// A released password is asked for once per connection, with the key the device
// proved, and the release hears how the sign-in ended.
func TestAPasswordIsReleasedToTheDeviceThatAsks(t *testing.T) {
	connect := func(a *ask) (*sshtest.Server, error) {
		srv, p := connDevice(t, nil)
		p.Creds.Password, p.Creds.Ask = "", a.release
		c, err := Connect(testCtx(t), p)
		if err == nil {
			c.Close()
		}
		if len(a.keys) != 1 || a.keys[0] != Fingerprint(srv.HostKey()) {
			t.Errorf("asked with %q, want once with the device's own key", a.keys)
		}
		return srv, err
	}
	good := &ask{pw: "pw"}
	if srv, err := connect(good); err != nil || srv.Offered() != 1 || len(good.ended) != 1 || good.ended[0] != nil {
		t.Errorf("accepted: %v, %d offered, release told %v", err, srv.Offered(), good.ended)
	}
	wrong := &ask{pw: "wrong"}
	if srv, err := connect(wrong); SignInResult(err) != SignInRefused || srv.Offered() != 1 || len(wrong.ended) != 1 || !LoginRefused(wrong.ended[0]) {
		t.Errorf("rejected: %v, %d offered, release told %v", err, srv.Offered(), wrong.ended)
	}
	withheld := &ask{err: ErrKeyNotConfirmed}
	srv, err := connect(withheld)
	if srv.Offered() != 0 || len(withheld.ended) != 0 || !errors.Is(err, ErrKeyNotConfirmed) || LoginRefused(err) || !LoginUnusable(err) {
		t.Errorf("withheld: %v, %d offered", err, srv.Offered())
	}
}

// Some devices end the connection on a wrong password instead of saying so.
// The account's failure count goes up all the same.
func TestADeviceThatHangsUpOnAPasswordCountsAsARefusal(t *testing.T) {
	for name, set := range map[string]func(*Credentials){
		"released": func(c *Credentials) { c.Password, c.Ask = "", (&ask{pw: "wrong"}).release },
		"carried":  func(c *Credentials) { c.Password = "wrong" },
	} {
		srv, p := connDevice(t, nil)
		srv.HangUp = true
		set(p.Creds)
		_, err := Connect(testCtx(t), p)
		if !LoginRefused(err) || srv.Offered() != 1 {
			t.Errorf("%s: %v after %d passwords, want a refusal after 1", name, err, srv.Offered())
		}
		dev := startDevice(t)
		dev.HangUp = true
		c := creds(dev, "")
		set(c)
		_, err = Dial(testCtx(t), DialParams{Address: dev.Host, Creds: c, HostKeys: PinCheck{CheckFunc: func(string, string) (bool, bool) { return true, true }}, Output: io.Discard})
		if !LoginRefused(err) || dev.Offered() != 1 {
			t.Errorf("%s, terminal: %v after %d passwords, want a refusal after 1", name, err, dev.Offered())
		}
	}
	// What never got as far as the password says nothing about it.
	_, p := connDevice(t, nil)
	p.HostKeys = PinCheck{CheckFunc: func(string, string) (bool, bool) { return false, false }}
	if _, err := Connect(testCtx(t), p); err == nil || LoginRefused(err) {
		t.Errorf("a changed key counts as a refused login: %v", err)
	}
}

// Waiting for a release ends with the handshake, and that is no verdict on the login.
func TestAReleaseThatTakesTooLong(t *testing.T) {
	srv, p := connDevice(t, nil)
	p.DialTimeout = 200 * time.Millisecond
	p.Creds.Password = ""
	slow := func(ctx context.Context, _ string) (string, func(error), error) {
		<-ctx.Done()
		return "", nil, ctx.Err()
	}
	p.Creds.Ask = slow
	for name, ctx := range map[string]context.Context{"no deadline": context.Background(), "a long job": testCtx(t)} {
		began := time.Now()
		_, err := Connect(ctx, p)
		if err == nil || LoginUnusable(err) || srv.Offered() != 0 || time.Since(began) > 2*time.Second {
			t.Errorf("%s: a slow release: %v after %s, %d offered", name, err, time.Since(began), srv.Offered())
		}
		p.Creds = &Credentials{Username: "u", Port: srv.Port, Ask: slow}
	}
}

// A device that asks by keyboard-interactive gets one answer too, and none to a
// question that is not for the password.
func TestOneReleaseHoweverTheDeviceAsks(t *testing.T) {
	a := &ask{pw: "pw"}
	o := &offer{ctx: testCtx(t), ask: a.release}
	one := func(q string, echo bool) ([]string, error) {
		return o.releaseToPrompt("", "", []string{q}, []bool{echo})
	}
	if ans, err := o.releaseToPrompt("", "", nil, nil); err != nil || len(ans) != 0 {
		t.Errorf("a round without a question = %v %v", ans, err)
	}
	for q, echo := range map[string]bool{"Token: ": true, "New password: ": false} {
		if _, err := one(q, echo); !errors.Is(err, ErrUnexpectedPrompt) || len(a.keys) != 0 {
			t.Errorf("%q = %v, released %d times", q, err, len(a.keys))
		}
	}
	if ans, err := one("Password: ", false); err != nil || len(ans) != 1 || ans[0] != "pw" {
		t.Errorf("first question = %v %v", ans, err)
	}
	if _, err := one("Password: ", false); !errors.Is(err, ErrUnexpectedPrompt) || len(a.keys) != 1 {
		t.Errorf("second question = %v", err)
	}
}

// checking starts a sign-in with a released password and returns once the device has
// been given it. The device takes hold to check it.
func checking(t *testing.T, ctx context.Context, hold time.Duration, a *ask, change func(*ConnParams)) (*sshtest.Server, <-chan error) {
	t.Helper()
	srv, p := connDevice(t, nil)
	srv.Checking = hold
	p.Creds.Password, p.Creds.Ask = "", a.release
	if change != nil {
		change(&p)
	}
	over := make(chan error, 1)
	go func() {
		c, err := Connect(ctx, p)
		if err == nil {
			c.Close()
		}
		over <- err
	}()
	return srv, over
}

// Somebody who reloads the page while a slow device checks a wrong password has
// used up one of the account's tries.
func TestGivingUpWhileTheDeviceChecksCounts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := &ask{pw: "wrong"}
	srv, over := checking(t, ctx, time.Second, a, nil)
	for srv.Offered() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-over; !LoginRefused(err) || len(a.ended) != 1 || !LoginRefused(a.ended[0]) {
		t.Errorf("gave up = %v, release told %v; want it counted", err, a.ended)
	}
}

// The wait for a release does not use up the device's time to check a password.
func TestALateReleaseLeavesTheDeviceItsTime(t *testing.T) {
	a := &ask{pw: "pw"}
	_, over := checking(t, testCtx(t), 600*time.Millisecond, a, func(p *ConnParams) {
		p.DialTimeout = time.Second
		p.Creds.Ask = func(ctx context.Context, fp string) (string, func(error), error) {
			time.Sleep(700 * time.Millisecond)
			return a.release(ctx, fp)
		}
	})
	if err := <-over; err != nil {
		t.Errorf("a right password, released late = %v", err)
	}
}
