// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// session_test.go — the shared core against a real (fake) SSH server: dial,
// host-key policy, credential handling, the bounds, the caps, the hooks.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netops/backend/internal/devicessh/sshtest"
)

// ---- fakes ------------------------------------------------------------------

type memPins struct {
	mu         sync.Mutex
	pins       map[string]string
	unreadable error
}

func anyTenant(p HostKeyPolicy) func(string) HostKeyPolicy {
	return func(string) HostKeyPolicy { return p }
}

func newPins() *memPins { return &memPins{pins: map[string]string{}} }

func (p *memPins) Unreadable() error { return p.unreadable }
func (p *memPins) Check(addr, fp string) (bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if prev, ok := p.pins[addr]; ok {
		return false, prev == fp
	}
	p.pins[addr] = fp
	return true, true
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type event struct {
	kind              string
	info              Info
	reason            string
	bytesIn, bytesOut int64
}

type recHooks struct {
	mu     sync.Mutex
	events []event
}

func (h *recHooks) add(e event)            { h.mu.Lock(); h.events = append(h.events, e); h.mu.Unlock() }
func (h *recHooks) Opened(i Info)          { h.add(event{kind: "open", info: i}) }
func (h *recHooks) Denied(i Info, _ error) { h.add(event{kind: "deny", info: i}) }
func (h *recHooks) Closed(i Info, reason string, in, out int64, _ time.Duration) {
	h.add(event{kind: "close", info: i, reason: reason, bytesIn: in, bytesOut: out})
}
func (h *recHooks) all() []event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]event(nil), h.events...)
}

func startDevice(t *testing.T) *sshtest.Server {
	t.Helper()
	dev, err := sshtest.Start("good-pass")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dev.Close() })
	return dev
}

func creds(dev *sshtest.Server, pw string) *Credentials {
	return &Credentials{Username: " ops ", Password: pw, Port: dev.Port, Cols: 120, Rows: 40}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// ---- credentials --------------------------------------------------------------

func TestCredentialsValidateAndWipe(t *testing.T) {
	cases := []struct {
		c    Credentials
		want error
	}{
		{Credentials{Username: "  ", Password: "x"}, ErrNoUsername},
		{Credentials{Username: "u"}, ErrNoSecret},
		{Credentials{Username: "u", Password: strings.Repeat("p", maxPasswordLen+1)}, ErrCredentialTooLarge},
		{Credentials{Username: "u", PrivateKey: strings.Repeat("k", maxPrivateKeyLen+1)}, ErrCredentialTooLarge},
		{Credentials{Username: "u\xff", Password: "x"}, ErrCredentialEncoding},
		{Credentials{Username: " u ", Password: "x"}, nil},
	}
	for i, c := range cases {
		if err := c.c.Validate(); !errors.Is(err, c.want) {
			t.Errorf("case %d: Validate = %v, want %v", i, err, c.want)
		}
	}
	c := Credentials{Username: " ops ", Password: "pw", PrivateKey: "k", Passphrase: "pp"}
	if err := c.Validate(); err != nil || c.Username != "ops" {
		t.Fatalf("Validate trims the username: %q %v", c.Username, err)
	}
	c.Wipe()
	if c.Password != "" || c.PrivateKey != "" || c.Passphrase != "" {
		t.Fatalf("Wipe left secret material: %+v", c)
	}
	if ClampDim(0, 24) != 24 || ClampDim(5000, 24) != MaxDim || ClampDim(100, 24) != 100 {
		t.Fatal("ClampDim bounds")
	}
}

// ---- dial ----------------------------------------------------------------------

func TestDialOpensAShellAndWipesTheCredentials(t *testing.T) {
	dev := startDevice(t)
	pins := newPins()
	out := &syncBuf{}
	c := creds(dev, "good-pass")
	var seenFP string
	var seenFirst bool
	s, err := Dial(context.Background(), DialParams{
		Address: dev.Host, Creds: c, HostKeys: pins, Output: out,
		OnHostKey: func(fp string, first bool) { seenFP, seenFirst = fp, first },
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if c.Password != "" {
		t.Fatal("the password survived the handshake")
	}
	if seenFP != Fingerprint(dev.HostKey()) || !seenFirst {
		t.Fatalf("host key callback: %q first=%v", seenFP, seenFirst)
	}
	if !strings.HasPrefix(s.ServerVersion(), "SSH-2.0-") {
		t.Fatalf("server version %q", s.ServerVersion())
	}
	waitFor(t, "the banner", func() bool { return strings.Contains(out.String(), "fake-device# ") })
	cols, rows, _ := dev.Window()
	if cols != 120 || rows != 40 {
		t.Fatalf("PTY %dx%d, want 120x40", cols, rows)
	}
	if _, err := s.Write([]byte("show ver\r")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the echo", func() bool { return strings.Contains(out.String(), "show ver") })
	if err := s.Resize(132, 50); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the window change", func() bool { c, r, n := dev.Window(); return c == 132 && r == 50 && n == 1 })
	if s.BytesIn() != int64(len("show ver\r")) || s.BytesOut() == 0 {
		t.Fatalf("byte counts in=%d out=%d", s.BytesIn(), s.BytesOut())
	}
	s.Close(ReasonClientClosed)
	if r := s.Run(RunParams{Max: time.Minute}); r != ReasonClientClosed {
		t.Fatalf("reason %q", r)
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("Done not closed after Run")
	}
	if _, err := s.Write([]byte("x")); err == nil {
		t.Fatal("Write after close must fail")
	}
}

func TestDialRefusals(t *testing.T) {
	dev := startDevice(t)
	out := &syncBuf{}

	// Wrong password: a handshake failure, worded as the console always has.
	c := creds(dev, "wrong")
	_, err := Dial(context.Background(), DialParams{Address: dev.Host, Creds: c, HostKeys: newPins(), Output: out})
	var de *DialError
	if !errors.As(err, &de) || de.Stage != StageHandshake || !strings.HasPrefix(err.Error(), "ssh handshake failed: ") {
		t.Fatalf("wrong password: %v", err)
	}
	if c.Password != "" {
		t.Fatal("credentials not wiped on failure")
	}

	// A changed host key is refused (possible MITM), never accepted.
	pins := newPins()
	pins.pins[dev.Host] = "SHA256:somethingelse"
	_, err = Dial(context.Background(), DialParams{Address: dev.Host, Creds: creds(dev, "good-pass"), HostKeys: pins, Output: out})
	if err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("changed key: %v", err)
	}

	// An unreadable pin store refuses every session and says why.
	pins = newPins()
	pins.unreadable = errors.New("pins corrupt")
	_, err = Dial(context.Background(), DialParams{Address: dev.Host, Creds: creds(dev, "good-pass"), HostKeys: pins, Output: out})
	if err == nil || !strings.Contains(err.Error(), "cannot be verified") {
		t.Fatalf("unreadable pins: %v", err)
	}
	if len(pins.pins) != 0 {
		t.Fatal("nothing may be pinned while the store is unreadable")
	}

	// A malformed private key is a credentials error.
	_, err = Dial(context.Background(), DialParams{Address: dev.Host, Creds: &Credentials{Username: "u", PrivateKey: "not a key", Port: dev.Port}, HostKeys: newPins(), Output: out})
	if !errors.As(err, &de) || de.Stage != StageCredentials || !strings.HasPrefix(err.Error(), "invalid private key: ") {
		t.Fatalf("bad key: %v", err)
	}

	// Nothing listening: a connect failure.
	_ = dev.Close()
	_, err = Dial(context.Background(), DialParams{Address: dev.Host, Creds: creds(dev, "good-pass"), HostKeys: newPins(), Output: out, DialTimeout: 2 * time.Second})
	if !errors.As(err, &de) || de.Stage != StageConnect {
		t.Fatalf("unreachable: %v", err)
	}
}

// ---- bounds --------------------------------------------------------------------

func dialOK(t *testing.T, dev *sshtest.Server, out *syncBuf) *Session {
	t.Helper()
	s, err := Dial(context.Background(), DialParams{Address: dev.Host, Creds: creds(dev, "good-pass"), HostKeys: newPins(), Output: out})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRunEndsOnEveryBound(t *testing.T) {
	dev := startDevice(t)

	t.Run("shell exit", func(t *testing.T) {
		s := dialOK(t, dev, &syncBuf{})
		go func() { _, _ = s.Write([]byte("exit\r")) }()
		if r := s.Run(RunParams{Max: time.Minute, Every: 20 * time.Millisecond}); r != ReasonShellExit {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("idle", func(t *testing.T) {
		s := dialOK(t, dev, &syncBuf{})
		if r := s.Run(RunParams{Idle: 200 * time.Millisecond, Max: time.Minute, Every: 20 * time.Millisecond}); r != ReasonIdle {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("max duration", func(t *testing.T) {
		s := dialOK(t, dev, &syncBuf{})
		if r := s.Run(RunParams{Max: 200 * time.Millisecond, Every: time.Second}); r != ReasonMaxDuration {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("guard (feature switched off)", func(t *testing.T) {
		s := dialOK(t, dev, &syncBuf{})
		if r := s.Run(RunParams{Max: time.Minute, Every: 20 * time.Millisecond, Guard: func() string { return ReasonFeatureOff }}); r != ReasonFeatureOff {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("unknown reason is normalised", func(t *testing.T) {
		s := dialOK(t, dev, &syncBuf{})
		s.Close("made-up")
		if r := s.Run(RunParams{Max: time.Minute}); r != ReasonClientClosed {
			t.Fatalf("reason %q", r)
		}
	})
}

// ---- limiter, gateway, metrics ---------------------------------------------------

func TestLimiterCapsPerUserAndInTotal(t *testing.T) {
	per, total := 2, 3
	l := NewLimiter(func() int { return per }, func() int { return total })
	r1, err := l.Acquire("a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire("a"); !errors.Is(err, ErrUserLimit) {
		t.Fatalf("third for a: %v", err)
	}
	if _, err := l.Acquire("b"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire("c"); !errors.Is(err, ErrGlobalLimit) {
		t.Fatalf("over total: %v", err)
	}
	r1()
	r1() // idempotent
	if l.InUse() != 2 {
		t.Fatalf("in use %d after one release (twice), want 2", l.InUse())
	}
	if _, err := l.Acquire("c"); err != nil {
		t.Fatalf("a slot was freed: %v", err)
	}
}

func testGateway(hooks Hooks, enabled *atomic.Bool) *Gateway {
	g := NewGateway(NewLimiter(func() int { return 4 }, func() int { return 8 }), anyTenant(newPins()), hooks,
		func() Bounds { return Bounds{DialTimeout: 5 * time.Second, Idle: time.Minute, Max: time.Minute} },
		func() bool { return enabled == nil || enabled.Load() }, HTTPConfig{})
	g.GuardEvery = 20 * time.Millisecond
	return g
}

func TestGatewayOpenServeAuditsAndCounts(t *testing.T) {
	dev := startDevice(t)
	hooks := &recHooks{}
	var on atomic.Bool
	on.Store(true)
	g := testGateway(hooks, &on)
	owner := Owner{Tenant: "acme", User: "op", DeviceID: "dev-1"}
	out := &syncBuf{}
	live, err := g.Open(context.Background(), OpenParams{Owner: owner, Address: dev.Host, Transport: TransportWebSocket, Creds: creds(dev, "good-pass"), Output: out})
	if err != nil {
		t.Fatal(err)
	}
	if g.Metrics.Sessions(TransportWebSocket) != 1 || g.Limiter.InUse() != 1 {
		t.Fatal("open session not counted")
	}
	if _, err := live.Write([]byte("hi\r")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "echo", func() bool { return strings.Contains(out.String(), "hi") })
	on.Store(false) // the administrator switches device login off
	if r := live.Serve(nil); r != ReasonFeatureOff {
		t.Fatalf("reason %q", r)
	}
	if g.Metrics.Sessions(TransportWebSocket) != 0 || g.Limiter.InUse() != 0 || g.Metrics.Closed(ReasonFeatureOff) != 1 {
		t.Fatal("close not counted / slot not released")
	}
	ev := hooks.all()
	if len(ev) != 2 || ev[0].kind != "open" || ev[1].kind != "close" || ev[1].reason != ReasonFeatureOff {
		t.Fatalf("hooks %+v", ev)
	}
	if ev[1].bytesIn != 3 || ev[1].bytesOut == 0 || ev[1].info.Transport != TransportWebSocket || ev[0].info.HostFingerprint == "" {
		t.Fatalf("close event %+v", ev[1])
	}

	// A refused handshake is audited as a denial and releases its slot.
	on.Store(true)
	if _, err := g.Open(context.Background(), OpenParams{Owner: owner, Address: dev.Host, Transport: TransportHTTPStream, Creds: creds(dev, "bad"), Output: out}); err == nil {
		t.Fatal("bad password opened")
	}
	if ev := hooks.all(); ev[len(ev)-1].kind != "deny" || g.Limiter.InUse() != 0 {
		t.Fatalf("denial not audited or slot leaked: %+v", ev)
	}

	// Shutdown closes live sessions and refuses new ones.
	live, err = g.Open(context.Background(), OpenParams{Owner: owner, Address: dev.Host, Transport: TransportWebSocket, Creds: creds(dev, "good-pass"), Output: out})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string)
	go func() { done <- live.Serve(nil) }()
	g.Shutdown()
	if r := <-done; r != ReasonShutdown {
		t.Fatalf("shutdown reason %q", r)
	}
	if _, err := g.Open(context.Background(), OpenParams{Owner: owner, Address: dev.Host, Transport: TransportWebSocket, Creds: creds(dev, "good-pass"), Output: out}); err == nil {
		t.Fatal("open after shutdown")
	}
}

func TestGatewayCapsAreSharedAcrossTransports(t *testing.T) {
	dev := startDevice(t)
	g := NewGateway(NewLimiter(func() int { return 1 }, func() int { return 8 }), anyTenant(newPins()), &recHooks{},
		func() Bounds { return Bounds{DialTimeout: 5 * time.Second, Idle: time.Minute, Max: time.Minute} },
		func() bool { return true }, HTTPConfig{})
	owner := Owner{Tenant: "acme", User: "op", DeviceID: "dev-1"}
	live, err := g.Open(context.Background(), OpenParams{Owner: owner, Address: dev.Host, Transport: TransportWebSocket, Creds: creds(dev, "good-pass"), Output: &syncBuf{}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.CreateHTTP(context.Background(), CreateParams{Owner: owner, Address: dev.Host, Creds: creds(dev, "good-pass")})
	if !errors.Is(err, ErrUserLimit) {
		t.Fatalf("an HTTP session beside a WebSocket one past the per-user cap: %v", err)
	}
	live.Close(ReasonClientClosed)
	live.Serve(nil)
}

func TestMetricsExposeEveryFamily(t *testing.T) {
	m := &Metrics{}
	if len(m.closed) != len(Reasons) {
		t.Fatalf("closed counters %d != reasons %d", len(m.closed), len(Reasons))
	}
	m.opened(TransportHTTPStream)
	m.fallback(FallbackWSTimeout)
	m.fallback("evil\"label")
	m.ended(TransportHTTPStream, ReasonSlowClient)
	var b bytes.Buffer
	m.Write(&b)
	for _, want := range []string{
		`netops_device_ssh_sessions{transport="http-stream"} 0`,
		`netops_device_ssh_sessions{transport="websocket"} 0`,
		`netops_device_ssh_fallbacks_total{reason="ws_timeout"} 1`,
		`netops_device_ssh_stream_reconnects_total 0`,
		`netops_device_ssh_closed_total{reason="slow_client"} 1`,
		`netops_device_ssh_refused_total{cap="user"} 0`,
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	if strings.Contains(b.String(), "evil") {
		t.Fatal("a client-supplied label minted a series")
	}
	if NormalizeFallback("remembered") != FallbackRemembered || NormalizeFallback("x") != FallbackNone {
		t.Fatal("NormalizeFallback")
	}
}

func TestThePasswordIsGivenToPasswordPromptsOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		prompt string
		echo   bool
		ok     bool
	}{
		"a hidden prompt":      {"Password: ", false, true},
		"a shown password ask": {"Password: ", true, true},
		"a shown question":     {"Verification code: ", true, false},
		"a new password":       {"Enter new password: ", false, false},
		"the same one again":   {"Retype password: ", false, false},
	} {
		ans, err := answerPrompts("pw", maxPromptAnswers)("", "", []string{tc.prompt}, []bool{tc.echo})
		if tc.ok != (err == nil && len(ans) == 1 && ans[0] == "pw") || (!tc.ok && !errors.Is(err, ErrUnexpectedPrompt)) {
			t.Errorf("%s: %q, %v", name, ans, err)
		}
	}
	ask := answerPrompts("pw", maxPromptAnswers)
	for i := range maxPromptAnswers + 1 {
		if _, err := ask("", "", []string{"Password: "}, []bool{false}); (err == nil) != (i < maxPromptAnswers) {
			t.Errorf("answer %d: %v", i+1, err)
		}
	}
	if ans, err := ask("", "", nil, nil); err != nil || len(ans) != 0 {
		t.Errorf("a round without a question = %q, %v", ans, err)
	}
	for _, err := range []error{
		fmt.Errorf("ssh handshake: %w", ErrUnexpectedPrompt),
		errors.New("ssh: disconnect, reason 2: Too many authentication failures"),
	} {
		if got := SignInResult(err); got != SignInRefused {
			t.Errorf("%v counts as %q, want refused", err, got)
		}
	}
}
