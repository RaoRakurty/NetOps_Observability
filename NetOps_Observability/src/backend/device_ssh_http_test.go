// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_ssh_http_test.go — the device SSH console's HTTPS-streaming transport
// (the WebSocket fallback) and the refactored WebSocket bridge, end to end
// through the REAL router + auth middleware against a fake SSH device
// (internal/devicessh/sshtest). The §3a isolation cases live in
// device_ssh_http_isolation_test.go.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6455 handshake key derivation in a test client, not security
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/applog"
	"netops/backend/internal/devicessh"
	"netops/backend/internal/devicessh/sshtest"
	"netops/backend/models"
)

const sshTestPassword = "dev1ce-Pa55word-n3ver-logged"

// sshDevFix is wsFix plus a fake SSH device registered as acme's dev-ssh.
type sshDevFix struct {
	*wsFix
	dev *sshtest.Server
}

func newSSHDevFix(t *testing.T) *sshDevFix {
	t.Helper()
	f := newWSFix(t)
	dev, err := sshtest.Start(sshTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dev.Close() })
	// Registered after the temp dir and the fake device, so it runs BEFORE
	// them: end every session and wait until each close is audited — the audit
	// store writes into the test's temp dir, and a write racing its removal
	// fails the test (seen under -race in CI).
	t.Cleanup(func() {
		f.s.sshGW.Shutdown()
		deadline := time.Now().Add(15 * time.Second)
		for f.s.sshGW.Limiter.InUse() > 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
	})
	f.s.discovery.Upsert(models.Device{ID: "dev-ssh", Name: "dev-ssh", Address: dev.Host, TenantID: "acme", Source: "manual"})
	return &sshDevFix{wsFix: f, dev: dev}
}

// sshReq sends one request with optional session header and raw body.
func sshReq(t *testing.T, f *wsFix, method, path, token, sid string, body []byte) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, f.srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if sid != "" {
		req.Header.Set(devicessh.HeaderSession, sid)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func sshJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// openSSHHTTP mints a ticket and opens an HTTP session; returns the session id.
func openSSHHTTP(t *testing.T, f *sshDevFix, token, password string) (int, string, []byte) {
	t.Helper()
	st, tk := ticket(t, f.wsFix, token, "dev-ssh")
	if st != http.StatusOK {
		t.Fatalf("ticket: %d", st)
	}
	st, b := sshReq(t, f.wsFix, "POST", "/api/devices/dev-ssh/ssh/sessions", token, "", sshJSON(t, map[string]any{
		"ticket": tk, "username": "noc", "password": password, "port": f.dev.Port, "cols": 100, "rows": 30, "fallback": "ws_timeout",
	}))
	var c struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(b, &c)
	return st, c.SessionID, b
}

type sshSSE struct {
	ch chan sseEv
	mu sync.Mutex
	o  strings.Builder
}

type sseEv struct {
	event string
	data  map[string]any
}

func (s *sshSSE) out() string { s.mu.Lock(); defer s.mu.Unlock(); return s.o.String() }

func openSSHStream(t *testing.T, f *wsFix, device, token, sid string, since uint64) *sshSSE {
	t.Helper()
	req, err := http.NewRequest("GET", f.srv.URL+"/api/devices/"+device+"/ssh/sessions/stream?since="+strconv.FormatUint(since, 10), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(devicessh.HeaderSession, sid)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("stream: %d %s", resp.StatusCode, b)
	}
	t.Cleanup(func() { resp.Body.Close() })
	s := &sshSSE{ch: make(chan sseEv, 1024)}
	go func() {
		defer close(s.ch)
		r := bufio.NewReader(resp.Body)
		var ev sseEv
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(line, "event: "):
				ev.event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				_ = json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev.data)
			case line == "":
				if ev.event == "output" {
					b, _ := base64.StdEncoding.DecodeString(ev.data["data"].(string))
					s.mu.Lock()
					s.o.Write(b)
					s.mu.Unlock()
				}
				s.ch <- ev
				ev = sseEv{}
			}
		}
	}()
	return s
}

func (s *sshSSE) waitEvent(t *testing.T, name string) sseEv {
	t.Helper()
	timeout := time.After(15 * time.Second)
	for {
		select {
		case ev, ok := <-s.ch:
			if !ok {
				t.Fatalf("stream ended before %q", name)
			}
			if ev.event == name {
				return ev
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %q", name)
		}
	}
}

func sshAuditEvents(t *testing.T, s *server) []AuditEvent {
	t.Helper()
	evs, err := s.audit.List("", true, auditQuery{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func sshEventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func sendInput(t *testing.T, f *wsFix, token, sid string, seq int, s string) int {
	t.Helper()
	st, _ := sshReq(t, f, "POST", "/api/devices/dev-ssh/ssh/sessions/input", token, sid, sshJSON(t, map[string]any{
		"seq": seq, "data": base64.StdEncoding.EncodeToString([]byte(s)),
	}))
	return st
}

// HTTP-1: open → stream → input → resize → close, with the audit trail and the
// metrics identical in shape to the WebSocket path.
func TestDeviceSSHHTTPTransportEndToEnd(t *testing.T) {
	f := newSSHDevFix(t)
	st, sid, body := openSSHHTTP(t, f, f.opToken, sshTestPassword)
	if st != http.StatusCreated || len(sid) != 22 {
		t.Fatalf("open: %d %s", st, body)
	}
	var created devicessh.Created
	_ = json.Unmarshal(body, &created)
	if created.HostFingerprint == "" || !strings.HasPrefix(created.ServerVersion, "SSH-2.0-") {
		t.Fatalf("created %+v", created)
	}
	stream := openSSHStream(t, f.wsFix, "dev-ssh", f.opToken, sid, 0)
	stream.waitEvent(t, "connected")
	sshEventually(t, "the banner", func() bool { return strings.Contains(stream.out(), "fake-device# ") })

	for i, chunk := range []string{"show ", "clock\r"} {
		if st := sendInput(t, f.wsFix, f.opToken, sid, i+1, chunk); st != http.StatusOK {
			t.Fatalf("input %d: %d", i+1, st)
		}
	}
	// A retried batch (lost response) is idempotent; a gap is refused.
	if st := sendInput(t, f.wsFix, f.opToken, sid, 2, "clock\r"); st != http.StatusOK {
		t.Fatalf("retry: %d", st)
	}
	if st := sendInput(t, f.wsFix, f.opToken, sid, 9, "x"); st != http.StatusConflict {
		t.Fatalf("gap: %d, want 409", st)
	}
	sshEventually(t, "the echo", func() bool { return strings.Contains(stream.out(), "show clock\r") })
	if got := f.dev.Input(); got != "show clock\r" {
		t.Fatalf("device received %q", got)
	}

	if st, b := sshReq(t, f.wsFix, "POST", "/api/devices/dev-ssh/ssh/sessions/resize", f.opToken, sid, sshJSON(t, map[string]int{"cols": 140, "rows": 42})); st != http.StatusNoContent {
		t.Fatalf("resize: %d %s", st, b)
	}
	sshEventually(t, "the window change", func() bool { c, r, _ := f.dev.Window(); return c == 140 && r == 42 })

	if st, b := sshReq(t, f.wsFix, "DELETE", "/api/devices/dev-ssh/ssh/sessions", f.opToken, sid, nil); st != http.StatusNoContent {
		t.Fatalf("close: %d %s", st, b)
	}
	ev := stream.waitEvent(t, "closed")
	if ev.data["reason"] != devicessh.ReasonClientClosed {
		t.Fatalf("closed %+v", ev.data)
	}
	if st := sendInput(t, f.wsFix, f.opToken, sid, 3, "x"); st != http.StatusGone {
		t.Fatalf("input after close: %d, want 410", st)
	}

	var m bytes.Buffer
	f.s.sshGW.Metrics.Write(&m)
	for _, want := range []string{
		`netops_device_ssh_fallbacks_total{reason="ws_timeout"} 1`,
		`netops_device_ssh_closed_total{reason="client_closed"} 1`,
		`netops_device_ssh_sessions{transport="http-stream"} 0`,
	} {
		if !strings.Contains(m.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	// Audit: SSH_OPEN and SSH_CLOSE carry the transport and byte counts.
	var open, closeEv *AuditEvent
	for _, e := range sshAuditEvents(t, f.s) {
		e := e
		switch e.Method {
		case "SSH_OPEN":
			open = &e
		case "SSH_CLOSE":
			closeEv = &e
		}
	}
	if open == nil || closeEv == nil {
		t.Fatal("SSH_OPEN / SSH_CLOSE not audited")
	}
	if closeEv.Detail["transport"] != devicessh.TransportHTTPStream || closeEv.Detail["reason"] != devicessh.ReasonClientClosed {
		t.Fatalf("close audit detail %+v", closeEv.Detail)
	}
}

// HTTP-2: the ticket is the same one-time ticket the WebSocket consumes:
// single use, device-scoped, and required.
func TestDeviceSSHHTTPTicketIsSingleUseAndScoped(t *testing.T) {
	f := newSSHDevFix(t)
	_, tk := ticket(t, f.wsFix, f.opToken, "dev-ssh")
	open := func(device, tkt string) int {
		st, _ := sshReq(t, f.wsFix, "POST", "/api/devices/"+device+"/ssh/sessions", f.opToken, "", sshJSON(t, map[string]any{
			"ticket": tkt, "username": "noc", "password": sshTestPassword, "port": f.dev.Port,
		}))
		return st
	}
	if st := open("dev-ssh", tk); st != http.StatusCreated {
		t.Fatalf("first use: %d", st)
	}
	if st := open("dev-ssh", tk); st != http.StatusUnauthorized {
		t.Fatalf("replay: %d, want 401", st)
	}
	if st := open("dev-ssh", ""); st != http.StatusUnauthorized {
		t.Fatalf("no ticket: %d, want 401", st)
	}
	// A ticket for dev-1 presented at dev-ssh: scope refusal (and burned).
	_, other := ticket(t, f.wsFix, f.opToken, "dev-1")
	if st := open("dev-ssh", other); st != http.StatusForbidden {
		t.Fatalf("wrong-device ticket: %d, want 403", st)
	}
	if st := open("dev-1", other); st != http.StatusUnauthorized {
		t.Fatalf("burned by the scope refusal: %d, want 401", st)
	}
	// Unauthenticated: 401 before anything else.
	if st, _ := sshReq(t, f.wsFix, "POST", "/api/devices/dev-ssh/ssh/sessions", "", "", []byte(`{}`)); st != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", st)
	}
	// Wrong method.
	if st, _ := sshReq(t, f.wsFix, "GET", "/api/devices/dev-ssh/ssh/sessions", f.opToken, "", nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("GET on sessions: %d, want 405", st)
	}
}

// HTTP-3: a bad device password is the device's refusal, reported as such
// (502 + the handshake text) and audited SSH_DENY; nothing stays open.
func TestDeviceSSHHTTPBadPasswordIsRefusedAndAudited(t *testing.T) {
	f := newSSHDevFix(t)
	st, _, body := openSSHHTTP(t, f, f.opToken, "wrong-password")
	if st != http.StatusBadGateway || !strings.Contains(string(body), "ssh handshake failed") {
		t.Fatalf("bad password: %d %s", st, body)
	}
	denied := false
	for _, e := range sshAuditEvents(t, f.s) {
		if e.Method == "SSH_DENY" && e.Detail["transport"] == devicessh.TransportHTTPStream {
			denied = true
		}
	}
	if !denied {
		t.Fatal("SSH_DENY not audited")
	}
	if f.s.sshGW.Limiter.InUse() != 0 || f.s.sshGW.HTTPSessions() != 0 {
		t.Fatal("a refused open left state behind")
	}
}

// HTTP-4: request bodies are capped.
func TestDeviceSSHHTTPBodyCaps(t *testing.T) {
	f := newSSHDevFix(t)
	_, tk := ticket(t, f.wsFix, f.opToken, "dev-ssh")
	huge := sshJSON(t, map[string]any{"ticket": tk, "username": "noc", "password": strings.Repeat("p", 70<<10)})
	if st, _ := sshReq(t, f.wsFix, "POST", "/api/devices/dev-ssh/ssh/sessions", f.opToken, "", huge); st != http.StatusBadRequest {
		t.Fatalf("oversize open: %d, want 400", st)
	}
	st, sid, body := openSSHHTTP(t, f, f.opToken, sshTestPassword)
	if st != http.StatusCreated {
		t.Fatalf("open: %d %s", st, body)
	}
	// Decoded input over 32 KiB inside a body under the 64 KiB envelope: 413.
	if st := sendInput(t, f.wsFix, f.opToken, sid, 1, strings.Repeat("x", 32<<10+1)); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize input: %d, want 413", st)
	}
	// A body over the envelope: 413.
	big := sshJSON(t, map[string]any{"seq": 1, "data": strings.Repeat("A", 80<<10)})
	if st, _ := sshReq(t, f.wsFix, "POST", "/api/devices/dev-ssh/ssh/sessions/input", f.opToken, sid, big); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body: %d, want 413", st)
	}
	if st, _ := sshReq(t, f.wsFix, "POST", "/api/devices/dev-ssh/ssh/sessions/input", f.opToken, sid, []byte(`{"seq":1,"data":"%%%"}`)); st != http.StatusBadRequest {
		t.Fatalf("non-base64 input: %d, want 400", st)
	}
	if st, _ := sshReq(t, f.wsFix, "GET", "/api/devices/dev-ssh/ssh/sessions/stream?since=-1", f.opToken, sid, nil); st != http.StatusBadRequest {
		t.Fatalf("bad since: %d, want 400", st)
	}
	_, _ = sshReq(t, f.wsFix, "DELETE", "/api/devices/dev-ssh/ssh/sessions", f.opToken, sid, nil)
}

// HTTP-5: switching FEATURE_DEVICE_SSH off closes a live session (the stream
// says why) and every session route goes dark (404).
func TestDeviceSSHHTTPFeatureSwitchOffClosesTheSession(t *testing.T) {
	f := newSSHDevFix(t)
	f.s.sshGW.GuardEvery = 50 * time.Millisecond
	st, sid, body := openSSHHTTP(t, f, f.opToken, sshTestPassword)
	if st != http.StatusCreated {
		t.Fatalf("open: %d %s", st, body)
	}
	stream := openSSHStream(t, f.wsFix, "dev-ssh", f.opToken, sid, 0)
	stream.waitEvent(t, "connected")
	t.Setenv("FEATURE_DEVICE_SSH", "false")
	ev := stream.waitEvent(t, "closed")
	if ev.data["reason"] != devicessh.ReasonFeatureOff {
		t.Fatalf("closed %+v", ev.data)
	}
	if st := sendInput(t, f.wsFix, f.opToken, sid, 1, "x"); st != http.StatusNotFound {
		t.Fatalf("input with the feature off: %d, want 404", st)
	}
}

// HTTP-6: neither the device password, the one-time ticket nor the session id
// reaches any log line — on success or on a refused handshake.
func TestDeviceSSHHTTPSecretsNeverLogged(t *testing.T) {
	f := newSSHDevFix(t)
	var mu sync.Mutex
	var lines []string
	restore := applog.SetObserver(func(level, component, msg string, fields map[string]any) {
		b, _ := json.Marshal(fields)
		mu.Lock()
		lines = append(lines, level+" "+component+" "+msg+" "+string(b))
		mu.Unlock()
	})
	defer restore()

	_, tk := ticket(t, f.wsFix, f.opToken, "dev-ssh")
	st, b := sshReq(t, f.wsFix, "POST", "/api/devices/dev-ssh/ssh/sessions", f.opToken, "", sshJSON(t, map[string]any{
		"ticket": tk, "username": "noc", "password": sshTestPassword, "port": f.dev.Port,
	}))
	if st != http.StatusCreated {
		t.Fatalf("open: %d %s", st, b)
	}
	var c devicessh.Created
	_ = json.Unmarshal(b, &c)
	stream := openSSHStream(t, f.wsFix, "dev-ssh", f.opToken, c.SessionID, 0)
	stream.waitEvent(t, "connected")
	_ = sendInput(t, f.wsFix, f.opToken, c.SessionID, 1, "secret-keystrokes\r")
	sshEventually(t, "echo", func() bool { return strings.Contains(stream.out(), "secret-keystrokes") })
	_, _ = sshReq(t, f.wsFix, "DELETE", "/api/devices/dev-ssh/ssh/sessions", f.opToken, c.SessionID, nil)
	stream.waitEvent(t, "closed")
	_, _, _ = openSSHHTTP(t, f, f.opToken, "wrong-"+sshTestPassword) // a refused handshake logs too
	sshEventually(t, "the close log line", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, l := range lines {
			if strings.Contains(l, "session closed") {
				return true
			}
		}
		return false
	})

	mu.Lock()
	defer mu.Unlock()
	sawFP := false
	for _, l := range lines {
		for _, secret := range []string{sshTestPassword, tk, c.SessionID, "secret-keystrokes"} {
			if strings.Contains(l, secret) {
				t.Errorf("a secret reached the log: %s", l)
			}
		}
		if strings.Contains(l, devicessh.SessionFingerprint(c.SessionID)) {
			sawFP = true
		}
	}
	if !sawFP {
		t.Error("the session fingerprint never appeared — log lines cannot be correlated")
	}
}

// HTTP-7: opening a session is step-up gated exactly like minting a ticket.
func TestDeviceSSHHTTPOpenIsStepUpGated(t *testing.T) {
	h := newElevHarness(t)
	t.Setenv("FEATURE_DEVICE_SSH", "true")
	h.s.discovery.Upsert(models.Device{ID: "dev-x", Name: "dev-x", Address: "127.0.0.1", TenantID: TenantGlobal, Source: "manual"})
	admin := login(t, h.srv, "admin", "Passw0rd!2345").Token
	for _, path := range []string{"/api/devices/dev-x/ssh-ticket", "/api/devices/dev-x/ssh/sessions"} {
		st, body := do(t, h.srv, "POST", path, admin, map[string]any{"ticket": "x", "username": "u", "password": "p"})
		if st != http.StatusForbidden || !strings.Contains(string(body), "ELEVATION_REQUIRED") {
			t.Errorf("%s with a standing session: %d %s, want 403 ELEVATION_REQUIRED", path, st, body)
		}
	}
}

// ---- the refactored WebSocket bridge, end to end ---------------------------------

// sshWSClient is a minimal RFC 6455 client: enough to drive the real bridge.
type sshWSClient struct {
	c net.Conn
	r *bufio.Reader
}

func dialWS(t *testing.T, f *wsFix, device, tk string) *sshWSClient {
	t.Helper()
	u, _ := url.Parse(f.srv.URL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	keyRaw := make([]byte, 16)
	_, _ = rand.Read(keyRaw)
	key := base64.StdEncoding.EncodeToString(keyRaw)
	req := "GET /api/devices/" + device + "/ssh?ticket=" + url.QueryEscape(tk) + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\nOrigin: " + f.srv.URL + "\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("upgrade: %d %s", resp.StatusCode, b)
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) // #nosec G401 -- RFC 6455 accept-key check
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		t.Fatal("bad accept key")
	}
	return &sshWSClient{c: c, r: r}
}

func (w *sshWSClient) send(t *testing.T, op byte, p []byte) {
	t.Helper()
	hdr := []byte{0x80 | op}
	switch n := len(p); {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 65536:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		t.Fatal("frame too large for the test client")
	}
	mask := []byte{1, 2, 3, 4}
	hdr = append(hdr, mask...)
	body := make([]byte, len(p))
	for i := range p {
		body[i] = p[i] ^ mask[i%4]
	}
	if _, err := w.c.Write(append(hdr, body...)); err != nil {
		t.Fatal(err)
	}
}

// read returns the next (unfragmented, unmasked server) frame.
func (w *sshWSClient) read(t *testing.T) (byte, []byte) {
	t.Helper()
	_ = w.c.SetReadDeadline(time.Now().Add(15 * time.Second))
	h := make([]byte, 2)
	if _, err := io.ReadFull(w.r, h); err != nil {
		t.Fatalf("read frame: %v", err)
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		b := make([]byte, 2)
		_, _ = io.ReadFull(w.r, b)
		n = uint64(binary.BigEndian.Uint16(b))
	case 127:
		b := make([]byte, 8)
		_, _ = io.ReadFull(w.r, b)
		n = binary.BigEndian.Uint64(b)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(w.r, p); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return h[0] & 0x0f, p
}

func TestDeviceSSHWebSocketBridgeEndToEnd(t *testing.T) {
	f := newSSHDevFix(t)
	_, tk := ticket(t, f.wsFix, f.opToken, "dev-ssh")
	ws := dialWS(t, f.wsFix, "dev-ssh", tk)
	ws.send(t, 0x1, sshJSON(t, map[string]any{"username": "noc", "password": sshTestPassword, "port": f.dev.Port, "cols": 90, "rows": 33}))

	var text []map[string]any
	var out strings.Builder
	readUntil := func(cond func() bool) {
		for !cond() {
			op, p := ws.read(t)
			switch op {
			case 0x1:
				var m map[string]any
				_ = json.Unmarshal(p, &m)
				text = append(text, m)
			case 0x2:
				out.Write(p)
			}
		}
	}
	types := func() string {
		ts := []string{}
		for _, m := range text {
			ts = append(ts, m["type"].(string))
		}
		return strings.Join(ts, ",")
	}
	// The banner and the "connected" frame race (the device writes as soon as
	// the shell starts — as it always has); both must arrive, hostkey first.
	readUntil(func() bool { return strings.Contains(out.String(), "fake-device# ") && len(text) >= 2 })
	if types() != "hostkey,connected" {
		t.Fatalf("control frames %v", types())
	}
	ws.send(t, 0x2, []byte("show ver\r"))
	readUntil(func() bool { return strings.Contains(out.String(), "show ver\r") })
	ws.send(t, 0x1, sshJSON(t, map[string]any{"type": "resize", "cols": 111, "rows": 44}))
	sshEventually(t, "resize", func() bool { c, r, _ := f.dev.Window(); return c == 111 && r == 44 })
	if c, r, _ := f.dev.Window(); c != 111 || r != 44 {
		t.Fatalf("window %dx%d", c, r)
	}
	if f.s.sshGW.Metrics.Sessions(devicessh.TransportWebSocket) != 1 {
		t.Fatal("websocket session not counted")
	}
	// The device ends the shell: the session closes and is audited with the
	// websocket transport.
	ws.send(t, 0x2, []byte("exit\r"))
	sshEventually(t, "close audit", func() bool {
		for _, e := range sshAuditEvents(t, f.s) {
			if e.Method == "SSH_CLOSE" && e.Detail["transport"] == devicessh.TransportWebSocket && e.Detail["reason"] == devicessh.ReasonShellExit {
				return true
			}
		}
		return false
	})
	// The slot is released by the bridge's deferred teardown, which can run a
	// moment AFTER the close is audited — wait for it rather than racing it
	// (CI flake 2026-12-09: "slot not released" right after the close audit).
	sshEventually(t, "slot released", func() bool { return f.s.sshGW.Limiter.InUse() == 0 })
}

func TestDeviceSSHWebSocketBadConnectFrame(t *testing.T) {
	f := newSSHDevFix(t)
	_, tk := ticket(t, f.wsFix, f.opToken, "dev-ssh")
	ws := dialWS(t, f.wsFix, "dev-ssh", tk)
	ws.send(t, 0x1, []byte(`{"username":"noc"}`))
	op, p := ws.read(t)
	if op != 0x1 || !strings.Contains(string(p), "a password or private key is required") {
		t.Fatalf("frame %d %s", op, p)
	}
}
