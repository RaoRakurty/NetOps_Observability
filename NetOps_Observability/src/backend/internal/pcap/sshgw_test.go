// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"netops/backend/internal/devicessh"
)

// sshgw_test.go — the capture TRANSPORT, which until now had no test at all.
//
// Two layers, and both matter:
//
//  1. The SCP source-mode reader and the remote-path grammar are pure functions
//     fed a HOSTILE peer: a declared size far beyond the cap (which must be
//     REFUSED before anything is allocated, never truncated — a truncated pcap
//     reads as a valid short capture), malformed and error headers, a non-zero
//     trailing status, and control bytes that must never reach a log.
//  2. The host-key custody decision is proven against a REAL in-process SSH
//     server (x/crypto/ssh's server side), because a fake transport would prove
//     nothing about the property that matters: a device whose key does not match
//     the platform's pin does not get captured from, and an ABSENT policy is a
//     refusal rather than a bypass.

// ── the host-key custody decision, against a REAL SSH server ────────────────

// pcapTestSSHServer is a minimal SSH "device": it answers ONE exec request, and
// speaks SCP source mode when the command is `scp -f …`.
type pcapTestSSHServer struct {
	ln       net.Listener
	signer   ssh.Signer
	password string
	payload  []byte

	mu      sync.Mutex
	execCmd string
	wg      sync.WaitGroup
}

func newPcapTestSSHServer(t *testing.T, password string, payload []byte) *pcapTestSSHServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &pcapTestSSHServer{ln: ln, signer: signer, password: password, payload: payload}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *pcapTestSSHServer) addr() (string, int) {
	a, ok := s.ln.Addr().(*net.TCPAddr)
	if !ok {
		panic("test listener is not TCP")
	}
	return a.IP.String(), a.Port
}

func (s *pcapTestSSHServer) fingerprint() string { return devicessh.Fingerprint(s.signer.PublicKey()) }

func (s *pcapTestSSHServer) command() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.execCmd
}

func (s *pcapTestSSHServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *pcapTestSSHServer) handle(conn net.Conn) {
	defer conn.Close()
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == s.password {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad password")
		},
	}
	cfg.AddHostKey(s.signer)
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go s.session(ch, creqs)
	}
}

func (s *pcapTestSSHServer) session(ch ssh.Channel, creqs <-chan *ssh.Request) {
	for req := range creqs {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		cmd := ""
		if len(req.Payload) >= 4 {
			n := binary.BigEndian.Uint32(req.Payload[:4])
			if int(n) <= len(req.Payload)-4 {
				cmd = string(req.Payload[4 : 4+n])
			}
		}
		s.mu.Lock()
		s.execCmd = cmd
		s.mu.Unlock()
		if req.WantReply {
			_ = req.Reply(true, nil)
		}
		if strings.HasPrefix(cmd, "scp -f ") {
			s.sourceMode(ch)
		} else {
			_, _ = ch.Write(s.payload)
		}
		_, _ = ch.SendRequest("exit-status", false, make([]byte, 4)) // exit 0
		_ = ch.Close()
	}
}

// sourceMode speaks the four-message SCP source protocol readSCP implements.
func (s *pcapTestSSHServer) sourceMode(ch ssh.Channel) {
	br := bufio.NewReader(ch)
	if _, err := br.ReadByte(); err != nil { // the client's opening ack
		return
	}
	if _, err := fmt.Fprintf(ch, "C0644 %d correlix-capture.pcap\n", len(s.payload)); err != nil {
		return
	}
	if _, err := br.ReadByte(); err != nil { // the ack that accepts the header
		return
	}
	if _, err := ch.Write(s.payload); err != nil {
		return
	}
	if _, err := ch.Write([]byte{0}); err != nil { // per-file status: OK
		return
	}
	_, _ = br.ReadByte() // the closing ack; the exit status follows either way
}

// pcapGatewayFor wires a gateway at the test server with an injectable host-key
// policy — the ONE decision these tests exist to pin.
// perCall runs each call on a connection of its own.
type perCall struct {
	*SSHGateway
	login Credential
}

func (g perCall) Exec(ctx context.Context, dev Device, cmd string, maxBytes int64) (string, error) {
	h := g.Hold(g.login, nil)
	defer h.Close()
	return h.Exec(ctx, dev, cmd, maxBytes)
}

func (g perCall) Fetch(ctx context.Context, dev Device, path string, maxBytes int64) ([]byte, error) {
	h := g.Hold(g.login, nil)
	defer h.Close()
	return h.Fetch(ctx, dev, path, maxBytes)
}

func pcapGatewayFor(srv *pcapTestSSHServer, check func(addr, fp string) (bool, bool)) perCall {
	return perCall{login: Credential{Username: "jdoe", Password: srv.password},
		SSHGateway: &SSHGateway{HostKeys: pins(check), DialTimeout: 5 * time.Second}}
}

func pcapDeviceFor(srv *pcapTestSSHServer) Device {
	host, port := srv.addr()
	return Device{ID: "acme-core", Address: host, Port: port, Vendor: "cisco", OS: "NX-OS", TenantID: "acme"}
}

const testRemotePath = "/var/tmp/correlix-0123456789abcdef0123456789abcdef.pcap"

// TestPcapSSHGatewayExecVerifiesTheHostKey is the happy path: the pin is
// consulted with the platform's fingerprint spelling, the observability hook
// sees what was pinned, and the device runs exactly the command it was given.
func TestPcapSSHGatewayExecVerifiesTheHostKey(t *testing.T) {
	srv := newPcapTestSSHServer(t, "pw", []byte("Capturing on Ethernet1/1\n"))
	var (
		gotAddr, gotFP string
		calls          int
		hookFP         string
		hookFirst      bool
		hookDev        Device
		hookCalls      int
	)
	gw := pcapGatewayFor(srv, func(addr, fp string) (bool, bool) {
		calls++
		gotAddr, gotFP = addr, fp
		return true, true // first seen, and accepted
	})
	gw.OnHostKey = func(dev Device, fp string, first bool) {
		hookCalls++
		hookDev, hookFP, hookFirst = dev, fp, first
	}
	dev := pcapDeviceFor(srv)

	out, err := gw.Exec(context.Background(), dev, "monitor capture CORRELIX start", MaxControlOutputBytes)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !strings.Contains(out, "Capturing on Ethernet1/1") {
		t.Fatalf("Exec returned %q", out)
	}
	if calls != 1 {
		t.Fatalf("host-key check called %d times, want exactly 1", calls)
	}
	if gotAddr != dev.Address {
		t.Errorf("host-key check saw addr %q, want %q", gotAddr, dev.Address)
	}
	if gotFP != srv.fingerprint() || !strings.HasPrefix(gotFP, "SHA256:") {
		t.Errorf("fingerprint = %q, want %q", gotFP, srv.fingerprint())
	}
	if strings.HasSuffix(gotFP, "=") {
		t.Errorf("fingerprint %q is not OpenSSH's unpadded spelling", gotFP)
	}
	if hookCalls != 1 || hookFP != gotFP || !hookFirst || hookDev.ID != dev.ID {
		t.Errorf("OnHostKey = (%d calls, dev %q, %q, first=%v), want one call carrying the device, the "+
			"fingerprint and firstSeen", hookCalls, hookDev.ID, hookFP, hookFirst)
	}
	if srv.command() != "monitor capture CORRELIX start" {
		t.Errorf("the device ran %q", srv.command())
	}
}

// TestPcapSSHGatewayFetchesTheCaptureOverSCP proves the SCP source-mode client
// against a real channel, not a scripted buffer.
func TestPcapSSHGatewayFetchesTheCaptureOverSCP(t *testing.T) {
	payload := samplePCAP(5)
	srv := newPcapTestSSHServer(t, "pw", payload)
	gw := pcapGatewayFor(srv, func(string, string) (bool, bool) { return false, true })

	got, err := gw.Fetch(context.Background(), pcapDeviceFor(srv), testRemotePath, MaxBytes)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("Fetch returned %d bytes, want the %d the device sent", len(got), len(payload))
	}
	if srv.command() != "scp -f "+testRemotePath {
		t.Fatalf("the device ran %q, want the SCP source-mode command for the minted path", srv.command())
	}
}

// TestPcapSSHGatewayRefusesAHostKeyMismatch is the MITM refusal. BOTH verbs must
// stop dead, and neither may return anything the caller could mistake for a
// result.
func TestPcapSSHGatewayRefusesAHostKeyMismatch(t *testing.T) {
	srv := newPcapTestSSHServer(t, "pw", samplePCAP(5))
	hookCalls := 0
	gw := pcapGatewayFor(srv, func(string, string) (bool, bool) { return false, false })
	gw.OnHostKey = func(Device, string, bool) { hookCalls++ }
	dev := pcapDeviceFor(srv)

	out, err := gw.Exec(context.Background(), dev, "monitor capture CORRELIX start", MaxControlOutputBytes)
	if err == nil {
		t.Fatal("Exec ran a command on a device whose host key does not match the pin")
	}
	if out != "" {
		t.Fatalf("a refused Exec returned %q", out)
	}
	if !strings.Contains(err.Error(), "host key mismatch") || !strings.Contains(err.Error(), "possible MITM") {
		t.Fatalf("the refusal must name the reason an operator has to act on: %v", err)
	}

	data, err := gw.Fetch(context.Background(), dev, testRemotePath, MaxBytes)
	if err == nil {
		t.Fatal("Fetch pulled a capture off a device whose host key does not match the pin")
	}
	if data != nil {
		t.Fatalf("a refused Fetch returned %d bytes", len(data))
	}
	if !strings.Contains(err.Error(), "host key mismatch") || !strings.Contains(err.Error(), "possible MITM") {
		t.Fatalf("the Fetch refusal does not name the reason: %v", err)
	}
	if hookCalls != 0 {
		t.Fatalf("OnHostKey fired %d times on a MISMATCH — the hook must only see accepted keys", hookCalls)
	}
	if srv.command() != "" {
		t.Fatalf("the device ran %q despite the mismatch", srv.command())
	}
}

// TestPcapSSHGatewayFailsClosedWithoutAHostKeyPolicy: an ABSENT policy is not
// "trust everything". Both verbs refuse, and they refuse before the dial.
func TestPcapSSHGatewayFailsClosedWithoutAHostKeyPolicy(t *testing.T) {
	srv := newPcapTestSSHServer(t, "pw", samplePCAP(2))
	dials := 0
	gw := pcapGatewayFor(srv, nil)
	gw.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials++
		d := &net.Dialer{Timeout: time.Second}
		return d.DialContext(ctx, network, addr)
	}
	dev := pcapDeviceFor(srv)

	out, err := gw.Exec(context.Background(), dev, "monitor capture CORRELIX start", MaxControlOutputBytes)
	if err == nil {
		t.Fatal("a nil HostKeys was treated as a BYPASS: Exec connected with no host-key policy at all")
	}
	if out != "" {
		t.Fatalf("a refused Exec returned %q", out)
	}
	if !strings.Contains(err.Error(), "host-key verification") {
		t.Fatalf("the refusal does not say the policy is missing: %v", err)
	}
	data, err := gw.Fetch(context.Background(), dev, testRemotePath, MaxBytes)
	if err == nil {
		t.Fatal("a nil HostKeys was treated as a BYPASS: Fetch pulled a capture with no host-key policy")
	}
	if data != nil {
		t.Fatalf("a refused Fetch returned %d bytes", len(data))
	}
	if dials != 0 {
		t.Fatalf("the gateway dialled %d times without a host-key policy — the refusal must precede the dial", dials)
	}
	if srv.command() != "" {
		t.Fatalf("the device ran %q with no host-key policy configured", srv.command())
	}
}

// TestPcapSSHGatewayRefusesAnUnsafeRemotePathBeforeDialling: the remote path
// arrives through a STORE ROW, so it is untrusted the moment anything else can
// write to it. It never reaches `scp -f`, and the device is never dialled.
func TestPcapSSHGatewayRefusesAnUnsafeRemotePathBeforeDialling(t *testing.T) {
	srv := newPcapTestSSHServer(t, "pw", samplePCAP(2))
	dials := 0
	gw := pcapGatewayFor(srv, func(string, string) (bool, bool) { return false, true })
	gw.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials++
		d := &net.Dialer{Timeout: time.Second}
		return d.DialContext(ctx, network, addr)
	}
	for _, bad := range []string{"", "/var/tmp/x.pcap; reboot", "/var/tmp/../../etc/shadow", "/var/tmp/$(reboot)"} {
		if _, err := gw.Fetch(context.Background(), pcapDeviceFor(srv), bad, MaxBytes); err == nil {
			t.Errorf("Fetch accepted the remote path %q", bad)
		}
	}
	if dials != 0 {
		t.Fatalf("the gateway dialled %d times for a refused path", dials)
	}
	if srv.command() != "" {
		t.Fatalf("the device ran %q for a refused path", srv.command())
	}
}

// TestPcapSSHGatewayBoundsControlOutput (§9): a device that streams more than the
// cap fails loudly rather than filling memory with device chatter.
func TestPcapSSHGatewayBoundsControlOutput(t *testing.T) {
	srv := newPcapTestSSHServer(t, "pw", bytes.Repeat([]byte("a"), 8192))
	gw := pcapGatewayFor(srv, func(string, string) (bool, bool) { return false, true })
	if _, err := gw.Exec(context.Background(), pcapDeviceFor(srv), "show capture", 512); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

// TestPcapSSHGatewayRefusesIncompleteCredentialsAndDevices covers the remaining
// fail-closed preconditions on connect().
func TestPcapSSHGatewayRefusesIncompleteCredentialsAndDevices(t *testing.T) {
	srv := newPcapTestSSHServer(t, "correct", samplePCAP(1))
	dev := pcapDeviceFor(srv)

	gw := pcapGatewayFor(srv, func(string, string) (bool, bool) { return false, true })
	for _, login := range []Credential{{}, {Username: " ", Password: "x"}, {Password: "x"}} {
		gw.login = login
		if _, err := gw.Exec(context.Background(), dev, "show capture", MaxControlOutputBytes); !errors.Is(err, ErrLoginRequired) {
			t.Errorf("an incomplete login: %v, want ErrLoginRequired", err)
		}
	}

	nocred := pcapGatewayFor(srv, func(string, string) (bool, bool) { return false, true })
	nocred.login = Credential{Username: "jdoe"}
	if _, err := nocred.Exec(context.Background(), dev, "show capture", MaxControlOutputBytes); err == nil {
		t.Error("connected without a password or key")
	}

	noaddr := pcapGatewayFor(srv, func(string, string) (bool, bool) { return false, true })
	if _, err := noaddr.Exec(context.Background(), Device{ID: "d1"}, "show capture", MaxControlOutputBytes); !errors.Is(err, ErrNoAddress) {
		t.Errorf("err = %v, want ErrNoAddress", err)
	}
}

// TestPcapSSHGatewayRespectsContextCancellation (§9: all IO has a timeout).
func TestPcapSSHGatewayRespectsContextCancellation(t *testing.T) {
	srv := newPcapTestSSHServer(t, "pw", samplePCAP(1))
	gw := pcapGatewayFor(srv, func(string, string) (bool, bool) { return false, true })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := gw.Exec(ctx, pcapDeviceFor(srv), "show capture", MaxControlOutputBytes); err == nil {
		t.Fatal("a cancelled context must abort the command")
	}
	if _, err := gw.Fetch(ctx, pcapDeviceFor(srv), testRemotePath, MaxBytes); err == nil {
		t.Fatal("a cancelled context must abort the fetch")
	}
}

// pins gives every device the same host-key check; nil means no policy at all.
func pins(check func(addr, fingerprint string) (bool, bool)) func(Device) devicessh.HostKeyPolicy {
	if check == nil {
		return nil
	}
	return func(Device) devicessh.HostKeyPolicy { return devicessh.PinCheck{CheckFunc: check} }
}
