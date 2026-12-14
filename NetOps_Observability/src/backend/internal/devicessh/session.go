// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// session.go — one SSH shell on a device: dial, host-key check, PTY, shell,
// then input/resize in and output out until a bound or either side ends it.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostKeyPolicy is the trust-on-first-use pin store (device_ssh.go's
// sshHostStore in production). Unreadable reports a pin store that exists but
// could not be read — the session is then refused rather than re-trusting
// whatever key answers. Check returns ok=false for a changed key.
type HostKeyPolicy interface {
	Unreadable() error
	Check(addr, fingerprint string) (firstSeen, ok bool)
}

// DialFunc opens the TCP connection to the device (injectable for tests).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Dial stages, in order. A DialError names the stage that failed so the
// operator is told what actually went wrong, and so the caller can tell a
// refused handshake (audited as a denial) from an unreachable device.
const (
	StageCredentials = "credentials"
	StageConnect     = "connect"
	StageHandshake   = "handshake"
	StageSession     = "session"
	StagePTY         = "pty"
	StageShell       = "shell"
)

// DialError is a failed session start. Error() is the operator-facing text,
// worded exactly as the console has always shown it.
type DialError struct {
	Stage string
	Err   error
}

func (e *DialError) Error() string {
	switch e.Stage {
	case StageCredentials:
		return "invalid private key: " + e.Err.Error()
	case StageConnect:
		return "connect failed: " + e.Err.Error()
	case StageHandshake:
		return "ssh handshake failed: " + e.Err.Error()
	case StageSession:
		return "session open failed: " + e.Err.Error()
	case StagePTY:
		return "pty request failed: " + e.Err.Error()
	case StageShell:
		return "shell start failed: " + e.Err.Error()
	}
	return e.Err.Error()
}

func (e *DialError) Unwrap() error { return e.Err }

// DialParams is everything one session start needs.
type DialParams struct {
	// Address is the device management address (no port).
	Address string
	// Creds is consumed: Dial wipes it before returning, whatever the outcome.
	Creds       *Credentials
	HostKeys    HostKeyPolicy
	DialTimeout time.Duration
	Dialer      DialFunc
	// OnHostKey is told the device's key fingerprint once it is verified
	// (firstSeen = it was just pinned). Optional.
	OnHostKey func(fingerprint string, firstSeen bool)
	// Output receives device stdout and stderr. Writes are serialized here, so
	// the sink need not be safe for concurrent use. A Write error ends the
	// session (ReasonOutputError, or ReasonSlowClient for ErrSlowClient).
	Output io.Writer
}

// Session is a live shell. Safe for concurrent use: input, resize and close may
// come from different goroutines than the one running Run.
type Session struct {
	client        *ssh.Client
	sess          *ssh.Session
	stdin         io.WriteCloser
	serverVersion string
	hostFP        string
	firstSeen     bool
	started       time.Time

	inMu     sync.Mutex // serializes stdin writes (ordering across callers)
	bytesIn  atomic.Int64
	bytesOut atomic.Int64
	activity atomic.Int64 // unix nanos of the last input or output

	closeOnce sync.Once
	closing   chan struct{} // closed by Close: Run tears down
	reasonMu  sync.Mutex
	reason    string
	shellDone chan struct{} // closed when the remote shell exits
	done      chan struct{} // closed when Run has torn everything down
}

// Fingerprint returns "SHA256:<base64>" for an SSH public key.
func Fingerprint(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ParsePrivateKey parses an OpenSSH/PEM private key, with a passphrase if given.
func ParsePrivateKey(pem, passphrase string) (ssh.Signer, error) {
	if passphrase != "" {
		return ssh.ParsePrivateKeyWithPassphrase([]byte(pem), []byte(passphrase))
	}
	return ssh.ParsePrivateKey([]byte(pem))
}

// authMethods builds the SSH auth methods from the credentials.
func authMethods(c *Credentials) ([]ssh.AuthMethod, error) {
	var auth []ssh.AuthMethod
	if c.PrivateKey != "" {
		signer, err := ParsePrivateKey(c.PrivateKey, c.Passphrase)
		if err != nil {
			return nil, err
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if c.Password != "" {
		pw := c.Password
		// Offer BOTH password and keyboard-interactive with the same secret. The
		// ssh client only attempts a configured method if its name is in the
		// server's advertised list, and many network devices (Arista EOS, Cisco,
		// Juniper, …) accept ONLY keyboard-interactive — offering password alone
		// leaves "none" the only attempted method ("no supported methods remain").
		if c.OnlyKey != "" {
			return append(auth, once(pw)...), nil
		}
		auth = append(auth, ssh.Password(pw), ssh.KeyboardInteractive(answerPrompts(pw, maxPromptAnswers)))
	}
	return auth, nil
}

// once offers a password a single time, whichever way the device asks first: a
// second offer of a directory password would count as a second failed sign-in.
func once(pw string) []ssh.AuthMethod {
	given := false
	answer := answerPrompts(pw, 1)
	return []ssh.AuthMethod{
		ssh.PasswordCallback(func() (string, error) {
			if given {
				return "", ErrUnexpectedPrompt
			}
			given = true
			return pw, nil
		}),
		ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			if len(questions) > 0 {
				if given {
					return nil, ErrUnexpectedPrompt
				}
				given = true
			}
			return answer(name, instruction, questions, echos)
		}),
	}
}

// maxPromptAnswers bounds how often one sign-in gives the password. A device may
// rightly ask more than once: it can check a central server, then itself.
const maxPromptAnswers = 3

// answerPrompts gives the password to a password prompt and to nothing else. A
// prompt whose answer the device shows on screen, or that asks for a NEW
// password, ends the sign-in instead.
func answerPrompts(pw string, limit int) ssh.KeyboardInteractiveChallenge {
	given := 0
	return func(_, _ string, questions []string, echos []bool) ([]string, error) {
		answers := make([]string, len(questions))
		for i, q := range questions {
			q = strings.ToLower(q)
			shown := echos[i] && !strings.Contains(q, "password")
			change := strings.Contains(q, "new ") || strings.Contains(q, "retype")
			if shown || change || given >= limit {
				return nil, ErrUnexpectedPrompt
			}
			given++
			answers[i] = pw
		}
		return answers, nil
	}
}

// Dial opens a shell on the device. The credentials are wiped before it
// returns. On success the caller must Run (or Close then Run) the session so
// its resources are released.
func Dial(ctx context.Context, p DialParams) (*Session, error) {
	creds := p.Creds
	defer creds.Wipe()
	if p.HostKeys == nil || p.Output == nil {
		return nil, errors.New("devicessh: host-key policy and output sink are required")
	}
	auth, err := authMethods(creds)
	if err != nil {
		return nil, &DialError{Stage: StageCredentials, Err: err}
	}
	cols, rows := ClampDim(creds.Cols, 80), ClampDim(creds.Rows, 24)
	addr := net.JoinHostPort(p.Address, strconv.Itoa(creds.port()))
	timeout := p.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	s := &Session{
		closing:   make(chan struct{}),
		shellDone: make(chan struct{}),
		done:      make(chan struct{}),
	}
	check := hostKeyCallback(p.Address, p.HostKeys, creds.OnlyKey, func(fp string, first bool) {
		s.hostFP, s.firstSeen = fp, first
		if p.OnHostKey != nil {
			p.OnHostKey(fp, first)
		}
	})

	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialTCP(dctx, p.Dialer, addr, timeout)
	if err != nil {
		return nil, &DialError{Stage: StageConnect, Err: err}
	}
	// Bound the handshake itself: a device that accepts TCP and then says
	// nothing must not hold the request open forever.
	if derr := conn.SetDeadline(time.Now().Add(timeout)); derr != nil {
		_ = conn.Close() // best-effort: the deadline failure is what we report
		return nil, &DialError{Stage: StageConnect, Err: derr}
	}
	client, err := clientOver(conn, addr, creds.Username, auth, timeout, check)
	if err != nil {
		return nil, &DialError{Stage: StageHandshake, Err: err}
	}
	if derr := conn.SetDeadline(time.Time{}); derr != nil {
		_ = client.Close() // best-effort
		return nil, &DialError{Stage: StageHandshake, Err: derr}
	}
	s.client = client
	s.serverVersion = ServerBanner(client.ServerVersion())

	fail := func(stage string, err error) (*Session, error) {
		_ = s.client.Close() // best-effort teardown of a half-open session
		return nil, &DialError{Stage: stage, Err: err}
	}
	s.sess, err = s.client.NewSession()
	if err != nil {
		return fail(StageSession, err)
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
	if err := s.sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		return fail(StagePTY, err)
	}
	if s.stdin, err = s.sess.StdinPipe(); err != nil {
		return fail(StageSession, err)
	}
	out := &outputWriter{sink: p.Output, s: s}
	s.sess.Stdout = out
	s.sess.Stderr = out
	if err := s.sess.Shell(); err != nil {
		return fail(StageShell, err)
	}
	s.started = time.Now()
	s.touch()
	go func() {
		_ = s.sess.Wait() // discard: the exit status is not reported to anyone
		close(s.shellDone)
	}()
	return s, nil
}

// ServerVersion is the device's (bounded, printable) SSH banner.
func (s *Session) ServerVersion() string { return s.serverVersion }

// HostKey is the verified host-key fingerprint and whether it was just pinned.
func (s *Session) HostKey() (fingerprint string, firstSeen bool) { return s.hostFP, s.firstSeen }

// Started is when the shell opened.
func (s *Session) Started() time.Time { return s.started }

// BytesIn / BytesOut are the byte counts (never the content) for the audit.
func (s *Session) BytesIn() int64  { return s.bytesIn.Load() }
func (s *Session) BytesOut() int64 { return s.bytesOut.Load() }

// Done is closed once the session is fully torn down.
func (s *Session) Done() <-chan struct{} { return s.done }

// Closing is closed as soon as Close is called (before teardown completes).
func (s *Session) Closing() <-chan struct{} { return s.closing }

func (s *Session) touch() { s.activity.Store(time.Now().UnixNano()) }

func (s *Session) idleFor(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, s.activity.Load()))
}

// Write sends operator input to the device. Calls are serialized, so input
// from one caller arrives in order.
func (s *Session) Write(p []byte) (int, error) {
	select {
	case <-s.closing:
		return 0, io.ErrClosedPipe
	default:
	}
	s.inMu.Lock()
	defer s.inMu.Unlock()
	n, err := s.stdin.Write(p)
	s.bytesIn.Add(int64(n))
	s.touch()
	return n, err
}

// Resize changes the PTY window (bounded).
func (s *Session) Resize(cols, rows int) error {
	select {
	case <-s.closing:
		return io.ErrClosedPipe
	default:
	}
	s.touch()
	return s.sess.WindowChange(ClampDim(rows, 24), ClampDim(cols, 80))
}

// Close ends the session for the given reason. The first reason wins; later
// calls are no-ops. Teardown itself happens in Run.
func (s *Session) Close(reason string) {
	if !knownReason(reason) {
		reason = ReasonClientClosed
	}
	s.closeOnce.Do(func() {
		s.reasonMu.Lock()
		s.reason = reason
		s.reasonMu.Unlock()
		close(s.closing)
	})
}

// Reason is the close reason once the session has closed ("" before).
func (s *Session) Reason() string {
	s.reasonMu.Lock()
	defer s.reasonMu.Unlock()
	return s.reason
}

// RunParams are the bounds Run enforces.
type RunParams struct {
	Idle time.Duration // no input and no output for this long → ReasonIdle
	Max  time.Duration // hard lifetime → ReasonMaxDuration
	// Guard is polled every Every; a non-empty close reason ends the session
	// (the live feature switch, the HTTP transport's detached-stream bound).
	Guard func() string
	Every time.Duration
}

// Run blocks until the session ends, enforcing the bounds, then tears down the
// SSH session and connection. It returns the close reason.
func (s *Session) Run(p RunParams) string {
	every := p.Every
	if every <= 0 {
		every = 2 * time.Second
	}
	maxT := time.NewTimer(p.Max)
	defer maxT.Stop()
	tick := time.NewTicker(every)
	defer tick.Stop()
loop:
	for {
		select {
		case <-s.closing:
			break loop
		case <-s.shellDone:
			s.Close(ReasonShellExit)
		case <-maxT.C:
			s.Close(ReasonMaxDuration)
		case now := <-tick.C:
			if p.Idle > 0 && s.idleFor(now) >= p.Idle {
				s.Close(ReasonIdle)
			} else if p.Guard != nil {
				if r := p.Guard(); r != "" {
					s.Close(r)
				}
			}
		}
	}
	_ = s.sess.Close()   // best-effort: unblocks the output copy goroutines
	_ = s.client.Close() // best-effort: the TCP connection to the device
	close(s.done)
	return s.Reason()
}

// outputWriter serializes device output into the transport's sink, counts it
// and keeps the idle clock honest. A sink error closes the session.
type outputWriter struct {
	mu   sync.Mutex
	sink io.Writer
	s    *Session
}

// ErrSlowClient is what a sink returns when its consumer fell too far behind:
// the session closes with ReasonSlowClient rather than buffering without bound.
var ErrSlowClient = errors.New("devicessh: output consumer too slow")

// ErrClientGone is what a sink returns when the browser side is already gone
// (a closed WebSocket): the session closes as ReasonClientClosed, not as a
// delivery failure.
var ErrClientGone = errors.New("devicessh: client connection closed")

func (w *outputWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.sink.Write(p)
	w.s.bytesOut.Add(int64(n))
	w.s.touch()
	if err != nil {
		switch {
		case errors.Is(err, ErrSlowClient):
			w.s.Close(ReasonSlowClient)
		case errors.Is(err, ErrClientGone):
			w.s.Close(ReasonClientClosed)
		default:
			w.s.Close(ReasonOutputError)
		}
		return n, err
	}
	return n, nil
}
