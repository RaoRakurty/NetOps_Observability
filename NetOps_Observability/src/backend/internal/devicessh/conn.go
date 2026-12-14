// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// conn.go — the connection every non-terminal SSH feature uses: configuration
// backup, protocol diagnostics and packet capture. They had four copies of the
// dial, the login, the host-key check and the watchdog, and the copies had
// begun to differ. What a feature may RUN (its closed command table) and what it
// does when output passes its cap stay with the feature.
//
// Three modes on one connection:
//
//	Exec       one command, non-interactive, output to the caller's writer
//	RunPrompt  one command typed at a prompt, for a CLI that answers no exec
//	FetchSCP   one file, size checked before a byte of it is read

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	errDial = errors.New("connect")
	// ErrHostKeyMismatch: the device presented a key that differs from the pin.
	ErrHostKeyMismatch = errors.New("host key mismatch")
	// ErrHostKeyUnverified: the pins could not be read, so there is nothing to
	// compare the key with. Refused like a mismatch, but the device is not accused.
	ErrHostKeyUnverified = errors.New("cannot be verified")
	// ErrNoHostKeyPolicy: an absent policy is not "trust everything".
	ErrNoHostKeyPolicy = errors.New("no host-key verification configured — refusing to connect")
	// ErrKeyNotConfirmed: the login may go to one confirmed key only, and the
	// device showed another. Nothing was sent.
	ErrKeyNotConfirmed = errors.New("the device did not show the fingerprint an administrator confirmed, so the password was not sent")
	// ErrNoAddress: nothing to dial.
	ErrNoAddress = errors.New("device has no address")
	// ErrIncompleteLogin: no username, or neither a password nor a key.
	ErrIncompleteLogin = errors.New("the device login is incomplete")
	// ErrUnexpectedPrompt: the device asked for something the login cannot answer.
	ErrUnexpectedPrompt = errors.New("the device asked for more than a username and password")
	// ErrInvalidKey: the stored private key does not parse.
	ErrInvalidKey = errors.New("invalid private key")
	// ErrTooLarge: the device sent more than the caller's cap.
	ErrTooLarge = errors.New("the device sent more than the size cap")
	// ErrNotRun marks a command the device never started, so running it again on
	// another connection cannot run it twice.
	ErrNotRun = errors.New("the command was not run")
	// ErrStatus marks a command that ran to its end and reported a failure.
	ErrStatus = errors.New("the command reported a failure")
)

// PinCheck is the trust-on-first-use check as a pair of functions, for callers
// that are handed the pin store piecemeal.
type PinCheck struct {
	// CheckFunc returns ok=false for a changed key. Required.
	CheckFunc func(addr, fingerprint string) (firstSeen, ok bool)
	// UnreadableFunc reports a pin store that could not be read. Optional.
	UnreadableFunc func() error
}

// Check implements HostKeyPolicy.
func (p PinCheck) Check(addr, fingerprint string) (firstSeen, ok bool) {
	if p.CheckFunc == nil {
		return false, false
	}
	return p.CheckFunc(addr, fingerprint)
}

// Unreadable implements HostKeyPolicy.
func (p PinCheck) Unreadable() error {
	if p.CheckFunc == nil {
		return ErrNoHostKeyPolicy
	}
	if p.UnreadableFunc == nil {
		return nil
	}
	return p.UnreadableFunc()
}

// Retry bounds the attempts to bring ONE connection up (§9). The zero value is
// one attempt.
//
// Only a connection that died BEFORE the device proved its host key is retried.
// SSH checks the host key before it offers a login, so what fails after that is
// the pin or the login: re-offering a login to a device whose key changed hands
// it to whatever is answering, and repeating a refused one locks the account.
type Retry struct {
	Attempts int           // total, including the first
	Base     time.Duration // first backoff step; doubles
	Ceiling  time.Duration // bound on one step
}

// Delay is the wait after failed attempt n: exponential, with jitter over its
// upper half so replicas that lost the same device do not re-dial in step.
func (r Retry) Delay(attempt int) time.Duration {
	step := r.Base
	for i := 1; i < attempt && step < r.Ceiling; i++ {
		step *= 2
	}
	if step > r.Ceiling {
		step = r.Ceiling
	}
	half := step / 2
	if half <= 0 {
		return step
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(half)))
	if err != nil {
		return half // fail safe to a fixed, still-bounded step
	}
	return half + time.Duration(n.Int64())
}

// wait sleeps out the backoff. False means do not retry: the context ended, or
// the wait plus one more dial would overrun the caller's deadline.
func (r Retry) wait(ctx context.Context, attempt int, dialTimeout time.Duration) bool {
	d := r.Delay(attempt)
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < d+dialTimeout {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ConnParams is everything one connection needs.
type ConnParams struct {
	// Address is the device management address (no port).
	Address string
	// Creds is consumed: Connect wipes it before returning, whatever the outcome.
	// Its Port selects the SSH port.
	Creds    *Credentials
	HostKeys HostKeyPolicy
	// DialTimeout bounds the TCP dial, and the handshake when the context carries
	// no deadline.
	DialTimeout time.Duration
	Dialer      DialFunc
	OnHostKey   func(fingerprint string, firstSeen bool)
	Retry       Retry
	// OnSignIn gets the outcome, once, however Connect ends. It decides nothing.
	OnSignIn func(err error)
}

// Conn is one authenticated connection. Close it when done.
type Conn struct {
	client *ssh.Client
	stop   func() bool
	once   sync.Once
	ended  chan struct{} // closed when the connection is gone, whoever ended it
}

// Connect dials, checks the host key and signs in. ctx governs the WHOLE life of
// the connection: its deadline is pushed onto the socket and its end closes it,
// so a device that stops answering can never hold the caller.
func Connect(ctx context.Context, p ConnParams) (c *Conn, err error) {
	if p.OnSignIn != nil {
		defer func() { p.OnSignIn(err) }()
	}
	defer p.Creds.Wipe()
	if p.HostKeys == nil {
		return nil, ErrNoHostKeyPolicy
	}
	if p.Address == "" {
		return nil, ErrNoAddress
	}
	if p.Creds == nil || p.Creds.Username == "" || !p.Creds.hasSecret() {
		return nil, ErrIncompleteLogin
	}
	timeout := p.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	addr := net.JoinHostPort(p.Address, strconv.Itoa(p.Creds.port()))
	for attempt := 1; ; attempt++ {
		if cerr := ctx.Err(); cerr != nil {
			return nil, fmt.Errorf("aborted: %w", cerr)
		}
		c, retryable, err := connectOnce(ctx, p, addr, timeout)
		if err == nil {
			return c, nil
		}
		if !retryable || attempt >= p.Retry.Attempts || !p.Retry.wait(ctx, attempt, timeout) {
			return nil, err
		}
	}
}

func connectOnce(ctx context.Context, p ConnParams, addr string, timeout time.Duration) (c *Conn, retryable bool, err error) {
	login := &offer{ctx: ctx, ask: p.Creds.Ask}
	auth, err := login.methods(p.Creds)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	conn, err := dialTCP(ctx, p.Dialer, addr, timeout)
	if err != nil {
		return nil, true, fmt.Errorf("%w: %w", errDial, err) // no login was offered
	}
	end, bounded := ctx.Deadline()
	handshakeBy := end
	// A released password makes the person's other sign-ins wait, so a job's long
	// deadline must not let one silent device hold it.
	if soon := time.Now().Add(timeout); !bounded || (p.Creds.Ask != nil && soon.Before(end)) {
		handshakeBy = soon
	}
	_ = conn.SetDeadline(handshakeBy) // best-effort: the watchdog below still applies
	hctx, cancel := context.WithDeadline(ctx, handshakeBy)
	defer cancel()
	login.ctx = hctx
	login.onRelease = func() {
		handshakeBy = time.Now().Add(timeout)
		if bounded && end.Before(handshakeBy) {
			handshakeBy = end
		}
		_ = conn.SetDeadline(handshakeBy) // best-effort: the earlier deadline stays, which is only stricter
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() }) // best-effort: closing is what unblocks a stuck read
	var keySeen atomic.Bool                                     // the callback runs on the ssh library's own goroutine
	check := hostKeyCallback(p.Address, p.HostKeys, func(fp string, first bool) {
		login.keyShown(fp)
		if p.OnHostKey != nil {
			p.OnHostKey(fp, first)
		}
	})
	client, err := clientOver(conn, addr, p.Creds.Username, auth, timeout, func(h string, a net.Addr, k ssh.PublicKey) error {
		keySeen.Store(true)
		return check(h, a, k)
	})
	if err = login.ended(err); err != nil {
		stop()
		return nil, !keySeen.Load(), fmt.Errorf("ssh handshake: %w", err)
	}
	if handshakeBy != end {
		_ = conn.SetDeadline(end) // best-effort: a deadline that stays only ends the connection early; zero means none
	}
	c = &Conn{client: client, stop: stop, ended: make(chan struct{})}
	go func() {
		_ = client.Wait() // best-effort: the reason is reported by whichever command it interrupts
		close(c.ended)
	}()
	return c, false, nil
}

// Close ends the connection. Safe to call more than once.
func (c *Conn) Close() {
	c.once.Do(func() {
		c.stop()
		_ = c.client.Close() // best-effort: nothing actionable on close failure
	})
}

// Alive reports whether the device still answers on this connection; a false
// answer closes it. Devices drop idle connections, some without saying so.
func (c *Conn) Alive(ctx context.Context) bool {
	defer context.AfterFunc(ctx, c.Close)()
	// Any reply will do: a device that does not know the request refuses it.
	_, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil) // best-effort: only whether there was a reply matters, not which
	if err != nil {
		c.Close()
	}
	return err == nil
}

// openSession starts one exec, shell or copy channel. The wait for the device to
// accept it ends with ctx, and with the connection: the library can wait for
// ever when the connection ends just as the channel is being opened, and closing
// it again does not wake that wait.
func (c *Conn) openSession(ctx context.Context) (*ssh.Session, error) {
	type opened struct {
		session *ssh.Session
		err     error
	}
	if err := ctx.Err(); err != nil {
		return nil, notRun{fmt.Errorf("ssh session: %w", err)}
	}
	ch := make(chan opened, 1) // buffered: an abandoned open must not block its goroutine here
	go func() {
		session, err := c.client.NewSession()
		ch <- opened{session, err}
	}()
	var err error
	select {
	case o := <-ch:
		if o.err == nil && ctx.Err() == nil {
			return o.session, nil
		}
		err = o.err
		if err == nil { // accepted just as the time ran out
			_ = o.session.Close() // best-effort: nothing has run on it
			err = ctx.Err()
		}
	case <-ctx.Done():
		c.Close()
		err = ctx.Err()
	case <-c.ended:
		err = io.EOF
	}
	return nil, notRun{fmt.Errorf("ssh session: %w", err)}
}

// closeGrace is how long a device has to confirm that a command was cut off
// before the whole connection is closed.
const closeGrace = 2 * time.Second

// endWith ends session when ctx does. A device that does not even confirm that
// loses the connection: the connection may outlive ctx, the command may not.
// Call release when the command is over.
func (c *Conn) endWith(ctx context.Context, session *ssh.Session) (release func()) {
	over := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		time.AfterFunc(closeGrace, func() {
			select {
			case <-over:
			default:
				c.Close()
			}
		})
		_ = session.Close() // best-effort: the timer above is the one that must work
	})
	return func() {
		close(over)
		stop()
	}
}

// notRun keeps the text of an error and marks it ErrNotRun.
type notRun struct{ error }

func (e notRun) Unwrap() []error { return []error{e.error, ErrNotRun} }

// markRefused marks a start error as ErrNotRun when the device answered "no". A
// connection that died while asking says nothing about whether the command ran.
func markRefused(start, shown error) error {
	if strings.HasPrefix(start.Error(), "ssh: command ") {
		return notRun{shown}
	}
	return shown
}

// ExecOptions are the choices that differ between features.
type ExecOptions struct {
	// Stderr receives the device's error stream; nil discards it.
	Stderr io.Writer
}

// Exec runs ONE command and copies its output to out. There is no PTY and no
// input, so the session can be read but never typed into.
//
// When out refuses a write the command is cut off there: without that, a device
// that keeps sending holds the call until ctx ends. The refusal is returned.
// ctx bounds this command; the connection's own context still bounds both.
func (c *Conn) Exec(ctx context.Context, command string, out io.Writer, opt ExecOptions) error {
	session, err := c.openSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }() // best-effort: already closed after a normal exit
	defer c.endWith(ctx, session)()

	sink := &cutOff{w: out, cut: func() { _ = session.Close() }} // best-effort: the refusal is what we report
	session.Stdout = sink
	session.Stderr = io.Discard
	if opt.Stderr != nil {
		session.Stderr = opt.Stderr
	}
	if err := session.Start(command); err != nil {
		return markRefused(err, fmt.Errorf("command %q failed: %w", command, err))
	}
	err = session.Wait()
	if refused := sink.err(); refused != nil {
		return refused
	}
	if err != nil {
		shown := fmt.Errorf("command %q failed: %w", command, err)
		var status *ssh.ExitError
		if errors.As(err, &status) {
			return endedBadly{shown}
		}
		return shown
	}
	return nil
}

// endedBadly keeps the text of an error and marks it ErrStatus.
type endedBadly struct{ error }

func (e endedBadly) Unwrap() []error { return []error{e.error, ErrStatus} }

// cutOff passes writes through and ends the command on the first refusal.
type cutOff struct {
	w   io.Writer
	cut func()

	mu      sync.Mutex
	refused error
}

func (s *cutOff) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if err != nil {
		s.mu.Lock()
		if s.refused == nil {
			s.refused = err
		}
		s.mu.Unlock()
		s.cut()
	}
	return n, err
}

func (s *cutOff) err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refused
}

// CapBuffer holds at most Max bytes and refuses the write that would pass it
// with ErrTooLarge, so an endlessly sending device cannot grow the heap. Safe
// for concurrent use.
type CapBuffer struct {
	Max int64

	mu       sync.Mutex
	buf      []byte
	overflow bool
}

// Write implements io.Writer.
func (b *CapBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.overflow || int64(len(b.buf))+int64(len(p)) > b.Max {
		b.overflow = true
		return 0, ErrTooLarge
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

// String is everything accepted so far.
func (b *CapBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// tail is a copy of the last n bytes.
func (b *CapBuffer) tail(n int) ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf[max(0, len(b.buf)-n):]...), b.overflow
}

func (b *CapBuffer) snapshot() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf...), b.overflow
}

// ── shared with the terminal (session.go) ────────────────────────────────────

func dialTCP(ctx context.Context, dial DialFunc, addr string, timeout time.Duration) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: timeout}).DialContext
	}
	return dial(ctx, "tcp", addr)
}

// hostKeyCallback is the ONE host-key decision in the product.
func hostKeyCallback(address string, keys HostKeyPolicy, onKey func(fingerprint string, firstSeen bool)) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := Fingerprint(key)
		if err := keys.Unreadable(); err != nil {
			return fmt.Errorf("host key for %s %w: %w", address, ErrHostKeyUnverified, err)
		}
		first, ok := keys.Check(address, fp)
		if !ok {
			return fmt.Errorf("%w for %s (possible MITM) — recorded fingerprint differs", ErrHostKeyMismatch, address)
		}
		if onKey != nil {
			onKey(fp, first)
		}
		return nil
	}
}

// clientOver runs the handshake on conn, and closes conn when it fails.
func clientOver(conn net.Conn, addr, user string, auth []ssh.AuthMethod, timeout time.Duration, check ssh.HostKeyCallback) (*ssh.Client, error) {
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User: user, Auth: auth, HostKeyCallback: check, Timeout: timeout,
	})
	if err != nil {
		_ = conn.Close() // best-effort: the handshake failure is what we report
		return nil, err
	}
	return ssh.NewClient(sshConn, chans, reqs), nil
}
