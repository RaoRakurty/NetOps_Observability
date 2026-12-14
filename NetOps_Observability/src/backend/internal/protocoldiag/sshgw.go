// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package protocoldiag

// sshgw.go — the LIVE command source: one read-only `show` over the platform's
// SSH gateway.
//
// This is NOT a second SSH implementation. It is the SAME vendored, audited
// client the operator terminal and the config-capture path use
// (golang.org/x/crypto/ssh, CLAUDE.md §6 allowlist), configured with the SAME
// host-key custody: HostKeys is INJECTED and production binds it to
// device_ssh.go's trust-on-first-use pinned fingerprint store, so a device whose
// key changed is refused HERE for exactly the same reason, and with exactly the
// same evidence, as it would be refused in the terminal. There is no
// InsecureIgnoreHostKey anywhere in this file and no code path that proceeds on
// a mismatch.
//
// It mirrors internal/configstore/sshgw.go deliberately — the differences are
// only the ones diagnostics require, and every one of them NARROWS the surface:
//
//   - a single non-interactive `exec` of ONE command from the CLOSED per-vendor
//     table (commandtable.go), never a shell and never a caller-supplied string;
//   - no PTY and no stdin — the session cannot be typed into;
//   - a hard byte cap on the response (§9) enforced by the writer itself, so a
//     device that streams forever is cut off rather than filling memory;
//   - a context deadline pushed onto the socket, so it can break a stuck
//     handshake or read rather than only wrapping the call.
//
// The Gateway interface is what keeps CI offline: every test in this package
// injects a fake session and no test ever opens a socket.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"netops/backend/internal/devicessh"
)

const (
	// DefaultDialTimeout bounds the TCP dial + SSH handshake (§9).
	DefaultDialTimeout = 10 * time.Second
	// DefaultCommandTimeout bounds ONE command end to end. A `show` that has not
	// answered within this window is a failed probe, not a reason to hang the
	// operator's collection.
	DefaultCommandTimeout = 30 * time.Second
	// MaxOutputBytes is the hard ceiling on ONE command's captured output (§9).
	// A diagnostics `show` is kilobytes; this is generous headroom, not a target.
	MaxOutputBytes = 512 << 10
	// MaxStreamOutputBytes is the hard ceiling on ONE command's output when it
	// is STREAMED rather than buffered (RunStream).
	//
	// It is a different number from MaxOutputBytes because it bounds a different
	// risk. MaxOutputBytes protects the HEAP: everything under it is held in
	// memory at once, so it must stay small. A streamed command never lands in
	// memory — it goes to the caller's writer, which for the TAC escalation is a
	// spill file on the way into the bundle — so what needs bounding there is
	// the DISK and the wall clock, not the heap. The vendors' own first-ask
	// collection sets the size: Cisco documents `show tech-support` output in
	// the tens of megabytes on a loaded chassis, and a ceiling below that would
	// turn the one command TAC always asks for into a truncated file.
	MaxStreamOutputBytes = 128 << 20
	// DefaultStreamTimeout bounds ONE streamed command end to end. A support
	// bundle takes minutes on a busy box; 30 s (DefaultCommandTimeout) is the
	// right budget for a `show ip ospf neighbor` and the wrong one for this.
	DefaultStreamTimeout = 15 * time.Minute
)

var (
	// ErrNoAddress is a device with nothing to dial.
	ErrNoAddress = errors.New("protocoldiag: device has no address")
	// ErrTooLarge is the output-cap refusal.
	ErrTooLarge = errors.New("protocoldiag: command output exceeded the size cap")
	// ErrCommandNotInTable is the closed-table refusal: a command that the
	// catalog could not have rendered for this device's dialect is never run,
	// even when it is a perfectly valid read-only `show` (§8 least privilege).
	ErrCommandNotInTable = errors.New("protocoldiag: command is not in the closed per-vendor command table")
	// ErrDeviceBusy is the one-in-flight-per-device refusal.
	ErrDeviceBusy = errors.New("protocoldiag: a diagnostics command is already running on this device")
)

// Credential is the least-privilege diagnostics identity: a READ-ONLY account
// whose command set is the `show` class, never an enable/config-capable one.
//
// It is fetched per command through an injected function so the secret is held
// for the life of one session and never cached on a struct — and it is never
// logged, never audited and never returned by any handler (§8).
type Credential struct {
	Username   string
	Password   string
	PrivateKey string
	Passphrase string
	Ask        devicessh.AskFunc // see devicessh.Credentials
}

// String keeps the login out of anything that prints a value holding one.
func (Credential) String() string { return "[device login]" }

// GoString is String for %#v.
func (Credential) GoString() string { return "[device login]" }

// LoginRefused reports that the device did not accept the login, or may no longer
// be given it. Every command signs in again, so a caller must stop here: repeating
// a wrong password locks accounts.
func LoginRefused(err error) bool { return devicessh.LoginUnusable(err) }

// LoginWithheld tells the second of those from the first.
func LoginWithheld(err error) bool { return errors.Is(err, devicessh.ErrNotReleased) }

// Gateway runs ONE already-validated read-only command on one device. Injecting
// it is what lets the whole collect path be tested with no network, and what
// keeps this package from holding ambient authority to reach devices (§5).
type Gateway interface {
	Run(ctx context.Context, dev Device, command string, maxBytes int64) (string, error)
}

// StreamingGateway runs one already-validated command and STREAMS its output to
// w instead of returning it.
//
// It is a separate, OPTIONAL interface rather than a change to Gateway for two
// reasons. First, compatibility: every existing gateway and every test fake
// stays valid, and a caller that needs streaming asks for it with a type
// assertion and falls back honestly when the transport cannot. Second, honesty
// about the bound: a streamed command is allowed a far larger ceiling
// (MaxStreamOutputBytes) precisely because its bytes never accumulate in memory,
// and that budget must not be reachable through the buffered call by accident.
//
// It returns the number of bytes written to w. A gateway that hits the ceiling
// returns ErrTooLarge with the bytes written so far already in w — a truncated
// support bundle with an honest note beats no bundle at all, and the caller
// records the truncation on the command.
type StreamingGateway interface {
	RunStream(ctx context.Context, dev Device, command string, maxBytes int64, w io.Writer) (int64, error)
}

// SSHGateway is the production Gateway.
type SSHGateway struct {
	// Credentials yields the diagnostics identity for a device. Required.
	Credentials func(ctx context.Context, dev Device) (Credential, error)
	// HostKeys returns the trust-on-first-use pins a device is checked against:
	// those of the tenant that owns it. A key that differs from the pin is a
	// possible MITM and the command is refused. Required: no policy is a
	// fail-closed error, never a bypass.
	HostKeys func(dev Device) devicessh.HostKeyPolicy
	// Dial opens the TCP connection. Optional: nil uses a bounded net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// DialTimeout bounds the dial + handshake; <= 0 uses DefaultDialTimeout.
	DialTimeout time.Duration
	// Port is the default SSH port when the device carries none.
	Port int
	// OnHostKey is an optional observability hook (first-seen pins are worth a
	// log line). It never decides anything.
	OnHostKey func(dev Device, fingerprint string, firstSeen bool)
	// OnSignIn gets the outcome of every sign-in with the saved account (nil when
	// it worked). Optional.
	OnSignIn func(dev Device, err error)
}

// Run implements Gateway. Output is BUFFERED and bounded by MaxOutputBytes; use
// RunStream for a command whose output belongs on disk rather than on the heap.
func (g *SSHGateway) Run(ctx context.Context, dev Device, command string, maxBytes int64) (string, error) {
	if maxBytes <= 0 || maxBytes > MaxOutputBytes {
		maxBytes = MaxOutputBytes
	}
	out := &devicessh.CapBuffer{Max: maxBytes}
	if err := g.exec(ctx, dev, command, out); err != nil {
		if errors.Is(err, devicessh.ErrTooLarge) {
			return "", ErrTooLarge
		}
		return "", err
	}
	return out.String(), nil
}

// RunStream implements StreamingGateway: the SAME session, the same host-key
// custody and the same bounds, with the output written straight through to w.
//
// The ceiling is MaxStreamOutputBytes rather than MaxOutputBytes because nothing
// here accumulates in memory — see the constant's own note. On overflow the
// bytes already written to w are KEPT and ErrTooLarge is returned with the count,
// so a caller can record an honest truncation instead of discarding minutes of a
// support bundle.
func (g *SSHGateway) RunStream(ctx context.Context, dev Device, command string, maxBytes int64, w io.Writer) (int64, error) {
	if w == nil {
		return 0, errors.New("protocoldiag: RunStream needs a writer")
	}
	if maxBytes <= 0 || maxBytes > MaxStreamOutputBytes {
		maxBytes = MaxStreamOutputBytes
	}
	cw := &capStream{w: w, max: maxBytes}
	err := g.exec(ctx, dev, command, cw)
	if cw.overflow {
		return cw.n, ErrTooLarge
	}
	return cw.n, err
}

// exec runs one already-validated command on its own connection. The buffered
// and the streamed path both end here, so they cannot drift apart.
func (g *SSHGateway) exec(ctx context.Context, dev Device, command string, sink io.Writer) error {
	conn, err := g.connect(ctx, dev)
	if err != nil {
		return err
	}
	defer conn.Close()
	// A non-zero exit is an honest per-command failure. The collector records it
	// on that command and continues — it never invents output.
	return conn.Exec(ctx, command, sink, devicessh.ExecOptions{})
}

// connect opens the shared device connection (internal/devicessh): the dial, the
// host-key check and the sign-in are the same code the device terminal runs.
func (g *SSHGateway) connect(ctx context.Context, dev Device) (*devicessh.Conn, error) {
	own := loginFor(ctx, dev)
	if own == nil && g.Credentials == nil {
		return nil, errors.New("protocoldiag: no diagnostics credentials configured")
	}
	if g.HostKeys == nil {
		// Fail CLOSED. An absent host-key policy is not "trust everything".
		return nil, errors.New("protocoldiag: no host-key verification configured — refusing to connect")
	}
	if dev.Address == "" {
		return nil, ErrNoAddress
	}
	timeout := g.DialTimeout
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	port := dev.Port
	if port <= 0 {
		port = g.Port
	}
	var cred Credential
	if own != nil {
		cred = own.cred
	} else {
		var err error
		if cred, err = g.Credentials(ctx, dev); err != nil {
			return nil, fmt.Errorf("diagnostics credentials unavailable: %w", err)
		}
	}
	if cred.Username == "" || (cred.Password == "" && cred.PrivateKey == "" && cred.Ask == nil) {
		return nil, errors.New("protocoldiag: diagnostics credentials are incomplete")
	}
	var dial devicessh.DialFunc
	if g.Dial != nil {
		dial = g.Dial
	}
	return devicessh.Connect(ctx, devicessh.ConnParams{
		Address: dev.Address,
		Creds: &devicessh.Credentials{
			Username: cred.Username, Password: cred.Password,
			PrivateKey: cred.PrivateKey, Passphrase: cred.Passphrase, Port: port, Ask: cred.Ask,
		},
		HostKeys:    g.HostKeys(dev),
		DialTimeout: timeout,
		Dialer:      dial,
		OnHostKey: func(fp string, firstSeen bool) {
			if g.OnHostKey != nil {
				g.OnHostKey(dev, fp, firstSeen)
			}
		},
		OnSignIn: func(err error) {
			switch {
			case own != nil: // a person's login says nothing about the saved account
				if own.answered != nil {
					own.answered(err)
				}
			case g.OnSignIn != nil:
				g.OnSignIn(dev, err)
			}
		},
	})
}

// capStream is the STREAMING byte cap: it passes bytes straight through to the
// underlying writer and stops at max.
//
// It differs from devicessh.CapBuffer in the one way that matters. CapBuffer
// refuses the whole write that would cross the cap, because its caller is going to discard
// the buffer anyway. capStream writes the PREFIX that still fits and then stops:
// its caller has a file on disk with minutes of a support bundle in it, and
// throwing that away to return a rounder number would be worse for the TAC
// engineer who has to read it. The truncation is recorded on the command, so
// nothing is silently short.
type capStream struct {
	w        io.Writer
	max      int64
	n        int64
	overflow bool
}

func (c *capStream) Write(p []byte) (int, error) {
	if c.overflow {
		// Report the bytes as consumed so ssh.Session.Run does not fail the
		// whole command with a short-write error: the cap is OUR decision, and
		// it is reported through ErrTooLarge, not through a broken session.
		return len(p), nil
	}
	room := c.max - c.n
	if room <= 0 {
		c.overflow = true
		return len(p), nil
	}
	chunk := p
	if int64(len(chunk)) > room {
		chunk = chunk[:room]
		c.overflow = true
	}
	written, err := c.w.Write(chunk)
	c.n += int64(written)
	if err != nil {
		return written, err
	}
	if written != len(chunk) {
		return written, io.ErrShortWrite
	}
	return len(p), nil
}

var (
	_ Gateway          = (*SSHGateway)(nil)
	_ StreamingGateway = (*SSHGateway)(nil)
)
