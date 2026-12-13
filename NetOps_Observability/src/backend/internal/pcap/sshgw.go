// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"netops/backend/internal/devicessh"
)

// sshgw.go — capture orchestration over the platform's SSH gateway.
//
// This is NOT a second SSH implementation. It is the SAME vendored, audited
// client the operator terminal and the config-capture path use
// (golang.org/x/crypto/ssh, CLAUDE.md §6 allowlist), configured with the SAME
// host-key custody: HostKeys is INJECTED and production binds it to
// device_ssh.go's trust-on-first-use pinned fingerprint store, so a device whose
// key changed is refused here for exactly the same reason and with exactly the
// same evidence as it would be refused in the terminal. There is no
// InsecureIgnoreHostKey in this file and no path that proceeds on a mismatch.
//
// Everything about this gateway narrows the surface relative to the interactive
// one: a single non-interactive `exec` of ONE command from the closed table,
// never a shell and never a caller-supplied string; no PTY and no stdin, so the
// session cannot be typed into; a hard byte cap enforced by the writer itself;
// and a context deadline pushed onto the socket so a stuck read is broken rather
// than waited on (§9).
//
// FETCH uses SCP source mode (`scp -f <path>`) over the same exec channel. That
// is deliberate: the stdlib has no SFTP client, adding one would need a new
// module (§6), and the vendors' own "print the file" commands mangle binary. SCP
// source mode is a four-message protocol we can implement exactly, bounded, over
// the module we already have.

// Credential is the least-privilege capture identity. It is fetched per capture
// through an injected function so the secret is held for the life of one session
// and never cached on this struct — and it is never logged, never audited and
// never returned by any handler (§8).
type Credential struct {
	Username   string
	Password   string
	PrivateKey string
	Passphrase string
}

// SSHGateway is the production Gateway.
type SSHGateway struct {
	// Credentials yields the capture identity for a device. Required.
	Credentials func(ctx context.Context, dev Device) (Credential, error)
	// HostKeys returns the trust-on-first-use pins a device is checked against:
	// those of the tenant that owns it. A key that differs from the pin is a
	// possible MITM and the capture is refused. Required: no policy is a
	// fail-closed error, never a bypass.
	HostKeys func(dev Device) devicessh.HostKeyPolicy
	// Dial opens the TCP connection. Optional: nil uses a bounded net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// DialTimeout bounds the dial + handshake; <= 0 uses DefaultDialTimeout.
	DialTimeout time.Duration
	// Port is the default SSH port when the device carries none.
	Port int
	// OnHostKey is an optional observability hook (a first-seen pin is worth a
	// log line). It never decides anything.
	OnHostKey func(dev Device, fingerprint string, firstSeen bool)
	// OnSignIn gets the outcome of every sign-in (nil when it worked). Optional.
	OnSignIn func(dev Device, err error)
}

// Exec implements Gateway on a connection of its own.
func (g *SSHGateway) Exec(ctx context.Context, dev Device, command string, maxBytes int64) (string, error) {
	h := g.Hold()
	defer h.Close()
	return h.Exec(ctx, dev, command, maxBytes)
}

// ExecFor implements Gateway on a connection of its own.
func (g *SSHGateway) ExecFor(ctx context.Context, dev Device, command string, limit time.Duration, maxBytes int64) (string, error) {
	h := g.Hold()
	defer h.Close()
	return h.ExecFor(ctx, dev, command, limit, maxBytes)
}

// Fetch implements Gateway on a connection of its own.
func (g *SSHGateway) Fetch(ctx context.Context, dev Device, remotePath string, maxBytes int64) ([]byte, error) {
	h := g.Hold()
	defer h.Close()
	return h.Fetch(ctx, dev, remotePath, maxBytes)
}

// Hold implements HoldingGateway: one connection, opened on first use, for all
// the commands of ONE capture on ONE device. Each used to sign in again, about
// eight times per capture, and every sign-in is a line in the device's log and a
// free VTY it has to have.
func (g *SSHGateway) Hold() HeldGateway { return &heldConn{g: g} }

// aliveAfter is how long a held connection may sit unused before it is checked,
// and aliveWait how long the device has to answer.
const (
	aliveAfter = 5 * time.Second
	aliveWait  = 3 * time.Second
)

type heldConn struct {
	g    *SSHGateway
	conn *devicessh.Conn
	end  context.CancelFunc
	used time.Time
}

// Close implements HeldGateway.
func (h *heldConn) Close() {
	if h.conn != nil {
		h.conn.Close()
		h.end()
		h.conn = nil
	}
}

// Exec implements Gateway.
func (h *heldConn) Exec(ctx context.Context, dev Device, command string, maxBytes int64) (string, error) {
	var out *devicessh.CapBuffer
	err := h.do(ctx, dev, func(c *devicessh.Conn) error {
		out = &devicessh.CapBuffer{Max: boundBytes(maxBytes, MaxDumpBytes)}
		// The error stream is where a device says why it refused.
		return c.Exec(ctx, command, out, devicessh.ExecOptions{Stderr: out})
	})
	switch {
	case errors.Is(err, devicessh.ErrStatus):
		return out.String(), fmt.Errorf("%w: %w", ErrCommandStatus, err)
	case err != nil:
		return "", tooLarge(err)
	}
	return out.String(), nil
}

// ExecFor implements Gateway.
func (h *heldConn) ExecFor(ctx context.Context, dev Device, command string, limit time.Duration, maxBytes int64) (string, error) {
	var out string
	err := h.do(ctx, dev, func(c *devicessh.Conn) (err error) {
		out, err = c.RunPromptFor(ctx, command, limit, boundBytes(maxBytes, MaxDumpBytes))
		return err
	})
	if err != nil {
		return "", tooLarge(err)
	}
	return out, nil
}

// Fetch implements Gateway using SCP source mode. The path arrives through a
// store row, so it is checked before anything is dialled (§3).
func (h *heldConn) Fetch(ctx context.Context, dev Device, remotePath string, maxBytes int64) ([]byte, error) {
	if err := devicessh.SafeRemotePath(remotePath); err != nil {
		return nil, fmt.Errorf("pcap: %w", err)
	}
	var data []byte
	err := h.do(ctx, dev, func(c *devicessh.Conn) (err error) {
		data, err = c.FetchSCP(ctx, remotePath, boundBytes(maxBytes, MaxBytes))
		return err
	})
	if err != nil {
		return nil, tooLarge(err)
	}
	return data, nil
}

// do runs op on the held connection. A device that closed it, or that accepts
// one command per connection, gets a new one — but only when op certainly did
// not run: a capture command is never sent twice on a guess.
func (h *heldConn) do(ctx context.Context, dev Device, op func(*devicessh.Conn) error) error {
	if h.conn != nil && time.Since(h.used) > aliveAfter {
		actx, cancel := context.WithTimeout(ctx, aliveWait)
		if !h.conn.Alive(actx) {
			h.Close()
		}
		cancel()
	}
	reused := h.conn != nil
	for {
		if h.conn == nil {
			if err := h.open(ctx, dev); err != nil {
				return err
			}
		}
		err := op(h.conn)
		h.used = time.Now()
		if err == nil || ctx.Err() != nil || !errors.Is(err, devicessh.ErrNotRun) {
			return err
		}
		h.Close()
		if !reused {
			return err
		}
		reused = false
	}
}

// open connects. The connection outlives ctx, because the cleanup that must run
// after a capture ran out of time has a context of its own; ctx still bounds the
// connecting, and Close ends the connection.
func (h *heldConn) open(ctx context.Context, dev Device) error {
	life, end := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, end)
	conn, err := h.g.connect(life, dev)
	if !stop() && err == nil {
		conn.Close()
		err = ctx.Err()
	}
	if err != nil {
		end()
		return err
	}
	h.conn, h.end = conn, end
	return nil
}

// tooLarge names a cap refusal with this package's own error.
func tooLarge(err error) error {
	if errors.Is(err, devicessh.ErrTooLarge) {
		return ErrTooLarge
	}
	return err
}

// connect opens the shared device connection (internal/devicessh): the dial, the
// host-key check and the sign-in are the same code the device terminal runs.
func (g *SSHGateway) connect(ctx context.Context, dev Device) (*devicessh.Conn, error) {
	if g.Credentials == nil {
		return nil, errors.New("pcap: no capture credentials configured")
	}
	if g.HostKeys == nil {
		// Fail CLOSED. An absent host-key policy is not "trust everything".
		return nil, errors.New("pcap: no host-key verification configured — refusing to connect")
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
	cred, err := g.Credentials(ctx, dev)
	if err != nil {
		return nil, fmt.Errorf("capture credentials unavailable: %w", err)
	}
	if cred.Username == "" || (cred.Password == "" && cred.PrivateKey == "") {
		return nil, errors.New("pcap: capture credentials are incomplete")
	}
	var dial devicessh.DialFunc
	if g.Dial != nil {
		dial = g.Dial
	}
	return devicessh.Connect(ctx, devicessh.ConnParams{
		Address: dev.Address,
		Creds: &devicessh.Credentials{
			Username: cred.Username, Password: cred.Password,
			PrivateKey: cred.PrivateKey, Passphrase: cred.Passphrase, Port: port,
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
			if g.OnSignIn != nil {
				g.OnSignIn(dev, err)
			}
		},
	})
}

func boundBytes(want, hard int64) int64 {
	if want <= 0 || want > hard {
		return hard
	}
	return want
}
