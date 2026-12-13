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
// host-key custody: HostKeyCheck is INJECTED and production binds it to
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
	// HostKeyCheck implements trust-on-first-use against the PLATFORM's pinned
	// fingerprint store. It returns (firstSeen, ok); ok=false means a recorded
	// fingerprint exists and DIFFERS — a possible MITM, and the capture is
	// refused. Required: a nil check is a fail-closed error, never a bypass.
	HostKeyCheck func(addr, fingerprint string) (firstSeen, ok bool)
	// HostKeysUnreadable reports a pin store that could not be read, so a refusal
	// says that instead of accusing the device of a changed key. Optional.
	HostKeysUnreadable func() error
	// Dial opens the TCP connection. Optional: nil uses a bounded net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// DialTimeout bounds the dial + handshake; <= 0 uses DefaultDialTimeout.
	DialTimeout time.Duration
	// Port is the default SSH port when the device carries none.
	Port int
	// OnHostKey is an optional observability hook (a first-seen pin is worth a
	// log line). It never decides anything.
	OnHostKey func(dev Device, fingerprint string, firstSeen bool)
}

// Exec implements Gateway.
func (g *SSHGateway) Exec(ctx context.Context, dev Device, command string, maxBytes int64) (string, error) {
	conn, err := g.connect(ctx, dev)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	out := &devicessh.CapBuffer{Max: boundBytes(maxBytes, MaxControlOutputBytes)}
	if err := conn.Exec(ctx, command, out, devicessh.ExecOptions{}); err != nil {
		return "", tooLarge(err)
	}
	return out.String(), nil
}

// Fetch implements Gateway using SCP source mode. The path arrives through a
// store row, so it is checked before anything is dialled (§3).
func (g *SSHGateway) Fetch(ctx context.Context, dev Device, remotePath string, maxBytes int64) ([]byte, error) {
	if err := devicessh.SafeRemotePath(remotePath); err != nil {
		return nil, fmt.Errorf("pcap: %w", err)
	}
	conn, err := g.connect(ctx, dev)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	data, err := conn.FetchSCP(ctx, remotePath, boundBytes(maxBytes, MaxBytes))
	if err != nil {
		return nil, tooLarge(err)
	}
	return data, nil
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
	if g.HostKeyCheck == nil {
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
		HostKeys:    devicessh.PinCheck{CheckFunc: g.HostKeyCheck, UnreadableFunc: g.HostKeysUnreadable},
		DialTimeout: timeout,
		Dialer:      dial,
		OnHostKey: func(fp string, firstSeen bool) {
			if g.OnHostKey != nil {
				g.OnHostKey(dev, fp, firstSeen)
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
