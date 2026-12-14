// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package devicessh is the transport-agnostic core of the browser SSH console
// (Devices → Connect). One implementation of the parts that must never differ
// between transports — credential handling, the SSH dial and host-key policy,
// the PTY, the session bounds (idle, max duration, the live feature switch),
// the concurrency caps, the audit hooks and the metrics — shared by:
//
//   - the WebSocket transport (device_ssh.go, GET /api/devices/{id}/ssh), the
//     primary path; and
//   - the HTTPS streaming transport (httptransport.go), the automatic fallback
//     for networks whose proxy, VPN or TLS-inspection gateway passes ordinary
//     HTTPS but drops the WebSocket Upgrade (lab, 2026-12-03: tickets reached
//     nginx, no socket ever did, while Iris's streamed answers worked).
//
// A transport supplies the credentials and an output sink and then moves bytes:
// input in (Session.Write), window changes in (Session.Resize), device output
// out (the sink). Everything else lives here.
//
// SECURITY (CLAUDE.md §3/§8):
//   - Credentials exist only for the handshake: Dial drops every reference to
//     them before it returns, on success and on failure. They are never logged,
//     never stored, never echoed back.
//   - Host keys are pinned trust-on-first-use by the injected HostKeyPolicy; a
//     changed key, or a pin store that cannot be read, refuses the session.
//   - Session CONTENT (keystrokes, output) is never logged or audited — only
//     byte counts.
package devicessh

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// Transport names, as they appear in the audit trail and the metric labels.
const (
	TransportWebSocket  = "websocket"
	TransportHTTPStream = "http-stream"
)

// Close reasons — a CLOSED vocabulary: the metric label set
// (netops_device_ssh_closed_total{reason}) and the audit detail are built from
// it, so an unknown string can never mint a new series.
const (
	ReasonShellExit    = "shell_exit"       // the device ended the shell (exit, logout)
	ReasonClientClosed = "client_closed"    // the operator closed it, or the browser went away
	ReasonIdle         = "idle_timeout"     // no input and no output for the idle bound
	ReasonMaxDuration  = "max_duration"     // the hard session lifetime was reached
	ReasonFeatureOff   = "feature_disabled" // FEATURE_DEVICE_SSH was switched off mid-session
	ReasonSlowClient   = "slow_client"      // output backed up past the buffer and stall bounds
	ReasonDetached     = "stream_detached"  // HTTP transport: no output stream attached for too long
	ReasonOutputError  = "output_error"     // the transport could not deliver output
	ReasonInputError   = "input_error"      // the device stopped accepting input
	ReasonShutdown     = "shutdown"         // the gateway is shutting down
)

// Reasons lists every close reason in metric order.
var Reasons = []string{
	ReasonShellExit, ReasonClientClosed, ReasonIdle, ReasonMaxDuration, ReasonFeatureOff,
	ReasonSlowClient, ReasonDetached, ReasonOutputError, ReasonInputError, ReasonShutdown,
}

// ReasonMessage is the operator-facing sentence for a close reason. The two
// historic WebSocket status lines ("session idle timeout", "max session
// duration reached") are kept verbatim — the console has always shown them.
func ReasonMessage(reason string) string {
	switch reason {
	case ReasonIdle:
		return "session idle timeout"
	case ReasonMaxDuration:
		return "max session duration reached"
	case ReasonFeatureOff:
		return "device login was turned off by an administrator"
	case ReasonSlowClient:
		return "the browser fell too far behind the device output; the session was closed"
	case ReasonDetached:
		return "the browser stopped reading the session; it was closed"
	case ReasonOutputError:
		return "the connection to the browser failed"
	case ReasonInputError:
		return "the device stopped accepting input"
	case ReasonShutdown:
		return "Correlix is restarting; the session was closed"
	case ReasonShellExit:
		return "the device closed the session"
	case ReasonClientClosed:
		return "session closed"
	}
	return "session closed"
}

func knownReason(r string) bool {
	for _, k := range Reasons {
		if k == r {
			return true
		}
	}
	return false
}

// Bounds on what an operator may send as credentials. A real username,
// password or OpenSSH private key fits comfortably; anything larger is not a
// credential and is refused before it reaches the SSH library.
const (
	maxUsernameLen   = 256
	maxPasswordLen   = 1024
	maxPrivateKeyLen = 16 << 10
	maxPassphraseLen = 1024
	// MaxDim bounds the PTY grid either way (columns or rows).
	MaxDim = 1000
)

// Credentials are the operator's per-session SSH credentials plus the initial
// terminal window. They are supplied per connection and never persisted: the
// operator signs in to the device as themselves, which also keeps the audit
// attribution honest.
type Credentials struct {
	Username   string `json:"username"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	Port       int    `json:"port,omitempty"`
	Cols       int    `json:"cols,omitempty"`
	Rows       int    `json:"rows,omitempty"`
	// Ask, when set, replaces Password: the password is fetched when the device
	// asks, and given once. It is how a person's directory password travels, so no
	// job ever holds a copy of it. Never read from a request.
	Ask AskFunc `json:"-"`
}

// String keeps the login out of anything that prints a value holding one.
func (Credentials) String() string { return "[device login]" }

// GoString is String for %#v.
func (Credentials) GoString() string { return "[device login]" }

func (c *Credentials) hasSecret() bool { return c.Password != "" || c.PrivateKey != "" || c.Ask != nil }

// ErrNoUsername / ErrNoSecret / ErrCredentialTooLarge are the validation
// refusals. Their text is what the operator sees.
var (
	ErrNoUsername         = errors.New("a username is required")
	ErrNoSecret           = errors.New("a password or private key is required")
	ErrCredentialTooLarge = errors.New("a credential field is too long")
	ErrCredentialEncoding = errors.New("credentials must be valid UTF-8 text")
)

// Validate checks shape only — whether the device accepts the credentials is
// the handshake's business. The username is trimmed in place.
func (c *Credentials) Validate() error {
	c.Username = strings.TrimSpace(c.Username)
	if c.Username == "" {
		return ErrNoUsername
	}
	if !c.hasSecret() {
		return ErrNoSecret
	}
	if len(c.Username) > maxUsernameLen || len(c.Password) > maxPasswordLen ||
		len(c.PrivateKey) > maxPrivateKeyLen || len(c.Passphrase) > maxPassphraseLen {
		return ErrCredentialTooLarge
	}
	if !utf8.ValidString(c.Username) {
		return ErrCredentialEncoding
	}
	return nil
}

// Wipe drops every reference to the secret material. Go strings are
// immutable, so the bytes cannot be overwritten in place; what Wipe guarantees
// is that nothing reachable from this value still points at them, so they are
// unreachable garbage from the moment the handshake ends.
func (c *Credentials) Wipe() {
	if c == nil {
		return
	}
	c.Password = ""
	c.PrivateKey = ""
	c.Passphrase = ""
	c.Ask = nil
}

// port returns the SSH port, defaulting an absent or impossible value to 22.
func (c *Credentials) port() int {
	if c.Port <= 0 || c.Port > 65535 {
		return 22
	}
	return c.Port
}

// ClampDim bounds a PTY dimension: a non-positive value becomes def, anything
// above MaxDim becomes MaxDim.
func ClampDim(v, def int) int {
	if v <= 0 {
		return def
	}
	if v > MaxDim {
		return MaxDim
	}
	return v
}

// Owner is who a session belongs to. Every HTTP-transport request is matched
// against all three fields; a mismatch on any is indistinguishable from an
// unknown session (404 — never reveal that a session exists).
type Owner struct {
	Tenant   string
	User     string
	DeviceID string
}

// ServerBanner bounds the device-supplied SSH identification string
// ("SSH-2.0-Cisco-1.25") before it is shown to the browser: printable ASCII
// only, at most 64 characters. The device controls these bytes.
func ServerBanner(b []byte) string {
	const max = 64
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		}
		if len(out) == max {
			break
		}
	}
	return string(out)
}
