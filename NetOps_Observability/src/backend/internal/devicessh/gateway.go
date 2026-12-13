// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// gateway.go — the one place a session is admitted, opened, bounded, audited
// and counted, whatever transport carries it.

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

// Bounds are the session bounds, read live on every session start so an
// operator's change applies to the next session.
type Bounds struct {
	DialTimeout time.Duration
	Idle        time.Duration
	Max         time.Duration
}

// Info describes a session for the audit hooks. It never carries credentials
// or session content.
type Info struct {
	Owner
	// Cross marks a cross-tenant principal (the platform owner) for the audit.
	Cross           bool
	Address         string
	Transport       string
	HostFingerprint string
	ServerVersion   string
	// SessionFP is a short non-reversible tag of the HTTP session id (empty for
	// WebSocket sessions) so log lines about one session can be correlated
	// without ever writing the id itself.
	SessionFP string
	// LoginSource is "typed", or "session" for the login this user typed earlier
	// in the same Correlix session.
	LoginSource string
}

// Hooks receive the audit-relevant lifecycle events. Production binds them to
// the audit trail and the structured log (device_ssh.go).
type Hooks interface {
	Opened(info Info)
	Denied(info Info, err error)
	Closed(info Info, reason string, bytesIn, bytesOut int64, dur time.Duration)
}

// Gateway is the shared core. Construct with NewGateway.
type Gateway struct {
	Limiter *Limiter
	Metrics *Metrics
	// HostKeys returns the pins of the tenant that owns the device.
	HostKeys func(deviceTenant string) HostKeyPolicy
	Hooks    Hooks
	// Bounds returns the current session bounds.
	Bounds func() Bounds
	// Enabled reports the live feature switch; false closes every session at
	// the next guard tick.
	Enabled func() bool
	// Dialer opens TCP to the device; nil uses net.Dialer.
	Dialer DialFunc
	// GuardEvery is how often a running session re-checks the guards
	// (feature switch, idle, detached stream). Default 2 s.
	GuardEvery time.Duration

	http *httpRegistry

	mu     sync.Mutex
	closed bool
	live   map[*Session]struct{}
}

// NewGateway wires a gateway. httpCfg configures the HTTPS streaming
// transport (zero values take the documented defaults).
func NewGateway(lim *Limiter, hostKeys func(deviceTenant string) HostKeyPolicy, hooks Hooks, bounds func() Bounds, enabled func() bool, httpCfg HTTPConfig) *Gateway {
	g := &Gateway{
		Limiter: lim, Metrics: &Metrics{}, HostKeys: hostKeys, Hooks: hooks,
		Bounds: bounds, Enabled: enabled, live: map[*Session]struct{}{},
	}
	g.http = newHTTPRegistry(g, httpCfg.withDefaults())
	return g
}

// OpenParams is one session start.
type OpenParams struct {
	Owner Owner
	Cross bool
	// DeviceTenant owns the device (inventory row) and selects its host-key pins.
	// It differs from Owner.Tenant when the platform owner opens the session.
	DeviceTenant string
	Address      string
	Transport    string
	// Creds is consumed (wiped) whatever the outcome.
	Creds     *Credentials
	Output    io.Writer
	OnHostKey func(fingerprint string, firstSeen bool)
	SessionFP string
	// LoginSource is recorded with the session; see Info.
	LoginSource string
}

// Live is an admitted, open session. Serve must be called exactly once.
type Live struct {
	*Session
	info    Info
	release func()
	g       *Gateway
}

// Info returns the audit description of the session.
func (l *Live) Info() Info { return l.info }

// Open admits (caps), dials and audits a new session. A refused handshake is
// audited as a denial; an unreachable device or a cap refusal is not (no
// authentication decision was made).
func (g *Gateway) Open(ctx context.Context, p OpenParams) (*Live, error) {
	defer p.Creds.Wipe()
	info := Info{Owner: p.Owner, Cross: p.Cross, Address: p.Address, Transport: p.Transport, SessionFP: p.SessionFP, LoginSource: p.LoginSource}
	g.mu.Lock()
	shut := g.closed
	g.mu.Unlock()
	if shut {
		return nil, errors.New("the terminal gateway is shutting down")
	}
	release, err := g.Limiter.Acquire(p.Owner.Tenant + "\x00" + p.Owner.User)
	if err != nil {
		g.Metrics.refusal(err)
		return nil, err
	}
	b := g.Bounds()
	sess, err := Dial(ctx, DialParams{
		Address: p.Address, Creds: p.Creds, HostKeys: g.HostKeys(p.DeviceTenant), DialTimeout: b.DialTimeout,
		Dialer: g.Dialer, OnHostKey: p.OnHostKey, Output: p.Output,
	})
	if err != nil {
		release()
		var de *DialError
		if errors.As(err, &de) && de.Stage == StageHandshake {
			g.Hooks.Denied(info, err)
		}
		return nil, err
	}
	info.HostFingerprint, _ = sess.HostKey()
	info.ServerVersion = sess.ServerVersion()
	g.mu.Lock()
	g.live[sess] = struct{}{}
	g.mu.Unlock()
	g.Metrics.opened(p.Transport)
	g.Hooks.Opened(info)
	return &Live{Session: sess, info: info, release: release, g: g}, nil
}

// Serve runs the session to its end under the shared bounds plus the
// transport's own guard (nil for none), then audits the close, updates the
// metrics and releases the cap slot. It returns the close reason.
func (l *Live) Serve(extra func() string) string {
	g := l.g
	b := g.Bounds()
	reason := l.Run(RunParams{
		Idle: b.Idle, Max: b.Max, Every: g.GuardEvery,
		Guard: func() string {
			if g.Enabled != nil && !g.Enabled() {
				return ReasonFeatureOff
			}
			if extra != nil {
				return extra()
			}
			return ""
		},
	})
	// Audit first, then count, then free the slot: once a cap slot is free the
	// session's close is already on the record (callers that wait for
	// Limiter.InUse() == 0 can rely on it).
	g.Hooks.Closed(l.info, reason, l.BytesIn(), l.BytesOut(), time.Since(l.Started()))
	g.Metrics.ended(l.info.Transport, reason)
	g.mu.Lock()
	delete(g.live, l.Session)
	g.mu.Unlock()
	l.release()
	return reason
}

// Shutdown closes every live session (ReasonShutdown) and refuses new ones.
func (g *Gateway) Shutdown() {
	g.mu.Lock()
	g.closed = true
	live := make([]*Session, 0, len(g.live))
	for s := range g.live {
		live = append(live, s)
	}
	g.mu.Unlock()
	for _, s := range live {
		s.Close(ReasonShutdown)
	}
}
