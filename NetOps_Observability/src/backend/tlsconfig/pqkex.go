// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tlsconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"time"
)

// pqkex.go — the post-quantum key-exchange break-glass and its posture.
//
// Hybrid ML-KEM key exchange is ON by default on every TLS 1.3 handshake this
// package configures (policy.go). The only way to turn it off is the TAC-only
// break-glass below, for a peer whose TLS stack mishandles the larger hybrid
// ClientHello (a middlebox or an old server that drops a >1 KB first flight).
// It is deliberately NOT a customer switch: features without a licence are
// always on, and customers never edit .env. Whatever the mechanism — this knob,
// GODEBUG, FIPS mode — the effective result is measured (KexPostureNow) so a
// box running classical-only is visible in the logs and on /metrics, never
// silent.

// PQKexEnv names the TAC-only break-glass variable. Values (case-insensitive):
//
//	unset / "hybrid"  hybrids offered (the default)
//	"deferred"        classical groups only (X25519, P-256, P-384)
//
// Any other value is a typo and fails CLOSED to the secure default (hybrids
// stay ON), reported as Invalid. Rationale: the knob can only ever weaken key
// exchange, so a mistyped value must not silently downgrade; and refusing to
// boot over a break-glass typo would turn a TAC mistake into an outage of the
// whole API. Invalid is logged at WARN and exported, so the typo is seen.
const PQKexEnv = "TLS_PQ_KEX"

// PQKexMode is the parsed value of PQKexEnv.
type PQKexMode string

const (
	// PQKexHybrid offers the ML-KEM hybrids ahead of the classical groups.
	PQKexHybrid PQKexMode = "hybrid"
	// PQKexDeferred offers the classical groups only (TAC break-glass).
	PQKexDeferred PQKexMode = "deferred"
)

// pqKexRawMax bounds the raw value we keep for reporting (it is echoed in a log
// line; an env var is operator input like any other).
const pqKexRawMax = 32

// pqKexSetting is the knob as read: the effective mode, the raw value (bounded)
// and whether the raw value was unrecognised.
type pqKexSetting struct {
	mode    PQKexMode
	raw     string
	invalid bool
}

// readPQKexSetting parses PQKexEnv through getenv (injected so tests need no
// process environment).
func readPQKexSetting(getenv func(string) string) pqKexSetting {
	raw := strings.TrimSpace(getenv(PQKexEnv))
	if len(raw) > pqKexRawMax {
		raw = raw[:pqKexRawMax]
	}
	switch PQKexMode(strings.ToLower(raw)) {
	case "", PQKexHybrid:
		return pqKexSetting{mode: PQKexHybrid, raw: raw}
	case PQKexDeferred:
		return pqKexSetting{mode: PQKexDeferred, raw: raw}
	default:
		return pqKexSetting{mode: PQKexHybrid, raw: raw, invalid: true}
	}
}

// KexPosture is the measured key-exchange posture of this process.
type KexPosture struct {
	// Mode is the effective knob mode (an invalid value reads as PQKexHybrid).
	Mode PQKexMode
	// Raw is the PQKexEnv value as set (trimmed, bounded); empty when unset.
	Raw string
	// Invalid reports that PQKexEnv held an unrecognised value (ignored).
	Invalid bool
	// Offered is the group list a TLS 1.3 ClientHello built from this package's
	// policy ACTUALLY carries — measured from Go's own handshake code, so it
	// already reflects GODEBUG (tlsmlkem/tlssecpmlkem) and FIPS 140-3 mode.
	Offered []tls.CurveID
	// Hybrid reports whether Offered contains at least one ML-KEM hybrid.
	Hybrid bool
	// ProbeErr is set when the measurement itself failed (Offered is then nil
	// and Hybrid false — reported as not-hybrid rather than assumed).
	ProbeErr error
}

// OfferedNames returns Offered as IANA-style names (Go's CurveID.String).
func (p KexPosture) OfferedNames() []string {
	out := make([]string, 0, len(p.Offered))
	for _, g := range p.Offered {
		out = append(out, g.String())
	}
	return out
}

// KexPostureNow reads PQKexEnv and measures the groups this package's policy
// offers on a TLS 1.3 ClientHello. It is cheap (one in-memory ClientHello, no
// network) but not free: callers compute it once at startup.
func KexPostureNow(getenv func(string) string) KexPosture {
	set := readPQKexSetting(getenv)
	p := KexPosture{Mode: set.mode, Raw: set.raw, Invalid: set.invalid}
	cfg := baseConfig()
	cfg.CurvePreferences = curvesFor(set.mode)
	offered, err := offeredGroups(cfg)
	if err != nil {
		p.ProbeErr = err
		return p
	}
	p.Offered = offered
	p.Hybrid = slices.ContainsFunc(offered, isHybridGroup)
	return p
}

// isHybridGroup reports whether g is one of the ML-KEM hybrids.
func isHybridGroup(g tls.CurveID) bool {
	return slices.Contains(hybridGroups(), g)
}

// offeredGroups drives the client half of a handshake over an in-memory pipe and
// captures the supported_groups extension of its ClientHello at the server half,
// which then aborts. No certificate, key or network is involved.
func offeredGroups(clientBase *tls.Config) ([]tls.CurveID, error) {
	const probeTimeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }() // in-memory pipe: Close cannot fail meaningfully
	defer func() { _ = c2.Close() }()
	deadline := time.Now().Add(probeTimeout)
	if err := c1.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := c2.SetDeadline(deadline); err != nil {
		return nil, err
	}

	// errHelloCaptured aborts the server half once the ClientHello is read.
	errHelloCaptured := errors.New("tlsconfig: kex posture probe captured the ClientHello")
	got := make(chan []tls.CurveID, 1)
	srvCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			got <- slices.Clone(h.SupportedCurves)
			return nil, errHelloCaptured
		},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The server half exists only to read the ClientHello; its handshake
		// error is errHelloCaptured by design (or a pipe error, surfaced below
		// as "no ClientHello captured").
		_ = tls.Server(c1, srvCfg).HandshakeContext(ctx)
		_ = c1.Close()
	}()

	cliCfg := clientBase.Clone()
	cliCfg.MinVersion = tls.VersionTLS13
	cliCfg.ServerName = "kex-posture.invalid"
	cliCfg.RootCAs = x509.NewCertPool() // never reached: the server aborts at the hello
	// The client half fails by design (the server aborts); the capture is the result.
	_ = tls.Client(c2, cliCfg).HandshakeContext(ctx)
	_ = c2.Close()
	<-done

	select {
	case groups := <-got:
		return groups, nil
	default:
		return nil, errors.New("tlsconfig: kex posture probe: no ClientHello captured")
	}
}
