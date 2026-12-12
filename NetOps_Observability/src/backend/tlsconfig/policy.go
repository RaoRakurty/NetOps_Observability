// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package tlsconfig is the single source of transport-security policy for the
// platform (#18). Every TLS server and client — the API ingress, internal
// service-to-service mTLS, and the API's clients to OpenSearch/ClickHouse/
// VictoriaMetrics/correlation — builds its *tls.Config here, so secure defaults
// and trust handling live in exactly one auditable place instead of being
// re-derived (and weakened) per call site.
//
// Design tenets (see docs/design/tls-architecture.md):
//   - TLS 1.3-first; 1.2 permitted with an AEAD+ECDHE-only cipher list; 1.0/1.1
//     never. The floor is enforced here, not per caller.
//   - Post-quantum hybrid key exchange (ML-KEM + ECDH) preferred on every TLS 1.3
//     handshake, classical groups kept as the fallback; TAC-only break-glass
//     TLS_PQ_KEX=deferred, measured and exported (pqkex.go).
//   - Explicit trust roots only — never the OS pool for internal mTLS, never
//     InsecureSkipVerify. Hostname/SAN verification is always on.
//   - Fail closed: a missing/*un*loadable cert or trust bundle is a construction
//     error the caller must surface (refuse to start), never a silent downgrade.
//   - Stdlib only (crypto/tls, crypto/x509) — no new dependency.
package tlsconfig

import (
	"crypto/tls"
	"os"
)

// MinVersion is the hard protocol floor. TLS 1.3 is negotiated automatically when
// both peers support it; 1.2 is the lowest we will ever speak. 1.0/1.1 are never
// permitted (they are not even reachable below this floor).
const MinVersion uint16 = tls.VersionTLS12

// secureCipherSuites is the curated TLS 1.2 cipher list: ECDHE key exchange
// (perfect forward secrecy) with AEAD ciphers only. No CBC (Lucky13/padding
// oracles), no static-RSA key exchange (no PFS), no RC4/3DES. TLS 1.3 cipher
// suites are not configurable in Go's stdlib and are all strong, so this list
// only affects a 1.2 handshake.
func secureCipherSuites() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	}
}

// hybridGroups are the post-quantum hybrid key exchanges (ML-KEM combined with a
// classical ECDH share, so the session stays at least as strong as the classical
// group even if ML-KEM were broken). They are TLS 1.3-only: Go strips them from a
// TLS 1.2 handshake, so a 1.2 peer is unaffected. SecP384r1MLKEM1024 is the
// CNSA 2.0-aligned hybrid (ML-KEM-1024 + P-384); a CNSA-only profile is later
// work — here it is simply offered.
func hybridGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

// classicalGroups are the classical ECDH groups: X25519 and the NIST P-curves
// P-256 and P-384. They stay in every policy as the fallback for peers that do not
// speak a hybrid (hybrid-PREFERRED, never hybrid-only). This is a SET, not a
// ranking. The negotiated classical group is chosen by Go's order (see
// secureCurves), and since Go 1.26.12 that order puts P-384 first.
func classicalGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
}

// secureCurves is the key-exchange policy every config built here carries:
// the ML-KEM hybrids plus the classical fallback, or the classical groups alone
// when TAC has deferred post-quantum key exchange (TLS_PQ_KEX=deferred, see
// pqkex.go). The env is read on every build, so all configs in one process agree.
//
// ORDER IS NOT A PREFERENCE. Go 1.26 ignores the order of CurvePreferences
// (crypto/tls common.go: "The order of the list is ignored"): the list is only an
// allow-list intersected with Go's own default set, and the choice follows Go's
// fixed internal order. As a TLS 1.3 SERVER Go picks, among groups both sides
// support, a PQ hybrid first (even at the cost of a HelloRetryRequest), then one
// the client already sent a key share for, then its fixed order. As a CLIENT it
// sends a key share for the first group in that order, and for X25519MLKEM768 it
// also sends a standalone X25519 fallback share (we set CurvePreferences
// explicitly, so Go's default-only P-384 fallback share does not apply).
//
// Go 1.26.12 CHANGED THE CLASSICAL ORDER (crypto/tls defaults.go,
// GODEBUG tlsdemote256ecc). Up to 1.26.11 it was X25519, P-256, P-384, P-521.
// From 1.26.12 it is P-384, P-521, X25519, P-256, so the order we inherit is
// X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, X25519, P-256.
// Hybrid mode is unaffected because X25519MLKEM768 still comes first. With
// TLS_PQ_KEX=deferred, a TLS 1.3 handshake between two of our endpoints now
// negotiates P-384 instead of X25519, and a TLS 1.2 handshake does the same. We
// leave Go's choice alone on purpose. Setting the order back would need
// GODEBUG=tlsdemote256ecc=0, which applies to the whole process and undoes an
// upstream hardening for every TLS client in the binary, including the ones
// tlsconfig does not build. P-384 is the stronger classical group, and the
// deferred guarantee was never "X25519": it is "no ML-KEM group, and every
// classical peer still connects". The tests check exactly that.
//
// Two consequences worth knowing (verified against Go 1.26 crypto/tls):
//   - Because the list is intersected with Go's default set, GODEBUG=tlsmlkem=0
//     (or tlssecpmlkem=0) STILL strips hybrids even though we set the list
//     explicitly. KexPostureNow reports that, so it can never hide.
//   - Under FIPS 140-3 mode (GODEBUG=fips140=on|only) Go additionally drops
//     X25519 (not FIPS-approved) but keeps all three hybrids and P-256/P-384,
//     so a FIPS process still negotiates a hybrid by default.
func secureCurves() []tls.CurveID {
	return curvesFor(readPQKexSetting(os.Getenv).mode)
}

// curvesFor returns the group allow-list for one knob mode. Fresh slice per call
// so no caller can mutate another's policy.
func curvesFor(mode PQKexMode) []tls.CurveID {
	if mode == PQKexDeferred {
		return classicalGroups()
	}
	return append(hybridGroups(), classicalGroups()...)
}

// baseConfig returns a *tls.Config carrying the shared hardened policy. Server
// and client builders layer trust + identity on top.
func baseConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       MinVersion,
		CipherSuites:     secureCipherSuites(),
		CurvePreferences: secureCurves(),
		// TLS 1.2 renegotiation is a footgun (CVE-2009-3555 class); never allow it.
		Renegotiation: tls.RenegotiateNever,
	}
}
