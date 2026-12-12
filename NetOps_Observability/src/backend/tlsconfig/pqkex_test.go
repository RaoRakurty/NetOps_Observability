// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tlsconfig

import (
	"crypto/fips140"
	"crypto/tls"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// pqkex_test.go — post-quantum hybrid key exchange, proven on the wire: every
// case drives a real in-memory handshake against a server built by ServerConfig
// and asserts the NEGOTIATED group (ConnectionState().CurveID), not just the
// configured list. None of these tests is parallel: they set process env
// (TLS_PQ_KEX, GODEBUG) via t.Setenv.

// pqFixture is a server built through ServerConfig under the CURRENT env plus
// the trust needed for raw (non-tlsconfig) clients to verify it.
type pqFixture struct {
	server *tls.Config
	bundle *TrustBundle
}

func newPQFixture(t *testing.T) pqFixture {
	t.Helper()
	ca := newTestCA(t)
	sc := serverCfg(t, ca, ServerOptions{}, "server", leafOpts{dns: []string{"localhost"}})
	bundle, err := LoadTrustBundle(ca.bundlePath())
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	return pqFixture{server: sc, bundle: bundle}
}

// rawClient is a peer NOT built by tlsconfig, restricted to exactly `groups`
// (nil = Go's defaults) and the given max version (0 = TLS 1.3).
func (f pqFixture) rawClient(groups []tls.CurveID, maxVersion uint16) *tls.Config {
	return &tls.Config{
		RootCAs:          f.bundle.Pool(),
		ServerName:       "localhost",
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       maxVersion,
		CurvePreferences: groups,
	}
}

func (f pqFixture) ourClient(t *testing.T) *tls.Config {
	t.Helper()
	cc, err := ClientConfig(ClientOptions{RootCAs: f.bundle, ServerName: "localhost"})
	if err != nil {
		t.Fatalf("ClientConfig: %v", err)
	}
	return cc
}

// mustNegotiate handshakes and asserts the version and group.
func mustNegotiate(t *testing.T, server, client *tls.Config, wantVersion uint16, wantGroup tls.CurveID) {
	t.Helper()
	cs, ce, se := handshakeState(server, client)
	if ce != nil || se != nil {
		t.Fatalf("handshake failed: client=%v server=%v", ce, se)
	}
	if cs.Version != wantVersion {
		t.Errorf("version = %x, want %x", cs.Version, wantVersion)
	}
	if cs.CurveID != wantGroup {
		t.Errorf("negotiated group = %v, want %v", cs.CurveID, wantGroup)
	}
}

// mustNegotiateClassical asserts a TLS 1.3 handshake that settles on one of
// classicalGroups() and therefore on no hybrid.
func mustNegotiateClassical(t *testing.T, server, client *tls.Config) {
	t.Helper()
	cs, ce, se := handshakeState(server, client)
	if ce != nil || se != nil {
		t.Fatalf("handshake failed: client=%v server=%v", ce, se)
	}
	if cs.Version != tls.VersionTLS13 {
		t.Errorf("version = %x, want TLS 1.3", cs.Version)
	}
	if !slices.Contains(classicalGroups(), cs.CurveID) || slices.Contains(hybridGroups(), cs.CurveID) {
		t.Errorf("negotiated group = %v, want a classical group from %v", cs.CurveID, classicalGroups())
	}
}

func classicalOnly(groups []tls.CurveID) bool {
	return !slices.ContainsFunc(groups, isHybridGroup)
}

// Default policy: our client ↔ our server is X25519MLKEM768 on TLS 1.3.
func TestPQHybridNegotiatedByDefault(t *testing.T) {
	t.Setenv(PQKexEnv, "")
	f := newPQFixture(t)
	mustNegotiate(t, f.server, f.ourClient(t), tls.VersionTLS13, tls.X25519MLKEM768)
}

// A Go-default client (what most modern peers look like) also lands on the hybrid.
func TestPQGoDefaultClientNegotiatesHybrid(t *testing.T) {
	t.Setenv(PQKexEnv, "")
	f := newPQFixture(t)
	mustNegotiate(t, f.server, f.rawClient(nil, 0), tls.VersionTLS13, tls.X25519MLKEM768)
}

// Each hybrid is individually accepted: a client offering ONLY that group gets it
// (SecP384r1MLKEM1024 is the CNSA 2.0-aligned one, D2).
func TestPQEachHybridAcceptedAlone(t *testing.T) {
	t.Setenv(PQKexEnv, "")
	f := newPQFixture(t)
	for _, g := range hybridGroups() {
		t.Run(g.String(), func(t *testing.T) {
			mustNegotiate(t, f.server, f.rawClient([]tls.CurveID{g}, 0), tls.VersionTLS13, g)
		})
	}
}

// Hybrid-PREFERRED, not hybrid-only (D1): a classical-only TLS 1.3 client still
// connects, on the classical group it offered.
func TestPQClassicalOnlyClientStillConnects(t *testing.T) {
	t.Setenv(PQKexEnv, "")
	f := newPQFixture(t)
	for _, g := range classicalGroups() {
		t.Run(g.String(), func(t *testing.T) {
			mustNegotiate(t, f.server, f.rawClient([]tls.CurveID{g}, 0), tls.VersionTLS13, g)
		})
	}
}

// The hybrids are TLS 1.3-only: a TLS 1.2 client is unaffected and negotiates a
// classical ECDHE group.
func TestPQTLS12ClientUsesClassicalGroup(t *testing.T) {
	t.Setenv(PQKexEnv, "")
	f := newPQFixture(t)
	cs, ce, se := handshakeState(f.server, f.rawClient(nil, tls.VersionTLS12))
	if ce != nil || se != nil {
		t.Fatalf("TLS 1.2 handshake failed: client=%v server=%v", ce, se)
	}
	if cs.Version != tls.VersionTLS12 {
		t.Fatalf("version = %x, want TLS 1.2", cs.Version)
	}
	if !slices.Contains(classicalGroups(), cs.CurveID) {
		t.Errorf("TLS 1.2 negotiated %v, want one of the classical groups %v", cs.CurveID, classicalGroups())
	}
}

// TAC break-glass: TLS_PQ_KEX=deferred removes all three hybrids from the policy;
// a hybrid-only client is then refused and a classical client still connects.
// Case-insensitive so Google's "DEFERRED" spelling works too.
func TestPQDeferredRemovesHybrids(t *testing.T) {
	for _, v := range []string{"deferred", "DEFERRED", "  Deferred "} {
		t.Run(strings.TrimSpace(v), func(t *testing.T) {
			t.Setenv(PQKexEnv, v)
			if got := secureCurves(); !slices.Equal(got, classicalGroups()) {
				t.Fatalf("deferred policy = %v, want classical only %v", got, classicalGroups())
			}
			f := newPQFixture(t)
			for _, g := range hybridGroups() {
				if _, ce, _ := handshakeState(f.server, f.rawClient([]tls.CurveID{g}, 0)); ce == nil {
					t.Errorf("deferred server accepted a %v-only client; hybrids must be gone", g)
				}
			}
			// Deferred means classical, not a particular classical group: Go
			// ignores CurvePreferences order and picks by its own (policy.go
			// secureCurves). That was X25519 up to go1.26.11 and is P-384
			// from go1.26.12 (tlsdemote256ecc). Assert the guarantee, which is
			// a classical group from our set and never a hybrid, not Go's
			// internal ranking.
			mustNegotiateClassical(t, f.server, f.ourClient(t))
			// A hybrid-capable peer falls back to classical rather than failing.
			mustNegotiateClassical(t, f.server, f.rawClient(nil, 0))
			// Every classical group in our set is still accepted on its own.
			for _, g := range classicalGroups() {
				mustNegotiate(t, f.server, f.rawClient([]tls.CurveID{g}, 0), tls.VersionTLS13, g)
			}
		})
	}
}

// A garbage knob value fails CLOSED to the secure default: hybrids stay ON and
// the value is reported Invalid (logged + exported by the caller). See PQKexEnv
// for why this is neither a downgrade nor a refusal to boot.
func TestPQInvalidKnobFailsClosedToHybrid(t *testing.T) {
	for _, v := range []string{"defered", "off", "0", "false", "classical", strings.Repeat("x", 200)} {
		t.Run(v[:min(len(v), 12)], func(t *testing.T) {
			t.Setenv(PQKexEnv, v)
			set := readPQKexSetting(os.Getenv)
			if set.mode != PQKexHybrid || !set.invalid {
				t.Fatalf("%q parsed as mode=%q invalid=%v, want hybrid + invalid", v, set.mode, set.invalid)
			}
			if len(set.raw) > pqKexRawMax {
				t.Errorf("raw value not bounded: %d bytes", len(set.raw))
			}
			f := newPQFixture(t)
			mustNegotiate(t, f.server, f.ourClient(t), tls.VersionTLS13, tls.X25519MLKEM768)
			p := KexPostureNow(os.Getenv)
			if !p.Invalid || !p.Hybrid || p.Mode != PQKexHybrid {
				t.Errorf("posture = %+v, want Invalid, Hybrid, mode hybrid", p)
			}
		})
	}
	// The explicit default spelling is valid, not "invalid".
	t.Setenv(PQKexEnv, "HYBRID")
	if set := readPQKexSetting(os.Getenv); set.invalid || set.mode != PQKexHybrid {
		t.Errorf("HYBRID parsed as %+v", set)
	}
}

// The posture measures the ClientHello Go actually builds from our policy.
func TestKexPostureMeasuresOfferedGroups(t *testing.T) {
	t.Setenv(PQKexEnv, "")
	p := KexPostureNow(os.Getenv)
	if p.ProbeErr != nil {
		t.Fatalf("probe: %v", p.ProbeErr)
	}
	want := curvesFor(PQKexHybrid)
	if !slices.Equal(sortedGroups(p.Offered), sortedGroups(want)) {
		t.Errorf("offered = %v, want %v", p.Offered, want)
	}
	if !p.Hybrid || p.Invalid || p.Mode != PQKexHybrid || p.Raw != "" {
		t.Errorf("default posture = %+v", p)
	}
	if names := p.OfferedNames(); !slices.Contains(names, "X25519MLKEM768") {
		t.Errorf("OfferedNames = %v, want X25519MLKEM768 present", names)
	}

	t.Setenv(PQKexEnv, "deferred")
	p = KexPostureNow(os.Getenv)
	if p.ProbeErr != nil || p.Hybrid || p.Mode != PQKexDeferred || !classicalOnly(p.Offered) || len(p.Offered) == 0 {
		t.Errorf("deferred posture = %+v, want classical-only offer", p)
	}
}

// GODEBUG=tlsmlkem=0 STILL strips hybrids even though we set CurvePreferences
// explicitly (Go intersects our list with its GODEBUG-adjusted default set).
// The posture must see it — a classical-only box can never hide behind GODEBUG.
func TestKexPostureSeesGODEBUG(t *testing.T) {
	t.Setenv(PQKexEnv, "")

	t.Setenv("GODEBUG", "tlsmlkem=0")
	p := KexPostureNow(os.Getenv)
	if p.ProbeErr != nil || p.Hybrid || p.Mode != PQKexHybrid || !classicalOnly(p.Offered) {
		t.Errorf("tlsmlkem=0 posture = %+v, want mode hybrid but nothing hybrid offered", p)
	}
	f := newPQFixture(t)
	if _, ce, _ := handshakeState(f.server, f.rawClient([]tls.CurveID{tls.X25519MLKEM768}, 0)); ce == nil {
		t.Error("with GODEBUG=tlsmlkem=0 a hybrid-only client must be refused")
	}

	t.Setenv("GODEBUG", "tlssecpmlkem=0")
	p = KexPostureNow(os.Getenv)
	if !p.Hybrid || !slices.Contains(p.Offered, tls.X25519MLKEM768) ||
		slices.Contains(p.Offered, tls.SecP256r1MLKEM768) || slices.Contains(p.Offered, tls.SecP384r1MLKEM1024) {
		t.Errorf("tlssecpmlkem=0 offered = %v, want X25519MLKEM768 without the SecP hybrids", p.Offered)
	}
}

func sortedGroups(g []tls.CurveID) []tls.CurveID {
	out := slices.Clone(g)
	slices.Sort(out)
	return out
}

// fipsChildEnv marks the re-executed test binary that runs under FIPS mode.
const fipsChildEnv = "TLSCONFIG_PQ_FIPS_CHILD"

// FIPS 140-3 mode is a process-start setting (GODEBUG=fips140 is read at init),
// so it is proven in a child process. Under fips140=on and =only the policy must
// still build, still negotiate a hybrid by default, and Go must have dropped the
// non-approved X25519 — the repo ships no FIPS build today, but this keeps the
// change from breaking one.
func TestPQUnderFIPSMode(t *testing.T) {
	if os.Getenv(fipsChildEnv) != "" {
		t.Skip("parent-only")
	}
	if testing.Short() {
		t.Skip("re-executes the test binary")
	}
	for _, mode := range []string{"on", "only"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestPQFIPSChild$", "-test.count=1", "-test.v")
			cmd.Env = append(os.Environ(), fipsChildEnv+"=1", "GODEBUG=fips140="+mode, PQKexEnv+"=")
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "--- PASS: TestPQFIPSChild") {
				t.Fatalf("fips140=%s child failed: %v\n%s", mode, err, out)
			}
		})
	}
}

// TestPQFIPSChild runs only inside TestPQUnderFIPSMode's child process.
func TestPQFIPSChild(t *testing.T) {
	if os.Getenv(fipsChildEnv) == "" {
		t.Skip("child-only: run via TestPQUnderFIPSMode")
	}
	if !fips140.Enabled() {
		t.Fatal("child expected FIPS 140-3 mode to be enabled")
	}
	f := newPQFixture(t)
	mustNegotiate(t, f.server, f.ourClient(t), tls.VersionTLS13, tls.X25519MLKEM768)
	mustNegotiate(t, f.server, f.rawClient([]tls.CurveID{tls.SecP384r1MLKEM1024}, 0), tls.VersionTLS13, tls.SecP384r1MLKEM1024)
	p := KexPostureNow(os.Getenv)
	if p.ProbeErr != nil || !p.Hybrid {
		t.Fatalf("FIPS posture = %+v, want hybrid offered", p)
	}
	if slices.Contains(p.Offered, tls.X25519) {
		t.Errorf("FIPS mode offered non-approved X25519: %v", p.Offered)
	}
	for _, g := range hybridGroups() {
		if !slices.Contains(p.Offered, g) {
			t.Errorf("FIPS mode dropped hybrid %v: %v", g, p.Offered)
		}
	}
}
