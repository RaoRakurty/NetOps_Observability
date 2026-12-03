// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"context"
	"crypto/x509"
	"errors"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/tlsconfig"
)

func get(t *testing.T, c *http.Client, url string) error {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func caCfg(cas ...*testCA) Config {
	c := Config{Mode: ModeDirect}
	for _, ca := range cas {
		c.CAs = append(c.CAs, TrustedCA{PEM: pemOf(ca.cert), Label: ca.cert.Subject.CommonName})
	}
	return c
}

// Pool composition: the inspection CA is ADDED to the platform store — a
// server signed by a "public" CA in the system pool keeps working, and the
// inspected server starts working — and the change applies LIVE to a client
// that already exists.
func TestPoolIsSystemPlusInspectionCAsAndReloadsLive(t *testing.T) {
	public := validCA(t, "Public Root", "Public CA Inc", nil)
	pubLeaf, pubKey := mkLeaf(t, public, "127.0.0.1")
	pubSrv := tlsServer(t, pubLeaf, pubKey)
	insp := newInspection(t, "127.0.0.1")

	system := func() (*x509.CertPool, error) {
		p := x509.NewCertPool()
		p.AddCert(public.cert)
		return p, nil
	}
	m := NewManager(Options{SystemRoots: system})
	c := m.Client(5*time.Second, Open("test"))

	if err := get(t, c, pubSrv.URL); err != nil {
		t.Fatalf("a system-pool server must verify: %v", err)
	}
	err := get(t, c, insp.srv.URL)
	if Classify(err) != KindTLSUntrusted {
		t.Fatalf("before trusting, the inspected server must be untrusted; got %v (%s)", err, Classify(err))
	}
	if Explain(err) != UntrustedMessage {
		t.Fatalf("the shared sentence: %q", Explain(err))
	}

	m.Apply(caCfg(insp.root))
	if err := get(t, c, insp.srv.URL); err != nil {
		t.Fatalf("after trusting the inspection root, the SAME client must verify (live reload): %v", err)
	}
	if err := get(t, c, pubSrv.URL); err != nil {
		t.Fatalf("the system pool must still be trusted (added, never replaced): %v", err)
	}

	m.Apply(caCfg()) // removed again
	if err := get(t, c, insp.srv.URL); Classify(err) != KindTLSUntrusted {
		t.Fatalf("after removal the inspected server must be untrusted again (idle connections closed): %v", err)
	}
}

// An intermediate is a usable trust anchor (the gateway usually withholds
// its root), and the installation's OUTBOUND_HTTPS_CA_FILE is added too.
func TestInstallCAFileAndIntermediateAnchor(t *testing.T) {
	insp := newInspection(t, "127.0.0.1")
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(path, []byte(pemOf(insp.inter.cert)), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewManager(Options{SystemRoots: emptyRoots, Env: EnvDefaults{CAFile: path}})
	if err := get(t, m.Client(5*time.Second, Open("t")), insp.srv.URL); err != nil {
		t.Fatalf("installation CA file must be trusted: %v", err)
	}
	st := m.Status()
	if len(st.InstallCAs) != 1 || st.InstallCAs[0].SubjectCN != "Versa Intermediate CA" || st.InstallCAError != "" {
		t.Fatalf("status: %+v", st)
	}
	bad := NewManager(Options{SystemRoots: emptyRoots, Env: EnvDefaults{CAFile: filepath.Join(dir, "missing.pem")}})
	if bad.Status().InstallCAError != "unreadable" {
		t.Fatal("an unreadable install CA file must be reported")
	}
}

// Proxy selection over the shared transport: requests tunnel through the
// configured proxy (with credentials), a no-proxy entry bypasses it, and a
// switch applies live.
func TestTransportUsesProxyAndNoProxyLive(t *testing.T) {
	insp := newInspection(t, "www.cisco.com")
	proxy := newConnectProxy(t, insp.addr)
	m := NewManager(Options{SystemRoots: emptyRoots})
	m.Apply(Config{Mode: ModeManual, ProxyURL: proxy.url(), ProxyUsername: "svc", ProxyPassword: "pw", CAs: caCfg(insp.inter).CAs})
	c := m.Client(5*time.Second, Open("t"))
	if err := get(t, c, "https://www.cisco.com/"); err != nil {
		t.Fatalf("through the proxy with the inspection CA: %v", err)
	}
	seen := proxy.seen()
	if len(seen) != 1 || seen[0] != "www.cisco.com:443" {
		t.Fatalf("proxy saw %v", seen)
	}
	if !strings.HasPrefix(proxy.auth[0], "Basic ") {
		t.Fatal("proxy credentials were not sent")
	}
	// No-proxy for cisco.com: the request now goes direct (and fails to
	// resolve or connect — what matters is that the proxy did NOT see it).
	cfg := m.current().cfg
	cfg.NoProxy = []string{"cisco.com"}
	m.Apply(cfg)
	_ = get(t, c, "https://www.cisco.com/") // #nosec G104 -- the direct attempt is expected to fail in a sandbox
	if n := len(proxy.seen()); n != 1 {
		t.Fatalf("a no-proxy host reached the proxy (%d CONNECTs)", n)
	}
}

// The guarded profile keeps safehttp's protections: a direct dial to a
// private address is refused, a proxied request whose target is a private
// IP is refused before it reaches the proxy, and the dial TO the proxy
// (on 127.0.0.1 here) is allowed.
func TestGuardedProfileKeepsSSRFGuard(t *testing.T) {
	t.Setenv("SSRF_ALLOW_PRIVATE", "")
	t.Setenv("SSRF_ALLOWED_HOSTS", "")
	insp := newInspection(t, "127.0.0.1")
	m := NewManager(Options{SystemRoots: emptyRoots})
	m.Apply(caCfg(insp.root))
	c := m.Client(5*time.Second, Guarded())
	if err := get(t, c, insp.srv.URL); err == nil || Classify(err) != KindBlocked {
		t.Fatalf("a direct dial to 127.0.0.1 must be refused by the SSRF guard: %v", err)
	}

	host := newInspection(t, "inspected.invalid")
	proxy := newConnectProxy(t, host.addr)
	cfg := caCfg(host.inter)
	cfg.Mode, cfg.ProxyURL = ModeManual, proxy.url()
	m.Apply(cfg)
	if err := get(t, c, "https://inspected.invalid/"); err != nil {
		t.Fatalf("the dial to the proxy itself must be exempt from the guard: %v", err)
	}
	// A target IP literal in a private range always goes direct (never to
	// the proxy) and is then refused by the dial guard.
	if err := get(t, c, "https://10.11.12.13/"); err == nil {
		t.Fatal("a private target must be refused")
	}
	for _, s := range proxy.seen() {
		if strings.HasPrefix(s, "10.") {
			t.Fatalf("a private target reached the proxy: %v", proxy.seen())
		}
	}
	// The target screen itself, for a public-looking name resolving private
	// (simulated through the guard function directly).
	if err := Guarded().TargetGuard("127.0.0.1"); err == nil {
		t.Fatal("the target screen must refuse a loopback target")
	}
}

// NEVER INSECURE: every transport the layer builds verifies, and no
// non-test file in this package sets InsecureSkipVerify.
func TestNeverInsecure(t *testing.T) {
	m := NewManager(Options{SystemRoots: emptyRoots})
	for _, p := range []Profile{Guarded(), Open("a"), Open("b")} {
		tr := m.current().transport(p)
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs == nil {
			t.Fatalf("profile %s: insecure or unrooted TLS config", p.Name)
		}
	}
	if m.TLSClientConfig("smtp.example.com").InsecureSkipVerify {
		t.Fatal("TLSClientConfig must verify")
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) // #nosec G304 -- this package's own sources
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			code := line
			if j := strings.Index(code, "//"); j >= 0 {
				code = code[:j]
			}
			if strings.Contains(code, "InsecureSkipVerify") {
				t.Fatalf("%s:%d sets InsecureSkipVerify — certificate verification is never disabled here", f, i+1)
			}
		}
	}
}

// The inspection CAs reach OUTBOUND connections only: internal service TLS
// (tlsconfig over the mesh bundle) does not trust them, and neither tlsconfig
// nor internalca imports this package.
func TestInternalMTLSTrustUnchanged(t *testing.T) {
	insp := newInspection(t, "127.0.0.1")
	m := NewManager(Options{SystemRoots: emptyRoots})
	m.Apply(caCfg(insp.root))
	if err := get(t, m.Client(5*time.Second, Open("t")), insp.srv.URL); err != nil {
		t.Fatalf("outbound must trust the inspection root: %v", err)
	}
	mesh := validCA(t, "Correlix Internal CA", "Correlix", nil)
	bundleFile := filepath.Join(t.TempDir(), "mesh.pem")
	if err := os.WriteFile(bundleFile, []byte(pemOf(mesh.cert)), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := tlsconfig.LoadTrustBundle(bundleFile)
	if err != nil {
		t.Fatalf("load mesh bundle: %v", err)
	}
	tr, err := tlsconfig.HTTPTransport(tlsconfig.ClientOptions{RootCAs: bundle})
	if err != nil {
		t.Fatal(err)
	}
	internal := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	err = get(t, internal, insp.srv.URL)
	var ua x509.UnknownAuthorityError
	if err == nil || (!errors.As(err, &ua) && Classify(err) != KindTLSUntrusted) {
		t.Fatalf("internal mTLS must NOT trust an outbound inspection CA; got %v", err)
	}
	for _, dir := range []string{"../../tlsconfig", "../../internalca"} {
		files, gerr := filepath.Glob(filepath.Join(dir, "*.go"))
		if gerr != nil || len(files) == 0 {
			t.Fatalf("no Go files under %s: %v", dir, gerr)
		}
		for _, name := range files {
			f, perr := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
			if perr != nil {
				t.Fatalf("parse %s: %v", name, perr)
			}
			for _, imp := range f.Imports {
				if strings.Contains(imp.Path.Value, "internal/egress") {
					t.Fatalf("%s imports internal/egress — internal trust must stay separate from outbound trust", name)
				}
			}
		}
	}
}

// A CONNECT the proxy refuses is named as a proxy failure (net/http reports
// only the bare status text), so every feature status maps it to the shared
// proxy sentence.
func TestProxyRefusalIsNamed(t *testing.T) {
	insp := newInspection(t, "www.cisco.com")
	proxy := newConnectProxy(t, insp.addr)
	proxy.status = http.StatusProxyAuthRequired
	m := NewManager(Options{SystemRoots: emptyRoots})
	m.Apply(Config{Mode: ModeManual, ProxyURL: proxy.url()})
	err := get(t, m.Client(5*time.Second, Open("t")), "https://www.cisco.com/")
	var pre *ProxyRefusedError
	if !errors.As(err, &pre) || Classify(err) != KindProxy || Explain(err) != ProxyMessage {
		t.Fatalf("a refused CONNECT must classify as a proxy failure: %v (%s)", err, Classify(err))
	}
}
