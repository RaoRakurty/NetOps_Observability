// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func localLookup(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// The whole Test connection → Trust this CA flow, direct: untrusted with the
// PRESENTED chain and "TLS inspection detected" (a public host whose chain
// does not lead to a public CA, issuer Versa), trust the intermediate by
// fingerprint, then the same test succeeds and says the inspection CA
// verified it.
func TestProbeUntrustedThenTrustThenSuccess(t *testing.T) {
	insp := newInspection(t, "www.cisco.com")
	m := NewManager(Options{SystemRoots: emptyRoots})
	store := NewStore(StoreDeps{Load: memLoad(nil), Save: func(string, []byte) error { return nil }, OnChange: m.Apply})
	p := &Prober{M: m, Lookup: localLookup, Dial: redirectDial(insp.addr()), Timeout: 5 * time.Second}
	target := mustURL(t, "https://www.cisco.com")

	res := p.Probe(context.Background(), target)
	if res.OK || res.Kind != KindTLSUntrusted || res.Stage != "tls" {
		t.Fatalf("want an untrusted TLS result, got %+v", res)
	}
	if !res.InspectionDetected || res.InspectionVendor != "Versa Networks" {
		t.Fatalf("inspection must be detected and named: %+v", res)
	}
	if len(res.Chain) != 2 || res.Chain[1].SubjectCN != "Versa Intermediate CA" || res.Chain[1].IssuerOrg != "Versa Networks Inc" {
		t.Fatalf("presented chain: %+v", res.Chain)
	}
	if len(res.TrustCandidates) != 1 || res.TrustCandidates[0].SubjectCN != "Versa Intermediate CA" {
		t.Fatalf("trust candidates: %+v", res.TrustCandidates)
	}
	if !strings.HasPrefix(res.Message, "TLS inspection detected.") {
		t.Fatalf("message: %q", res.Message)
	}

	// A fingerprint that is not presented (the leaf, or garbage) is refused.
	if _, _, err := p.PresentedCA(context.Background(), target, res.Chain[0].FingerprintSHA256); !errors.Is(err, ErrNotPresented) {
		t.Fatalf("the leaf must not be trustable: %v", err)
	}
	if _, _, err := p.PresentedCA(context.Background(), target, "00:11"); !errors.Is(err, ErrNotPresented) {
		t.Fatal("a malformed fingerprint must be refused")
	}
	cert, _, err := p.PresentedCA(context.Background(), target, strings.ToLower(res.TrustCandidates[0].FingerprintSHA256))
	if err != nil {
		t.Fatalf("trust by fingerprint: %v", err)
	}
	if _, err := store.Update(false, func(cur Config) (Config, error) {
		return addCAs(cur, []*x509.Certificate{cert}, "lab gateway", "trust", "admin", time.Now())
	}); err != nil {
		t.Fatalf("save: %v", err)
	}

	ok := p.Probe(context.Background(), target)
	if !ok.OK || ok.Kind != KindOK || ok.TrustedBy != "inspection" || !ok.InspectionDetected {
		t.Fatalf("after trusting: %+v", ok)
	}
	if _, _, err := p.PresentedCA(context.Background(), target, res.TrustCandidates[0].FingerprintSHA256); err == nil {
		t.Fatal("an already-trusted destination has nothing to add")
	}
}

func TestProbeThroughProxyAndProxyFailures(t *testing.T) {
	insp := newInspection(t, "www.cisa.gov")
	proxy := newConnectProxy(t, insp.addr)
	m := NewManager(Options{SystemRoots: emptyRoots})
	m.Apply(Config{Mode: ModeManual, ProxyURL: proxy.url()})
	p := &Prober{M: m, Timeout: 5 * time.Second}
	target := mustURL(t, "https://www.cisa.gov")

	res := p.Probe(context.Background(), target)
	if res.Kind != KindTLSUntrusted || !res.InspectionDetected || res.ViaProxy == "" {
		t.Fatalf("through the proxy: %+v", res)
	}
	if s := proxy.seen(); len(s) != 1 || s[0] != "www.cisa.gov:443" {
		t.Fatalf("proxy saw %v", s)
	}

	proxy.status = http.StatusProxyAuthRequired
	res = p.Probe(context.Background(), target)
	if res.Kind != KindProxy || res.Stage != "proxy" || !strings.Contains(res.Message, "407") {
		t.Fatalf("407: %+v", res)
	}
	proxy.status = http.StatusForbidden
	if res = p.Probe(context.Background(), target); res.Kind != KindProxy || !strings.Contains(res.Message, "403") {
		t.Fatalf("403: %+v", res)
	}

	// Proxy unreachable.
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	_ = l.Close()
	m.Apply(Config{Mode: ModeManual, ProxyURL: "http://" + dead})
	if res = p.Probe(context.Background(), target); res.Kind != KindProxy || res.Stage != "proxy" {
		t.Fatalf("unreachable proxy: %+v", res)
	}
}

func TestProbeDNSAndTCPFailures(t *testing.T) {
	m := NewManager(Options{SystemRoots: emptyRoots})
	nx := &Prober{M: m, Timeout: 3 * time.Second, Lookup: func(context.Context, string) ([]net.IPAddr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "www.cisco.com", IsNotFound: true}
	}}
	if res := nx.Probe(context.Background(), mustURL(t, "https://www.cisco.com")); res.Kind != KindDNS || res.Stage != "dns" {
		t.Fatalf("dns: %+v", res)
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	_ = l.Close()
	refused := &Prober{M: m, Timeout: 3 * time.Second, Lookup: localLookup, Dial: redirectDial(dead)}
	if res := refused.Probe(context.Background(), mustURL(t, "https://www.cisco.com")); res.Kind != KindTCP || res.Stage != "tcp" {
		t.Fatalf("tcp: %+v", res)
	}
	guarded := &Prober{M: m, Timeout: 3 * time.Second, Lookup: localLookup, DialGuard: Guarded().DialGuard}
	t.Setenv("SSRF_ALLOW_PRIVATE", "")
	t.Setenv("SSRF_ALLOWED_HOSTS", "")
	if res := guarded.Probe(context.Background(), mustURL(t, "https://www.cisco.com")); res.Kind != KindBlocked {
		t.Fatalf("a name resolving to loopback must be refused by the guard: %+v", res)
	}
}

func TestCheckTestURLAllowlist(t *testing.T) {
	cat := Catalog([]Destination{{ID: "adv-x", Feature: FeatureAdvisories, URL: "https://advisories.vendor.example/feed"}})
	for raw, want := range map[string]bool{
		"https://www.cisco.com/":            true,
		"www.cisa.gov":                      true,
		"https://acme.service-now.com/api":  true,
		"https://advisories.vendor.example": true,
		"https://www.cisco.com:8443/":       false, // port 443 only
		"http://www.cisco.com/":             false,
		"https://10.0.0.5/":                 false,
		"https://169.254.169.254/":          false,
		"https://intranet.corp/":            false,
		"https://u:p@www.cisco.com/":        false,
		"https://evilservice-now.com/":      false,
	} {
		if _, got := CheckTestURL(raw, cat); got != want {
			t.Errorf("%s: allowed=%v, want %v", raw, got, want)
		}
	}
}

func TestClassifyText(t *testing.T) {
	for s, want := range map[string]Kind{
		`Get "https://x": tls: failed to verify certificate: x509: certificate signed by unknown authority`: KindTLSUntrusted,
		"proxyconnect tcp: dial tcp 10.0.0.1:3128: connect: connection refused":                             KindProxy,
		"dial tcp: lookup api.openai.com: no such host":                                                     KindDNS,
		"dial tcp 1.2.3.4:443: connect: connection refused":                                                 KindTCP,
		"safehttp: refusing to connect to non-public address 10.0.0.1 (SSRF guard)":                         KindBlocked,
		"x509: certificate is valid for a.example, not b.example":                                           KindTLSHostname,
		"":           KindOK,
		"status 500": KindOther,
	} {
		if got := ClassifyText(s); got != want {
			t.Errorf("%q: %s, want %s", s, got, want)
		}
	}
	if !strings.Contains(AnnotateText("sync failed: x509: certificate signed by unknown authority"), GUILocation) {
		t.Fatal("AnnotateText must add the shared sentence")
	}
	if AnnotateText("status 500") != "status 500" {
		t.Fatal("an unrelated error must pass through unchanged")
	}
}
