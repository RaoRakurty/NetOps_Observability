// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// helpers_test.go — a throwaway PKI: an "inspection" root and intermediate
// (named like the lab's Versa gateway), and TLS servers whose leaf they sign.

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64 = 100

func nextSerial() *big.Int {
	serial++
	return big.NewInt(serial)
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// mkCA makes a CA certificate; parent nil = self-signed root.
func mkCA(t *testing.T, cn, org string, parent *testCA, notBefore, notAfter time.Time) *testCA {
	t.Helper()
	k := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{org}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	signer, signerKey := tmpl, k
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &k.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: c, key: k}
}

func validCA(t *testing.T, cn, org string, parent *testCA) *testCA {
	return mkCA(t, cn, org, parent, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour))
}

// mkLeaf makes a server certificate for hosts, signed by ca.
func mkLeaf(t *testing.T, ca *testCA, hosts ...string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

func pemOf(c *x509.Certificate) string { return EncodePEM(c) }

func keyPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

// tlsServer starts an https server presenting leaf + chain (intermediates).
func tlsServer(t *testing.T, leaf *x509.Certificate, key *ecdsa.PrivateKey, chain ...*x509.Certificate) *httptest.Server {
	t.Helper()
	raw := [][]byte{leaf.Raw}
	for _, c := range chain {
		raw = append(raw, c.Raw)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: raw, PrivateKey: key, Leaf: leaf}}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// inspection is the lab's shape: a "Versa" root, an intermediate it signs,
// and a server for host whose leaf the intermediate signs (presented chain:
// leaf + intermediate, the root withheld — what gateways usually send).
type inspection struct {
	root, inter *testCA
	srv         *httptest.Server
}

func newInspection(t *testing.T, host string) *inspection {
	t.Helper()
	root := validCA(t, "Versa Root CA", "Versa Networks Inc", nil)
	inter := validCA(t, "Versa Intermediate CA", "Versa Networks Inc", root)
	leaf, key := mkLeaf(t, inter, host)
	return &inspection{root: root, inter: inter, srv: tlsServer(t, leaf, key, inter.cert)}
}

func (i *inspection) addr() string { return strings.TrimPrefix(i.srv.URL, "https://") }

// emptyRoots stands in for the system pool: no public CA reaches a test
// server, which is exactly what an inspected network looks like.
func emptyRoots() (*x509.CertPool, error) { return x509.NewCertPool(), nil }

// connectProxy is a recording HTTP CONNECT proxy that tunnels every target
// to `to` (so "www.cisco.com:443" lands on a local test server).
type connectProxy struct {
	srv     *httptest.Server
	mu      sync.Mutex
	targets []string
	auth    []string
	status  int // non-zero: refuse every CONNECT with it
}

func newConnectProxy(t *testing.T, to func() string) *connectProxy {
	t.Helper()
	p := &connectProxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.targets = append(p.targets, r.Host)
		p.auth = append(p.auth, r.Header.Get("Proxy-Authorization"))
		status := p.status
		p.mu.Unlock()
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		if status != 0 {
			http.Error(w, http.StatusText(status), status)
			return
		}
		up, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", to())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, brw, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		go func() { _, _ = io.Copy(up, bufio.NewReader(brw)); _ = up.Close() }()
		go func() { _, _ = io.Copy(conn, up); _ = conn.Close() }()
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *connectProxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

func (p *connectProxy) url() string { return p.srv.URL }

// redirectDial sends every dial to addr (a test server).
func redirectDial(addr string) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}
