// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// probe.go — "Test connection": a TLS handshake through the configured path,
// step by step, so the answer names WHERE it failed — DNS, TCP, the proxy, or
// TLS — and, when the certificate is not trusted, shows the chain that was
// presented so the administrator can recognize their inspection gateway.
//
// The probe verifies exactly as the shared transport does (the same pool, the
// same hostname check). It never skips verification: the presented chain on a
// failure comes from tls.CertificateVerificationError, which the standard
// library fills while still refusing the connection.

// ProbeResult is one test's answer.
type ProbeResult struct {
	Target    string `json:"target"`
	Host      string `json:"host"`
	OK        bool   `json:"ok"`
	Kind      Kind   `json:"kind"`
	Stage     string `json:"stage"` // dns | tcp | proxy | tls | done
	Message   string `json:"message"`
	Detail    string `json:"detail,omitempty"`
	ViaProxy  string `json:"via_proxy,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms"`
	// Chain is the certificate chain the server (or the gateway in front of
	// it) presented, leaf first.
	Chain []CertInfo `json:"chain"`
	// TrustedBy says which anchors verified a successful handshake:
	// "system" (a public CA) or "inspection" (a CA saved in Outbound network).
	TrustedBy string `json:"trusted_by,omitempty"`
	// InspectionDetected: the chain does not lead to a public CA for a host
	// that always presents one — something in the path re-signs TLS.
	InspectionDetected bool   `json:"inspection_detected"`
	InspectionVendor   string `json:"inspection_vendor,omitempty"`
	// TrustCandidates are the CA certificates in the presented chain that can
	// be trusted with "Trust this CA" (CA:TRUE, inside their validity window).
	TrustCandidates []CertInfo `json:"trust_candidates"`
}

// Prober runs Test connection over a Manager's snapshot in force.
type Prober struct {
	M *Manager
	// DialGuard screens a DIRECT dial's resolved address (the SSRF guard);
	// nil = none. The dial to the proxy is exempt, as in the transport.
	DialGuard func(address string) error
	// Lookup resolves a host (default net.DefaultResolver).
	Lookup func(ctx context.Context, host string) ([]net.IPAddr, error)
	// Dial opens a TCP connection (default a 10 s net.Dialer).
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
	Timeout time.Duration
	Catalog func() []Destination
	Now     func() time.Time
}

func (p *Prober) defaults() {
	if p.Lookup == nil {
		p.Lookup = net.DefaultResolver.LookupIPAddr
	}
	if p.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		p.Dial = d.DialContext
	}
	if p.Timeout <= 0 {
		p.Timeout = 15 * time.Second
	}
	if p.Now == nil {
		p.Now = time.Now
	}
}

// Probe tests one https target.
func (p *Prober) Probe(ctx context.Context, target *url.URL) ProbeResult {
	p.defaults()
	start := p.Now()
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	res := p.probe(ctx, target)
	res.ElapsedMS = p.Now().Sub(start).Milliseconds()
	if res.Chain == nil {
		res.Chain = []CertInfo{}
	}
	if res.TrustCandidates == nil {
		res.TrustCandidates = []CertInfo{}
	}
	return res
}

func (p *Prober) probe(ctx context.Context, target *url.URL) ProbeResult {
	s := p.M.current()
	host := target.Hostname()
	port := target.Port()
	if port == "" {
		port = "443"
	}
	res := ProbeResult{Target: target.String(), Host: host}
	conn, fail := p.connect(ctx, s, target, host, port, &res)
	if fail {
		return res
	}
	defer func() { _ = conn.Close() }() // #nosec G104 -- closing a finished probe connection; nothing to report

	cfg := s.tlsConfig()
	cfg.ServerName = host
	tc := tls.Client(conn, cfg)
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl) // #nosec G104 -- best effort; the context bounds the handshake too
	}
	err := tc.HandshakeContext(ctx)
	if err != nil {
		res.Stage = "tls"
		res.Kind = Classify(err)
		if res.Kind == KindOther || res.Kind == KindTCP || res.Kind == KindTimeout {
			// A failure during the handshake is a TLS-stage failure even when
			// the underlying error is a reset (some gateways drop the
			// connection on an SNI they block).
			if res.Kind != KindTimeout {
				res.Kind = KindTLS
			}
		}
		var cve *tls.CertificateVerificationError
		if errors.As(err, &cve) {
			res.Chain = describeAll(cve.UnverifiedCertificates)
			res.TrustCandidates = p.candidates(cve.UnverifiedCertificates)
			vendor := vendorHint(cve.UnverifiedCertificates)
			res.InspectionVendor = vendor
			res.InspectionDetected = res.Kind == KindTLSUntrusted && (vendor != "" || isPublicHost(host, p.catalog()))
		}
		res.Detail = bounded(err.Error())
		res.Message = tlsMessage(res)
		return res
	}
	state := tc.ConnectionState()
	res.Chain = describeAll(state.PeerCertificates)
	res.OK, res.Kind, res.Stage = true, KindOK, "done"
	res.TrustedBy = "system"
	if !verifies(state.PeerCertificates, host, s.sysPool, p.Now()) {
		res.TrustedBy = "inspection"
		res.InspectionDetected = true
		res.InspectionVendor = vendorHint(state.PeerCertificates)
	}
	if res.InspectionDetected {
		res.Message = "Connected. TLS inspection detected: the certificate was re-signed by a CA saved in Outbound network, which Correlix trusts."
	} else {
		res.Message = "Connected. The certificate chains to a public certificate authority."
	}
	if res.ViaProxy != "" {
		res.Message += " (through the proxy " + res.ViaProxy + ")"
	}
	return res
}

func (p *Prober) catalog() []Destination {
	if p.Catalog != nil {
		return p.Catalog()
	}
	return Catalogue()
}

// connect returns a connection to the target (direct or tunnelled through the
// proxy). fail=true means res is filled with the failure.
func (p *Prober) connect(ctx context.Context, s *snapshot, target *url.URL, host, port string, res *ProbeResult) (net.Conn, bool) {
	proxyURL := s.route.proxyFor(target)
	if proxyURL == nil {
		return p.connectDirect(ctx, host, port, res)
	}
	res.ViaProxy = redact(proxyURL)
	pport := proxyURL.Port()
	if pport == "" {
		pport = defaultPort(proxyURL.Scheme)
	}
	paddr := net.JoinHostPort(proxyURL.Hostname(), pport)
	conn, err := p.Dial(ctx, "tcp", paddr)
	if err != nil {
		res.Stage, res.Kind = "proxy", KindProxy
		res.Detail = bounded(err.Error())
		res.Message = "The proxy " + res.ViaProxy + " could not be reached (" + shortCause(err) + "). Check its address and that this server may connect to it."
		return nil, true
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl) // #nosec G104 -- best effort; the context bounds the exchange too
	}
	if proxyURL.Scheme == "https" {
		cfg := s.tlsConfig()
		cfg.ServerName = proxyURL.Hostname()
		ptc := tls.Client(conn, cfg)
		if herr := ptc.HandshakeContext(ctx); herr != nil {
			_ = conn.Close() // #nosec G104 -- abandoning a failed probe connection
			res.Stage, res.Kind = "proxy", KindProxy
			res.Detail = bounded(herr.Error())
			var cve *tls.CertificateVerificationError
			if errors.As(herr, &cve) {
				res.Chain = describeAll(cve.UnverifiedCertificates)
				res.TrustCandidates = p.candidates(cve.UnverifiedCertificates)
			}
			res.Message = "The TLS connection to the proxy itself failed (" + shortCause(herr) + "). If the proxy's certificate is signed by an internal CA, trust that CA."
			return nil, true
		}
		conn = ptc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: net.JoinHostPort(host, port)},
		Host: net.JoinHostPort(host, port), Header: http.Header{}}
	if proxyURL.User != nil {
		pass, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + pass))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}
	if werr := req.Write(conn); werr != nil {
		_ = conn.Close() // #nosec G104 -- abandoning a failed probe connection
		res.Stage, res.Kind = "proxy", KindProxy
		res.Detail = bounded(werr.Error())
		res.Message = "The proxy closed the connection before answering."
		return nil, true
	}
	br := bufio.NewReader(conn)
	resp, rerr := http.ReadResponse(br, req)
	if rerr != nil {
		_ = conn.Close() // #nosec G104 -- abandoning a failed probe connection
		res.Stage, res.Kind = "proxy", KindProxy
		res.Detail = bounded(rerr.Error())
		res.Message = "The proxy did not answer the tunnel request (" + shortCause(rerr) + "). Is this an HTTP proxy?"
		return nil, true
	}
	_ = resp.Body.Close() // #nosec G104 -- a CONNECT reply has no body worth reading
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close() // #nosec G104 -- abandoning a refused tunnel
		res.Stage, res.Kind = "proxy", KindProxy
		res.Detail = resp.Status
		switch resp.StatusCode {
		case http.StatusProxyAuthRequired:
			res.Message = "The proxy requires a user name and password (407), or refused the ones saved. Enter them in Outbound network."
		case http.StatusForbidden:
			res.Message = "The proxy refused to connect to " + host + " (403). Ask your network team to allow it."
		default:
			res.Message = fmt.Sprintf("The proxy refused the tunnel to %s (%s).", host, resp.Status)
		}
		return nil, true
	}
	if br.Buffered() > 0 {
		_ = conn.Close() // #nosec G104 -- a proxy that talks before TLS starts is broken
		res.Stage, res.Kind = "proxy", KindProxy
		res.Message = "The proxy sent unexpected data after opening the tunnel."
		return nil, true
	}
	return conn, false
}

func (p *Prober) connectDirect(ctx context.Context, host, port string, res *ProbeResult) (net.Conn, bool) {
	ips, err := p.Lookup(ctx, host)
	if err != nil || len(ips) == 0 {
		res.Stage, res.Kind = "dns", KindDNS
		if err != nil {
			res.Detail = bounded(err.Error())
		}
		res.Message = "The name " + host + " could not be resolved from this server. Check the DNS servers in System settings; if internet names resolve only through a proxy, set the proxy here."
		return nil, true
	}
	var lastErr error
	blocked := false
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.IP.String(), port)
		if p.DialGuard != nil {
			if gerr := p.DialGuard(addr); gerr != nil {
				blocked, lastErr = true, gerr
				continue
			}
		}
		conn, derr := p.Dial(ctx, "tcp", addr)
		if derr == nil {
			return conn, false
		}
		lastErr = derr
	}
	res.Stage = "tcp"
	res.Detail = bounded(errString(lastErr))
	switch {
	case blocked && Classify(lastErr) == KindBlocked:
		res.Kind = KindBlocked
		res.Message = host + " resolves to a private address, which outbound connections refuse."
	case Classify(lastErr) == KindTimeout:
		res.Kind = KindTimeout
		res.Message = "No answer from " + host + " on port " + port + " (timed out). A firewall is probably dropping the connection — if this network allows the internet only through a proxy, set the proxy here."
	default:
		res.Kind = KindTCP
		res.Message = "Could not connect to " + host + " on port " + port + " (" + shortCause(lastErr) + "). A firewall may be refusing it — if this network allows the internet only through a proxy, set the proxy here."
	}
	return nil, true
}

func tlsMessage(r ProbeResult) string {
	issuer := ""
	if len(r.Chain) > 0 {
		top := r.Chain[len(r.Chain)-1]
		issuer = top.IssuerCN
		if top.IssuerOrg != "" {
			issuer += " (" + top.IssuerOrg + ")"
		}
	}
	switch r.Kind {
	case KindTLSUntrusted:
		msg := "The certificate presented for " + r.Host + " is not trusted"
		if issuer != "" {
			msg += " — it was issued by " + issuer
		}
		msg += "."
		if r.InspectionDetected {
			msg = "TLS inspection detected. " + msg
			if r.InspectionVendor != "" {
				msg += " That looks like a " + r.InspectionVendor + " inspection gateway."
			}
			if len(r.TrustCandidates) > 0 {
				msg += " If this is your organization's gateway, trust its CA below (confirm the fingerprint with your security team)."
			} else {
				msg += " The gateway did not send its CA certificate; upload it below (ask your security team for it)."
			}
		}
		return msg
	case KindTLSHostname:
		return "The certificate presented is not valid for " + r.Host + ". Something in the path answers for another name."
	case KindTLSExpired:
		return "The certificate presented for " + r.Host + " has expired (or this server's clock is wrong)."
	case KindTimeout:
		return "The TLS handshake with " + r.Host + " timed out."
	}
	return "The TLS handshake with " + r.Host + " failed (" + shortCause(errors.New(r.Detail)) + ")."
}

// candidates are the CA certificates of a presented chain that may be trusted.
func (p *Prober) candidates(chain []*x509.Certificate) []CertInfo {
	out := []CertInfo{}
	now := p.Now()
	for _, c := range chain {
		if CheckCA(c, now) == nil {
			out = append(out, Describe(c))
		}
	}
	return out
}

// verifies reports whether chain[0] verifies for host against roots, using
// the rest of the chain as intermediates.
func verifies(chain []*x509.Certificate, host string, roots *x509.CertPool, now time.Time) bool {
	if len(chain) == 0 || roots == nil {
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter, CurrentTime: now})
	return err == nil
}

func describeAll(chain []*x509.Certificate) []CertInfo {
	out := make([]CertInfo, 0, len(chain))
	for _, c := range chain {
		out = append(out, Describe(c))
	}
	return out
}

// inspectionVendors maps a word in an issuer's name to the product that
// usually puts it there. A hint for the message only — detection itself
// rests on "a public host whose chain does not lead to a public CA".
var inspectionVendors = []struct{ word, vendor string }{
	{"versa", "Versa Networks"},
	{"zscaler", "Zscaler"},
	{"palo alto", "Palo Alto Networks"},
	{"fortigate", "Fortinet FortiGate"},
	{"fortinet", "Fortinet"},
	{"netskope", "Netskope"},
	{"blue coat", "Blue Coat / Symantec"},
	{"bluecoat", "Blue Coat / Symantec"},
	{"umbrella", "Cisco Umbrella"},
	{"forcepoint", "Forcepoint"},
	{"sophos", "Sophos"},
	{"check point", "Check Point"},
	{"checkpoint", "Check Point"},
	{"barracuda", "Barracuda"},
	{"skyhigh", "Skyhigh / McAfee"},
	{"mcafee", "Skyhigh / McAfee"},
	{"menlo", "Menlo Security"},
	{"iboss", "iboss"},
	{"cato", "Cato Networks"},
	{"cloudflare gateway", "Cloudflare Gateway"},
}

func vendorHint(chain []*x509.Certificate) string {
	for _, c := range chain {
		names := strings.ToLower(strings.Join(append(append([]string{c.Issuer.CommonName}, c.Issuer.Organization...),
			append([]string{c.Subject.CommonName}, c.Subject.Organization...)...), " "))
		for _, v := range inspectionVendors {
			if strings.Contains(names, v.word) {
				return v.vendor
			}
		}
	}
	return ""
}

func shortCause(err error) string {
	if err == nil {
		return "unknown"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && i+2 < len(s) {
		s = s[i+2:]
	}
	return bounded(s)
}

func bounded(s string) string {
	if len(s) > 300 {
		return s[:300]
	}
	return s
}

// ErrNotPresented refuses a "Trust this CA" whose fingerprint is not a CA
// certificate the target presents right now.
var ErrNotPresented = errors.New("That certificate is not a CA certificate the destination presents now. Run Test connection again and pick a fingerprint from its result.")

// PresentedCA re-tests the target and returns the CA certificate of the
// presented chain whose fingerprint matches. The administrator confirms by
// fingerprint; the certificate itself is taken from the live handshake, never
// from the request, so a stale or forged upload cannot ride on a "trust".
func (p *Prober) PresentedCA(ctx context.Context, target *url.URL, fingerprint string) (*x509.Certificate, ProbeResult, error) {
	p.defaults()
	want := NormalizeFingerprint(fingerprint)
	if want == "" {
		return nil, ProbeResult{}, ErrNotPresented
	}
	s := p.M.current()
	host := target.Hostname()
	port := target.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	res := ProbeResult{Target: target.String(), Host: host}
	conn, fail := p.connect(ctx, s, target, host, port, &res)
	if fail {
		return nil, res, ErrNotPresented
	}
	defer func() { _ = conn.Close() }() // #nosec G104 -- closing a finished probe connection
	cfg := s.tlsConfig()
	cfg.ServerName = host
	var chain []*x509.Certificate
	err := tls.Client(conn, cfg).HandshakeContext(ctx)
	var cve *tls.CertificateVerificationError
	switch {
	case errors.As(err, &cve):
		chain = cve.UnverifiedCertificates
	case err == nil:
		return nil, res, errors.New("The destination is already trusted; nothing to add.")
	default:
		return nil, res, ErrNotPresented
	}
	now := p.Now()
	for _, c := range chain {
		if Fingerprint(c.Raw) == want {
			if CheckCA(c, now) != nil {
				return nil, res, ErrNotPresented
			}
			return c, res, nil
		}
	}
	return nil, res, ErrNotPresented
}
