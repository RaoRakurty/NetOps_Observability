// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"netops/backend/safehttp"
)

// manager.go — the live, shared outbound transport.
//
// The Manager holds an immutable SNAPSHOT (proxy route + trust pool + one
// *http.Transport per profile, built lazily). Callers hold a RoundTripper
// that resolves the current snapshot on every request, so a saved change
// applies to the next request without a restart and without a data race on a
// transport's fields. Apply swaps the snapshot and closes the old snapshot's
// idle connections; a request already in flight finishes on its connection.

// LogFunc is the injected structured logger (§10). level: info|warn|error.
type LogFunc func(level, msg string, fields map[string]any)

// Profile is a caller's own protection, kept on top of the shared layer.
// Name keys the per-snapshot transport cache: one Name, one guard set.
type Profile struct {
	Name string
	// DialGuard runs after DNS, before connect, on every DIRECT dial (the
	// resolved "ip:port"). The dial to the configured proxy is exempt — the
	// proxy is platform-admin configuration, often on a private address.
	DialGuard func(address string) error
	// TargetGuard screens the target host of a request that goes THROUGH the
	// proxy (where DialGuard cannot see the target: the proxy resolves it).
	TargetGuard func(host string) error
}

// Options are the Manager's collaborators.
type Options struct {
	Env EnvDefaults
	// SystemRoots returns the platform trust store (default
	// x509.SystemCertPool). Tests inject an empty pool.
	SystemRoots func() (*x509.CertPool, error)
	ReadFile    func(path string) ([]byte, error)
	Log         LogFunc
	Now         func() time.Time
}

// Manager is the process's outbound-network layer.
type Manager struct {
	o Options

	installCAs   []*x509.Certificate
	installCAErr string

	applyMu sync.Mutex
	snap    atomic.Pointer[snapshot]
	version atomic.Uint64
}

type snapshot struct {
	version uint64
	cfg     Config
	route   route
	sysPool *x509.CertPool // the platform store alone (inspection detection)
	pool    *x509.CertPool // platform store + install CAs + settings CAs
	extra   []*x509.Certificate

	mu         sync.Mutex
	transports map[string]*http.Transport
}

// NewManager builds the layer over the installation defaults and the
// shipped record; Apply installs the saved record.
func NewManager(o Options) *Manager {
	if o.SystemRoots == nil {
		o.SystemRoots = x509.SystemCertPool
	}
	if o.ReadFile == nil {
		o.ReadFile = os.ReadFile
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	m := &Manager{o: o}
	m.loadInstallCAs()
	m.Apply(DefaultConfig())
	return m
}

// loadInstallCAs reads OUTBOUND_HTTPS_CA_FILE. Same contract the BGP fetcher
// documented for it: the certificates are ADDED to the system pool; an
// unreadable or empty file is logged and the system pool alone is used.
func (m *Manager) loadInstallCAs() {
	path := m.o.Env.CAFile
	if path == "" {
		return
	}
	b, err := m.o.ReadFile(path)
	if err != nil {
		m.installCAErr = "unreadable"
		m.log("error", EnvCAFile+" unreadable — outbound TLS uses the system pool and the CAs saved in Platform → Outbound network only",
			map[string]any{"path": path, "error": err.Error()})
		return
	}
	rest := b
	keys := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			keys = keys || strings.Contains(strings.ToUpper(block.Type), "PRIVATE KEY")
			continue
		}
		c, perr := x509.ParseCertificate(block.Bytes)
		if perr != nil {
			continue
		}
		m.installCAs = append(m.installCAs, c)
	}
	if keys {
		m.log("warn", EnvCAFile+" contains a PRIVATE KEY; it was ignored — keep only the CA certificate in that file",
			map[string]any{"path": path})
	}
	if len(m.installCAs) == 0 {
		m.installCAErr = "no certificates"
		m.log("error", EnvCAFile+" held no usable certificates — outbound TLS uses the system pool and the CAs saved in Platform → Outbound network only",
			map[string]any{"path": path})
		return
	}
	m.log("info", "outbound TLS trusts the installation's inspection CA file in addition to the system pool",
		map[string]any{"path": path, "certificates": len(m.installCAs)})
}

func (m *Manager) log(level, msg string, f map[string]any) {
	if m.o.Log != nil {
		m.o.Log(level, msg, f)
	}
}

// Apply installs a record (already validated by the store). It never fails:
// a CA that does not parse is skipped, loudly.
func (m *Manager) Apply(c Config) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	c = c.normalize()
	s := &snapshot{cfg: c, route: resolveRoute(c, m.o.Env), transports: map[string]*http.Transport{}}
	if s.route.invalid != "" {
		m.log("error", "the "+s.route.invalid+" could not be read; outbound connections go DIRECT until it is fixed",
			map[string]any{"where": GUILocation})
	}
	sys, err := m.o.SystemRoots()
	if err != nil || sys == nil {
		m.log("warn", "the system trust store could not be read; outbound TLS trusts only the inspection CAs", map[string]any{"error": errString(err)})
		sys = x509.NewCertPool()
	}
	s.sysPool = sys
	s.pool = sys.Clone()
	s.extra = append(s.extra, m.installCAs...)
	for _, ca := range c.CAs {
		cert, perr := parseStoredCA(ca.PEM)
		if perr != nil {
			m.log("error", "a saved inspection CA could not be read and is not trusted", map[string]any{"label": ca.Label, "error": perr.Error()})
			continue
		}
		s.extra = append(s.extra, cert)
	}
	for _, cert := range s.extra {
		s.pool.AddCert(cert)
	}
	s.version = m.version.Add(1)
	old := m.snap.Swap(s)
	if old != nil {
		old.closeIdle()
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (m *Manager) current() *snapshot { return m.snap.Load() }

// Version identifies the snapshot in force.
func (m *Manager) Version() uint64 { return m.current().version }

func (s *snapshot) closeIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.transports {
		t.CloseIdleConnections()
	}
}

// transport returns the snapshot's transport for a profile, building it once.
func (s *snapshot) transport(p Profile) *http.Transport {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.transports[p.Name]; ok {
		return t
	}
	t := s.build(p)
	s.transports[p.Name] = t
	return t
}

func (s *snapshot) tlsConfig() *tls.Config {
	// Verification is ON: RootCAs is the composed pool and nothing here (or
	// anywhere in this package) sets InsecureSkipVerify.
	return &tls.Config{RootCAs: s.pool, MinVersion: tls.VersionTLS12}
}

func (s *snapshot) build(p Profile) *http.Transport {
	proxyAddrs := s.route.dialAddrs()
	direct := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	guarded := direct
	if p.DialGuard != nil {
		guard := p.DialGuard
		guarded = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second,
			Control: func(_, address string, _ syscall.RawConn) error { return guard(address) }}
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, ok := proxyAddrs[address]; ok {
			return direct.DialContext(ctx, network, address)
		}
		return guarded.DialContext(ctx, network, address)
	}
	r := s.route
	targetGuard := p.TargetGuard
	return &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			u := r.proxyFor(req.URL)
			if u != nil && targetGuard != nil {
				if err := targetGuard(req.URL.Hostname()); err != nil {
					return nil, err
				}
			}
			return u, nil
		},
		DialContext:           dial,
		TLSClientConfig:       s.tlsConfig(),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// liveRT resolves the current snapshot per request.
type liveRT struct {
	m *Manager
	p Profile
}

func (rt *liveRT) RoundTrip(req *http.Request) (*http.Response, error) {
	s := rt.m.current()
	resp, err := s.transport(rt.p).RoundTrip(req)
	if err != nil && s.route.proxyFor(req.URL) != nil {
		// net/http reports a refused CONNECT as the bare status text ("Bad
		// Gateway", "Proxy Authentication Required"), which no caller could
		// tell from any other failure. Name it.
		if text := err.Error(); isStatusText(text) {
			return nil, &ProxyRefusedError{Status: text}
		}
	}
	return resp, err
}

// ProxyRefusedError is a CONNECT the configured proxy answered with an error.
type ProxyRefusedError struct{ Status string }

func (e *ProxyRefusedError) Error() string { return "proxy refused the tunnel: " + e.Status }

func isStatusText(s string) bool {
	for code := 400; code < 600; code++ {
		if t := http.StatusText(code); t != "" && t == s {
			return true
		}
	}
	return false
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach the
// current snapshot's pool.
func (rt *liveRT) CloseIdleConnections() { rt.m.current().transport(rt.p).CloseIdleConnections() }

// RoundTripper is the live shared transport for a profile.
func (m *Manager) RoundTripper(p Profile) http.RoundTripper {
	if p.Name == "" {
		p.Name = "default"
	}
	return &liveRT{m: m, p: p}
}

// Client is a convenience: the live transport with an overall timeout.
func (m *Manager) Client(timeout time.Duration, p Profile) *http.Client {
	return &http.Client{Timeout: timeout, Transport: m.RoundTripper(p)}
}

// RootCAs is the composed outbound trust pool in force (for non-HTTP TLS
// clients such as SMTP STARTTLS). Never used for internal service mTLS.
func (m *Manager) RootCAs() *x509.CertPool { return m.current().pool }

// TLSClientConfig is a verifying client config over RootCAs for one server.
func (m *Manager) TLSClientConfig(serverName string) *tls.Config {
	c := m.current().tlsConfig()
	c.ServerName = serverName
	return c
}

// ErrNoManager is returned by helpers handed a nil Manager.
var ErrNoManager = errors.New("egress: no outbound-network layer configured")

// Status is what the settings page shows about the layer in force.
type Status struct {
	Version        uint64     `json:"version"`
	ProxySource    string     `json:"proxy_source"` // settings | install | none
	ProxyInUse     string     `json:"proxy_in_use"` // redacted (no credentials)
	HTTPProxyInUse string     `json:"http_proxy_in_use"`
	NoProxyInUse   []string   `json:"no_proxy_in_use"`
	ProxyProblem   string     `json:"proxy_problem,omitempty"`
	InstallProxy   string     `json:"install_proxy"` // redacted
	InstallNoProxy []string   `json:"install_no_proxy"`
	InstallCAFile  string     `json:"install_ca_file,omitempty"`
	InstallCAError string     `json:"install_ca_error,omitempty"`
	InstallCAs     []CertInfo `json:"install_cas"`
}

// Status reports the snapshot in force.
func (m *Manager) Status() Status {
	s := m.current()
	st := Status{
		Version: s.version, ProxySource: s.route.source,
		ProxyInUse: redact(s.route.httpsProxy), HTTPProxyInUse: redact(s.route.httpProxy),
		NoProxyInUse:   append([]string{}, s.route.noProxy...),
		InstallNoProxy: append([]string{}, m.o.Env.NoProxy...),
		InstallCAFile:  m.o.Env.CAFile, InstallCAError: m.installCAErr,
		InstallCAs: []CertInfo{},
	}
	if s.route.invalid != "" {
		st.ProxyProblem = "The " + s.route.invalid + " could not be read, so connections go directly."
	}
	if u, err := parseEnvProxy(m.o.Env.HTTPSProxy); err == nil && m.o.Env.HTTPSProxy != "" {
		st.InstallProxy = redact(u)
	} else if m.o.Env.HTTPSProxy != "" {
		st.InstallProxy = "(unreadable)"
	}
	for _, c := range m.installCAs {
		st.InstallCAs = append(st.InstallCAs, Describe(c))
	}
	return st
}

// redact renders a proxy URL without its credentials.
func redact(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := *u
	if c.User != nil {
		c.User = url.User("****")
	}
	return c.String()
}

// Guarded is the SSRF-guarded profile every safehttp client rides: the
// private-address refusal on a direct dial, the target screen on a proxied
// request.
func Guarded() Profile {
	return Profile{Name: "guarded", DialGuard: safehttp.CheckDialAddress, TargetGuard: safehttp.CheckProxiedTarget}
}

// Open is a profile with no address guard, for callers that never had one
// (fixed public endpoints, or operator-chosen private ones such as a
// self-hosted model endpoint or an on-prem NMS controller).
func Open(name string) Profile { return Profile{Name: name} }
