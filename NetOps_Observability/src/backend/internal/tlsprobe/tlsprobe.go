// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tlsprobe

// tls_peer_probe.go — SEC-019.1: served-certificate expiry observability.
//
// THE GAP THIS CLOSES (incident 2026-08-05 ~20:45): the CA's reissue loop
// keeps the on-disk SVIDs fresh, and the disk material is what everything
// audited. But services that load certificates once at start (the store
// tls-entrypoint wrappers, Kafka's PEM keystore, uvicorn, nginx) keep
// SERVING the copy they loaded — ClickHouse and postgres both served
// expired certificates for hours, the disk looked perfectly healthy, and
// the first signal was every client failing at once. The cert that matters
// is the one on the WIRE, so this prober dials each mesh endpoint on an
// interval, records the served leaf's NotAfter, and exports it as a gauge
// rules.yaml alerts on long before clients start failing.
//
// Probe semantics, deliberately minimal:
//   - InsecureSkipVerify + a capture callback: the probe reads the peer
//     certificate and hangs up. It never sends application data, so chain
//     verification is not load-bearing here — expiry of whatever is served
//     is exactly the datum, even (especially) when the chain is broken.
//   - A server that requires a client certificate (correlation, MTLS:9094,
//     the aggregator's syslog_in) still presents its own certificate before
//     rejecting ours — the capture callback fires before the handshake
//     fails, so a failed handshake with a captured cert still yields the
//     gauge.
//   - BUT the rejected handshake is not free for the SERVER: vector counts it
//     in vector_component_errors_total{component_id="syslog_in"} and logs an
//     ERROR every sweep, which kept VectorComponentErrors permanently firing
//     on the lab (2026-10-31) and would mask a real device-side mTLS failure.
//     So when the api HAS a client SVID (WithClientCertificate), the probe
//     presents it: the handshake completes and the probe hangs up cleanly.
//     Without one (or if the getter fails) it presents nothing, exactly as
//     before — the served-cert datum never depends on our own identity.
//   - postgres does not speak TLS-on-accept: the 8-byte SSLRequest
//     preamble (length=8, code=80877103) and a single 'S' byte come first.
//
// Dormant on the plaintext baseline: started only when the internal mesh
// is configured (mirrors initBackendTransport's activation condition).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// peerEndpoint is one served-certificate observation point.
type peerEndpoint struct {
	Name string // metric label, stable: "postgres:5432"
	Addr string // host:port dialed on the compose network
	// Preamble upgrades the TCP connection before TLS. "" = TLS-on-accept;
	// "postgres" = SSLRequest handshake first.
	Preamble string
	// Label is what a person calls this service; "" falls back to Name.
	Label string
	// Dashboard marks the certificate browsers see. An operator supplies and
	// renews it by hand, so it is judged on weeks of notice, not hours.
	Dashboard bool
}

// DashboardEndpoint is the metric label of the HTTPS front door. rules.yaml
// alerts on it with its own, longer thresholds.
const DashboardEndpoint = "dashboard:443"

// defaultPeerEndpoints is the mesh's served-TLS surface as built. A hop added
// by a future epic must be added here — the transport inventory review is the
// reminder. Overridable wholesale via TLS_PROBE_ENDPOINTS
// ("name=host:port[/postgres],...") for labs and external-broker deployments.
var defaultPeerEndpoints = []peerEndpoint{
	// The front door. Its certificate is the customer's (or the installer's
	// 365-day self-signed one) and nothing renews it automatically. nginx
	// listens on 8443 inside the network and is published as 443.
	{Name: DashboardEndpoint, Addr: "nginx:8443", Label: "Dashboard (HTTPS)", Dashboard: true},
	{Name: "postgres:5432", Addr: "postgres:5432", Preamble: "postgres", Label: "Database (PostgreSQL)"},
	{Name: "clickhouse:8443", Addr: "clickhouse:8443", Label: "Flow store (ClickHouse), web"},
	{Name: "clickhouse:9440", Addr: "clickhouse:9440", Label: "Flow store (ClickHouse), native"},
	{Name: "opensearch:9200", Addr: "opensearch:9200", Label: "Search (OpenSearch)"},
	{Name: "kafka:9093", Addr: "kafka:9093", Label: "Event bus (Kafka), controller"}, // KRaft controller (mTLS quorum since 2026-08-06) — unwatched expiry here is invisible until the quorum dies
	{Name: "kafka:9094", Addr: "kafka:9094", Label: "Event bus (Kafka), clients"},
	{Name: "kafka:9095", Addr: "kafka:9095", Label: "Event bus (Kafka), ingest"},
	{Name: "correlation:8443", Addr: "correlation:8443", Label: "Correlation engine"},
	{Name: "vmauth:8427", Addr: "vmauth:8427", Label: "Metrics store (VictoriaMetrics)"},
	// The aggregator SVID as served on the wire (F-1: the syslog source; the
	// same certificate backs the four ingest lanes, which were previously
	// unwatched — an expiry here stalls every ingest path at once).
	{Name: "vector-aggregator:6601", Addr: "vector-aggregator:6601", Label: "Log intake (Vector)"},
}

type peerProbeResult struct {
	// ok = the endpoint presented a certificate this cycle (independent of
	// whether the full handshake succeeded — see the file comment).
	ok bool
	// reached = the port answered. Separates "this service is down" from "this
	// service answers without a certificate"; the two need different fixes.
	reached   bool
	notAfter  time.Time
	checkedAt time.Time
}

// Prober watches the mesh's served certificates.
type Prober struct {
	endpoints []peerEndpoint
	interval  time.Duration
	timeout   time.Duration

	warnf func(msg string, fields map[string]any)

	// clientCert, when set, is offered to servers that request a client
	// certificate. nil = present none (the pre-2026-10-31 behaviour).
	clientCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)

	mu      sync.RWMutex
	results map[string]peerProbeResult
}

// parsePeerEndpoints parses TLS_PROBE_ENDPOINTS. Empty input = defaults.
// A malformed entry is an error, not a skip: a typo that silently drops an
// endpoint from watching is this feature's own failure mode.
func parsePeerEndpoints(spec string) ([]peerEndpoint, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return defaultPeerEndpoints, nil
	}
	var out []peerEndpoint
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, addr, found := strings.Cut(item, "=")
		if !found || name == "" || addr == "" {
			return nil, fmt.Errorf("TLS_PROBE_ENDPOINTS entry %q: want name=host:port[/postgres]", item)
		}
		ep := peerEndpoint{Name: name}
		if base, pre, has := strings.Cut(addr, "/"); has {
			if pre != "postgres" {
				return nil, fmt.Errorf("TLS_PROBE_ENDPOINTS entry %q: unknown preamble %q", item, pre)
			}
			ep.Addr, ep.Preamble = base, pre
		} else {
			ep.Addr = addr
		}
		if _, _, err := net.SplitHostPort(ep.Addr); err != nil {
			return nil, fmt.Errorf("TLS_PROBE_ENDPOINTS entry %q: %w", item, err)
		}
		out = append(out, ep)
	}
	return out, nil
}

// New builds a Prober from the TLS_PROBE_ENDPOINTS-style spec (empty =
// the built-in mesh surface). warnf receives probe-failure log events.
func New(spec string, warnf func(msg string, fields map[string]any), opts ...Option) (*Prober, error) {
	eps, err := parsePeerEndpoints(spec)
	if err != nil {
		return nil, err
	}
	p := &Prober{
		warnf:     warnf,
		endpoints: eps,
		interval:  5 * time.Minute,
		timeout:   6 * time.Second,
		results:   make(map[string]peerProbeResult),
	}
	for _, o := range opts {
		o(p)
	}
	return p, nil
}

// Option configures a Prober at construction.
type Option func(*Prober)

// WithClientCertificate makes the probe present the caller's client
// certificate to servers that request one (see the file comment for why).
// get is consulted per dial, so a rotated SVID is picked up without a
// restart; a nil get is ignored.
func WithClientCertificate(get func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) Option {
	return func(p *Prober) {
		if get != nil {
			p.clientCert = get
		}
	}
}

// offerClientCert is the tls.Config hook. A getter error or nil certificate
// degrades to presenting NO certificate (crypto/tls requires a non-nil
// return) — the probe's datum is the SERVER's certificate, so our own
// identity being unavailable must never cost the observation. The failure is
// still reported through warnf.
func (p *Prober) offerClientCert(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c, err := p.clientCert(cri)
	if err != nil || c == nil {
		if p.warnf != nil {
			fields := map[string]any{}
			if err != nil {
				fields["error"] = err.Error()
			}
			p.warnf("peer certificate probe: client SVID unavailable, probing without one", fields)
		}
		return &tls.Certificate{}, nil
	}
	return c, nil
}

// run probes every endpoint on the interval until ctx is done. The first
// sweep runs immediately: an operator restarting the api after an incident
// must not wait five minutes to see the posture.
func (p *Prober) Run(ctx context.Context) {
	p.sweep(ctx)
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.sweep(ctx)
		}
	}
}

func (p *Prober) sweep(ctx context.Context) {
	for _, ep := range p.endpoints {
		res := p.probe(ctx, ep)
		p.mu.Lock()
		p.results[ep.Name] = res
		p.mu.Unlock()
		if !res.ok {
			if p.warnf != nil {
				p.warnf("peer certificate probe failed", map[string]any{"endpoint": ep.Name})
			}
		}
	}
}

// probe dials one endpoint and captures the served leaf's NotAfter.
func (p *Prober) probe(ctx context.Context, ep peerEndpoint) peerProbeResult {
	now := time.Now()
	dctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	var d net.Dialer
	raw, err := d.DialContext(dctx, "tcp", ep.Addr)
	if err != nil {
		return peerProbeResult{checkedAt: now}
	}
	defer func() { _ = raw.Close() }()             // best-effort: nothing actionable on close failure
	_ = raw.SetDeadline(time.Now().Add(p.timeout)) // best-effort: a failed deadline set surfaces as a read/write error

	if ep.Preamble == "postgres" {
		if !postgresSSLPreamble(raw) {
			return peerProbeResult{reached: true, checkedAt: now}
		}
	}

	var captured *x509.Certificate
	cfg := &tls.Config{
		// #nosec G402 G123 -- observability probe: it reads the served
		// certificate and hangs up without exchanging data. Expiry of
		// WHATEVER is served is the datum — including certs that would fail
		// verification. G123 (resumed sessions bypassing the capture
		// callback) cannot occur: this Config is built fresh per dial with
		// no ClientSessionCache, so no session is ever resumed.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error { // #nosec G123 -- fresh Config per dial, no ClientSessionCache: sessions are never resumed, the capture callback always runs
			if len(rawCerts) > 0 {
				if c, err := x509.ParseCertificate(rawCerts[0]); err == nil {
					captured = c
				}
			}
			return nil
		},
	}
	if p.clientCert != nil {
		cfg.GetClientCertificate = p.offerClientCert
	}
	tc := tls.Client(raw, cfg)
	// A handshake error (e.g. the server requires a client certificate) is
	// fine as long as the capture callback saw the leaf first.
	_ = tc.HandshakeContext(dctx)
	if captured == nil {
		return peerProbeResult{reached: true, checkedAt: now}
	}
	return peerProbeResult{ok: true, reached: true, notAfter: captured.NotAfter, checkedAt: now}
}

// postgresSSLPreamble performs the SSLRequest exchange and reports whether
// the server agreed to TLS ('S'). Wire format: int32 length (8), int32 code
// (80877103), one byte reply.
func postgresSSLPreamble(conn net.Conn) bool {
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:4], 8)
	binary.BigEndian.PutUint32(req[4:8], 80877103)
	if _, err := conn.Write(req[:]); err != nil {
		return false
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return false
	}
	return reply[0] == 'S'
}

// State is what the last check of one endpoint found.
type State string

const (
	StateValid         State = "valid"
	StateExpiring      State = "expiring"
	StateExpired       State = "expired"
	StateNoCertificate State = "no_certificate" // answered, served no certificate
	StateUnreachable   State = "unreachable"    // did not answer: nothing is known about its certificate
	StateNotChecked    State = "not_checked"    // no sweep has finished since start
)

// Notice periods. Internal certificates live seven days and are replaced at
// half-life, so under 24 hours means the replacement failed. The dashboard's is
// renewed by hand. Keep both in step with the tls-posture group in rules.yaml.
const (
	internalNotice  = 24 * time.Hour
	dashboardNotice = 21 * 24 * time.Hour
)

// EndpointStatus is one row of the certificate list on Stack Health.
type EndpointStatus struct {
	Name      string     `json:"name"`
	Label     string     `json:"label"`
	Dashboard bool       `json:"dashboard,omitempty"`
	State     State      `json:"state"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
}

// Status returns every watched endpoint, in watch order. An endpoint that has
// not been checked yet is listed as such: a missing row would read as "nothing
// to see here".
func (p *Prober) Status(now time.Time) []EndpointStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]EndpointStatus, 0, len(p.endpoints))
	for _, ep := range p.endpoints {
		st := EndpointStatus{Name: ep.Name, Label: ep.Label, Dashboard: ep.Dashboard, State: StateNotChecked}
		if st.Label == "" {
			st.Label = ep.Name
		}
		if r, checked := p.results[ep.Name]; checked {
			at := r.checkedAt
			st.CheckedAt = &at
			st.State = classify(r, ep.Dashboard, now)
			if r.ok {
				until := r.notAfter
				st.NotAfter = &until
			}
		}
		out = append(out, st)
	}
	return out
}

func classify(r peerProbeResult, dashboard bool, now time.Time) State {
	notice := internalNotice
	if dashboard {
		notice = dashboardNotice
	}
	switch {
	case !r.reached:
		return StateUnreachable
	case !r.ok:
		return StateNoCertificate
	case !r.notAfter.After(now):
		return StateExpired
	case r.notAfter.Sub(now) < notice:
		return StateExpiring
	default:
		return StateValid
	}
}

// WriteMetrics emits the per-endpoint gauges at scrape time.
func (p *Prober) WriteMetrics(w io.Writer) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.results) == 0 {
		return
	}
	names := make([]string, 0, len(p.results))
	for n := range p.results {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Fprintf(w, "# HELP netops_tls_peer_cert_expiry_seconds Seconds until the certificate SERVED by a mesh endpoint expires (the wire cert, not the disk cert).\n")
	fmt.Fprintf(w, "# TYPE netops_tls_peer_cert_expiry_seconds gauge\n")
	for _, n := range names {
		if r := p.results[n]; r.ok {
			fmt.Fprintf(w, "netops_tls_peer_cert_expiry_seconds{endpoint=%q} %.0f\n", n, time.Until(r.notAfter).Seconds())
		}
	}
	fmt.Fprintf(w, "# HELP netops_tls_peer_probe_ok Whether the last served-certificate probe of the endpoint captured a certificate (0 = endpoint unreachable or no TLS).\n")
	fmt.Fprintf(w, "# TYPE netops_tls_peer_probe_ok gauge\n")
	for _, n := range names {
		v := 0
		if p.results[n].ok {
			v = 1
		}
		fmt.Fprintf(w, "netops_tls_peer_probe_ok{endpoint=%q} %d\n", n, v)
	}
}
