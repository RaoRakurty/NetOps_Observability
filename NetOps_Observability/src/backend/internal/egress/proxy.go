// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"net"
	"net/url"
	"strings"
)

// proxy.go — which proxy (if any) a request takes.
//
// Precedence (the Features rule: a saved setting wins over the installation):
//
//	ModeManual  → the proxy saved on the page, its own "connect directly" list
//	ModeDirect  → no proxy
//	ModeInstall → EGRESS_HTTPS_PROXY (+ EGRESS_NO_PROXY), else the standard
//	              HTTPS_PROXY / HTTP_PROXY / NO_PROXY, else no proxy
//
// Whatever the mode, these always connect directly: localhost, loopback,
// a single-label name (a compose service such as "opensearch"), and an IP
// literal in a private, loopback or link-local range. Sending those to an
// internet proxy is never what anyone means, and it would hand the proxy
// internal traffic.

// EnvDefaults is the installation layer, read once at start.
type EnvDefaults struct {
	HTTPSProxy string   // for https:// targets
	HTTPProxy  string   // for http:// targets
	NoProxy    []string // installation "connect directly" list
	CAFile     string   // OUTBOUND_HTTPS_CA_FILE
}

// Env variable names the installation layer reads.
const (
	EnvEgressProxy   = "EGRESS_HTTPS_PROXY"
	EnvEgressNoProxy = "EGRESS_NO_PROXY"
	EnvCAFile        = "OUTBOUND_HTTPS_CA_FILE"
)

// EnvFrom reads the installation layer. EGRESS_* (written by install.py)
// win over the standard variables, which are honoured so a customer who set
// HTTPS_PROXY on the container is not ignored.
func EnvFrom(lookup func(string) (string, bool)) EnvDefaults {
	get := func(names ...string) string {
		for _, n := range names {
			if v, ok := lookup(n); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	d := EnvDefaults{CAFile: get(EnvCAFile)}
	if p := get(EnvEgressProxy); p != "" {
		d.HTTPSProxy, d.HTTPProxy = p, p
	} else {
		d.HTTPSProxy = get("HTTPS_PROXY", "https_proxy")
		d.HTTPProxy = get("HTTP_PROXY", "http_proxy")
	}
	if np := get(EnvEgressNoProxy, "NO_PROXY", "no_proxy"); np != "" {
		d.NoProxy = normalizeNoProxy([]string{np})
	}
	return d
}

// route is the resolved proxy decision for one snapshot.
type route struct {
	source     string   // "settings" | "install" | "none"
	httpsProxy *url.URL // carries the credentials when set
	httpProxy  *url.URL
	noProxy    []string
	// invalid names an installation proxy value that could not be parsed
	// (it is then ignored, loudly).
	invalid string
}

func resolveRoute(c Config, env EnvDefaults) route {
	switch c.Mode {
	case ModeDirect:
		return route{source: "none"}
	case ModeManual:
		u, err := ParseProxyURL(c.ProxyURL)
		if err != nil {
			return route{source: "none", invalid: "saved proxy"}
		}
		if c.ProxyUsername != "" {
			u.User = url.UserPassword(c.ProxyUsername, c.ProxyPassword)
		}
		return route{source: "settings", httpsProxy: u, httpProxy: u, noProxy: c.NoProxy}
	}
	r := route{source: "none", noProxy: env.NoProxy}
	parse := func(raw string) *url.URL {
		if raw == "" {
			return nil
		}
		u, err := parseEnvProxy(raw)
		if err != nil {
			r.invalid = "installation proxy"
			return nil
		}
		return u
	}
	r.httpsProxy = parse(env.HTTPSProxy)
	r.httpProxy = parse(env.HTTPProxy)
	if r.httpsProxy != nil || r.httpProxy != nil {
		r.source = "install"
	}
	return r
}

// parseEnvProxy reads an installation proxy, which (unlike the page) may
// carry user:password in the URL — the conventional HTTPS_PROXY form.
func parseEnvProxy(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, ErrProxyURL
	}
	user := u.User
	u.User = nil
	clean, err := ParseProxyURL(u.String())
	if err != nil {
		return nil, err
	}
	clean.User = user
	return clean, nil
}

// proxyFor picks the proxy for a target URL; nil = connect directly.
func (r route) proxyFor(target *url.URL) *url.URL {
	var p *url.URL
	switch target.Scheme {
	case "https", "wss":
		p = r.httpsProxy
	case "http", "ws":
		p = r.httpProxy
	}
	if p == nil {
		return nil
	}
	port := target.Port()
	if port == "" {
		port = defaultPort(target.Scheme)
	}
	if alwaysDirect(target.Hostname()) || matchNoProxy(r.noProxy, target.Hostname(), port) {
		return nil
	}
	return p
}

// dialAddrs are the addresses net/http dials to reach the configured proxies
// (the transport's canonicalAddr form). Only those dials skip a profile's
// post-DNS address guard.
func (r route) dialAddrs() map[string]struct{} {
	out := map[string]struct{}{}
	for _, p := range []*url.URL{r.httpsProxy, r.httpProxy} {
		if p == nil {
			continue
		}
		port := p.Port()
		if port == "" {
			port = defaultPort(p.Scheme)
		}
		out[net.JoinHostPort(p.Hostname(), port)] = struct{}{}
	}
	return out
}

func defaultPort(scheme string) string {
	switch scheme {
	case "https", "wss":
		return "443"
	default:
		return "80"
	}
}

// alwaysDirect: localhost, single-label names, loopback / private /
// link-local IP literals.
func alwaysDirect(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return !strings.Contains(h, ".")
}

// matchNoProxy implements the curl/Go NO_PROXY reading: "*" matches all; an
// IP or CIDR matches IP literals; "example.com" and ".example.com" match the
// domain and every name under it; an entry with :port matches only that port.
func matchNoProxy(entries []string, host, port string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	ip := net.ParseIP(h)
	for _, e := range entries {
		if e == "*" {
			return true
		}
		if _, cidr, err := net.ParseCIDR(e); err == nil {
			if ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		name, ePort := e, ""
		if hh, pp, err := net.SplitHostPort(e); err == nil {
			name, ePort = hh, pp
		}
		if ePort != "" && ePort != port {
			continue
		}
		if eip := net.ParseIP(name); eip != nil {
			if ip != nil && eip.Equal(ip) {
				return true
			}
			continue
		}
		if ip != nil {
			continue
		}
		dom := strings.TrimPrefix(name, ".")
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	return false
}
