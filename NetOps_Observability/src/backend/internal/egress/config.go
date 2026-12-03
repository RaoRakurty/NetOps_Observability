// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// config.go — the platform-global Outbound network record.

// ProxyMode says where the proxy comes from.
type ProxyMode string

const (
	// ModeInstall uses the installation's settings (EGRESS_HTTPS_PROXY, else
	// the standard HTTPS_PROXY/NO_PROXY), which may be "no proxy". The shipped
	// default, so an install that set a proxy works from minute one.
	ModeInstall ProxyMode = "install"
	// ModeDirect connects directly, ignoring any installation proxy.
	ModeDirect ProxyMode = "direct"
	// ModeManual uses the proxy saved on the settings page.
	ModeManual ProxyMode = "manual"
)

// Bounds (§9).
const (
	MaxNoProxyEntries = 100
	maxNoProxyLen     = 253
	maxProxyURLLen    = 512
	maxProxyUserLen   = 128
	maxProxyPassLen   = 256
)

// Validation sentences.
var (
	ErrMode            = errors.New("Choose how Correlix reaches the internet: the installation's settings, directly, or through the proxy entered here.")
	ErrProxyURL        = errors.New("Enter the proxy as http://host:port or https://host:port (for example http://proxy.example.com:3128).")
	ErrProxyUserinfo   = errors.New("Put the proxy user name and password in their own fields, not in the address.")
	ErrProxyMissing    = errors.New("Enter the proxy address, or choose to connect directly.")
	ErrProxyCreds      = errors.New("The proxy user name or password is too long or contains control characters.")
	ErrProxyPassNoUser = errors.New("A proxy password needs a user name.")
	ErrNoProxyEntry    = errors.New("A 'Connect directly to' entry is not a host name, .domain, IP address or CIDR range.")
	ErrNoProxyCount    = fmt.Errorf("At most %d 'Connect directly to' entries.", MaxNoProxyEntries)
)

// TrustedCA is one inspection CA in the record.
type TrustedCA struct {
	PEM     string    `json:"pem"`
	Label   string    `json:"label,omitempty"`
	AddedBy string    `json:"added_by,omitempty"`
	AddedAt time.Time `json:"added_at,omitempty"`
	// Via records how it was added: "upload" (pasted/uploaded on the page) or
	// "trust" (the Test connection's "Trust this CA", confirmed by
	// fingerprint).
	Via string `json:"via,omitempty"`
}

// Config is the stored record. ProxyPassword is sealed at rest and
// write-only over the API.
type Config struct {
	Mode          ProxyMode   `json:"mode"`
	ProxyURL      string      `json:"proxy_url,omitempty"`
	ProxyUsername string      `json:"proxy_username,omitempty"`
	ProxyPassword string      `json:"proxy_password,omitempty"`
	NoProxy       []string    `json:"no_proxy,omitempty"`
	CAs           []TrustedCA `json:"cas,omitempty"`
	UpdatedBy     string      `json:"updated_by,omitempty"`
	UpdatedAt     time.Time   `json:"updated_at,omitempty"`
}

// DefaultConfig is the shipped record: installation settings, no extra CAs.
func DefaultConfig() Config { return Config{Mode: ModeInstall} }

// normalize folds the record into its canonical form (pure).
func (c Config) normalize() Config {
	out := c
	out.Mode = ProxyMode(strings.ToLower(strings.TrimSpace(string(c.Mode))))
	if out.Mode == "" {
		out.Mode = ModeInstall
	}
	out.ProxyURL = strings.TrimSpace(c.ProxyURL)
	out.ProxyUsername = strings.TrimSpace(c.ProxyUsername)
	out.NoProxy = normalizeNoProxy(c.NoProxy)
	// The proxy fields are kept outside manual mode (a switch back restores
	// what was typed) but they apply only in manual mode.
	out.CAs = append([]TrustedCA(nil), c.CAs...)
	return out
}

func normalizeNoProxy(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range in {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if strings.HasPrefix(tok, "*.") {
				tok = tok[1:] // "*.corp.example" is the ".corp.example" suffix form
			}
			if tok == "" || seen[tok] {
				continue
			}
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}

// Validate checks the record. CAs are re-parsed (not re-checked for expiry:
// an expired CA stays listed so the administrator sees it).
func (c Config) Validate() error {
	switch c.Mode {
	case ModeInstall, ModeDirect, ModeManual:
	default:
		return ErrMode
	}
	if c.Mode == ModeManual && c.ProxyURL == "" {
		return ErrProxyMissing
	}
	if c.ProxyURL != "" {
		if _, err := ParseProxyURL(c.ProxyURL); err != nil {
			return err
		}
	}
	if len(c.ProxyUsername) > maxProxyUserLen || len(c.ProxyPassword) > maxProxyPassLen ||
		hasControl(c.ProxyUsername) || hasControl(c.ProxyPassword) || strings.Contains(c.ProxyUsername, ":") {
		return ErrProxyCreds
	}
	if c.ProxyPassword != "" && c.ProxyUsername == "" {
		return ErrProxyPassNoUser
	}
	if len(c.NoProxy) > MaxNoProxyEntries {
		return ErrNoProxyCount
	}
	for _, e := range c.NoProxy {
		if !validNoProxy(e) {
			return fmt.Errorf("%w (%q)", ErrNoProxyEntry, truncate(e, 60))
		}
	}
	if len(c.CAs) > MaxCAs {
		return ErrTooManyCAs
	}
	seen := map[string]bool{}
	for _, ca := range c.CAs {
		cert, err := parseStoredCA(ca.PEM)
		if err != nil {
			return err
		}
		fp := Fingerprint(cert.Raw)
		if seen[fp] {
			return errors.New("The same CA certificate is listed twice.")
		}
		seen[fp] = true
		if len(ca.Label) > MaxLabelLen || hasControl(ca.Label) {
			return fmt.Errorf("A CA label is longer than %d characters or contains control characters.", MaxLabelLen)
		}
	}
	return nil
}

// ParseProxyURL accepts http://host:port or https://host:port — no
// credentials, path, query or fragment. A missing port defaults to the
// scheme's (80 / 443), as net/http does.
func ParseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxProxyURLLen || hasControl(raw) {
		return nil, ErrProxyURL
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw // the stdlib's own bare host:port reading
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, ErrProxyURL
	}
	if u.User != nil {
		return nil, ErrProxyUserinfo
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, ErrProxyURL
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, ErrProxyURL
		}
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// validNoProxy accepts: a host name, .domain, an IP, a CIDR, each optionally
// with :port (not CIDR), or "*" (everything direct).
func validNoProxy(e string) bool {
	if e == "*" {
		return true
	}
	if e == "" || len(e) > maxNoProxyLen || hasControl(e) {
		return false
	}
	if _, _, err := net.ParseCIDR(e); err == nil {
		return true
	}
	host := e
	if h, p, err := net.SplitHostPort(e); err == nil {
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return false
		}
		host = h
	}
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimPrefix(host, ".")
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !(r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
				return false
			}
		}
	}
	return true
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
