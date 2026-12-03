// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"errors"
	"net/url"
	"testing"
)

func lookupFrom(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestEnvFromPrecedence(t *testing.T) {
	d := EnvFrom(lookupFrom(map[string]string{
		"EGRESS_HTTPS_PROXY": "http://egress.corp:3128", "HTTPS_PROXY": "http://std.corp:8080",
		"NO_PROXY": "corp.example,10.0.0.0/8", "OUTBOUND_HTTPS_CA_FILE": "/data/ca.pem",
	}))
	if d.HTTPSProxy != "http://egress.corp:3128" || d.HTTPProxy != "http://egress.corp:3128" {
		t.Fatalf("EGRESS_HTTPS_PROXY must win for both schemes: %+v", d)
	}
	if len(d.NoProxy) != 2 || d.CAFile != "/data/ca.pem" {
		t.Fatalf("no_proxy / ca file: %+v", d)
	}
	std := EnvFrom(lookupFrom(map[string]string{"https_proxy": "proxy:3128", "HTTP_PROXY": "http://p80:80"}))
	if std.HTTPSProxy != "proxy:3128" || std.HTTPProxy != "http://p80:80" {
		t.Fatalf("standard variables: %+v", std)
	}
}

func TestResolveRouteModes(t *testing.T) {
	env := EnvDefaults{HTTPSProxy: "http://user:pw@install.corp:3128", NoProxy: []string{".corp.example"}}
	target, _ := url.Parse("https://www.cisco.com/")

	r := resolveRoute(Config{Mode: ModeInstall}, env)
	if p := r.proxyFor(target); p == nil || p.Host != "install.corp:3128" || p.User.Username() != "user" || r.source != "install" {
		t.Fatalf("install mode: %+v", p)
	}
	if r := resolveRoute(Config{Mode: ModeDirect}, env); r.proxyFor(target) != nil || r.source != "none" {
		t.Fatal("direct mode must ignore the installation proxy")
	}
	m := resolveRoute(Config{Mode: ModeManual, ProxyURL: "https://ui.corp:8443", ProxyUsername: "svc", ProxyPassword: "s3cret", NoProxy: []string{"cisco.com"}}, env)
	if m.source != "settings" {
		t.Fatal("manual source")
	}
	if m.proxyFor(target) != nil {
		t.Fatal("manual no-proxy entry cisco.com must cover www.cisco.com")
	}
	other, _ := url.Parse("https://api.openai.com/v1")
	p := m.proxyFor(other)
	if p == nil || p.Host != "ui.corp:8443" {
		t.Fatalf("UI setting must win over the installation: %+v", p)
	}
	if pw, _ := p.User.Password(); pw != "s3cret" {
		t.Fatal("proxy credentials not carried")
	}
	if got := m.dialAddrs(); len(got) != 1 {
		t.Fatalf("dial addrs: %v", got)
	} else if _, ok := got["ui.corp:8443"]; !ok {
		t.Fatalf("dial addrs: %v", got)
	}
}

func TestAlwaysDirectAndNoProxy(t *testing.T) {
	r := route{httpsProxy: &url.URL{Scheme: "http", Host: "p:3128"}, httpProxy: &url.URL{Scheme: "http", Host: "p:3128"},
		noProxy: []string{".corp.example", "192.0.2.0/24", "203.0.113.7", "special.example:8443"}}
	for raw, wantDirect := range map[string]bool{
		"https://opensearch:9200/":              true, // single-label compose name
		"https://localhost/":                    true,
		"https://127.0.0.1/":                    true,
		"https://10.1.2.3/":                     true, // private literal
		"https://[fd00::1]/":                    true,
		"https://vmanage.corp.example/":         true,
		"https://corp.example/":                 true,
		"https://192.0.2.44/":                   true,
		"https://203.0.113.7/":                  true,
		"https://special.example:8443/":         true,
		"https://special.example/":              false, // port-scoped entry
		"https://notcorp.example/":              false,
		"https://www.cisa.gov/":                 false,
		"http://hooks.example.com/":             false,
		"https://198.51.100.9/":                 false,
		"https://vmanage.corp.example.evil.io/": false,
	} {
		u, _ := url.Parse(raw)
		if got := r.proxyFor(u) == nil; got != wantDirect {
			t.Errorf("%s: direct=%v, want %v", raw, got, wantDirect)
		}
	}
	all := route{httpsProxy: &url.URL{Scheme: "http", Host: "p:3128"}, noProxy: []string{"*"}}
	if u, _ := url.Parse("https://www.cisa.gov/"); all.proxyFor(u) != nil {
		t.Fatal(`"*" must send everything direct`)
	}
}

func TestConfigValidate(t *testing.T) {
	ok := []Config{
		DefaultConfig(),
		{Mode: ModeDirect},
		{Mode: ModeManual, ProxyURL: "http://proxy.corp:3128"},
		{Mode: ModeManual, ProxyURL: "proxy.corp:3128", ProxyUsername: "svc", ProxyPassword: "x", NoProxy: []string{".corp", "10.0.0.0/8", "*"}},
	}
	for _, c := range ok {
		if err := c.normalize().Validate(); err != nil {
			t.Errorf("%+v refused: %v", c, err)
		}
	}
	bad := []struct {
		c    Config
		want error
	}{
		{Config{Mode: "sideways"}, ErrMode},
		{Config{Mode: ModeManual}, ErrProxyMissing},
		{Config{Mode: ModeManual, ProxyURL: "socks5://p:1080"}, ErrProxyURL},
		{Config{Mode: ModeManual, ProxyURL: "http://u:p@p:3128"}, ErrProxyUserinfo},
		{Config{Mode: ModeManual, ProxyURL: "http://p:3128/path"}, ErrProxyURL},
		{Config{Mode: ModeManual, ProxyURL: "http://p:99999"}, ErrProxyURL},
		{Config{Mode: ModeManual, ProxyURL: "http://p:3128", ProxyPassword: "x"}, ErrProxyPassNoUser},
		{Config{Mode: ModeManual, ProxyURL: "http://p:3128", ProxyUsername: "a:b"}, ErrProxyCreds},
		{Config{Mode: ModeDirect, NoProxy: []string{"bad host!"}}, ErrNoProxyEntry},
	}
	for _, tc := range bad {
		if err := tc.c.normalize().Validate(); !errors.Is(err, tc.want) {
			t.Errorf("%+v: got %v, want %v", tc.c, err, tc.want)
		}
	}
	many := Config{Mode: ModeDirect}
	for i := 0; i <= MaxNoProxyEntries; i++ {
		many.NoProxy = append(many.NoProxy, "h"+string(rune('a'+i%26))+string(rune('a'+i/26))+".example")
	}
	if err := many.normalize().Validate(); !errors.Is(err, ErrNoProxyCount) {
		t.Fatalf("no-proxy cap: %v", err)
	}
	if got := normalizeNoProxy([]string{"*.Corp.Example, .x.io  10.0.0.0/8", "x.io"}); len(got) != 4 || got[0] != ".corp.example" {
		t.Fatalf("normalize: %v", got)
	}
}
