// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"

	"netops/backend/internal/dem"
)

// A certificate reason is stated only when the certificate was read and refused.
// Anything else is a failed handshake.
func TestClassifyTLSErr(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour)}
	early := &x509.Certificate{NotBefore: now.Add(time.Hour), NotAfter: now.Add(48 * time.Hour)}
	cases := []struct {
		name string
		err  error
		want string
		cert *x509.Certificate
	}{
		{"expired", x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired}, "expired", leaf},
		{"not valid yet", x509.CertificateInvalidError{Cert: early, Reason: x509.Expired}, "not_yet_valid", early},
		{"other refusal", x509.CertificateInvalidError{Cert: leaf, Reason: x509.NotAuthorizedToSign}, "untrusted", leaf},
		{"name", x509.HostnameError{Certificate: leaf, Host: "x"}, "name_mismatch", leaf},
		{"authority", x509.UnknownAuthorityError{Cert: leaf}, "untrusted", leaf},
		{"wrapped", fmt.Errorf("get: %w", &tls.CertificateVerificationError{Err: x509.HostnameError{Certificate: leaf}}), "name_mismatch", leaf},
		{"alert", errors.New("remote error: tls: handshake failure"), "handshake", nil},
		{"closed", errors.New("EOF"), "handshake", nil},
	}
	for _, c := range cases {
		got, cert := classifyTLSErr(c.err, now)
		if got != c.want || cert != c.cert {
			t.Errorf("%s: got %q (cert %v), want %q", c.name, got, cert != nil, c.want)
		}
	}
}

// Only a DNS check that declares its server can say which resolver answered.
func TestDemResolverHost(t *testing.T) {
	for _, c := range []struct{ kind, resolver, want string }{
		{dem.KindDNS, "10.1.1.53", "10.1.1.53"},
		{dem.KindDNS, " 10.1.1.53:53 ", "10.1.1.53"},
		{dem.KindDNS, "[2001:db8::53]:53", "2001:db8::53"},
		{dem.KindDNS, "2001:db8::53", "2001:db8::53"},
		{dem.KindDNS, "", ""},
		{dem.KindHTTP, "10.1.1.53", ""},
	} {
		if got := demResolverHost(dem.WireTarget{Kind: c.kind, Resolver: c.resolver}); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.kind, c.resolver, got, c.want)
		}
	}
}
