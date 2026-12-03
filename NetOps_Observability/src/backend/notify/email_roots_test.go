// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package notify

import (
	"crypto/x509"
	"testing"
)

// SMTP TLS trusts the injected outbound pool (the system store plus the
// Outbound network inspection CAs) and never stops verifying; with nothing
// injected it is the system store, as before.
func TestSMTPTLSUsesOutboundRoots(t *testing.T) {
	t.Cleanup(func() { SetOutboundRoots(nil) })
	if c := smtpTLSConfig("smtp.example.com"); c.RootCAs != nil || c.InsecureSkipVerify || c.ServerName != "smtp.example.com" {
		t.Fatalf("default: %+v", c)
	}
	pool := x509.NewCertPool()
	SetOutboundRoots(func() *x509.CertPool { return pool })
	c := smtpTLSConfig("smtp.example.com")
	if c.RootCAs != pool || c.InsecureSkipVerify {
		t.Fatal("SMTP TLS must verify against the injected outbound pool")
	}
}
