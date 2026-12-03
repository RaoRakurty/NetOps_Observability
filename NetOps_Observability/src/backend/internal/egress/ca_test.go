// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseCAPEMAcceptsCABundle(t *testing.T) {
	root := validCA(t, "Versa Root CA", "Versa Networks Inc", nil)
	inter := validCA(t, "Versa Intermediate CA", "Versa Networks Inc", root)
	certs, err := ParseCAPEM([]byte(pemOf(root.cert)+"\n"+pemOf(inter.cert)), time.Now())
	if err != nil {
		t.Fatalf("a valid CA bundle was refused: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certificates, want 2", len(certs))
	}
	info := Describe(certs[1])
	if info.SubjectCN != "Versa Intermediate CA" || info.IssuerCN != "Versa Root CA" || info.SubjectOrg != "Versa Networks Inc" || !info.IsCA || info.SelfSigned {
		t.Fatalf("describe: %+v", info)
	}
	if len(strings.Split(info.FingerprintSHA256, ":")) != 32 {
		t.Fatalf("fingerprint form: %q", info.FingerprintSHA256)
	}
}

func TestParseCAPEMRefusals(t *testing.T) {
	now := time.Now()
	root := validCA(t, "Inspection Root", "Example", nil)
	leaf, leafKey := mkLeaf(t, root, "www.example.com")
	expired := mkCA(t, "Old Root", "Example", nil, now.Add(-48*time.Hour), now.Add(-time.Hour))
	future := mkCA(t, "Future Root", "Example", nil, now.Add(time.Hour), now.Add(48*time.Hour))
	cases := []struct {
		name string
		pem  string
		want error
	}{
		{"empty", "  \n", ErrPEMEmpty},
		{"private key alone", keyPEM(t, leafKey), ErrPEMPrivateKey},
		{"CA plus its private key", pemOf(root.cert) + keyPEM(t, root.key), ErrPEMPrivateKey},
		{"PKCS#8 key header", pemOf(root.cert) + pkcs8PEM(t, leafKey), ErrPEMPrivateKey},
		{"server (leaf) certificate", pemOf(leaf), ErrCertNotCA},
		{"expired CA", pemOf(expired.cert), ErrCertExpired},
		{"not yet valid CA", pemOf(future.cert), ErrCertNotYet},
		{"not PEM (DER-ish)", "MIIBszCCAVmgAwIBAgIBZTAKBggqhkjOPQQDAjA", ErrPEMGarbage},
		{"other block type", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", ErrPEMNotCert},
		{"oversize", strings.Repeat(pemOf(root.cert), MaxPEMBytes/len(pemOf(root.cert))+1), ErrPEMTooLarge},
		{"valid then garbage", pemOf(root.cert) + "trailing junk", ErrPEMGarbage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCAPEM([]byte(tc.pem), now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	root := validCA(t, "R", "O", nil)
	fp := Fingerprint(root.cert.Raw)
	plain := strings.ToLower(strings.ReplaceAll(fp, ":", ""))
	if NormalizeFingerprint(plain) != fp || NormalizeFingerprint(" "+fp+" ") != fp {
		t.Fatal("fingerprint forms do not normalize")
	}
	for _, bad := range []string{"", "AB:CD", strings.Repeat("Z", 64)} {
		if NormalizeFingerprint(bad) != "" {
			t.Fatalf("%q accepted", bad)
		}
	}
}

// pkcs8PEM encodes a key generated at test time as a PKCS#8 "PRIVATE KEY"
// block — no key literal is ever committed (the history is secret-scanned).
func pkcs8PEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
