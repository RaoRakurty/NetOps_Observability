// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ca.go — validation of an uploaded inspection CA bundle.
//
// An inspection CA is a trust anchor for every outbound connection, so an
// upload is held to a strict shape: PEM CERTIFICATE blocks only, each one a CA
// certificate inside its validity window, the whole upload bounded. A private
// key anywhere in the upload refuses the whole upload — whoever pasted it has
// leaked it, and storing it would make it ours to leak again.

// Bounds (§9).
const (
	// MaxPEMBytes caps one upload. A CA bundle of a few certificates is a few
	// KiB; 64 KiB leaves room for a long chain and nothing for abuse.
	MaxPEMBytes = 64 << 10
	// MaxCAs caps the trusted inspection CAs held in the record.
	MaxCAs = 20
	// MaxLabelLen caps the administrator's label for a CA.
	MaxLabelLen = 120
)

// Validation sentences — shown to the administrator as written.
var (
	ErrPEMEmpty      = errors.New("Paste or upload at least one certificate (PEM text that starts with -----BEGIN CERTIFICATE-----).")
	ErrPEMTooLarge   = fmt.Errorf("The upload is larger than %d KiB. Upload only the CA certificate(s) of your inspection gateway.", MaxPEMBytes>>10)
	ErrPEMPrivateKey = errors.New("The upload contains a PRIVATE KEY. Correlix never accepts a private key here — only the CA certificate. Treat the key as exposed and upload the certificate alone.")
	ErrPEMNotCert    = errors.New("The upload contains something other than certificates. Upload PEM CERTIFICATE blocks only.")
	ErrPEMGarbage    = errors.New("The upload is not valid PEM text. Export the CA certificate as PEM (Base-64), not DER or PKCS#12.")
	ErrCertParse     = errors.New("A certificate in the upload could not be read.")
	ErrCertNotCA     = errors.New("A certificate in the upload is not a certificate authority (it is a server or user certificate). Upload the CA that signs the certificates your gateway presents.")
	ErrCertExpired   = errors.New("A certificate in the upload has expired.")
	ErrCertNotYet    = errors.New("A certificate in the upload is not valid yet (check the clock of this server).")
	ErrTooManyCAs    = fmt.Errorf("At most %d inspection CA certificates can be trusted. Remove one you no longer need first.", MaxCAs)
)

// CertInfo describes one certificate the way the settings page shows it.
type CertInfo struct {
	Subject           string    `json:"subject"`
	SubjectCN         string    `json:"subject_cn"`
	SubjectOrg        string    `json:"subject_org"`
	Issuer            string    `json:"issuer"`
	IssuerCN          string    `json:"issuer_cn"`
	IssuerOrg         string    `json:"issuer_org"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"` // upper-case hex, colon-separated
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	IsCA              bool      `json:"is_ca"`
	SelfSigned        bool      `json:"self_signed"`
}

// Describe renders a certificate's identity facts.
func Describe(c *x509.Certificate) CertInfo {
	return CertInfo{
		Subject:           c.Subject.String(),
		SubjectCN:         c.Subject.CommonName,
		SubjectOrg:        firstOrg(c.Subject),
		Issuer:            c.Issuer.String(),
		IssuerCN:          c.Issuer.CommonName,
		IssuerOrg:         firstOrg(c.Issuer),
		FingerprintSHA256: Fingerprint(c.Raw),
		NotBefore:         c.NotBefore.UTC(),
		NotAfter:          c.NotAfter.UTC(),
		IsCA:              c.BasicConstraintsValid && c.IsCA,
		SelfSigned:        bytes.Equal(c.RawSubject, c.RawIssuer),
	}
}

func firstOrg(n pkix.Name) string {
	if len(n.Organization) > 0 {
		return n.Organization[0]
	}
	return ""
}

// Fingerprint is the SHA-256 of the DER bytes, upper-case hex pairs joined by
// colons — the form browsers and openssl -fingerprint print.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// NormalizeFingerprint folds the forms an administrator may type (lower case,
// no colons, spaces) into Fingerprint's form; "" when it is not 32 bytes of hex.
func NormalizeFingerprint(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(s[i : i+2])
	}
	return b.String()
}

// ParseCAPEM validates an upload and returns its certificates. Every block
// must be a CERTIFICATE; any private key refuses the whole upload; every
// certificate must be a CA within its validity window at now.
func ParseCAPEM(data []byte, now time.Time) ([]*x509.Certificate, error) {
	if len(data) > MaxPEMBytes {
		return nil, ErrPEMTooLarge
	}
	// A private key anywhere refuses the upload — checked on the raw text
	// first so a malformed key block cannot slip past the decoder.
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		return nil, ErrPEMPrivateKey
	}
	rest := bytes.TrimSpace(data)
	if len(rest) == 0 {
		return nil, ErrPEMEmpty
	}
	var out []*x509.Certificate
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, ErrPEMGarbage
		}
		if block.Type != "CERTIFICATE" {
			if strings.Contains(block.Type, "PRIVATE KEY") {
				return nil, ErrPEMPrivateKey
			}
			return nil, ErrPEMNotCert
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrCertParse
		}
		if err := CheckCA(c, now); err != nil {
			return nil, err
		}
		out = append(out, c)
		rest = bytes.TrimSpace(next)
	}
	if len(out) == 0 {
		return nil, ErrPEMEmpty
	}
	return out, nil
}

// CheckCA is the per-certificate rule: a CA (basicConstraints CA:TRUE, and
// when key usage is present it allows certificate signing) inside its
// validity window.
func CheckCA(c *x509.Certificate, now time.Time) error {
	if !c.BasicConstraintsValid || !c.IsCA {
		return ErrCertNotCA
	}
	if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
		return ErrCertNotCA
	}
	if now.After(c.NotAfter) {
		return ErrCertExpired
	}
	if now.Before(c.NotBefore) {
		return ErrCertNotYet
	}
	return nil
}

// EncodePEM renders one certificate as a PEM block.
func EncodePEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// parseStoredCA re-parses a stored CA (one PEM block). The stored record is
// re-validated on every read except for expiry: an expired CA stays listed
// (marked expired) so the administrator sees why it stopped working, and
// x509 verification refuses it on its own.
func parseStoredCA(pemText string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrPEMGarbage
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, ErrCertParse
	}
	if !c.BasicConstraintsValid || !c.IsCA {
		return nil, ErrCertNotCA
	}
	return c, nil
}
