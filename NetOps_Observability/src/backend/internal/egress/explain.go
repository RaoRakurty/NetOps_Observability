// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
)

// explain.go — one plain answer for "why can't Correlix reach X".
//
// Every feature status that can fail on egress (advisory sources, the Iris
// model test, cloud connector tests, ITSM and notification tests) maps an
// egress failure through Explain so the administrator reads the SAME sentence
// and the same link, wherever they meet it.

// Where the setting lives and where it is documented.
const (
	GUILocation = "Platform → Configuration → Outbound network"
	DocPath     = "/docs/administration/outbound-network"
)

// Kind is the class of an outbound failure.
type Kind string

const (
	KindOK           Kind = "ok"
	KindDNS          Kind = "dns"
	KindTCP          Kind = "tcp"
	KindTimeout      Kind = "timeout"
	KindProxy        Kind = "proxy"
	KindTLSUntrusted Kind = "tls_untrusted"
	KindTLSHostname  Kind = "tls_hostname"
	KindTLSExpired   Kind = "tls_expired"
	KindTLS          Kind = "tls"
	KindBlocked      Kind = "blocked"
	KindOther        Kind = "other"
)

// The shared sentences.
const (
	UntrustedMessage = "TLS inspection detected — the certificate presented is not trusted. Trust your inspection CA in " +
		GUILocation + " (see " + DocPath + ")."
	ProxyMessage = "The outbound proxy refused the connection or could not be reached. Check the proxy in " +
		GUILocation + " (see " + DocPath + ")."
	DNSMessage = "The name could not be resolved from this server. If internet names resolve only through your proxy, set the proxy in " +
		GUILocation + " (see " + DocPath + ")."
)

// Classify names the class of an outbound error. It works on typed errors
// and, because many callers wrap with %v, on their text too.
func Classify(err error) Kind {
	if err == nil {
		return KindOK
	}
	var cve *tls.CertificateVerificationError
	if errors.As(err, &cve) {
		return classifyVerify(cve.Err)
	}
	if k := classifyVerify(err); k != KindTLS {
		return k
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return KindTimeout
		}
		return KindDNS
	}
	return ClassifyText(err.Error())
}

func classifyVerify(err error) Kind {
	var ua x509.UnknownAuthorityError
	if errors.As(err, &ua) {
		return KindTLSUntrusted
	}
	var he x509.HostnameError
	if errors.As(err, &he) {
		return KindTLSHostname
	}
	var ci x509.CertificateInvalidError
	if errors.As(err, &ci) {
		if ci.Reason == x509.Expired {
			return KindTLSExpired
		}
		return KindTLSUntrusted
	}
	return KindTLS
}

// ClassifyText classifies an error that only survives as text (a stored
// status line, a wrapped %v).
func ClassifyText(s string) Kind {
	l := strings.ToLower(s)
	switch {
	case l == "":
		return KindOK
	case strings.Contains(l, "certificate signed by unknown authority"),
		strings.Contains(l, "certificate is not trusted"),
		strings.Contains(l, "self-signed certificate"),
		strings.Contains(l, "self signed certificate"):
		return KindTLSUntrusted
	case strings.Contains(l, "x509: certificate is valid for"), strings.Contains(l, "not valid for any names"):
		return KindTLSHostname
	case strings.Contains(l, "certificate has expired"), strings.Contains(l, "is not yet valid"):
		return KindTLSExpired
	case strings.Contains(l, "proxyconnect"), strings.Contains(l, "proxy authentication required"),
		strings.Contains(l, "proxy refused"), strings.Contains(l, "proxy error"):
		return KindProxy
	case strings.Contains(l, "ssrf guard"), strings.Contains(l, "non-public address"):
		return KindBlocked
	case strings.Contains(l, "no such host"), strings.Contains(l, "server misbehaving"),
		strings.Contains(l, "temporary failure in name resolution"):
		return KindDNS
	case strings.Contains(l, "i/o timeout"), strings.Contains(l, "deadline exceeded"),
		strings.Contains(l, "timeout awaiting"), strings.Contains(l, "client.timeout"):
		return KindTimeout
	case strings.Contains(l, "connection refused"), strings.Contains(l, "no route to host"),
		strings.Contains(l, "network is unreachable"), strings.Contains(l, "connection reset"):
		return KindTCP
	case strings.Contains(l, "tls: "), strings.Contains(l, "x509: "):
		return KindTLS
	}
	return KindOther
}

// Explain is the shared plain sentence for an egress failure the
// administrator can fix in Outbound network; "" when the error is not one.
func Explain(err error) string {
	if err == nil {
		return ""
	}
	return messageFor(Classify(err))
}

// ExplainText is Explain for an error that survives only as text.
func ExplainText(s string) string { return messageFor(ClassifyText(s)) }

func messageFor(k Kind) string {
	switch k {
	case KindTLSUntrusted:
		return UntrustedMessage
	case KindProxy:
		return ProxyMessage
	}
	return ""
}

// Annotate appends the shared sentence to a feature's own error text when the
// failure is one Outbound network fixes; otherwise it returns msg unchanged.
// Use it where a status or test result is rendered for an administrator.
func Annotate(msg string, err error) string {
	hint := Explain(err)
	if hint == "" || strings.Contains(msg, GUILocation) {
		return msg
	}
	if msg == "" {
		return hint
	}
	return msg + " — " + hint
}

// AnnotateText is Annotate for a stored text status.
func AnnotateText(msg string) string {
	hint := ExplainText(msg)
	if hint == "" || strings.Contains(msg, GUILocation) {
		return msg
	}
	return msg + " — " + hint
}
