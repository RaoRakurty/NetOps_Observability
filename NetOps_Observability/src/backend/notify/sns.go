// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"netops/backend/models"
	"netops/backend/safehttp"
)

// SNS sends SMS via Amazon SNS using the `Publish` action.
//
// This file implements AWS Signature Version 4 by hand using only the
// Go stdlib. That keeps the scaffold dependency-free; switch to the
// official aws-sdk-go-v2 if you want STS, IMDS, profile loading, etc.
//
// The DESTINATION (region / phone numbers / topic ARN) and the CREDENTIAL (access
// key ID, secret access key, optional session token) are both admin-managed
// (notify_config.go, SNSConfig): the credential is write-only and sealed at
// rest, and the caller resolves it before handing it to NewSNS. This type
// never logs it and never puts it in an error (§8).
type SNS struct {
	accessKey string
	secretKey string
	// sessionToken is set only for temporary (STS) credentials; it is sent as
	// X-Amz-Security-Token and covered by the signature.
	sessionToken string
	region       string
	numbers      []string
	topicARN     string
	// endpoint is the SNS base URL. Defaulted from the region in NewSNS and
	// overridable ONLY through WithEndpoint, which tests use to point at a
	// local fake. Kept as a field rather than a package var so there is no
	// mutable global (CLAUDE.md §5) and no cross-test interference.
	endpoint string
	client   *http.Client
}

func NewSNS(accessKey, secretKey, region, phoneNumbersCSV, topicARN string) *SNS {
	return &SNS{
		accessKey: accessKey,
		secretKey: secretKey,
		region:    region,
		topicARN:  strings.TrimSpace(topicARN),
		numbers:   SplitList(phoneNumbersCSV),
		endpoint:  snsEndpointFor(region),
		// safehttp (SR-015): the region is admin-controlled and interpolated
		// into the endpoint host, so the outbound call goes through the same
		// SSRF-guarded dialer every other operator-configurable destination uses.
		client: safehttp.Client(15 * time.Second),
	}
}

// snsEndpointFor builds the regional SNS endpoint. The region has already been
// validated against awsRegionRe by the admin boundary; this is the second half
// of that defence — an empty/unset region yields an empty endpoint, and Send
// refuses rather than dialling something half-formed.
func snsEndpointFor(region string) string {
	region = strings.TrimSpace(region)
	if region == "" || !awsRegionRe.MatchString(region) {
		return ""
	}
	return fmt.Sprintf("https://sns.%s.amazonaws.com/", region)
}

// WithEndpoint returns a copy targeting an explicit SNS endpoint. Test seam
// (a local fake SNS), mirroring PagerDuty's overridable endpoint.
func (s *SNS) WithEndpoint(u string) *SNS {
	cp := *s
	cp.endpoint = u
	return &cp
}

// WithSessionToken returns a copy that signs with a temporary credential's
// session token. Empty leaves the sender on a long-term key pair.
func (s *SNS) WithSessionToken(tok string) *SNS {
	cp := *s
	cp.sessionToken = strings.TrimSpace(tok)
	return &cp
}

func (s *SNS) Name() string { return "sns" }

func (s *SNS) Send(a models.Alert) error {
	if s.accessKey == "" || s.secretKey == "" || s.region == "" {
		return errors.New("aws credentials or region not set")
	}
	if s.endpoint == "" {
		return errors.New("sns endpoint unresolved (invalid region)")
	}
	if len(s.numbers) == 0 && s.topicARN == "" {
		return errors.New("neither SNS phone numbers nor a topic ARN configured")
	}

	body := smsBody(a)
	var firstErr error

	if s.topicARN != "" {
		if err := s.publish(body, "TopicArn", s.topicARN); err != nil {
			firstErr = err
		}
	}
	for _, n := range s.numbers {
		if err := s.publish(body, "PhoneNumber", n); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// publish makes a single SNS Publish call. SNS uses query-string-style
// POST bodies, signed with SigV4.
func (s *SNS) publish(message, destKey, destVal string) error {
	form := url.Values{}
	form.Set("Action", "Publish")
	form.Set("Version", "2010-03-31")
	form.Set("Message", message)
	form.Set(destKey, destVal)

	bodyStr := form.Encode()

	req, err := http.NewRequest(http.MethodPost, s.endpoint, strings.NewReader(bodyStr))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	if err := signSigV4(req, []byte(bodyStr), s.accessKey, s.secretKey, s.sessionToken, s.region, "sns", time.Now().UTC()); err != nil {
		return err
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		// F-27 class: an error body is diagnostic text, not a payload — read a
		// bounded prefix. A hostile or broken endpoint must not be able to grow
		// an error message without limit.
		b, _ := io.ReadAll(io.LimitReader(resp.Body, errBodyMaxBytes)) // best-effort: diagnostic snippet; a read error just leaves it empty
		return fmt.Errorf("sns %d: %s", resp.StatusCode, s.redact(string(b)))
	}
	return nil
}

// redact removes the credential from provider text before it becomes an error.
// AWS's SignatureDoesNotMatch body can echo the canonical request, which carries
// every signed header — including X-Amz-Security-Token — and the error reaches
// logs and the admin's test-send result. §8: no credential in any response/log.
func (s *SNS) redact(msg string) string {
	for _, v := range []string{s.sessionToken, s.secretKey, s.accessKey} {
		if v != "" {
			msg = strings.ReplaceAll(msg, v, "[redacted]")
		}
	}
	return msg
}

// ---- AWS SigV4 -------------------------------------------------------------

// signSigV4 signs req in place. sessionToken is optional: when set (temporary
// STS credentials) it is sent as X-Amz-Security-Token and included in the
// signed headers, as AWS requires for a temporary key pair.
func signSigV4(req *http.Request, body []byte, accessKey, secretKey, sessionToken, region, service string, t time.Time) error {
	amzDate := t.Format("20060102T150405Z")
	shortDate := t.Format("20060102")

	payloadHash := sha256Hex(body)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	req.Header.Set("Host", req.Host)

	// Canonical headers — lowercased name, trimmed value, sorted.
	type hpair struct{ k, v string }
	headers := []hpair{
		{"content-type", strings.TrimSpace(req.Header.Get("Content-Type"))},
		{"host", strings.TrimSpace(req.Host)},
		{"x-amz-content-sha256", payloadHash},
		{"x-amz-date", amzDate},
	}
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
		headers = append(headers, hpair{"x-amz-security-token", sessionToken})
	}
	sort.Slice(headers, func(i, j int) bool { return headers[i].k < headers[j].k })

	var canonHeaders, signedHeaders strings.Builder
	for i, h := range headers {
		canonHeaders.WriteString(h.k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(h.v)
		canonHeaders.WriteByte('\n')
		if i > 0 {
			signedHeaders.WriteByte(';')
		}
		signedHeaders.WriteString(h.k)
	}

	canonReq := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL.Path),
		canonicalQuery(req.URL.RawQuery),
		canonHeaders.String(),
		signedHeaders.String(),
		payloadHash,
	}, "\n")

	credScope := strings.Join([]string{shortDate, region, service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credScope,
		sha256Hex([]byte(canonReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), shortDate)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credScope, signedHeaders.String(), signature,
	)
	req.Header.Set("Authorization", auth)
	return nil
}

func canonicalURI(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	// Parse, then re-encode in sorted order, per the SigV4 spec.
	v, err := url.ParseQuery(raw)
	if err != nil {
		return raw
	}
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		vals := v[k]
		sort.Strings(vals)
		for _, val := range vals {
			if i > 0 || b.Len() > 0 {
				b.WriteByte('&')
			}
			b.WriteString(url.QueryEscape(k))
			b.WriteByte('=')
			b.WriteString(url.QueryEscape(val))
		}
	}
	return b.String()
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}
