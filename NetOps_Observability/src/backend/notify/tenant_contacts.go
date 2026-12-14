// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package notify

// tenant_contacts.go — the senders behind a tenant's own EMAIL and SMS
// contacts (A5, owner policy 2026-12-03: a critical security alert reaches the
// customer "in all the possible ways the customer configures").
//
// WHO CHOOSES WHAT:
//
//   - the TENANT chooses the recipients (internal/alertcontacts; tenant data,
//     tenant_iso FORCE RLS) and nothing else;
//   - the PLATFORM OWNER's provider carries them: the SMTP relay, the Twilio
//     account or the SNS credential already configured under Platform →
//     Notifications. A tenant never sees, sets or supplies a provider secret.
//     The provider is read at SEND time, so a rotated password applies to the
//     next message.
//
// SHAPE: one job per recipient (the router fans out), so a retry re-sends to
// the recipient that failed only, and no recipient sees another's address.
// Email is plain text with the message lines and the advisory links; SMS is ONE
// segment (160 characters) naming the severity and the headline — never a
// username (the security notifier redacts them before the text exists) and
// never a device credential.
//
// COST BOUND (§9): every tenant has an hourly SMS budget (default 20 texts).
// A text over it is refused locally with ErrPushBudgetExhausted, which the
// dispatcher never retries and counts as budget_exhausted.
//
// OUTBOUND: the senders are the existing notify Email / Twilio / SNS types, so
// they ride the platform's outbound network layer (internal/egress via the
// shared safehttp transport and the SMTP trust pool) exactly as the platform's
// own channels do.

import (
	"errors"
	"fmt"
	"mime"
	"strings"
	"sync"
	"time"

	"netops/backend/models"
)

// SMS providers a tenant contact can ride.
const (
	SMSProviderTwilio = "twilio"
	SMSProviderSNS    = "sns"
)

// DefaultTenantSMSPerHour is the per-tenant hourly SMS budget.
const DefaultTenantSMSPerHour = 20

// tenantSMSBudgetsMax bounds the per-tenant budget map (§9).
const tenantSMSBudgetsMax = 10000

// TenantContactProviders are the platform owner's providers, each read at send
// time. A nil func or a false answer means "not available". The configs carry
// secrets; they never leave this file except into the provider request.
type TenantContactProviders struct {
	SMTP   func() (SMTPConfig, bool)
	Twilio func() (TwilioConfig, bool)
	// SNS returns the channel config and the resolved credential (the key pair
	// saved under Platform → Notifications; the hidden environment break-glass
	// only when none is saved).
	SNS func() (cfg SNSConfig, cred AWSCredentials, ok bool)
	// BaseURL is the dashboard's public URL for the "open Correlix" link
	// (optional; RCA_BASE_URL).
	BaseURL string
	// SMSPerHour is the per-tenant hourly SMS budget (≤0 → the default).
	SMSPerHour int
	Now        func() time.Time

	// Test seams: a fake Twilio origin / SNS endpoint. Production leaves both
	// empty (a test must never send a real, billable message).
	TwilioBase  string
	SNSEndpoint string
}

// TenantContactSenders builds the per-recipient senders.
type TenantContactSenders struct {
	p TenantContactProviders

	mu      sync.Mutex
	budgets map[string]*PushBudget
}

// NewTenantContactSenders wires the providers.
func NewTenantContactSenders(p TenantContactProviders) *TenantContactSenders {
	if p.SMSPerHour <= 0 {
		p.SMSPerHour = DefaultTenantSMSPerHour
	}
	if p.Now == nil {
		p.Now = time.Now
	}
	return &TenantContactSenders{p: p, budgets: map[string]*PushBudget{}}
}

// smtp returns a usable SMTP provider: enabled, with a relay and a sender.
func (s *TenantContactSenders) smtp() (SMTPConfig, bool) {
	if s == nil || s.p.SMTP == nil {
		return SMTPConfig{}, false
	}
	c, ok := s.p.SMTP()
	if !ok || !c.Enabled || strings.TrimSpace(c.Host) == "" || strings.TrimSpace(c.From) == "" {
		return SMTPConfig{}, false
	}
	return c, true
}

func (s *TenantContactSenders) twilio() (TwilioConfig, bool) {
	if s == nil || s.p.Twilio == nil {
		return TwilioConfig{}, false
	}
	c, ok := s.p.Twilio()
	if !ok || !c.Enabled || c.AccountSID == "" || c.AuthToken == "" || c.From == "" {
		return TwilioConfig{}, false
	}
	return c, true
}

func (s *TenantContactSenders) sns() (SNSConfig, AWSCredentials, bool) {
	if s == nil || s.p.SNS == nil {
		return SNSConfig{}, AWSCredentials{}, false
	}
	c, cred, ok := s.p.SNS()
	if !ok || !c.Enabled || !cred.Usable() {
		return SNSConfig{}, AWSCredentials{}, false
	}
	if region := snsRegion(c); region == "" {
		return SNSConfig{}, AWSCredentials{}, false
	}
	return c, cred, true
}

func snsRegion(c SNSConfig) string {
	if r := strings.TrimSpace(c.Region); r != "" {
		return r
	}
	return SNSRegionFromARN(c.TopicARN)
}

// EmailAvailable reports whether the platform has an SMTP relay a tenant's
// email contacts can ride.
func (s *TenantContactSenders) EmailAvailable() bool {
	_, ok := s.smtp()
	return ok
}

// SMSProvider names the provider a tenant's SMS contacts ride ("" = none).
// Twilio first, then SNS.
func (s *TenantContactSenders) SMSProvider() string {
	if _, ok := s.twilio(); ok {
		return SMSProviderTwilio
	}
	if _, _, ok := s.sns(); ok {
		return SMSProviderSNS
	}
	return ""
}

// Build makes the sender for ONE recipient of one tenant's contact lane. nil
// when the lane is not a contact lane, has not exactly one recipient, or the
// platform has no provider for it (the router logs that the message did not
// go out).
func (s *TenantContactSenders) Build(tenant string, l TenantLane) Channel {
	if s == nil || len(l.Targets) != 1 {
		return nil
	}
	to := strings.TrimSpace(l.Targets[0])
	if to == "" {
		return nil
	}
	switch l.System {
	case TenantLaneEmail:
		c, ok := s.smtp()
		if !ok {
			return nil
		}
		e := NewEmail(HostPort(c.Host, c.Port), c.From).
			WithAuth(c.User, c.Pass).
			WithRecipients(to).
			WithTLSOnConnect(strings.EqualFold(c.Security, "tls"))
		return &tenantEmail{e: e, base: s.p.BaseURL}
	case TenantLaneSMS:
		return &tenantSMS{s: s, tenant: tenant, to: to}
	}
	return nil
}

// budgetFor is the tenant's hourly SMS bucket.
func (s *TenantContactSenders) budgetFor(tenant string) *PushBudget {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.budgets[tenant]
	if !ok {
		if len(s.budgets) >= tenantSMSBudgetsMax {
			// Bounded: forget every bucket rather than grow without limit. A
			// refilled bucket over-allows at most one hour's budget.
			s.budgets = map[string]*PushBudget{}
		}
		b = NewPushBudget("tenant-sms-"+tenant, s.p.SMSPerHour, 0, s.p.Now)
		s.budgets[tenant] = b
	}
	return b
}

// ── email ───────────────────────────────────────────────────────────────────

type tenantEmail struct {
	e    *Email
	base string
}

func (t *tenantEmail) Name() string { return "tenant-email" }

func (t *tenantEmail) Send(a models.Alert) error {
	return t.e.SendDocument(TenantEmailSubject(a), "text/plain; charset=UTF-8", TenantEmailBody(a, t.base))
}

// alertTitle is the message headline: the composer's title label, else the
// summary's first sentence-ish.
func alertTitle(a models.Alert) string {
	title := strings.TrimSpace(a.Labels["title"])
	if title == "" {
		title = strings.TrimSpace(a.Summary)
	}
	if title == "" {
		title = a.Rule
	}
	return title
}

// headerSafe strips control characters (a CR/LF in a header is an injection)
// and bounds the text.
func headerSafe(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max-1]) + "…"
	}
	return s
}

func severityWord(sev string) string {
	sev = strings.ToUpper(strings.TrimSpace(sev))
	if sev == "" {
		return "ALERT"
	}
	return sev
}

// TenantEmailSubject is the encoded Subject header value.
func TenantEmailSubject(a models.Alert) string {
	return mime.QEncoding.Encode("utf-8", headerSafe("[Correlix] "+severityWord(a.Severity)+": "+alertTitle(a), 180))
}

// TenantEmailBody is the plain-text body: the headline, the message lines
// (device lists, advisory links), the severity and where to look.
func TenantEmailBody(a models.Alert, base string) string {
	var b strings.Builder
	title := alertTitle(a)
	b.WriteString(title)
	b.WriteString("\n\n")
	if s := strings.TrimSpace(a.Summary); s != "" && s != title && !strings.HasPrefix(s, title+" — ") {
		b.WriteString(s)
		b.WriteString("\n\n")
	}
	if d := strings.TrimSpace(a.Description); d != "" {
		b.WriteString(d)
		b.WriteString("\n\n")
	}
	fmt.Fprintf(&b, "Severity: %s\n", strings.ToLower(severityWord(a.Severity)))
	if !a.FiredAt.IsZero() {
		fmt.Fprintf(&b, "Time: %s\n", a.FiredAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	b.WriteString("\n")
	if base = strings.TrimRight(strings.TrimSpace(base), "/"); base != "" {
		fmt.Fprintf(&b, "Open Correlix: %s/#/security/notifications\n", base)
	} else {
		b.WriteString("Open Correlix → Security → Notifications for the details.\n")
	}
	b.WriteString("\nYou receive this because your workspace lists this address as a notification contact.\n")
	return b.String()
}

// ── SMS ─────────────────────────────────────────────────────────────────────

type tenantSMS struct {
	s      *TenantContactSenders
	tenant string
	to     string
}

func (t *tenantSMS) Name() string { return "tenant-sms" }

// TenantSMSText is the one-segment text: severity and headline only.
func TenantSMSText(a models.Alert) string {
	text := headerSafe("Correlix "+severityWord(a.Severity)+": "+alertTitle(a), 1000)
	const tail = " — open Correlix for details."
	if r := []rune(text + tail); len(r) <= maxSMSText {
		return text + tail
	}
	if r := []rune(text); len(r) > maxSMSText {
		return string(r[:maxSMSText-1]) + "…"
	}
	return text
}

func (t *tenantSMS) Send(a models.Alert) error {
	if !t.s.budgetFor(t.tenant).Take(false) {
		return fmt.Errorf("%w: this workspace's hourly SMS allowance (%d) is spent", ErrPushBudgetExhausted, t.s.p.SMSPerHour)
	}
	text := TenantSMSText(a)
	if c, ok := t.s.twilio(); ok {
		tw := NewTwilio(c.AccountSID, c.AuthToken, c.From, t.to)
		if t.s.p.TwilioBase != "" {
			tw = tw.WithEndpoint(t.s.p.TwilioBase)
		}
		return tw.Text(text)
	}
	if c, cred, ok := t.s.sns(); ok {
		sn := NewSNS(cred.AccessKeyID, cred.SecretAccessKey, snsRegion(c), t.to, "").WithSessionToken(cred.SessionToken)
		if t.s.p.SNSEndpoint != "" {
			sn = sn.WithEndpoint(t.s.p.SNSEndpoint)
		}
		if sn.endpoint == "" {
			return errors.New("sns: endpoint unresolved")
		}
		return sn.publish(text, "PhoneNumber", t.to)
	}
	return errors.New("no SMS provider is configured on this platform")
}
