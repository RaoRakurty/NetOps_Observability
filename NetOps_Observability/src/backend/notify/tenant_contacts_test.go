// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package notify

// tenant_contacts_test.go — A5: a tenant's own email and SMS contacts. Fakes
// only: the SMTP relay is a local listener, Twilio and SNS are httptest
// servers; no real, billable message is ever sent. Every credential in here is
// assembled from parts at run time (gitleaks scans test files too).

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/models"
)

// contactRecorder records what each contact sender received.
type contactRecorder struct {
	mu   sync.Mutex
	hits []contactHit
	fail map[string]error // recipient → error
}

type contactHit struct {
	tenant, system, to string
	alert              models.Alert
}

func (c *contactRecorder) build(tenant string, l TenantLane) Channel {
	if len(l.Targets) != 1 {
		return nil
	}
	return &contactFake{c: c, tenant: tenant, system: l.System, to: l.Targets[0]}
}

func (c *contactRecorder) all() []contactHit {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]contactHit(nil), c.hits...)
}

type contactFake struct {
	c                  *contactRecorder
	tenant, system, to string
}

func (f *contactFake) Name() string { return "fake-" + f.system }
func (f *contactFake) Send(a models.Alert) error {
	f.c.mu.Lock()
	defer f.c.mu.Unlock()
	if err := f.c.fail[f.to]; err != nil {
		return err
	}
	f.c.hits = append(f.c.hits, contactHit{tenant: f.tenant, system: f.system, to: f.to, alert: a})
	return nil
}

func newContactRouter(t *testing.T, lanes map[string][]TenantLane) (*TenantWatchRouter, *Dispatcher, *laneRecorder, *contactRecorder, *logSink) {
	t.Helper()
	d := NewDispatcher()
	fastRetries(d)
	t.Cleanup(d.Close)
	rec := &laneRecorder{fail: map[string]error{}}
	cr := &contactRecorder{fail: map[string]error{}}
	logs := &logSink{}
	d.SetLogger(logs.log)
	r := NewTenantWatchRouter(d, TenantWatchDeps{
		Lanes:        func(tenant string) []TenantLane { return lanes[tenant] },
		Build:        rec.buildWithPD,
		BuildContact: cr.build,
		Log:          logs.log,
	})
	return r, d, rec, cr, logs
}

func TestContactLanesFanOutOnePerRecipientAndStayInTheirTenant(t *testing.T) {
	r, _, rec, cr, _ := newContactRouter(t, map[string][]TenantLane{
		"acme": {
			{System: TenantLaneSlack, Secret: "https://hooks.example/A"},
			{System: TenantLaneEmail, Targets: []string{"noc@acme.example", "sec@acme.example"}},
			{System: TenantLaneSMS, Targets: []string{"+14155550100"}},
		},
		"globex": {
			{System: TenantLaneEmail, Targets: []string{"noc@globex.example"}},
			{System: TenantLaneSMS, Targets: []string{"+14155550199"}},
		},
	})
	r.Fire("acme", watchAlert("sec-1"))
	waitUntil(t, "fire reached slack + 2 emails + 1 sms", func() bool { return len(rec.hits()) == 1 && len(cr.all()) == 3 })
	waitUntil(t, "queue drained", func() bool { return r.d.QueueDepth() == 0 })
	seen := map[string]bool{}
	for _, h := range cr.all() {
		if h.tenant != "acme" || strings.Contains(h.to, "globex") || h.to == "+14155550199" {
			t.Fatalf("acme's alert reached another tenant's recipient: %+v", h)
		}
		seen[h.system+":"+h.to] = true
	}
	for _, want := range []string{"email:noc@acme.example", "email:sec@acme.example", "sms:+14155550100"} {
		if !seen[want] {
			t.Fatalf("missing %s in %v", want, seen)
		}
	}
}

func TestContactLanesNoticeReachesEmailNotSMSAndResolveIsAClearMessage(t *testing.T) {
	r, _, rec, cr, _ := newContactRouter(t, map[string][]TenantLane{
		"acme": {
			{System: TenantLaneTeams, Secret: "https://teams.example/x"},
			{System: TenantLaneEmail, Targets: []string{"noc@acme.example"}},
			{System: TenantLaneSMS, Targets: []string{"+14155550100"}},
			{System: TenantLanePagerDuty, Secret: "rk-acme"},
		},
	})
	if n := r.Notice("acme", models.Alert{ID: "digest-1", Severity: "info", Summary: "Daily security digest"}); n != 2 {
		t.Fatalf("a notice goes to chat + email only: queued to %d lanes", n)
	}
	waitUntil(t, "notice delivered", func() bool { return len(rec.hits()) == 1 && len(cr.all()) == 1 })
	if h := cr.all()[0]; h.system != TenantLaneEmail {
		t.Fatalf("notice reached %s; SMS never carries a notice", h.system)
	}

	a := watchAlert("sec-2")
	r.Fire("acme", a)
	waitUntil(t, "fire delivered", func() bool { return len(rec.hits()) == 3 && len(cr.all()) == 3 })
	r.Resolve("acme", a)
	waitUntil(t, "resolve delivered", func() bool { return len(rec.hits()) == 5 && len(cr.all()) == 5 })
	for _, h := range cr.all()[3:] {
		if h.alert.Severity != "resolved" || !strings.HasPrefix(h.alert.Summary, "Resolved") {
			t.Fatalf("a contact lane's episode end must read as resolved: %+v", h.alert)
		}
	}
}

func TestContactLaneUpdateGoesToTheOpenEpisodesLanesWithTheSameID(t *testing.T) {
	lanes := map[string][]TenantLane{
		"acme": {
			{System: TenantLaneEmail, Targets: []string{"noc@acme.example"}},
			{System: TenantLanePagerDuty, Secret: "rk-acme"},
		},
	}
	r, _, rec, cr, _ := newContactRouter(t, lanes)
	a := watchAlert("sna-1")
	r.Fire("acme", a)
	waitUntil(t, "fire delivered", func() bool { return len(rec.hits()) == 1 && len(cr.all()) == 1 })
	// The tenant edits its contacts between the start and the update: the update
	// still reaches the lanes the START reached (PagerDuty appends by key).
	lanes["acme"] = nil
	upd := a
	upd.Summary = "now 3 devices"
	r.Update("acme", upd)
	waitUntil(t, "update delivered", func() bool { return len(rec.hits()) == 2 && len(cr.all()) == 2 })
	for _, h := range rec.hits() {
		if h.alertID != "sna-1" || h.resolve {
			t.Fatalf("update must re-trigger the same id: %+v", h)
		}
	}
	var buf bytes.Buffer
	r.WriteMetrics(&buf)
	if !strings.Contains(buf.String(), `netops_notify_tenant_watch_total{outcome="updated"} 1`) {
		t.Fatalf("update not counted:\n%s", buf.String())
	}
	// Update of a closed episode is a fresh Fire.
	r.Resolve("acme", a)
	lanes["acme"] = []TenantLane{{System: TenantLaneEmail, Targets: []string{"noc@acme.example"}}}
	r.Update("acme", watchAlert("sna-2"))
	waitUntil(t, "update-as-fire delivered", func() bool { return len(cr.all()) == 4 })
}

func TestContactLaneFailureLogNeverCarriesTheRecipient(t *testing.T) {
	r, d, _, cr, logs := newContactRouter(t, map[string][]TenantLane{
		"acme": {{System: TenantLaneEmail, Targets: []string{"Noc@Acme.example"}}},
	})
	cr.fail["Noc@Acme.example"] = errors.New("550 5.1.1 <noc@acme.example>: Recipient address rejected")
	r.Fire("acme", watchAlert("sec-3"))
	waitUntil(t, "failure recorded", func() bool { return d.statsSnapshot("tenant-email").failed == 1 })
	txt := strings.ToLower(logs.text())
	if strings.Contains(txt, "noc@acme.example") || !strings.Contains(txt, "[recipient]") {
		t.Fatalf("recipient leaked into the delivery log:\n%s", logs.text())
	}
}

func TestContactLaneWithoutRecipientsOrSenderIsDropped(t *testing.T) {
	d := NewDispatcher()
	fastRetries(d)
	t.Cleanup(d.Close)
	logs := &logSink{}
	r := NewTenantWatchRouter(d, TenantWatchDeps{
		Lanes: func(string) []TenantLane {
			return []TenantLane{{System: TenantLaneEmail}, {System: TenantLaneSMS, Targets: []string{"+14155550100"}}}
		},
		Log: logs.log,
	})
	r.Fire("acme", watchAlert("sec-4"))
	if !strings.Contains(logs.text(), "could not be built") {
		t.Fatalf("a contact lane with no sender must be logged as not delivered:\n%s", logs.text())
	}
}

// ── the real senders, against local fakes ────────────────────────────────────

func secAlert() models.Alert {
	return models.Alert{
		ID: "sna-abc", Rule: "security.psirt_advisory_exposed", Severity: "critical",
		Summary:     "Critical advisory affects a configured feature: cisco-sa-test affects 2 devices — https://sec.example/cisco-sa-test",
		Description: "IOS XE web UI privilege escalation (CVSS 10, known exploited). https://sec.example/cisco-sa-test\nedge-1\nedge-2",
		Labels:      map[string]string{"title": "Critical advisory affects a configured feature: cisco-sa-test affects 2 devices"},
		FiredAt:     time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
	}
}

// fakeRelay accepts one SMTP conversation and returns its transcript.
func fakeRelay(t *testing.T) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var seen strings.Builder
		buf := make([]byte, 8192)
		write := func(s string) { _, _ = c.Write([]byte(s)) }
		write("220 relay.example ESMTP\r\n")
		inData := false
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			chunk := string(buf[:n])
			seen.WriteString(chunk)
			switch {
			case inData:
				if strings.HasSuffix(seen.String(), "\r\n.\r\n") {
					inData = false
					write("250 Queued\r\n")
				}
			case strings.HasPrefix(chunk, "EHLO"), strings.HasPrefix(chunk, "HELO"):
				write("250-relay.example\r\n250 SIZE 1000000\r\n")
			case strings.HasPrefix(chunk, "MAIL FROM"), strings.HasPrefix(chunk, "RCPT TO"):
				write("250 OK\r\n")
			case strings.HasPrefix(chunk, "DATA"):
				inData = true
				write("354 go ahead\r\n")
			case strings.HasPrefix(chunk, "QUIT"):
				write("221 Bye\r\n")
				got <- seen.String()
				return
			}
		}
		got <- seen.String()
	}()
	return ln.Addr().String(), got
}

func TestTenantEmailSenderUsesThePlatformRelayAndOnlyTheOneRecipient(t *testing.T) {
	addr, got := fakeRelay(t)
	host, port, _ := net.SplitHostPort(addr)
	p := 0
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	relayPass := strings.Join([]string{"relay", "pass", "x9"}, "-")
	s := NewTenantContactSenders(TenantContactProviders{
		SMTP: func() (SMTPConfig, bool) {
			return SMTPConfig{Enabled: true, Host: host, Port: p, From: "correlix@platform.example", Pass: relayPass, Security: "none"}, true
		},
		BaseURL: "https://correlix.example/",
	})
	if !s.EmailAvailable() {
		t.Fatal("an enabled relay with a sender must be available")
	}
	ch := s.Build("acme", TenantLane{System: TenantLaneEmail, Targets: []string{"noc@acme.example"}})
	if ch == nil || ch.Name() != "tenant-email" {
		t.Fatalf("build = %v", ch)
	}
	if err := ch.Send(secAlert()); err != nil {
		t.Fatalf("send: %v", err)
	}
	var conv string
	select {
	case conv = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("relay never completed")
	}
	if strings.Count(conv, "RCPT TO:") != 1 || !strings.Contains(conv, "RCPT TO:<noc@acme.example>") {
		t.Fatalf("exactly one recipient expected:\n%s", conv)
	}
	if strings.Contains(conv, relayPass) {
		t.Fatal("the relay credential appeared in the message")
	}
	for _, want := range []string{"https://sec.example/cisco-sa-test", "edge-1", "edge-2", "https://correlix.example/#/security/notifications", "Severity: critical", "text/plain"} {
		if !strings.Contains(conv, want) {
			t.Errorf("message missing %q:\n%s", want, conv)
		}
	}
	var subj string
	for _, line := range strings.Split(conv, "\r\n") {
		if strings.HasPrefix(line, "Subject: ") {
			subj = strings.TrimPrefix(line, "Subject: ")
		}
	}
	dec, err := new(mime.WordDecoder).DecodeHeader(subj)
	if err != nil || !strings.HasPrefix(dec, "[Correlix] CRITICAL: Critical advisory") {
		t.Fatalf("subject = %q (%q, %v)", subj, dec, err)
	}
}

func TestTenantEmailSubjectCannotInjectHeaders(t *testing.T) {
	a := secAlert()
	a.Labels["title"] = "x\r\nBcc: attacker@evil.example"
	s := TenantEmailSubject(a)
	if strings.ContainsAny(s, "\r\n") {
		t.Fatalf("subject carries a line break: %q", s)
	}
}

type fakeTwilio struct {
	mu    sync.Mutex
	forms []url.Values
	auth  []string
	code  int
}

func newFakeTwilio(t *testing.T) (*fakeTwilio, *httptest.Server) {
	f := &fakeTwilio{code: http.StatusCreated}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		f.mu.Lock()
		f.forms = append(f.forms, form)
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		code := f.code
		f.mu.Unlock()
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func TestTenantSMSViaTwilioIsOneSegmentNamesNoUserAndNoSecret(t *testing.T) {
	f, srv := newFakeTwilio(t)
	token := strings.Join([]string{"tw", "tok", "777"}, "")
	s := NewTenantContactSenders(TenantContactProviders{
		Twilio: func() (TwilioConfig, bool) {
			return TwilioConfig{Enabled: true, AccountSID: "AC" + "test", AuthToken: token, From: "+15005550006"}, true
		},
		TwilioBase: srv.URL,
	})
	if got := s.SMSProvider(); got != SMSProviderTwilio {
		t.Fatalf("provider = %q", got)
	}
	a := secAlert()
	a.Labels["title"] = strings.Repeat("Very long advisory headline ", 20)
	if err := s.Build("acme", TenantLane{System: TenantLaneSMS, Targets: []string{"+14155550100"}}).Send(a); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(f.forms) != 1 {
		t.Fatalf("posts = %d", len(f.forms))
	}
	form := f.forms[0]
	body := form.Get("Body")
	if form.Get("To") != "+14155550100" || form.Get("From") != "+15005550006" {
		t.Fatalf("wrong addressing: %v", form)
	}
	if n := len([]rune(body)); n > 160 || !strings.HasPrefix(body, "Correlix CRITICAL: ") {
		t.Fatalf("body = %q (%d runes)", body, n)
	}
	if strings.Contains(body, token) {
		t.Fatal("the provider token reached the text")
	}
}

func TestTenantSMSViaSNSWhenNoTwilio(t *testing.T) {
	f, srv := newFakeSNS(t)
	s := NewTenantContactSenders(TenantContactProviders{
		Twilio: func() (TwilioConfig, bool) { return TwilioConfig{}, false },
		SNS: func() (SNSConfig, AWSCredentials, bool) {
			return SNSConfig{Enabled: true, Region: "us-east-1", TopicARN: "arn:aws:sns:us-east-1:123456789012:platform"},
				AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "SECRETEXAMPLEKEY"}, true
		},
		SNSEndpoint: srv.URL + "/",
	})
	if got := s.SMSProvider(); got != SMSProviderSNS {
		t.Fatalf("provider = %q", got)
	}
	if err := s.Build("acme", TenantLane{System: TenantLaneSMS, Targets: []string{"+14155550100"}}).Send(secAlert()); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(f.forms) != 1 {
		t.Fatalf("publishes = %d (a tenant SMS must never publish to the platform topic)", len(f.forms))
	}
	form := f.forms[0]
	if form.Get("PhoneNumber") != "+14155550100" || form.Get("TopicArn") != "" {
		t.Fatalf("wrong destination: %v", form)
	}
	if strings.Contains(form.Get("Message"), "SECRETEXAMPLEKEY") || len([]rune(form.Get("Message"))) > 160 {
		t.Fatalf("message = %q", form.Get("Message"))
	}
}

func TestTenantSMSHourlyBudgetIsPerTenantAndNeverRetried(t *testing.T) {
	f, srv := newFakeTwilio(t)
	s := NewTenantContactSenders(TenantContactProviders{
		Twilio: func() (TwilioConfig, bool) {
			return TwilioConfig{Enabled: true, AccountSID: "AC" + "test", AuthToken: "t" + "k", From: "+15005550006"}, true
		},
		TwilioBase: srv.URL,
		SMSPerHour: 2,
	})
	send := func(tenant string) error {
		return s.Build(tenant, TenantLane{System: TenantLaneSMS, Targets: []string{"+14155550100"}}).Send(secAlert())
	}
	if err := send("acme"); err != nil {
		t.Fatal(err)
	}
	if err := send("acme"); err != nil {
		t.Fatal(err)
	}
	err := send("acme")
	if !errors.Is(err, ErrPushBudgetExhausted) {
		t.Fatalf("third text in the hour must be refused locally, got %v", err)
	}
	if _, again := retryPlan(err, 1, true); again {
		t.Fatal("a local budget refusal must never be retried")
	}
	if err := send("globex"); err != nil {
		t.Fatalf("another tenant's budget is its own: %v", err)
	}
	if len(f.forms) != 3 {
		t.Fatalf("provider requests = %d, want 3", len(f.forms))
	}
}

func TestTwilioRejectionIsNotRetried(t *testing.T) {
	if _, again := retryPlan(&TwilioStatusError{Status: 400}, 1, true); again {
		t.Fatal("a 400 from Twilio (bad number) must not be retried — each retry is billable")
	}
	if _, again := retryPlan(&TwilioStatusError{Status: 503}, 1, true); !again {
		t.Fatal("a 5xx stays retryable")
	}
	if got := failureReason(&TwilioStatusError{Status: 401}); got != "rejected" {
		t.Fatalf("reason = %q", got)
	}
}

func TestTenantContactSendersWithoutProvidersBuildNothing(t *testing.T) {
	s := NewTenantContactSenders(TenantContactProviders{
		SMTP: func() (SMTPConfig, bool) { return SMTPConfig{Enabled: false, Host: "relay", From: "a@b.example"}, true },
	})
	if s.EmailAvailable() || s.SMSProvider() != "" {
		t.Fatal("a disabled relay and no SMS provider must read as unavailable")
	}
	if s.Build("acme", TenantLane{System: TenantLaneEmail, Targets: []string{"a@b.example"}}) != nil {
		t.Fatal("no sender without a provider")
	}
	if s.Build("acme", TenantLane{System: TenantLaneEmail, Targets: []string{"a@b.example", "c@d.example"}}) != nil {
		t.Fatal("a sender is built for exactly one recipient")
	}
	var nilS *TenantContactSenders
	if nilS.EmailAvailable() || nilS.SMSProvider() != "" || nilS.Build("acme", TenantLane{}) != nil {
		t.Fatal("nil senders are safe")
	}
}

func TestTenantSMSTextKeepsTheTailWhenItFits(t *testing.T) {
	a := models.Alert{Severity: "critical", Labels: map[string]string{"title": "Telnet was enabled"}}
	if got := TenantSMSText(a); got != "Correlix CRITICAL: Telnet was enabled — open Correlix for details." {
		t.Fatalf("text = %q", got)
	}
}
