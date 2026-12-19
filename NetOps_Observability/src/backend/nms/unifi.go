// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// unifi.go — Ubiquiti UniFi Network controller connector. Ubiquiti device health
// lives in the controller API, not in device SNMP (which is why the SNMP
// `ubiquiti` profile is registered-only). The connector logs in, reads the
// site's device list (/stat/device) and emits the device-level health series
// the env-driven collector (collectors/unifi.go) emitted, now per tenant:
// device_unifi_{state,clients,uptime_seconds,satisfaction_pct,cpu_pct,mem_pct}.
//
// SCOPE (owner hold, unchanged from the collector): device-level monitoring
// only. Per-radio channel utilisation, SSID/band breakdown and the wireless UI
// await the owner's wireless-AP design; controller inventory and reachability
// state are not emitted either (a UniFi device becoming an inventory device is
// a licence-counting decision, not a connector detail).
//
// Two controller generations, one connector:
//   - UniFi OS consoles (UDM, UCG, Cloud Key Gen2+, UniFi OS Server):
//     POST /api/auth/login → a TOKEN cookie; the Network application's API
//     sits behind /proxy/network.
//   - A self-hosted Network application (the classic :8443 controller):
//     POST /api/login → a unifises cookie; the API is at the root.
//
// The generation is read from the controller, not asked of the operator: a
// UniFi OS console answers its base URL with 200, a classic controller
// redirects it to /manage (the detection both maintained open-source UniFi
// clients use). Credentials: username + password, and an optional site id
// (`site`, default "default").

// UniFiAuth performs the UniFi session login.
type UniFiAuth struct{}

// unifiSessionTTL: refresh well inside the controller's idle timeout; a 401 on
// a poll re-authenticates regardless.
const unifiSessionTTL = 25 * time.Minute

// unifiOSCookie is the UniFi OS session cookie. Its presence in the session is
// what tells the poller to use the /proxy/network prefix.
const unifiOSCookie = "TOKEN"

func (UniFiAuth) Authenticate(ctx context.Context, base string, creds Credentials, do Doer) (Session, error) {
	if creds.Username == "" || creds.Password == "" {
		return Session{}, fmt.Errorf("unifi: username/password required")
	}
	base = strings.TrimRight(base, "/")
	unifiOS, err := unifiDetectOS(ctx, base, do)
	if err != nil {
		return Session{}, err
	}
	path := "/api/login"
	if unifiOS {
		path = "/api/auth/login"
	}
	payload, _ := json.Marshal(map[string]string{"username": creds.Username, "password": creds.Password}) // discard: marshalling an in-memory value cannot fail
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(string(payload)))
	if err != nil {
		return Session{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := do.Do(req)
	if err != nil {
		return Session{}, err
	}
	defer drainClose(resp)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Session{}, &HTTPStatusError{Op: "unifi login", Code: resp.StatusCode}
	}
	cookie := unifiSessionCookie(resp.Cookies())
	if cookie == "" {
		return Session{}, fmt.Errorf("unifi login: no session cookie returned")
	}
	if unifiOS != unifiOSSession(cookie) {
		// The console said one generation and logged in as the other: the
		// poller would aim at the wrong API prefix. Report it, never guess.
		return Session{}, fmt.Errorf("unifi login: session cookie does not match the controller generation")
	}
	h := http.Header{}
	h.Set("Cookie", cookie)
	h.Set("Accept", "application/json")
	if tok := strings.TrimSpace(resp.Header.Get("X-CSRF-Token")); tok != "" && !strings.ContainsAny(tok, "\r\n") {
		h.Set("X-CSRF-Token", tok)
	}
	return Session{Header: h, ExpiresAt: nowUTC().Add(unifiSessionTTL)}, nil
}

// unifiDetectOS reports whether base is a UniFi OS console: its base URL
// answers 200 itself, where a classic controller redirects to /manage. The
// request carries no credentials.
func unifiDetectOS(ctx context.Context, base string, do Doer) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	if err != nil {
		return false, err
	}
	resp, err := do.Do(req)
	if err != nil {
		return false, err
	}
	defer drainClose(resp)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return false, nil // redirect not followed by the client: classic controller
	}
	if resp.StatusCode != http.StatusOK {
		return false, &HTTPStatusError{Op: "unifi controller check", Code: resp.StatusCode}
	}
	// A followed redirect lands somewhere other than the base path.
	if resp.Request != nil && resp.Request.URL != nil && strings.TrimRight(resp.Request.URL.Path, "/") != strings.TrimRight(req.URL.Path, "/") {
		return false, nil
	}
	return true, nil
}

// unifiSessionCookie renders the controller's session cookies as one Cookie
// header value. Only the cookies a UniFi session uses are kept, and only
// values made of cookie-safe characters (controller output is untrusted).
func unifiSessionCookie(cs []*http.Cookie) string {
	var parts []string
	for _, c := range cs {
		switch c.Name {
		case unifiOSCookie, "unifises", "csrf_token":
		default:
			continue
		}
		if c.Value == "" || len(c.Value) > 8192 || strings.ContainsAny(c.Value, "; \t\r\n\"\\,") {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// unifiOSSession reports whether a Cookie header carries the UniFi OS session
// cookie — the one fact the poller needs from the login (API prefix).
func unifiOSSession(cookieHeader string) bool {
	for _, part := range strings.Split(cookieHeader, ";") {
		if name, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok && name == unifiOSCookie {
			return true
		}
	}
	return false
}

// unifiSiteRe bounds the site id: it becomes a path segment.
var unifiSiteRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// unifiPoll reads one site's device list.
type unifiPoll struct{}

func unifiPoller() Poller { return unifiPoll{} }

func (unifiPoll) Poll(ctx context.Context, in PollInput) ([][]byte, Checkpoint, error) {
	if in.Stream != "device_health" {
		return nil, in.Checkpoint, fmt.Errorf("stream %q not supported", in.Stream)
	}
	site := strings.TrimSpace(in.Params["site"])
	if site == "" {
		site = "default"
	}
	if !unifiSiteRe.MatchString(site) {
		return nil, in.Checkpoint, errors.New("unifi: site id must be letters, digits, '-' or '_' (set it in the integration credentials)")
	}
	prefix := ""
	if unifiOSSession(in.Session.Header.Get("Cookie")) {
		prefix = "/proxy/network"
	}
	body, err := fetch(ctx, in, prefix+"/api/s/"+site+"/stat/device")
	if err != nil {
		return nil, in.Checkpoint, err
	}
	return [][]byte{body}, Checkpoint{LastEventTime: nowUTC(), LastSeq: in.Checkpoint.LastSeq + 1}, nil
}

// UniFiTransformer normalizes a /stat/device response into device-level
// health metrics. Pure: no IO.
type UniFiTransformer struct{}

// unifiDevice is the subset of a /stat/device record used. The controller
// returns far more; radio tables etc. are wireless-specific (deferred).
type unifiDevice struct {
	Name         string `json:"name"`
	Model        string `json:"model"`
	Type         string `json:"type"` // uap | usw | ugw | udm | uxg
	State        int    `json:"state"`
	NumSta       int    `json:"num_sta"`
	Uptime       int64  `json:"uptime"`
	Satisfaction *int   `json:"satisfaction"`
	SystemStats  struct {
		CPU json.RawMessage `json:"cpu"`
		Mem json.RawMessage `json:"mem"`
	} `json:"system-stats"`
}

// maxUniFiDevices bounds one snapshot (a hostile controller cannot grow the
// series set without limit).
const maxUniFiDevices = 20000

func (UniFiTransformer) Transform(tenant, integrationID string, raw []byte) (Batch, error) {
	var resp struct {
		Meta struct {
			RC  string `json:"rc"`
			Msg string `json:"msg"`
		} `json:"meta"`
		Data []unifiDevice `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Batch{}, fmt.Errorf("unifi devices unreadable: %w", err)
	}
	if strings.EqualFold(resp.Meta.RC, "error") {
		return Batch{}, fmt.Errorf("unifi devices: controller error %q", cleanField(resp.Meta.Msg, 96))
	}
	now := nowUTC()
	var b Batch
	for i, d := range resp.Data {
		if i >= maxUniFiDevices {
			break
		}
		name := cleanField(d.Name, maxDeviceNameLen)
		if name == "" {
			continue // an unnamed device has no stable series identity (no MACs/serials as labels)
		}
		tags := map[string]string{
			"tenant_id": tenant, "integration_id": integrationID, "source_system": "unifi",
			"device": name, "model": cleanField(d.Model, maxDeviceFieldLen), "type": cleanField(d.Type, maxDeviceFieldLen),
		}
		mk := func(metric string, v float64, unit string) ControllerMetric {
			return ControllerMetric{TenantID: tenant, IntegrationID: integrationID, SourceSystem: "unifi",
				Name: metric, Value: v, Unit: unit, Time: now, Tags: tags}
		}
		b.Metrics = append(b.Metrics,
			mk("device_unifi_state", float64(d.State), "state"),
			mk("device_unifi_clients", float64(d.NumSta), "clients"),
			mk("device_unifi_uptime_seconds", float64(d.Uptime), "seconds"),
		)
		if d.Satisfaction != nil && *d.Satisfaction >= 0 && *d.Satisfaction <= 100 {
			b.Metrics = append(b.Metrics, mk("device_unifi_satisfaction_pct", float64(*d.Satisfaction), "percent"))
		}
		if v, ok := unifiPercent(d.SystemStats.CPU); ok {
			b.Metrics = append(b.Metrics, mk("device_unifi_cpu_pct", v, "percent"))
		}
		if v, ok := unifiPercent(d.SystemStats.Mem); ok {
			b.Metrics = append(b.Metrics, mk("device_unifi_mem_pct", v, "percent"))
		}
	}
	return b, nil
}

// unifiPercent reads a system-stats value: the controller sends a numeric
// string ("3.4") on most releases and a number on some. Absent, unparseable
// or out-of-range → no sample (a value is never guessed).
func unifiPercent(raw json.RawMessage) (float64, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" || s == "null" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || v > 100 {
		return 0, false
	}
	return v, true
}
