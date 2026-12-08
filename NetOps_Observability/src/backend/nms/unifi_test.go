// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// unifi_test.go — the UniFi connector: both controller generations' login,
// the API prefix the poller derives from the session, site-id validation, and
// the /stat/device normalization (the series the env collector emitted, now
// carrying the owning tenant).

// fakeUniFi is a controller of one generation. It records the device-list
// path it was asked for and the Cookie header that came with it.
type fakeUniFi struct {
	unifiOS  bool
	user, pw string
	gotPath  string
	gotCook  string
	noCookie bool
}

func (f *fakeUniFi) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			if f.unifiOS {
				_, _ = w.Write([]byte("<html>UniFi OS</html>"))
				return
			}
			http.Redirect(w, r, "/manage", http.StatusFound)
			return
		}
		if r.URL.Path == "/manage" && !f.unifiOS {
			_, _ = w.Write([]byte("<html>Network</html>"))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/stat/device") {
			f.gotPath, f.gotCook = r.URL.Path, r.Header.Get("Cookie")
			_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
			return
		}
		http.NotFound(w, r)
	})
	login := func(cookie string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var in struct{ Username, Password string }
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Username != f.user || in.Password != f.pw {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if !f.noCookie {
				http.SetCookie(w, &http.Cookie{Name: cookie, Value: "sess-" + cookie})
				http.SetCookie(w, &http.Cookie{Name: "unrelated", Value: "x"})
			}
			if f.unifiOS {
				w.Header().Set("X-CSRF-Token", "csrf-1")
			}
			_, _ = w.Write([]byte(`{}`))
		}
	}
	if f.unifiOS {
		mux.HandleFunc("/api/auth/login", login(unifiOSCookie))
	} else {
		mux.HandleFunc("/api/login", login("unifises"))
	}
	return mux
}

func TestUniFiAuthBothGenerations(t *testing.T) {
	for _, gen := range []struct {
		name       string
		unifiOS    bool
		wantPrefix string
		wantCookie string
	}{
		{"classic", false, "", "unifises=sess-unifises"},
		{"unifi-os", true, "/proxy/network", "TOKEN=sess-TOKEN"},
	} {
		t.Run(gen.name, func(t *testing.T) {
			f := &fakeUniFi{unifiOS: gen.unifiOS, user: "ro", pw: "pw-" + t.Name()}
			srv := httptest.NewServer(f.handler())
			defer srv.Close()
			ctx := context.Background()
			sess, err := UniFiAuth{}.Authenticate(ctx, srv.URL+"/", Credentials{Username: f.user, Password: f.pw}, srv.Client())
			if err != nil {
				t.Fatalf("login: %v", err)
			}
			if got := sess.Header.Get("Cookie"); got != gen.wantCookie {
				t.Fatalf("session cookie %q, want %q (unrelated cookies dropped)", got, gen.wantCookie)
			}
			if gen.unifiOS && sess.Header.Get("X-CSRF-Token") != "csrf-1" {
				t.Fatal("UniFi OS csrf token not carried")
			}
			if sess.ExpiresAt.IsZero() {
				t.Fatal("session must expire so the runtime refreshes it")
			}
			_, _, err = unifiPoller().Poll(ctx, PollInput{Base: srv.URL, Stream: "device_health", Session: sess,
				Do: srv.Client(), Params: map[string]string{"site": "branch_1"}})
			if err != nil {
				t.Fatalf("poll: %v", err)
			}
			if want := gen.wantPrefix + "/api/s/branch_1/stat/device"; f.gotPath != want {
				t.Fatalf("device path %q, want %q", f.gotPath, want)
			}
			if f.gotCook != gen.wantCookie {
				t.Fatalf("poll sent cookie %q", f.gotCook)
			}
		})
	}
}

func TestUniFiAuthRefusals(t *testing.T) {
	ctx := context.Background()
	if _, err := (UniFiAuth{}).Authenticate(ctx, "https://x", Credentials{Username: "ro"}, http.DefaultClient); err == nil {
		t.Fatal("a missing password must be refused before any request")
	}
	f := &fakeUniFi{user: "ro", pw: "pw-" + t.Name()}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	_, err := UniFiAuth{}.Authenticate(ctx, srv.URL, Credentials{Username: "ro", Password: "wrong-" + t.Name()}, srv.Client())
	var hs *HTTPStatusError
	if !errors.As(err, &hs) || hs.Code != http.StatusUnauthorized {
		t.Fatalf("wrong credential: %v, want a 401 status error", err)
	}
	if strings.Contains(err.Error(), "wrong-") {
		t.Fatal("the auth error must never echo the credential")
	}
	f.noCookie = true
	if _, err := (UniFiAuth{}).Authenticate(ctx, srv.URL, Credentials{Username: "ro", Password: f.pw}, srv.Client()); err == nil {
		t.Fatal("a 200 without a session cookie is not a session")
	}
}

func TestUniFiPollDefaultsAndRefusesBadSite(t *testing.T) {
	f := &fakeUniFi{user: "ro", pw: "pw"}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	ctx := context.Background()
	sess := Session{Header: http.Header{"Cookie": {"unifises=a; csrf_token=b"}}}
	if _, _, err := unifiPoller().Poll(ctx, PollInput{Base: srv.URL, Stream: "device_health", Session: sess, Do: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	if f.gotPath != "/api/s/default/stat/device" {
		t.Fatalf("no site → %q, want the default site", f.gotPath)
	}
	for _, bad := range []string{"../admin", "a/b", "x?y", strings.Repeat("s", 65)} {
		f.gotPath = ""
		_, _, err := unifiPoller().Poll(ctx, PollInput{Base: srv.URL, Stream: "device_health", Session: sess, Do: srv.Client(),
			Params: map[string]string{"site": bad}})
		if err == nil || f.gotPath != "" {
			t.Fatalf("site %q must be refused before any request (err=%v path=%q)", bad, err, f.gotPath)
		}
	}
	if _, _, err := unifiPoller().Poll(ctx, PollInput{Base: srv.URL, Stream: "alarms", Session: sess, Do: srv.Client()}); err == nil {
		t.Fatal("an unknown stream must error")
	}
}

func TestUniFiOSSession(t *testing.T) {
	for in, want := range map[string]bool{
		"TOKEN=a":                 true,
		"csrf_token=b; TOKEN=a":   true,
		"unifises=a; csrf_token=": false,
		"XTOKEN=a":                false,
		"":                        false,
	} {
		if got := unifiOSSession(in); got != want {
			t.Errorf("unifiOSSession(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestUniFiTransform(t *testing.T) {
	withNow(t, time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	raw := []byte(`{"meta":{"rc":"ok"},"data":[
	 {"name":"AP-Lobby","model":"U6-Pro","type":"uap","state":1,"num_sta":37,"uptime":86400,"satisfaction":94,
	  "system-stats":{"cpu":"6.2","mem":"41.0"},"mac":"aa:bb:cc:dd:ee:ff","serial":"ABC123"},
	 {"name":"SW-Core","model":"USW-Pro-48","type":"usw","state":1,"num_sta":210,"uptime":3600,
	  "system-stats":{"cpu":12,"mem":"bad"}},
	 {"name":"","model":"U6-Lite","type":"uap","state":0},
	 {"name":"AP-Bad\"Quote","model":"U6","type":"uap","state":0,"satisfaction":-1,"system-stats":{"cpu":"250"}}
	]}`)
	b, err := UniFiTransformer{}.Transform("t-a", "nmsi-u", raw)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, m := range b.Metrics {
		if m.TenantID != "t-a" || m.Tags["tenant_id"] != "t-a" || m.SourceSystem != "unifi" {
			t.Fatalf("metric not stamped with the owning tenant: %+v", m)
		}
		lines = append(lines, MetricLine(m))
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{
		`device_unifi_clients{device="AP-Lobby",integration_id="nmsi-u",model="U6-Pro",source_system="unifi",tenant_id="t-a",type="uap"} 37`,
		`device_unifi_satisfaction_pct{device="AP-Lobby",`,
		`device_unifi_cpu_pct{device="AP-Lobby",`,
		`device_unifi_mem_pct{device="AP-Lobby",`,
		`device_unifi_cpu_pct{device="SW-Core",`, // numeric (not string) cpu is read too
		`device_unifi_state{device="AP-Bad\"Quote",`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %s in:\n%s", want, all)
		}
	}
	for _, never := range []string{
		`device_unifi_mem_pct{device="SW-Core"`,                // unparseable
		`device_unifi_satisfaction_pct{device="SW-Core"`,       // absent is not 0
		`device_unifi_satisfaction_pct{device="AP-Bad\"Quote"`, // -1 = not computed
		`device_unifi_cpu_pct{device="AP-Bad\"Quote"`,          // out of range
		`U6-Lite`,            // unnamed device: no identity
		`aa:bb:cc`, `ABC123`, // no MAC/serial labels (cardinality law)
	} {
		if strings.Contains(all, never) {
			t.Errorf("unexpected %s in:\n%s", never, all)
		}
	}
	if b.Devices != nil || len(b.States) != 0 || len(b.Events) != 0 {
		t.Fatal("device-level metrics only: no inventory, state or events (owner hold)")
	}
}

func TestUniFiTransformErrors(t *testing.T) {
	if _, err := (UniFiTransformer{}).Transform("t", "i", []byte("not json")); err == nil {
		t.Fatal("bad JSON must error")
	}
	if _, err := (UniFiTransformer{}).Transform("t", "i", []byte(`{"meta":{"rc":"error","msg":"api.err.NoSiteContext"},"data":[]}`)); err == nil ||
		!strings.Contains(err.Error(), "NoSiteContext") {
		t.Fatalf("a controller error envelope must surface: %v", err)
	}
	if b, err := (UniFiTransformer{}).Transform("t", "i", []byte(`{"data":[]}`)); err != nil || len(b.Metrics) != 0 {
		t.Fatalf("empty site → no metrics, no error: %v %v", b, err)
	}
}

func TestUniFiIsRegistered(t *testing.T) {
	c, ok := NewRegistry().Get("unifi")
	if !ok || c.Poller() == nil || c.Transformer() == nil || c.Webhook() != nil {
		t.Fatal("unifi must be a registered poll-only connector")
	}
	r := NewRegistry()
	r.Remove("unifi")
	if _, ok := r.Get("unifi"); ok {
		t.Fatal("Remove must withdraw the connector")
	}
	if _, ok := r.Get("vmanage"); !ok {
		t.Fatal("Remove must touch only the named vendor")
	}
}
