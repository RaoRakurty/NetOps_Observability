// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// apiFx serves the API with a principal chosen per request header.
func apiFx(t *testing.T) (*fx, *API) {
	t.Helper()
	f := newFx(t, nil)
	f.observe(telnet("edge-a"))
	f.observe(Observation{Tenant: "globex", Type: "telnet_enabled", Subject: "edge-g|telnet", DeviceID: "edge-g"})
	api, err := NewAPI(APIDeps{
		Notifier: f.n,
		Authz: func(w http.ResponseWriter, r *http.Request, write bool) (Principal, bool) {
			switch r.Header.Get("X-P") {
			case "acme":
				return Principal{Tenant: "acme", Subject: "a@acme"}, true
			case "operator":
				return Principal{Cross: true, Subject: "op", ExcludeTenants: []string{"globex"}}, true
			case "denied":
				return Principal{Tenant: "globex", Subject: "op", Deny: true}, true
			case "readonly":
				if write {
					w.WriteHeader(http.StatusForbidden)
					return Principal{}, false
				}
				return Principal{Tenant: "acme", Subject: "r@acme"}, true
			}
			w.WriteHeader(http.StatusUnauthorized)
			return Principal{}, false
		},
		WriteJSON:  func(w http.ResponseWriter, st int, v any) { w.WriteHeader(st); _ = json.NewEncoder(w).Encode(v) },        // best-effort: test writer
		WriteError: func(w http.ResponseWriter, st int, err error) { w.WriteHeader(st); _, _ = w.Write([]byte(err.Error())) }, // best-effort: test writer
	})
	if err != nil {
		t.Fatal(err)
	}
	return f, api
}

func call(api *API, method, path, who string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(`{"tenant_id":"globex"}`))
	r.Header.Set("X-P", who)
	w := httptest.NewRecorder()
	switch {
	case strings.HasSuffix(path, "/policy"):
		api.HandlePolicy(w, r)
	case strings.HasPrefix(path, pathEpisodes+"/"):
		api.HandleEpisode(w, r)
	default:
		api.HandleEpisodes(w, r)
	}
	return w.Code, w.Body.String()
}

// The operator-visibility restriction: a restricted tenant is invisible to the
// operator's Global view (list, get, ack), and a denied principal reads nothing
// and writes nothing.
func TestAPIOperatorRestriction(t *testing.T) {
	_, api := apiFx(t)
	gID := EpisodeID("globex", "telnet_enabled", "edge-g|telnet")
	aID := EpisodeID("acme", "telnet_enabled", "edge-a|telnet")
	if _, body := call(api, http.MethodGet, pathEpisodes, "operator"); strings.Contains(body, gID) || !strings.Contains(body, aID) {
		t.Fatalf("operator list = %s", body)
	}
	if code, _ := call(api, http.MethodGet, pathEpisodes+"/"+gID, "operator"); code != 404 {
		t.Fatalf("operator read a restricted tenant's episode: %d", code)
	}
	if code, _ := call(api, http.MethodPost, pathEpisodes+"/"+gID+"/ack", "operator"); code != 404 {
		t.Fatalf("operator acked a restricted tenant's episode: %d", code)
	}
	if _, body := call(api, http.MethodGet, pathEpisodes, "denied"); strings.Contains(body, gID) {
		t.Fatalf("a denied principal read episodes: %s", body)
	}
	if code, _ := call(api, http.MethodPost, pathEpisodes+"/"+gID+"/ack", "denied"); code != 403 {
		t.Fatalf("a denied principal acked: %d", code)
	}
}

func TestAPIShapesAndGates(t *testing.T) {
	_, api := apiFx(t)
	aID := EpisodeID("acme", "telnet_enabled", "edge-a|telnet")
	for _, tc := range []struct {
		method, path, who string
		want              int
	}{
		{http.MethodGet, pathPolicy, "acme", 200},
		{http.MethodPost, pathPolicy, "acme", 405},
		{http.MethodGet, pathPolicy, "", 401},
		{http.MethodGet, pathEpisodes + "?state=bogus", "acme", 400},
		{http.MethodGet, pathEpisodes + "?limit=0", "acme", 400},
		{http.MethodGet, pathEpisodes + "?state=open&limit=10", "acme", 200},
		{http.MethodGet, pathEpisodes + "/not-an-id", "acme", 404},
		{http.MethodGet, pathEpisodes + "/" + aID + "/nope", "acme", 404},
		{http.MethodDelete, pathEpisodes + "/" + aID, "acme", 405},
		{http.MethodPost, pathEpisodes + "/" + aID + "/ack", "readonly", 403},
		{http.MethodPost, pathEpisodes + "/" + aID + "/ack", "acme", 200},
	} {
		if code, body := call(api, tc.method, tc.path, tc.who); code != tc.want {
			t.Errorf("%s %s as %q = %d (%s), want %d", tc.method, tc.path, tc.who, code, body, tc.want)
		}
	}
	var nilAPI *API
	w := httptest.NewRecorder()
	nilAPI.HandleEpisodes(w, httptest.NewRequest(http.MethodGet, pathEpisodes, nil))
	if w.Code != 404 {
		t.Fatalf("an unbuilt API answered %d", w.Code)
	}
	if _, err := NewAPI(APIDeps{}); err == nil {
		t.Fatal("an incomplete API was built")
	}
}

// A store that fails makes Observe return the error and counts it; a sweep
// failure is counted and logged, never silent (§10).
type brokenStore struct{ *MemStore }

func (b brokenStore) Get(ctx contextT, t string, c bool, id string) (Episode, bool, error) {
	return Episode{}, false, errors.New("pg down")
}

func (b brokenStore) List(ctx contextT, t string, c bool, f Filter) ([]Episode, error) {
	return nil, errors.New("pg down")
}

func TestStoreFailuresAreObservable(t *testing.T) {
	var logged []string
	n, err := New(Deps{Store: brokenStore{NewMemStore()}, Delivery: &fakeDelivery{}, Tenants: func() []string { return []string{"acme"} },
		Redact: testRedact, Now: func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) },
		Log: func(level, msg string, _ map[string]any) { logged = append(logged, level+" "+msg) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Observe(ctxBG(), telnetFor("acme")); err == nil {
		t.Fatal("a store failure was swallowed")
	}
	n.Tick(ctxBG())
	snap := n.Metrics().Snapshot()
	if snap["store_errors"] == 0 || snap["tick_errors"] != 1 || len(logged) != 1 {
		t.Fatalf("snapshot=%v logged=%v", snap, logged)
	}
	var sb strings.Builder
	n.Metrics().Write(&sb)
	for _, series := range []string{`netops_security_notify_errors_total{stage="sweep"} 1`, `netops_security_notify_messages_total{kind="single",severity="critical"} 0`,
		"netops_security_notify_last_sweep_timestamp_seconds"} {
		if !strings.Contains(sb.String(), series) {
			t.Errorf("metrics lack %q", series)
		}
	}
}
