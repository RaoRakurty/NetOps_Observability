// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

// ackgate_test.go — the username gate on acknowledgements: the stored
// acknowledger is a principal id; it leaves as a name only for an allowed
// caller and a person the resolver says is inside that caller's scope, else as
// MaskedActor — never as the id.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAcknowledgerIsGatedAndNeverARawID(t *testing.T) {
	f, api := apiFx(t)
	id := EpisodeID("acme", "telnet_enabled", "edge-a|telnet")
	if code, body := call(api, http.MethodPost, pathEpisodes+"/"+id+"/ack", "acme"); code != 200 {
		t.Fatalf("ack = %d %s", code, body)
	}
	stored, _, _ := f.store.Get(t.Context(), "acme", false, id)
	if stored.AckedBy != "a@acme" {
		t.Fatalf("the store keeps the principal id: %q", stored.AckedBy)
	}
	read := func(p Principal) string {
		r := httptest.NewRequest(http.MethodGet, pathEpisodes+"/"+id, nil)
		w := httptest.NewRecorder()
		api.d.Authz = func(http.ResponseWriter, *http.Request, bool) (Principal, bool) { return p, true }
		api.HandleEpisode(w, r)
		var ep Episode
		if err := json.Unmarshal(w.Body.Bytes(), &ep); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(w.Body.String(), "a@acme") {
			t.Fatalf("the raw principal id left the API: %s", w.Body.String())
		}
		return ep.AckedBy
	}
	// No resolver: everyone reads MaskedActor.
	if got := read(Principal{Tenant: "acme", CanSeeUsernames: true}); got != MaskedActor {
		t.Fatalf("no resolver = %q", got)
	}
	api.d.ActorName = func(_ *http.Request, pid string) string {
		if pid == "a@acme" {
			return "Ann Acme"
		}
		return ""
	}
	if got := read(Principal{Tenant: "acme"}); got != MaskedActor {
		t.Fatalf("a caller behind the gate reads %q", got)
	}
	if got := read(Principal{Tenant: "acme", CanSeeUsernames: true}); got != "Ann Acme" {
		t.Fatalf("an allowed caller reads %q", got)
	}
	// A resolver that cannot place the person (another tenant's, removed) or
	// that would echo the id masks it.
	api.d.ActorName = func(_ *http.Request, pid string) string { return "" }
	if got := read(Principal{Tenant: "acme", CanSeeUsernames: true}); got != MaskedActor {
		t.Fatalf("an unresolved acknowledger reads %q", got)
	}
	api.d.ActorName = func(_ *http.Request, pid string) string { return pid }
	if got := read(Principal{Tenant: "acme", CanSeeUsernames: true}); got != MaskedActor {
		t.Fatalf("an id echoed as a name reads %q", got)
	}
	// Unacknowledged episodes carry no acknowledger at all.
	other := EpisodeID("globex", "telnet_enabled", "edge-g|telnet")
	r := httptest.NewRequest(http.MethodGet, pathEpisodes+"/"+other, nil)
	w := httptest.NewRecorder()
	api.d.Authz = func(http.ResponseWriter, *http.Request, bool) (Principal, bool) {
		return Principal{Tenant: "globex", CanSeeUsernames: true}, true
	}
	api.HandleEpisode(w, r)
	if strings.Contains(w.Body.String(), "acked_by") {
		t.Fatalf("an unacknowledged episode carries an acknowledger: %s", w.Body.String())
	}
}
