// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// graphql_removed_test.go — the GraphQL endpoint and its explorer page were
// deleted on 2026-12-09 (owner decision): nothing in the product used them,
// and API users keep REST + OpenAPI + API keys. This pins the removal so the
// door cannot quietly come back: the path is unrouted for every caller, and the
// self-describing API no longer advertises it.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const removedGraphQLPath = "/api/graphql"

func TestGraphQLEndpointIsGone(t *testing.T) {
	srv, _ := newTestServerState(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	body := map[string]any{"query": "{ devices { id } }"}
	for _, tc := range []struct {
		name, method, token string
	}{
		{"admin POST", http.MethodPost, admin},
		{"admin GET", http.MethodGet, admin},
		{"anonymous POST", http.MethodPost, ""},
	} {
		st, raw := do(t, srv, tc.method, removedGraphQLPath, tc.token, body)
		if st != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404 — the endpoint was removed: %s",
				tc.name, removedGraphQLPath, st, truncBody(raw))
		}
		if strings.Contains(string(raw), `"data"`) || strings.Contains(string(raw), `"errors"`) {
			t.Errorf("%s %s answered with a GraphQL-shaped body: %s", tc.name, removedGraphQLPath, truncBody(raw))
		}
	}
}

func TestOpenAPIDoesNotAdvertiseGraphQL(t *testing.T) {
	srv, _ := newTestServerState(t)
	st, raw := do(t, srv, http.MethodGet, "/api/openapi.json", "", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/openapi.json = %d: %s", st, truncBody(raw))
	}
	var doc struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode openapi: %v", err)
	}
	// Anti-vacuity: an empty document would pass the absence check below.
	if _, ok := doc.Paths["/api/devices"]; !ok {
		t.Fatalf("openapi has no /api/devices — the document is not being read (%d paths)", len(doc.Paths))
	}
	for p := range doc.Paths {
		if strings.Contains(strings.ToLower(p), "graphql") {
			t.Errorf("openapi still advertises %q — the endpoint was removed", p)
		}
	}
}
