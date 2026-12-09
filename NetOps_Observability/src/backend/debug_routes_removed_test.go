// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// debug_routes_removed_test.go — the pipeline debugger was removed (owner
// decision 2026-12-09: it never proved a trace end to end). Its whole route
// family is gone, and this guard keeps it gone: every former path answers 404
// through the production route table, even to a platform owner — the only
// principal the family ever admitted — so no half-registered remnant can come
// back unnoticed.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRemovedDebugRoutesAre404ForPlatformAdmin(t *testing.T) {
	fx := cfgSyncServer(t)
	mux := http.NewServeMux()
	fx.s.routes(mux)

	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/debug/trace"},
		{http.MethodGet, "/api/debug/trace/01JABCDEFGHJKMNPQRSTVWXYZ0"},
		{http.MethodGet, "/api/debug/loglevel"},
		{http.MethodPut, "/api/debug/loglevel"},
		{http.MethodGet, "/api/debug/parsemarker"},
		{http.MethodPut, "/api/debug/parsemarker"},
		{http.MethodGet, "/api/debug/stage/kafka"},
		{http.MethodGet, "/api/debug/sessions"},
		{http.MethodGet, "/api/debug/sessions/s1/bundle"},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req(tc.method, tc.path, `{}`, platformOwner()))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s %s as platform owner = %d, want 404 (body %s)", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}
