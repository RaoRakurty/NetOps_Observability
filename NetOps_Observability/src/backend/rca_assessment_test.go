// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The assessment export is read with the case: another tenant gets 404, as for the case itself,
// and the RCA document stays closed for a case that was not promoted.
func TestAssessmentExportIsTenantScopedAndPromotesNothing(t *testing.T) {
	promoFakeCH(t, "acme")
	s := promoServer(t)
	get := func(query string, claims jwtClaims) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.serveRcaReport(w, req(http.MethodGet, "/api/correlations/"+promoCorrID+"/rca-report"+query, "", claims), promoCorrID)
		return w
	}
	const assessment = "?format=html&document=assessment"
	if w := get(assessment, globex()); w.Code != http.StatusNotFound {
		t.Errorf("another tenant: %d, want 404", w.Code)
	}
	// The case of this fixture holds no observation: there is nothing to assess.
	if w := get(assessment, acme()); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "No fault was observed") {
		t.Errorf("a case without a fault: %d %s", w.Code, w.Body.String())
	}
	if w := get("?format=html&document=rca", acme()); w.Code != http.StatusBadRequest {
		t.Errorf("an unknown document: %d, want 400", w.Code)
	}
	if w := get("?format=html", acme()); w.Code != http.StatusForbidden {
		t.Errorf("the RCA document of a case that was not promoted: %d, want 403", w.Code)
	}
	if _, ok := s.rcaPromotions.Get("acme", promoCorrID); ok {
		t.Error("an export promoted the case")
	}
}
