// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

// psirt_test.go — A5: the advisory match register's changes become the owner's
// policy (a critical advisory matching a device's version → critical on every
// lane, the feature check adding evidence without a second page; feature
// proved absent → digest only, critical again if it becomes configured;
// non-critical → the digest), one message per (tenant, advisory), re-sent only
// for a new device or a vendor revision raising severity; and the route table.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func advRow(tenant, device, state string, critical bool) *AdvisoryRow {
	return &AdvisoryRow{Tenant: tenant, DeviceID: device, DeviceName: strings.ToUpper(device), Source: "cisco",
		AdvisoryID: "cisco-sa-webui", Title: "IOS XE web UI privilege escalation", URL: "https://sec.example/cisco-sa-webui",
		State: state, Critical: critical, KEV: critical, CVSS: 10, Severity: "critical", Version: "17.9.1"}
}

func (f *fx) change(before, after *AdvisoryRow) {
	f.t.Helper()
	if err := f.n.AdvisoryChanged(context.Background(), AdvisoryChange{Before: before, After: after, At: f.now}); err != nil {
		f.t.Fatal(err)
	}
}

func ops(ss []sent, op string) []sent {
	out := []sent{}
	for _, s := range ss {
		if s.op == op {
			out = append(out, s)
		}
	}
	return out
}

func TestPSIRTCriticalExposedIsOneCriticalMessagePerAdvisory(t *testing.T) {
	f := newFx(t, nil)
	f.change(nil, advRow("acme", "edge-1", advExposed, true))
	f.change(nil, advRow("acme", "edge-2", advExposed, true))
	f.change(nil, advRow("globex", "edge-9", advExposed, true))
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 2 {
		t.Fatalf("want one message per tenant, got %+v", got)
	}
	for _, s := range got {
		m := s.msg
		if m.Severity != SevCritical || m.Kind != KindAdvisory || RouteFor(m) != RouteCritical {
			t.Fatalf("critical exposed must be a critical advisory message: %+v", m)
		}
		if s.tenant == "acme" {
			if !strings.Contains(m.Title, "cisco-sa-webui affects 2 devices") {
				t.Fatalf("title = %q", m.Title)
			}
			body := strings.Join(m.Lines, "\n")
			for _, want := range []string{"https://sec.example/cisco-sa-webui", "CVSS 10.0", "known exploited", "EDGE-1", "EDGE-2"} {
				if !strings.Contains(body, want) {
					t.Errorf("lines missing %q:\n%s", want, body)
				}
			}
			if strings.Contains(body, "EDGE-9") {
				t.Fatal("another tenant's device reached acme's message")
			}
		}
	}
	// The same rows reported again (a re-evaluation, a restart backfill) send nothing.
	f.change(advRow("acme", "edge-1", advExposed, true), advRow("acme", "edge-1", advExposed, true))
	if err := f.n.AdvisoryBackfill(context.Background(), []AdvisoryRow{*advRow("acme", "edge-2", advExposed, true)}, f.now); err != nil {
		t.Fatal(err)
	}
	if got := f.advance(2 * time.Minute); len(got) != 0 {
		t.Fatalf("a repeat re-sent: %+v", got)
	}
}

func TestPSIRTNewDeviceUpdatesTheSameMessage(t *testing.T) {
	f := newFx(t, nil)
	f.change(nil, advRow("acme", "edge-1", advExposed, true))
	first := fires(f.advance(2 * time.Minute))
	if len(first) != 1 {
		t.Fatalf("first = %+v", first)
	}
	f.change(nil, advRow("acme", "edge-2", advExposed, true))
	got := f.advance(2 * time.Minute)
	upd := ops(got, "update")
	if len(upd) != 1 || len(fires(got)) != 0 {
		t.Fatalf("a new device must UPDATE the open message, got %+v", got)
	}
	m := upd[0].msg
	if m.ID != first[0].msg.ID || !strings.Contains(m.Title, "affects 2 devices (1 new)") || !strings.Contains(strings.Join(m.Lines, "\n"), "Newly affected: EDGE-2") {
		t.Fatalf("update = %+v", m)
	}
	// Both fixed: ONE resolve, when the last device is fixed, on the same id.
	f.change(advRow("acme", "edge-1", advExposed, true), advRow("acme", "edge-1", advNotAffected, true))
	if got := ops(f.del.take(), "resolve"); len(got) != 0 {
		t.Fatalf("resolved while edge-2 is still exposed: %+v", got)
	}
	f.change(advRow("acme", "edge-2", advExposed, true), advRow("acme", "edge-2", advNotAffected, true))
	res := ops(f.del.take(), "resolve")
	if len(res) != 1 || res[0].msg.ID != first[0].msg.ID {
		t.Fatalf("resolve = %+v", res)
	}
}

func TestPSIRTVersionMatchIsTheCriticalAlertAndEvidenceNeverRepages(t *testing.T) {
	f := newFx(t, nil)
	// Owner 2026-12-03: a critical advisory matching the version of a device
	// the customer owns IS the critical alert, feature checked or not.
	f.change(nil, advRow("acme", "edge-1", advNotChecked, true))
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 || got[0].msg.Severity != SevCritical || RouteFor(got[0].msg) != RouteCritical {
		t.Fatalf("critical + version match (not checked) must be CRITICAL on every lane: %+v", got)
	}
	if body := strings.Join(got[0].msg.Lines, "\n"); !strings.Contains(body, "EDGE-1 runs 17.9.1 — version affected; vulnerable feature not checked") {
		t.Fatalf("the message must say what is known:\n%s", body)
	}
	// The feature check confirms it: same device, NO second page — the episode
	// gains the evidence.
	f.change(advRow("acme", "edge-1", advNotChecked, true), advRow("acme", "edge-1", advExposed, true))
	if all := f.advance(2 * time.Minute); len(all) != 0 {
		t.Fatalf("not checked → exposed for the same device must not re-page: %+v", all)
	}
	id := EpisodeID("acme", TypeAdvisoryExposed, "cisco|cisco-sa-webui|edge-1")
	ep, _, _ := f.store.Get(context.Background(), "acme", false, id)
	if ep.State != StateOpen || len(ep.Details) == 0 || !strings.Contains(ep.Details[0], "vulnerable feature confirmed configured") {
		t.Fatalf("the episode must carry the new evidence: %+v", ep)
	}
	// A second device, already confirmed exposed: an UPDATE listing both with
	// their evidence.
	f.change(nil, advRow("acme", "edge-2", advExposed, true))
	upd := ops(f.advance(2*time.Minute), "update")
	if len(upd) != 1 {
		t.Fatalf("a new device updates the message: %+v", upd)
	}
	body := strings.Join(upd[0].msg.Lines, "\n")
	if !strings.Contains(body, "EDGE-2 runs 17.9.1 — vulnerable feature confirmed configured") || !strings.Contains(body, "EDGE-1") {
		t.Fatalf("update lines:\n%s", body)
	}
}

func TestPSIRTFeatureAbsentIsDigestOnlyAndAlertsWhenItBecomesConfigured(t *testing.T) {
	f := newFx(t, nil)
	f.advance(0)
	f.change(nil, advRow("acme", "edge-1", advNotConfigured, true))
	if got := fires(f.advance(2 * time.Minute)); len(got) != 0 {
		t.Fatalf("feature proved absent is never pushed: %+v", got)
	}
	dig := ops(f.advance(24*time.Hour), "notice")
	if len(dig) != 1 || !strings.Contains(strings.Join(dig[0].msg.Lines, "\n"), "vulnerable feature not configured") {
		t.Fatalf("feature absent goes to the daily digest: %+v", dig)
	}
	// A device alerted as not checked, then the check proves it safe: resolved.
	f.change(nil, advRow("acme", "edge-2", advNotChecked, true))
	if len(fires(f.advance(2*time.Minute))) != 1 {
		t.Fatal("version match not announced")
	}
	f.change(advRow("acme", "edge-2", advNotChecked, true), advRow("acme", "edge-2", advNotConfigured, true))
	if res := ops(f.del.take(), "resolve"); len(res) != 1 {
		t.Fatalf("a proved-absent feature resolves the alert: %+v", res)
	}
	// edge-1's feature later becomes configured (a config change): CRITICAL.
	f.change(advRow("acme", "edge-1", advNotConfigured, true), advRow("acme", "edge-1", advExposed, true))
	got := fires(f.advance(2 * time.Minute))
	if len(got) != 1 || got[0].msg.Severity != SevCritical {
		t.Fatalf("becoming exposed must alert: %+v", got)
	}
	absent := EpisodeID("acme", TypeAdvisoryFeatureAbsent, "cisco|cisco-sa-webui|edge-1")
	if ep, _, _ := f.store.Get(context.Background(), "acme", false, absent); ep.State != StateResolved {
		t.Fatalf("the feature-absent episode must close: %+v", ep)
	}
}

func TestPSIRTUnassessedAndRemovedRows(t *testing.T) {
	f := newFx(t, nil)
	f.change(nil, advRow("acme", "edge-1", advExposed, true))
	fires(f.advance(2 * time.Minute))
	f.change(advRow("acme", "edge-1", advExposed, true), advRow("acme", "edge-1", advUnassessed, true))
	if got := f.del.take(); len(got) != 0 {
		t.Fatalf("an unknown version is not a fix: %+v", got)
	}
	f.change(advRow("acme", "edge-1", advUnassessed, true), nil)
	if got := f.del.take(); len(got) != 0 {
		t.Fatalf("a removed row closes silently: %+v", got)
	}
	id := EpisodeID("acme", TypeAdvisoryExposed, "cisco|cisco-sa-webui|edge-1")
	if ep, _, _ := f.store.Get(context.Background(), "acme", false, id); ep.State != StateResolved {
		t.Fatalf("removed row's episode = %+v", ep)
	}
}

func TestPSIRTNonCriticalGoesToTheDigestOncePerAdvisory(t *testing.T) {
	f := newFx(t, nil)
	f.advance(0) // the first sweep starts the digest rhythm
	f.change(nil, advRow("acme", "edge-1", advNotChecked, false))
	f.change(nil, advRow("acme", "edge-2", advNotChecked, false))
	f.change(advRow("acme", "edge-1", advNotChecked, false), advRow("acme", "edge-1", advExposed, false))
	if got := fires(f.advance(2 * time.Minute)); len(got) != 0 {
		t.Fatalf("a non-critical advisory is never pushed: %+v", got)
	}
	// Next digest slot.
	got := ops(f.advance(24*time.Hour), "notice")
	if len(got) != 1 || got[0].msg.Kind != KindDigest || RouteFor(got[0].msg) != RouteDigest {
		t.Fatalf("digest = %+v", got)
	}
	body := strings.Join(got[0].msg.Lines, "\n")
	if !strings.Contains(body, "New advisory: 1 — cisco-sa-webui") || strings.Contains(body, "already resolved") {
		t.Fatalf("digest lines:\n%s", body)
	}
	// A vendor revision raises it to critical: an immediate critical message.
	f.change(advRow("acme", "edge-1", advNotChecked, false), advRow("acme", "edge-1", advNotChecked, true))
	if got := fires(f.advance(2 * time.Minute)); len(got) != 1 || got[0].msg.Type != TypeAdvisoryExposed || got[0].msg.Severity != SevCritical {
		t.Fatalf("a severity raise must alert: %+v", got)
	}
}

func TestRoutesAreDataAndTheOwnersPolicy(t *testing.T) {
	want := map[string][]string{
		RouteCritical: {LaneChat, LanePaging, LaneEmail, LaneSMS},
		RouteWarning:  {LaneChat, LaneEmail},
		RouteDigest:   {LaneChat, LaneEmail},
	}
	for _, r := range Routes() {
		if strings.Join(r.Lanes, ",") != strings.Join(want[r.Key], ",") || r.When == "" {
			t.Fatalf("route %s = %v", r.Key, r.Lanes)
		}
	}
	if RouteHas(RouteWarning, LaneSMS) || RouteHas(RouteWarning, LanePaging) || RouteHas(RouteDigest, LaneSMS) {
		t.Fatal("only critical pages or texts")
	}
	for _, c := range []struct{ sev, kind, want string }{
		{SevCritical, KindAdvisory, RouteCritical},
		{SevWarning, KindSingle, RouteWarning},
		{SevInfo, KindDigest, RouteDigest},
		{SevCritical, KindFlapping, RouteDigest},
		{SevCritical, KindResolve, RouteCritical},
	} {
		if got := RouteFor(Message{Severity: c.sev, Kind: c.kind}); got != c.want {
			t.Errorf("RouteFor(%s/%s) = %s, want %s", c.sev, c.kind, got, c.want)
		}
	}
}

func TestPolicyViewShowsRoutesAndTheCallersConfiguredLanes(t *testing.T) {
	f, api := apiFx(t)
	asked := []string{}
	api.d.ConfiguredLanes = func(tenant string) []string {
		asked = append(asked, tenant)
		return []string{LaneChat, LaneEmail}
	}
	code, body := call(api, http.MethodGet, pathPolicy, "acme")
	if code != 200 {
		t.Fatalf("policy = %d", code)
	}
	var v PolicyView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Routes) != 3 || strings.Join(v.Configured, ",") != "chat,email" || len(asked) != 1 || asked[0] != "acme" {
		t.Fatalf("routes=%v configured=%v asked=%v", v.Routes, v.Configured, asked)
	}
	// The all-workspaces view asks for nobody's lanes.
	asked = nil
	if code, _ := call(api, http.MethodGet, pathPolicy, "operator"); code != 200 || len(asked) != 0 {
		t.Fatalf("operator policy: %d asked=%v", code, asked)
	}
	_ = f
}

func TestAckCarriesABoundedNoteAndIgnoresABodyTenant(t *testing.T) {
	f, api := apiFx(t)
	id := EpisodeID("acme", "telnet_enabled", "edge-a|telnet")
	r := httptest.NewRequest(http.MethodPost, pathEpisodes+"/"+id+"/ack",
		strings.NewReader(`{"note":"patched in tonight's window\u0007 `+strings.Repeat("x", 600)+`","tenant_id":"globex"}`))
	r.Header.Set("X-P", "acme")
	w := httptest.NewRecorder()
	api.HandleEpisode(w, r)
	if w.Code != 200 {
		t.Fatalf("ack = %d %s", w.Code, w.Body.String())
	}
	ep, _, _ := f.store.Get(context.Background(), "acme", false, id)
	if ep.AckedBy != "a@acme" || !strings.HasPrefix(ep.AckNote, "patched in tonight's window") || len(ep.AckNote) > maxAckNote || strings.ContainsRune(ep.AckNote, '\a') {
		t.Fatalf("ack = %+v", ep)
	}
	if l, _ := f.store.List(context.Background(), "globex", false, Filter{}); len(l) != 1 || l[0].AckedBy != "" {
		t.Fatalf("globex's episodes were touched: %+v", l)
	}
	bad := httptest.NewRequest(http.MethodPost, pathEpisodes+"/"+id+"/ack", strings.NewReader(`{note`))
	bad.Header.Set("X-P", "acme")
	w = httptest.NewRecorder()
	api.HandleEpisode(w, bad)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("a malformed ack body = %d", w.Code)
	}
}
