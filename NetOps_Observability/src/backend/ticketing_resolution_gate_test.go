// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ticketing_resolution_gate_test.go — governance policy 1 (2026-12-20): the
// resolution gate's read is the case's own report, in its owner's scope.
// On the R2b monitoring fixture (two orgs, a same-named device in each, a
// recovered link fault per org) it asserts:
//
//   - the verdict equals what the RCA page says (recovered, monitoring
//     completed), and the gate resolves on it;
//   - before the monitoring window ends the gate holds;
//   - a case of another tenant is refused (§3a), and nothing of it is read;
//   - the reads are the owner's only: its device id, its tenant's signals.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netops/backend/internal/rca"
	"netops/backend/internal/ticketing"
	"netops/backend/models"
)

func TestResolutionGateReadsTheOwnersReport(t *testing.T) {
	calls := &monCalls{}
	monFakeVM(t, calls)
	srv, s := newTestServerState(t)
	s.rcaPromotions = newRcaPromotionStore("")
	fixed := time.Date(2026, 11, 12, 5, 40, 0, 0, time.UTC) // window 04:52 → 05:22, settled 05:27
	s.rcaClock = func() time.Time { return fixed }
	owner := login(t, srv, "admin", "Passw0rd!2345").Token
	mk := func(name string) (tenant, token string) {
		st, body := do(t, srv, "POST", "/api/orgs", owner, map[string]any{"name": "Gate Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, body)
		}
		st, body = do(t, srv, "POST", "/api/tenants", owner, map[string]any{"name": "Gate Tenant " + name, "org_id": idOf(t, body)})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, body)
		}
		tenant = idOf(t, body)
		user := "gate-user-" + name
		if st, body = do(t, srv, "POST", "/api/users", owner, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenant,
		}); st != 201 {
			t.Fatalf("create user %s: %d %s", name, st, body)
		}
		return tenant, login(t, srv, user, "Passw0rd!2345").Token
	}
	aTen, aTok := mk("A")
	bTen, _ := mk("B")
	for _, d := range []models.Device{
		{ID: "a-rtr", Name: "core-rtr-1", Address: "10.1.0.1", TenantID: aTen, Source: "snmp", LastSeen: fixed},
		{ID: "b-rtr", Name: "core-rtr-1", Address: "10.2.0.1", TenantID: bTen, Source: "snmp", LastSeen: fixed},
	} {
		if err := s.discovery.Upsert(d); err != nil {
			t.Fatalf("upsert %s: %v", d.ID, err)
		}
	}
	monFakeCH(t, map[string]string{monCorrA: aTen, monCorrB: bTen}, calls)
	// A proxy in front of the fake that can fail the later-recovery read.
	var failLater atomic.Bool
	var laterReads atomic.Int32
	backend := os.Getenv("CLICKHOUSE_URL")
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "OR (endsWith(kind, '_status')") {
			laterReads.Add(1)
		}
		if failLater.Load() && strings.Contains(string(b), "OR (endsWith(kind, '_status')") {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		out, err := http.NewRequestWithContext(r.Context(), r.Method, backend+r.URL.RequestURI(), bytes.NewReader(b))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("CLICKHOUSE_URL", proxy.URL)
	pol := ticketing.DefaultIncidentPolicy(aTen)
	ctx := context.Background()
	link := ticketing.Link{TenantID: aTen, CorrObjectID: monCorrA, ExternalSystem: "pagerduty", SysID: "pd-1", Status: "open"}

	// 1) positive: the verdict is the page's, and the gate resolves on it.
	calls.reset()
	v, err := s.caseRecoveryVerdict(ctx, aTen, monCorrA, pol, fixed)
	if err != nil {
		t.Fatalf("verdict: %v", err)
	}
	want := time.Date(2026, 11, 12, 4, 52, 0, 0, time.UTC)
	if !v.Read || !v.Recovered || !v.RecoveredAt.Equal(want) || v.Monitoring != ticketing.MonitoringCompletedNoRecurrence ||
		!v.MonitoringUntil.Equal(want.Add(30*time.Minute)) || v.ServiceVerified {
		t.Fatalf("verdict = %+v", v)
	}
	if d := ticketing.DecideResolve(link, v); d.Action != ticketing.ActionResolve {
		t.Fatalf("gate = %+v", d)
	}
	vm, sql := calls.snapshot()
	if len(vm) == 0 || len(sql) == 0 {
		t.Fatalf("the gate did not read coverage/recurrence (vm %d sql %d)", len(vm), len(sql))
	}
	for _, q := range vm {
		if !strings.Contains(q, "a-rtr") || strings.Contains(q, "b-rtr") {
			t.Errorf("coverage read %q, want a-rtr only", q)
		}
		// The read is bound to the owner's tenant, as the owner's own
		// principal — never an unscoped platform read.
		if _, filters, _ := strings.Cut(q, " | "); !strings.Contains(filters, aTen) {
			t.Errorf("coverage read carries no tenant scope: %q", q)
		}
	}
	for _, q := range sql {
		if !strings.Contains(q, "tenant_id = '"+aTen+"'") || strings.Contains(q, bTen) {
			t.Errorf("recurrence read not the owner's:\n%s", q)
		}
	}
	// The RCA page says the same thing the gate read.
	st, body := do(t, srv, "GET", "/api/correlations/"+monCorrA+"/rca-report", aTok, nil)
	var page struct {
		States struct{ Incident, Monitoring string } `json:"states"`
		Times  struct {
			RecoveredAt string `json:"recovered_at"`
		} `json:"times"`
	}
	if st != http.StatusOK || json.Unmarshal(body, &page) != nil {
		t.Fatalf("page: %d %s", st, body)
	}
	if page.States.Incident != "recovered" || page.States.Monitoring != v.Monitoring || page.Times.RecoveredAt != "2026-11-12 04:52:00 UTC" {
		t.Fatalf("page %+v disagrees with the gate's verdict %+v", page, v)
	}

	// 2) negative: before the window (+ settle) ends, monitoring is active → hold.
	early, err := s.caseRecoveryVerdict(ctx, aTen, monCorrA, pol, time.Date(2026, 11, 12, 5, 10, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if d := ticketing.DecideResolve(link, early); d.Action != "" || d.Reason != ticketing.ResolveReasonMonitoringActive {
		t.Fatalf("early verdict %+v → %+v", early, d)
	}

	// 3) §3a: B's case read in A's scope is refused, and nothing of it is read.
	calls.reset()
	if _, err := s.caseRecoveryVerdict(ctx, aTen, monCorrB, pol, fixed); err == nil {
		t.Fatal("A's scope read B's case")
	}
	if vm, sql := calls.snapshot(); len(vm) != 0 || len(sql) != 0 {
		t.Fatalf("a refused read still read evidence: vm %v sql %v", vm, sql)
	}
	// The platform scope ("" tenant) reads cross-tenant: a case owned by A is
	// refused there too — the meta row names its owner.
	if _, err := s.caseRecoveryVerdict(ctx, "", monCorrA, pol, fixed); err == nil {
		t.Fatal("the platform scope adopted A's case")
	}
	// 4) missing evidence: the later-recovery read fails → the verdict is an
	// error and the page holds; it is never judged without its recoveries.
	failLater.Store(true)
	if _, err := s.caseRecoveryVerdict(ctx, aTen, monCorrA, pol, fixed); err == nil {
		t.Fatal("a failed later-recovery read still produced a verdict")
	}
	failLater.Store(false)
	// 5) expired evidence (TRACKER 555): past netops.corr_signals' retention the
	// later read is declined, never run and never read as "no recovery". The
	// gate holds; the page keeps what the case's own slice proves.
	aged := fixed.AddDate(0, 0, 40)
	laterReads.Store(0)
	if _, err := s.caseRecoveryVerdict(ctx, aTen, monCorrA, pol, aged); !errors.Is(err, rca.ErrLaterEvidenceExpired) {
		t.Fatalf("an expired later read gave err=%v, want ErrLaterEvidenceExpired (hold)", err)
	}
	s.rcaClock = func() time.Time { return aged }
	st, body = do(t, srv, "GET", "/api/correlations/"+monCorrA+"/rca-report", aTok, nil)
	page.States.Incident = ""
	if st != http.StatusOK || json.Unmarshal(body, &page) != nil || page.States.Incident != "recovered" {
		t.Fatalf("aged page: %d incident=%q %s", st, page.States.Incident, body)
	}
	if n := laterReads.Load(); n != 0 {
		t.Fatalf("expired evidence was still queried %d times", n)
	}
	s.rcaClock = func() time.Time { return fixed }
	// B's own case under B's scope reads B's device only.
	calls.reset()
	vb, err := s.caseRecoveryVerdict(ctx, bTen, monCorrB, ticketing.DefaultIncidentPolicy(bTen), fixed)
	if err != nil || vb.Monitoring != ticketing.MonitoringCompletedNoRecurrence {
		t.Fatalf("B verdict %+v %v", vb, err)
	}
	vm, _ = calls.snapshot()
	for _, q := range vm {
		if !strings.Contains(q, "b-rtr") || strings.Contains(q, "a-rtr") {
			t.Errorf("B coverage read %q, want b-rtr only", q)
		}
	}
}

func TestRecoveryVerdictOfLeavesUnparsedStampsZero(t *testing.T) {
	mk := func(incident, monitoring, recovered, until string) rca.Report {
		var rep rca.Report
		rep.States.Incident, rep.States.Monitoring = incident, monitoring
		rep.Times.RecoveredAt, rep.Times.MonitoringUntil = recovered, until
		return rep
	}
	v := recoveryVerdictOf(mk("recovered", "completed_no_recurrence", "not a time", ""))
	if !v.Read || !v.Recovered || !v.RecoveredAt.IsZero() || !v.MonitoringUntil.IsZero() {
		t.Fatalf("verdict = %+v", v)
	}
	l := ticketing.Link{TenantID: "t", CorrObjectID: "c", ExternalSystem: "pagerduty", SysID: "s", Status: "open"}
	if d := ticketing.DecideResolve(l, v); d.Action != "" {
		t.Fatalf("an unparsed recovery time resolved: %+v", d)
	}
	if v := recoveryVerdictOf(mk("no_longer_observed", "not_started", "", "")); v.Recovered {
		t.Fatal("no longer observed read as recovered")
	}
	v = recoveryVerdictOf(mk("recovered", "completed_no_recurrence", "2026-11-12 04:52:00 UTC", "2026-11-12 05:22:00 UTC"))
	if d := ticketing.DecideResolve(l, v); d.Action != ticketing.ActionResolve {
		t.Fatalf("well-formed verdict %+v → %+v", v, d)
	}
}
