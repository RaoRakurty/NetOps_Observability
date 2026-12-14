// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Route templates covered (the coverage guard matches this literal text):
//   "/api/tac/output-views"  "/api/tac/output-views/"
//   "/api/incidents/{id}/tac/output"

package backend

// tac_output_views_isolation_test.go — §3a cross-org isolation guard for OUTPUT
// VIEWS (Iris AI design §5.3, internal/outputshape) and the output read they
// shape, exercised through the REAL router + auth middleware
// (org_isolation_test.go template).
//
//	· own-only        — a tenant lists only its own views
//	· foreign → 404   — another org's view id answers exactly like an absent one,
//	                    on GET, PUT and DELETE; never 403
//	· as_tenant       — an X-Acting-Tenant / ?as_tenant into another org is
//	                    ignored for a scoped caller
//	· owner stamped   — a tenant in the body is a 400 (the wire type has none)
//	· cross must scope — the platform owner in the Global view is refused
//	                    rather than given every tenant's views
//
// And for the output read, the property the feature rests on: the views that
// shape a capture's output are the ESCALATION'S tenant's — never another org's,
// never a tenant named in the request — and the raw output is returned
// unchanged beside the shaped one.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/incident"
	"netops/backend/internal/protocoldiag"
	"netops/backend/internal/tac"
	"netops/backend/models"
)

// viewBody is a hide-and-extract view for `show version`-style output.
func viewBody(name, hide string) map[string]any {
	return map[string]any{
		"name": name, "command": "show version",
		"extract": map[string]any{"pattern": `^(?P<port>Ethernet\d+) is (?P<state>\w+)`},
		"redact":  []map[string]any{{"pattern": hide}},
	}
}

func viewID(t *testing.T, body []byte) string {
	t.Helper()
	var out struct {
		View struct {
			ID string `json:"id"`
		} `json:"view"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.View.ID == "" {
		t.Fatalf("no view id in %s (%v)", body, err)
	}
	return out.View.ID
}

// twoOrgs creates org A and org B, each with one tenant and one operator.
func twoOrgs(t *testing.T, srvURL func(method, path, token string, body any) (int, []byte), login func(user string) string, prefix string) (a, b *orgFixture) {
	t.Helper()
	admin := login("admin")
	fix := map[string]*orgFixture{}
	for _, name := range []string{"A", "B"} {
		st, body := srvURL("POST", "/api/orgs", admin, map[string]any{"name": prefix + " Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, body)
		}
		orgID := idOf(t, body)
		st, body = srvURL("POST", "/api/tenants", admin, map[string]any{"name": prefix + " Tenant " + name, "org_id": orgID})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, body)
		}
		tenantID := idOf(t, body)
		user := strings.ToLower(prefix) + "-user-" + name
		st, body = srvURL("POST", "/api/users", admin, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenantID,
		})
		if st != 201 {
			t.Fatalf("create user %s: %d %s", name, st, body)
		}
		fix[name] = &orgFixture{orgID: orgID, tenantID: tenantID, user: user, token: login(user)}
	}
	return fix["A"], fix["B"]
}

func TestTACOutputViewsCrossOrgIsolation(t *testing.T) {
	srv, _ := newTACTestServer(t)
	call := func(method, path, token string, body any) (int, []byte) { return do(t, srv, method, path, token, body) }
	loginAs := func(user string) string { return login(t, srv, user, "Passw0rd!2345").Token }
	a, b := twoOrgs(t, call, loginAs, "OV")
	admin := loginAs("admin")

	st, bodyA := call("POST", "/api/tac/output-views", a.token, viewBody("ACME serials", `SN[0-9A-Z]{8}`))
	if st != 201 {
		t.Fatalf("A saves its own view: %d %s", st, bodyA)
	}
	idA := viewID(t, bodyA)
	st, bodyB := call("POST", "/api/tac/output-views", b.token, viewBody("OTHER hosts", `core-\d+`))
	if st != 201 {
		t.Fatalf("B saves its own view: %d %s", st, bodyB)
	}
	idB := viewID(t, bodyB)

	// ── own-only ────────────────────────────────────────────────────────────
	st, list := call("GET", "/api/tac/output-views", a.token, nil)
	if st != 200 || !strings.Contains(string(list), "ACME serials") {
		t.Fatalf("A lists its own: %d %s", st, list)
	}
	if strings.Contains(string(list), "OTHER hosts") || strings.Contains(string(list), idB) {
		t.Fatal("CROSS-TENANT LEAK: A sees B's output view")
	}

	// ── foreign id → 404 on every item verb, never 403 ─────────────────────
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		var body any
		if m == "PUT" {
			body = viewBody("hijacked", `x+`)
		}
		if st, resp := call(m, "/api/tac/output-views/"+idB, a.token, body); st != http.StatusNotFound {
			t.Errorf("%s another org's view: %d %s, want 404", m, st, resp)
		}
	}
	if st, _ := call("GET", "/api/tac/output-views/"+idA, b.token, nil); st != http.StatusNotFound {
		t.Fatalf("B reads A's view: %d, want 404", st)
	}
	if st, _ := call("GET", "/api/tac/output-views/ov-000000000000000000000000", a.token, nil); st != http.StatusNotFound {
		t.Fatalf("an absent id: %d, want the same 404 a foreign id gets", st)
	}
	if st, resp := call("GET", "/api/tac/output-views/"+idB, b.token, nil); st != 200 || !strings.Contains(string(resp), "OTHER hosts") {
		t.Fatalf("A's attempts damaged B's view: %d %s", st, resp)
	}

	// ── as_tenant / X-Acting-Tenant into another org is ignored ─────────────
	if st, resp := call("GET", "/api/tac/output-views?as_tenant="+b.tenantID, a.token, nil); st == 200 &&
		strings.Contains(string(resp), "OTHER hosts") {
		t.Fatal("as_tenant widened a scoped caller into another org's views")
	}
	{
		payload, err := json.Marshal(viewBody("smuggled", `y+`))
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest("POST", srv.URL+"/api/tac/output-views", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+a.token)
		req.Header.Set("X-Acting-Tenant", b.tenantID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if cerr := resp.Body.Close(); cerr != nil {
			t.Fatal(cerr)
		}
		if _, blist := call("GET", "/api/tac/output-views", b.token, nil); strings.Contains(string(blist), "smuggled") {
			t.Fatal("an acting-tenant override wrote into another org's views")
		}
	}

	// ── the owner is stamped from the token ─────────────────────────────────
	forged := viewBody("forged", `z+`)
	forged["tenant_id"] = b.tenantID
	if st, resp := call("POST", "/api/tac/output-views", a.token, forged); st != http.StatusBadRequest {
		t.Fatalf("a tenant in the body: %d %s, want 400", st, resp)
	}

	// ── a cross-tenant principal must scope into one tenant ─────────────────
	if st, resp := call("GET", "/api/tac/output-views", admin, nil); st != http.StatusBadRequest ||
		strings.Contains(string(resp), "ACME serials") {
		t.Fatalf("the Global view listed views: %d %s", st, resp)
	}

	// ── the preview reads no stored view and stores nothing ─────────────────
	st, resp := call("POST", "/api/tac/output-views/preview", b.token, map[string]any{
		"view": viewBody("try", `Ethernet`), "sample": "Ethernet1 is up SN4KX99ZQ1",
	})
	if st != 200 || strings.Contains(string(resp), "[HIDDEN]1 is up [HIDDEN]") {
		t.Fatalf("preview: %d %s (A's stored view must not apply to B's preview)", st, resp)
	}
	if _, blist := call("GET", "/api/tac/output-views", b.token, nil); strings.Contains(string(blist), `"try"`) {
		t.Fatal("the preview stored a view")
	}
}

// echoRunner answers every read-only command with the same output, so a whole
// collection completes in-process without a device.
type echoRunner struct{ out string }

func (e echoRunner) Run(_ context.Context, _ protocoldiag.Device, _ string) (string, error) {
	return e.out, nil
}

const echoOutput = "Ethernet1 is up, line protocol is up\n  Description: core-07 SN4KX99ZQ1\nEthernet2 is down, line protocol is down"

func TestTACOutputReadAppliesOnlyTheEscalationTenantsViews(t *testing.T) {
	srv, s := newTACTestServer(t)
	// A collector over an in-process runner, with no pacing, replacing the
	// transport-less service the test server builds.
	cat, err := tac.Default()
	if err != nil {
		t.Fatal(err)
	}
	col, err := tac.NewCollector(echoRunner{out: echoOutput}, tac.WithPacing(0))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := tac.NewService(cat, tac.WithCollector(col))
	if err != nil {
		t.Fatal(err)
	}
	s.tacService = svc
	if err := s.buildTACEscalateAPI(svc); err != nil {
		t.Fatal(err)
	}
	inc := newMemIncidents()
	s.incidents = inc

	call := func(method, path, token string, body any) (int, []byte) { return do(t, srv, method, path, token, body) }
	loginAs := func(user string) string { return login(t, srv, user, "Passw0rd!2345").Token }
	a, b := twoOrgs(t, call, loginAs, "OVR")
	admin := loginAs("admin")

	now := time.Now().UTC()
	inc.put(incident.Incident{ID: "ovinc-a", TenantID: a.tenantID, Title: "OSPF adjacency down on core-a",
		Severity: "critical", Status: "open", FirstSeenAt: now.Add(-time.Hour), LastSeenAt: now})
	s.discovery.Upsert(models.Device{ID: "ov-dev-a", Name: "ov-dev-a", Vendor: "Cisco", OS: "IOS-XE", TenantID: a.tenantID})

	// A hides serials; B hides every interface name. Both views cover every
	// command (hide-only, no selector).
	if st, body := call("POST", "/api/tac/output-views", a.token, map[string]any{
		"name": "A serials", "redact": []map[string]any{{"pattern": `SN[0-9A-Z]{8}`}},
	}); st != 201 {
		t.Fatalf("A view: %d %s", st, body)
	}
	if st, body := call("POST", "/api/tac/output-views", b.token, map[string]any{
		"name": "B ports", "redact": []map[string]any{{"pattern": `Ethernet\d+`}},
	}); st != 201 {
		t.Fatalf("B view: %d %s", st, body)
	}

	// A escalates and collects its own incident.
	if st, body := call("POST", "/api/incidents/ovinc-a/tac/classify", a.token, map[string]any{}); st != 200 {
		t.Fatalf("classify: %d %s", st, body)
	}
	if st, body := call("POST", "/api/incidents/ovinc-a/tac/plan", a.token,
		map[string]any{"device_id": "ov-dev-a", "class_id": "ospf-adjacency"}); st != 200 {
		t.Fatalf("plan: %d %s", st, body)
	}
	if st, body := call("POST", "/api/incidents/ovinc-a/tac/collect", a.token, map[string]any{"without_login": true}); st != http.StatusAccepted {
		t.Fatalf("collect: %d %s", st, body)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		st := svc.Get(a.tenantID, "ovinc-a")
		if st != nil && st.Job != nil && st.Job.Status != tac.JobRunning && st.Capture != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the collection did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}

	read := func(token string) (int, map[string]any) {
		st, body := call("GET", "/api/incidents/ovinc-a/tac/output?index=0", token, nil)
		out := map[string]any{}
		if st == 200 {
			if err := json.Unmarshal(body, &out); err != nil {
				t.Fatalf("decode: %v (%s)", err, body)
			}
		}
		return st, out
	}

	// The owner reads raw + A's view; B's view never applies.
	st, out := read(a.token)
	if st != 200 {
		t.Fatalf("A reads its own output: %d %v", st, out)
	}
	if out["raw"] != echoOutput {
		t.Fatalf("raw is not the collected output: %q", out["raw"])
	}
	view, _ := out["view"].(map[string]any)
	text, _ := view["text"].(string)
	if strings.Contains(text, "SN4KX99ZQ1") || !strings.Contains(text, "Ethernet1") {
		t.Fatalf("the wrong tenant's views shaped A's output:\n%s", text)
	}

	// Another org's operator cannot read it at all — the same 404 an absent
	// incident gets.
	if st, _ := read(b.token); st != http.StatusNotFound {
		t.Fatalf("B reads A's output: %d, want 404", st)
	}
	if st, _ := call("GET", "/api/incidents/ovinc-a/tac/output?index=0&as_tenant="+b.tenantID, b.token, nil); st != http.StatusNotFound {
		t.Fatalf("B with as_tenant: %d, want 404", st)
	}

	// The escalation register is keyed by the CALLER's scope (tacResolveIncident
	// stamps the principal's tenant onto the subject), so even the platform
	// owner — who can see A's incident — has no collection of A's under its own
	// key: the read is the honest "nothing collected" 404, never A's capture
	// shaped by somebody else's views.
	if st, _ := read(admin); st != http.StatusNotFound {
		t.Fatalf("owner reads A's escalation output through its own scope: %d, want 404", st)
	}
}
