// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package changeapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/dem/experience"
)

var now = time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)

const incID = "11111111-2222-4333-8444-555555555555"

func change(tenant, id, object, site string, at time.Time, mut func(*experience.ChangeEvent)) experience.ChangeEvent {
	c := experience.ChangeEvent{
		TenantID: tenant, ID: id, Type: experience.ChangeConfig, Object: object, ObjectKind: "device",
		Site: site, Summary: "change " + id, Actor: "alice", SourceSystem: experience.SourceSystemLedger,
		Provenance: experience.Provenance{Source: experience.SourceConfigDrift, Producer: "test", EventAt: at, ObservedAt: at,
			Observation: experience.ObservationObserved, DataClass: experience.DataClassCustomerMetadata},
	}
	if mut != nil {
		mut(&c)
	}
	return c
}

type fixture struct {
	deps    Deps
	diffArg []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st := experience.NewFileStoreWithClock("", func() time.Time { return now })
	for _, c := range []experience.ChangeEvent{
		change("acme", "chg-a1", "edge-1", "dfw", now.Add(-20*time.Minute), nil),
		change("acme", "chg-a2", "edge-9", "aus", now.Add(-15*time.Minute), func(c *experience.ChangeEvent) {
			c.Before, c.After = "password=hunter2", "password=swordfish"
		}),
		change("acme", "chg-a3", "edge-1", "dfw", now.Add(-10*time.Minute), func(c *experience.ChangeEvent) {
			c.SourceSystem, c.Before, c.After = experience.SourceSystemConfigCapture, "sha256:aaaaaaaaaaaa", "sha256:bbbbbbbbbbbb"
		}),
		change("acme", "chg-old", "edge-1", "dfw", now.Add(-3*time.Hour), nil),
		change("globex", "chg-g1", "edge-1", "dfw", now.Add(-12*time.Minute), nil),
		change("global", "chg-p1", "core-1", "noc", now.Add(-11*time.Minute), nil),
	} {
		if _, err := st.RecordChange(context.Background(), c); err != nil {
			t.Fatal(err)
		}
	}
	f := &fixture{}
	f.deps = Deps{
		Store: st,
		Authorize: func(w http.ResponseWriter, r *http.Request) (Caller, bool) {
			switch r.Header.Get("X-Test-Tenant") {
			case "":
				w.WriteHeader(http.StatusUnauthorized)
				return Caller{}, false
			case "*":
				return Caller{Tenant: "global", Cross: true}, true
			case "none":
				return Caller{}, true // a caller the composition root gave no ledger
			default:
				return Caller{Tenant: r.Header.Get("X-Test-Tenant")}, true
			}
		},
		Incident: func(_ context.Context, r *http.Request, id string) (IncidentScope, error) {
			if h := r.Header.Get("X-Test-Tenant"); id != incID || (h != "acme" && h != "*") {
				return IncidentScope{}, ErrNotFound
			}
			return IncidentScope{ID: id, Start: now.Add(-12 * time.Minute), Devices: []string{"EDGE-1"}, Sites: []string{"dfw"}}, nil
		},
		ConfigDiff: func(_ context.Context, _ *http.Request, dev, from, to string) (Diff, error) {
			f.diffArg = []string{dev, from, to}
			return Diff{DeviceID: dev, FromVersion: from, ToVersion: to, Added: 1, Unified: "+ ntp server 10.0.0.1"}, nil
		},
		Redact: func(s string) string {
			return strings.ReplaceAll(strings.ReplaceAll(s, "hunter2", "[REDACTED]"), "swordfish", "[REDACTED]")
		},
		WriteJSON:  func(w http.ResponseWriter, st int, v any) { w.WriteHeader(st); _ = json.NewEncoder(w).Encode(v) },        // best-effort: test writer
		WriteError: func(w http.ResponseWriter, st int, err error) { w.WriteHeader(st); _, _ = w.Write([]byte(err.Error())) }, // best-effort: test writer
		Now:        func() time.Time { return now },
	}
	return f
}

func (f *fixture) get(t *testing.T, tenant, path string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if tenant != "" {
		r.Header.Set("X-Test-Tenant", tenant)
	}
	w := httptest.NewRecorder()
	f.deps.Handler(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out) // best-effort: error bodies are asserted by status
	return w.Code, out
}

func ids(out map[string]any) []string {
	var got []string
	for _, c := range out["changes"].([]any) {
		got = append(got, c.(map[string]any)["id"].(string))
	}
	return got
}

func TestListIsTheCallersOwnAndBounded(t *testing.T) {
	f := newFixture(t)
	code, out := f.get(t, "acme", "/api/changes?window=1h")
	if code != 200 || strings.Join(ids(out), ",") != "chg-a3,chg-a2,chg-a1" {
		t.Fatalf("acme's last hour: %d %v", code, out)
	}
	if _, out := f.get(t, "globex", "/api/changes?window=1h"); strings.Join(ids(out), ",") != "chg-g1" {
		t.Fatalf("globex sees only its own: %v", out)
	}
	if _, out := f.get(t, "acme", "/api/changes?window=1h&limit=2"); out["truncated"] != true || len(ids(out)) != 2 {
		t.Fatalf("limit must report truncation: %v", out)
	}
	if _, out := f.get(t, "acme", "/api/changes?window=1h&site=aus"); strings.Join(ids(out), ",") != "chg-a2" {
		t.Fatalf("site filter: %v", out)
	}
	for name, path := range map[string]string{
		"window too long": "/api/changes?window=9000h", "bad limit": "/api/changes?limit=0",
		"bad incident": "/api/changes?incident_id=x'--", "bad since": "/api/changes?since=yesterday",
		"too many values": "/api/changes?type=" + strings.Repeat("A,", 25),
	} {
		if code, _ := f.get(t, "acme", path); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, code)
		}
	}
	if code, _ := f.get(t, "", "/api/changes"); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: %d", code)
	}
}

// The Global view reads the Provider's ledger and says that is all it shows; no
// other caller reaches that ledger, and a caller with no ledger reads nothing.
func TestGlobalViewReadsTheProvidersLedger(t *testing.T) {
	f := newFixture(t)
	code, out := f.get(t, "*", "/api/changes?window=1h")
	if code != 200 || strings.Join(ids(out), ",") != "chg-p1" || out["note"] != CrossNote {
		t.Fatalf("the Global view: %d %v", code, out)
	}
	if _, out := f.get(t, "acme", "/api/changes?window=1h"); out["note"] != nil || strings.Contains(strings.Join(ids(out), ","), "chg-p1") {
		t.Fatalf("a tenant's list: %v", out)
	}
	for _, p := range []string{"/api/changes/chg-p1", "/api/changes/chg-p1/diff"} {
		if code, _ := f.get(t, "*", p); code != 200 {
			t.Errorf("the Global view %s: %d", p, code)
		}
		for _, tenant := range []string{"acme", "globex", "none"} {
			if code, _ := f.get(t, tenant, p); code != http.StatusNotFound {
				t.Errorf("%s %s: %d, want 404", tenant, p, code)
			}
		}
	}
	if code, out := f.get(t, "none", "/api/changes?window=1h"); code != 200 || len(ids(out)) != 0 {
		t.Fatalf("no ledger reads nothing: %d %v", code, out)
	}
	// Another tenant's change id is not the Global view's: it reads one ledger.
	if code, _ := f.get(t, "*", "/api/changes/chg-a1"); code != http.StatusNotFound {
		t.Fatalf("the Global view reached a tenant's change by id: %d", code)
	}
	code, out = f.get(t, "*", "/api/changes?incident_id="+incID)
	if code != 200 || strings.Join(ids(out), ",") != "chg-p1" || out["note"] != CrossNote {
		t.Fatalf("the Global view around an incident: %d %v", code, out)
	}
	row := out["changes"].([]any)[0].(map[string]any)
	if row["relation"] != RelationTemporal || row["in_incident_scope"] != false {
		t.Fatalf("labelled by what is known: %v", row)
	}
}

func TestIncidentAnchoredChangesAreTemporalNeverCausal(t *testing.T) {
	f := newFixture(t)
	code, out := f.get(t, "acme", "/api/changes?incident_id="+incID)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	// Window: incident start (now-12m) minus 30m to plus 10m; chg-old (now-3h) is outside it.
	got := map[string]map[string]any{}
	for _, c := range out["changes"].([]any) {
		m := c.(map[string]any)
		got[m["id"].(string)] = m
	}
	if _, ok := got["chg-old"]; ok {
		t.Fatal("a change outside the incident window was listed")
	}
	for id, m := range got {
		if m["relation"] != RelationTemporal || !strings.Contains(m["relation_note"].(string), "not established as its cause") {
			t.Errorf("%s must be labelled temporal, never causal: %v", id, m)
		}
	}
	if got["chg-a1"]["in_incident_scope"] != true || got["chg-a2"]["in_incident_scope"] != false {
		t.Fatalf("scope: a1 touched affected EDGE-1 (any case) / dfw; a2 touched neither: %v %v", got["chg-a1"], got["chg-a2"])
	}
	if code, _ := f.get(t, "globex", "/api/changes?incident_id="+incID); code != http.StatusNotFound {
		t.Fatalf("another tenant's incident must be 404, got %d", code)
	}
}

func TestOneChangeIsTheCallersOwnAndRedacted(t *testing.T) {
	f := newFixture(t)
	code, out := f.get(t, "acme", "/api/changes/chg-a2")
	if code != 200 || out["id"] != "chg-a2" {
		t.Fatalf("%d %v", code, out)
	}
	if strings.Contains(out["before"].(string)+out["after"].(string), "hunter2") {
		t.Fatalf("before/after must be redacted: %v", out)
	}
	for who, path := range map[string]string{"globex": "/api/changes/chg-a1", "acme": "/api/changes/chg-g1", "*": "/api/changes/chg-a1"} {
		if code, _ := f.get(t, who, path); code != http.StatusNotFound {
			t.Errorf("%s reading %s: %d, want 404", who, path, code)
		}
	}
	for _, bad := range []string{"/api/changes/../x", "/api/changes/chg-a1/other", "/api/changes/%27or%201"} {
		if code, _ := f.get(t, "acme", bad); code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", bad, code)
		}
	}
}

// The ledger API and /api/dem/changes share one redaction rule
// (experience.RedactChangeValue, tracker 337 N-D3): with no redactor wired a
// value is withheld, never served raw.
func TestOneChangeWithNoRedactorWithholdsValues(t *testing.T) {
	f := newFixture(t)
	f.deps.Redact = nil
	code, out := f.get(t, "acme", "/api/changes/chg-a2")
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if out["before"] != experience.ChangeValueWithheld || out["after"] != experience.ChangeValueWithheld {
		t.Fatalf("a nil redactor must withhold before/after: %v", out)
	}
}

func TestDiff(t *testing.T) {
	f := newFixture(t)
	code, out := f.get(t, "acme", "/api/changes/chg-a3/diff")
	if code != 200 || out["kind"] != "config" || strings.Join(f.diffArg, " ") != "edge-1 aaaaaaaaaaaa bbbbbbbbbbbb" {
		t.Fatalf("a configuration change diffs its two captured versions: %d %v %v", code, out, f.diffArg)
	}
	_, out = f.get(t, "acme", "/api/changes/chg-a2/diff")
	if out["kind"] != "values" || strings.Contains(out["before"].(string), "hunter2") {
		t.Fatalf("a value change shows redacted before/after: %v", out)
	}
	f.deps.ConfigDiff = nil
	if _, out := f.get(t, "acme", "/api/changes/chg-a3/diff"); !strings.Contains(nlJSON(out), "not enabled") {
		t.Fatalf("no backup: honest unavailable, got %v", out)
	}
	f.deps.ConfigDiff = func(context.Context, *http.Request, string, string, string) (Diff, error) { return Diff{}, ErrNotFound }
	if code, _ := f.get(t, "acme", "/api/changes/chg-a3/diff"); code != http.StatusNotFound {
		t.Fatalf("a device the caller cannot see: %d", code)
	}
	f.deps.ConfigDiff = func(context.Context, *http.Request, string, string, string) (Diff, error) {
		return Diff{}, errors.New("boom")
	}
	if code, _ := f.get(t, "acme", "/api/changes/chg-a3/diff"); code != http.StatusInternalServerError {
		t.Fatalf("a store failure is a 500, not an empty diff: %d", code)
	}
}

func TestOnlyGET(t *testing.T) {
	f := newFixture(t)
	r := httptest.NewRequest(http.MethodPost, "/api/changes", nil)
	r.Header.Set("X-Test-Tenant", "acme")
	w := httptest.NewRecorder()
	f.deps.Handler(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", w.Code)
	}
}

func nlJSON(v any) string {
	b, _ := json.Marshal(v) // best-effort: test formatting
	return string(b)
}

// The username gate (owner 2026-12-03): a caller behind it reads "a user" for
// a person, the summary and the values diff with the account masked, and may
// not filter by actor. An ungated caller of the same tenant reads the account.
func TestUsernameGateHidesWhoForAGatedCaller(t *testing.T) {
	f := newFixture(t)
	f.deps.MaskUsernames = func(s string) string { return strings.ReplaceAll(s, "alice", "***") }
	auth := f.deps.Authorize
	f.deps.Authorize = func(w http.ResponseWriter, r *http.Request) (Caller, bool) {
		c, ok := auth(w, r)
		c.HideUsernames = r.Header.Get("X-Test-Hide") == "1"
		return c, ok
	}
	st := f.deps.Store
	if _, err := st.RecordChange(context.Background(), change("acme", "chg-u1", "edge-1", "dfw", now.Add(-5*time.Minute), func(c *experience.ChangeEvent) {
		c.ActorType, c.Summary, c.Before, c.After = experience.ChangeActorUser, "edge-1 reported a change by alice", "owner alice", "owner bob"
	})); err != nil {
		t.Fatal(err)
	}
	get := func(hide bool, path string) (int, string) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("X-Test-Tenant", "acme")
		if hide {
			r.Header.Set("X-Test-Hide", "1")
		}
		w := httptest.NewRecorder()
		f.deps.Handler(w, r)
		return w.Code, w.Body.String()
	}
	for _, path := range []string{"/api/changes?window=1h", "/api/changes/chg-u1", "/api/changes/chg-u1/diff"} {
		code, body := get(true, path)
		if code != 200 || strings.Contains(body, "alice") {
			t.Errorf("%s (gated): %d %s", path, code, body)
		}
		if code, body := get(false, path); code != 200 || !strings.Contains(body, "alice") {
			t.Errorf("%s (ungated) lost the account: %d %s", path, code, body)
		}
	}
	if _, body := get(true, "/api/changes/chg-u1"); !strings.Contains(body, HiddenActor) {
		t.Errorf("a gated caller is not told the actor is hidden: %s", body)
	}
	if code, _ := get(true, "/api/changes?window=1h&actor=alice"); code != http.StatusForbidden {
		t.Errorf("a gated caller filtered by actor: %d", code)
	}
	// Fail closed: no masker → no free text for a gated caller.
	f.deps.MaskUsernames = nil
	if _, body := get(true, "/api/changes/chg-u1"); strings.Contains(body, "alice") {
		t.Errorf("without a masker the account leaked: %s", body)
	}
}

// Owner decision 12 (2026-12-19): the ledger owner's hiding rules apply to the
// author, summary and before/after on every read, for every role — the
// username gate is a second, separate mask.
func TestTheOwnersHidingRulesApplyToEveryRead(t *testing.T) {
	f := newFixture(t)
	auth := f.deps.Authorize
	f.deps.Authorize = func(w http.ResponseWriter, r *http.Request) (Caller, bool) {
		c, ok := auth(w, r)
		if c.Tenant == "acme" {
			c.Hide = func(s string) string { return strings.ReplaceAll(s, "jo@acme.example", "[EMAIL]") }
		}
		return c, ok
	}
	if _, err := f.deps.Store.RecordChange(context.Background(), change("acme", "chg-e1", "edge-1", "dfw", now.Add(-5*time.Minute), func(c *experience.ChangeEvent) {
		c.ActorType, c.Actor, c.Summary, c.Before, c.After = experience.ChangeActorUser, "jo@acme.example", "edge-1 changed by jo@acme.example", "contact jo@acme.example", "contact noc"
	})); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/changes?window=1h", "/api/changes/chg-e1", "/api/changes/chg-e1/diff"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("X-Test-Tenant", "acme")
		w := httptest.NewRecorder()
		f.deps.Handler(w, r)
		if w.Code != 200 || strings.Contains(w.Body.String(), "jo@acme.example") || !strings.Contains(w.Body.String(), "[EMAIL]") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
}
