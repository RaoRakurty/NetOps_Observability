// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type audited struct {
	action string
	p      Principal
	fields map[string]any
}

// harness builds the surface with a principal chosen per request through the
// X-Test-Tenant / X-Test-Cross / X-Test-Deny headers — the integrator's Authz
// stand-in.
func harness(t *testing.T) (*API, *FileStore, *[]audited) {
	t.Helper()
	st := NewFileStore("")
	var log []audited
	api, err := NewAPI(APIDeps{
		Authz: func(w http.ResponseWriter, r *http.Request, gate Gate) (Principal, bool) {
			if r.Header.Get("X-Test-Deny") == "write" && gate == GateWrite {
				http.Error(w, "forbidden", http.StatusForbidden)
				return Principal{}, false
			}
			return Principal{Tenant: r.Header.Get("X-Test-Tenant"), Cross: r.Header.Get("X-Test-Cross") == "1", Subject: "alice"}, true
		},
		Store:    st,
		Dialects: func() []Dialect { return []Dialect{{Slug: "arista-eos", Display: "Arista EOS"}} },
		Audit: func(_ *http.Request, p Principal, action string, f map[string]any) {
			log = append(log, audited{action, p, f})
		},
		WriteJSON: func(w http.ResponseWriter, status int, body any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			if err := json.NewEncoder(w).Encode(body); err != nil {
				t.Errorf("encode: %v", err)
			}
		},
		WriteError: func(w http.ResponseWriter, status int, err error) { http.Error(w, err.Error(), status) },
		Now:        func() time.Time { return time.Now() },
	})
	if err != nil {
		t.Fatal(err)
	}
	return api, st, &log
}

func call(t *testing.T, api *API, method, path, tenant string, body any, hdr ...string) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("X-Test-Tenant", tenant)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	if path == CollectionPath || strings.HasPrefix(path, CollectionPath+"?") {
		api.HandleCollection(rec, req)
	} else {
		api.HandleItem(rec, req)
	}
	out := map[string]any{}
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", rec.Body.String(), err)
		}
	} else {
		out["text"] = rec.Body.String()
	}
	return rec.Code, out
}

func wireView() map[string]any {
	return map[string]any{
		"name": "Port states", "dialect": "arista-eos", "command": "show interfaces",
		"extract": map[string]any{
			"pattern": portPattern,
			"fields":  []map[string]any{{"group": "port", "label": "Port"}, {"group": "state", "label": "Oper state"}},
		},
		"redact": []map[string]any{{"pattern": `SN[0-9A-Z]{8}`, "label": "serials"}},
	}
}

func createdID(t *testing.T, body map[string]any) string {
	t.Helper()
	v, _ := body["view"].(map[string]any)
	id, _ := v["id"].(string)
	if !ValidID(id) {
		t.Fatalf("no view id in %v", body)
	}
	return id
}

func TestNewAPIFailsClosedOnMissingDeps(t *testing.T) {
	if _, err := NewAPI(APIDeps{}); err == nil || !strings.Contains(err.Error(), "Authz") {
		t.Fatalf("err = %v", err)
	}
}

func TestCRUDHappyPath(t *testing.T) {
	api, _, log := harness(t)
	st, body := call(t, api, "POST", CollectionPath, "t-a", wireView())
	if st != http.StatusCreated {
		t.Fatalf("create: %d %v", st, body)
	}
	id := createdID(t, body)

	st, body = call(t, api, "GET", CollectionPath, "t-a", nil)
	if st != 200 || body["count"].(float64) != 1 || body["mask"] != Mask {
		t.Fatalf("list: %d %v", st, body)
	}
	if st, _ = call(t, api, "GET", ItemPath+id, "t-a", nil); st != 200 {
		t.Fatalf("get: %d", st)
	}
	upd := wireView()
	upd["name"] = "Renamed"
	st, body = call(t, api, "PUT", ItemPath+id, "t-a", upd)
	if st != 200 || body["view"].(map[string]any)["version"].(float64) != 2 {
		t.Fatalf("update: %d %v", st, body)
	}
	if st, _ = call(t, api, "DELETE", ItemPath+id, "t-a", nil); st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if st, _ = call(t, api, "GET", ItemPath+id, "t-a", nil); st != 404 {
		t.Fatalf("get after delete: %d", st)
	}
	want := []string{"tac.output_view.create", "tac.output_view.update", "tac.output_view.delete"}
	if len(*log) != len(want) {
		t.Fatalf("audit = %+v", *log)
	}
	for i, a := range *log {
		if a.action != want[i] || a.p.Tenant != "t-a" {
			t.Fatalf("audit[%d] = %+v", i, a)
		}
	}
}

func TestCrossTenantIdIsANotFound(t *testing.T) {
	api, _, _ := harness(t)
	_, body := call(t, api, "POST", CollectionPath, "t-a", wireView())
	id := createdID(t, body)
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		var b any
		if m == "PUT" {
			b = wireView()
		}
		if st, _ := call(t, api, m, ItemPath+id, "t-b", b); st != http.StatusNotFound {
			t.Fatalf("%s as t-b: %d, want 404", m, st)
		}
	}
	if st, body := call(t, api, "GET", CollectionPath, "t-b", nil); st != 200 || body["count"].(float64) != 0 {
		t.Fatalf("t-b list: %d %v", st, body)
	}
	if st, _ := call(t, api, "GET", ItemPath+"not-an-id", "t-a", nil); st != http.StatusNotFound {
		t.Fatalf("malformed id: %d, want 404", st)
	}
}

func TestOwnerIsStampedFromTheToken(t *testing.T) {
	api, st, _ := harness(t)
	b := wireView()
	b["tenant_id"] = "t-b"
	if code, _ := call(t, api, "POST", CollectionPath, "t-a", b); code != http.StatusBadRequest {
		t.Fatalf("a tenant in the body: %d, want 400", code)
	}
	b = wireView()
	b["id"] = "ov-000000000000000000000001"
	if code, _ := call(t, api, "POST", CollectionPath, "t-a", b); code != http.StatusBadRequest {
		t.Fatalf("an id in the body: %d, want 400", code)
	}
	if l := mustList(t, st, "t-b"); len(l) != 0 {
		t.Fatal("a row landed in the body's tenant")
	}
}

func TestCrossPrincipalMustScopeIntoATenant(t *testing.T) {
	api, _, _ := harness(t)
	for _, hdr := range [][]string{{"X-Test-Cross", "1"}, {}} {
		tenant := "t-a"
		if len(hdr) == 0 {
			tenant = ""
		}
		if st, _ := call(t, api, "GET", CollectionPath, tenant, nil, hdr...); st != http.StatusBadRequest {
			t.Fatalf("unscoped list %v: %d, want 400", hdr, st)
		}
		if st, _ := call(t, api, "POST", CollectionPath, tenant, wireView(), hdr...); st != http.StatusBadRequest {
			t.Fatalf("unscoped create %v: %d, want 400", hdr, st)
		}
	}
}

func TestWriteGateIsHonoured(t *testing.T) {
	api, _, _ := harness(t)
	if st, _ := call(t, api, "POST", CollectionPath, "t-a", wireView(), "X-Test-Deny", "write"); st != http.StatusForbidden {
		t.Fatalf("create without write: %d", st)
	}
	if st, _ := call(t, api, "GET", CollectionPath, "t-a", nil, "X-Test-Deny", "write"); st != 200 {
		t.Fatalf("read with read access: %d", st)
	}
}

func TestInvalidViewIsRefusedWithTheCheck(t *testing.T) {
	api, st, _ := harness(t)
	b := wireView()
	b["redact"] = []map[string]any{{"pattern": "a*"}}
	code, body := call(t, api, "POST", CollectionPath, "t-a", b)
	if code != http.StatusBadRequest {
		t.Fatalf("code %d", code)
	}
	val := body["validation"].(map[string]any)
	probs := val["problems"].([]any)
	if len(probs) == 0 || probs[0].(map[string]any)["check"] != CheckComplexity {
		t.Fatalf("problems = %v", probs)
	}
	if !strings.Contains(body["error"].(string), "redact[0].pattern") {
		t.Fatalf("error = %v", body["error"])
	}
	if len(mustList(t, st, "t-a")) != 0 {
		t.Fatal("an invalid view was stored")
	}
}

func TestDuplicateAndUnknownQueryAndMethods(t *testing.T) {
	api, _, _ := harness(t)
	if st, _ := call(t, api, "POST", CollectionPath, "t-a", wireView()); st != 201 {
		t.Fatal(st)
	}
	if st, _ := call(t, api, "POST", CollectionPath, "t-a", wireView()); st != http.StatusConflict {
		t.Fatalf("duplicate: %d, want 409", st)
	}
	if st, _ := call(t, api, "GET", CollectionPath+"?tenant=t-b", "t-a", nil); st != http.StatusBadRequest {
		t.Fatalf("unknown query: %d, want 400", st)
	}
	if st, _ := call(t, api, "PATCH", CollectionPath, "t-a", nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH: %d", st)
	}
	if st, _ := call(t, api, "GET", PreviewPath, "t-a", nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("GET preview: %d", st)
	}
	if st, _ := call(t, api, "POST", CollectionPath, "t-a", "{not json"); st != http.StatusBadRequest {
		t.Fatalf("bad json: %d", st)
	}
}

func TestPreviewAppliesTheCandidateAndStoresNothing(t *testing.T) {
	api, st, log := harness(t)
	code, body := call(t, api, "POST", PreviewPath, "t-a", map[string]any{"view": wireView(), "sample": showInterfaces})
	if code != 200 || body["applies"] != true {
		t.Fatalf("preview: %d %v", code, body)
	}
	res := body["result"].(map[string]any)
	rows := res["rows"].([]any)
	if len(rows) != 3 || !strings.Contains(res["text"].(string), Mask) {
		t.Fatalf("result = %v", res)
	}
	if len(mustList(t, st, "t-a")) != 0 || len(*log) != 0 {
		t.Fatal("the preview stored or audited something")
	}
	// A sample from a command the view does not cover says so.
	code, body = call(t, api, "POST", PreviewPath, "t-a", map[string]any{"view": wireView(), "sample": "x", "command": "show version"})
	if code != 200 || body["applies"] != false {
		t.Fatalf("other command: %d %v", code, body)
	}
	// An invalid candidate is refused with its verdict.
	bad := wireView()
	bad["extract"] = map[string]any{"pattern": "(unclosed"}
	if code, _ = call(t, api, "POST", PreviewPath, "t-a", map[string]any{"view": bad, "sample": "x"}); code != http.StatusBadRequest {
		t.Fatalf("invalid candidate: %d", code)
	}
	// An oversize sample is refused before anything runs.
	big := strings.Repeat("x", MaxSampleBytes+1)
	if code, _ = call(t, api, "POST", PreviewPath, "t-a", map[string]any{"view": wireView(), "sample": big}); code != http.StatusBadRequest {
		t.Fatalf("oversize sample: %d", code)
	}
}

func TestWithheldReason(t *testing.T) {
	if !strings.Contains(WithheldReason(ErrWithheld), "unchanged") {
		t.Fatal("the withheld sentence does not say the output is unchanged")
	}
	if WithheldReason(errors.New("x")) != "x" {
		t.Fatal("a non-withheld error was reworded")
	}
}
