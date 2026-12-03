// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tac

// outputview_test.go — reading one collected command's output, raw and shaped.
//
// What has to hold:
//   - the raw form is the collected bytes, untouched — including a STREAMED
//     output, read from its spill file under the capture's read lease;
//   - the shaped form is computed from the raw form and the capture is not
//     changed by it (the bundle afterwards still carries the raw bytes);
//   - a shaper that fails WITHHOLDS the shaped form, never returns a partial one;
//   - the views applied are the escalation's tenant's, from Subject, never from
//     the request;
//   - nothing collected, an index outside the capture, a released capture and a
//     malformed index each answer honestly.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netops/backend/internal/outputshape"
)

const ifaceOut = "Ethernet1 is up, line protocol is up\n  Description: core SN4KX99ZQ1\nEthernet2 is down, line protocol is down"

func bufferedCapture() *Capture {
	return &Capture{
		TenantID: "t1", IncidentID: "inc-1", PlanID: "p1", Hostname: "edge1",
		Platform: "arista_eos", Dialect: "arista-eos",
		Commands: []CollectedCommand{
			{Intent: "if", Title: "Interfaces", Command: "show interfaces", Output: ifaceOut, Bytes: len(ifaceOut)},
			{Intent: "bgp", Title: "BGP", Command: "show ip bgp summary", Err: "timed out"},
		},
		Unbound: []Step{}, Topology: []TopologyNote{}, Redacted: true,
		CatalogVersion: "test", EngineVersion: Version,
	}
}

// recordingShaper is outputshape.Resolver over an in-memory store, recording
// which tenant it was asked about.
type recordingShaper struct {
	tenants []string
	inner   outputshape.Resolver
	fail    bool
}

func (r *recordingShaper) Shape(ctx context.Context, tenant, dialect, command, output string) (outputshape.Result, error) {
	r.tenants = append(r.tenants, tenant)
	if r.fail {
		return outputshape.Result{}, outputshape.ErrWithheld
	}
	return r.inner.Shape(ctx, tenant, dialect, command, output)
}

func newShaper(t *testing.T) *recordingShaper {
	t.Helper()
	st := outputshape.NewFileStore("")
	v, res := outputshape.NewValidator(nil).Validate(outputshape.View{
		Name: "Ports", Command: "show interfaces",
		Extract: &outputshape.Extract{Pattern: `^(?P<port>\S+) is (?P<state>\w+)`,
			Fields: []outputshape.Field{{Group: "port", Label: "Port"}, {Group: "state", Label: "State"}}},
		Redact: []outputshape.Redaction{{Pattern: `SN[0-9A-Z]{8}`}},
	})
	if !res.OK {
		t.Fatal(res.First())
	}
	v.TenantID = "t1"
	if _, err := st.Create(context.Background(), v); err != nil {
		t.Fatal(err)
	}
	return &recordingShaper{inner: outputshape.Resolver{Store: st}}
}

type audit struct {
	tenant, action string
	detail         map[string]any
}

func outputAPI(t *testing.T, svc *Service, shaper OutputShaper, audits *[]audit) *EscalateAPI {
	t.Helper()
	probe := newGateProbe(t, svc, roleOperator)
	d := probe.api.deps
	d.Shaper = shaper
	d.Audit = func(_ *http.Request, tenant, action string, detail map[string]any) {
		*audits = append(*audits, audit{tenant, action, detail})
	}
	api, err := NewEscalateAPI(d)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func readOutput(t *testing.T, api *EscalateAPI, query string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/incidents/inc-1/tac/output"+query, nil)
	r.SetPathValue("id", "inc-1")
	w := httptest.NewRecorder()
	api.HandleOutput(w, r)
	body := map[string]any{}
	if strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v (%s)", err, w.Body.String())
		}
	}
	return w.Code, body
}

func TestOutputReadReturnsRawAndShaped(t *testing.T) {
	svc := testService(t)
	capt := bufferedCapture()
	registerCapture(svc, capt, nil)
	shaper := newShaper(t)
	var audits []audit
	api := outputAPI(t, svc, shaper, &audits)

	code, body := readOutput(t, api, "?index=0")
	if code != 200 {
		t.Fatalf("code %d: %v", code, body)
	}
	if body["raw"] != ifaceOut {
		t.Fatalf("raw is not the collected output: %q", body["raw"])
	}
	view := body["view"].(map[string]any)
	if strings.Contains(view["text"].(string), "SN4KX99ZQ1") || len(view["rows"].([]any)) != 2 {
		t.Fatalf("view = %v", view)
	}
	// The capture is unchanged by shaping: the bundle reads these bytes.
	if capt.Commands[0].Output != ifaceOut {
		t.Fatal("shaping changed the stored capture")
	}
	if len(shaper.tenants) != 1 || shaper.tenants[0] != "t1" {
		t.Fatalf("views were resolved for %v, want the escalation's tenant t1", shaper.tenants)
	}
	if len(audits) != 1 || audits[0].action != "tac.output.read" || audits[0].tenant != "t1" || audits[0].detail["shaped"] != true {
		t.Fatalf("audit = %+v", audits)
	}
}

func TestOutputReadWithNoApplicableViewOrNoShaper(t *testing.T) {
	svc := testService(t)
	registerCapture(svc, bufferedCapture(), nil)
	var audits []audit
	code, body := readOutput(t, outputAPI(t, svc, newShaper(t), &audits), "?index=1")
	if code != 200 || body["view"] != nil || body["view_note"] != "No output view applies to this command." {
		t.Fatalf("no view: %d %v", code, body)
	}
	if body["output"].(map[string]any)["error"] != "timed out" {
		t.Fatalf("the command's error is not carried: %v", body["output"])
	}
	code, body = readOutput(t, outputAPI(t, svc, nil, &audits), "?index=0")
	if code != 200 || body["view"] != nil || body["raw"] != ifaceOut || body["view_note"] == nil {
		t.Fatalf("no shaper: %d %v", code, body)
	}
}

func TestOutputReadWithholdsAFailedView(t *testing.T) {
	svc := testService(t)
	registerCapture(svc, bufferedCapture(), nil)
	shaper := newShaper(t)
	shaper.fail = true
	var audits []audit
	code, body := readOutput(t, outputAPI(t, svc, shaper, &audits), "?index=0")
	if code != 200 || body["view"] != nil || body["view_withheld"] == nil {
		t.Fatalf("withheld: %d %v", code, body)
	}
	if body["raw"] != ifaceOut {
		t.Fatal("the raw output went missing with the view")
	}
}

func TestOutputReadOfAStreamedOutputUsesTheLease(t *testing.T) {
	svc := testService(t)
	capt := captureWithSpill(t, t.TempDir())
	registerCapture(svc, capt, nil)
	out, err := svc.CommandOutput("t1", "inc-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.Text, spillMarker) || out.Bytes != capt.Commands[0].Bytes {
		t.Fatalf("streamed read: %d bytes, %q…", len(out.Text), out.Text[:min(40, len(out.Text))])
	}
	// The read released its lease: the capture can still be closed and then
	// refuses honestly.
	if err := capt.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CommandOutput("t1", "inc-1", 0); err == nil || !strings.Contains(err.Error(), "released") {
		t.Fatalf("a released capture: %v", err)
	}
}

func TestOutputReadCapsALargeOutput(t *testing.T) {
	svc := testService(t)
	capt := bufferedCapture()
	big := strings.Repeat("x", MaxOutputViewBytes+10)
	capt.Commands[0].Output, capt.Commands[0].Bytes = big, len(big)
	registerCapture(svc, capt, nil)
	out, err := svc.CommandOutput("t1", "inc-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Truncated || len(out.Text) != MaxOutputViewBytes || out.Bytes != len(big) {
		t.Fatalf("truncated=%v len=%d bytes=%d", out.Truncated, len(out.Text), out.Bytes)
	}
}

func TestOutputReadRefusals(t *testing.T) {
	svc := testService(t)
	var audits []audit
	api := outputAPI(t, svc, newShaper(t), &audits)
	if code, _ := readOutput(t, api, "?index=0"); code != http.StatusNotFound {
		t.Fatalf("nothing collected: %d, want 404", code)
	}
	registerCapture(svc, bufferedCapture(), nil)
	for q, want := range map[string]int{
		"?index=2":          http.StatusNotFound,
		"?index=-1":         http.StatusBadRequest,
		"?index=x":          http.StatusBadRequest,
		"":                  http.StatusBadRequest,
		"?index=0&tenant=x": http.StatusBadRequest,
		"?index=100000":     http.StatusBadRequest,
	} {
		if code, _ := readOutput(t, api, q); code != want {
			t.Errorf("%q: %d, want %d", q, code, want)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-1/tac/output?index=0", nil)
	r.SetPathValue("id", "inc-1")
	w := httptest.NewRecorder()
	api.HandleOutput(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", w.Code)
	}
	if len(audits) != 0 {
		t.Fatalf("a refused read was audited as a read: %+v", audits)
	}
	if _, err := svc.CommandOutput("t2", "inc-1", 0); !errors.Is(err, ErrNoCapture) {
		t.Fatalf("another tenant's register: %v", err)
	}
}

// Shaping never reaches the bundle: after a shaped read, the bundle's output
// file is still the collected text.
func TestBundleCarriesRawAfterAShapedRead(t *testing.T) {
	svc := testService(t)
	registerCapture(svc, bufferedCapture(), nil)
	var audits []audit
	if code, _ := readOutput(t, outputAPI(t, svc, newShaper(t), &audits), "?index=0"); code != 200 {
		t.Fatal(code)
	}
	b, _, err := svc.Bundle(context.Background(), "t1", "inc-1", BundleInput{Actor: "op"})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(b.Zip), int64(len(b.Zip)))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "outputs/") && strings.Contains(bundleOutput(t, b, f.Name), "SN4KX99ZQ1") {
			found = true
		}
	}
	if !found {
		t.Fatal("the bundle does not carry the raw collected output")
	}
}
