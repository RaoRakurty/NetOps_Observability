// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package logexport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func oneDocSearch(doc string) SearchFn {
	return func(string, string, any) (*http.Response, error) {
		body := `{"hits":{"hits":[{"_index":"netops-syslog-acme","_source":` + doc + `,"sort":[1,"a"]}]}}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
}

// The username gate travels with the frozen spec: a gated export is filtered
// document by document, and a gated spec without a filter fails closed.
func TestGatedExportMasksUsernamesOrFails(t *testing.T) {
	search := oneDocSearch(`{"message":"Configured from console by fixture-person","user":"fixture-person"}`)
	start, end := time.Now().Add(-time.Hour), time.Now()
	gated := Spec{Signal: "syslog", Tenant: "acme", MaskUsernames: true}

	if _, err := FetchBounded(context.Background(), search, gated, start, end, 10, 1<<20, nil); !errors.Is(err, ErrNoUsernameFilter) {
		t.Fatalf("a gated export without a filter: %v", err)
	}
	filter := func(raw json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(strings.ReplaceAll(string(raw), "fixture-person", "***")), nil
	}
	data, err := FetchBoundedMasked(context.Background(), search, gated, start, end, 10, 1<<20, nil, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Raw) != 1 || strings.Contains(string(data.Raw[0]), "fixture-person") {
		t.Fatalf("gated export = %s", data.Raw)
	}
	failing := func(json.RawMessage) (json.RawMessage, error) { return nil, errors.New("unparseable") }
	if _, err := FetchBoundedMasked(context.Background(), search, gated, start, end, 10, 1<<20, nil, failing); err == nil {
		t.Fatal("a document the filter refused was exported")
	}
	// Ungated: the filter is not applied.
	open := Spec{Signal: "syslog", Tenant: "acme"}
	data, err = FetchBoundedMasked(context.Background(), search, open, start, end, 10, 1<<20, nil, failing)
	if err != nil || !strings.Contains(string(data.Raw[0]), "fixture-person") {
		t.Fatalf("ungated export = %v %s", err, data.Raw)
	}
}
