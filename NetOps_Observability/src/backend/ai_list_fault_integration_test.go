// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build integration

package backend

// RCA claims C4-4c: both Iris list reads (aiActiveProblemsSQL,
// aiProblemsInWindowSQL) run against the REAL corr schema and return the
// recorded fault_claim, which the reader turns into the same Fault claim as
// rca.FaultFromProjection. The schema and the queries are moved into a private
// database so this never touches the netops tables another package's
// integration test drops and rebuilds. Run with CH_TEST_URL / CH_TEST_USER /
// CH_TEST_PASSWORD.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/chschema"
	"netops/backend/internal/rca"
)

const listFaultDB = "c4c_list_fault_it"

func listFaultCH(t *testing.T, sql string) string {
	t.Helper()
	q := url.Values{}
	q.Set("tenant_scope", "__all__")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(os.Getenv("CH_TEST_URL"), "/")+"/?"+q.Encode(),
		strings.NewReader(strings.ReplaceAll(sql, "netops.", listFaultDB+".")))
	if err != nil {
		t.Fatal(err)
	}
	if u := os.Getenv("CH_TEST_USER"); u != "" {
		req.Header.Set("X-ClickHouse-User", u)
		req.Header.Set("X-ClickHouse-Key", os.Getenv("CH_TEST_PASSWORD"))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("clickhouse: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("clickhouse %d %v: %s\n%s", resp.StatusCode, err, b, sql)
	}
	return string(b)
}

func TestAIListReadsReturnTheFaultClaimInClickHouse(t *testing.T) {
	if os.Getenv("CH_TEST_URL") == "" {
		t.Skip("CH_TEST_URL not set")
	}
	listFaultCH(t, "DROP DATABASE IF EXISTS "+listFaultDB)
	listFaultCH(t, "CREATE DATABASE "+listFaultDB)
	t.Cleanup(func() { listFaultCH(t, "DROP DATABASE IF EXISTS "+listFaultDB) })
	for _, s := range chschema.CorrSchemaDDL() {
		listFaultCH(t, s)
	}
	rows := []struct{ id, tier, fault string }{
		{"c4c00001-0000-4000-8000-000000000001", "confirmed", "confirmed"},
		{"c4c00002-0000-4000-8000-000000000002", "confirmed", ""},
		{"c4c00003-0000-4000-8000-000000000003", "suspected", "confirmed"},
		{"c4c00004-0000-4000-8000-000000000004", "undetermined", "observed"},
	}
	for _, r := range rows {
		listFaultCH(t, `INSERT INTO netops.corr_objects
		  (tenant_id, correlation_id, version, state, window_start, window_end, trigger_signal,
		   top_hypothesis, top_confidence, verdict_tier, hypotheses, affected, signal_count, node_count,
		   engine_version, topology_version, catalog_version, fault_claim, created_at)
		VALUES ('acme', '`+r.id+`', 1, 'open', now64(3) - INTERVAL 10 MINUTE, now64(3) - INTERVAL 5 MINUTE,
		   '77777777-7777-7777-7777-777777777777', 'sig.ent.access.local-link-fault', 0.9, '`+r.tier+`', '{}', '{}', 4, 2,
		   '3.13.0+it', 'topo', 'cat-x', '`+r.fault+`', now64(3) - INTERVAL 5 MINUTE)`)
		listFaultCH(t, `INSERT INTO netops.corr_current
		  (tenant_id, correlation_id, version, state, window_start, window_end, top_hypothesis,
		   top_confidence, verdict_tier, signal_count, node_count, fault_claim, created_at)
		VALUES ('acme', '`+r.id+`', 1, 'open', now64(3) - INTERVAL 10 MINUTE, now64(3) - INTERVAL 5 MINUTE,
		   'sig.ent.access.local-link-fault', 0.9, '`+r.tier+`', 4, 2, '`+r.fault+`', now64(3) - INTERVAL 5 MINUTE)`)
	}
	for name, sql := range map[string]string{
		"active": aiActiveProblemsSQL(25, 24),
		"window": aiProblemsInWindowSQL(3600, 1000),
	} {
		var out struct {
			Data []map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(listFaultCH(t, sql)), &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(out.Data) != len(rows) {
			t.Fatalf("%s: %d rows, want %d: %+v", name, len(out.Data), len(rows), out.Data)
		}
		for _, r := range rows {
			found := false
			for _, d := range out.Data {
				if d["correlation_id"] != r.id {
					continue
				}
				found = true
				if got, _ := d["fault_claim"].(string); got != r.fault {
					t.Errorf("%s %s: fault_claim %q, want %q", name, r.id, got, r.fault)
				}
				if got, want := rca.FaultFromProjection(asStr(d["verdict_tier"]), asStr(d["fault_claim"])),
					rca.FaultFromProjection(r.tier, r.fault); got != want {
					t.Errorf("%s %s: reader %q, want %q", name, r.id, got, want)
				}
			}
			if !found {
				t.Errorf("%s: row %s missing", name, r.id)
			}
		}
	}
}
