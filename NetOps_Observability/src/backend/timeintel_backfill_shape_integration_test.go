// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build integration

package backend

// Every query the time-intel backfill can build, executed by a real ClickHouse
// on the real corr schema. CI runs this; timeintel_backfill_live_shape_test.go
// checks the same builders against real rows and is opt-in (owner decision
// 2026-12-23). The schema lives in a private database. Run with CH_TEST_URL /
// CH_TEST_USER / CH_TEST_PASSWORD.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/chschema"
	"netops/backend/timeintel"
)

const backfillShapeDB = "ti_backfill_shape_it"

func backfillShapeCH(t *testing.T, sql string) string {
	t.Helper()
	q := url.Values{"tenant_scope": {"__all__"}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(os.Getenv("CH_TEST_URL"), "/")+"/?"+q.Encode(),
		strings.NewReader(strings.ReplaceAll(sql, "netops.", backfillShapeDB+".")))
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
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("clickhouse %d %v: %s\n%s", resp.StatusCode, err, b, sql)
	}
	return string(b)
}

func backfillShapeRows(t *testing.T, sql string) []map[string]any {
	t.Helper()
	var out struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(backfillShapeCH(t, sql)), &out); err != nil {
		t.Fatal(err)
	}
	return out.Data
}

func TestTimeIntelBackfillQueriesInClickHouse(t *testing.T) {
	if os.Getenv("CH_TEST_URL") == "" {
		t.Skip("CH_TEST_URL not set")
	}
	backfillShapeCH(t, "DROP DATABASE IF EXISTS "+backfillShapeDB)
	backfillShapeCH(t, "CREATE DATABASE "+backfillShapeDB)
	t.Cleanup(func() { backfillShapeCH(t, "DROP DATABASE IF EXISTS "+backfillShapeDB) })
	for _, s := range chschema.CorrSchemaDDL() {
		backfillShapeCH(t, s)
	}

	// One shared created_at, and ids whose text order is not ClickHouse's UUID
	// order: only the tie-break can page them correctly.
	ids := []string{
		"a0000000-0000-4000-8000-000000000001",
		"00000000-0000-4000-8000-00000000000a",
		"ffffffff-ffff-4fff-8000-000000000002",
		"0000000a-0000-4000-9000-000000000000",
		"10000000-0000-4000-a000-000000000000",
	}
	at := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Millisecond)
	for _, id := range ids {
		backfillShapeCH(t, `INSERT INTO netops.corr_current
		  (tenant_id, correlation_id, version, state, window_start, window_end, top_hypothesis,
		   top_confidence, verdict_tier, signal_count, node_count, created_at)
		VALUES ('acme', '`+id+`', 1, 'open', now64(3) - INTERVAL 20 MINUTE, now64(3) - INTERVAL 5 MINUTE,
		   'sig.ent.access.local-link-fault', 0.9, 'suspected', 4, 2, `+timeIntelCHDateTime64(at)+`)`)
	}
	slices.SortFunc(ids, timeintel.CompareCorrelationUUID)

	pick := func(limit int, from, until timeintel.BackfillCursor) []string {
		t.Helper()
		var got []string
		for _, r := range backfillShapeRows(t, timeIntelBackfillPickSQL(3600, limit, from, until)) {
			if c := parseCHTime(r["created_at_iso"]); !c.Equal(at) {
				t.Fatalf("created_at_iso = %v, want %v", r["created_at_iso"], at)
			}
			if asString(r["tenant_id_s"]) != "acme" || asFloat(r["version"]) != 1 {
				t.Fatalf("row does not decode: %v", r)
			}
			got = append(got, asString(r["correlation_id_s"]))
		}
		return got
	}
	cur := func(id string) timeintel.BackfillCursor {
		return timeintel.BackfillCursor{CreatedAt: at, CorrelationID: id}
	}
	none := timeintel.BackfillCursor{}
	for name, c := range map[string]struct {
		limit       int
		from, until timeintel.BackfillCursor
		want        []string
	}{
		"no cursor":                      {100, none, none, ids},
		"page limit":                     {2, none, none, ids[:2]},
		"past a cursor":                  {100, cur(ids[1]), none, ids[2:]},
		"cursor without a tie-break":     {100, cur(""), none, ids},
		"ceiling with a tie-break":       {100, cur(ids[0]), cur(ids[3]), ids[1:4]},
		"ceiling without a tie-break":    {100, cur(""), cur(""), ids},
		"past the newest row, caught up": {100, cur(ids[4]), none, nil},
	} {
		if got := pick(c.limit, c.from, c.until); !slices.Equal(got, c.want) {
			t.Errorf("%s: picked %v, want %v", name, got, c.want)
		}
	}

	keys := make([]timeIntelBackfillKey, 0, len(ids))
	for _, id := range ids[1:] {
		keys = append(keys, timeIntelBackfillKey{TenantID: "acme", CorrelationID: id, Version: 1, CreatedAt: at})
	}
	rows := backfillShapeRows(t, timeIntelBackfillFetchSQL(keys))
	if len(rows) != len(keys) {
		t.Fatalf("fetch returned %d rows for %d keys", len(rows), len(keys))
	}
	for _, col := range []string{
		"tenant_id", "correlation_id", "window_start", "window_end", "created_at", "verdict_tier",
		"top_confidence", "top_hypothesis", "evidence_missing", "affected", "state", "owner", "seam_type",
	} {
		if _, ok := rows[0][col]; !ok {
			t.Errorf("fetch has no column %q", col)
		}
	}
}
