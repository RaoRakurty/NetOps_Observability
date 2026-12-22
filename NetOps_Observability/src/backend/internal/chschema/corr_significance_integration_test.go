// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build integration

package chschema

// corr_significance_integration_test.go — significance PR 4a against a REAL
// ClickHouse (the pinned 24.8 image). The hermetic tests prove the SQL's shape;
// only a server proves:
//
//  1. the boot converge turns a pre-PR-4 corr_objects / corr_current (built
//     from init.sql minus the seven columns) into the PR 4 shape, with the
//     columns after attribution / seam_type and pre-PR-4 rows reading '' / NULL;
//  2. corr_objects_latest (a SELECT * view) carries the new columns after the
//     same converge;
//  3. the orphan-close janitor and the corr_current reconciler copy the columns
//     (and attribution) from history;
//  4. a pre-PR-4 cold archive restores by NAME (scripts/ch-cold-restore.sh),
//     and the positional `SELECT *` it used to run is refused.
//
// Same throwaway server and env as internal/flowquery's integration tests
// (CH_TEST_URL / CH_TEST_USER / CH_TEST_PASSWORD; backend-ci.yml job
// ch-integration). It drops and recreates every netops.corr_* table and the
// netops_restore.corr_objects side table, so never point it at a live stack.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

type sigCH struct{ base, user, pass string }

func sigCHFromEnv(t *testing.T) sigCH {
	t.Helper()
	u := os.Getenv("CH_TEST_URL")
	if u == "" {
		t.Skip("CH_TEST_URL not set: this test needs a throwaway ClickHouse (see internal/flowquery's integration test)")
	}
	return sigCH{base: strings.TrimRight(u, "/"), user: os.Getenv("CH_TEST_USER"), pass: os.Getenv("CH_TEST_PASSWORD")}
}

// try runs one statement at tenant_scope=__all__ (the converge's scope) and
// returns the body and whether the server accepted it.
func (c sigCH) try(t *testing.T, sql string) (string, bool) {
	t.Helper()
	q := url.Values{}
	q.Set("tenant_scope", "__all__")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/?"+q.Encode(), strings.NewReader(sql))
	if err != nil {
		t.Fatal(err)
	}
	if c.user != "" {
		req.Header.Set("X-ClickHouse-User", c.user)
		req.Header.Set("X-ClickHouse-Key", c.pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("clickhouse: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), resp.StatusCode == http.StatusOK
}

func (c sigCH) exec(t *testing.T, sql string) string {
	t.Helper()
	b, ok := c.try(t, sql)
	if !ok {
		t.Fatalf("clickhouse refused: %s\nSQL:\n%s", b, sql)
	}
	return b
}

// rows runs a SELECT (FORMAT JSON appended) and returns its data rows.
func (c sigCH) rows(t *testing.T, sql string) []map[string]any {
	t.Helper()
	var out struct {
		Data []map[string]any `json:"data"`
	}
	b := c.exec(t, sql+" FORMAT JSON")
	if err := json.Unmarshal([]byte(b), &out); err != nil {
		t.Fatalf("decode %q: %v", b, err)
	}
	return out.Data
}

// prePR4Create returns init.sql's CREATE for `table` as it was before PR 4:
// the seven significance columns removed.
func prePR4Create(t *testing.T, table string) string {
	t.Helper()
	raw, err := os.ReadFile(repoFile(t, "deployment/docker/clickhouse/init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	stmt := initSQLCreate(t, string(raw), table)
	var keep []string
	for _, line := range strings.Split(stmt, "\n") {
		drop := false
		// A pre-PR-4 install is also pre-C4: the claim columns came later.
		for _, c := range append(append([]struct{ name, typ string }{}, corrSignificanceColumns...), corrClaimColumns...) {
			if strings.HasPrefix(strings.TrimSpace(line), c.name+" ") {
				drop = true
			}
		}
		if !drop {
			keep = append(keep, line)
		}
	}
	out := regexp.MustCompile(`,\s*\n\)`).ReplaceAllString(strings.Join(keep, "\n"), "\n)")
	if strings.Contains(out, "significance_") || strings.Contains(out, "problem_since") || strings.Contains(out, "fault_claim") {
		t.Fatalf("pre-PR-4 %s still names a significance column:\n%s", table, out)
	}
	return out
}

func sigColumnNames(t *testing.T, c sigCH, db, table string) []string {
	t.Helper()
	var names []string
	for _, r := range c.rows(t, "SELECT name FROM system.columns WHERE database = '"+db+"' AND table = '"+table+"' ORDER BY position") {
		names = append(names, r["name"].(string))
	}
	return names
}

const (
	sigObjOld = "11111111-1111-1111-1111-111111111111" // persisted before PR 4
	sigObjNew = "22222222-2222-2222-2222-222222222222" // persisted by a PR 4 engine
)

func TestCorrSignificanceColumnsAgainstClickHouse(t *testing.T) {
	c := sigCHFromEnv(t)

	// ── a pre-PR-4 install ──────────────────────────────────────────────────
	tableRE := regexp.MustCompile(`CREATE TABLE IF NOT EXISTS netops\.([a-z_]+)`)
	c.exec(t, "CREATE DATABASE IF NOT EXISTS netops")
	c.exec(t, "DROP VIEW IF EXISTS netops.corr_objects_latest")
	c.exec(t, "DROP TABLE IF EXISTS netops_restore.corr_objects")
	for _, s := range CorrSchemaDDL() {
		if m := tableRE.FindStringSubmatch(s); m != nil {
			c.exec(t, "DROP TABLE IF EXISTS netops."+m[1])
		}
	}
	c.exec(t, prePR4Create(t, "corr_objects"))
	c.exec(t, prePR4Create(t, "corr_current"))
	c.exec(t, `INSERT INTO netops.corr_objects
	  (tenant_id, correlation_id, version, state, window_start, window_end, trigger_signal,
	   top_hypothesis, top_confidence, verdict_tier, hypotheses, affected, signal_count, node_count,
	   engine_version, topology_version, catalog_version, attribution, created_at)
	VALUES ('acme', '`+sigObjOld+`', 1, 'open', now64(3) - INTERVAL 49 HOUR, now64(3) - INTERVAL 48 HOUR,
	   '33333333-3333-3333-3333-333333333333', 'undetermined', 0, 'undetermined', '{}', '{}', 3, 2,
	   '3.12.0+d92aacb66561', 'topo', 'cat-27e5adfadf2b', '{"on_path":"r1"}', now64(3) - INTERVAL 48 HOUR)`)
	c.exec(t, `INSERT INTO netops.corr_current
	  (tenant_id, correlation_id, version, state, window_start, window_end, top_hypothesis,
	   top_confidence, verdict_tier, signal_count, node_count, created_at)
	VALUES ('acme', '`+sigObjOld+`', 1, 'open', now64(3) - INTERVAL 49 HOUR, now64(3) - INTERVAL 48 HOUR,
	   'undetermined', 0, 'undetermined', 3, 2, now64(3) - INTERVAL 48 HOUR)`)

	// ── 1. the boot converge ────────────────────────────────────────────────
	for _, s := range CorrSchemaDDL() {
		c.exec(t, s)
	}
	for table, anchor := range map[string]string{"corr_objects": "attribution", "corr_current": "seam_type"} {
		cols := sigColumnNames(t, c, "netops", table)
		at := -1
		for i, n := range cols {
			if n == anchor {
				at = i
			}
		}
		for i, want := range corrSignificanceColumns {
			if at == -1 || at+1+i >= len(cols) || cols[at+1+i] != want.name {
				t.Fatalf("converged %s: %s is not column %d after %s: %v", table, want.name, i+1, anchor, cols)
			}
		}
		types := c.rows(t, "SELECT name, type FROM system.columns WHERE database = 'netops' AND table = '"+table+"'")
		for _, r := range types {
			for _, want := range corrSignificanceColumns {
				if r["name"] == want.name && !strings.HasPrefix(want.typ, r["type"].(string)) {
					t.Errorf("converged %s.%s: type %v, want %s", table, want.name, r["type"], want.typ)
				}
			}
		}
	}
	// Idempotent: a second boot changes nothing.
	for _, s := range CorrSchemaDDL() {
		c.exec(t, s)
	}

	// ── 2. the SELECT * view, and pre-PR-4 rows read "not evaluated" ────────
	got := c.rows(t, `SELECT significance_current, significance_peak, problem_basis, reclass_reason,
	        problem_since, first_fault_at, first_impact_at
	   FROM netops.corr_objects_latest WHERE correlation_id = '`+sigObjOld+`'`)
	if len(got) != 1 {
		t.Fatalf("corr_objects_latest: %d rows for the pre-PR-4 object", len(got))
	}
	for k, v := range got[0] {
		if v != "" && v != nil {
			t.Errorf("pre-PR-4 row via corr_objects_latest: %s = %v, want '' / NULL (not evaluated)", k, v)
		}
	}

	// ── 3. a PR 4 row through the janitor and the reconciler ────────────────
	c.exec(t, `INSERT INTO netops.corr_objects
	  (tenant_id, correlation_id, version, state, window_start, window_end, trigger_signal,
	   top_hypothesis, top_confidence, verdict_tier, hypotheses, affected, signal_count, node_count,
	   engine_version, topology_version, catalog_version, attribution,
	   significance_current, significance_peak, problem_basis, reclass_reason,
	   problem_since, first_fault_at, first_impact_at, created_at)
	VALUES ('acme', '`+sigObjNew+`', 4, 'open', now64(3) - INTERVAL 31 HOUR, now64(3) - INTERVAL 30 HOUR,
	   '44444444-4444-4444-4444-444444444444', 'sig.ent.access.local-link-fault', 0.9, 'suspected', '{}', '{}', 5, 3,
	   '3.13.0+abc', 'topo', 'cat-x', '{"on_path":"r2"}',
	   'problem', 'problem', 'hard_fault', 'evidence_added',
	   '2026-12-05 10:00:01.500', '2026-12-05 10:00:01.500', NULL, now64(3) - INTERVAL 30 HOUR)`)
	c.exec(t, `INSERT INTO netops.corr_current
	  (tenant_id, correlation_id, version, state, window_start, window_end, top_hypothesis,
	   top_confidence, verdict_tier, signal_count, node_count, created_at)
	VALUES ('acme', '`+sigObjNew+`', 4, 'open', now64(3) - INTERVAL 31 HOUR, now64(3) - INTERVAL 30 HOUR,
	   'sig.ent.access.local-link-fault', 0.9, 'suspected', 5, 3, now64(3) - INTERVAL 30 HOUR)`)

	c.exec(t, CorrOrphanCloseSQL(24, 100))
	closing := c.rows(t, `SELECT toString(correlation_id) AS id, version, state, engine_version, attribution,
	        significance_current, significance_peak, problem_basis, reclass_reason,
	        toString(problem_since) AS problem_since, toString(first_fault_at) AS first_fault_at,
	        first_impact_at
	   FROM netops.corr_objects WHERE engine_version = '`+CorrOrphanCloseMarker+`' ORDER BY id`)
	if len(closing) != 2 {
		t.Fatalf("orphan close wrote %d closing versions, want 2: %v", len(closing), closing)
	}
	old, fresh := closing[0], closing[1]
	if old["attribution"] != `{"on_path":"r1"}` || fresh["attribution"] != `{"on_path":"r2"}` {
		t.Errorf("orphan close dropped attribution: %v / %v", old["attribution"], fresh["attribution"])
	}
	if old["significance_current"] != "" || old["problem_since"] != nil {
		t.Errorf("orphan close invented significance for a pre-PR-4 row: %v", old)
	}
	for k, want := range map[string]any{
		"state": "closed", "significance_current": "problem", "significance_peak": "problem",
		"problem_basis": "hard_fault", "reclass_reason": "evidence_added",
		"problem_since": "2026-12-05 10:00:01.500", "first_fault_at": "2026-12-05 10:00:01.500",
		"first_impact_at": nil,
	} {
		if fresh[k] != want {
			t.Errorf("orphan close: %s = %v, want %v", k, fresh[k], want)
		}
	}

	// The state-drift repair re-projects the closing versions into corr_current.
	c.exec(t, CorrStateDriftRepairSQL(100))
	cur := c.rows(t, `SELECT toString(correlation_id) AS id, state, significance_current, significance_peak,
	        problem_basis, reclass_reason, toString(problem_since) AS problem_since,
	        toString(first_fault_at) AS first_fault_at, first_impact_at
	   FROM netops.corr_current FINAL WHERE correlation_id = '`+sigObjNew+`'`)
	if len(cur) != 1 {
		t.Fatalf("corr_current: %d rows for the PR 4 object", len(cur))
	}
	for k, want := range map[string]any{
		"state": "closed", "significance_current": "problem", "significance_peak": "problem",
		"problem_basis": "hard_fault", "reclass_reason": "evidence_added",
		"problem_since": "2026-12-05 10:00:01.500", "first_fault_at": "2026-12-05 10:00:01.500",
		"first_impact_at": nil,
	} {
		if cur[0][k] != want {
			t.Errorf("reconciled corr_current: %s = %v, want %v", k, cur[0][k], want)
		}
	}

	// ── 4. a pre-PR-4 cold archive restores ─────────────────────────────────
	// scripts/ch-cold-restore.sh runs `INSERT INTO netops_restore.<t> SELECT *
	// FROM file(<parquet>, Parquet) WHERE <cond>`. That reads as positional, but
	// on 24.8 it is not: with use_structure_from_insertion_table_in_table_functions
	// (default 2) the file takes the side table's structure, Parquet columns are
	// matched BY NAME, and input_format_parquet_allow_missing_columns (default 1)
	// gives a column the archive lacks its DEFAULT. So an archive exported before
	// PR 4 (and one whose columns are in another order: older installs place
	// merged_into differently) restores unchanged, with the seven columns
	// '' / NULL. Pinned here because the script depends on those two defaults.
	var pre []string
	for _, n := range sigColumnNames(t, c, "netops", "corr_objects") {
		isSig := false
		for _, s := range corrSignificanceColumns {
			isSig = isSig || s.name == n
		}
		if !isSig {
			pre = append(pre, n)
		}
	}
	// The archives are written the way scripts/ch-cold-export.sh writes them
	// (UUIDs as strings); the second reverses the column order.
	exportSel := func(cols []string) string {
		sel := make([]string, 0, len(cols))
		for _, n := range cols {
			switch n {
			case "correlation_id", "trigger_signal", "merged_into":
				sel = append(sel, "toString(o."+n+") AS "+n)
			default:
				sel = append(sel, "o."+n+" AS "+n)
			}
		}
		return strings.Join(sel, ", ")
	}
	reversed := make([]string, len(pre))
	for i, n := range pre {
		reversed[len(pre)-1-i] = n
	}
	archives := map[string][]string{"sig_pr4a_pre.parquet": pre, "sig_pr4a_pre_reordered.parquet": reversed}
	for file, cols := range archives {
		c.exec(t, "INSERT INTO FUNCTION file('"+file+"', Parquet) SELECT "+exportSel(cols)+
			" FROM netops.corr_objects AS o WHERE o.correlation_id = '"+sigObjOld+"' AND o.engine_version != '"+CorrOrphanCloseMarker+"'"+
			" SETTINGS engine_file_truncate_on_insert = 1")
	}
	c.exec(t, "CREATE DATABASE IF NOT EXISTS netops_restore")
	for file := range archives {
		c.exec(t, "DROP TABLE IF EXISTS netops_restore.corr_objects")
		c.exec(t, "CREATE TABLE netops_restore.corr_objects AS netops.corr_objects")
		// The script's statement, in its exact shape.
		c.exec(t, "INSERT INTO netops_restore.corr_objects\n SELECT * FROM file('"+file+"', Parquet) WHERE 1 AND tenant_id = 'acme'\n SETTINGS tenant_scope='__all__'")
		restored := c.rows(t, `SELECT toString(correlation_id) AS id, version, state, attribution, engine_version,
		        catalog_version, merged_into, significance_current, significance_peak, problem_basis,
		        reclass_reason, problem_since, first_fault_at, first_impact_at
		   FROM netops_restore.corr_objects`)
		if len(restored) != 1 {
			t.Fatalf("%s: restored %d rows, want 1", file, len(restored))
		}
		for k, want := range map[string]any{
			"id": sigObjOld, "version": float64(1), "state": "open", "attribution": `{"on_path":"r1"}`,
			"engine_version": "3.12.0+d92aacb66561", "catalog_version": "cat-27e5adfadf2b", "merged_into": nil,
			"significance_current": "", "significance_peak": "", "problem_basis": "", "reclass_reason": "",
			"problem_since": nil, "first_fault_at": nil, "first_impact_at": nil,
		} {
			if restored[0][k] != want {
				t.Errorf("%s: restored %s = %v (%T), want %v", file, k, restored[0][k], restored[0][k], want)
			}
		}
	}
	c.exec(t, "DROP TABLE IF EXISTS netops_restore.corr_objects")
}
