// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build integration

package chschema

// corr_claim_integration_test.go — RCA claims C4 against a real ClickHouse:
// an install older than C4 converges to the `fault_claim` column in the fresh
// order, its old rows read '' (not recorded: the list reads them fail-closed),
// and every statement that copies history (the orphan-close janitor, the
// state-drift repair, the boot backfill) carries the engine's recorded claim.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// preC4Create returns init.sql's CREATE for `table` without the claim columns.
func preC4Create(t *testing.T, table string) string {
	t.Helper()
	raw, err := os.ReadFile(repoFile(t, "deployment/docker/clickhouse/init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	stmt := initSQLCreate(t, string(raw), table)
	var keep []string
	for _, line := range strings.Split(stmt, "\n") {
		drop := false
		for _, c := range corrClaimColumns {
			if strings.HasPrefix(strings.TrimSpace(line), c.name+" ") {
				drop = true
			}
		}
		if !drop {
			keep = append(keep, line)
		}
	}
	out := regexp.MustCompile(`,\s*\n\)`).ReplaceAllString(strings.Join(keep, "\n"), "\n)")
	if strings.Contains(out, "fault_claim") {
		t.Fatalf("pre-C4 %s still names fault_claim:\n%s", table, out)
	}
	return out
}

const (
	claimObjOld = "55555555-5555-5555-5555-555555555555" // persisted before C4
	claimObjNew = "66666666-6666-6666-6666-666666666666" // persisted by a C4 engine
)

func TestCorrClaimColumnsAgainstClickHouse(t *testing.T) {
	c := sigCHFromEnv(t)

	// ── a pre-C4 install, with a confirmed-tier row ─────────────────────────
	tableRE := regexp.MustCompile(`CREATE TABLE IF NOT EXISTS netops\.([a-z_]+)`)
	c.exec(t, "CREATE DATABASE IF NOT EXISTS netops")
	c.exec(t, "DROP VIEW IF EXISTS netops.corr_objects_latest")
	for _, s := range CorrSchemaDDL() {
		if m := tableRE.FindStringSubmatch(s); m != nil {
			c.exec(t, "DROP TABLE IF EXISTS netops."+m[1])
		}
	}
	c.exec(t, preC4Create(t, "corr_objects"))
	c.exec(t, preC4Create(t, "corr_current"))
	insertObj := func(id, faultCol, faultVal string) {
		c.exec(t, `INSERT INTO netops.corr_objects
		  (tenant_id, correlation_id, version, state, window_start, window_end, trigger_signal,
		   top_hypothesis, top_confidence, verdict_tier, hypotheses, affected, signal_count, node_count,
		   engine_version, topology_version, catalog_version`+faultCol+`, created_at)
		VALUES ('acme', '`+id+`', 2, 'open', now64(3) - INTERVAL 31 HOUR, now64(3) - INTERVAL 30 HOUR,
		   '77777777-7777-7777-7777-777777777777', 'sig.ent.access.local-link-fault', 0.9, 'confirmed', '{}', '{}', 4, 2,
		   '3.13.0+abc', 'topo', 'cat-x'`+faultVal+`, now64(3) - INTERVAL 30 HOUR)`)
		c.exec(t, `INSERT INTO netops.corr_current
		  (tenant_id, correlation_id, version, state, window_start, window_end, top_hypothesis,
		   top_confidence, verdict_tier, signal_count, node_count`+faultCol+`, created_at)
		VALUES ('acme', '`+id+`', 2, 'open', now64(3) - INTERVAL 31 HOUR, now64(3) - INTERVAL 30 HOUR,
		   'sig.ent.access.local-link-fault', 0.9, 'confirmed', 4, 2`+faultVal+`, now64(3) - INTERVAL 30 HOUR)`)
	}
	insertObj(claimObjOld, "", "")

	// ── 1. the boot converge, twice (idempotent) ────────────────────────────
	for round := 0; round < 2; round++ {
		for _, s := range CorrSchemaDDL() {
			c.exec(t, s)
		}
	}
	for _, table := range []string{"corr_objects", "corr_current"} {
		cols := sigColumnNames(t, c, "netops", table)
		at := -1
		for i, n := range cols {
			if n == "first_impact_at" {
				at = i
			}
		}
		if at == -1 || at+1 >= len(cols) || cols[at+1] != "fault_claim" {
			t.Fatalf("converged %s: fault_claim does not follow first_impact_at: %v", table, cols)
		}
		typ := c.rows(t, "SELECT type, default_expression FROM system.columns WHERE database = 'netops' AND table = '"+table+"' AND name = 'fault_claim'")
		if len(typ) != 1 || typ[0]["type"] != "LowCardinality(String)" || typ[0]["default_expression"] != "''" {
			t.Errorf("converged %s.fault_claim: %v", table, typ)
		}
	}

	// ── 2. a pre-C4 row reads '' (not recorded) everywhere ──────────────────
	for _, q := range []string{
		"SELECT fault_claim FROM netops.corr_objects_latest WHERE correlation_id = '" + claimObjOld + "'",
		"SELECT fault_claim FROM netops.corr_current FINAL WHERE correlation_id = '" + claimObjOld + "'",
	} {
		got := c.rows(t, q)
		if len(got) != 1 || got[0]["fault_claim"] != "" {
			t.Errorf("pre-C4 row: %s -> %v, want one row with ''", q, got)
		}
	}

	// ── 3. a C4 row through the janitor, the drift repair and the backfill ──
	insertObj(claimObjNew, ", fault_claim", ", 'confirmed'")
	c.exec(t, CorrOrphanCloseSQL(24, 100))
	closing := c.rows(t, `SELECT toString(correlation_id) AS id, state, fault_claim
	   FROM netops.corr_objects WHERE engine_version = '`+CorrOrphanCloseMarker+`' ORDER BY id`)
	if len(closing) != 2 {
		t.Fatalf("orphan close wrote %d closing versions, want 2: %v", len(closing), closing)
	}
	if closing[0]["fault_claim"] != "" {
		t.Errorf("orphan close invented a claim for a pre-C4 row: %v", closing[0])
	}
	if closing[1]["fault_claim"] != "confirmed" || closing[1]["state"] != "closed" {
		t.Errorf("orphan close dropped the recorded claim: %v", closing[1])
	}

	c.exec(t, CorrStateDriftRepairSQL(100))
	cur := c.rows(t, "SELECT state, fault_claim FROM netops.corr_current FINAL WHERE correlation_id = '"+claimObjNew+"'")
	if len(cur) != 1 || cur[0]["state"] != "closed" || cur[0]["fault_claim"] != "confirmed" {
		t.Errorf("drift repair: corr_current %v, want closed + confirmed", cur)
	}

	// A projection row lost entirely is re-created by the boot backfill, claim
	// included.
	c.exec(t, "ALTER TABLE netops.corr_current DELETE WHERE correlation_id = '"+claimObjNew+"' SETTINGS mutations_sync = 1")
	c.exec(t, CorrCurrentBackfillSQL())
	back := c.rows(t, "SELECT fault_claim FROM netops.corr_current FINAL WHERE correlation_id = '"+claimObjNew+"'")
	if len(back) != 1 || back[0]["fault_claim"] != "confirmed" {
		t.Errorf("backfill: corr_current %v, want the recorded claim", back)
	}
}
