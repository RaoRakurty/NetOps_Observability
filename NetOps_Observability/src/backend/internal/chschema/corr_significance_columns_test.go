// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package chschema

// corr_significance_columns_test.go — significance PR 4a (tracker 520): the
// seven Problem columns on corr_objects and corr_current, and the two
// statements that copy history rows column by column (the corr_current
// reconciler and the orphan-close janitor). Both copies are checked against
// the table definition itself, so the NEXT added column cannot be forgotten
// the way `attribution` was forgotten by the orphan close.

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// corrSignificanceColumns is the PR 4 contract: name and exact ClickHouse type,
// in table order. An empty string or NULL means "not evaluated" (flag off, or a row older
// than PR 4).
var corrSignificanceColumns = []struct{ name, typ string }{
	{"significance_current", "LowCardinality(String) DEFAULT ''"},
	{"significance_peak", "LowCardinality(String) DEFAULT ''"},
	{"problem_basis", "LowCardinality(String) DEFAULT ''"},
	{"reclass_reason", "LowCardinality(String) DEFAULT ''"},
	{"problem_since", "Nullable(DateTime64(3))"},
	{"first_fault_at", "Nullable(DateTime64(3))"},
	{"first_impact_at", "Nullable(DateTime64(3))"},
}

// createColumns returns the column names of a CREATE TABLE statement, in
// order, skipping `--` comment lines and trailing comments.
func createColumns(t *testing.T, stmt string) []string {
	t.Helper()
	open := strings.Index(stmt, "(\n")
	end := strings.Index(stmt, "\n)\n")
	if open == -1 || end == -1 || end < open {
		t.Fatalf("cannot find the column block of:\n%.120s", stmt)
	}
	var cols []string
	for _, line := range strings.Split(stmt[open+2:end], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "--") {
			continue
		}
		fields := strings.Fields(line)
		if strings.HasPrefix(fields[0], "INDEX") || strings.HasPrefix(fields[0], "CONSTRAINT") {
			continue
		}
		cols = append(cols, fields[0])
	}
	return cols
}

// columnDefs maps column name -> the whitespace-normalised definition after
// the name, with any trailing comma and `--` comment removed.
func columnDefs(t *testing.T, stmt string) map[string]string {
	t.Helper()
	open := strings.Index(stmt, "(\n")
	end := strings.Index(stmt, "\n)\n")
	out := map[string]string{}
	for _, line := range strings.Split(stmt[open+2:end], "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), ","))
		if len(f) < 2 {
			continue
		}
		out[f[0]] = strings.TrimSuffix(strings.Join(f[1:], " "), ",")
	}
	return out
}

// initSQLCreate returns init.sql's CREATE TABLE statement for `table`, with
// `--` comments removed first (a comment may carry a ';').
func initSQLCreate(t *testing.T, raw, table string) string {
	t.Helper()
	var b strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	raw = b.String()
	at := strings.Index(raw, "CREATE TABLE IF NOT EXISTS netops."+table+"\n")
	if at == -1 {
		t.Fatalf("init.sql has no CREATE for netops.%s", table)
	}
	end := strings.Index(raw[at:], ";")
	if end == -1 {
		t.Fatalf("init.sql: unterminated CREATE for netops.%s", table)
	}
	return raw[at : at+end]
}

// splitTopLevel splits a SQL list on commas outside parentheses and quotes,
// dropping `--` comment lines first.
func splitTopLevel(s string) []string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	var out []string
	depth, quoted, start := 0, false, 0
	src := b.String()
	for i := 0; i < len(src); i++ {
		switch c := src[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			out = append(out, strings.TrimSpace(src[start:i]))
			start = i + 1
		}
	}
	if rest := strings.TrimSpace(src[start:]); rest != "" {
		out = append(out, rest)
	}
	return out
}

// insertShape splits `INSERT INTO t (cols) SELECT exprs FROM ...` into the
// column list and the SELECT expression list.
func insertShape(t *testing.T, sql string) (cols, exprs []string) {
	t.Helper()
	open := strings.Index(sql, "(")
	sel := strings.Index(sql, "\nSELECT ")
	from := strings.Index(sql, "\n  FROM netops.corr_objects")
	if open == -1 || sel == -1 || from == -1 || !(open < sel && sel < from) {
		t.Fatalf("unexpected INSERT shape:\n%s", sql)
	}
	closeAt := strings.LastIndex(sql[:sel], ")")
	cols = splitTopLevel(sql[open+1 : closeAt])
	exprs = splitTopLevel(sql[sel+len("\nSELECT ") : from])
	return cols, exprs
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestCorrSignificanceColumnsInEveryCreate: both CREATE bodies in the converge
// and both copies of init.sql carry the seven columns, with the exact types,
// right after the anchor column (attribution / seam_type).
func TestCorrSignificanceColumnsInEveryCreate(t *testing.T) {
	docker, err := os.ReadFile(repoFile(t, "deployment/docker/clickhouse/init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	helm, err := os.ReadFile(repoFile(t, "deployment/helm/correlix/files/clickhouse/init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(docker, helm) {
		t.Fatal("deployment/docker and deployment/helm init.sql differ: the helm chart ships a byte-identical copy")
	}
	for table, anchor := range map[string]string{"corr_objects": "attribution", "corr_current": "seam_type"} {
		for src, stmt := range map[string]string{
			"converge": corrStmt(t, table),
			"init.sql": initSQLCreate(t, string(docker), table),
		} {
			cols := createColumns(t, stmt)
			defs := columnDefs(t, stmt)
			at := -1
			for i, c := range cols {
				if c == anchor {
					at = i
				}
			}
			if at == -1 {
				t.Fatalf("%s %s: no %s column", src, table, anchor)
			}
			for i, want := range corrSignificanceColumns {
				if at+1+i >= len(cols) || cols[at+1+i] != want.name {
					t.Errorf("%s %s: column %d after %s is not %s (columns %v)", src, table, i+1, anchor, want.name, cols)
					continue
				}
				if got := defs[want.name]; got != want.typ {
					t.Errorf("%s %s.%s: type %q, want %q", src, table, want.name, got, want.typ)
				}
			}
		}
	}
}

// TestCorrSignificanceColumnsConverge: an install older than PR 4 gets every
// column through an idempotent ADD COLUMN, chained AFTER the previous one so a
// converged table has the same order as a fresh one; and the corr_objects ADDs
// run before the SELECT * view is replaced, so the view carries them on the
// same boot.
func TestCorrSignificanceColumnsConverge(t *testing.T) {
	ddl := CorrSchemaDDL()
	index := func(sub string) int {
		for i, s := range ddl {
			if strings.Contains(s, sub) {
				return i
			}
		}
		return -1
	}
	view := index("CREATE OR REPLACE VIEW netops.corr_objects_latest")
	if view == -1 {
		t.Fatal("converge lost the corr_objects_latest replace")
	}
	for table, anchor := range map[string]string{"corr_objects": "attribution", "corr_current": "seam_type"} {
		prev := anchor
		for _, c := range corrSignificanceColumns {
			want := "ALTER TABLE netops." + table + " ADD COLUMN IF NOT EXISTS " + c.name + " " + c.typ + " AFTER " + prev
			at := index(want)
			if at == -1 {
				t.Errorf("converge has no %q", want)
			} else if table == "corr_objects" && at > view {
				t.Errorf("%s.%s is added after the corr_objects_latest replace: the view would miss it until the next boot", table, c.name)
			}
			prev = c.name
		}
	}
	// The anchor ADD itself must precede the chain (a pre-197 corr_current has
	// no seam_type to come AFTER).
	if index("ADD COLUMN IF NOT EXISTS seam_type") > index("ADD COLUMN IF NOT EXISTS significance_current LowCardinality(String) DEFAULT '' AFTER seam_type") {
		t.Error("corr_current significance columns are added before seam_type exists")
	}
}

// TestCorrCurrentReconcilerCopiesEveryProjectedColumn: the reconciler
// re-projects history into corr_current, which is latest-row-wins — a column
// it leaves out is BLANKED on every repaired row. Every corr_current column
// must therefore be in the INSERT list, except chaos_fixture (an engine-side
// tag from CORR_CHAOS_FIXTURES that history does not carry), and the SELECT
// must supply exactly one expression per listed column.
func TestCorrCurrentReconcilerCopiesEveryProjectedColumn(t *testing.T) {
	notInHistory := map[string]bool{"chaos_fixture": true}
	want := createColumns(t, corrStmt(t, "corr_current"))
	for name, sql := range map[string]string{
		"narrow":    CorrCurrentNarrowInsertPrefix + "SELECT 1)",
		"restamped": CorrCurrentRestampedInsertPrefix + "SELECT 1)",
	} {
		cols, exprs := insertShape(t, sql)
		if len(cols) != len(exprs) {
			t.Fatalf("%s: %d columns but %d SELECT expressions:\ncols %v\nexprs %v", name, len(cols), len(exprs), cols, exprs)
		}
		for _, c := range want {
			if notInHistory[c] {
				if contains(cols, c) {
					t.Errorf("%s: %s is not a history column and must not be re-projected", name, c)
				}
				continue
			}
			if !contains(cols, c) {
				t.Errorf("%s: reconciler drops corr_current column %q — a repair would blank it", name, c)
			}
		}
		// The significance block, then the claim columns, close the list: each
		// copied verbatim from history.
		tail := append(append([]struct{ name, typ string }{}, corrSignificanceColumns...), corrClaimColumns...)
		for i, c := range tail {
			at := len(cols) - len(tail) + i
			if cols[at] != c.name || exprs[at] != "o."+c.name {
				t.Errorf("%s: position %d is %s <- %s, want %s <- o.%s", name, at, cols[at], exprs[at], c.name, c.name)
			}
		}
	}
}

// TestOrphanCloseCarriesEveryHistoryColumn: the janitor's closing version is
// the object's terminal row in history. Every corr_objects column must be
// copied, one expression per column, and only the four columns the janitor
// owns may differ from a verbatim copy.
func TestOrphanCloseCarriesEveryHistoryColumn(t *testing.T) {
	cols, exprs := insertShape(t, CorrOrphanCloseSQL(24, 5000))
	if len(cols) != len(exprs) {
		t.Fatalf("%d columns but %d SELECT expressions:\ncols %v\nexprs %v", len(cols), len(exprs), cols, exprs)
	}
	for _, c := range createColumns(t, corrStmt(t, "corr_objects")) {
		if !contains(cols, c) {
			t.Errorf("orphan close drops history column %q — the closing version would reset it to its default", c)
		}
	}
	owned := map[string]string{
		"version":        "version + 1",
		"state":          "'closed'",
		"engine_version": "'" + CorrOrphanCloseMarker + "'",
		"created_at":     "now64(3)",
	}
	for i, c := range cols {
		want, ok := owned[c]
		if !ok {
			want = c
		}
		if exprs[i] != want {
			t.Errorf("orphan close column %s <- %q, want %q", c, exprs[i], want)
		}
	}
}

// corrClaimColumns is the RCA claims C4 contract (owner governance policies 2
// and 4): the case's Fault claim, right after the significance block. ”
// means "not recorded" and reads fail-closed (rca.FaultFromProjection).
var corrClaimColumns = []struct{ name, typ string }{
	{"fault_claim", "LowCardinality(String) DEFAULT ''"},
}

// TestCorrClaimColumnsInEveryCreateAndConverge: both CREATE bodies in the
// converge and in init.sql carry fault_claim right after first_impact_at, with
// the exact type; an older install gets it through an idempotent ADD chained
// AFTER first_impact_at; and the corr_objects ADD runs before the SELECT *
// view is replaced, so the view carries it on the same boot.
func TestCorrClaimColumnsInEveryCreateAndConverge(t *testing.T) {
	docker, err := os.ReadFile(repoFile(t, "deployment/docker/clickhouse/init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	ddl := CorrSchemaDDL()
	index := func(sub string) int {
		for i, s := range ddl {
			if strings.Contains(s, sub) {
				return i
			}
		}
		return -1
	}
	view := index("CREATE OR REPLACE VIEW netops.corr_objects_latest")
	for _, table := range []string{"corr_objects", "corr_current"} {
		for src, stmt := range map[string]string{
			"converge": corrStmt(t, table),
			"init.sql": initSQLCreate(t, string(docker), table),
		} {
			cols := createColumns(t, stmt)
			defs := columnDefs(t, stmt)
			prev := "first_impact_at"
			for _, c := range corrClaimColumns {
				at := -1
				for i, name := range cols {
					if name == prev {
						at = i
					}
				}
				if at == -1 || at+1 >= len(cols) || cols[at+1] != c.name {
					t.Errorf("%s %s: %s does not follow %s (columns %v)", src, table, c.name, prev, cols)
				}
				if got := defs[c.name]; got != c.typ {
					t.Errorf("%s %s.%s: type %q, want %q", src, table, c.name, got, c.typ)
				}
				prev = c.name
			}
		}
		prev := "first_impact_at"
		for _, c := range corrClaimColumns {
			want := "ALTER TABLE netops." + table + " ADD COLUMN IF NOT EXISTS " + c.name + " " + c.typ + " AFTER " + prev
			at := index(want)
			switch {
			case at == -1:
				t.Errorf("converge has no %q", want)
			case at < index("ALTER TABLE netops."+table+" ADD COLUMN IF NOT EXISTS "+prev+" "):
				t.Errorf("%s.%s is added before %s exists", table, c.name, prev)
			case table == "corr_objects" && at > view:
				t.Errorf("%s.%s is added after the corr_objects_latest replace", table, c.name)
			}
			prev = c.name
		}
	}
}
