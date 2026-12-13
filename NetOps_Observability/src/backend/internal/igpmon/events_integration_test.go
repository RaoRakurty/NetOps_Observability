// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build integration

package igpmon

// events_integration_test.go — the two reads of the change signals against a
// REAL ClickHouse. The hermetic tests pin the SQL's text; they passed while the
// server refused the BGP statement every time (code 174, cyclic aliases), so the
// BGP page never had a session's history. Same throwaway server and environment
// as internal/flowquery's integration tests; it drops and recreates
// netops.corr_signals and netops.corr_signals_archive.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func chExec(t *testing.T, scope, sql string) []byte {
	t.Helper()
	base := os.Getenv("CH_TEST_URL")
	if base == "" {
		t.Skip("CH_TEST_URL not set: this test needs a throwaway ClickHouse (see internal/flowquery's integration test)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	u := strings.TrimRight(base, "/") + "/?" + url.Values{"tenant_scope": {scope}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(sql))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-ClickHouse-User", os.Getenv("CH_TEST_USER"))
	req.Header.Set("X-ClickHouse-Key", os.Getenv("CH_TEST_PASSWORD"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("clickhouse: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clickhouse %d: %s\nSQL:\n%s", resp.StatusCode, b, sql)
	}
	return b
}

// freshSignalTables builds both tables and their row policies from init.sql, so
// the test cannot drift from what ships.
func freshSignalTables(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deployment", "docker", "clickhouse", "init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(raw), "\n") {
		if i := strings.Index(l, "--"); i >= 0 {
			l = l[:i]
		}
		lines = append(lines, l)
	}
	chExec(t, "__all__", "CREATE DATABASE IF NOT EXISTS netops")
	for _, tb := range []string{tableSignals, tableArchive} {
		name := strings.TrimPrefix(tb, "netops.")
		chExec(t, "__all__", "DROP ROW POLICY IF EXISTS tenant_iso_"+name+" ON "+tb)
		chExec(t, "__all__", "DROP TABLE IF EXISTS "+tb)
		made := 0
		for _, st := range strings.Split(strings.Join(lines, "\n"), ";") {
			f := strings.Fields(st)
			table := len(f) > 5 && f[0] == "CREATE" && f[1] == "TABLE" && f[5] == tb
			policy := len(f) > 8 && f[0] == "CREATE" && f[1] == "ROW" && f[8] == tb
			if table || policy {
				chExec(t, "__all__", st)
				made++
			}
		}
		if made != 2 {
			t.Fatalf("%s: want its table and its row policy from init.sql, ran %d statements", tb, made)
		}
	}
}

func TestIntegrationChangeSignalReadsAreAcceptedAndScoped(t *testing.T) {
	if os.Getenv("CH_TEST_URL") == "" {
		t.Skip("CH_TEST_URL not set")
	}
	freshSignalTables(t)
	now := time.Now().UTC().Truncate(time.Second)
	id := func(n int) string { return "00000000-0000-0000-0000-00000000000" + strconv.Itoa(n) }
	row := func(n int, tenant, entity string, ago time.Duration, attrs map[string]string) string {
		a, err := json.Marshal(attrs)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(map[string]any{
			"tenant_id": tenant, "signal_id": id(n), "ts": now.Add(-ago).Format("2006-01-02 15:04:05.000"),
			"source": "syslog", "kind": bgpEventKind, "observer_id": "o", "observer_type": "device",
			"modality_class": "control_plane", "entity_type": "device", "entity_id": entity, "severity": "high",
			"attrs": string(a),
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	head := " (tenant_id, signal_id, ts, source, kind, observer_id, observer_type, modality_class, entity_type, entity_id, severity, attrs) FORMAT JSONEachRow\n"
	chExec(t, "__all__", "INSERT INTO "+tableSignals+head+strings.Join([]string{
		row(1, "acme", "r1:10.0.0.2", 30*time.Minute, map[string]string{"peer": "10.0.0.2", "state": "down"}),
		row(2, "acme", "r1", 29*time.Minute, map[string]string{"peer": "10.0.0.2", "state": "down", "reason": "hold time expired", "code": "4/0"}),
		row(3, "acme", "r1", 5*time.Minute, map[string]string{"peer": "10.0.0.2", "state": "up"}),
		row(4, "globex", "r1", 4*time.Minute, map[string]string{"peer": "10.0.0.2", "state": "down", "reason": "GLOBEX-SECRET"}),
	}, "\n"))
	// The archive repeats a signal the spine still holds.
	chExec(t, "__all__", "INSERT INTO "+tableArchive+head+
		row(2, "acme", "r1", 29*time.Minute, map[string]string{"peer": "10.0.0.2", "state": "down", "reason": "hold time expired", "code": "4/0"}))

	api := &API{}
	api.deps.CHQuery = func(_ context.Context, scope, sql string) ([]map[string]any, error) {
		var out struct {
			Data []map[string]any `json:"data"`
		}
		err := json.Unmarshal(chExec(t, scope, sql), &out)
		return out.Data, err
	}
	groups, err := api.fetchBGPEvents(context.Background(), "acme", []string{"r1"}, now.Add(-24*time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %+v, want the one session both entity shapes name", groups)
	}
	g := groups[0]
	if g.Device != "r1" || g.Peer != "10.0.0.2" || g.Reason != "hold time expired" || g.Code != "4/0" || g.ReasonSource != "syslog" {
		t.Errorf("session = %+v", g)
	}
	if want := now.Add(-29 * time.Minute).UnixMilli(); g.LastDownMS != want || g.ReasonMS != want {
		t.Errorf("last down %d, reason at %d, want %d", g.LastDownMS, g.ReasonMS, want)
	}
	if len(g.Recent) != 3 {
		t.Errorf("recent = %+v, want three changes, the archived copy folded", g.Recent)
	}

	events, err := api.fetchEvents(context.Background(), "acme", EventQuery{
		Kind: bgpEventKind, Devices: []string{"r1"}, SinceMS: now.Add(-24 * time.Hour).UnixMilli(), Limit: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Errorf("events on r1 = %+v, want two of acme's", events)
	}
}
