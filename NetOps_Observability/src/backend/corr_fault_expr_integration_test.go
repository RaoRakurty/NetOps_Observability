// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build integration

package backend

// RCA claims C4-3: corrFaultExpr (the SQL behind the counts and ?fault=) gives
// the Go reader's answer for every (tier, recorded) pair, evaluated by a real
// ClickHouse. Run with CH_TEST_URL / CH_TEST_USER / CH_TEST_PASSWORD.

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/rca"
)

func TestCorrFaultExprMatchesTheReaderInClickHouse(t *testing.T) {
	base := os.Getenv("CH_TEST_URL")
	if base == "" {
		t.Skip("CH_TEST_URL not set")
	}
	tiers := []string{"confirmed", "suspected", "undetermined", "", " Confirmed ", "bogus"}
	recs := []string{"confirmed", "suspected", "observed", "", "CONFIRMED", " observed", "certain"}
	client := &http.Client{Timeout: 10 * time.Second}
	// The stored column is an Enum8 and is read as one: a string parameter hid a query the
	// store refuses. Values the enum does not have stay strings.
	column := func(tier string) string {
		if tier == "confirmed" || tier == "suspected" || tier == "undetermined" {
			return "CAST({v:String} AS Enum8('undetermined'=0,'suspected'=1,'confirmed'=2))"
		}
		return "{v:String}"
	}
	for _, tier := range tiers {
		for _, rec := range recs {
			q := "SELECT " + strings.NewReplacer("fault_claim", "c", "verdict_tier", "v").Replace(corrFaultExpr) +
				" FROM (SELECT " + column(tier) + " AS v, {c:String} AS c) FORMAT TabSeparatedRaw"
			u := base + "/?param_v=" + url.QueryEscape(tier) + "&param_c=" + url.QueryEscape(rec)
			req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(q))
			if err != nil {
				t.Fatal(err)
			}
			req.SetBasicAuth(os.Getenv("CH_TEST_USER"), os.Getenv("CH_TEST_PASSWORD"))
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("(%q,%q): %d %v %s", tier, rec, resp.StatusCode, err, b)
			}
			if got, want := strings.TrimSpace(string(b)), rca.FaultFromProjection(tier, rec); got != want {
				t.Errorf("(tier %q, recorded %q): SQL says %q, the reader %q", tier, rec, got, want)
			}
		}
	}
}
