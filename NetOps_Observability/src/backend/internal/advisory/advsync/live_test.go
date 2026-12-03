// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build advsynclive

package advsync

// live_test.go — the OPT-IN live contract check (never part of the gate: it
// reaches the internet). It runs the real sync for the named sources into a
// throwaway corpus directory and then matches the versions given:
//
//	ADVSYNC_LIVE_DIR=/tmp/corpus ADVSYNC_LIVE_SOURCES=kev,cisco-listing,cisco-csaf \
//	ADVSYNC_LIVE_QUERIES='cisco|IOS-XE|17.3.2;cisco|IOS-XE|17.03.02;cisco|Viptela|20.6.1' \
//	go test -tags advsynclive -run TestLiveSync -timeout 120m ./internal/advisory/advsync/

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/vendorprofile"
)

func TestLiveSync(t *testing.T) {
	dir := os.Getenv("ADVSYNC_LIVE_DIR")
	if dir == "" {
		t.Skip("ADVSYNC_LIVE_DIR not set")
	}
	s, err := New(Options{Dir: dir, Registry: vendorprofile.Default(), MaxDocsPerRun: 5000, BackfillYears: 50,
		Logf: func(msg string, f map[string]any) { t.Logf("%s %v", msg, f) }})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("ADVSYNC_LIVE_REKEY") == "1" {
		// A corpus built by an older binary: re-derive every platform key
		// from its product name (corpus.ProductKey) so the match uses this
		// build's keying.
		for _, src := range advisory.CorpusSources() {
			advs, err := s.Store().List(context.Background(), src)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range advs {
				for i := range a.Vulnerabilities {
					for j := range a.Vulnerabilities[i].Platforms {
						p := &a.Vulnerabilities[i].Platforms[j]
						if k := corpus.ProductKey(p.Product); k != "" {
							p.Key = k
						}
					}
				}
				if err := s.Store().Put(context.Background(), a); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	ids := strings.Split(os.Getenv("ADVSYNC_LIVE_SOURCES"), ",")
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Minute)
	defer cancel()
	start := time.Now()
	if err := s.RunOnce(ctx, ids...); err != nil {
		t.Errorf("sync: %v", err)
	}
	t.Logf("sync took %s", time.Since(start).Round(time.Second))
	for _, st := range s.Status(ctx) {
		t.Logf("source %-22s state=%-12s docs=%-5d run=%+v err=%s", st.ID, st.State, st.Docs, st.LastRun, st.LastError)
	}
	p, err := corpus.NewLocalProvider("live", s.Store(), advisory.CorpusSources()...)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range strings.Split(os.Getenv("ADVSYNC_LIVE_QUERIES"), ";") {
		f := strings.Split(q, "|")
		if len(f) != 3 {
			continue
		}
		a, err := p.Assess(ctx, advisory.Query{Vendor: f[0], Platform: f[1], Version: f[2]})
		if err != nil {
			t.Errorf("assess %s: %v", q, err)
			continue
		}
		ids := map[string]bool{}
		crit, kevN := 0, 0
		for _, m := range a.Matches {
			if !ids[m.Advisory.ID] {
				ids[m.Advisory.ID] = true
				if m.Advisory.Critical {
					crit++
				}
			}
			if m.KEV {
				kevN++
			}
		}
		t.Logf("QUERY %s → state=%s reason=%q advisories=%d (critical %d) cve-matches=%d kev-matches=%d uninterpretable=%d",
			q, a.State, a.Reason, len(ids), crit, len(a.Matches), kevN, len(a.Uninterpretable))
	}
}
