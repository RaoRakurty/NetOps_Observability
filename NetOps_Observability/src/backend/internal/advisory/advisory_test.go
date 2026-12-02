// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advisory

import (
	"context"
	"testing"
)

// staticConformance asserts every provider impl satisfies the seam at compile time.
var (
	_ VendorAdvisoryProvider = (*OfflineProvider)(nil)
	_ VendorAdvisoryProvider = (*MockProvider)(nil)
)

func TestVersionConstraintMatches(t *testing.T) {
	cases := []struct {
		name string
		c    VersionConstraint
		v    string
		want bool
	}{
		{"exact hit", VersionConstraint{Exact: "17.9.4"}, "17.9.4", true},
		{"exact miss", VersionConstraint{Exact: "17.9.4"}, "17.9.5", false},
		{"range end-excl inside", VersionConstraint{EndExcl: "7.4.0"}, "7.2.8", true},
		{"range end-excl boundary", VersionConstraint{EndExcl: "7.4.0"}, "7.4.0", false},
		{"range end-incl boundary", VersionConstraint{EndIncl: "7.4.0"}, "7.4.0", true},
		{"range start-incl below", VersionConstraint{StartIncl: "7.2.0", EndExcl: "7.4.0"}, "7.0.1", false},
		{"range both inside", VersionConstraint{StartIncl: "7.2.0", EndExcl: "7.4.0"}, "7.2.5", true},
		{"unconstrained matches nothing", VersionConstraint{}, "7.2.5", false},
		{"empty version never matches", VersionConstraint{Exact: "7.2.5"}, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.c.Matches(c.v); got != c.want {
				t.Fatalf("Matches(%q) = %v, want %v", c.v, got, c.want)
			}
		})
	}
}

func TestNormalizeSeverity(t *testing.T) {
	cases := map[string]string{
		"critical": "critical",
		"HIGH":     "high",
		"Medium":   "medium",
		"moderate": "medium",
		"low":      "low",
		"none":     "info",
		"":         "info",
		"bogus":    "info",
	}
	for in, want := range cases {
		if got := normalizeSeverity(in); got != want {
			t.Errorf("normalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCorpusSourcesStable(t *testing.T) {
	got := CorpusSources()
	want := []string{SourceCiscoCSAF, SourcePaloAltoCSAF, SourceFortinetCSAF, SourceAristaCSAF, SourceHPENetworkingCSAF, SourceCVERecord}
	if len(got) != len(want) {
		t.Fatalf("CorpusSources = %v", got)
	}
	seen := map[string]bool{SourceOfflineFeed: true}
	for i := range want {
		if got[i] != want[i] || seen[got[i]] {
			t.Fatalf("CorpusSources = %v, want %v (unique, offline-feed excluded)", got, want)
		}
		seen[got[i]] = true
	}
}

func TestProviderContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	providers := []VendorAdvisoryProvider{
		NewMockProvider("mock"),
		NewOfflineProvider(nil),
	}
	for _, p := range providers {
		if _, err := p.AdvisoriesFor(ctx, Query{Vendor: "cisco", Platform: "ios-xe", Version: "1"}); err == nil {
			t.Errorf("%s: expected error on cancelled context", p.Name())
		}
	}
}
