// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alerts

import (
	"bytes"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"netops/backend/internal/alertrecovery"
)

// The shipped recovery catalogue (src/config/alert-recovery.json) is the
// policy for every shipped rule. A rule without an entry is manual, so a
// missing entry fails closed, but quietly: this test keeps it loud.
const (
	recoveryCataloguePath = "../../config/alert-recovery.json"
	helmCataloguePath     = "../../../deployment/helm/correlix/files/config/alert-recovery.json"
)

var shippedRuleFiles = []string{"../../config/rules.yaml", "../../config/rules-scale-slo.yaml"}

// pushedMetricPrefixes are series written by remote-write or the collectors,
// which carry no staleness markers. Presence mode is valid ONLY on them: on a
// scraped series, VictoriaMetrics marks it stale within seconds of the target
// dying, the rule stops matching, while present_over_time still answers for
// the whole window, so two ticks would resolve a dead target (measured
// 2026-12-20, VM v1.101 + node-exporter).
var pushedMetricPrefixes = []string{"device_", "port_optics_", "collector_", "opensearch_cluster_"}

func loadShippedRules(t *testing.T) map[string]Rule {
	t.Helper()
	out := map[string]Rule{}
	for _, f := range shippedRuleFiles {
		rules, err := LoadRules(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, r := range rules {
			if _, dup := out[r.Name]; dup {
				t.Fatalf("rule %q defined twice across the shipped files", r.Name)
			}
			out[r.Name] = r
		}
	}
	return out
}

func TestShippedCatalogueCoversEveryShippedRuleExactly(t *testing.T) {
	cat, err := alertrecovery.LoadFile(recoveryCataloguePath)
	if err != nil {
		t.Fatalf("the shipped catalogue does not load, so EVERY rule would be manual: %v", err)
	}
	rules := loadShippedRules(t)
	declared := map[string]bool{}
	for _, r := range cat.Rules() {
		declared[r] = true
	}
	var missing, extra []string
	for n := range rules {
		if !declared[n] {
			missing = append(missing, n)
		}
	}
	for n := range declared {
		if _, ok := rules[n]; !ok {
			extra = append(extra, n)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("rules with no recovery entry (they would never resolve on their own): %v", missing)
	}
	if len(extra) > 0 {
		t.Errorf("entries for rules that do not exist (renamed or deleted?): %v", extra)
	}
}

func TestPresenceOnlyOnPushedSeries(t *testing.T) {
	cat, err := alertrecovery.LoadFile(recoveryCataloguePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range cat.Rules() {
		e := cat.For(n)
		if e.Mode != alertrecovery.ModePresence {
			continue
		}
		ok := false
		for _, p := range pushedMetricPrefixes {
			if strings.HasPrefix(e.Selector, p) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("%s: presence on %q, which is not a pushed series: a scraped series goes stale at once and presence would resolve a dead target", n, e.Selector)
		}
		if strings.Contains(e.Selector, "job=") {
			t.Errorf("%s: presence selector names a scrape job: %q", n, e.Selector)
		}
	}
}

// Label-less alerts are joined on their severity, written into the probe
// with label_replace. If a rule's severity changes and the probe's does not,
// the alert can never be matched and would be held forever.
var severityConstRE = regexp.MustCompile(`label_replace\(.*"severity",\s*"([a-z]+)"`)

func TestSeverityJoinMatchesTheRule(t *testing.T) {
	cat, err := alertrecovery.LoadFile(recoveryCataloguePath)
	if err != nil {
		t.Fatal(err)
	}
	rules := loadShippedRules(t)
	for _, n := range cat.Rules() {
		e := cat.For(n)
		if len(e.Match) == 0 || e.Match[0] != "severity" {
			continue
		}
		m := severityConstRE.FindStringSubmatch(e.Expr)
		if m == nil {
			t.Errorf("%s: joins on severity but its probe does not set it", n)
			continue
		}
		// The alert's severity LABEL is the rule's label (mergeLabels), which
		// is what the probe series must equal.
		want := rules[n].Labels["severity"]
		if want == "" {
			want = rules[n].Severity
		}
		if m[1] != want {
			t.Errorf("%s: probe severity %q, rule severity %q", n, m[1], want)
		}
	}
}

func TestHelmCatalogueIsTheShippedOne(t *testing.T) {
	a, err := os.ReadFile(recoveryCataloguePath)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(helmCataloguePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("deployment/helm/correlix/files/config/alert-recovery.json differs from src/config/alert-recovery.json")
	}
}
