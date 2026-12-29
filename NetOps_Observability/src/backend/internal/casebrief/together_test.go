// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var all = 100.0 // per cent lost

// failing is a case in which `n` checks of one place failed. The engine marks the shared
// failure on the check that completed it, so only the last observation carries the mark.
func failing(n int, marked bool, others ...Observation) Brief {
	in := Input{FaultClaim: "suspected"}
	for i := range n {
		target := fmt.Sprintf("10.9.0.%d", i+1)
		in.Observations = append(in.Observations, Observation{ID: fmt.Sprintf("s%d", i), Kind: "probe_loss", Class: ClassFailed, Observer: "site-a", Severity: "crit",
			At: t0.Add(time.Duration(i) * time.Second), Details: map[string]string{}, Value: &all, Service: "ICMP",
			Object: Object{Type: "path", Name: "site-a->" + target}, Node: "path:" + target})
	}
	if marked {
		in.Observations[n-1].Details["together"] = "yes"
	}
	in.Observations = append(in.Observations, others...)
	return Compose(in)
}

func TestAFailureOfEveryCheckIsToldAsOne(t *testing.T) {
	b := failing(5, true)
	if want := "5 checks from site-a failed at about the same time"; b.Headline.Text != want || b.Subject != want {
		t.Errorf("headline %q, subject %q, want %q", b.Headline.Text, b.Subject, want)
	}
	if !strings.Contains(b.Finding.Text, "10.9.0.1, 10.9.0.2, 10.9.0.3 and 2 more") || !strings.Contains(b.Finding.Text, "not established") {
		t.Errorf("finding: %s", b.Finding.Text)
	}
	if !strings.Contains(b.Next.Check, "gateway of site-a") || len(b.Next.Outcomes) != 2 {
		t.Errorf("next: %+v", b.Next)
	}
}

func TestSeveralFailedChecksAreNotOneFailureByThemselves(t *testing.T) {
	elsewhere := Observation{ID: "x", Kind: "probe_loss", Class: ClassFailed, Observer: "site-b", Severity: "crit", At: t0, Value: &all, Service: "ICMP",
		Details: map[string]string{"together": "yes"}, Object: Object{Type: "path", Name: "site-b->10.9.0.9"}, Node: "path:b"}
	for name, b := range map[string]Brief{
		"the engine did not mark it":          failing(5, false),
		"two targets are too few":             failing(2, true),
		"the mark belongs to the other place": failing(3, false, elsewhere),
	} {
		if strings.Contains(b.Headline.Text, "at about the same time") || strings.Contains(b.Next.Text, "gateway") {
			t.Errorf("%s: %s | %s", name, b.Headline.Text, b.Next.Text)
		}
	}
}
