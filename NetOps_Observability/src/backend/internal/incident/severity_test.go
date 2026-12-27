// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package incident

import "testing"

func TestAWarningIsStoredAsMedium(t *testing.T) {
	for in, want := range map[string]string{
		"warning": "medium", " Warning ": "medium", "WARN": "medium", "medium": "medium",
		"info": "info", "low": "low", "high": "high", "critical": "critical", "notice": "info", "bogus": "info", "": "info",
	} {
		if got := NormalizeSeverity(in); got != want {
			t.Errorf("%q is stored as %q, want %q", in, got, want)
		}
	}
	if ValidSeverity("warning") {
		t.Error("the ladder itself did not change: a filter must still refuse the word (F-74)")
	}
	if AutoTicketEligible(NormalizeSeverity("warning")) {
		t.Error("a warning opened a ticket")
	}
}

// Storing the right word must not send more, or fewer, messages.
func TestAStoredWarningIsDeliveredAsBefore(t *testing.T) {
	for _, c := range []struct{ source, stored, want string }{
		{"alert", NormalizeSeverity("warning"), "info"},
		{"alert", "critical", "critical"},
		{"manual", "medium", "medium"},
		{SourceExperience, "medium", "medium"},
	} {
		if got := DeliverySeverity(Incident{SourceType: c.source, Severity: c.stored}); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}
