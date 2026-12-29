// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

import (
	"testing"
	"time"
)

// After an upgrade that rewrites the ticket text, an open ticket whose case has not
// changed is not updated. Every real change still is.
func TestAWordingChangeDoesNotUpdateTheTicket(t *testing.T) {
	synced := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	policy := DefaultIncidentPolicy("t1")
	facts := CorrFacts{Verdict: "confirmed", PeakSeverity: "crit", HasAffectedEntity: true, VersionAt: synced.Add(-time.Minute)}
	payload := Payload{CorrObjectID: "11111111-2222-4333-8444-555555555555", Verdict: "confirmed", Brief: &BriefText{Key: "|bgp_adjacency_change|wan-r2|open||NOC|check"}}
	link := Link{Status: "open", LastVerdict: "confirmed", LastPayloadHash: "0123456789abcdef", LastSyncedAt: &synced}
	decide := func(change func(*CorrFacts, *Payload, *Link)) string {
		f, p, l := facts, payload, link
		b := *payload.Brief
		p.Brief = &b
		change(&f, &p, &l)
		return DecideSweepAction(f, policy, &l, synced.Add(time.Minute), func() Payload { return p }).Kind
	}
	for name, c := range map[string]struct {
		change func(*CorrFacts, *Payload, *Link)
		want   string
	}{
		"only the words changed":          {func(*CorrFacts, *Payload, *Link) {}, "rebase"},
		"the case has a newer version":    {func(f *CorrFacts, _ *Payload, _ *Link) { f.VersionAt = synced.Add(time.Second) }, "update"},
		"the version time is not known":   {func(f *CorrFacts, _ *Payload, _ *Link) { f.VersionAt = time.Time{} }, "update"},
		"the ticket was never synced":     {func(_ *CorrFacts, _ *Payload, l *Link) { l.LastSyncedAt = nil }, "update"},
		"the verdict is lower than sent":  {func(_ *CorrFacts, p *Payload, _ *Link) { p.Verdict = "suspected" }, "update"},
		"a recovery was read since":       {func(_ *CorrFacts, p *Payload, _ *Link) { p.Brief.Key = "|bgp|wan-r2|recovered||NOC|check" }, "update"},
		"a part recovered":                {func(_ *CorrFacts, p *Payload, _ *Link) { p.Brief.Key = "|link|core-1|partial||NOC|check" }, "update"},
		"a new-format hash that differs":  {func(_ *CorrFacts, _ *Payload, l *Link) { l.LastPayloadHash = payloadHashFormat + "0123456789abcdef" }, "update"},
		"a new-format hash that is equal": {func(_ *CorrFacts, p *Payload, l *Link) { l.LastPayloadHash = PayloadHash(*p) }, ""},
	} {
		if got := decide(c.change); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
