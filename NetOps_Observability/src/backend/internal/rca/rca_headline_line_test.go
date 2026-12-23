// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import "testing"

// Headline.Line composes the one-line answer from the headline's own fields
// (RCA claims C5); every key, with and without a named cause.
func TestHeadlineLine(t *testing.T) {
	for want, h := range map[string]Headline{
		"Confirmed cause: a WAN circuit flap": {Key: HeadlineConfirmedCause, Phrase: "Confirmed cause", Cause: "a WAN circuit flap"},
		"Confirmed cause":                     {Key: HeadlineConfirmedCause, Phrase: "Confirmed cause"},
		"Likely cause: x":                     {Key: HeadlineLikelyCause, Phrase: "Likely cause", Cause: "x"},
		PhraseConfirmedFault + " Possibly because of x (unconfirmed).": {Key: HeadlineConfirmedFault, Phrase: PhraseConfirmedFault,
			Cause: "x", Secondary: "Possibly because of x (unconfirmed)"},
		PhraseConfirmedFault:    {Key: HeadlineConfirmedFault, Phrase: PhraseConfirmedFault},
		"Possibly because of x": {Key: HeadlinePossibleCause, Phrase: "Possibly because of x", Cause: "x"},
		"Cause not determined":  {Key: HeadlineNotDetermined, Phrase: "Cause not determined"},
	} {
		if got := h.Line(); got != want {
			t.Errorf("Line(%+v) = %q, want %q", h, got, want)
		}
	}
	// From a real claim set: a confirmed fault with a possible cause.
	c := ClaimsFromMeta(map[string]any{"verdict_tier": "confirmed", "state": "open",
		"hypotheses": `{"ranking":{"hypotheses":[{"id":"h1","title":"WAN circuit flap","confidence":0.8,"satisfied":["a"],"verdict":{"independent_pair":["snmp:e1","probe:v2"]}}]}}`})
	if got := c.Headline.Line(); got != PhraseConfirmedFault+" Possibly because of a WAN circuit flap (unconfirmed)." &&
		got != PhraseConfirmedFault+" Possibly because of WAN circuit flap (unconfirmed)." {
		t.Fatalf("claims line = %q", got)
	}
}
