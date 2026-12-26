// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

import "testing"

// The next step follows the signature. A reworded sentence cannot move it.
func TestRouteWordsFollowTheSignatureNotItsSentence(t *testing.T) {
	for _, c := range []struct{ signature, title, want string }{
		{"sig.ent.access.stp-loop-broadcast-storm", "any title", "stp mac"},
		{"sig.ent.cloud.private-dns-ruleset-gap", "The ruleset link is missing", ""}, // was sent to the interface check
		{"", "BGP session down", "BGP session down"},
		{"undetermined", "Link down on r1", "Link down on r1"},
	} {
		if got := routeWords(c.signature, c.title); got != c.want {
			t.Errorf("routeWords(%q, %q) = %q, want %q", c.signature, c.title, got, c.want)
		}
	}
}
