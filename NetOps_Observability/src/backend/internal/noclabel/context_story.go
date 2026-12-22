// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package noclabel

// context_story.go — the context-story test (owner decision D1, 2026-11-11):
// background on a device is never a cause.
//
// The four fixed confidence phrases (owner D4) that lived here are gone (RCA
// claims C4-4b-2, 2026-12-22): every surface now reads the claim model
// (internal/rca Claims.Headline; Iris through ai.CaseClaims), where a
// confirmed tier is a confirmed FAULT, never a confirmed cause.
// internal/rca/rca_claims_phrase_guard_test.go keeps them from coming back.

import "strings"

// contextStoryFallbackIDs — the background-story templates persisted BEFORE the
// engine emitted `"context_story": true` on its hypotheses (owner D1). A
// standing posture or exposure finding has no onset and no mechanism, so it is
// background on the device, never the cause. The threat-signal story is NOT
// here: a dated detection with a mechanism may be a cause.
var contextStoryFallbackIDs = map[string]bool{
	"sig.ent.security.exposure-story":        true,
	"sig.ent.security.hardening-drift-story": true,
}

// IsContextStory reports whether a hypothesis is a background story: the
// engine's own flag, or (for objects persisted before the flag existed) one of
// the fallback template ids.
func IsContextStory(id string, flagged bool) bool {
	return flagged || contextStoryFallbackIDs[strings.TrimSpace(id)]
}
