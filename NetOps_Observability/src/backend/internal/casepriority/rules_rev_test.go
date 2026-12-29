// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casepriority

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// rulesFileHash is rules.go as of RulesRev. A change to the rules must say so:
// bump RulesRev, then re-pin this hash.
const rulesFileHash = "831e24297646a295d811e063bb24dbac8ec6acfcf131b9ea167fb6daf35ab8ab"

func TestTheRulesRevisionNamesTheseRules(t *testing.T) {
	b, err := os.ReadFile("rules.go")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != rulesFileHash {
		t.Fatalf("rules.go changed (sha256 %s) but RulesRev is still %q: bump RulesRev, then re-pin rulesFileHash", got, RulesRev)
	}
}
