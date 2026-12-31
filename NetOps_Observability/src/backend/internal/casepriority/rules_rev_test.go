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
const rulesFileHash = "609be2c999f175a9770035353234a980f34aedaca1f8e03ae685ccde89fe8238"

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
