// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

// edgecorpus_test.go — the sensitive-data corpus, read twice.
//
// testdata/sensitive_corpus.json holds one case per promise the product makes
// about hiding data: the event that arrives, the rules a customer saved, and
// what may be stored. Every case is asserted against the PREVIEW here, and
// against the REAL pinned Vector binary by tests/test_sensitive_data_edge.py,
// which runs the config this file renders. Both read the same expectations, so
// a preview that hides a value the pipeline stores cannot pass.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type corpusExpect struct {
	// Gone lists values that must not survive ANYWHERE in the stored event.
	Gone []string `json:"gone"`
	// Keep lists values that must survive somewhere in it.
	Keep []string `json:"keep"`
	// Fields pins exact values by dot-path.
	Fields map[string]any `json:"fields"`
	// Absent lists dot-paths that must not exist.
	Absent []string `json:"absent"`
	// Unchanged: the stored event equals the one that arrived.
	Unchanged bool `json:"unchanged"`
	Dropped   bool `json:"dropped"`
}

type corpusCase struct {
	ID     string         `json:"id"`
	Title  string         `json:"title"`
	Lane   string         `json:"lane"`
	Rules  []Rule         `json:"rules"`
	Event  map[string]any `json:"event"`
	Expect corpusExpect   `json:"expect"`
}

func loadCorpus(t *testing.T) []corpusCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "sensitive_corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []corpusCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("corpus is not valid JSON: %v", err)
	}
	seen := map[string]bool{}
	for i := range cases {
		c := &cases[i]
		if c.ID == "" || seen[c.ID] {
			t.Fatalf("case %d: id %q is empty or repeated", i, c.ID)
		}
		seen[c.ID] = true
		// Each case is its own tenant, so every case's rules run side by side
		// in one router and the tenant guard is what keeps them apart.
		tenant := strings.ToLower(c.ID)
		if c.Event["tenant_id"] == nil {
			c.Event["tenant_id"] = tenant
		}
		for j := range c.Rules {
			r := &c.Rules[j]
			r.ID = fmt.Sprintf("%s-r%d", tenant, j+1)
			if r.TenantID == "" {
				r.TenantID = tenant
			}
			r.Lane = c.Lane
			if err := r.Validate(); err != nil {
				t.Fatalf("%s rule %d does not validate: %v", c.ID, j+1, err)
			}
		}
	}
	return cases
}

func (e corpusExpect) check(before, after map[string]any, dropped bool) []string {
	var bad []string
	if dropped != e.Dropped {
		return []string{fmt.Sprintf("dropped = %v, want %v", dropped, e.Dropped)}
	}
	if dropped {
		return nil
	}
	enc := func(m map[string]any) string {
		b, err := json.Marshal(m)
		if err != nil {
			return err.Error()
		}
		return string(b)
	}
	text := enc(after)
	for _, g := range e.Gone {
		if strings.Contains(text, g) {
			bad = append(bad, fmt.Sprintf("%q is still readable", g))
		}
	}
	for _, k := range e.Keep {
		if !strings.Contains(text, k) {
			bad = append(bad, fmt.Sprintf("%q was lost", k))
		}
	}
	for p, want := range e.Fields {
		got, _ := getPath(after, p)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			bad = append(bad, fmt.Sprintf("%s = %v, want %v", p, got, want))
		}
	}
	for _, p := range e.Absent {
		if _, ok := getPath(after, p); ok {
			bad = append(bad, p+" still exists")
		}
	}
	if e.Unchanged && enc(before) != text {
		bad = append(bad, "the event changed: "+text)
	}
	return bad
}

func TestSensitiveCorpusPreview(t *testing.T) {
	for _, c := range loadCorpus(t) {
		t.Run(c.ID, func(t *testing.T) {
			tenant := fmt.Sprint(c.Event["tenant_id"])
			res := SimulateChain(c.Rules, c.Lane, tenant, c.Event)
			for _, b := range c.Expect.check(c.Event, res.Event, res.Dropped) {
				t.Errorf("%s: %s", c.Title, b)
			}
		})
	}
}

// A key cut short has no end marker and is still hidden. Its text is joined here, not
// kept in the corpus: two key headers in one file read as one real key to a scanner.
func TestKeyCutShortIsHidden(t *testing.T) {
	r, ok := CloneManagedRule("private_key", "syslog", "")
	if !ok {
		t.Fatal("no private_key detector")
	}
	r.ID, r.TenantID = "k1", "acme"
	ev := map[string]any{"tenant_id": "acme", "message": "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----\nMIIBTESTONLY"}
	res := SimulateChain([]Rule{r}, "syslog", "acme", ev)
	if got := res.Event["message"]; got != r.Replacement {
		t.Fatalf("message = %v, want %s", got, r.Replacement)
	}
}

// TestSensitiveCorpusEdgeConfig pins the rendered config the Python suite runs
// through Vector. Regenerate with UPDATE_EDGE_CORPUS=1 go test -run EdgeConfig.
func TestSensitiveCorpusEdgeConfig(t *testing.T) {
	var rules []Rule
	for _, c := range loadCorpus(t) {
		rules = append(rules, c.Rules...)
	}
	got := mustGenerate(t, rules)
	path := filepath.Join("testdata", "sensitive_corpus.vector.yaml")
	if os.Getenv("UPDATE_EDGE_CORPUS") == "1" {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Error("sensitive_corpus.vector.yaml is stale: run UPDATE_EDGE_CORPUS=1 go test -run EdgeConfig ./processors/")
	}
}

// keep is a mask's tail length as a rule carries it.
func keep(n int) *int { return &n }

// TestHintsNeverHideAMatch: the pre-check runs on JSON text, where a tab is
// \\t and a quote is \\", and it must still pass whenever the detector finds
// something in the value itself.
func TestHintsNeverHideAMatch(t *testing.T) {
	found := map[string]bool{}
	for _, c := range loadCorpus(t) {
		var texts []string
		sweepValue(deepCopy(c.Event), func(s string) (string, bool) { texts = append(texts, s); return s, false },
			func(s string) (string, bool) { texts = append(texts, s); return s, false })
		for _, s := range texts {
			forms := []string{s}
			for _, gap := range []string{"\t", "\n", "\r", "\x01", "\"", "\\", "é"} {
				forms = append(forms, gap+s+gap, strings.ReplaceAll(s, " ", gap), strings.ReplaceAll(s, " ", gap+" "))
			}
			for _, mr := range ManagedRules() {
				if len(mr.Keys) > 0 {
					continue
				}
				if mr.hint == "" {
					t.Fatalf("%s has no pre-check", mr.ID)
				}
				for _, f := range forms {
					if detects(mr.variants(), f) {
						found[mr.ID] = true
						if !compiled(mr.hint).MatchString(encodePlain(map[string]any{"m": f})) {
							t.Errorf("%s: the pre-check hides a match in %q", mr.ID, f)
						}
					}
				}
			}
		}
	}
	for _, mr := range ManagedRules() {
		if len(mr.Keys) == 0 && !found[mr.ID] {
			t.Errorf("%s: no corpus case exercises it", mr.ID)
		}
	}
}
