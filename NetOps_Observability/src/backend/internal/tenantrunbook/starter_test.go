// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tenantrunbook

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fillStarter is what the "Add runbook" wizard does to a starter: every
// occurrence of the placeholder name becomes the chosen name, and the
// when_to_use: line becomes the administrator's words. The frontend's
// runbookStarter.ts does exactly this; its test pins the same two rules.
func fillStarter(s StarterView, name, whenToUse string) Source {
	when := regexp.MustCompile(`(?m)^when_to_use:.*$`)
	md := when.ReplaceAllString(strings.ReplaceAll(s.SkillMD, s.Name, name), "when_to_use: "+whenToUse)
	return Source{SkillMD: md, CasesYAML: strings.ReplaceAll(s.CasesYAML, s.Name, name)}
}

func TestTheStarterMethodPassesTheRealCaseGate(t *testing.T) {
	g := realGate(t)
	st := Starters()[KindInvestigative]
	for _, tc := range []struct{ name, when string }{
		{st.Name, "our carrier brownout, our circuit fault"},
		{"acme-wan-check", "acme carrier brownout"},
		{"dfw-uplink-triage", "uplink flapping at the dallas office, isp outage"},
	} {
		src := fillStarter(st, tc.name, tc.when)
		res, err := g.Run(context.Background(), HarnessRequest{Tenant: tA, Name: tc.name, Kind: KindInvestigative, Source: src})
		if err != nil || !res.Passed || res.Cases != 2 {
			t.Fatalf("the starter filled in as %q / %q must pass its own cases: %+v %v", tc.name, tc.when, res, err)
		}
	}
}

func TestTheStarterProcedureIsAValidMOP(t *testing.T) {
	g := realGate(t)
	st := Starters()[KindMOP]
	if st.CasesYAML != "" {
		t.Fatal("a procedure for a person carries no cases")
	}
	src := fillStarter(st, "core-upgrade-mop", "core router upgrade")
	res, err := g.Run(context.Background(), HarnessRequest{Tenant: tA, Name: "core-upgrade-mop", Kind: KindMOP, Source: src})
	if err != nil || !res.Passed || res.Fingerprint != FingerprintNotApplicable {
		t.Fatalf("the procedure starter must be accepted: %+v %v", res, err)
	}
}

// The starter's own text names the placeholder only where the wizard rewrites
// it, so a filled-in starter never keeps a stale "my-wan-check".
func TestAFilledStarterKeepsNoPlaceholder(t *testing.T) {
	for kind, st := range Starters() {
		src := fillStarter(st, "acme-x", "acme words")
		if strings.Contains(src.SkillMD+src.CasesYAML, st.Name) {
			t.Fatalf("%s: the placeholder survived filling", kind)
		}
		if !strings.Contains(src.SkillMD, "name: acme-x\n") || !strings.Contains(src.SkillMD, "when_to_use: acme words\n") {
			t.Fatalf("%s: filling must set the name and when_to_use lines:\n%s", kind, src.SkillMD)
		}
	}
}

// The list answer carries the starters for the wizard.
func TestTheListCarriesTheStarters(t *testing.T) {
	a := newAPI(t)
	code, m := a.call("alice", http.MethodGet, "/api/ai/runbooks", "")
	if code != http.StatusOK {
		t.Fatalf("list: %d %v", code, m)
	}
	raw, err := json.Marshal(m["starter"])
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]StarterView
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st["investigative"].CasesYAML == "" || st["investigative"].Name != StarterName || st["mop"].SkillMD == "" {
		t.Fatalf("the list must carry both starters: %+v", st)
	}
}

// The complete example in the runbooks documentation (the page Iris answers
// "how do I write a runbook?" from) passes the real gate as printed. The docs
// corpus is the embedded mirror of docs-portal/docs (scripts/sync-docs-corpus.sh).
func TestTheDocumentedRunbookExamplePassesTheRealGate(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "ai", "docs_corpus", "administration", "iris-runbooks.md"))
	if err != nil {
		t.Fatal(err)
	}
	block := func(marker string) string {
		re := regexp.MustCompile("(?s)<!-- runbook-example:" + marker + " -->\\s*```yaml\\n(.*?)```")
		m := re.FindSubmatch(raw)
		if m == nil {
			t.Fatalf("the runbooks page has no %s example block", marker)
		}
		return string(m[1])
	}
	src := Source{SkillMD: block("skill_md"), CasesYAML: block("cases_yaml")}
	name := regexp.MustCompile(`(?m)^name:\s*(\S+)`).FindStringSubmatch(src.SkillMD)
	if name == nil {
		t.Fatal("the example has no name: line")
	}
	res, err := realGate(t).Run(context.Background(), HarnessRequest{Tenant: tA, Name: name[1], Kind: KindInvestigative, Source: src})
	if err != nil || !res.Passed || res.Cases != 2 {
		t.Fatalf("the documented example must pass its own cases: %+v %v", res, err)
	}
}
