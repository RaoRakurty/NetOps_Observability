// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate_test

import (
	"fmt"
	"testing"

	"netops/backend/internal/cfgparse"
	"netops/backend/internal/cfgpredicate"
)

// Example shows the whole flow a consumer wires: recognize + parse the
// captured configuration under the dialect its platform resolves to, compile
// the rule data once, evaluate with a redactor.
func Example() {
	captured := "hostname edge-1\n" +
		"snmp-server community FAKE-COMMUNITY RO\n" +
		"ip http server\n" +
		"line vty 0 4\n" +
		" transport input ssh\n" +
		"line vty 5 15\n" +
		" transport input telnet ssh\n" +
		"end\n"
	tree, err := cfgparse.Parse(cfgparse.DialectIOS, captured, cfgparse.Limits{})
	if err != nil {
		fmt.Println("not assessed:", err)
		return
	}
	rules, err := cfgpredicate.CompileSet([]byte(`[
	  {"id": "vty-ssh-only", "dialects": ["cisco-ios"],
	   "assert": {"block": {"header": "^line vty ", "lacks": "\\btelnet\\b"}}},
	  {"id": "psirt-http-acl", "dialects": ["cisco-ios"],
	   "applies_when": {"present": {"pattern": "^ip http (secure-)?server$", "top_level": true}},
	   "assert": {"present": {"pattern": "^ip http access-class ", "top_level": true}}},
	  {"id": "no-v2c-community",
	   "assert": {"absent": {"pattern": "^snmp-server community "}}}
	]`))
	if err != nil {
		fmt.Println("invalid rule set:", err)
		return
	}
	eval, err := cfgpredicate.NewEvaluator(configstoreRedactor, cfgpredicate.Options{})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, res := range eval.EvaluateAll(rules, tree) {
		fmt.Println(res.RuleID, res.Verdict, res.Reason)
		for _, ev := range res.Evidence {
			fmt.Printf("  line %d: %s\n", ev.Line, ev.Text)
		}
	}
	// Output:
	// vty-ssh-only fail 1 of 2 matching block(s) do not comply
	//   line 6: line vty 5 15
	//   line 7: transport input telnet ssh
	// psirt-http-acl fail required statement absent
	//   line 3: ip http server
	// no-v2c-community fail prohibited statement present
	//   line 2: snmp-server community **** RO
}

// TestDocExamplesCompile keeps the examples in doc.go honest: each compiles
// and gives the documented answer on a configuration written for it.
func TestDocExamplesCompile(t *testing.T) {
	cases := []struct {
		dialect cfgparse.Dialect
		config  string
		rule    string
		want    cfgpredicate.Verdict
	}{
		{cfgparse.DialectIOS, "hostname r\ninterface GigabitEthernet1\n no ip proxy-arp\n",
			`{"id": "ios-no-proxy-arp", "dialects": ["cisco-ios"],
			  "assert": {"block": {"header": "^interface GigabitEthernet", "has": "^no ip proxy-arp$"}}}`, cfgpredicate.VerdictPass},
		{cfgparse.DialectIOS, "hostname r\nline vty 0 4\n access-class M in\n transport input ssh\n",
			`{"id": "ios-vty-hardened", "dialects": ["cisco-ios"],
			  "assert": {"all": [
			    {"block": {"header": "^line vty ", "has": "^transport input ssh$"}},
			    {"block": {"header": "^line vty ", "has": "^access-class \\S+ in\\b"}}]}}`, cfgpredicate.VerdictPass},
		{cfgparse.DialectIOS, "hostname r\nno ip http server\n",
			`{"id": "psirt-example-http", "dialects": ["cisco-ios"],
			  "applies_when": {"present": {"pattern": "^ip http (secure-)?server$", "top_level": true}},
			  "assert": {"present": {"pattern": "^ip http access-class ", "top_level": true}}}`, cfgpredicate.VerdictNotApplicable},
		{cfgparse.DialectJunosSet, "set system services telnet\ndeactivate system services telnet\nset system host-name r\n",
			`{"id": "junos-no-telnet", "dialects": ["junos-display-set"],
			  "assert": {"not": {"path": {"prefix": ["system", "services", "telnet"]}}}}`, cfgpredicate.VerdictPass},
		{cfgparse.DialectSONiC, `{"ACL_TABLE": {"SSH_ONLY": {"services": ["SSH"]}}}`,
			`{"id": "sonic-ssh-acl", "dialects": ["sonic-config-db"],
			  "assert": {"path": {"prefix": ["ACL_TABLE", "*", "services"], "value": "^SSH$"}}}`, cfgpredicate.VerdictPass},
	}
	eval, err := cfgpredicate.NewEvaluator(configstoreRedactor, cfgpredicate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		tree, err := cfgparse.Parse(tc.dialect, tc.config, cfgparse.Limits{})
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		r, err := cfgpredicate.Compile([]byte(tc.rule))
		if err != nil {
			t.Fatalf("doc example does not compile: %v", err)
		}
		if res := eval.Evaluate(r, tree); res.Verdict != tc.want {
			t.Errorf("%s: %s (%s), want %s", r.ID(), res.Verdict, res.Reason, tc.want)
		}
	}
}
