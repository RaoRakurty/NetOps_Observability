// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"netops/backend/internal/cfgparse"
)

// identity is a pass-through redactor for tests that are about verdicts, not
// masking (redaction_test.go proves the masking with the real redactor).
func identity(_ cfgparse.Dialect, s string) string { return s }

func newEval(t testing.TB, opts Options) *Evaluator {
	t.Helper()
	e, err := NewEvaluator(identity, opts)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func parse(t testing.TB, d cfgparse.Dialect, text string) *cfgparse.Tree {
	t.Helper()
	tree, err := cfgparse.Parse(d, text, cfgparse.Limits{})
	if err != nil {
		t.Fatalf("parse %s: %v", d, err)
	}
	return tree
}

func compile(t testing.TB, doc string) *Rule {
	t.Helper()
	r, err := Compile([]byte(doc))
	if err != nil {
		t.Fatalf("compile %s: %v", doc, err)
	}
	return r
}

const iosConfig = `hostname r1
service password-encryption
ip http server
ip ssh version 2
interface GigabitEthernet1
 description WAN
 no ip proxy-arp
!
interface GigabitEthernet2
 description LAN
 ip proxy-arp
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
router bgp 65000
 address-family ipv4
  neighbor 10.0.0.2 activate
 exit-address-family
!
banner motd ^C
Authorized access only
transport input telnet
^C
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class MGMT in
 transport input ssh
line vty 5 15
 transport input telnet ssh
end
`

const junosConfig = `set system services ssh protocol-version v2
set system services telnet
set system services netconf ssh
set snmp community FAKE authorization read-only
deactivate system services telnet
`

const srlConfig = `set / system json-rpc-server admin-state enable
set /system/json-rpc-server/network-instance/mgmt/http/admin-state enable
set /system ntp admin-state enable
`

const sonicConfig = `{
  "DEVICE_METADATA": {"localhost": {"hostname": "leaf1"}},
  "ACL_TABLE": {"SSH_ONLY": {"ports": ["Ethernet0", "Ethernet4"], "services": ["SSH"], "type": "CTRLPLANE"}},
  "FEATURE": {"telemetry": {"state": "enabled"}}
}`

func TestPredicateVerdicts(t *testing.T) {
	ios := parse(t, cfgparse.DialectIOS, iosConfig)
	junos := parse(t, cfgparse.DialectJunosSet, junosConfig)
	srl := parse(t, cfgparse.DialectSRLinux, srlConfig)
	sonic := parse(t, cfgparse.DialectSONiC, sonicConfig)
	e := newEval(t, Options{})

	cases := []struct {
		name string
		tree *cfgparse.Tree
		rule string
		want Verdict
	}{
		// present / absent
		{"present pass", ios, `{"present":{"pattern":"^ip ssh version 2$"}}`, VerdictPass},
		{"present fail", ios, `{"present":{"pattern":"^aaa new-model$"}}`, VerdictFail},
		{"absent fail", ios, `{"absent":{"pattern":"^ip http server$"}}`, VerdictFail},
		{"absent pass", ios, `{"absent":{"pattern":"^service tcp-small-servers"}}`, VerdictPass},
		{"present any depth", ios, `{"present":{"pattern":"^no ip proxy-arp$"}}`, VerdictPass},
		{"present top_level excludes children", ios, `{"present":{"pattern":"^no ip proxy-arp$","top_level":true}}`, VerdictFail},
		{"banner text is not a statement", ios, `{"absent":{"pattern":"transport input telnet$"}}`, VerdictPass},
		{"banner header is the kind only", ios, `{"absent":{"pattern":"Authorized"}}`, VerdictPass},

		// block every / any / has / lacks / if_none
		{"every has fail", ios, `{"block":{"header":"^interface GigabitEthernet","has":"^no ip proxy-arp$"}}`, VerdictFail},
		{"any has pass", ios, `{"block":{"header":"^interface GigabitEthernet","has":"^no ip proxy-arp$","match":"any"}}`, VerdictPass},
		{"every lacks fail", ios, `{"block":{"header":"^line vty","lacks":"\\btelnet\\b"}}`, VerdictFail},
		{"any lacks pass", ios, `{"block":{"header":"^line vty","lacks":"\\btelnet\\b","match":"any"}}`, VerdictPass},
		{"every has pass", ios, `{"block":{"header":"^line vty","has":"^transport input"}}`, VerdictPass},
		{"every vty access-class fail", ios, `{"block":{"header":"^line vty","has":"^access-class \\S+ in\\b"}}`, VerdictFail},
		{"nested descendants are read", ios, `{"block":{"header":"^router bgp","has":"activate$"}}`, VerdictPass},
		{"no block -> not_applicable", ios, `{"block":{"header":"^interface TenGig","has":"x"}}`, VerdictNotApplicable},
		{"no block -> if_none pass", ios, `{"block":{"header":"^interface TenGig","has":"x","if_none":"pass"}}`, VerdictPass},
		{"no block -> if_none fail", ios, `{"block":{"header":"^interface TenGig","has":"x","if_none":"fail"}}`, VerdictFail},
		{"banner block reads its own body", ios, `{"block":{"header":"^banner motd$","has":"(?i)authorized"}}`, VerdictPass},
		{"other blocks cannot read banner text", ios, `{"block":{"header":"^banner motd$","has":"^line"}}`, VerdictFail},
		{"block on set form not assessed", junos, `{"block":{"header":"x","has":"y"}}`, VerdictNotAssessed},

		// path
		{"path on indented not assessed", ios, `{"path":{"prefix":["interface"]}}`, VerdictNotAssessed},
		{"junos path pass", junos, `{"path":{"prefix":["system","services","ssh"],"value":"^protocol-version v2$"}}`, VerdictPass},
		{"junos deactivated path absent", junos, `{"path":{"prefix":["system","services","telnet"]}}`, VerdictFail},
		{"junos deactivated not present", junos, `{"present":{"pattern":"^system services telnet"}}`, VerdictFail},
		{"junos glob", junos, `{"path":{"prefix":["snmp","comm*"],"value":"read-only"}}`, VerdictPass},
		{"srl gnmi spelling path", srl, `{"path":{"prefix":["system","json-rpc-server","network-instance","*","http","admin-state"],"value":"^enable$"}}`, VerdictPass},
		{"srl glued spelling", srl, `{"present":{"pattern":"^system ntp admin-state enable$"}}`, VerdictPass},
		{"sonic list element", sonic, `{"path":{"prefix":["ACL_TABLE","*","ports"],"value":"^Ethernet4$"}}`, VerdictPass},
		{"sonic services", sonic, `{"path":{"prefix":["ACL_TABLE","*","services"],"value":"^SSH$"}}`, VerdictPass},
		{"sonic value mismatch", sonic, `{"path":{"prefix":["FEATURE","telemetry","state"],"value":"^disabled$"}}`, VerdictFail},
		{"sonic present on Text", sonic, `{"present":{"pattern":"^DEVICE_METADATA localhost hostname "}}`, VerdictPass},

		// not / all / any and the tri-state algebra
		{"not pass->fail", ios, `{"not":{"present":{"pattern":"^ip http server$"}}}`, VerdictFail},
		{"not fail->pass", ios, `{"not":{"present":{"pattern":"^telnet"}}}`, VerdictPass},
		{"not keeps n/a", ios, `{"not":{"block":{"header":"^nothing","has":"x"}}}`, VerdictNotApplicable},
		{"not keeps not_assessed", ios, `{"not":{"path":{"prefix":["x"]}}}`, VerdictNotAssessed},
		{"all pass", ios, `{"all":[{"present":{"pattern":"^hostname"}},{"present":{"pattern":"^ip ssh"}}]}`, VerdictPass},
		{"all fail wins over not_assessed", ios, `{"all":[{"path":{"prefix":["x"]}},{"present":{"pattern":"^nope"}}]}`, VerdictFail},
		{"all not_assessed over pass", ios, `{"all":[{"path":{"prefix":["x"]}},{"present":{"pattern":"^hostname"}}]}`, VerdictNotAssessed},
		{"all pass over n/a", ios, `{"all":[{"block":{"header":"^none","has":"x"}},{"present":{"pattern":"^hostname"}}]}`, VerdictPass},
		{"all n/a", ios, `{"all":[{"block":{"header":"^none","has":"x"}}]}`, VerdictNotApplicable},
		{"any pass wins over not_assessed", ios, `{"any":[{"path":{"prefix":["x"]}},{"present":{"pattern":"^hostname"}}]}`, VerdictPass},
		{"any not_assessed over fail", ios, `{"any":[{"path":{"prefix":["x"]}},{"present":{"pattern":"^nope"}}]}`, VerdictNotAssessed},
		{"any fail", ios, `{"any":[{"present":{"pattern":"^nope"}},{"present":{"pattern":"^nada"}}]}`, VerdictFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := compile(t, `{"id":"t","assert":`+tc.rule+`}`)
			res := e.Evaluate(r, tc.tree)
			if res.Verdict != tc.want {
				t.Fatalf("verdict %s (%s), want %s", res.Verdict, res.Reason, tc.want)
			}
			if res.RuleID != "t" || res.Reason == "" {
				t.Errorf("result missing id/reason: %+v", res)
			}
		})
	}
}

func TestAppliesWhen(t *testing.T) {
	ios := parse(t, cfgparse.DialectIOS, iosConfig)
	e := newEval(t, Options{})
	cases := []struct {
		name, rule string
		want       Verdict
	}{
		{"precondition met, assertion fails",
			`{"id":"t","applies_when":{"present":{"pattern":"^ip http server$"}},"assert":{"present":{"pattern":"^ip http access-class"}}}`, VerdictFail},
		{"precondition met, assertion holds",
			`{"id":"t","applies_when":{"present":{"pattern":"^ip http server$"}},"assert":{"present":{"pattern":"^ip ssh version 2$"}}}`, VerdictPass},
		{"precondition not met",
			`{"id":"t","applies_when":{"present":{"pattern":"^ip http secure-server$"}},"assert":{"present":{"pattern":"^nope"}}}`, VerdictNotApplicable},
		{"precondition n/a",
			`{"id":"t","applies_when":{"block":{"header":"^none","has":"x"}},"assert":{"present":{"pattern":"^nope"}}}`, VerdictNotApplicable},
		{"precondition not assessed",
			`{"id":"t","applies_when":{"path":{"prefix":["x"]}},"assert":{"present":{"pattern":"^hostname"}}}`, VerdictNotAssessed},
	}
	for _, tc := range cases {
		res := e.Evaluate(compile(t, tc.rule), ios)
		if res.Verdict != tc.want {
			t.Errorf("%s: %s (%s), want %s", tc.name, res.Verdict, res.Reason, tc.want)
		}
		if tc.want == VerdictNotApplicable && len(res.Evidence) != 0 {
			t.Errorf("%s: not_applicable carries evidence %v", tc.name, res.Evidence)
		}
	}
}

func TestDialectScopeAndNilInputs(t *testing.T) {
	ios := parse(t, cfgparse.DialectIOS, iosConfig)
	e := newEval(t, Options{})
	r := compile(t, `{"id":"j","dialects":["junos-display-set"],"assert":{"path":{"prefix":["system"]}}}`)
	if res := e.Evaluate(r, ios); res.Verdict != VerdictNotApplicable || !strings.Contains(res.Reason, "cisco-ios") {
		t.Errorf("out-of-scope dialect: %+v", res)
	}
	if res := e.Evaluate(r, nil); res.Verdict != VerdictNotAssessed {
		t.Errorf("nil tree: %+v", res)
	}
	if res := e.Evaluate(nil, ios); res.Verdict != VerdictNotAssessed {
		t.Errorf("nil rule: %+v", res)
	}
	if _, err := NewEvaluator(nil, Options{}); !errors.Is(err, ErrNoRedactor) {
		t.Errorf("nil redactor: %v", err)
	}
	all := e.EvaluateAll([]*Rule{r, compile(t, `{"id":"h","assert":{"present":{"pattern":"^hostname"}}}`)}, ios)
	if len(all) != 2 || all[1].Verdict != VerdictPass {
		t.Errorf("EvaluateAll = %+v", all)
	}
}

func TestEvidenceLinesAndCaps(t *testing.T) {
	ios := parse(t, cfgparse.DialectIOS, iosConfig)
	e := newEval(t, Options{})
	res := e.Evaluate(compile(t, `{"id":"t","assert":{"block":{"header":"^interface GigabitEthernet","has":"^no ip proxy-arp$"}}}`), ios)
	if res.Verdict != VerdictFail || len(res.Evidence) != 1 || res.Evidence[0].Line != 9 ||
		res.Evidence[0].Text != "interface GigabitEthernet2" {
		t.Fatalf("block fail evidence = %+v", res)
	}
	res = e.Evaluate(compile(t, `{"id":"t","assert":{"block":{"header":"^line vty","lacks":"telnet"}}}`), ios)
	if len(res.Evidence) != 2 || res.Evidence[0].Line != 30 || res.Evidence[1].Line != 31 ||
		res.Evidence[1].Text != "transport input telnet ssh" {
		t.Fatalf("lacks evidence = %+v", res.Evidence)
	}

	var b strings.Builder
	b.WriteString("hostname r\n")
	for i := 0; i < 50; i++ {
		b.WriteString("ip route 10.0.0.0 255.0.0.0 192.0.2.1 name " + strings.Repeat("n", 400) + "\n")
	}
	big := parse(t, cfgparse.DialectIOS, b.String())
	small := newEval(t, Options{MaxEvidence: 3})
	res = small.Evaluate(compile(t, `{"id":"t","assert":{"absent":{"pattern":"^ip route"}}}`), big)
	if res.Verdict != VerdictFail || len(res.Evidence) != 3 {
		t.Fatalf("evidence cap: %d", len(res.Evidence))
	}
	for _, ev := range res.Evidence {
		if len(ev.Text) > MaxEvidenceText || !strings.HasSuffix(ev.Text, "…") {
			t.Errorf("evidence not truncated: %d bytes", len(ev.Text))
		}
	}
}

func TestEvaluatorIsConcurrencySafe(t *testing.T) {
	ios := parse(t, cfgparse.DialectIOS, iosConfig)
	e := newEval(t, Options{})
	r := compile(t, `{"id":"t","assert":{"all":[{"block":{"header":"^line vty","has":"ssh"}},{"absent":{"pattern":"^ip http server"}}]}}`)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if res := e.Evaluate(r, ios); res.Verdict != VerdictFail {
					t.Errorf("verdict %s", res.Verdict)
					return
				}
			}
		}()
	}
	wg.Wait()
}
