// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgpredicate_test

import (
	"encoding/json"
	"strings"
	"testing"

	"netops/backend/internal/cfgparse"
	"netops/backend/internal/cfgpredicate"
	"netops/backend/internal/configstore"
)

// configstoreRedactor is the adapter a consumer wires in: cfgparse's grammar
// → configstore's vendor family → the shipped per-vendor secret-line rules.
// (It lives in the test so this package stays free of configstore's
// capture/storage dependencies.)
func configstoreRedactor(d cfgparse.Dialect, line string) string {
	var v configstore.Vendor
	switch d {
	case cfgparse.DialectIOS, cfgparse.DialectViptela:
		v = configstore.VendorCisco
	case cfgparse.DialectEOS:
		v = configstore.VendorArista
	case cfgparse.DialectJunosSet:
		v = configstore.VendorJuniper
	case cfgparse.DialectSROS:
		v = configstore.VendorNokia
	case cfgparse.DialectSRLinux:
		v = configstore.VendorSRLinux
	}
	return configstore.RedactLine(v, line)
}

func evaluate(t *testing.T, d cfgparse.Dialect, cfg, rule string) cfgpredicate.Result {
	t.Helper()
	tree, err := cfgparse.Parse(d, cfg, cfgparse.Limits{})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	r, err := cfgpredicate.Compile([]byte(rule))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	e, err := cfgpredicate.NewEvaluator(configstoreRedactor, cfgpredicate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return e.Evaluate(r, tree)
}

// assertMasked fails if any secret appears anywhere in the serialized result —
// evidence text, reason, anything — and requires the mask to be present.
func assertMasked(t *testing.T, res cfgpredicate.Result, secrets ...string) {
	t.Helper()
	if len(res.Evidence) == 0 {
		t.Fatalf("no evidence to inspect: %+v", res)
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(string(b), s) {
			t.Errorf("secret %q leaked in result: %s", s, b)
		}
	}
	if !strings.Contains(string(b), cfgpredicate.Mask) {
		t.Errorf("no mask in result: %s", b)
	}
}

func TestEvidenceIsRedacted(t *testing.T) {
	ios := "hostname r1\n" +
		"enable secret 5 $1$FAKE$TopSecretEnableHashValue\n" +
		"username ops privilege 15 secret 9 $9$FAKE$TopSecretUserHash\n" +
		"snmp-server community TopSecretCommunity RO\n" +
		"snmp-server host 192.0.2.9 version 2c TopSecretTrapCommunity\n" +
		"tacacs-server key 7 TopSecretTacacsKey\n" +
		"line vty 0 4\n password 7 TopSecretLinePw\n transport input telnet\n"

	cases := []struct {
		name, rule string
		secrets    []string
	}{
		{"snmp community", `{"id":"t","assert":{"absent":{"pattern":"^snmp-server (community|host)"}}}`,
			[]string{"TopSecretCommunity", "TopSecretTrapCommunity"}},
		{"enable secret", `{"id":"t","assert":{"absent":{"pattern":"^enable secret"}}}`, []string{"TopSecretEnableHashValue"}},
		{"username secret", `{"id":"t","assert":{"present":{"pattern":"^username"}}}`, []string{"TopSecretUserHash"}},
		{"aaa key", `{"id":"t","assert":{"absent":{"pattern":"^tacacs-server key"}}}`, []string{"TopSecretTacacsKey"}},
		// A block failure surfaces the header; a lacks failure the child line —
		// here the decisive line sits next to a password in the same block.
		{"line password via block", `{"id":"t","assert":{"block":{"header":"^line vty","has":"^password"}}}`, []string{"TopSecretLinePw"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := evaluate(t, cfgparse.DialectIOS, ios, tc.rule)
			assertMasked(t, res, tc.secrets...)
		})
	}
}

func TestEvidenceRedactedAcrossDialects(t *testing.T) {
	junos := "set system root-authentication encrypted-password \"$6$FAKE$TopSecretJunosHash\"\n" +
		"set snmp community TopSecretJunosCommunity authorization read-only\n"
	res := evaluate(t, cfgparse.DialectJunosSet, junos,
		`{"id":"t","assert":{"absent":{"pattern":"^(system root-authentication|snmp community)"}}}`)
	assertMasked(t, res, "TopSecretJunosHash", "TopSecretJunosCommunity")

	srl := "set / system aaa authentication admin-user password $y$j9T$TopSecretSRLHash\n" +
		"set / system snmp access-group G community-entry E community $aes1$TopSecretSRLCipher=\n"
	res = evaluate(t, cfgparse.DialectSRLinux, srl, `{"id":"t","assert":{"absent":{"pattern":"^system (aaa|snmp)"}}}`)
	assertMasked(t, res, "TopSecretSRLHash", "TopSecretSRLCipher")

	// SONiC: no redactor in the tree knows config_db, so the built-in masks
	// must catch the TACACS passkey and the community name (a KEY, not a value).
	sonic := `{"DEVICE_METADATA":{"localhost":{"hostname":"x"}},` +
		`"TACPLUS_SERVER":{"192.0.2.7":{"passkey":"priv-secret-424242","tcp_port":"49"}},` +
		`"SNMP_COMMUNITY":{"TopSecretSonicCommunity":{"TYPE":"RO"}}}`
	res = evaluate(t, cfgparse.DialectSONiC, sonic,
		`{"id":"t","assert":{"not":{"any":[{"path":{"prefix":["TACPLUS_SERVER"]}},{"path":{"prefix":["SNMP_COMMUNITY"]}}]}}}`)
	assertMasked(t, res, "priv-secret-424242", "TopSecretSonicCommunity")

	// Key material is masked by shape whatever introduced it.
	pem := "hostname r1\ncrypto pki certificate chain TP\n certificate self-signed 01\n  3082022B 30820194 A0030201 02020101 300D0609 2A864886 F70D0101\n  quit\n"
	res = evaluate(t, cfgparse.DialectIOS, pem, `{"id":"t","assert":{"absent":{"pattern":"^30820"}}}`)
	assertMasked(t, res, "3082022B", "F70D0101")
}

// TestReasonNeverQuotesConfig: Reason is composed of fixed phrases and counts.
func TestReasonNeverQuotesConfig(t *testing.T) {
	cfg := "hostname TopSecretHostnameToken\nsnmp-server community TopSecretCommunity RO\n"
	for _, rule := range []string{
		`{"id":"t","assert":{"absent":{"pattern":"TopSecret"}}}`,
		`{"id":"t","assert":{"present":{"pattern":"^nope"}}}`,
		`{"id":"t","assert":{"block":{"header":"^hostname","has":"x"}}}`,
		`{"id":"t","assert":{"all":[{"absent":{"pattern":"Top"}},{"present":{"pattern":"x"}}]}}`,
	} {
		res := evaluate(t, cfgparse.DialectIOS, cfg, rule)
		if strings.Contains(res.Reason, "TopSecret") {
			t.Errorf("reason quotes the configuration: %q", res.Reason)
		}
	}
}
