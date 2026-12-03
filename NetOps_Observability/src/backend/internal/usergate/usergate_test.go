// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package usergate

import (
	"encoding/json"
	"strings"
	"testing"
)

// testMask stands in for ai.RedactUsernames (the root test runs the real one).
func testMask(s string) string { return strings.ReplaceAll(s, "fixture-person", "***") }

func TestMaskSearchResponseMasksAccountsAndKeepsTheRest(t *testing.T) {
	raw := []byte(`{"took":3,"hits":{"total":{"value":2},"hits":[
	 {"_index":"netops-syslog-acme","_source":{"message":"%SYS-5-CONFIG_I: Configured from console by fixture-person on vty0","user":"netadmin","audit_user":"ops1","host":"edge-1","mac":"aa:bb:cc:dd:ee:ff","n":42}},
	 {"_index":"netops-syslog-acme","_source":{"message":"interface Gi0/1 up","nested":{"username":"bob","detail":["by fixture-person"]}}}
	]},"aggregations":{"sev":{"buckets":[]}}}`)
	out, err := MaskSearchResponse(raw, testMask)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, bad := range []string{"fixture-person", "netadmin", "ops1", `"bob"`} {
		if strings.Contains(s, bad) {
			t.Errorf("%q survived: %s", bad, s)
		}
	}
	for _, keep := range []string{"edge-1", "aa:bb:cc:dd:ee:ff", "interface Gi0/1 up", `"n":42`, "on vty0", `"took":3`, `"aggregations"`} {
		if !strings.Contains(s, keep) {
			t.Errorf("lost %q: %s", keep, s)
		}
	}
	var check map[string]any
	if err := json.Unmarshal(out, &check); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	// Idempotent, and a document with nothing to mask is byte-identical.
	again, err := MaskSearchResponse(out, testMask)
	if err != nil || string(again) != s {
		t.Fatalf("not idempotent: %v\n%s\n%s", err, s, again)
	}
	plain := []byte(`{"hits":{"hits":[{"_source":{"message":"link up"}}]}}`)
	if got, _ := MaskSearchResponse(plain, testMask); string(got) != string(plain) {
		t.Fatalf("an untouched answer was rewritten: %s", got)
	}
}

// Fail closed: an answer or a document that cannot be parsed is an error, and
// a missing masker is refused.
func TestMaskFailsClosed(t *testing.T) {
	if _, err := MaskSearchResponse([]byte(`not json`), testMask); err == nil {
		t.Error("an unparseable answer was relayed")
	}
	if _, err := MaskSearchResponse([]byte(`{"hits":{"hits":"x"}}`), testMask); err == nil {
		t.Error("a malformed hits list was relayed")
	}
	if _, err := MaskSource(json.RawMessage(`{`), testMask); err == nil {
		t.Error("an unparseable document was relayed")
	}
	if _, err := MaskSource(json.RawMessage(`{}`), nil); err == nil {
		t.Error("masking without a masker was allowed")
	}
}
