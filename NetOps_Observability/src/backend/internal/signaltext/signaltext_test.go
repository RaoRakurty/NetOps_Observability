// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package signaltext

import (
	"encoding/json"
	"strings"
	"testing"
)

const secretLine = "%AAA-3-BADAUTH: login failed user admin password=Hunter2! card 4111111111111111 mail ops@example.com"

func TestStripRemovesTheLineAndKeepsEverythingElse(t *testing.T) {
	raw := `{"facility":"AAA","mnemonic":"BADAUTH","severity":3,"tag":"%AAA-3-BADAUTH","text":"` + secretLine + `","interface":""}`
	out, changed := Strip(raw)
	if !changed {
		t.Fatal("a row with attrs.text must change")
	}
	for _, leak := range []string{"Hunter2", "4111111111111111", "ops@example.com", `"text"`} {
		if strings.Contains(out, leak) {
			t.Fatalf("%q still served: %s", leak, out)
		}
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	for _, k := range []string{"facility", "mnemonic", "severity", "tag", "interface"} {
		if _, ok := got[k]; !ok {
			t.Fatalf("structured key %q lost: %s", k, out)
		}
	}
}

func TestStripRemovesThePortAndControllerMessage(t *testing.T) {
	out, changed := Strip(`{"interface":"Te1/0/1","port_event":"dom_rx_power_low","message":"Rx power low snmp community S3cr3t"}`)
	if !changed || strings.Contains(out, "S3cr3t") || strings.Contains(out, `"message"`) {
		t.Fatalf("port message served: %s (changed=%v)", out, changed)
	}
	if !strings.Contains(out, `"port_event":"dom_rx_power_low"`) {
		t.Fatalf("port_event lost: %s", out)
	}
}

func TestARowWithoutTheKeysIsReturnedByteForByte(t *testing.T) {
	for _, raw := range []string{
		``, `{}`, `{"state":"down","peer":"10.0.0.1"}`,
		`{"reason":"the word text appears in a value"}`, // pre-check false positive
	} {
		out, changed := Strip(raw)
		if changed || out != raw {
			t.Fatalf("%q: changed=%v out=%q", raw, changed, out)
		}
	}
}

func TestAMalformedBlobThatNamesAKeyIsWithheld(t *testing.T) {
	for _, raw := range []string{`{"text":"Hunter2"`, `["text","Hunter2"]`, `null "text"`} {
		out, changed := Strip(raw)
		if !changed || out != "{}" {
			t.Fatalf("%q: changed=%v out=%q, want {} withheld", raw, changed, out)
		}
	}
}

func TestStripRowsHandlesStoredAndDecodedAttrs(t *testing.T) {
	rows := []map[string]any{
		{"kind": "device_alarm", "attrs": `{"tag":"x","text":"Hunter2"}`},
		{"kind": "port_event", "attrs": map[string]any{"interface": "Te1", "message": "Hunter2"}},
		{"kind": "link_state_change", "attrs": `{"state":"down"}`},
		{"kind": "no_attrs"},
	}
	if n := StripRows(rows); n != 2 {
		t.Fatalf("changed %d rows, want 2", n)
	}
	b, _ := json.Marshal(rows)
	if strings.Contains(string(b), "Hunter2") {
		t.Fatalf("secret still in rows: %s", b)
	}
	if rows[2]["attrs"] != `{"state":"down"}` {
		t.Fatalf("clean row rewritten: %v", rows[2]["attrs"])
	}
}

func TestFreeTextKeysIsACopy(t *testing.T) {
	k := FreeTextKeys()
	k[0] = "x"
	if FreeTextKeys()[0] != "text" {
		t.Fatal("FreeTextKeys exposes the package array")
	}
}
