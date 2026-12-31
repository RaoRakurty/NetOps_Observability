// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// The published CISCO-SDWAN-BFD-MIB (github.com/cisco/cisco-mibs, sdwan/device) numbers
// the objects of ciscoSdwanBfdStateChange in two ways, and lists some of them twice.
// No capture of a real device exists: these packets are built from the published files.
const cedgeBFD = "1.3.6.1.4.1.9.9.1002"

var cedgeBFDLayouts = map[string][]string{
	"17.9":                                {"2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14"},
	"17.12 to 17.18, first definitions":   {"2", "3", "4", "17", "6", "7", "8", "9", "10", "11", "12", "13", "14", "28"},
	"17.12 to 17.18, the second ones":     {"2", "3", "4", "17", "6", "7", "20", "9", "23", "24", "12", "13", "14", "28"},
	"26.1":                                {"2", "3", "4", "16", "5", "6", "7", "8", "9", "10", "11", "12", "13", "22"},
	"a release that nobody published yet": {"2", "3", "4", "31", "32", "33", "34", "35", "36", "37", "38", "39", "40", "41"},
}

func cedgeBFDValues(state, reason int, address func(string) []byte) [][]byte {
	return [][]byte{
		berInt(2), address("192.0.2.1"), address("198.51.100.9"), berInt(2), berInt(12346), berInt(12366),
		address("10.0.0.1"), berOctets("biz-internet"), address("65.66.67.68"), berOctets("mpls"),
		berInt(state), berInt(0), berInt(reason), berInt(0),
	}
}

func fourOctets(a string) []byte { return berOctets(string(netip.MustParseAddr(a).AsSlice())) }

func cedgeBFDTrap(t *testing.T, arcs []string, values [][]byte) *TrapEvent {
	t.Helper()
	var bindings []tvb
	for i, a := range arcs {
		bindings = append(bindings, tvb{cedgeBFD + ".2." + a + ".0", values[i]})
	}
	return decodeForTest(t, buildTrapV2c(t, cedgeBFD+".0.1", bindings...))
}

func TestTrapOrder_OneTunnelFromEveryNumbering(t *testing.T) {
	asText := func(a string) []byte { return berOctets(a) }
	for layout, arcs := range cedgeBFDLayouts {
		for form, address := range map[string]func(string) []byte{"octets": fourOctets, "text": asText} {
			t.Run(layout+", addresses as "+form, func(t *testing.T) {
				ev := cedgeBFDTrap(t, arcs, cedgeBFDValues(1, 5, address))
				for field, want := range map[string]string{
					"local_system_ip": "10.0.0.1", "local_color": "biz-internet",
					"remote_system_ip": "65.66.67.68", "remote_color": "mpls",
					"new_state": "down", "flap_reason": "controlDetectionTimeExpired",
				} {
					if ev.Fields[field] != want {
						t.Errorf("%s = %q, want %q", field, ev.Fields[field], want)
					}
				}
				if ev.EventState != "raise" || ev.Severity != "err" || ev.NativeSeverityText != "major" || ev.NativeSeverityCode == nil || *ev.NativeSeverityCode != 2 {
					t.Errorf("state %q, severity %q, native %q", ev.EventState, ev.Severity, ev.NativeSeverityText)
				}
				if !strings.Contains(ev.Title, "went down") {
					t.Errorf("title %q", ev.Title)
				}
			})
		}
	}
}

func TestTrapOrder_ATunnelThatComesBackIsAClear(t *testing.T) {
	ev := cedgeBFDTrap(t, cedgeBFDLayouts["26.1"], cedgeBFDValues(0, 3, fourOctets))
	if ev.EventState != "clear" || ev.Severity != trapClearSeverity || ev.Fields["new_state"] != "up" {
		t.Fatalf("state %q, severity %q, fields %v", ev.EventState, ev.Severity, ev.Fields)
	}
}

func TestTrapOrder_TheVarbindsKeepTheirNumbersAndGainTheirNames(t *testing.T) {
	ev := cedgeBFDTrap(t, cedgeBFDLayouts["26.1"], cedgeBFDValues(1, 7, fourOctets))
	seen := map[string]TrapVarbind{}
	for _, vb := range ev.Varbinds {
		seen[vb.Name] = vb
	}
	if vb := seen["ciscoSdwanBfdLocalSystemIp"]; vb.OID != cedgeBFD+".2.7.0" || vb.Raw != "0x0a000001" || vb.Value != "10.0.0.1" {
		t.Errorf("local system address: %+v", vb)
	}
	if vb := seen["ciscoSdwanBfdFlapReason"]; vb.Raw != "7" || vb.Value != "ondemandIdleTimeout(7)" {
		t.Errorf("reason: %+v", vb)
	}
	if ev.Fields["flap_reason"] != "ondemandIdleTimeout" {
		t.Errorf("reason field %q", ev.Fields["flap_reason"])
	}
}

// A trap that does not fit the order claims nothing: no field, no state, no severity.
func TestTrapOrder_WhatDoesNotFitIsNotRead(t *testing.T) {
	arcs := cedgeBFDLayouts["26.1"]
	change := func(f func(v [][]byte)) [][]byte { v := cedgeBFDValues(1, 5, fourOctets); f(v); return v }
	full := cedgeBFDValues(1, 5, fourOctets)
	swapped := append([]string{}, arcs...)
	swapped[1], swapped[3] = swapped[3], swapped[1]
	cases := map[string]struct {
		arcs   []string
		values [][]byte
	}{
		"a value is missing in the middle":  {append(append([]string{}, arcs[:6]...), arcs[7:]...), append(full[:6:6], full[7:]...)},
		"too few values":                    {arcs[:12], change(func([][]byte) {})},
		"a colour where an address belongs": {arcs, change(func(v [][]byte) { v[6] = berOctets("biz-internet") })},
		"an address where a colour belongs": {arcs, change(func(v [][]byte) { v[7] = fourOctets("10.0.0.7") })},
		"a number where a colour belongs":   {arcs, change(func(v [][]byte) { v[9] = berInt(3) })},
		"text where the state belongs":      {arcs, change(func(v [][]byte) { v[10] = berOctets("down") })},
		"a fixed object at another place":   {swapped, change(func([][]byte) {})},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ev := cedgeBFDTrap(t, c.arcs, c.values)
			if len(ev.Fields) != 0 || ev.EventState != "point" || ev.NativeSeverityText != "" || ev.Severity == "err" {
				t.Fatalf("fields %v, state %q, native %q, severity %q", ev.Fields, ev.EventState, ev.NativeSeverityText, ev.Severity)
			}
		})
	}
}

func TestTrapOrder_AReasonWithoutAWordKeepsItsNumber(t *testing.T) {
	ev := cedgeBFDTrap(t, cedgeBFDLayouts["26.1"], cedgeBFDValues(1, 12, fourOctets))
	if ev.Fields["flap_reason"] != "code(12)" || ev.EventState != "raise" {
		t.Fatalf("fields %v, state %q", ev.Fields, ev.EventState)
	}
}

func TestTrapOrder_BindingsOfOtherModulesHaveNoPlace(t *testing.T) {
	var bindings []tvb
	for i, a := range cedgeBFDLayouts["17.9"] {
		bindings = append(bindings, tvb{cedgeBFD + ".2." + a + ".0", cedgeBFDValues(1, 5, fourOctets)[i]})
	}
	bindings = append(bindings, tvb{"1.3.6.1.6.3.18.1.3.0", fourOctets("192.0.2.77")}) // a proxy appends the agent's address
	if ev := decodeForTest(t, buildTrapV2c(t, cedgeBFD+".0.1", bindings...)); ev.Fields["remote_color"] != "mpls" {
		t.Fatalf("fields %v", ev.Fields)
	}
}

// The controller's address in the traps of a cEdge is four octets, which the index
// knows only as octets. Unread, a lost controller could not be named.
func TestTrapAddressRole_TheControllerIsNamed(t *testing.T) {
	for oid, trap := range map[string]string{
		"1.3.6.1.4.1.9.9.1006.2.5.0": "1.3.6.1.4.1.9.9.1006.0.1",
		"1.3.6.1.4.1.9.9.1003.2.5.0": "1.3.6.1.4.1.9.9.1003.0.2",
	} {
		for _, value := range [][]byte{fourOctets("10.0.1.1"), berOctets("10.0.1.1")} {
			ev := decodeForTest(t, buildTrapV2c(t, trap, tvb{oid, value}))
			if got := ev.Varbinds[len(ev.Varbinds)-1]; got.Value != "10.0.1.1" || got.Raw == "" {
				t.Errorf("%s: %+v", oid, got)
			}
		}
	}
}

func TestCompileTrapPack_RefusesAnOrderItCouldNotRead(t *testing.T) {
	row := func(state, order string) string {
		return `{"schema":1,"pack":"x","source":"s","objects":{},"notifications":{"1.2.0.1":{"name":"n","fidelity":"doc_claimed",` +
			`"state_field":"` + state + `","raise":["down"],"clear":["up"],"order":[` + order + `]}}}`
	}
	good := `{"name":"s","type":"number","field":"state","codes":{"1":"down","0":"up"}}`
	if _, err := compileTrapPackData([]byte(row("state", good))); err != nil {
		t.Fatalf("a good row: %v", err)
	}
	for name, bad := range map[string]string{
		"no such type":             row("state", good+`,{"name":"x","type":"colour"}`),
		"no name":                  row("state", good+`,{"type":"text"}`),
		"words for a text":         row("state", good+`,{"name":"x","type":"text","codes":{"1":"a"}}`),
		"severity without words":   row("state", good+`,{"name":"x","type":"number","normalized":{"major":"err"}}`),
		"a gap in the middle":      row("state", `{"name":"x","type":"text","optional":true},`+good),
		"one field twice":          row("state", good+`,{"name":"x","type":"text","field":"state"}`),
		"a state that is no field": row("colour", good),
		"a field with a space":     row("state", good+`,{"name":"x","type":"text","field":"native severity"}`),
	} {
		if _, err := compileTrapPackData([]byte(bad)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// The engine's tests read this file (test_trap_packs_387.py), so the receiver and the
// parser cannot drift apart. CORR_WRITE_FIXTURES=1 writes it anew.
func TestTrapOrder_MatchesTheEngineFixture(t *testing.T) {
	const file = "../../correlation/fixtures/source_parity/trap_cedge_bfd_built_20261231.json"
	got := map[string]map[string]any{}
	for name, v := range map[string][2]int{"timeout": {1, 5}, "idle": {1, 7}, "admin": {1, 1}, "max": {1, 6}, "up": {0, 5}} {
		b, err := json.Marshal(cedgeBFDTrap(t, cedgeBFDLayouts["26.1"], cedgeBFDValues(v[0], v[1], fourOctets)))
		if err != nil {
			t.Fatal(err)
		}
		var ev map[string]any
		if err := json.Unmarshal(b, &ev); err != nil {
			t.Fatal(err)
		}
		got[name] = map[string]any{}
		for _, k := range []string{"trap_oid", "trap_name", "event_type", "event_state", "severity", "severity_native_text", "fields", "varbinds"} {
			got[name][k] = ev[k]
		}
	}
	out, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("CORR_WRITE_FIXTURES") == "1" {
		if err := os.WriteFile(file, append(out, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(out)+"\n" {
		t.Fatalf("the engine's fixture is not what the receiver sends:\n%s", out)
	}
}
