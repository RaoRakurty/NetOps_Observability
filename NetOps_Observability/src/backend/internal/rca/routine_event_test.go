// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"strings"
	"testing"
)

// One fault per part of the network, as a collector reports it, with the message that ends it.
var faultsByDomain = []struct{ name, kind, clear, modality, etype, entity string }{
	{"link", "link_state_change", "link_state_change_clear", "control_plane", "interface", "r1:Gi0/1"},
	{"interface errors", "if_errors", "if_errors_clear", "device_telemetry", "interface", "r1:Gi0/1"},
	{"OSPF", "ospf_adjacency_change", "ospf_adjacency_change_clear", "control_plane", "device", "r1"},
	{"IS-IS", "isis_adjacency_change", "isis_adjacency_change_clear", "control_plane", "device", "r1"},
	{"BGP", "bgp_adjacency_change", "bgp_adjacency_change_clear", "control_plane", "device", "r1"},
	{"VXLAN", "vtep_state_change", "vtep_state_change_clear", "control_plane", "device", "r1"},
	{"SD-WAN controller", "controller_control_connection_loss", "controller_control_connection_loss_clear", "management_plane", "device", "r1"},
	{"wireless", "wireless_ap_down", "wireless_ap_down_clear", "device_telemetry", "device", "ap1"},
}

// A login never takes the headline from a fault: not when it comes first, not when it is
// newer, and not after the fault has recovered. It adds no step and changes no claim.
func TestARoutineEventNeverTakesTheHeadline(t *testing.T) {
	for _, f := range faultsByDomain {
		for _, recovered := range []bool{false, true} {
			fault := testSig(f.kind, f.modality, "o-1", f.etype, f.entity, "high", "2026-07-12 18:10:00", true, map[string]any{"signal_id": "fault"})
			sigs := []map[string]any{fault}
			if recovered {
				sigs = append(sigs, testSig(f.clear, f.modality, "o-1", f.etype, f.entity, "info", "2026-07-12 18:14:00", false, map[string]any{"signal_id": "end"}))
			}
			device, _, _ := strings.Cut(f.entity, ":")
			read := func(extra ...map[string]any) string {
				rep := buildTestReport(t, testMeta("closed", "undetermined", "undetermined", ospfOptionalOnly()), append(append([]map[string]any{}, sigs...), extra...))
				return fmt.Sprint("headline: ", rep.Brief.Headline.Text, "\ntitle: ", rep.Title, "\nclaims: ", rep.Claims.Fault.State, rep.Claims.RootCause.State, rep.Claims.Recovery.State,
					"\nsteps: ", rep.Actions, "\nnext: ", rep.Brief.Next.Text)
			}
			alone := read()
			for when, at := range map[string]string{"before": "2026-07-12 18:09:00", "after": "2026-07-12 18:16:00"} {
				login := testSig("login_activity", "management_plane", "ctl-1", "device", device, "info", at, true, map[string]any{"signal_id": "login"})
				if got := read(login); got != alone {
					t.Errorf("%s, recovered %v, login %s:\n%s\nwithout the login:\n%s", f.name, recovered, when, got, alone)
				}
			}
			if f.name != "OSPF" && strings.Contains(alone, "OSPF") {
				t.Errorf("%s: a step for OSPF without any OSPF event:\n%s", f.name, alone)
			}
		}
	}
}
