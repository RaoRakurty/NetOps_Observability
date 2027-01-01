// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// outageGolden is what this connector hands to the engine for invented outages. The engine's own test
// (src/correlation/test_two_routes_sdwan.py) reads the same file and must find the cause in it, so
// neither side can change the form of an event alone. UPDATE_GOLDEN=1 writes it.
const outageGolden = "../testdata/vmanage_outage.golden.json"

type vmTestEvent struct {
	ID       string `json:"id"`
	Name     string `json:"eventname"`
	Part     string `json:"component"`
	Severity string `json:"severity_level"`
	At       string `json:"entry_time"`
	SystemIP string `json:"system_ip"`
	Type     string `json:"device_type"`
	Details  string `json:"details"`
}

// vmBFDReport is one report as vManage 20.6 gives it (recorded shape: vmanage_kinds_test.go).
func vmBFDReport(n int, near, far, color, state, reason string) vmTestEvent {
	return vmTestEvent{ID: fmt.Sprintf("e%d", n), Name: "bfd-state-change", Part: "BFD", Severity: "major",
		At: fmt.Sprint(1767322800000 + int64(n)*100), SystemIP: near, Type: "vedge",
		Details: fmt.Sprintf("host-name=%s; src-ip=192.0.2.1; dst-ip=192.0.2.2; proto=ipsec; src-port=12346; dst-port=12346; local-system-ip=%s; local-color=%s; remote-system-ip=%s; remote-color=%s; new-state=%s; deleted=false; flap-reason=%s", near, near, color, far, color, state, reason)}
}

func vmControlReport(n int, near, role, farRole, far, nearColor, farColor string) vmTestEvent {
	return vmTestEvent{ID: fmt.Sprintf("c%d", n), Name: "control-connection-state-change", Part: "Control", Severity: "major",
		At: fmt.Sprint(1767322800000 + int64(n)*100), SystemIP: near, Type: role,
		Details: fmt.Sprintf("host-name=%s; personality=%s; peer-type=%s; peer-system-ip=%s; peer-vmanage-system-ip=0.0.0.0; public-ip=192.0.2.9; public-port=12346; src-color=%s; remote-color=%s; uptime=0:00:10:00; new-state=down", near, role, farRole, far, nearColor, farColor)}
}

func vmReports(t *testing.T, rows []vmTestEvent) []ControllerEvent {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"data": rows})
	if err != nil {
		t.Fatal(err)
	}
	b, err := vmanageEventsTransform("t1", "int-1", raw, nil)
	if err != nil || len(b.Events) != len(rows) {
		t.Fatalf("%d events of %d: %v", len(b.Events), len(rows), err)
	}
	return b.Events
}

func TestVManageOutageGolden(t *testing.T) {
	edges := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}
	outage := func(state, reason string, lost func(near, far, color string) bool) []ControllerEvent {
		var rows []vmTestEvent
		for _, near := range edges {
			for _, far := range edges {
				for _, color := range []string{"biz-internet", "mpls"} {
					if near != far && lost(near, far, color) {
						rows = append(rows, vmBFDReport(len(rows), near, far, color, state, reason))
					}
				}
			}
		}
		return vmReports(t, rows)
	}
	got := map[string][]ControllerEvent{
		"a transport everywhere": outage("down", "timeout", func(_, _, c string) bool { return c == "biz-internet" }),
		"a transport at one site": outage("down", "timeout", func(near, far, c string) bool {
			return c == "biz-internet" && (near == "10.0.0.1" || far == "10.0.0.1")
		}),
		"a dead edge":         outage("down", "timeout", func(near, far, _ string) bool { return near != "10.0.0.4" && far == "10.0.0.4" }),
		"back again":          outage("up", "na", func(_, _, c string) bool { return c == "biz-internet" }),
		"switched off":        outage("admin-down", "na", func(_, _, c string) bool { return c == "biz-internet" }),
		"idle, built on need": outage("down", "ondemand-idle-timeout-delete", func(_, _, c string) bool { return c == "biz-internet" }),
	}
	// A controller that every edge loses, on both circuits. The edges say so, or the controller does before
	// it goes; both forms are recorded (control_session_test.go).
	const lostController = "10.0.9.1"
	byEdge, byController := []vmTestEvent{}, []vmTestEvent{}
	for _, edge := range edges {
		for _, color := range []string{"biz-internet", "mpls"} {
			byEdge = append(byEdge, vmControlReport(len(byEdge), edge, "vedge", "vsmart", lostController, color, "default"))
			byController = append(byController, vmControlReport(len(byController), lostController, "vsmart", "vedge", edge, "default", color))
		}
	}
	got["a dead controller"], got["a dead controller, by its own word"] = vmReports(t, byEdge), vmReports(t, byController)
	for _, evs := range got {
		for i := range evs {
			evs[i].IngestTime = time.Time{}
		}
	}
	now, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	now = append(now, '\n')
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(outageGolden, now, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	was, err := os.ReadFile(outageGolden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(was, now) {
		t.Errorf("the events for the engine changed; compare %s after UPDATE_GOLDEN=1", outageGolden)
	}
}

func TestVManageBFDReportNamesItsTunnel(t *testing.T) {
	const near, far = "10.0.0.2", "10.0.0.1"
	polled, err := vmanageBFDTransform("t1", "int-1", []byte(`{"data":[{"vdevice-name":"10.0.0.1","system-ip":"10.0.0.2","local-color":"mpls","color":"mpls","state":"up"}]}`))
	if err != nil || len(polled.States) != 1 || polled.States[0].TunnelID == "" {
		t.Fatalf("polled: %v %+v", err, polled.States)
	}
	for _, c := range []struct{ state, reason, kind, sev string }{
		{"down", "timeout", "controller_bfd_down", "high"},
		{"down", "bfd-deleted", "controller_bfd_down", "high"}, // also deleted when its circuit is withdrawn after a loss
		{"up", "na", "controller_bfd_down_clear", "info"},
		{"admin-down", "na", kindBFDAdminDown, "info"},
		{"down", "ondemand-idle-timeout-delete", kindBFDAdminDown, "info"},
		{"init", "na", kindControllerActivity, "info"},
	} {
		e := vmReports(t, []vmTestEvent{vmBFDReport(1, near, far, "mpls", c.state, c.reason)})[0]
		if e.NormalizedEventType != c.kind || e.Severity != c.sev {
			t.Errorf("%s/%s: %s %s, want %s %s", c.state, c.reason, e.NormalizedEventType, e.Severity, c.kind, c.sev)
		}
		// The same tunnel as the polled session, told from its other end.
		if e.TunnelID != polled.States[0].TunnelID || e.PeerID != far || e.CorrelationHints["tunnel_scheme"] != "tloc_pair" {
			t.Errorf("%s: tunnel %q peer %q hints %v", c.state, e.TunnelID, e.PeerID, e.CorrelationHints)
		}
	}
	// Half a name is no name: the event stays with its device, as before.
	half := vmBFDReport(1, near, far, "mpls", "down", "timeout")
	half.Details = strings.Replace(half.Details, "remote-color=mpls", "remote-color=", 1)
	if e := vmReports(t, []vmTestEvent{half})[0]; e.TunnelID != "" || e.CorrelationHints["tunnel_scheme"] != "" || e.NormalizedEventType != "controller_bfd_down" {
		t.Errorf("half a name: %+v", e)
	}
}
