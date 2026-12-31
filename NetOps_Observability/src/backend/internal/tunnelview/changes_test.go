// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tunnelview

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"netops/backend/collectors"
)

var changedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func change(remote, local, far, state string, ago time.Duration) collectors.OverlayChange {
	return collectors.OverlayChange{At: changedAt.Add(-ago), SystemIP: remote, LocalColor: local, RemoteColor: far, State: state}
}

func edgeWith(sysIP string, chs ...collectors.OverlayChange) collectors.OverlayDeviceFacts {
	return collectors.OverlayDeviceFacts{SystemIP: sysIP, Changes: chs}
}

func said(es []Event) []string {
	out := []string{}
	for _, e := range es {
		out = append(out, fmt.Sprintf("%s %s %s %s", e.Device, e.TunnelID, e.State, e.TS[11:19]))
	}
	return out
}

// Both ends give one tunnel the same id, the one the trap and the log line carry.
func TestALossSeenFromBothEndsIsOneTunnel(t *testing.T) {
	in := FoldInput{DevTenant: map[string]string{"e20": "a", "e51": "a"}, Facts: map[string]collectors.OverlayDeviceFacts{
		"e20": edgeWith("10.255.255.20", change("10.255.255.51", "mpls", "mpls", "down", 40*time.Second), change("10.255.255.51", "mpls", "mpls", "up", 9*time.Second)),
		"e51": edgeWith("", change("10.255.255.20", "MPLS ", "mpls", "down", 38*time.Second)), // its own address is told by another device
	}, SystemIPs: map[string]map[string]string{"a": {"10.255.255.51": "e51", "10.255.255.20": "e20"}}}
	got, st := Changes(in, Sent{})
	want := []string{"e20 " + pyTunnelID + " down 03:03:25", "e51 " + pyTunnelID + " down 03:03:27", "e20 " + pyTunnelID + " up 03:03:56"}
	if !reflect.DeepEqual(said(got["a"]), want) || st != (ChangeStats{}) {
		t.Fatalf("got %q %+v", said(got["a"]), st)
	}
	raw, err := json.Marshal(got["a"][0])
	if err != nil {
		t.Fatal(err)
	}
	// src/correlation/test_polled_tunnels.py reads this very record.
	const wire = `{"tenant_id":"a","observer_type":"device","modality_class":"control_plane","collection_path":"snmp_poll","device":"e20",` +
		`"signal_family":"overlay_tunnel","metric":"sdwan_bfd","value":0,"tunnel_id":"10.255.255.20/mpls|10.255.255.51/mpls","state":"down",` +
		`"local_color":"mpls","remote_color":"mpls","remote_system_ip":"10.255.255.51","ts":"2026-01-02T03:03:25Z"}`
	if string(raw) != wire {
		t.Errorf("wire\n got %s\nwant %s", raw, wire)
	}
}

// §3a: two tenants use the same addresses and transports. Each gets its own device's record,
// under the tenant the inventory gives that device.
func TestAChangeBelongsToTheTenantOfItsDevice(t *testing.T) {
	loss := change("10.0.0.2", "mpls", "mpls", "down", time.Second)
	got, st := Changes(FoldInput{DevTenant: map[string]string{"ea": "a", "eb": "b"}, Facts: map[string]collectors.OverlayDeviceFacts{
		"ea": edgeWith("10.0.0.1", loss), "eb": edgeWith("", loss), "stranger": edgeWith("10.0.0.1", loss)},
		SystemIPs: map[string]map[string]string{"a": {"10.0.0.1": "ea"}, "b": {"10.0.0.7": "eb"}}}, Sent{})
	if len(got) != 2 || len(got["a"]) != 1 || len(got["b"]) != 1 || st.NoTenant != 1 {
		t.Fatalf("%+v %+v", got, st)
	}
	if a, b := got["a"][0], got["b"][0]; a.TenantID != "a" || a.Device != "ea" || a.TunnelID != "10.0.0.1/mpls|10.0.0.2/mpls" ||
		b.TenantID != "b" || b.Device != "eb" || b.TunnelID != "10.0.0.2/mpls|10.0.0.7/mpls" {
		t.Fatalf("a %+v\nb %+v", a, b)
	}
}

func TestWhatIsNotSent(t *testing.T) {
	loss := change("10.0.0.2", "mpls", "mpls", "down", time.Second)
	manager := edgeWith("10.0.0.1", loss)
	manager.Source = collectors.OverlaySourceController
	got, st := Changes(FoldInput{DevTenant: map[string]string{"m": "a", "e": "a", "nobody": "a"}, Facts: map[string]collectors.OverlayDeviceFacts{
		"m":      manager,
		"e":      edgeWith("10.0.0.1", change("not an address", "mpls", "mpls", "down", 0), change("10.0.0.2", "", "mpls", "down", 0)),
		"nobody": edgeWith("", loss), // no system address: the tunnel has no name
	}}, Sent{})
	if len(got) != 0 || st.NoTunnel != 3 {
		t.Fatalf("%+v %+v", got, st)
	}
}

func TestAnEventIsSentOnce(t *testing.T) {
	in := FoldInput{DevTenant: map[string]string{"e": "a"}, Facts: map[string]collectors.OverlayDeviceFacts{
		"e": edgeWith("10.0.0.1", change("10.0.0.2", "mpls", "mpls", "down", time.Minute))}}
	sent := Sent{}
	first, _ := Changes(in, sent)
	if again, _ := Changes(in, sent); len(again["a"]) != 1 {
		t.Fatal("an event that was not delivered is gone")
	}
	sent.Mark(first["a"], changedAt)
	if again, _ := Changes(in, sent); len(again) != 0 {
		t.Fatalf("sent twice: %+v", again)
	}
	sent.Mark(nil, changedAt.Add(sentFor+time.Second))
	if len(sent) != 0 {
		t.Errorf("%d events remembered for ever", len(sent))
	}
}

func TestACutSendsTheLossesFirstAndTheRestLater(t *testing.T) {
	var chs []collectors.OverlayChange
	for i := range MaxEvents {
		chs = append(chs, change(fmt.Sprintf("10.1.%d.%d", i/250, i%250), "mpls", "mpls", "up", time.Hour))
	}
	chs = append(chs, change("10.0.0.2", "mpls", "mpls", "down", 0))
	in, sent := FoldInput{DevTenant: map[string]string{"e": "a"}, Facts: map[string]collectors.OverlayDeviceFacts{"e": edgeWith("10.0.0.1", chs...)}}, Sent{}
	got, st := Changes(in, sent)
	if n := len(got["a"]); n != MaxEvents || st.Waiting != 1 || got["a"][n-1].State != StateDown {
		t.Fatalf("%d events, %+v, last %+v", n, st, got["a"][n-1])
	}
	sent.Mark(got["a"], changedAt)
	if rest, st := Changes(in, sent); len(rest["a"]) != 1 || st.Waiting != 0 {
		t.Fatalf("the rest: %+v %+v", rest, st)
	}
}
