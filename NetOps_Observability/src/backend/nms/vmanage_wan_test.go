// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTheDocumentedWANInterfaceListIsRead(t *testing.T) {
	raw, err := os.ReadFile("testdata/vmanage_26.2/wan_interfaces_documented.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := vmanageWANInterfaceTransform("t1", "i1", raw)
	if err != nil || len(b.States) != 1 {
		t.Fatalf("%v %+v", err, b)
	}
	s := b.States[0]
	if s.DeviceID != "169.254.10.10" || s.LocalColor != "default" || s.CurrentState != "up" || s.TenantID != "t1" ||
		!s.Time.Equal(time.UnixMilli(1642746267569)) {
		t.Fatalf("%+v", s)
	}
	sys, port, ok := WANInterfaceOf(StateRecord{EntityKey: s.EntityKey, StateKind: s.StateKind})
	if !ok || sys != "169.254.10.10" || port != "ge0/1" {
		t.Fatalf("key %q reads %q %q %v", s.EntityKey, sys, port, ok)
	}
}

func TestAWANInterfaceDownByDesignIsNotAFailure(t *testing.T) {
	for _, c := range [][4]string{
		{"up", "up", "No", "up"}, {"up", "up", "Yes", "up"},
		{"up", "down", "No", "down"},
		{"up", "down", "Yes", WANStandby},
		{"up", "down", "", WANUnknown}, // not told whether it is a circuit of last resort
		{"down", "down", "No", bfdStateAdminDown}, {"up", "", "No", WANUnknown}, {"", "", "", WANUnknown},
	} {
		if got := wanInterfaceState(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("%v: got %q", c, got)
		}
	}
}

func TestAWANInterfaceRowThatNamesNothingIsLeftOut(t *testing.T) {
	row := func(dev, port, color string) string {
		return fmt.Sprintf(`{"vdevice-name":%q,"interface":%q,"color":%q,"admin-state":"up","operation-state":"up"}`, dev, port, color)
	}
	raw := `{"data":[` + strings.Join([]string{row("not-an-address", "ge0/0", "mpls"), row("10.0.0.1", "", "mpls"),
		row("10.0.0.1", "ge0/0|x", "mpls"), row("10.0.0.1", "ge0/0", ""), row("10.0.0.1", "ge0/0", "a b"),
		row("10.0.0.1", "GigabitEthernet0/0/0.100", "MPLS")}, ",") + `]}`
	b, err := vmanageWANInterfaceTransform("t1", "i1", []byte(raw))
	if err != nil || len(b.States) != 1 || b.States[0].LocalColor != "mpls" {
		t.Fatalf("%v %+v", err, b.States)
	}
	if _, err := vmanageWANInterfaceTransform("t1", "i1", []byte("<html>")); err == nil {
		t.Fatal("an answer that is no JSON must be an error, not an empty list")
	}
}

// The list costs a call per edge, so it has its own pace. A port that goes down makes no
// event here: the edge reports it.
func TestTheWANInterfaceListHasItsOwnPaceAndMakesNoEvent(t *testing.T) {
	f := &perDeviceFake{queried: map[string][]string{}}
	srv := httptest.NewServer(http.HandlerFunc(f.ServeHTTP))
	t.Cleanup(srv.Close)
	poll := func(last time.Time) Checkpoint {
		t.Helper()
		_, next, err := vmanagePoller().Poll(context.Background(), PollInput{Base: srv.URL, Stream: "wan_interfaces", Do: srv.Client(),
			Checkpoint: Checkpoint{LastEventTime: last}})
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	asked := func() int { return len(f.queried["/dataservice/device/control/waninterface"]) }
	next := poll(time.Time{})
	if asked() != 2 {
		t.Fatalf("asked %d devices, want the two reachable edges", asked())
	}
	if poll(next.LastEventTime); asked() != 2 {
		t.Fatal("the list was read again before it was due")
	}
	if poll(next.LastEventTime.Add(-vmanageWANInterfaceEvery)); asked() != 4 {
		t.Fatal("the list was not read when it was due")
	}

	p := NewPipeline(16)
	var changes []StateChange
	for i, oper := range []string{"up", "down"} {
		b, err := vmanageWANInterfaceTransform("t1", "i1", []byte(fmt.Sprintf(
			`{"data":[{"vdevice-name":"10.0.0.1","interface":"ge0/0","color":"mpls","admin-state":"up","operation-state":%q,"last-resort":"No","lastupdated":%d}]}`,
			oper, 1700000000000+i*600000)))
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, p.Route(b).StateChanges...)
	}
	if len(changes) != 1 {
		t.Fatalf("want one stored change, got %+v", changes)
	}
	spec := Specs()["vmanage"]
	if ev := append(SDWANStateChangeEvents(spec, "t1", "i1", changes), WirelessStateChangeEvents(spec, "t1", "i1", changes)...); len(ev) != 0 {
		t.Fatalf("the list made an event: %+v", ev)
	}
}

func TestMemWANInterfacesContract(t *testing.T) {
	ctx, st := context.Background(), NewMemStore()
	t0 := time.Date(2026, 12, 29, 3, 0, 0, 0, time.UTC)
	rec := func(port, kind string, at time.Time) StateRecord {
		return StateRecord{EntityKey: StateKindWANInterface + "|10.0.0.1|" + port, StateKind: kind, CurrentState: "up", LastSeen: at, LocalColor: "mpls"}
	}
	if err := st.UpsertStates(ctx, "t-a", "i-a", []StateRecord{rec("ge0/0", StateKindWANInterface, t0),
		rec("ge0/1", StateKindWANInterface, t0.Add(time.Second)), rec("ge0/2", "bfd", t0)}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertStates(ctx, "t-b", "i-b", []StateRecord{rec("ge0/0", StateKindWANInterface, t0)}); err != nil {
		t.Fatal(err)
	}
	got, truncated, err := st.WANInterfaces(ctx, "t-a", t0.Add(-time.Minute), 10)
	if err != nil || truncated || len(got) != 2 || !strings.HasSuffix(got[0].EntityKey, "ge0/1") || got[0].IntegrationID != "i-a" {
		t.Fatalf("t-a: err=%v truncated=%v %+v", err, truncated, got)
	}
	if b, _, _ := st.WANInterfaces(ctx, "t-b", t0.Add(-time.Minute), 10); len(b) != 1 || b[0].IntegrationID != "i-b" {
		t.Fatalf("CROSS-TENANT: t-b must read exactly its own list: %+v", b)
	}
	if one, tr, _ := st.WANInterfaces(ctx, "t-a", t0.Add(-time.Minute), 1); len(one) != 1 || !tr {
		t.Fatalf("limit must truncate and say so: %v %+v", tr, one)
	}
	if none, _, _ := st.WANInterfaces(ctx, "t-a", t0.Add(time.Hour), 10); len(none) != 0 {
		t.Fatalf("since must bound: %+v", none)
	}
}
