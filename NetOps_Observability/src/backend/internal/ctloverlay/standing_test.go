// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ctloverlay

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"netops/backend/collectors"
	"netops/backend/nms"
)

// fakeStanding serves each kind of record per tenant.
type fakeStanding struct {
	ints                  []nms.Integration
	tunnels, control, wan map[string][]nms.StateRecord
	err                   error
}

func (f fakeStanding) ListEnabled(context.Context) ([]nms.Integration, error) { return f.ints, nil }
func (f fakeStanding) read(m map[string][]nms.StateRecord, tenant string, since time.Time) ([]nms.StateRecord, bool, error) {
	var out []nms.StateRecord
	for _, r := range m[tenant] {
		if !r.LastSeen.Before(since) {
			out = append(out, r)
		}
	}
	return out, false, f.err
}
func (f fakeStanding) OverlaySessions(_ context.Context, t string, since time.Time, _ int) ([]nms.StateRecord, bool, error) {
	return f.read(f.tunnels, t, since)
}
func (f fakeStanding) ControlSessions(_ context.Context, t string, since time.Time, _ int) ([]nms.StateRecord, bool, error) {
	return f.read(f.control, t, since)
}
func (f fakeStanding) WANInterfaces(_ context.Context, t string, since time.Time, _ int) ([]nms.StateRecord, bool, error) {
	return f.read(f.wan, t, since)
}

const (
	edgeA, edgeB = "10.0.0.11", "10.0.0.12"
	ctl          = "10.0.0.1"
)

// conn is one row of a control connection as `reporter` lists it.
func conn(reporter, local, peer, remote, state string, age time.Duration) nms.StateRecord {
	return nms.StateRecord{IntegrationID: "i1", StateKind: "control_conn", CurrentState: state, PeerID: peer,
		EntityKey: reporter + "-0-" + local + "-" + peer, LocalColor: local, RemoteColor: remote, LastSeen: t4now.Add(-age)}
}

func TestAConnectionStandsOnlyWhenNoEndContradictsIt(t *testing.T) {
	const now, gone = time.Minute, 20 * time.Minute
	other := conn(ctl, "default", edgeB, "net-one", "up", now) // the controller's own last reading
	for name, c := range map[string]struct {
		rows []nms.StateRecord
		want string // up | down | "" of edgeA over net-one
	}{
		"the edge says up":                    {[]nms.StateRecord{conn(edgeA, "net-one", ctl, "default", "up", now)}, "up"},
		"the controller says up":              {[]nms.StateRecord{conn(ctl, "default", edgeA, "net-one", "up", now)}, "up"},
		"the controller says down":            {[]nms.StateRecord{conn(ctl, "default", edgeA, "net-one", "down", now), other}, "down"},
		"gone from the controller's list":     {[]nms.StateRecord{conn(ctl, "default", edgeA, "net-one", "up", gone), other}, ""},
		"the edge is cut off with an old yes": {[]nms.StateRecord{conn(edgeA, "net-one", ctl, "default", "up", gone), conn(ctl, "default", edgeA, "net-one", "up", gone), other}, ""},
		"one end says down, one is old":       {[]nms.StateRecord{conn(edgeA, "net-one", ctl, "default", "up", gone), conn(ctl, "default", edgeA, "net-one", "down", now), conn(edgeA, "net-two", ctl, "default", "up", now)}, "down"},
		"the ends disagree":                   {[]nms.StateRecord{conn(edgeA, "net-one", ctl, "default", "up", now), conn(ctl, "default", edgeA, "net-one", "down", now)}, ""},
		"nothing read for an hour":            {[]nms.StateRecord{conn(edgeA, "net-one", ctl, "default", "up", time.Hour)}, ""},
		"a transport that is not told":        {[]nms.StateRecord{conn(edgeA, "", ctl, "default", "up", now)}, ""},
	} {
		got := ""
		for _, x := range standing(c.rows, map[string]bool{"i1": true}, map[string]bool{edgeA: true, edgeB: true}, t4now) {
			if x == (Connection{Edge: edgeA, Controller: ctl, Transport: "net-one", Up: x.Up, ReadAt: x.ReadAt}) {
				got = map[bool]string{true: "up", false: "down"}[x.Up]
				if want := map[bool]time.Time{true: t4now.Add(-now)}[x.Up]; !x.ReadAt.Equal(want) {
					t.Errorf("%s: read at %v, want %v", name, x.ReadAt, want)
				}
			}
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestOnlyAnEdgeAndAControllerMakeAConnection(t *testing.T) {
	rows := []nms.StateRecord{
		conn(ctl, "default", "10.0.0.2", "default", "up", 0), // two controllers
		conn(edgeA, "net-one", edgeB, "net-one", "up", 0),    // two edges
		conn(edgeA, "net-one", "0.0.0.0", "default", "up", 0), conn(edgeA, "net-one", "::", "default", "up", 0),
		{IntegrationID: "i1", StateKind: "omp", CurrentState: "up", PeerID: ctl, EntityKey: edgeA + "-0", LocalColor: "net-one", LastSeen: t4now},
		{IntegrationID: "off", StateKind: "control_conn", CurrentState: "up", PeerID: ctl, EntityKey: edgeA + "-0", LocalColor: "net-one", LastSeen: t4now},
	}
	if got := standing(rows, map[string]bool{"i1": true}, map[string]bool{edgeA: true, edgeB: true}, t4now); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestConnectionsAndTransportsAreTenantScoped(t *testing.T) {
	tunnel := nms.StateRecord{IntegrationID: "i1", StateKind: "bfd", TunnelID: edgeA + "/net-one|" + edgeB + "/net-one", PeerID: edgeB, LastSeen: t4now}
	wan := func(port, color, state string, age time.Duration) nms.StateRecord {
		return nms.StateRecord{IntegrationID: "i1", StateKind: nms.StateKindWANInterface, CurrentState: state, LocalColor: color,
			EntityKey: nms.StateKindWANInterface + "|" + edgeA + "|" + port, LastSeen: t4now.Add(-age)}
	}
	st := fakeStanding{
		ints:    []nms.Integration{{ID: "i1", Tenant: "t1"}, {ID: "i2", Tenant: "t2"}},
		tunnels: map[string][]nms.StateRecord{"t1": {tunnel}},
		control: map[string][]nms.StateRecord{"t1": {conn(edgeA, "net-one", ctl, "default", "up", 0)}, "t2": {conn(edgeA, "net-one", ctl, "default", "down", 0)}},
		wan: map[string][]nms.StateRecord{"t1": {wan("p1", "net-one", "down", 0), wan("p2", "net-two", nms.WANStandby, 0), wan("p3", "net-three", "admin-down", 0),
			wan("p4", "net-four", nms.WANUnknown, 0), wan("p5", "net-five", "up", time.Hour)}}, // p5: no longer listed
	}
	res := tenantResolver{"t1": {edgeA: "edge-a"}, "t2": {edgeA: "other-edge"}}
	cs, _, err := Connections(context.Background(), st, res, t4now)
	want := map[string][]Connection{"t1": {{Edge: "edge-a", Controller: ctl, Transport: "net-one", Up: true, ReadAt: t4now}}}
	if err != nil || !reflect.DeepEqual(cs, want) { // t2 has no tunnel, so nothing says which end is the edge
		t.Fatalf("%v %+v", err, cs)
	}
	ts, _, err := Transports(context.Background(), st, res, t4now)
	wantT := map[string]map[string][]collectors.OverlayTransport{"t1": {"edge-a": {
		{Interface: "p1", Color: "net-one", AdminState: "up", OperState: "down", ReadAt: t4now},
		{Interface: "p2", Color: "net-two", OperState: "down", LastResort: true, ReadAt: t4now},
		{Interface: "p3", Color: "net-three", AdminState: "down", ReadAt: t4now},
		{Interface: "p4", Color: "net-four", ReadAt: t4now},
	}}}
	if err != nil || !reflect.DeepEqual(ts, wantT) {
		t.Fatalf("%v %+v", err, ts)
	}

	// The edge is out of reach: what is behind its ports outlives the last reading.
	st.wan = map[string][]nms.StateRecord{"t1": {wan("p1", "net-one", "down", 5*time.Hour)}}
	ts, _, err = Transports(context.Background(), st, res, t4now)
	if err != nil || !reflect.DeepEqual(ts["t1"]["edge-a"], []collectors.OverlayTransport{{Interface: "p1", Color: "net-one"}}) {
		t.Fatalf("%v %+v", err, ts)
	}

	st.err = errors.New("store down")
	if _, _, err := Connections(context.Background(), st, res, t4now); err == nil {
		t.Fatal("an unread store was taken for a network without connections")
	}
	if _, _, err := Transports(context.Background(), st, res, t4now); err == nil {
		t.Fatal("an unread store was taken for edges without transports")
	}
}
