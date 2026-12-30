// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// controlIdx is a row of controlConnectionsTable: {instance, peer-type, site-id, domain-id,
// local-private-ip, port, public-ip, port}.
func controlIdx(peerType, n int) string {
	return fmt.Sprintf("0.%d.100.1.4.192.0.2.10.12346.4.198.51.100.%d.12346", peerType, n)
}

func seedControl(m *fakeMIB, fam sdwanMIB, peerType, n int, sys [4]byte, color, state int64) {
	idx := controlIdx(peerType, n)
	m.set(col(fam.controlEntry(), controlSystemIP), idx, ipVal(sys[0], sys[1], sys[2], sys[3]))
	m.set(col(fam.controlEntry(), controlLocalColor), idx, intVal(color))
	m.set(col(fam.controlEntry(), controlState), idx, intVal(state))
}

func TestConnectionsToTheControllersReadTheSameInBothFamilies(t *testing.T) {
	for i, entry := range []string{"1.3.6.1.4.1.41916.4.2.2.1", "1.3.6.1.4.1.9.9.1006.1.2.2.1"} {
		fam, m := sdwanMIBs[i], newFakeMIB()
		if got := oidStr(fam.controlEntry()); got != entry {
			t.Fatalf("%s: entry %s, want %s", fam.name, got, entry)
		}
		seedControl(m, fam, 3, 1, [4]byte{10, 0, 0, 1}, 4, 7)
		seedControl(m, fam, 3, 2, [4]byte{10, 0, 0, 1}, 2, 3) // trying
		seedControl(m, fam, 5, 3, [4]byte{10, 0, 0, 2}, 2, 7)
		seedControl(m, fam, 4, 4, [4]byte{10, 0, 0, 3}, 2, 0) // the orchestrator: ends by design
		seedControl(m, fam, 3, 5, [4]byte{0, 0, 0, 0}, 2, 1)  // not known yet who answers
		m.set(col(fam.controlEntry(), controlState), controlIdx(3, 6), intVal(7))
		want := []OverlayControl{
			{SystemIP: "10.0.0.1", Role: "vsmart", Color: "biz-internet", Up: true},
			{SystemIP: "10.0.0.1", Role: "vsmart", Color: "mpls"},
			{SystemIP: "10.0.0.2", Role: "vmanage", Color: "mpls", Up: true},
		}
		got, err := readControl(context.Background(), m.walk, "", snmpCreds{}, fam.name)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v %+v", fam.name, err, got)
		}
		m.failOn[oidStr(col(fam.controlEntry(), controlLocalColor))] = errors.New("timeout")
		if _, err := readControl(context.Background(), m.walk, "", snmpCreds{}, fam.name); err == nil {
			t.Errorf("%s: a table without its transports was taken for a whole one", fam.name)
		}
	}
}

// What was read keeps the time of its reading, so that nothing behind it takes an old
// reading for the present.
func TestAnUnreadTableKeepsTheTimeOfItsLastReading(t *testing.T) {
	m, fam := newFakeMIB(), sdwanMIBs[0]
	seedEdge(m, fam, [4]byte{10, 0, 0, 11}, "vedge")
	m.set(col(fam.tlocEntry, tlocUp), tlocIdx("GigabitEthernet1", 2), intVal(3)) // one is down: the sessions are read each time
	addSession(m, fam, [4]int{192, 0, 2, 11}, [4]int{192, 0, 2, 12}, [4]byte{10, 0, 0, 12}, 2, 4, 4, 1)
	seedControl(m, fam, 3, 1, [4]byte{10, 0, 0, 1}, 4, 7)
	pub := &publishLog{}
	c := newTestCollector(m, pub)
	c.targets = func() []Target { return []Target{{ID: "e1", Address: "192.0.2.11"}} }
	c.pollOnce(context.Background())
	first := c.state["e1"].facts
	if len(first.Control) != 1 || first.ControlAt.IsZero() || first.SessionsAt.IsZero() {
		t.Fatalf("first reading: %+v", first)
	}
	for _, column := range [][]int{col(fam.controlEntry(), controlState), col(fam.bfdEntry, bfdState)} {
		m.failOn[oidStr(column)] = errors.New("timeout")
	}
	time.Sleep(2 * time.Millisecond)
	c.pollOnce(context.Background())
	second := c.state["e1"].facts
	if !second.WalkedAt.After(first.WalkedAt) {
		t.Fatal("the edge was not read again")
	}
	if len(second.Control) != 1 || !second.ControlAt.Equal(first.ControlAt) || !second.SessionsAt.Equal(first.SessionsAt) {
		t.Fatalf("an unread table was given the present time: %+v", second)
	}
}
