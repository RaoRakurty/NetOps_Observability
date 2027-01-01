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

var historyNow = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func ago(d time.Duration) string { return historyNow.Add(-d).Format("2006-01-02T15:04:05-0700") }

func seedHistory(m *fakeMIB, fam sdwanMIB, n, peerType int, sys [4]byte, color, local, remote int64, when string) {
	entry := append(col(fam.local[:len(fam.local)-1], 3), 1)
	idx := fmt.Sprintf("0.%d", n)
	for c, v := range map[int]berVal{historyPeerType: intVal(int64(peerType)), historySystemIP: ipVal(sys[0], sys[1], sys[2], sys[3]),
		historyLocalColor: intVal(color), historyLocalEnum: intVal(local), historyRemoteEnum: intVal(remote), historyDowntime: strVal(when)} {
		m.set(col(entry, c), idx, v)
	}
}

func TestTheHistoryTellsARefusalFromALostPath(t *testing.T) {
	one, two, three, manager := [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 3}, [4]byte{10, 0, 0, 9}
	for i, entry := range []string{"1.3.6.1.4.1.41916.4.2.3.1", "1.3.6.1.4.1.9.9.1006.1.2.3.1"} {
		fam, m := sdwanMIBs[i], newFakeMIB()
		if got := oidStr(append(col(fam.local[:len(fam.local)-1], 3), 1)); got != entry {
			t.Fatalf("%s: entry %s, want %s", fam.name, got, entry)
		}
		// Listed and down. The newest attempt counts, whatever the order of the rows.
		seedHistory(m, fam, 1, 3, one, 2, 10, 0, ago(40*time.Minute)) // no answer
		seedHistory(m, fam, 2, 3, one, 2, 53, 0, ago(time.Minute))    // the certificate ran out
		seedHistory(m, fam, 3, 3, one, 4, 53, 0, ago(9*time.Minute))
		seedHistory(m, fam, 4, 3, one, 4, 10, 0, ago(time.Minute))
		// Not listed any more.
		seedHistory(m, fam, 5, 3, two, 2, 33, 37, ago(2*time.Minute))   // the other side ended it: not on its list
		seedHistory(m, fam, 6, 3, two, 4, 33, 0, ago(2*time.Minute))    // it ended it and gives no reason
		seedHistory(m, fam, 7, 3, three, 2, 44, 0, ago(3*time.Hour))    // not tried for hours: taken out
		seedHistory(m, fam, 8, 3, three, 4, 38, 0, "yesterday")         // a time that cannot be read
		seedHistory(m, fam, 9, 5, manager, 2, 38, 0, ago(time.Minute))  // its one connection moved to another transport
		seedHistory(m, fam, 10, 4, three, 2, 38, 0, ago(time.Minute))   // the orchestrator
		seedHistory(m, fam, 11, 3, [4]byte{}, 2, 38, 0, ago(time.Hour)) // nobody was identified
		control := []OverlayControl{
			{SystemIP: "10.0.0.1", Role: "vsmart", Color: "biz-internet"},
			{SystemIP: "10.0.0.1", Role: "vsmart", Color: "mpls"},
			{SystemIP: "10.0.0.9", Role: "vmanage", Color: "biz-internet", Up: true},
		}
		want := []OverlayControl{control[0], control[1], control[2], {SystemIP: "10.0.0.2", Role: "vsmart", Color: "mpls", RefusedAt: historyNow.Add(-2 * time.Minute)}}
		want[1].RefusedAt = historyNow.Add(-time.Minute)
		last, err := readControlHistory(context.Background(), m.walk, "", snmpCreds{}, fam.name)
		if got := withRefusals(control, last, historyNow); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v\n got %+v\nwant %+v", fam.name, err, got, want)
		}
	}
}

func TestTwoEndingsAtOneMomentAreNoRefusal(t *testing.T) {
	fam := sdwanMIBs[0]
	for _, codes := range [][2]int64{{53, 10}, {10, 53}} {
		m := newFakeMIB()
		for n, code := range codes {
			seedHistory(m, fam, n, 3, [4]byte{10, 0, 0, 1}, 2, code, 0, ago(time.Minute))
		}
		last, err := readControlHistory(context.Background(), m.walk, "", snmpCreds{}, fam.name)
		if err != nil || len(last) != 1 || last[controlKey{"10.0.0.1", "vsmart", "mpls"}].refused {
			t.Errorf("%v: %v %+v", codes, err, last)
		}
	}
}

// The loss is written first and the refusal with the next attempt, when the connection has
// left the list. A history that cannot be read takes nothing from the reading.
func TestTheHistoryIsReadAfterALossAndNotBefore(t *testing.T) {
	m, fam := newFakeMIB(), sdwanMIBs[0]
	history := oidStr(col(append(col(fam.local[:len(fam.local)-1], 3), 1), historyDowntime))
	walked := func() (n int) {
		for _, w := range m.walks {
			if w == history {
				n++
			}
		}
		m.walks = nil
		return n
	}
	seedEdge(m, fam, [4]byte{10, 0, 0, 11}, "vedge")
	addSession(m, fam, [4]int{192, 0, 2, 11}, [4]int{192, 0, 2, 12}, [4]byte{10, 0, 0, 12}, 2, 4, 4, 1)
	seedControl(m, fam, 3, 1, [4]byte{10, 0, 0, 1}, 4, 7)
	seedControl(m, fam, 3, 2, [4]byte{10, 0, 0, 2}, 4, 7)
	c := newTestCollector(m, &publishLog{})
	c.targets = func() []Target { return []Target{{ID: "e1", Address: "192.0.2.11"}} }
	poll := func() []OverlayControl {
		c.pollOnce(context.Background())
		return c.state["e1"].facts.Control
	}
	poll()
	if walked() != 1 {
		t.Fatal("what an edge lost before the first reading was not asked for")
	}
	snap := c.state["e1"]
	snap.facts.controlLostAt = time.Now().Add(-2 * controlWanted)
	c.state["e1"] = snap
	poll()
	if walked() != 0 {
		t.Fatal("the history was read although every connection stands")
	}
	for _, column := range []int{controlState, controlSystemIP, controlLocalColor} {
		delete(m.cols[oidStr(col(fam.controlEntry(), column))], controlIdx(3, 2))
	}
	m.failOn[history] = errors.New("timeout")
	if got := poll(); walked() != 1 || len(got) != 1 || !got[0].Up {
		t.Fatalf("a history that cannot be read: %+v", got)
	}
	delete(m.failOn, history)
	seedHistory(m, fam, 1, 3, [4]byte{10, 0, 0, 2}, 4, 53, 0, time.Now().Format("2006-01-02T15:04:05-0700"))
	if got := poll(); walked() != 1 || len(got) != 2 || got[1].RefusedAt.IsZero() || got[1].Up {
		t.Fatalf("the refusal of the next attempt was missed: %+v", got)
	}
	seedControl(m, fam, 3, 2, [4]byte{10, 0, 0, 2}, 4, 7)
	if got := poll(); len(got) != 2 || !got[1].Up || !got[1].RefusedAt.IsZero() {
		t.Fatalf("a connection that stands again is still called refused: %+v", got)
	}
}
