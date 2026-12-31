// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// histTunnel is one tunnel of an invented edge.
type histTunnel struct {
	src, dst      [4]int
	peer          [4]byte
	local, remote int64 // colour codes: 2 mpls, 4 biz-internet, 6 lte
}

var (
	overMPLS = histTunnel{[4]int{172, 16, 1, 1}, [4]int{172, 16, 2, 2}, [4]byte{10, 0, 0, 2}, 2, 2}
	overNet  = histTunnel{[4]int{198, 51, 100, 1}, [4]int{203, 0, 113, 2}, [4]byte{10, 0, 0, 2}, 4, 6}
)

func (h histTunnel) name() string { return fmt.Sprintf("%v", h.src) }

// history adds rows "state@seconds ago", oldest first. A state with "!" is the removal.
func (h histTunnel) history(m *fakeMIB, fam sdwanMIB, now time.Time, rows ...string) {
	for n, r := range rows {
		var word string
		var before int
		if _, err := fmt.Sscanf(strings.Replace(r, "@", " ", 1), "%s %d", &word, &before); err != nil {
			panic(err)
		}
		state, removed := strings.CutSuffix(word, "!")
		del := int64(0)
		if removed {
			del = 1
		}
		code := map[string]int64{"admin-down": 0, "down": 1, "init": 2, "up": 3, "inactive": 5}[state]
		idx := bfdIdx(h.src, h.dst, 2) + fmt.Sprintf(".%d", n)
		for c, v := range map[int]berVal{bfdHistSystemIP: ipVal(h.peer[0], h.peer[1], h.peer[2], h.peer[3]), bfdHistState: intVal(code),
			// an edge writes the time in its own zone
			bfdHistTime: strVal(now.Add(-time.Duration(before) * time.Second).In(time.FixedZone("", -6*3600)).Format("2006-01-02T15:04:05-0700")), bfdHistDeleted: intVal(del)} {
			m.set(col(fam.historyEntry(), c), idx, v)
		}
	}
}

func (h histTunnel) listed(m *fakeMIB, fam sdwanMIB, state int64) {
	addSession(m, fam, h.src, h.dst, h.peer, 20, h.local, h.remote, state)
}

func (h histTunnel) unlisted(m *fakeMIB) {
	for _, fam := range sdwanMIBs {
		for _, c := range []int{bfdSystemIP, bfdSiteID, bfdLocalColor, bfdColor, bfdState} {
			delete(m.cols[oidStr(col(fam.bfdEntry, c))], bfdIdx(h.src, h.dst, 2))
		}
	}
}

func told(chs []OverlayChange, now time.Time) []string {
	out := []string{}
	for _, c := range chs {
		out = append(out, fmt.Sprintf("%s %s>%s %s@%d", c.SystemIP, c.LocalColor, c.RemoteColor, c.State, int(now.Sub(c.At).Seconds())))
	}
	return out
}

func TestTheHistoryTableIsPinnedToTheMIB(t *testing.T) {
	for i, want := range []string{"1.3.6.1.4.1.41916.6.1.2.1", "1.3.6.1.4.1.9.9.1002.1.1.2.1"} {
		if got := oidStr(sdwanMIBs[i].historyEntry()); got != want {
			t.Errorf("%s: %s, want %s", sdwanMIBs[i].name, got, want)
		}
	}
}

func TestWhatTheHistoryOfATunnelSays(t *testing.T) {
	const mpls, lte = "10.0.0.2 mpls>mpls ", "10.0.0.2 biz-internet>lte "
	for name, c := range map[string]struct {
		mpls, net []string
		want      []string
		left      changeStats
	}{
		"a loss, and the edge takes the session off its list": {mpls: []string{"down@90000", "up@89990", "down@60", "down!@57"}, want: []string{mpls + "down@60"}},
		"a session that is new starts in down and is no loss": {mpls: []string{"down@30", "up@29"}, want: []string{mpls + "up@29"}},
		"one that never came up":                              {mpls: []string{"down@30"}, want: []string{}},
		"a flap is told from both sides":                      {mpls: []string{"up@9000", "down@50", "up@44"}, want: []string{mpls + "down@50", mpls + "up@44"}},
		"yesterday's loss is not told after a restart":        {mpls: []string{"up@90000", "down@80000", "up@79000"}, want: []string{}},
		"an old loss with a new recovery":                     {mpls: []string{"up@9000", "down@4000", "up@20"}, want: []string{mpls + "up@20"}},
		"a shutdown is not a loss, nor is the way back":       {mpls: []string{"up@9000", "admin-down@90", "down@40", "up@39"}, want: []string{mpls + "admin-down@90", mpls + "up@39"}},
		"a session that went to sleep":                        {mpls: []string{"up@9000", "inactive@90"}, want: []string{mpls + "inactive@90"}},
		"a tunnel somebody removed":                           {mpls: []string{"up@9000", "down!@90"}, want: []string{}, left: changeStats{Removed: 1}},
		"the same loss twice, and init between":               {mpls: []string{"up@9000", "down@50", "down@50", "init@45", "up@44"}, want: []string{mpls + "down@50", mpls + "up@44"}},
		"each transport by its own name":                      {mpls: []string{"up@9000", "down@50"}, net: []string{"up@9000", "down@48"}, want: []string{mpls + "down@50", lte + "down@48"}},
		"a clock that runs ahead":                             {mpls: []string{"up@9000", "down@-600"}, want: []string{}, left: changeStats{ClockAway: 1}},
		"a clock that is a little ahead":                      {mpls: []string{"up@9000", "down@-30"}, want: []string{mpls + "down@-30"}},
	} {
		for _, fam := range sdwanMIBs {
			m := newFakeMIB()
			overMPLS.listed(m, fam, 3)
			overNet.listed(m, fam, 3)
			overMPLS.history(m, fam, historyNow, c.mpls...)
			overNet.history(m, fam, historyNow, c.net...)
			var names tlocNames
			if _, _, _, _, err := readSessions(context.Background(), m.walk, "x", v2c("c"), fam.name, lim, &names); err != nil {
				t.Fatal(err)
			}
			got, left, err := readBFDChanges(context.Background(), m.walk, "x", v2c("c"), fam.name, &names, historyNow, 1000)
			if err != nil || left != c.left || !reflect.DeepEqual(told(got, historyNow), c.want) {
				t.Errorf("%s, %s: err=%v left=%+v\n got %q\nwant %q", fam.name, name, err, left, told(got, historyNow), c.want)
			}
		}
	}
}

// A row has one colour and the MIB does not say whose. Without the list of sessions the two
// transports are not known, and a wrong name is worse than none.
func TestATunnelWhoseTransportsAreNotKnownIsCountedAndNotNamed(t *testing.T) {
	fam, m := sdwanMIBs[0], newFakeMIB()
	overMPLS.history(m, fam, historyNow, "up@9000", "down@50")
	got, left, err := readBFDChanges(context.Background(), m.walk, "x", v2c("c"), fam.name, &tlocNames{}, historyNow, 1000)
	if err != nil || len(got) != 0 || left.Unnamed != 1 {
		t.Fatalf("%v %+v %v", got, left, err)
	}
	// One address on two transports names neither.
	var names tlocNames
	names.learn("192.0.2.1", "192.0.2.2", "12346", "10.0.0.2", "mpls", "mpls", 100)
	names.learn("192.0.2.1", "192.0.2.2", "12366", "10.0.0.2", "lte", "lte", 100)
	if _, _, ok := names.of("192.0.2.1", "192.0.2.2", "12346", "10.0.0.2"); ok {
		t.Error("an address of two transports was given one name")
	}
	// The far end behind one translated address is told by its port.
	names = tlocNames{}
	names.learn("192.0.2.1", "192.0.2.2", "1001", "10.0.0.2", "mpls", "mpls", 100)
	names.learn("192.0.2.1", "192.0.2.2", "1002", "10.0.0.2", "mpls", "lte", 100)
	if l, r, ok := names.of("192.0.2.1", "192.0.2.2", "1002", "10.0.0.2"); !ok || l != "mpls" || r != "lte" {
		t.Error(l, r, ok)
	}
	// It is bounded.
	for i := range 500 {
		names.learn(fmt.Sprintf("192.0.2.%d", i), "192.0.2.2", "1", "10.0.0.2", "mpls", "mpls", 100)
	}
	if n := len(names.local) + len(names.remote); n > 110 {
		t.Errorf("%d names kept", n)
	}
}

func TestOnlySessionsInWhichSomethingHappenedAreRead(t *testing.T) {
	fam, m := sdwanMIBs[0], newFakeMIB()
	overMPLS.history(m, fam, historyNow, "up@9000", "down@50")
	overNet.history(m, fam, historyNow, "down@9001", "up@9000")
	if _, _, err := readBFDChanges(context.Background(), m.walk, "x", v2c("c"), fam.name, &tlocNames{}, historyNow, 1000); err != nil {
		t.Fatal(err)
	}
	if len(m.walks) != 4 { // the times, then three columns of one session
		t.Errorf("%d walks: %q", len(m.walks), m.walks)
	}
}

// A session that leaves the table while it is read has no state. It is not "shut by an operator".
func TestASessionWhoseStateWasNotReadIsNotAtRest(t *testing.T) {
	fam, m := sdwanMIBs[0], newFakeMIB()
	overMPLS.listed(m, fam, 3)
	overNet.listed(m, fam, 3)
	delete(m.cols[oidStr(col(fam.bfdEntry, bfdState))], bfdIdx(overNet.src, overNet.dst, 2))
	peers, _, rows, _, err := readSessions(context.Background(), m.walk, "x", v2c("c"), fam.name, lim, nil)
	if err != nil || rows != 1 || len(peers) != 1 || len(peers[0].ColorPairs) != 1 || peers[0].ColorPairs[0].LocalColor != "mpls" {
		t.Fatalf("rows=%d %+v %v", rows, peers, err)
	}
}

func TestTheCollectorTellsALossThatTheListNoLongerShows(t *testing.T) {
	fam, m := sdwanMIBs[0], newFakeMIB()
	seedEdge(m, fam, [4]byte{10, 0, 0, 1}, "vedge")
	overMPLS.listed(m, fam, 3)
	overNet.listed(m, fam, 3)
	c := NewSDWANOverlay(nil).(*sdwanOverlayCollector)
	c.walk = m.walk
	var last OverlayDeviceFacts
	c.publish = func(_ context.Context, f OverlayDeviceFacts, _ time.Duration) error { last = f; return nil }
	tg := Target{ID: "edge-1", Address: "192.0.2.1", Community: "c"}
	poll := func() []string {
		t.Helper()
		c.pollDevice(context.Background(), tg)
		return told(last.Changes, last.WalkedAt)
	}
	if got := poll(); len(got) != 0 {
		t.Fatalf("before the loss: %q", got)
	}
	// The tunnel over the internet is lost. Its session is gone from the list by the next poll.
	overNet.unlisted(m)
	overNet.history(m, fam, time.Now(), "up@9000", "down@40", "down!@37")
	m.set(col(fam.tlocEntry, tlocUp), tlocIdx("GigabitEthernet2", 2), intVal(3))
	bad := oidStr(col(fam.historyEntry(), bfdHistTime))
	m.failOn[bad] = errors.New("timeout")
	if got := poll(); len(got) != 0 {
		t.Fatalf("the history was not read: %q", got)
	}
	delete(m.failOn, bad)
	if poll(); len(last.Changes) != 1 || last.Changes[0].State != "down" || last.Changes[0].LocalColor != "biz-internet" || last.Changes[0].RemoteColor != "lte" {
		t.Fatalf("the loss: %+v", last.Changes)
	}
	walks := len(m.walks)
	poll() // nothing moved: not read again, and still told
	for _, w := range m.walks[walks:] {
		if strings.HasPrefix(w, oidStr(fam.historyEntry())) {
			t.Errorf("the history was read again: %s", w)
		}
	}
	if len(last.Changes) != 1 {
		t.Errorf("told once and then forgotten: %+v", last.Changes)
	}
	// An edge that does not answer is asked a few times for one change, not for ever.
	m.failOn[bad] = errors.New("timeout")
	m.set(col(fam.tlocEntry, tlocUp), tlocIdx("GigabitEthernet2", 2), intVal(4))
	walks = len(m.walks)
	for range 6 {
		poll()
	}
	tries := 0
	for _, w := range m.walks[walks:] {
		if w == bad {
			tries++
		}
	}
	if tries != historyTriesMax {
		t.Errorf("asked %d times, want %d", tries, historyTriesMax)
	}
}

func TestAChangeIsForgottenAfterAWhile(t *testing.T) {
	old := OverlayChange{At: historyNow.Add(-changesKept - time.Second), SystemIP: "10.0.0.2", State: "down"}
	fresh := OverlayChange{At: historyNow.Add(-time.Minute), SystemIP: "10.0.0.2", State: "up"}
	if got := withChanges([]OverlayChange{old, fresh}, []OverlayChange{fresh}, historyNow); !reflect.DeepEqual(got, []OverlayChange{fresh}) {
		t.Errorf("%+v", got)
	}
}
