// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// loopRig replays reports of one or more peers through the receive-path order:
// group, classify, then decide whether the report only repeats.
type loopRig struct {
	tg        *trapTransitions
	now       time.Time
	published []*TrapEvent
	held      int
}

func newLoopRig() *loopRig {
	return &loopRig{tg: newTrapTransitions(0), now: time.Date(2026, 12, 13, 4, 0, 0, 0, time.UTC)}
}

func (l *loopRig) report(dev, peer, state, class string, errCode int) *TrapEvent {
	ev := &TrapEvent{Device: dev, Family: "bgp", BGP: &TrapBGP{PeerAddress: peer, PeerAFI: "ipv4", State: state}}
	if errCode > 0 {
		ev.BGP.LastErrorCode = &errCode
	}
	ev.CorrelationKey = correlationKey(ev)
	l.tg.observeTransition(ev, l.now)
	ev.BGP.TransitionClass = class
	if l.tg.holdRepeat(ev, l.now) {
		l.held++
	} else {
		l.published = append(l.published, ev)
	}
	return ev
}

// cycle is what cEDGE-81 sends every 40 s for its dead peer: two reports of the
// move to active, four of the move back to idle.
func (l *loopRig) cycle(dev, peer string) {
	for i, state := range []string{"active", "active", "idle", "idle", "idle", "idle"} {
		l.report(dev, peer, state, bgpNeverEstablished, 0)
		if i == 1 {
			l.now = l.now.Add(19 * time.Second)
		} else {
			l.now = l.now.Add(200 * time.Millisecond)
		}
	}
	l.now = l.now.Add(20 * time.Second)
}

func (l *loopRig) counted() int {
	n := len(l.published)
	for _, ev := range l.published {
		n += ev.RepeatsHeld
	}
	return n
}

func TestRetryLoopIsSummarisedAndEveryReportIsCounted(t *testing.T) {
	l := newLoopRig()
	const cycles = 90 * 24 // a day
	for i := 0; i < cycles; i++ {
		l.cycle("cedge-81", "192.168.200.34")
	}
	total := cycles * 6
	if len(l.published) > 18+4*24+1 {
		t.Errorf("a day of one dead peer published %d of %d reports", len(l.published), total)
	}
	for i := 0; i < 18; i++ {
		if l.published[i].RepeatsHeld != 0 {
			t.Fatalf("the first three cycles must be shown in full; report %d already stands for others", i)
		}
	}
	// The end of the loop says what is still held.
	up := l.report("cedge-81", "192.168.200.34", "established", bgpSessionUp, 0)
	if up.RepeatsHeld == 0 || up.RepeatsSince == "" {
		t.Errorf("the report that ends the loop must carry the count: %+v", up)
	}
	if got := l.counted(); got != total+1 {
		t.Errorf("%d reports arrived, %d are accounted for", total+1, got)
	}
}

func TestRetryLoopNeverHoldsNews(t *testing.T) {
	l := newLoopRig()
	for i := 0; i < 20; i++ {
		l.cycle("r1", "10.0.0.1")
	}
	passes := func(what string, ev *TrapEvent) {
		t.Helper()
		if l.published[len(l.published)-1] != ev {
			t.Errorf("%s was held", what)
		}
		l.now = l.now.Add(10 * time.Second)
	}
	passes("a state this loop never reached", l.report("r1", "10.0.0.1", "opensent", bgpProgressing, 0))
	passes("a new BGP error", l.report("r1", "10.0.0.1", "idle", bgpNeverEstablished, 2))
	passes("a report of unknown class", l.report("r1", "10.0.0.1", "idle", bgpTransitionUnknown, 0))
	passes("another peer", l.report("r1", "10.0.0.2", "idle", bgpNeverEstablished, 0))
	passes("the same peer address on another device", l.report("r2", "10.0.0.1", "idle", bgpNeverEstablished, 0))
	passes("session up", l.report("r1", "10.0.0.1", "established", bgpSessionUp, 0))
	passes("session lost", l.report("r1", "10.0.0.1", "idle", bgpSessionLost, 0))
	// An outage starts a new loop: its first attempts are shown in full again.
	before := len(l.published)
	l.cycle("r1", "10.0.0.1")
	if got := len(l.published) - before; got != 6 {
		t.Errorf("after an outage %d of the first 6 retry reports were published", got)
	}
}

func TestRetryLoopStartsOverAfterAPause(t *testing.T) {
	l := newLoopRig()
	for i := 0; i < 10; i++ {
		l.cycle("r1", "10.0.0.1")
	}
	heldBefore := l.held
	l.now = l.now.Add(peerHistoryHorizon + time.Minute)
	first := l.report("r1", "10.0.0.1", "active", bgpNeverEstablished, 0)
	if first.RepeatsHeld != heldBefore || heldBefore == 0 {
		t.Errorf("the first report after a pause must say what the last loop held: %d, held %d", first.RepeatsHeld, heldBefore)
	}
}

// A sender that varies its error cannot grow the memory or keep the loop open.
func TestRetryLoopMemoryIsBounded(t *testing.T) {
	l := newLoopRig()
	for i := 1; i <= 500; i++ {
		l.report("r1", "10.0.0.1", "idle", bgpNeverEstablished, i)
		l.now = l.now.Add(6 * time.Second)
	}
	m, ok := l.tg.peers.get("bgp:r1:-/ipv4/10.0.0.1")
	if !ok || len(m.loop.seen) > loopMaxSeen {
		t.Fatalf("remembered %d distinct reports", len(m.loop.seen))
	}
	if len(l.published) > loopMaxSeen+loopFullTransitions+5 {
		t.Errorf("published %d of 500", len(l.published))
	}
}

func TestOnlyAttributedBGPReportsAreHeld(t *testing.T) {
	tg := newTrapTransitions(0)
	now := time.Now()
	for i := 0; i < 50; i++ {
		now = now.Add(6 * time.Second)
		unattributed := &TrapEvent{Family: "bgp", BGP: &TrapBGP{PeerAddress: "10.0.0.1", State: "idle", TransitionClass: bgpNeverEstablished}}
		tg.observeTransition(unattributed, now)
		cpu := &TrapEvent{Device: "r1", Family: "cpu", CorrelationKey: "cpu:r1:device"}
		if tg.holdRepeat(unattributed, now) || tg.holdRepeat(cpu, now) {
			t.Fatal("held a report that names no session")
		}
	}
	var none *trapTransitions
	if none.holdRepeat(&TrapEvent{}, now) {
		t.Fatal("a receiver with no memory holds nothing")
	}
}

// The real forward(): a held report is not sent, and is counted.
func TestForwardDoesNotSendAHeldReport(t *testing.T) {
	sent := 0
	sink := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || !json.Valid(b) {
			t.Errorf("body: %v %s", err, b)
		}
		sent++
	}))
	defer sink.Close()
	r := &trapReceiver{sinkURL: sink.URL, transitions: newTrapTransitions(0)}
	// A report of the lab's dead peer, as recorded, resent with the device's
	// clock moved on so that each one is a new attempt.
	lt := labByCapture(t, "bgp_transition")[2]
	uptime, err := strconv.Atoi(lt.Varbinds[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	const reports = 40
	for i := 0; i < reports; i++ {
		lt.Varbinds[0].Value = strconv.Itoa(uptime + i*4000)
		ev := buildEvent(lt, cedge81)
		r.forward(context.Background(), sink.Client(), ev)
		if i == 0 && (ev.BGP == nil || ev.BGP.TransitionClass != bgpNeverEstablished) {
			t.Fatalf("the fixture must be a never-established report: %+v", ev.BGP)
		}
	}
	if sent != loopFullTransitions || int(r.held) != reports-loopFullTransitions {
		t.Errorf("sent %d, held %d of %d", sent, r.held, reports)
	}
}
