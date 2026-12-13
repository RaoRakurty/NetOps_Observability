// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"
)

// trap_loop.go — a BGP session that keeps retrying and has never come up is
// summarised, not stored report by report (owner, noise #2, 2026-12-13).
//
// A peer that is down for good (wrong address, not built yet) cycles idle ↔
// active for ever, and IOS-XE sends about six notifications per cycle. On the
// lab one such peer wrote 27,000 documents in three days, every one saying what
// the first one said.
//
// What is held is narrow on purpose:
//   - only reports classed never_established or progressing. The correlation
//     engine already sets both aside (a session that never worked did not fail),
//     so no RCA evidence is lost. session_lost, session_up and unknown always
//     pass, and the first two end the loop;
//   - only after loopFullTransitions moves have been stored in full;
//   - never a state or a BGP error this loop has not shown yet.
//
// What was held is said, not hidden: every loopSummaryEvery one report is
// published with the number held since the last (repeats_held, repeats_since),
// and so is whatever ends the loop. The running total is the metric
// collector_traps_held. After a restart the loop is simply learned again.
const (
	loopFullTransitions = 6 // three idle ↔ active cycles
	loopSummaryEvery    = 15 * time.Minute
	loopMaxSeen         = 16 // distinct state+error pairs remembered per loop
	trapsHeldMetricEach = 100
)

// retryLoop is one peer's run of failed attempts (part of its peerMemory).
type retryLoop struct {
	transitions int
	lastReport  time.Time
	published   time.Time
	held        int
	heldSince   time.Time
	seen        map[string]struct{}
}

// holdRepeat reports whether this BGP report only repeats a retry loop and is
// to be counted instead of published. It stamps the count on the report that is
// published next. Call it after the report was grouped and classified.
func (t *trapTransitions) holdRepeat(ev *TrapEvent, now time.Time) bool {
	if t == nil || ev.BGP == nil || ev.TransitionID == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	m, ok := t.peers.get(ev.CorrelationKey)
	if !ok {
		return false
	}
	l := &m.loop
	switch ev.BGP.TransitionClass {
	case bgpNeverEstablished, bgpProgressing:
	case bgpSessionLost, bgpSessionUp:
		l.release(ev, now)
		*l = retryLoop{}
		return false
	default:
		l.release(ev, now) // says nothing about whether the session ever worked
		return false
	}
	if l.transitions > 0 && (now.Sub(l.lastReport) > peerHistoryHorizon || now.Before(l.lastReport.Add(-transitionWindow))) {
		// It stopped and started again, or the clock stepped back: a new loop,
		// shown in full. What the old one held is said by this first report.
		*l = retryLoop{held: l.held, heldSince: l.heldSince}
	}
	l.lastReport = now
	if ev.TransitionRepresentative {
		l.transitions++
	}
	news := l.note(loopNews(ev.BGP))
	due := ev.TransitionRepresentative && now.Sub(l.published) >= loopSummaryEvery
	if l.transitions <= loopFullTransitions || news || due {
		l.release(ev, now)
		return false
	}
	if l.held == 0 {
		l.heldSince = now
	}
	l.held++
	return true
}

// release publishes ev, carrying the number of reports held before it.
func (l *retryLoop) release(ev *TrapEvent, now time.Time) {
	l.published = now
	if l.held == 0 {
		return
	}
	ev.RepeatsHeld, ev.RepeatsSince = l.held, l.heldSince.UTC().Format(time.RFC3339Nano)
	l.held, l.heldSince = 0, time.Time{}
}

// note remembers what a report said and reports whether it is new to the loop.
func (l *retryLoop) note(what string) bool {
	if _, known := l.seen[what]; known {
		return false
	}
	if len(l.seen) >= loopMaxSeen {
		return false // a sender varying its error text cannot keep the loop open
	}
	if l.seen == nil {
		l.seen = map[string]struct{}{}
	}
	l.seen[what] = struct{}{}
	return true
}

// loopNews is the part of a report that can differ between two attempts.
func loopNews(b *TrapBGP) string {
	s := b.State
	if b.LastErrorCode != nil {
		s += "|" + strconv.Itoa(*b.LastErrorCode)
	}
	if b.LastErrorSubcode != nil {
		s += "|" + strconv.Itoa(*b.LastErrorSubcode)
	}
	return s
}

// countHeld accounts one held report: an absolute counter like the rest of the
// collector_* family, emitted with the first and then every
// trapsHeldMetricEach reports, so the saving does not turn into metric writes.
func (r *trapReceiver) countHeld(ctx context.Context) {
	n := atomic.AddUint64(&r.held, 1)
	if n == 1 || n%trapsHeldMetricEach == 0 {
		emitMetrics(ctx, fmt.Sprintf(`collector_traps_held{reason="bgp_never_established"} %d %d`, n, time.Now().UnixMilli()))
	}
}
