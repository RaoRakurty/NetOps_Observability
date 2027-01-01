// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sdwan_bfd_history.go — what happened to an edge's tunnels between two polls.
//
// The list of sessions says how things stand. An edge takes a lost session off that list
// within seconds, so a poll every minute and a half does not see most losses there: the row
// is gone, and gone is not lost. The same agent keeps bfdHistoryListTable, a few rows per
// session with the edge's own time: down, up, down again. That is a record of the loss and
// not a guess from a missing row.
//
// Checked against the log of two edges (Viptela 20.6.1, 2026-12-29 and 30): of 34 outages of a
// tunnel in the log, 32 were in the history. The other two were the oldest of a session whose
// rows had been reused. The history had seven outages that the log had not, because the log
// travels over the network that failed. In a fast flap the edge can give the second loss the
// time of the first: the loss is told, the number of flaps is not reliable.

// OverlayChange is one change of a tunnel's state, in the words of the edge that saw it.
type OverlayChange struct {
	At          time.Time `json:"at"`        // the edge's own clock
	SystemIP    string    `json:"system_ip"` // of the other end
	LocalColor  string    `json:"local_color"`
	RemoteColor string    `json:"remote_color"`
	State       string    `json:"state"` // up | down | admin-down | inactive
}

const (
	bfdHistSystemIP = 7
	bfdHistState    = 10
	bfdHistTime     = 11
	bfdHistDeleted  = 14

	// changesKept is how long a change is told. It is also how old one may be when it is
	// first read: after a restart the history still holds yesterday's losses.
	changesKept = 10 * time.Minute
	// clockAhead is how far an edge's clock may run ahead of ours.
	clockAhead = 2 * time.Minute
	// historyTriesMax bounds what one change costs on an edge that does not answer.
	historyTriesMax = 3
)

// historyEntry is bfdHistoryListEntry: the table beside the list of sessions, in both families.
func (m sdwanMIB) historyEntry() []int { return append(col(m.bfdEntry[:len(m.bfdEntry)-2], 2), 1) }

// tlocNames remembers which transport an address belongs to, from the lists of sessions read so
// far. A row of the history has the two addresses, and one colour of which the MIB does not say
// whose it is. "" is an address that was seen with more than one transport: it names none.
type tlocNames struct{ local, remote map[string]string }

func (n *tlocNames) learn(src, dst, dstPort, sys, localColor, remoteColor string, maxNames int) {
	if n == nil || localColor == "" || remoteColor == "" {
		return
	}
	if n.local == nil || len(n.local)+len(n.remote) > maxNames {
		n.local, n.remote = map[string]string{}, map[string]string{}
	}
	put := func(m map[string]string, k, v string) {
		if was, seen := m[k]; seen && was != v {
			v = ""
		}
		m[k] = v
	}
	put(n.local, src, localColor)
	put(n.remote, sys+"|"+dst, remoteColor)
	n.remote[sys+"|"+dst+"|"+dstPort] = remoteColor // two transports behind one translated address
}

func (n *tlocNames) of(src, dst, dstPort, sys string) (local, remote string, ok bool) {
	local, remote = n.local[src], n.remote[sys+"|"+dst+"|"+dstPort]
	if remote == "" {
		remote = n.remote[sys+"|"+dst]
	}
	return local, remote, local != "" && remote != ""
}

// changeStats says what was read and not told.
type changeStats struct {
	Unnamed   int // the transports of the two ends are not known
	Removed   int // up, then taken off the list with no loss before: not a fault
	ClockAway int // the edge's clock is ahead of ours by more than clockAhead
}

type historyRow struct {
	at      time.Time
	n       int // the edge's own number of the row
	state   string
	deleted bool
}

// readBFDChanges reads the recent changes from the edge's own history: the times of all rows,
// then the rest of the rows of each session in which something happened. An error can come with
// changes: those of the sessions that were read.
func readBFDChanges(ctx context.Context, walk walkFn, addr string, creds snmpCreds, mib string, names *tlocNames, now time.Time, maxRows int) ([]OverlayChange, changeStats, error) {
	var st changeStats
	var m *sdwanMIB
	for i := range sdwanMIBs {
		if sdwanMIBs[i].name == mib {
			m = &sdwanMIBs[i]
		}
	}
	if m == nil {
		return nil, st, fmt.Errorf("sdwan bfd history: unknown MIB family %q", mib)
	}
	entry := m.historyEntry()
	times, truncated, err := walk(ctx, addr, creds, col(entry, bfdHistTime), maxRows)
	if err != nil {
		return nil, st, err
	}
	if truncated {
		err = fmt.Errorf("sdwan bfd history: more than %d rows", maxRows) // told below, with what was read
	}
	rows, recent := map[string][]historyRow{}, map[string]bool{}
	for idx, when := range times {
		cut := strings.LastIndexByte(idx, '.')
		if cut < 0 {
			continue
		}
		n, nerr := strconv.Atoi(idx[cut+1:])
		at, timed := controlTime(when.str())
		if nerr != nil || !timed {
			continue
		}
		rows[idx[:cut]] = append(rows[idx[:cut]], historyRow{at: at, n: n})
		if !at.Before(now.Add(-changesKept)) {
			recent[idx[:cut]] = true
		}
	}
	keys := make([]string, 0, len(recent))
	for key := range recent {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	seen := map[OverlayChange]bool{}
	var out []OverlayChange
	for _, key := range keys {
		arcs, ok := parseArcs(key)
		bi, isSession := parseBFDIndex(key)
		if !ok || !isSession {
			continue
		}
		cells := map[int]map[string]berVal{}
		for _, c := range []int{bfdHistState, bfdHistSystemIP, bfdHistDeleted} {
			vals, _, werr := walk(ctx, addr, creds, append(col(entry, c), arcs...), maxRows)
			if werr != nil {
				sortChanges(out)
				return out, st, werr
			}
			cells[c] = vals
		}
		sys, whole := "", rows[key][:0]
		for _, r := range rows[key] {
			n := strconv.Itoa(r.n)
			state, read := cells[bfdHistState][n]
			ip, named := cells[bfdHistSystemIP][n]
			if !read || !named || !isIntegerTag(state.tag) {
				continue // the row came or went between two columns
			}
			del, told := cells[bfdHistDeleted][n]
			r.state, r.deleted, sys = stateName(state), told && del.int() != 0, addrValue(ip)
			whole = append(whole, r)
		}
		local, remote, known := names.of(bi.src, bi.dst, bi.dstPort, sys)
		for _, r := range changesOf(whole, now, &st) {
			if !known || sys == "" {
				st.Unnamed++
				continue
			}
			ch := OverlayChange{At: r.at.UTC(), SystemIP: sys, LocalColor: local, RemoteColor: remote, State: r.state}
			if !seen[ch] {
				seen[ch] = true
				out = append(out, ch)
			}
		}
	}
	sortChanges(out)
	return out, st, err
}

// changesOf returns the rows of one session that are a recent change of its state.
func changesOf(rs []historyRow, now time.Time, st *changeStats) []historyRow {
	sort.Slice(rs, func(i, j int) bool {
		if !rs[i].at.Equal(rs[j].at) {
			return rs[i].at.Before(rs[j].at)
		}
		return rs[i].n < rs[j].n
	})
	var out []historyRow
	was := ""
	for _, r := range rs {
		before, recent := was, !r.at.Before(now.Add(-changesKept))
		switch {
		case r.deleted:
			// The edge takes the session off its list. After a loss that is the end of a
			// record. After "up" somebody removed the tunnel.
			if was = ""; before == "up" && recent {
				st.Removed++
			}
			continue
		case r.state == "init" || r.state == "invalid" || r.state == "unknown":
			continue
		}
		was = r.state
		switch {
		case r.state == before || !recent:
		case r.state == "down" && before != "up":
			// Every session starts in down. After a shutdown, down is the first step back.
		case r.at.After(now.Add(clockAhead)):
			st.ClockAway++
		default:
			out = append(out, r)
		}
	}
	return out
}

// withChanges joins what the last polls told and what this one read. A change stays for
// changesKept, so a reader that comes once a minute misses none.
func withChanges(before, read []OverlayChange, now time.Time) []OverlayChange {
	seen := map[OverlayChange]bool{}
	var out []OverlayChange
	for _, chs := range [][]OverlayChange{before, read} {
		for _, ch := range chs {
			if !seen[ch] && !ch.At.Before(now.Add(-changesKept)) {
				seen[ch] = true
				out = append(out, ch)
			}
		}
	}
	sortChanges(out)
	return out
}

func sortChanges(chs []OverlayChange) {
	sort.Slice(chs, func(i, j int) bool {
		a, b := chs[i], chs[j]
		if !a.At.Equal(b.At) {
			return a.At.Before(b.At)
		}
		return a.SystemIP+a.LocalColor+a.RemoteColor+a.State < b.SystemIP+b.LocalColor+b.RemoteColor+b.State
	})
}
