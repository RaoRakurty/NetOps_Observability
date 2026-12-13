// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// hexdump.go — packets a device printed as text, turned back into a pcap file.
//
// Cisco IOS-XE (`show monitor capture NAME buffer dump`) prints, per packet, an
// index line and then rows of offset, up to sixteen bytes and an ASCII column:
//
//	0
//	 0000:  01005E00 00020000 0C07AC1D 080045C0   ..^...........E.
//	 0010:  00300000 0001                         .0....
//
// Other releases print two-digit groups and no colon. Both are read. FortiOS
// (`diagnose sniffer packet PORT FILTER 3`) prints the time since the capture
// began and one decoded line, then the rows with a 0x offset:
//
//	0.077434 arp who-has 10.0.0.1 tell 10.0.0.2
//	0x0000	 ffff ffff ffff e81c ba7e 1dd4 0806 0001	.........~......
//
// The text comes from a device (§3), so the rule is all or nothing: a row that
// does not continue the packet before it is an error. A damaged dump must never
// become a capture that looks complete.

const dumpRow = 16

var errDump = errors.New("the packets the device printed could not be read")

// sinceStart is the packet time FortiOS prints: seconds since the capture began.
var sinceStart = regexp.MustCompile(`^([0-9]{1,4}\.[0-9]{6}) `)

// nothingSeen is how a sniffer says that it saw no packet.
var nothingSeen = regexp.MustCompile(`(?m)\b0 packets (?:received by filter|captured)`)

// hexDumpToPCAP converts a dump. at is the start of the capture; a packet whose
// time the device did not print gets that time.
func hexDumpToPCAP(text string, at time.Time, maxBytes int64) ([]byte, error) {
	out := make([]byte, 24)
	binary.LittleEndian.PutUint32(out[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(out[4:], 2)
	binary.LittleEndian.PutUint16(out[6:], 4)
	binary.LittleEndian.PutUint32(out[16:], 1<<16)
	binary.LittleEndian.PutUint32(out[20:], 1) // LINKTYPE_ETHERNET

	var packet []byte
	var when, next time.Duration // of packet, and of the rows still to come
	flush := func() {
		if len(packet) == 0 {
			return
		}
		rec, ts := make([]byte, 16), at.Add(when)
		binary.LittleEndian.PutUint32(rec[0:], uint32(ts.Unix()))            // #nosec G115 -- libpcap's field is 32 bits until 2106
		binary.LittleEndian.PutUint32(rec[4:], uint32(ts.Nanosecond()/1000)) // #nosec G115 -- always below one million
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(packet)))          // #nosec G115 -- bounded by maxBytes
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(packet)))         // #nosec G115 -- bounded by maxBytes
		out = append(append(out, rec...), packet...)
		packet = packet[:0]
	}
	other := ""
	for line := range strings.Lines(text) {
		offset, row, ok := parseDumpRow(line)
		if !ok {
			if strings.HasPrefix(strings.TrimSpace(line), "0x") {
				return nil, fmt.Errorf("%w: %q", errDump, clip(strings.TrimSpace(line)))
			}
			if m := sinceStart.FindStringSubmatch(line); m != nil {
				if d, err := time.ParseDuration(m[1] + "s"); err == nil {
					next = d
				}
			}
			if t := strings.TrimSpace(line); t != "" {
				if _, err := strconv.Atoi(t); err != nil && other == "" {
					other = t
				}
			}
			continue
		}
		if offset == 0 {
			flush()
			when = next
		} else if offset != len(packet) || len(packet)%dumpRow != 0 {
			return nil, fmt.Errorf("%w: a row is missing before %q", errDump, clip(strings.TrimSpace(line)))
		}
		packet = append(packet, row...)
		if int64(len(out)+16+len(packet)) > maxBytes {
			return nil, ErrTooLarge
		}
	}
	flush()
	if len(out) == 24 && other != "" && !nothingSeen.MatchString(text) {
		// Not necessarily an empty buffer: it may be a format we do not know.
		return nil, fmt.Errorf("%w: no packets in the answer, which begins %q", errDump, clip(other))
	}
	return out, nil
}

// parseDumpRow reads one "offset: hex hex  ascii" row.
func parseDumpRow(line string) (offset int, row []byte, ok bool) {
	// A tab ends the offset, or the bytes: to this parser it is two spaces.
	// Trailing spaces stay: they can be the ASCII column of a row of spaces.
	line = strings.TrimLeft(strings.TrimRight(strings.ReplaceAll(line, "\t", "  "), "\r\n"), " ")
	head, rest, found := strings.Cut(line, " ")
	head, prefixed := strings.CutPrefix(strings.TrimSuffix(head, ":"), "0x")
	if !found || len(head) < 4 || len(head) > 8 {
		return 0, nil, false
	}
	off, err := strconv.ParseUint(head, 16, 31)
	if err != nil {
		return 0, nil, false
	}
	rest = strings.TrimLeft(rest, " ")
	for len(row) < dumpRow {
		group, tail, _ := strings.Cut(rest, " ")
		b, err := hex.DecodeString(strings.TrimRight(group, "\r\n"))
		if err != nil && prefixed && len(rest) == len(row) {
			break // one space before an ASCII column of exactly one character a byte
		}
		if err != nil || len(b) == 0 || len(row)+len(b) > dumpRow {
			return 0, nil, false
		}
		row = append(row, b...)
		// One space separates groups; more begin the ASCII column.
		if tail == "" && prefixed && len(row) < dumpRow {
			// FortiOS always prints the column, so the last group may be it.
			return 0, nil, false
		}
		if tail == "" || tail[0] == ' ' {
			break
		}
		rest = tail
	}
	return int(off), row, true
}

// refusal returns the line with which a device CLI rejected a command, or "".
func refusal(out string) string {
	for line := range strings.Lines(out) {
		t := strings.TrimSpace(line)
		low := strings.ToLower(t)
		for _, p := range []string{"% ", "%error", "error:", "syntax error", "unknown command",
			"command parse error", "command fail", "unknown action"} {
			if strings.HasPrefix(low, p) {
				return clip(t)
			}
		}
	}
	return ""
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return clip(strings.TrimSpace(s[strings.LastIndexByte(s, '\n')+1:]))
}

// clip bounds device text that ends up in an error.
func clip(s string) string {
	const most = 200
	if len(s) > most {
		s = strings.ToValidUTF8(s[:most], "") + "…"
	}
	return s
}
