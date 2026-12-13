// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"
)

// ciscoDump is the sample in Cisco's IOS-XE 3S Embedded Packet Capture guide
// (first packet whole, second cut to two rows).
const ciscoDump = `
0
 0000:  01005E00 00020000 0C07AC1D 080045C0   ..^...........E.
 0010:  00300000 00000111 CFDC091D 0002E000   .0..............
 0020:  000207C1 07C1001C 802A0000 10030AFA   .........*......
 0030:  1D006369 73636F00 0000091D 0001       ..example.......

1
 0000:  01005E00 0002001B 2BF69280 080046C0   ..^.....+.....F.
 0010:  0020

`

var dumpAt = time.Date(2026, 12, 13, 10, 0, 0, 5000, time.UTC)

func TestACiscoDumpBecomesACaptureFile(t *testing.T) {
	got, err := hexDumpToPCAP(strings.ReplaceAll(ciscoDump, "\n", "\r\n"), dumpAt, MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if n := countPackets(got); n != 2 {
		t.Fatalf("%d packets, want 2", n)
	}
	rec := got[24:]
	if s, us, n := binary.LittleEndian.Uint32(rec), binary.LittleEndian.Uint32(rec[4:]), binary.LittleEndian.Uint32(rec[8:]); int64(s) != dumpAt.Unix() || us != 5 || n != 62 {
		t.Errorf("first record = %d.%06d, %d bytes; want 62 bytes at the capture start", s, us, n)
	}
	if first := rec[16 : 16+62]; !bytes.HasPrefix(first, []byte{0x01, 0x00, 0x5e, 0, 0, 2}) || !bytes.HasSuffix(first, []byte{0x09, 0x1d, 0, 1}) {
		t.Errorf("first packet = % x", first)
	}
	if last := got[len(got)-18:]; last[0] != 1 || last[16] != 0 || last[17] != 0x20 {
		t.Errorf("second packet = % x", last)
	}
}

func TestTheOtherDumpStyleIsReadToo(t *testing.T) {
	got, err := hexDumpToPCAP("Starting the packet display ........ Press Ctrl + Shift + 6 to exit\n\n"+
		"0000  54 75 d0 3a 85 3f 00 00 00 00 03 01 08 00 45 00   Tu.:.?........E.\n0010  00 54 ab                                          .T.\n", dumpAt, MaxBytes)
	if err != nil || countPackets(got) != 1 || len(got) != 24+16+19 {
		t.Errorf("%d bytes, %d packets, %v", len(got), countPackets(got), err)
	}
}

func TestADamagedDumpIsNeverACapture(t *testing.T) {
	row := func(off string) string {
		return " " + off + ":  01005E00 00020000 0C07AC1D 080045C0   ..^...........E.\n"
	}
	for name, text := range map[string]string{
		"a missing row":            row("0000") + row("0020"),
		"a missing first row":      row("0010"),
		"a row after a short one":  " 0000:  01005E00   ..^.\n" + row("0010"),
		"a row repeated":           row("0000") + row("0010") + row("0010"),
		"an answer we cannot read": "Capture buffer format is not supported here\n",
	} {
		if got, err := hexDumpToPCAP(text, dumpAt, MaxBytes); !errors.Is(err, errDump) || got != nil {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
	}
	if _, err := hexDumpToPCAP(strings.Repeat(row("0000"), 100), dumpAt, 1000); !errors.Is(err, ErrTooLarge) {
		t.Errorf("past the size limit: %v, want ErrTooLarge", err)
	}
	// Nothing captured and nothing said is a real, empty answer.
	if got, err := hexDumpToPCAP("\r\n", dumpAt, MaxBytes); err != nil || len(got) != 24 {
		t.Errorf("an empty buffer: %d bytes, %v", len(got), err)
	}
}

func FuzzHexDumpToPCAP(f *testing.F) {
	f.Add(ciscoDump)
	f.Add(" 0000:  01 02\n")
	f.Fuzz(func(t *testing.T, text string) {
		const most = 4096
		got, err := hexDumpToPCAP(text, dumpAt, most)
		if err != nil {
			return
		}
		if len(got) > most || len(got) < 24 {
			t.Fatalf("%d bytes", len(got))
		}
		for rest := got[24:]; len(rest) > 0; { // every record must be whole
			if len(rest) < 16 || len(rest) < 16+int(binary.LittleEndian.Uint32(rest[8:])) {
				t.Fatalf("a broken record: % x", rest)
			}
			rest = rest[16+binary.LittleEndian.Uint32(rest[8:]):]
		}
	})
}

func TestRefusalFindsTheLineThatSaysNo(t *testing.T) {
	for out, want := range map[string]string{
		"monitor capture X\n     ^\r\n% Invalid input detected at '^' marker.\r\n": "% Invalid input detected at '^' marker.",
		"Syntax error while parsing 'ethanalyzer'":                                 "Syntax error while parsing 'ethanalyzer'",
		"error: interface not found":                                               "error: interface not found",
		"*Dec 13 10:00:00: %BUFCAP-6-ENABLE: Capture Point X enabled.":             "",
		"Started capture point : X":                                                "",
		"":                                                                         "",
	} {
		if got := refusal(out); got != want {
			t.Errorf("refusal(%q) = %q, want %q", out, got, want)
		}
	}
}
