// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// scp_test.go — the SCP reader and the path grammar against a hostile peer.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const testMax int64 = 10 << 20

// ── the SCP reader, against a scripted hostile peer ─────────────────────────

// scpHeader renders a well-formed SCP source-mode file header.
func scpHeader(size int, name string) string { return fmt.Sprintf("C0644 %d %s\n", size, name) }

// runReadSCP drives readSCP over a scripted server stream and returns what the
// client wrote back (its acks) alongside the result.
func runReadSCP(t *testing.T, script []byte, maxBytes int64) ([]byte, *bytes.Buffer, error) {
	t.Helper()
	acks := &bytes.Buffer{}
	got, err := readSCP(bufio.NewReader(bytes.NewReader(script)), acks, maxBytes)
	return got, acks, err
}

func TestReadSCPReturnsExactlyTheDeclaredBytes(t *testing.T) {
	payload := bytes.Repeat([]byte("pcap"), 40)
	script := append([]byte(scpHeader(len(payload), "correlix-cap.pcap")), payload...)
	script = append(script, 0) // per-file status: OK

	got, acks, err := runReadSCP(t, script, testMax)
	if err != nil {
		t.Fatalf("readSCP = %v, want the happy path", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("readSCP returned %d bytes, want the %d declared", len(got), len(payload))
	}
	// Three acks: the opening one, the one that accepts the header, and the one
	// that closes the transfer.
	if acks.Len() != 3 || !bytes.Equal(acks.Bytes(), []byte{0, 0, 0}) {
		t.Fatalf("acks = %v, want three zero bytes", acks.Bytes())
	}
}

// TestReadSCPRefusesAnOversizeDeclarationWithoutAllocating: the bound is checked
// against the DECLARED size BEFORE make([]byte, size). If it were not, this test
// would try to allocate a terabyte and die — which is precisely the point.
func TestReadSCPRefusesAnOversizeDeclarationWithoutAllocating(t *testing.T) {
	const declared = 1 << 40 // 1 TiB
	script := []byte(scpHeader(declared, "correlix-cap.pcap"))

	got, acks, err := runReadSCP(t, script, testMax)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("readSCP = %v, want ErrTooLarge for a %d-byte declaration", err, int64(declared))
	}
	if got != nil {
		t.Fatalf("a refused transfer returned %d bytes — it must refuse, never truncate", len(got))
	}
	// Exactly ONE ack: the opening one. The second ack is what precedes the
	// allocation, so its absence is the observable proof that the size gate fired
	// before any buffer was made.
	if acks.Len() != 1 {
		t.Fatalf("readSCP wrote %d acks, want 1 — it proceeded past the size gate", acks.Len())
	}
	// And the boundary is exact: one byte over the cap is refused.
	if _, _, err := runReadSCP(t, []byte(scpHeader(65, "x.pcap")), 64); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("65 bytes against a 64-byte cap = %v, want ErrTooLarge", err)
	}
	body := append([]byte(scpHeader(64, "x.pcap")), bytes.Repeat([]byte{0xab}, 64)...)
	if _, _, err := runReadSCP(t, append(body, 0), 64); err != nil {
		t.Fatalf("64 bytes against a 64-byte cap = %v, want it accepted", err)
	}
}

func TestReadSCPRefusesMalformedAndRemoteErrorHeaders(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script []byte
		want   string
	}{
		{"bare newline", []byte("\n"), "empty response"},
		{"peer hung up before the header", []byte{}, "scp header"},
		{"no file header", []byte("D0755 0 adir\n"), "unexpected response"},
		{"too few fields", []byte("C0644 12\n"), "malformed file header"},
		{"non-numeric size", []byte("C0644 many x.pcap\n"), "malformed file size"},
		{"negative size", []byte("C0644 -1 x.pcap\n"), "malformed file size"},
		{"remote error byte 1", append([]byte{1}, []byte("scp: /var/tmp/x.pcap: No such file\n")...), "remote error"},
		{"remote error byte 2", append([]byte{2}, []byte("scp: protocol error\n")...), "remote error"},
	} {
		got, _, err := runReadSCP(t, tc.script, testMax)
		if err == nil {
			t.Errorf("%s: readSCP accepted it and returned %d bytes", tc.name, len(got))
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", tc.name, err, tc.want)
		}
		if got != nil {
			t.Errorf("%s: a refused transfer returned %d bytes", tc.name, len(got))
		}
	}
}

// TestReadSCPSanitizesRemoteText: the peer's error text is UNTRUSTED input that
// lands in an error string and then in a log (§8). Control bytes — a terminal
// escape, a newline that would forge a second log line — must not survive.
func TestReadSCPSanitizesRemoteText(t *testing.T) {
	hostile := "\x1b[2Jscp: \x07evil\x00\rforged-log-line: everything is fine"
	script := append([]byte{1}, []byte(hostile+"\n")...)
	_, _, err := runReadSCP(t, script, testMax)
	if err == nil {
		t.Fatal("a remote-error header was accepted")
	}
	for _, b := range []byte(err.Error()) {
		if b < 0x20 || b == 0x7f {
			t.Fatalf("a control byte (%#x) survived into the error text: %q", b, err.Error())
		}
	}
	if !strings.Contains(err.Error(), "evil") {
		t.Fatalf("sanitizing must keep the printable reason: %q", err.Error())
	}
}

func TestReadSCPRefusesANonZeroTrailingStatus(t *testing.T) {
	payload := []byte("not really a pcap")
	script := append([]byte(scpHeader(len(payload), "x.pcap")), payload...)
	script = append(script, 1)                                  // per-file status: failed
	script = append(script, []byte("disk read error\x07\n")...) // the peer's reason
	got, _, err := runReadSCP(t, script, testMax)
	if err == nil {
		t.Fatal("a transfer whose trailing status was non-zero was accepted as a capture")
	}
	if !strings.Contains(err.Error(), "transfer failed") || !strings.Contains(err.Error(), "disk read error") {
		t.Fatalf("err = %v, want it to say the transfer failed and why", err)
	}
	if got != nil {
		t.Fatalf("a failed transfer returned %d bytes", len(got))
	}
}

// TestReadSCPRefusesATruncatedBody: the declared size is the contract. A peer
// that declares more than it sends must fail, not hand back a short pcap.
func TestReadSCPRefusesATruncatedBody(t *testing.T) {
	script := append([]byte(scpHeader(64, "x.pcap")), bytes.Repeat([]byte{0xcd}, 16)...)
	got, _, err := runReadSCP(t, script, testMax)
	if err == nil {
		t.Fatalf("a body 48 bytes short of its declaration was accepted as %d bytes", len(got))
	}
	if !strings.Contains(err.Error(), "scp body") {
		t.Fatalf("err = %v, want it to name the body read", err)
	}
}

// TestReadLineBoundedRefusesAnUnterminatedLine: a peer that never sends a newline
// must produce an ERROR, not a silently truncated line that the header parser
// then treats as gospel.
func TestReadLineBoundedRefusesAnUnterminatedLine(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(strings.Repeat("A", 4096)))
	got, err := readLineBounded(r, 512)
	if err == nil {
		t.Fatalf("readLineBounded silently truncated an unterminated line to %q", got)
	}
	if len(got) != 512 {
		t.Fatalf("readLineBounded read %d bytes, want it to stop at the 512-byte bound", len(got))
	}
	// The bounded read is used for the SCP header, so an unterminated header is a
	// refusal all the way out.
	if _, _, err := runReadSCP(t, []byte(strings.Repeat("C", 4096)), testMax); err == nil {
		t.Fatal("an unterminated SCP header was accepted")
	}
}

// ── the remote-path grammar ─────────────────────────────────────────────────

func TestSafeRemotePathAcceptsMintedPathsAndRefusesEverythingElse(t *testing.T) {
	// The shapes the command table actually mints, per vendor.
	for _, ok := range []string{
		"bootflash:correlix-0123456789abcdef0123456789abcdef.pcap",
		"/var/tmp/correlix-0123456789abcdef0123456789abcdef.pcap",
		"/mnt/flash/correlix-0123456789abcdef0123456789abcdef.pcap",
		"flash:/correlix-0123456789abcdef0123456789abcdef.pcap",
		"/var/tmp/correlix-0123456789abcdef0123456789abcdef.pcap",
	} {
		if err := SafeRemotePath(ok); err != nil {
			t.Errorf("SafeRemotePath(%q) = %v, want accepted", ok, err)
		}
	}
	for _, bad := range []string{
		"/var/tmp/x.pcap; reboot",
		"/var/tmp/x.pcap && reboot",
		"/var/tmp/x.pcap | sh",
		"/var/tmp/$(reboot).pcap",
		"/var/tmp/`reboot`.pcap",
		"/var/tmp/x.pcap\nconfigure terminal",
		"/var/tmp/x.pcap\rreload",
		"/var/tmp/x.pcap > /etc/passwd",
		"/var/tmp/x.pcap*",
		`/var/tmp/"x".pcap`,
		"/var/tmp/'x'.pcap",
		"/var/tmp/x.pcap #",
		"../../etc/shadow",
		"/var/tmp/../../etc/shadow",
		"/var/tmp/..",
		"/var/tmp/" + strings.Repeat("a", 256) + ".pcap",
	} {
		if err := SafeRemotePath(bad); err == nil {
			t.Errorf("INJECTION ACCEPTED: SafeRemotePath(%q) = nil", bad)
		}
	}
}
