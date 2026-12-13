// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// textcap_test.go — the two platforms whose capture command prints the packets:
// vEdge (decoded headers, stored as text) and FortiOS (whole frames, as pcap).

const vedgeVPNs = "vpn 0\n interface ge0/0\n  ip address 192.0.2.2/24\n  no shutdown\n !\n interface ge0/1\n !\n!\n" +
	"vpn 512\n interface eth0\n  ip dhcp-client\n !\n!\n"

const vedgeText = `tcpdump: listening on ge0_0, link-type EN10MB (Ethernet), capture size 128 bytes
10:00:00.100000 IP (tos 0xc0, ttl 255, id 1, offset 0, flags [DF], proto UDP (17), length 80)
    192.0.2.2.12346 > 192.0.2.9.12346: UDP, length 52
    error: this line is traffic, not an answer
^C
2 packets captured
2 packets received by filter
0 packets dropped by kernel
`

// fortiDump is laid out as the FortiOS documentation shows `verbose 3`.
const fortiDump = "interfaces=[wan1]\nfilters=[ ]\n" +
	"0.077434 arp who-has 10.109.16.163 tell 10.109.16.54\n" +
	"0x0000\t ffff ffff ffff e81c ba7e 1dd4 0806 0001\t.........~......\n" +
	"0x0010\t 0800 0604 0001 e81c ba7e 1dd4 0a6d 1036\t.........~...m.6\n" +
	"0x0020\t 0000 0000 0000 0a6d 10a3 \t.......m..\n\n" +
	"1.500000 10.0.0.1.80 -> 10.0.0.2.5000: psh 1 ack 2\n" +
	"0x0000\t 0009 0f09 0001 0050 56a3 0001 0800 4500\t.......PV.....E.\n\n" +
	"^C\n2 packets received by filter\n0 packets dropped by kernel\n"

func printing(t *testing.T, device string, req StartRequest, answer func(string) (string, error)) (Capture, *fixture) {
	t.Helper()
	fx := newFixture(t, nil)
	fx.devices["acme-vedge"] = Device{ID: "acme-vedge", Address: "10.1.0.5", Vendor: "cisco", OS: "viptela", TenantID: "acme"}
	fx.devices["acme-forti"] = Device{ID: "acme-forti", Address: "10.1.0.6", Vendor: "fortinet", OS: "FortiOS", TenantID: "acme"}
	fx.gw.answer = answer
	rec, err := fx.mgr.Start(t.Context(), fx.principal, fx.devices[device], req, "a@acme")
	if err != nil {
		t.Fatal(err)
	}
	got, err := fx.store.Get(t.Context(), "acme", false, device, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got, fx
}

func vedge(out string) func(string) (string, error) {
	return func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "show running-config vpn") {
			return vedgeVPNs, nil
		}
		return out, nil
	}
}

func TestVEdgeCapturesTextInTheInterfacesVPN(t *testing.T) {
	got, fx := printing(t, "acme-vedge", StartRequest{Login: testLogin, Interface: "eth0", DurationSec: 7, MaxPackets: 20, Filter: "udp and port 12346"}, vedge(vedgeText))
	if got.Status != StatusStored || got.Packets != 2 {
		t.Fatalf("capture = %+v", got)
	}
	want := []string{"show running-config vpn | nomore", `tcpdump vpn 512 interface eth0 options "-n -v -c 20 udp and port 12346"`}
	if ran := fx.gw.all(); strings.Join(ran, "\n") != strings.Join(want, "\n") {
		t.Errorf("ran %q, want %q", ran, want)
	}
	// Both at the prompt; only the capture is interrupted.
	if len(fx.gw.limits) != 2 || fx.gw.limits[0] != 0 || fx.gw.limits[1] != 7*time.Second {
		t.Errorf("limits = %v", fx.gw.limits)
	}
	w := fx.do(http.MethodGet, "/api/devices/acme-vedge/pcap/"+got.ID+"/download", "")
	if w.Code != http.StatusOK || w.Body.String() != vedgeText ||
		!strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") ||
		!strings.HasSuffix(w.Header().Get("Content-Disposition"), `.txt"`) {
		t.Errorf("download = %d %v", w.Code, w.Header())
	}
	if w := fx.do(http.MethodGet, "/api/devices/acme-vedge/pcap/"+got.ID, ""); !strings.Contains(w.Body.String(), `"format":"text"`) {
		t.Errorf("status = %s", w.Body.String())
	}
}

func TestVEdgeNeverCapturesInAGuessedVPN(t *testing.T) {
	got, fx := printing(t, "acme-vedge", StartRequest{Login: testLogin, Interface: "ge0/7", DurationSec: 1}, vedge(vedgeText))
	if got.Status != StatusFailed || !strings.Contains(got.Error, "ge0/7 is in no VPN") || len(fx.gw.all()) != 1 {
		t.Errorf("%s %q after %q", got.Status, got.Error, fx.gw.all())
	}
	if strings.Contains(got.Error, "192.0.2.2") {
		t.Error("the device's configuration reached the error")
	}
}

func TestFindVPN(t *testing.T) {
	for iface, want := range map[string]string{"ge0/0": "0", "ge0/1": "0", "eth0": "512", "ge0": "", "ge0/1.10": ""} {
		got, err := findVPN(strings.ReplaceAll(vedgeVPNs, "\n", "\r\n"), iface)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("findVPN(%s) = %q, %v; want %q", iface, got, err, want)
		}
	}
	// An interface of another section is not in the VPN above it.
	if got, err := findVPN("vpn 0\n!\nbridge 1\n interface ge0/3\n", "ge0/3"); err == nil {
		t.Errorf("found VPN %q", got)
	}
	for v, ok := range map[string]bool{"0": true, "512": true, "65530": true, "": false, "01": false, "-1": false, "70000": false, `0"`: false} {
		if validVPN(v) != ok {
			t.Errorf("validVPN(%q) = %v", v, !ok)
		}
	}
}

func TestFortiOSFramesBecomeACaptureFile(t *testing.T) {
	got, fx := printing(t, "acme-forti", StartRequest{Login: testLogin, Interface: "wan1", DurationSec: 5}, func(string) (string, error) { return fortiDump, nil })
	if got.Status != StatusStored || got.Packets != 2 {
		t.Fatalf("capture = %+v", got)
	}
	if ran := fx.gw.all(); len(ran) != 1 || ran[0] != "diagnose sniffer packet wan1 ' ' 3 2000" {
		t.Errorf("ran %q", ran)
	}
	raw, err := fx.mgr.Open(got)
	if err != nil {
		t.Fatal(err)
	}
	first, second := raw[24:], raw[24+16+42:]
	if n := binary.LittleEndian.Uint32(first[8:]); n != 42 || first[16+41] != 0xa3 {
		t.Errorf("first frame is %d bytes ending % x", n, first[16+40:16+42])
	}
	start := got.StartedAt.Unix()
	if s, us := binary.LittleEndian.Uint32(first), binary.LittleEndian.Uint32(first[4:]); int64(s) != start || us != 77434 {
		t.Errorf("first frame at %d.%06d", s, us)
	}
	if s, us := binary.LittleEndian.Uint32(second), binary.LittleEndian.Uint32(second[4:]); int64(s) != start+1 || us != 500000 {
		t.Errorf("second frame at %d.%06d", s, us)
	}
	if w := fx.do(http.MethodGet, "/api/devices/acme-forti/pcap/"+got.ID+"/download", ""); w.Header().Get("Content-Type") != pcapContentType {
		t.Errorf("content type %q", w.Header().Get("Content-Type"))
	}
}

func TestAPrintedCaptureThatDidNotFinishFails(t *testing.T) {
	quiet := "interfaces=[wan1]\nfilters=[ ]\n^C\n0 packets received by filter\n0 packets dropped by kernel\n"
	for _, c := range []struct{ name, device, out, reason string }{
		{"vEdge, cut short", "acme-vedge", "10:00:00.1 IP 1.1.1.1 > 2.2.2.2: ICMP\n", "did not run to its end"},
		{"vEdge, refused", "acme-vedge", "                     ^\nsyntax error: unknown argument\n", "refused the capture command: syntax error"},
		{"FortiOS, refused", "acme-forti", "command parse error before 'sniffer'\nCommand fail. Return code -61\n", "refused the capture command: command parse error"},
		{"FortiOS, unknown format", "acme-forti", "interfaces=[wan1]\nfilters=[ ]\nsomething new\n", "no packets in the answer"},
		{"FortiOS, a row lost", "acme-forti", strings.Replace(fortiDump, "0x0010", "0x0011", 1), "a row is missing"},
		{"FortiOS, a row garbled", "acme-forti", strings.Replace(fortiDump, "0a6d 10a3 \t", "0a6d 10a3 ", 1) + "0x0000\t zz", "could not be read"},
	} {
		got, _ := printing(t, c.device, StartRequest{Login: testLogin, Interface: "eth0", DurationSec: 1}, vedge(c.out))
		if got.Status != StatusFailed || !strings.Contains(got.Error, c.reason) {
			t.Errorf("%s: %s %q, want %q", c.name, got.Status, got.Error, c.reason)
		}
	}
	// A quiet interface is an answer, not a failure.
	for device, out := range map[string]string{"acme-forti": quiet, "acme-vedge": "^C\n0 packets captured\n0 packets received by filter\n"} {
		if got, _ := printing(t, device, StartRequest{Login: testLogin, Interface: "eth0", DurationSec: 1}, vedge(out)); got.Status != StatusStored || got.Packets != 0 {
			t.Errorf("quiet %s: %s %d %q", device, got.Status, got.Packets, got.Error)
		}
	}
}

func TestInterfaceNamesOfTheCaptureCommand(t *testing.T) {
	table := NewProfileCommandTable()
	for platform, names := range map[string]map[string]string{
		"arista_eos": {"Ethernet1": " et1 ", "ethernet28/1": " et28_1 ", "Ethernet3/2/1.100": " et3_2_1.100 ", "Management1": " ma1 ",
			"Management1/1": " ma1_1 ", "Vlan10": " vlan10 ", "Port-Channel5": " po5 ", "Loopback0": "", "Ethernet": "", "Ethernet1-2": "", "et1": ""},
		"cisco_nxos": {"Ethernet1/1": " front-panel ethernet1/1 ", "mgmt0": " mgmt ", "mgmt01": "", "Vlan10": "", "port-channel5": "", "loopback0": ""},
		// No list: the name is used as the device reports it.
		"juniper_junos": {"ge-0/0/0.100": " ge-0/0/0.100 "},
	} {
		for device, want := range names {
			set, err := table.For(platform, testRequest(device, ""))
			if want == "" {
				if !errors.Is(err, ErrInterfaceUnsupported) {
					t.Errorf("%s %s = %q, %v; want a refusal", platform, device, set.Start, err)
				}
				continue
			}
			if err != nil || !strings.Contains(set.Start[0], want) {
				t.Errorf("%s %s = %q, %v; want %q", platform, device, set.Start, err, want)
			}
		}
	}
}

func TestAnInterfaceThePlatformCannotCaptureIsRefusedAtTheStart(t *testing.T) {
	fx := newFixture(t, nil)
	w := fx.do(http.MethodPost, "/api/devices/acme-core/pcap", `{`+loginJSON+`,"interface":"Vlan10","duration_s":5}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "cannot capture on that interface: Vlan10") {
		t.Errorf("start = %d %s", w.Code, w.Body.String())
	}
	if ran := fx.gw.all(); len(ran) != 0 {
		t.Errorf("the device was sent %q", ran)
	}
}

// With one space before it, the ASCII column can look like one more hex group.
func TestAnAmbiguousLastRowIsRefused(t *testing.T) {
	if _, row, ok := parseDumpRow("0x0000 4142 4344 ABCD"); ok {
		t.Errorf("read % x", row)
	}
	if _, row, ok := parseDumpRow("0x0000 0a0b 0c0d ...."); !ok || len(row) != 4 {
		t.Errorf("a plain last row: % x, %v", row, ok)
	}
	if _, row, ok := parseDumpRow("0x0010\t 2020 2020 \t    \n"); !ok || len(row) != 4 {
		t.Errorf("a last row of spaces: % x, %v", row, ok)
	}
	if _, _, err := textCapture(strings.Repeat("x", 100)+"\n1 packet captured\n", 10); !errors.Is(err, ErrTooLarge) {
		t.Errorf("past the size limit: %v", err)
	}
}
