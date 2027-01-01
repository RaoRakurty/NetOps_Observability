// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"bufio"
	"context"
	"errors"
	"net"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ── an in-memory MIB: column OID → row index → value ─────────────────────────

type fakeMIB struct {
	mu     sync.Mutex
	cols   map[string]map[string]berVal
	failOn map[string]error // column → error
	walks  []string         // columns walked, in order
}

func newFakeMIB() *fakeMIB {
	return &fakeMIB{cols: map[string]map[string]berVal{}, failOn: map[string]error{}}
}

func (m *fakeMIB) set(colOID []int, idx string, v berVal) {
	k := oidStr(colOID)
	if m.cols[k] == nil {
		m.cols[k] = map[string]berVal{}
	}
	m.cols[k][idx] = v
}

func (m *fakeMIB) walk(_ context.Context, _ string, _ snmpCreds, colOID []int, maxRows int) (map[string]berVal, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := oidStr(colOID)
	m.walks = append(m.walks, k)
	if err := m.failOn[k]; err != nil {
		return nil, false, err
	}
	rows := m.cols[k]
	for c, all := range m.cols { // a walk that starts inside a column
		if inside, ok := strings.CutPrefix(k, c+"."); ok && rows == nil {
			rows = map[string]berVal{}
			for idx, v := range all {
				if rest, under := strings.CutPrefix(idx, inside+"."); under {
					rows[rest] = v
				}
			}
		}
	}
	keys := make([]string, 0, len(rows))
	for r := range rows {
		keys = append(keys, r)
	}
	sort.Strings(keys)
	out := map[string]berVal{}
	for i, r := range keys {
		if i >= maxRows {
			return out, true, nil
		}
		out[r] = rows[r]
	}
	return out, false, nil
}

func oidStr(o []int) string {
	ss := make([]string, len(o))
	for i, a := range o {
		ss[i] = strconv.Itoa(a)
	}
	return strings.Join(ss, ".")
}

func intVal(n int64) berVal  { return berVal{tag: 0x02, raw: berInt(int(n))[2:]} }
func strVal(s string) berVal { return berVal{tag: 0x04, raw: []byte(s)} }
func ipVal(a, b, c, d byte) berVal {
	return berVal{tag: 0x40, raw: []byte{a, b, c, d}}
}

// bfdIdx builds a session row index in the LENGTH-PREFIXED form.
func bfdIdx(src, dst [4]int, proto int) string {
	p := []int{4, src[0], src[1], src[2], src[3], 4, dst[0], dst[1], dst[2], dst[3], proto, 12346, 12346}
	return oidStr(p)
}

func tlocIdx(name string, encap int) string {
	p := []int{len(name)}
	for _, c := range name {
		p = append(p, int(c))
	}
	return oidStr(append(p, encap))
}

// seedEdge loads one edge's identity, two TLOCs and a set of sessions into m
// under MIB family fam.
func seedEdge(m *fakeMIB, fam sdwanMIB, sysIP [4]byte, personality string) {
	m.set(col(fam.local, localSystemIP), "0", ipVal(sysIP[0], sysIP[1], sysIP[2], sysIP[3]))
	m.set(col(fam.local, localSiteID), "0", intVal(100))
	m.set(fam.personality, "0", strVal(personality))
	for _, t := range []struct {
		name         string
		total, up, f int64
	}{{"GigabitEthernet1", 4, 4, 0}, {"GigabitEthernet2", 4, 4, 1}} {
		m.set(col(fam.tlocEntry, tlocTotal), tlocIdx(t.name, 2), intVal(t.total))
		m.set(col(fam.tlocEntry, tlocUp), tlocIdx(t.name, 2), intVal(t.up))
		m.set(col(fam.tlocEntry, tlocFlap), tlocIdx(t.name, 2), intVal(t.f))
	}
}

// addSession adds one BFD session row.
func addSession(m *fakeMIB, fam sdwanMIB, src, dst [4]int, peerSys [4]byte, site, lcolor, rcolor, state int64) {
	idx := bfdIdx(src, dst, 2)
	m.set(col(fam.bfdEntry, bfdSystemIP), idx, ipVal(peerSys[0], peerSys[1], peerSys[2], peerSys[3]))
	m.set(col(fam.bfdEntry, bfdSiteID), idx, intVal(site))
	m.set(col(fam.bfdEntry, bfdLocalColor), idx, intVal(lcolor))
	m.set(col(fam.bfdEntry, bfdColor), idx, intVal(rcolor))
	m.set(col(fam.bfdEntry, bfdState), idx, intVal(state))
}

var lim = overlayLimits{maxSessionRows: 1000, maxTLOCRows: 64, maxOMPRows: 100}

// ── index parsing ────────────────────────────────────────────────────────────

func TestParseBFDIndexBothEncodings(t *testing.T) {
	for _, c := range []struct {
		idx            string
		src, dst, prot string
	}{
		{"10.0.0.1.10.0.0.2.2.12346.12346", "10.0.0.1", "10.0.0.2", "ipsec"},   // fixed-size IPv4
		{"4.10.0.0.1.4.10.0.0.2.1.12346.12346", "10.0.0.1", "10.0.0.2", "gre"}, // length-prefixed
		{"4.4.4.4.4.4.4.4.2.12346.12346", "4.4.4.4", "4.4.4.4", "ipsec"},       // a 4.x address, fixed-size (11 arcs)
		{"4.4.4.4.4.4.4.4.4.4.2.12346.12346", "4.4.4.4", "4.4.4.4", "ipsec"},   // the same, length-prefixed (13 arcs)
	} {
		bi, ok := parseBFDIndex(c.idx)
		if !ok || bi.src != c.src || bi.dst != c.dst || bi.proto != c.prot {
			t.Errorf("%s → %+v ok=%v, want %s→%s %s", c.idx, bi, ok, c.src, c.dst, c.prot)
		}
	}
	for _, bad := range []string{"", "1.2.3", "5.10.0.0.1.4.10.0.0.2.1.1.1", "10.0.0.300.10.0.0.2.2.1.1", "a.b"} {
		if _, ok := parseBFDIndex(bad); ok {
			t.Errorf("%q parsed but should not", bad)
		}
	}
}

func TestParseTLOCIndex(t *testing.T) {
	if n, e, ok := parseTLOCIndex(tlocIdx("ge0/0", 2)); !ok || n != "ge0/0" || e != "ipsec" {
		t.Fatalf("prefixed: %q %q %v", n, e, ok)
	}
	// No length octet: every arc but the last is the name.
	if n, e, ok := parseTLOCIndex("103.101.48.47.49.1"); !ok || n != "ge0/1" || e != "gre" {
		t.Fatalf("unprefixed: %q %q %v", n, e, ok)
	}
	if _, _, ok := parseTLOCIndex("3.1.2.3.2"); ok {
		t.Fatal("non-printable interface name accepted")
	}
}

// ── the probe and the session fold ───────────────────────────────────────────

func TestProbeFindsTheRightMIBFamily(t *testing.T) {
	for _, fam := range sdwanMIBs {
		m := newFakeMIB()
		seedEdge(m, fam, [4]byte{10, 255, 0, 1}, "vedge")
		f, err := probeOverlay(context.Background(), m.walk, "x", v2c("c"), lim)
		if err != nil {
			t.Fatalf("%s: %v", fam.name, err)
		}
		if f.MIB != fam.name || f.Capability != OverlayAvailable || f.SystemIP != "10.255.0.1" ||
			f.Personality != "vedge" || f.SiteID != "100" || len(f.TLOCs) != 2 {
			t.Fatalf("%s: %+v", fam.name, f)
		}
		if f.TLOCs[1].Interface != "GigabitEthernet2" || f.TLOCs[1].Flaps != 1 || f.TLOCs[1].Encap != "ipsec" {
			t.Fatalf("%s TLOC: %+v", fam.name, f.TLOCs)
		}
	}
}

func TestProbeOnADeviceWithoutSDWANMIBs(t *testing.T) {
	m := newFakeMIB() // answers nothing under either family
	f, err := probeOverlay(context.Background(), m.walk, "x", v2c("c"), lim)
	if err != nil || f.Capability != OverlayNotAnswering || f.MIB != "" {
		t.Fatalf("got %+v err=%v", f, err)
	}
	// The probe costs two short walks per family, nothing more.
	if len(m.walks) != 4 {
		t.Fatalf("probe walked %d columns, want 4 (system-ip + TLOC total, per family)", len(m.walks))
	}
}

// Identity without the session tables (a view that exposes only part of the
// subtree) is partial, never available.
func TestProbePartialCapability(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[1]
	m.set(col(fam.local, localSystemIP), "0", ipVal(10, 255, 0, 9))
	f, _ := probeOverlay(context.Background(), m.walk, "x", v2c("c"), lim)
	if f.Capability != OverlayPartial || f.SystemIP != "10.255.0.9" {
		t.Fatalf("got %+v", f)
	}
}

func TestReadSessionsFoldsPerPeerAndColor(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[0]
	me := [4]int{198, 51, 100, 1}
	// Peer A over two colors (biz-internet ↔ biz-internet up, mpls ↔ mpls down),
	// plus a second biz-internet session to the same peer (another TLOC) that is up.
	addSession(m, fam, me, [4]int{198, 51, 100, 2}, [4]byte{10, 255, 0, 2}, 200, 4, 4, 3)
	addSession(m, fam, [4]int{192, 0, 2, 1}, [4]int{192, 0, 2, 2}, [4]byte{10, 255, 0, 2}, 200, 2, 2, 1)
	addSession(m, fam, [4]int{198, 51, 100, 9}, [4]int{198, 51, 100, 2}, [4]byte{10, 255, 0, 2}, 200, 4, 4, 3)
	// Peer B: everything down.
	addSession(m, fam, me, [4]int{198, 51, 100, 3}, [4]byte{10, 255, 0, 3}, 300, 4, 4, 1)
	peers, local, rows, trunc, err := readSessions(context.Background(), m.walk, "x", v2c("c"), fam.name, lim, nil)
	if err != nil || trunc || rows != 4 || len(peers) != 2 {
		t.Fatalf("peers=%d rows=%d trunc=%v err=%v", len(peers), rows, trunc, err)
	}
	a, b := peers[0], peers[1]
	if a.SystemIP != "10.255.0.2" || a.SiteID != "200" || len(a.ColorPairs) != 2 {
		t.Fatalf("peer A: %+v", a)
	}
	biz := a.ColorPairs[0]
	if biz.LocalColor != "biz-internet" || biz.Sessions != 2 || biz.Up != 2 || biz.State != "up" || biz.Proto != "ipsec" {
		t.Fatalf("peer A biz-internet pair: %+v", biz)
	}
	if mp := a.ColorPairs[1]; mp.LocalColor != "mpls" || mp.State != "down" || mp.Up != 0 {
		t.Fatalf("peer A mpls pair: %+v", mp)
	}
	if !peerUp(a) || peerUp(b) {
		t.Fatalf("peerUp: A=%v B=%v", peerUp(a), peerUp(b))
	}
	// The endpoints that resolve system-ip ownership downstream.
	if strings.Join(a.TLOCAddrs, ",") != "192.0.2.2,198.51.100.2" || strings.Join(b.TLOCAddrs, ",") != "198.51.100.3" {
		t.Fatalf("peer TLOC addrs: A=%v B=%v", a.TLOCAddrs, b.TLOCAddrs)
	}
	if strings.Join(local, ",") != "192.0.2.1,198.51.100.1,198.51.100.9" {
		t.Fatalf("local TLOC addrs: %v", local)
	}
}

// The lab (2026-10-10) showed the vBond hostname where the site-id was read:
// the collector read column 8 (DnsName) instead of 9 (SiteId), and 12 (TlsPort)
// instead of 13 (SystemIp). With the right columns, the neighbours do not leak
// into identity and the real values are published.
func TestIdentityIsReadFromSiteIdAndSystemIpNotTheirNeighbours(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[0]
	seedEdge(m, fam, [4]byte{10, 255, 0, 1}, "vedge")
	m.set(col(fam.local, 8), "0", strVal("vbond.or2.sys.cisco")) // DnsName
	m.set(col(fam.local, 12), "0", intVal(23456))                // TlsPort
	m.set(col(fam.local, 9), "0", intVal(50))                    // SiteId
	m.set(col(fam.local, 13), "0", ipVal(10, 255, 0, 51))        // SystemIp
	f, _ := probeOverlay(context.Background(), m.walk, "x", v2c("c"), lim)
	if f.SiteID != "50" || f.SystemIP != "10.255.0.51" {
		t.Fatalf("identity: site=%q system-ip=%q, want 50 / 10.255.0.51", f.SiteID, f.SystemIP)
	}
}

// Numeric OIDs, as compiled by snmptranslate from the published MIBs. The
// fixtures above are built from the same constants, so only a pin like this
// can catch a wrong column.
func TestSDWANOIDsArePinnedToTheMIB(t *testing.T) {
	oid := func(a []int) string {
		s := make([]string, len(a))
		for i, n := range a {
			s[i] = strconv.Itoa(n)
		}
		return strings.Join(s, ".")
	}
	want := map[string]string{
		"viptela site-id":         "1.3.6.1.4.1.41916.4.2.5.9",
		"viptela system-ip":       "1.3.6.1.4.1.41916.4.2.5.13",
		"viptela personality":     "1.3.6.1.4.1.41916.11.1.1",
		"viptela bfd system-ip":   "1.3.6.1.4.1.41916.6.1.1.1.6",
		"viptela bfd state":       "1.3.6.1.4.1.41916.6.1.1.1.10",
		"viptela tloc total":      "1.3.6.1.4.1.41916.6.1.6.1.3",
		"cisco-sdwan site-id":     "1.3.6.1.4.1.9.9.1006.1.2.5.9",
		"cisco-sdwan system-ip":   "1.3.6.1.4.1.9.9.1006.1.2.5.13",
		"cisco-sdwan personality": "1.3.6.1.4.1.9.9.1004.1.1.1",
		"cisco-sdwan bfd color":   "1.3.6.1.4.1.9.9.1002.1.1.1.1.9",
		"cisco-sdwan tloc up":     "1.3.6.1.4.1.9.9.1002.1.1.6.1.4",
		"cisco-sdwan tloc flap":   "1.3.6.1.4.1.9.9.1002.1.1.6.1.5",
		// controlLocalPropertiesWanInterfaceList, cisco/cisco-mibs sdwan/ (2026-12-29).
		"viptela wan color":           "1.3.6.1.4.1.41916.4.2.5.28.1.10",
		"viptela wan last resort":     "1.3.6.1.4.1.41916.4.2.5.28.1.22",
		"cisco-sdwan wan interface":   "1.3.6.1.4.1.9.9.1006.1.2.5.28.1.2",
		"cisco-sdwan wan oper state":  "1.3.6.1.4.1.9.9.1006.1.2.5.28.1.14",
		"cisco-sdwan wan admin state": "1.3.6.1.4.1.9.9.1006.1.2.5.28.1.13",
	}
	v, c := sdwanMIBs[0], sdwanMIBs[1]
	got := map[string]string{
		"viptela site-id":         oid(col(v.local, localSiteID)),
		"viptela system-ip":       oid(col(v.local, localSystemIP)),
		"viptela personality":     oid(v.personality),
		"viptela bfd system-ip":   oid(col(v.bfdEntry, bfdSystemIP)),
		"viptela bfd state":       oid(col(v.bfdEntry, bfdState)),
		"viptela tloc total":      oid(col(v.tlocEntry, tlocTotal)),
		"cisco-sdwan site-id":     oid(col(c.local, localSiteID)),
		"cisco-sdwan system-ip":   oid(col(c.local, localSystemIP)),
		"cisco-sdwan personality": oid(c.personality),
		"cisco-sdwan bfd color":   oid(col(c.bfdEntry, bfdColor)),
		"cisco-sdwan tloc up":     oid(col(c.tlocEntry, tlocUp)),
		"cisco-sdwan tloc flap":   oid(col(c.tlocEntry, tlocFlap)),

		"viptela wan color":           oid(col(v.wanEntry(), wanColor)),
		"viptela wan last resort":     oid(col(v.wanEntry(), wanLastResort)),
		"cisco-sdwan wan interface":   oid(col(c.wanEntry(), wanInterface)),
		"cisco-sdwan wan oper state":  oid(col(c.wanEntry(), wanOperState)),
		"cisco-sdwan wan admin state": oid(col(c.wanEntry(), wanAdminState)),
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %s, want %s", k, got[k], w)
		}
	}
}

// A value of the wrong type in an identity column is dropped, never
// published as identity (an agent that answers off-spec).
func TestIdentityColumnsOfTheWrongTypeAreDropped(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[0]
	seedEdge(m, fam, [4]byte{10, 255, 0, 1}, "vedge")
	m.set(col(fam.local, localSiteID), "0", strVal("vbond.or2.sys.cisco"))
	m.set(col(fam.local, localSystemIP), "0", strVal("not-an-address"))
	f, _ := probeOverlay(context.Background(), m.walk, "x", v2c("c"), lim)
	if f.SiteID != "" || f.SystemIP != "" {
		t.Fatalf("wrong-typed identity published: site=%q system-ip=%q", f.SiteID, f.SystemIP)
	}
	// TLOCs still make the device worth walking.
	if f.MIB != fam.name || len(f.TLOCs) != 2 {
		t.Fatalf("%+v", f)
	}
}

// Sessions + transports make an edge available even when no identity column
// answered: the system-ip is resolved from the peers downstream.
func TestEdgeWithSessionsButNoSystemIPIsAvailable(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[0]
	seedEdge(m, fam, [4]byte{10, 255, 0, 1}, "vedge")
	m.set(col(fam.local, localSystemIP), "0", strVal("")) // answers, empty
	addSession(m, fam, [4]int{198, 51, 100, 1}, [4]int{198, 51, 100, 2}, [4]byte{10, 255, 0, 2}, 200, 4, 4, 3)
	pub := &publishLog{}
	c := newTestCollector(m, pub)
	r := c.pollDevice(context.Background(), Target{ID: "v", Address: "192.0.2.20"})
	if r.facts == nil || r.facts.Capability != OverlayAvailable || r.facts.SystemIP != "" ||
		strings.Join(r.facts.LocalTLOCAddrs, ",") != "198.51.100.1" {
		t.Fatalf("%+v", r.facts)
	}
}

// A walk that hits the row cap says so — the peers past it are unknown.
func TestReadSessionsReportsTruncation(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[1]
	for i := 2; i < 12; i++ {
		addSession(m, fam, [4]int{10, 1, 0, 1}, [4]int{10, 1, 0, i}, [4]byte{10, 255, 1, byte(i)}, int64(i), 4, 4, 3)
	}
	peers, _, _, trunc, err := readSessions(context.Background(), m.walk, "x", v2c("c"), fam.name, overlayLimits{maxSessionRows: 5, maxTLOCRows: 8}, nil)
	if err != nil || !trunc || len(peers) != 5 {
		t.Fatalf("peers=%d trunc=%v err=%v", len(peers), trunc, err)
	}
}

// ── the collector's per-device scheduling ───────────────────────────────────

type publishLog struct {
	mu   sync.Mutex
	got  []OverlayDeviceFacts
	fail error
}

func (p *publishLog) publish(_ context.Context, f OverlayDeviceFacts, _ time.Duration) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, f)
	return p.fail
}

func newTestCollector(m *fakeMIB, pub *publishLog) *sdwanOverlayCollector {
	c := NewSDWANOverlay(nil).(*sdwanOverlayCollector)
	c.walk = m.walk
	c.publish = pub.publish
	return c
}

func countWalks(m *fakeMIB, prefix []int) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, p := 0, oidStr(prefix)+"."
	for _, w := range m.walks {
		if strings.HasPrefix(w+".", p) {
			n++
		}
	}
	return n
}

func TestCollectorPublishesACapableEdgeAndSkipsTheBFDWalkWhenNothingChanged(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[0]
	seedEdge(m, fam, [4]byte{10, 255, 0, 1}, "vedge")
	addSession(m, fam, [4]int{198, 51, 100, 1}, [4]int{198, 51, 100, 2}, [4]byte{10, 255, 0, 2}, 200, 4, 4, 3)
	pub := &publishLog{}
	c := newTestCollector(m, pub)
	tg := Target{ID: "vedge-1", Address: "192.0.2.10"}

	r := c.pollDevice(context.Background(), tg)
	if r.facts == nil || r.err != "" || len(pub.got) != 1 {
		t.Fatalf("first poll: %+v (published %d)", r, len(pub.got))
	}
	f := pub.got[0]
	if f.DeviceID != "vedge-1" || !f.DetailRead || len(f.Peers) != 1 || f.SessionsRead != 1 {
		t.Fatalf("published facts: %+v", f)
	}
	bfdWalks := countWalks(m, fam.bfdEntry)

	// Second poll, nothing changed: identity + TLOC re-read, BFD NOT walked again.
	r = c.pollDevice(context.Background(), tg)
	if r.facts == nil || countWalks(m, fam.bfdEntry) != bfdWalks {
		t.Fatalf("BFD walked again with all sessions up and no flaps (walks %d → %d)", bfdWalks, countWalks(m, fam.bfdEntry))
	}
	if got := pub.got[len(pub.got)-1]; len(got.Peers) != 1 || !got.DetailRead {
		t.Fatalf("carried detail lost: %+v", got)
	}

	// A flap moves the counter → the BFD table is due again.
	m.set(col(fam.tlocEntry, tlocFlap), tlocIdx("GigabitEthernet1", 2), intVal(7))
	c.pollDevice(context.Background(), tg)
	if countWalks(m, fam.bfdEntry) == bfdWalks {
		t.Fatal("a flap did not trigger a BFD re-read")
	}
}

// An unread BFD table is UNKNOWN: the previous detail is kept, never replaced
// by an empty overlay that would read as "no tunnels".
func TestCollectorKeepsPreviousDetailWhenTheBFDWalkFails(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[1]
	seedEdge(m, fam, [4]byte{10, 255, 0, 1}, "vedge")
	addSession(m, fam, [4]int{198, 51, 100, 1}, [4]int{198, 51, 100, 2}, [4]byte{10, 255, 0, 2}, 200, 4, 4, 3)
	pub := &publishLog{}
	c := newTestCollector(m, pub)
	tg := Target{ID: "cedge-1", Address: "192.0.2.11"}
	c.pollDevice(context.Background(), tg)

	m.set(col(fam.tlocEntry, tlocUp), tlocIdx("GigabitEthernet1", 2), intVal(2)) // not all up → detail due
	m.failOn[oidStr(col(fam.bfdEntry, bfdSystemIP))] = errors.New("timeout")
	r := c.pollDevice(context.Background(), tg)
	if !strings.HasPrefix(r.err, "bfd walk:") {
		t.Fatalf("err = %q", r.err)
	}
	if got := pub.got[len(pub.got)-1]; len(got.Peers) != 1 || !got.DetailRead {
		t.Fatalf("previous detail was dropped on a failed walk: %+v", got)
	}
}

// A device with no SD-WAN MIB is not published and costs nothing until its
// slow re-probe is due.
func TestCollectorLeavesANonSDWANDeviceAlone(t *testing.T) {
	m := newFakeMIB()
	pub := &publishLog{}
	c := newTestCollector(m, pub)
	tg := Target{ID: "access-sw-1", Address: "192.0.2.12"}
	r := c.pollDevice(context.Background(), tg)
	if !r.probed || r.facts != nil || len(pub.got) != 0 || r.capability != OverlayNotAnswering {
		t.Fatalf("first: %+v published=%d", r, len(pub.got))
	}
	walks := len(m.walks)
	r = c.pollDevice(context.Background(), tg)
	if r.probed || len(m.walks) != walks {
		t.Fatalf("re-probed a non-SD-WAN device before its cadence (walks %d → %d)", walks, len(m.walks))
	}
	// Once the re-probe is due, it is probed again (a later-enabled MIB is noticed).
	c.reprobeOthers = 0
	if r = c.pollDevice(context.Background(), tg); !r.probed {
		t.Fatal("due re-probe did not run")
	}
}

func TestCollectorSurfacesAPublishFailure(t *testing.T) {
	m := newFakeMIB()
	seedEdge(m, sdwanMIBs[0], [4]byte{10, 255, 0, 1}, "vedge")
	pub := &publishLog{fail: errors.New("valkey down")}
	c := newTestCollector(m, pub)
	if r := c.pollDevice(context.Background(), Target{ID: "e", Address: "192.0.2.13"}); !strings.HasPrefix(r.err, "publish:") {
		t.Fatalf("publish failure not surfaced: %+v", r)
	}
}

// ── the real wire: a fake UDP agent serving the MIB through GetNext ─────────

// parseGetNext decodes a v2c GetNext request: request-id and the OID asked for.
func parseGetNext(pkt []byte) (reqID int, oid []int, ok bool) {
	_, msg, _, err := readTLV(pkt)
	if err != nil {
		return 0, nil, false
	}
	_, _, rest, err := readTLV(msg) // version
	if err != nil {
		return 0, nil, false
	}
	_, _, rest, err = readTLV(rest) // community
	if err != nil {
		return 0, nil, false
	}
	tag, pdu, _, err := readTLV(rest)
	if err != nil || tag != 0xA1 {
		return 0, nil, false
	}
	_, rid, p, err := readTLV(pdu)
	if err != nil {
		return 0, nil, false
	}
	_, _, p, _ = readTLV(p) // error-status
	_, _, p, _ = readTLV(p) // error-index
	_, vbl, _, err := readTLV(p)
	if err != nil {
		return 0, nil, false
	}
	_, vb, _, err := readTLV(vbl)
	if err != nil {
		return 0, nil, false
	}
	_, o, _, err := readTLV(vb)
	if err != nil {
		return 0, nil, false
	}
	return int(decodeInt(rid)), decodeOID(o), true
}

func oidLess(a, b []int) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// serveMIB answers GetNext from m over UDP.
func serveMIB(t *testing.T, m *fakeMIB) string {
	t.Helper()
	type row struct {
		oid []int
		v   berVal
	}
	var all []row
	for c, rows := range m.cols {
		ca, _ := parseArcs(c)
		for idx, v := range rows {
			ia, _ := parseArcs(idx)
			all = append(all, row{append(append([]int{}, ca...), ia...), v})
		}
	}
	sort.Slice(all, func(i, j int) bool { return oidLess(all[i].oid, all[j].oid) })
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			rid, asked, ok := parseGetNext(buf[:n])
			if !ok {
				continue
			}
			i := sort.Search(len(all), func(i int) bool { return oidLess(asked, all[i].oid) })
			var resp []byte
			if i >= len(all) {
				resp = snmpResponse(asked, tagEndOfMibView, nil, rid)
			} else {
				resp = snmpResponse(all[i].oid, all[i].v.tag, all[i].v.raw, rid)
			}
			if _, err := conn.WriteTo(resp, peer); err != nil {
				return
			}
		}
	}()
	return conn.LocalAddr().String()
}

// The whole path over real UDP GetNext walks: both families answered from one
// agent's table, the right one is chosen, sessions are folded.
func TestOverlayOverTheWire(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[1] // cEdge layout
	seedEdge(m, fam, [4]byte{10, 255, 0, 81}, "vedge")
	addSession(m, fam, [4]int{198, 51, 100, 81}, [4]int{198, 51, 100, 40}, [4]byte{10, 255, 0, 40}, 40, 4, 4, 3)
	addSession(m, fam, [4]int{198, 51, 100, 81}, [4]int{198, 51, 100, 60}, [4]byte{10, 255, 0, 60}, 60, 4, 4, 1)
	addr := serveMIB(t, m)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	f, err := probeOverlay(ctx, snmpWalkColumnBounded, addr, v2c("public"), lim)
	if err != nil || f.MIB != "cisco-sdwan" || f.SystemIP != "10.255.0.81" || f.Capability != OverlayAvailable {
		t.Fatalf("probe over the wire: %+v err=%v", f, err)
	}
	peers, _, rows, trunc, err := readSessions(ctx, snmpWalkColumnBounded, addr, v2c("public"), f.MIB, lim, nil)
	if err != nil || trunc || rows != 2 || len(peers) != 2 || !peerUp(peers[0]) || peerUp(peers[1]) {
		t.Fatalf("sessions over the wire: peers=%+v rows=%d trunc=%v err=%v", peers, rows, trunc, err)
	}
}

// ── the positional array reader ─────────────────────────────────────────────

func TestRedisArrayKeepsNilPositions(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		_, _ = r.ReadString('\n') // the request; contents irrelevant here
		_, _ = server.Write([]byte("*3\r\n$3\r\nabc\r\n$-1\r\n$2\r\nxy\r\n"))
	}()
	got, err := redisArray(client, 10, "MGET", "a", "b", "c")
	if err != nil || len(got) != 3 || got[0] == nil || *got[0] != "abc" || got[1] != nil || *got[2] != "xy" {
		t.Fatalf("got %v err=%v", got, err)
	}
}

func TestRedisArrayRefusesAnOversizedReply(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		_, _ = r.ReadString('\n')
		_, _ = server.Write([]byte("*500\r\n"))
	}()
	if _, err := redisArray(client, 10, "SMEMBERS", "k"); err == nil {
		t.Fatal("an array past the bound was accepted")
	}
}

// A whole cycle over a mixed estate through the worker pool: every target is
// probed once, only the SD-WAN edge is published, the status counts match.
func TestCollectorCycleOverAMixedEstate(t *testing.T) {
	m := newFakeMIB()
	seedEdge(m, sdwanMIBs[0], [4]byte{10, 255, 0, 1}, "vedge")
	pub := &publishLog{}
	c := newTestCollector(m, pub)
	c.workers = 3
	// The fake MIB answers the same tables for every address, so make the
	// non-SD-WAN devices fail by address: only "edge" reaches the seeded table.
	edgeOnly := func(ctx context.Context, addr string, creds snmpCreds, colOID []int, maxRows int) (map[string]berVal, bool, error) {
		if !strings.HasPrefix(addr, "192.0.2.1:") {
			return nil, false, nil // answers, but with nothing under the SD-WAN subtrees
		}
		return m.walk(ctx, addr, creds, colOID, maxRows)
	}
	c.walk = edgeOnly
	c.targets = func() []Target {
		return []Target{{ID: "edge", Address: "192.0.2.1"}, {ID: "sw1", Address: "192.0.2.2"}, {ID: "sw2", Address: "192.0.2.3"}}
	}
	c.pollOnce(context.Background())
	st := c.Status()
	if st.Targets != 3 || st.Reachable != 3 || !st.Healthy {
		t.Fatalf("status: %+v", st)
	}
	if len(pub.got) != 1 || pub.got[0].DeviceID != "edge" {
		t.Fatalf("published %d: %+v", len(pub.got), pub.got)
	}
}

// ── derived memory percentage (owner report 2026-10-10: no Cisco SNMP device
// showed memory, because every consumer reads device_mem_percent and Cisco
// reports used/free bytes) ───────────────────────────────────────────────────

func TestDerivedMemPercent(t *testing.T) {
	got, events := derivedMemPercent("r1", "cisco",
		map[string]int64{"1": 750, "11": 10, "2": 5, "3": 0, "4": 1},
		map[string]int64{"1": 250, "11": 90, "3": 0, "4": 2}, 1000)
	want := []string{
		`device_mem_percent{device="r1",vendor="cisco",index="1",source="derived"} 75.00 1000`,
		`device_mem_percent{device="r1",vendor="cisco",index="11",source="derived"} 10.00 1000`,
		`device_mem_percent{device="r1",vendor="cisco",index="4",source="derived"} 33.33 1000`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Pool 2 (no free half) and pool 3 (zero total) yield nothing — never a guess.

	// Audit D5: every derived line has its bus event — same pool, same value at
	// the line's precision, the canonical device_resource shape the engine reads.
	wantEv := []struct {
		index string
		value float64
	}{{"1", 75}, {"11", 10}, {"4", 33.33}}
	if len(events) != len(wantEv) {
		t.Fatalf("events = %d, want %d: %+v", len(events), len(wantEv), events)
	}
	for i, w := range wantEv {
		ev := events[i]
		if ev.Metric != "device_mem_percent" || ev.SignalFamily != "device_resource" || ev.Unit != "percent" ||
			ev.Device != "r1" || ev.Vendor != "cisco" || ev.Index != w.index || ev.Value != w.value ||
			ev.CollectionPath != "snmp_poll" || ev.ModalityClass != "device_telemetry" || ev.ObserverType != "device" ||
			ev.TS != "1970-01-01T00:00:01Z" {
			t.Errorf("event %d = %+v, want index %s value %v", i, ev, w.index, w.value)
		}
	}
}

// Audit D5, end to end over a fake agent: a classic Cisco box answering only
// CISCO-MEMORY-POOL used/free produces the device_mem_percent bus event the
// engine scores — not only the VictoriaMetrics line.
func TestPollDeviceForwardsDerivedCiscoMemoryToTheBus(t *testing.T) {
	used := []int{1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 5}
	free := []int{1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 6}
	table := agentTable(9)
	table[dottedOID(used, 1)] = intVal(600)
	table[dottedOID(free, 1)] = intVal(400)
	addr := fakeUDPAgent(t, table)

	c := NewSNMPMetrics(func() []Target { return nil }).(*metricsCollector)
	c.profiles = []SNMPProfile{{Name: "cisco", Enterprise: 9, Metrics: []SNMPMetric{
		{Name: "device_mem_used_bytes", OID: used, Table: true},
		{Name: "device_mem_free_bytes", OID: free, Table: true},
	}}}
	r := c.pollDevice(context.Background(), Target{ID: "r1", Address: addr, Community: "public"})

	var line string
	for _, l := range r.lines {
		if strings.HasPrefix(l, "device_mem_percent{") {
			line = l
		}
	}
	if !strings.Contains(line, `index="1",source="derived"} 60.00`) {
		t.Fatalf("derived VM line missing: %q\n%s", line, strings.Join(r.lines, "\n"))
	}
	var got []MetricEvent
	for _, ev := range r.events {
		if ev.Metric == "device_mem_percent" {
			got = append(got, ev)
		}
	}
	if len(got) != 1 || got[0].Value != 60 || got[0].Index != "1" || got[0].Device != "r1" || got[0].Vendor != "cisco" {
		t.Fatalf("device_mem_percent bus events = %+v, want one 60%% event for pool 1", got)
	}
	// The used/free byte counters themselves stay VictoriaMetrics-only.
	for _, ev := range r.events {
		if ev.Metric == "device_mem_used_bytes" || ev.Metric == "device_mem_free_bytes" {
			t.Errorf("%s reached the bus; only the derived percentage is RCA evidence", ev.Metric)
		}
	}
}

// A device that reports a native device_mem_percent is never given a derived one
// on either lane, and a gNMI-owned memory family is withheld on a gNMI device.
func TestDerivedMemoryYieldsToNativeAndToGNMI(t *testing.T) {
	used := []int{1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 5}
	free := []int{1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 6}
	native := []int{1, 3, 6, 1, 4, 1, 9, 9, 999, 1}
	table := agentTable(9)
	table[dottedOID(used, 1)] = intVal(600)
	table[dottedOID(free, 1)] = intVal(400)
	table[dottedOID(native, 1)] = intVal(42)
	addr := fakeUDPAgent(t, table)

	poll := func(metrics []SNMPMetric, tg Target) deviceOutcome {
		c := NewSNMPMetrics(func() []Target { return nil }).(*metricsCollector)
		c.profiles = []SNMPProfile{{Name: "cisco", Enterprise: 9, Metrics: metrics}}
		return c.pollDevice(context.Background(), tg)
	}
	memRows := []SNMPMetric{
		{Name: "device_mem_used_bytes", OID: used, Table: true},
		{Name: "device_mem_free_bytes", OID: free, Table: true},
	}
	countDerived := func(r deviceOutcome) (lines, events int) {
		for _, l := range r.lines {
			if strings.Contains(l, `source="derived"`) {
				lines++
			}
		}
		for _, ev := range r.events {
			if ev.Metric == "device_mem_percent" && ev.Value == 60 {
				events++
			}
		}
		return lines, events
	}
	hasLine := func(r deviceOutcome, prefix string) bool {
		for _, l := range r.lines {
			if strings.HasPrefix(l, prefix) {
				return true
			}
		}
		return false
	}
	withNative := append([]SNMPMetric{{Name: "device_mem_percent", OID: native, Table: true}}, memRows...)
	r := poll(withNative, Target{ID: "r1", Address: addr, Community: "public"})
	if !hasLine(r, "device_mem_percent{") || !hasLine(r, "device_mem_used_bytes{") {
		t.Fatalf("the poll did not walk the rows (vacuous): %v", r.lines)
	}
	if l, e := countDerived(r); l != 0 || e != 0 {
		t.Errorf("native memory %% present: derived lines=%d events=%d, want 0/0", l, e)
	}
	r = poll(memRows, Target{ID: "r1", Address: addr, Community: "public", GNMICapable: true})
	if !hasLine(r, "device_mem_used_bytes{") {
		t.Fatalf("the gNMI device's used/free rows were not walked (vacuous): %v", r.lines)
	}
	if l, e := countDerived(r); l != 0 || e != 0 {
		t.Errorf("gNMI device owns memory: derived lines=%d events=%d, want 0/0", l, e)
	}
}

func TestOSPFNeighborAddr(t *testing.T) {
	for in, want := range map[string]string{
		"172.16.40.41.0": "172.16.40.41", // ipAddr + addressless index
		"10.0.0.9.7":     "10.0.0.9",
		"10.0.0.9":       "10.0.0.9", // already an address
		"1.2.3.999.0":    "1.2.3.999.0",
		"x.y":            "x.y",
	} {
		if got := ospfNeighborAddr(in); got != want {
			t.Errorf("%s → %s, want %s", in, got, want)
		}
	}
}

// The restart case, found live 2026-11-10: an edge polled while its overlay is
// still down publishes identity with no TLOCs and no sessions. When the overlay
// comes back every TLOC is up with zero flaps, so neither the up-ratio nor the
// flap counter moves, and the collector kept "0 tunnels" until its 30-minute
// refresh (vEdge-20 showed 0 peers with 17 BFD sessions up). A change in the
// TLOC table's shape must make the BFD detail due at once.
func TestCollectorRereadsBFDWhenTheOverlayComesBackAllUp(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[0]
	m.set(col(fam.local, localSystemIP), "0", ipVal(10, 255, 255, 20))
	m.set(col(fam.local, localSiteID), "0", intVal(20))
	m.set(fam.personality, "0", strVal("vedge"))
	pub := &publishLog{}
	c := newTestCollector(m, pub)
	tg := Target{ID: "vedge-20", Address: "192.0.2.20"}

	r := c.pollDevice(context.Background(), tg)
	if r.facts == nil || len(r.facts.TLOCs) != 0 || len(r.facts.Peers) != 0 {
		t.Fatalf("overlay down: want identity with no TLOCs and no peers, got %+v", r.facts)
	}

	// The overlay converges: two transports, all sessions up, no flaps.
	for _, name := range []string{"ge0/0", "ge0/2"} {
		m.set(col(fam.tlocEntry, tlocTotal), tlocIdx(name, 2), intVal(6))
		m.set(col(fam.tlocEntry, tlocUp), tlocIdx(name, 2), intVal(6))
		m.set(col(fam.tlocEntry, tlocFlap), tlocIdx(name, 2), intVal(0))
	}
	addSession(m, fam, [4]int{200, 20, 2, 20}, [4]int{200, 40, 1, 40}, [4]byte{10, 255, 255, 40}, 40, 2, 2, 3)
	addSession(m, fam, [4]int{200, 20, 2, 20}, [4]int{200, 50, 1, 51}, [4]byte{10, 255, 255, 51}, 50, 2, 2, 3)

	r = c.pollDevice(context.Background(), tg)
	if r.facts == nil || len(r.facts.Peers) != 2 {
		t.Fatalf("the overlay came back all up, but the BFD detail was not re-read: peers=%d (TLOCs %d)",
			len(r.facts.Peers), len(r.facts.TLOCs))
	}
	if r.capability != OverlayAvailable {
		t.Fatalf("capability = %q, want %q once sessions and TLOCs are read", r.capability, OverlayAvailable)
	}
}

// An SD-WAN edge that answered before and then went quiet (an outage) must be
// re-probed on the short cadence, not the 30-minute cadence a device that never
// answered the SD-WAN MIBs gets: otherwise its overlay stays missing for half
// an hour after the site comes back.
func TestCollectorReprobesAFormerlyCapableEdgeQuickly(t *testing.T) {
	m := newFakeMIB()
	fam := sdwanMIBs[0]
	seedEdge(m, fam, [4]byte{10, 255, 255, 51}, "vedge")
	addSession(m, fam, [4]int{198, 51, 100, 1}, [4]int{198, 51, 100, 2}, [4]byte{10, 255, 255, 52}, 50, 4, 4, 3)
	pub := &publishLog{}
	c := newTestCollector(m, pub)
	tg := Target{ID: "vedge-51", Address: "192.0.2.51"}
	if r := c.pollDevice(context.Background(), tg); r.capability != OverlayAvailable {
		t.Fatalf("first poll: capability %q", r.capability)
	}

	// The site goes dark: the agent answers nothing.
	saved := m.cols
	m.cols = map[string]map[string]berVal{}
	if r := c.pollDevice(context.Background(), tg); r.capability != OverlayNotAnswering {
		t.Fatalf("outage: capability %q, want %q", r.capability, OverlayNotAnswering)
	}

	// Back up, within the short cadence: it must be probed again, while a
	// never-capable device would wait reprobeOthers.
	m.cols = saved
	c.reprobeLost = 0
	c.reprobeOthers = time.Hour
	r := c.pollDevice(context.Background(), tg)
	if !r.probed || r.capability != OverlayAvailable {
		t.Fatalf("a formerly capable edge was not re-probed on the short cadence: %+v", r)
	}
	// And a device that never answered keeps the slow cadence.
	other := Target{ID: "access-sw", Address: "192.0.2.99"}
	m2 := newFakeMIB()
	c2 := newTestCollector(m2, &publishLog{})
	c2.reprobeLost = 0
	c2.reprobeOthers = time.Hour
	c2.pollDevice(context.Background(), other)
	if r2 := c2.pollDevice(context.Background(), other); r2.probed {
		t.Fatal("a never-capable device was re-probed on the short cadence")
	}
}

// The two families number a row in opposite order ({instance, index} and {index, instance}).
// The rows are joined on the whole index, so both read the same.
func TestTheListOfTransportsReadsTheSameInBothFamilies(t *testing.T) {
	want := []OverlayTransport{
		{Interface: "ge0/0", Color: "biz-internet", AdminState: "up", OperState: "down"},
		{Interface: "ge0/1", Color: "mpls", AdminState: "up"},
		{Interface: "ge0/2", Color: "lte", AdminState: "up", OperState: "down", LastResort: true},
	}
	for i, idx := range [][]string{{"0.0", "0.1", "0.2", "0.3"}, {"0.0", "1.0", "2.0", "3.0"}} {
		fam, m := sdwanMIBs[i], newFakeMIB()
		for n, r := range []struct {
			name               string
			color, admin, oper int64
			last               string
		}{{"ge0/0", 4, 1, 2, "No"}, {"ge0/1", 2, 1, 0, "No"}, {"ge0/2", 6, 1, 2, "Yes"}, {"", 5, 1, 1, "No"}} {
			m.set(col(fam.wanEntry(), wanInterface), idx[n], strVal(r.name))
			m.set(col(fam.wanEntry(), wanColor), idx[n], intVal(r.color))
			m.set(col(fam.wanEntry(), wanAdminState), idx[n], intVal(r.admin))
			m.set(col(fam.wanEntry(), wanOperState), idx[n], intVal(r.oper))
			m.set(col(fam.wanEntry(), wanLastResort), idx[n], strVal(r.last))
		}
		got, err := readTransports(context.Background(), m.walk, "", snmpCreds{}, fam.name, 16)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %v", fam.name, got, err)
		}
		// Without the last-resort column a connection that is down may be so by design.
		m.failOn[oidStr(col(fam.wanEntry(), wanLastResort))] = errors.New("timeout")
		got, err = readTransports(context.Background(), m.walk, "", snmpCreds{}, fam.name, 16)
		if err != nil || len(got) != 3 || got[0].OperState != "" {
			t.Errorf("%s without the last-resort column: %+v %v", fam.name, got, err)
		}
		if _, err = readTransports(context.Background(), m.walk, "", snmpCreds{}, fam.name, 2); err == nil {
			t.Errorf("%s: a cut list was taken for a whole one", fam.name)
		}
	}
}
