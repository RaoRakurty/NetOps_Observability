// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"net"
	"testing"
	"time"
)

// vendor_target_test.go — DetectVendorTarget dials with the target's OWN
// credential and, for a target with none, the poller's fallback
// (SNMP_COMMUNITY, then "public"), proved on the wire against an agent that
// answers only one community.

// communityOf extracts the community string of a v1/v2c request.
func communityOf(pkt []byte) (string, bool) {
	_, msg, _, err := readTLV(pkt)
	if err != nil {
		return "", false
	}
	_, _, rest, err := readTLV(msg) // version
	if err != nil {
		return "", false
	}
	_, comm, _, err := readTLV(rest)
	if err != nil {
		return "", false
	}
	return string(comm), true
}

// serveCommunity runs a Cisco-identity agent that answers ONLY requests
// carrying want; anything else is dropped, as a real agent does.
func serveCommunity(t *testing.T, want string) string {
	t.Helper()
	a := newFakeAgent()
	a.set(sysObjectIDOID, oidValue([]int{1, 3, 6, 1, 4, 1, 9, 1, 222}))
	a.set(sysDescrOID, berVal{tag: 0x04, raw: []byte("Cisco IOS Software")})
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 8192)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if c, ok := communityOf(buf[:n]); !ok || c != want {
				continue
			}
			if resp := a.answer(buf[:n]); resp != nil {
				if _, err := conn.WriteTo(resp, peer); err != nil {
					return
				}
			}
		}
	}()
	return conn.LocalAddr().String()
}

func detectWith(t *testing.T, tg Target) (string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return DetectVendorTarget(ctx, tg)
}

func TestDetectVendorTarget_UsesTargetCommunity(t *testing.T) {
	stored := "ro-" + t.Name()
	t.Setenv("SNMP_COMMUNITY", "env-"+t.Name()) // must NOT be used: the target has its own
	addr := serveCommunity(t, stored)
	vendor, descr := detectWith(t, Target{Address: addr, Community: stored})
	if vendor != "cisco" || descr != "Cisco IOS Software" {
		t.Fatalf("got (%q, %q), want the device's answer to its own community", vendor, descr)
	}
}

func TestDetectVendorTarget_NoCredentialFallsBackToEnvThenPublic(t *testing.T) {
	envComm := "env-" + t.Name()
	t.Setenv("SNMP_COMMUNITY", envComm)
	if v, _ := detectWith(t, Target{Address: serveCommunity(t, envComm)}); v != "cisco" {
		t.Fatalf("no profile + SNMP_COMMUNITY set: vendor = %q, want the env community used", v)
	}
	t.Setenv("SNMP_COMMUNITY", "")
	if v, _ := detectWith(t, Target{Address: serveCommunity(t, "public")}); v != "cisco" {
		t.Fatalf("no profile, no env: vendor = %q, want \"public\" used", v)
	}
}

// A target whose stored community the device does not answer is NOT silently
// retried with the env/public fallback — exactly like the poller.
func TestDetectVendorTarget_WrongStoredCommunityDoesNotFallBack(t *testing.T) {
	t.Setenv("SNMP_COMMUNITY", "")
	addr := serveCommunity(t, "public")
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if v, d := DetectVendorTarget(ctx, Target{Address: addr, Community: "ro-" + t.Name()}); v != "" || d != "" {
		t.Fatalf("got (%q, %q), want no answer — the stored credential is the only one tried", v, d)
	}
}
