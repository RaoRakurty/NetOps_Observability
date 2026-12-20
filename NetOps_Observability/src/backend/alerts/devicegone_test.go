// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alerts

import "testing"

func TestDeviceGoneTrackerNeedsPositiveKnowledge(t *testing.T) {
	inv := map[string]bool{"leaf1": true}
	tr := NewDeviceGoneTracker(func(id string) bool { return inv[id] })
	if tr.Removed("hostname-not-an-id") {
		t.Fatal("a label that was never an inventory id is not a deletion")
	}
	if tr.Removed("leaf1") {
		t.Fatal("present is not removed")
	}
	delete(inv, "leaf1")
	if !tr.Removed("leaf1") {
		t.Fatal("seen, then gone: removed")
	}
	inv["leaf1"] = true
	if tr.Removed("leaf1") {
		t.Fatal("back in inventory: not removed")
	}
	// A fresh tracker (a restart) has seen nothing: holds, never closes.
	delete(inv, "leaf1")
	if NewDeviceGoneTracker(func(id string) bool { return inv[id] }).Removed("leaf1") {
		t.Fatal("unseen since the restart: not removed")
	}
	var nilTr *DeviceGoneTracker
	if nilTr.Removed("leaf1") || NewDeviceGoneTracker(nil).Removed("leaf1") || tr.Removed("") {
		t.Fatal("nil tracker, nil lookup or empty id: not removed")
	}
}

func TestDeviceGoneTrackerIsBounded(t *testing.T) {
	tr := NewDeviceGoneTracker(func(string) bool { return true })
	for i := 0; i < maxTrackedDevices; i++ {
		tr.Removed(string(rune('a'+i%26)) + itoaTest(i))
	}
	if len(tr.seen) != maxTrackedDevices {
		t.Fatalf("filled to the bound: %d", len(tr.seen))
	}
	tr.Removed("one-more")
	if len(tr.seen) != 1 {
		t.Fatalf("past the bound the set restarts: %d", len(tr.seen))
	}
}

func itoaTest(i int) string {
	b := []byte{}
	for {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
		if i == 0 {
			return string(b)
		}
	}
}
