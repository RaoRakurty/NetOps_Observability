// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alerts

import "sync"

// maxTrackedDevices bounds the device-seen set (§9). Past it the set is
// emptied, which can only make a deletion go unnoticed (the alert stays
// held), never invent one.
const maxTrackedDevices = 200_000

// DeviceGoneTracker answers "was this device deleted?" from positive
// knowledge only: the device was seen in inventory and is no longer there.
// An alert's device label that was never an inventory id, inventory not yet
// loaded after a restart, or a lookup that cannot answer all read "not
// removed", so an open alert is held rather than closed on a guess.
type DeviceGoneTracker struct {
	inInventory func(id string) bool
	mu          sync.Mutex
	seen        map[string]bool
}

// NewDeviceGoneTracker wraps an inventory lookup.
func NewDeviceGoneTracker(inInventory func(id string) bool) *DeviceGoneTracker {
	return &DeviceGoneTracker{inInventory: inInventory, seen: make(map[string]bool)}
}

// Removed reports whether the device was in inventory and is gone now.
func (t *DeviceGoneTracker) Removed(id string) bool {
	if t == nil || t.inInventory == nil || id == "" {
		return false
	}
	present := t.inInventory(id)
	t.mu.Lock()
	defer t.mu.Unlock()
	if present {
		if !t.seen[id] {
			if len(t.seen) >= maxTrackedDevices {
				t.seen = make(map[string]bool)
			}
			t.seen[id] = true
		}
		return false
	}
	return t.seen[id]
}
