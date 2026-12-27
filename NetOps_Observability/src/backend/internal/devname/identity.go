// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devname

import "strings"

// Identity returns the inventory id behind each name one device of the owner is known by: its
// id, its hostname and its management address, all in lower case.
//
// It joins only what the inventory records. A spelling is never cut or guessed, so
// "edge-1-a1b2c3d4" and "edge-1" are one device only when one record holds both. A name
// that two devices of the owner carry (a reused hostname or address) identifies neither
// and is left out. Another tenant's device is never read into the result (§3a).
//
// The inventory is today's. A device renamed since a case keeps its id and address in the
// result, and its old name is simply not found.
func Identity(devs []Entry, owner string) map[string]string {
	out := map[string]string{}
	twice := map[string]bool{}
	for _, d := range devs {
		id := strings.ToLower(strings.TrimSpace(d.ID))
		if id == "" || normTenant(d.Tenant) != normTenant(owner) {
			continue
		}
		for _, n := range []string{id, d.Name, d.Address} {
			n = strings.ToLower(strings.TrimSpace(n))
			if n == "" {
				continue
			}
			if have, ok := out[n]; ok && have != id {
				twice[n] = true
			}
			out[n] = id
		}
	}
	for n := range twice {
		delete(out, n)
	}
	return out
}
