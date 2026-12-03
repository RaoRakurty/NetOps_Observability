// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import "strings"

// vendor.go — WHO an advisory is about, as strictly as WHAT it is about.
//
// The platform key alone is not an identity. Generic product names collide
// across vendors: Arista's VeloCloud advisories name a product "SD-WAN", which
// keys to the same "sdwan" platform as Cisco's vEdge, and the lab's Cisco
// vEdge was matched to "Arista Networks Security Advisory 203" (2026-12-03)
// because the old same-vendor check let a platform that carries no vendor
// string through ("a side that does not say cannot contradict"). That rule is
// gone: an advisory applies to a device only when the advisory's vendor
// family EQUALS the device's vendor family, and a side whose vendor cannot be
// resolved matches nothing (the device is then reported unassessed, never
// "not affected").
//
// Vendor identity is profile data, not strings in this package: the
// VendorIdentity seam is implemented over the vendor-profile registry and the
// sync's source bindings (internal/advisory/advsync.VendorIdentity) and
// injected into the provider.

// VendorIdentity resolves vendor FAMILIES — the unit an advisory is matched
// on. A family groups the vendor profiles that publish through one advisory
// source (HPE Networking's CSAF covers both the aruba and hp profiles).
type VendorIdentity interface {
	// DeviceVendorFamily maps an inventory device's vendor string onto its
	// family. ok=false: the vendor is unknown, and the device is unassessed.
	DeviceVendorFamily(vendor string) (family string, ok bool)
	// AdvisoryVendorFamily maps one affected platform of an advisory onto its
	// family, from the source it was synced from, the platform's own vendor
	// string and the advisory's publisher. ok=false: the platform's vendor
	// cannot be established, and the platform matches no device.
	AdvisoryVendorFamily(source, platformVendor, publisher string) (family string, ok bool)
}

// ReasonNoVendor is the unassessed reason for a device whose vendor resolves
// to no vendor family.
const ReasonNoVendor = "device vendor unknown"

// AdvisoryRef names one advisory.
type AdvisoryRef struct {
	Source string
	ID     string
}

// familyKey is the index key: vendor family + platform key.
func familyKey(family, platform string) string {
	return strings.ToLower(strings.TrimSpace(family)) + "\x00" + platform
}

// deviceFamily resolves a device's vendor family; a nil identity resolves
// nothing (fail closed).
func deviceFamily(vid VendorIdentity, vendor string) (string, bool) {
	if vid == nil || strings.TrimSpace(vendor) == "" {
		return "", false
	}
	f, ok := vid.DeviceVendorFamily(vendor)
	if !ok || strings.TrimSpace(f) == "" {
		return "", false
	}
	return f, true
}

// platformFamily resolves one advisory platform's vendor family; a nil
// identity resolves nothing (fail closed).
func platformFamily(vid VendorIdentity, a *Advisory, p *Platform) (string, bool) {
	if vid == nil {
		return "", false
	}
	f, ok := vid.AdvisoryVendorFamily(a.Source, p.Vendor, a.Publisher)
	if !ok || strings.TrimSpace(f) == "" {
		return "", false
	}
	return f, true
}
