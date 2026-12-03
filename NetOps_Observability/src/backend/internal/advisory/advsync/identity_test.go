// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"slices"
	"testing"

	"netops/backend/internal/advisory"
	"netops/backend/internal/vendorprofile"
)

func shippedIdentity(t *testing.T) *VendorIdentity {
	t.Helper()
	id, err := NewVendorIdentity(vendorprofile.Default())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The families the shipped profiles define: HPE Networking's CSAF is declared
// by aruba and referenced by hp, so the two are ONE family; every other
// vendor with a synced feed is its own.
func TestVendorIdentityFamilies(t *testing.T) {
	fams := shippedIdentity(t).Families()
	if got := fams["aruba"]; !slices.Equal(got, []string{"aruba", "hp"}) {
		t.Fatalf("aruba family = %v, want [aruba hp]", got)
	}
	for _, v := range []string{"cisco", "arista", "paloalto", "fortinet", "juniper", "nokia", "huawei"} {
		if got := fams[v]; !slices.Equal(got, []string{v}) {
			t.Errorf("%s family = %v, want itself alone", v, got)
		}
	}
}

func TestVendorIdentityDevice(t *testing.T) {
	id := shippedIdentity(t)
	for in, want := range map[string]string{
		"cisco": "cisco", "Cisco": "cisco", "Cisco Systems, Inc.": "cisco",
		"arista": "arista", "Arista Networks": "arista",
		"aruba": "aruba", "hp": "aruba", "HPE": "aruba", "Hewlett Packard Enterprise": "aruba",
		"paloalto": "paloalto", "Palo Alto Networks": "paloalto",
		"fortinet": "fortinet", "juniper": "juniper", "Juniper Networks": "juniper",
		"nokia": "nokia", "huawei": "huawei",
	} {
		if got, ok := id.DeviceVendorFamily(in); !ok || got != want {
			t.Errorf("DeviceVendorFamily(%q) = %q,%v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "  ", "acme widgets"} {
		if got, ok := id.DeviceVendorFamily(in); ok {
			t.Errorf("DeviceVendorFamily(%q) = %q, want unresolved", in, got)
		}
	}
}

func TestVendorIdentityAdvisory(t *testing.T) {
	id := shippedIdentity(t)
	for _, c := range []struct {
		source, vendor, publisher string
		want                      string
	}{
		// A single-vendor CSAF source attributes everything it carries,
		// whatever (or whether) the product names a vendor: Arista's VeloCloud
		// "SD-WAN" has no vendor string; HPE's Silver Peak / EdgeConnect
		// products are HPE's.
		{advisory.SourceAristaCSAF, "", "Arista PSIRT", "arista"},
		{advisory.SourceAristaCSAF, "VeloCloud", "Arista PSIRT", "arista"},
		{advisory.SourceAristaCSAF, "Arista Networks, Inc.", "", "arista"},
		{advisory.SourceHPENetworkingCSAF, "Silver Peak", "HPE", "aruba"},
		{advisory.SourceHPENetworkingCSAF, "HPE Aruba Networking", "", "aruba"},
		{advisory.SourceCiscoCSAF, "Cisco", "Cisco PSIRT", "cisco"},
		{advisory.SourceCiscoCSAF, "", "", "cisco"},
		{advisory.SourcePaloAltoCSAF, "Palo Alto Networks", "", "paloalto"},
		{advisory.SourceFortinetCSAF, "Fortinet", "", "fortinet"},
		// The shared CVE-record source attributes per product: vendor string,
		// then assigner.
		{advisory.SourceCVERecord, "Juniper Networks", "juniper", "juniper"},
		{advisory.SourceCVERecord, "Juniper Networks, Inc.", "", "juniper"},
		{advisory.SourceCVERecord, "Cisco", "cisco", "cisco"},
		{advisory.SourceCVERecord, "Nokia", "Nokia", "nokia"},
		{advisory.SourceCVERecord, "Hewlett Packard Enterprise (HPE)", "hpe", "aruba"},
		{advisory.SourceCVERecord, "n/a", "huawei", "huawei"}, // "n/a" is claimed by several: the assigner decides
		{advisory.SourceCVERecord, "n/a", "hpe", "aruba"},
		{advisory.SourceCVERecord, "Linux Foundation", "", "sonic"},
	} {
		if got, ok := id.AdvisoryVendorFamily(c.source, c.vendor, c.publisher); !ok || got != c.want {
			t.Errorf("AdvisoryVendorFamily(%q, %q, %q) = %q,%v; want %q", c.source, c.vendor, c.publisher, got, ok, c.want)
		}
	}
	for _, c := range [][3]string{
		{advisory.SourceCVERecord, "n/a", "some-cna"}, // ambiguous spelling, unknown assigner
		{advisory.SourceCVERecord, "", ""},
		{"not-a-corpus-source", "Cisco", "cisco"}, // a source no profile binds
	} {
		if got, ok := id.AdvisoryVendorFamily(c[0], c[1], c[2]); ok {
			t.Errorf("AdvisoryVendorFamily(%q) = %q, want unresolved", c, got)
		}
	}
}

// The defect, at the identity layer: a Cisco device is never the same family
// as an Arista, HPE, Fortinet or Palo Alto advisory — whatever the product.
func TestVendorIdentityCiscoNeverOtherVendors(t *testing.T) {
	id := shippedIdentity(t)
	dev, _ := id.DeviceVendorFamily("cisco")
	for _, src := range []string{advisory.SourceAristaCSAF, advisory.SourceHPENetworkingCSAF, advisory.SourceFortinetCSAF, advisory.SourcePaloAltoCSAF} {
		if fam, ok := id.AdvisoryVendorFamily(src, "", ""); !ok || fam == dev {
			t.Errorf("%s attributed to %q (cisco device family %q)", src, fam, dev)
		}
	}
	arista, _ := id.DeviceVendorFamily("arista")
	if fam, _ := id.AdvisoryVendorFamily(advisory.SourceAristaCSAF, "", ""); fam != arista {
		t.Errorf("VeloCloud (Arista CSAF) advisories must match Arista devices: %q vs %q", fam, arista)
	}
}
