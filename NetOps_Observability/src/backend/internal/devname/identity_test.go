// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devname

import "testing"

func TestIdentityJoinsOnlyWhatOneRecordHolds(t *testing.T) {
	got := Identity([]Entry{
		{ID: "edge-1-aa11", Name: "Edge-1", Address: "192.0.2.1", Tenant: "a"},
		{ID: "edge-1-bb22", Name: "edge-1b", Address: "192.0.2.2", Tenant: "a"},
		{ID: "core-1", Name: "core", Address: "192.0.2.9", Tenant: "a"},
		{ID: "core-2", Name: "core", Address: "192.0.2.9", Tenant: "a"}, // a reused name and address
		{ID: "edge-9", Name: "edge-1", Address: "192.0.2.1", Tenant: "b"},
	}, "a")
	for name, want := range map[string]string{
		"edge-1": "edge-1-aa11", "192.0.2.1": "edge-1-aa11", "edge-1-aa11": "edge-1-aa11",
		"edge-1b": "edge-1-bb22",
		"core":    "", "192.0.2.9": "", "core-1": "core-1", "core-2": "core-2",
		"edge-9":      "", // the other tenant's device does not exist here
		"edge-1-cc33": "", // a similar spelling is not a match
	} {
		if got[name] != want {
			t.Errorf("%q resolves to %q, want %q", name, got[name], want)
		}
	}
}

func TestIdentityAfterAHostnameChange(t *testing.T) {
	got := Identity([]Entry{{ID: "sw-7f", Name: "access-new", Address: "192.0.2.7"}}, "")
	if got["access-old"] != "" || got["access-new"] != "sw-7f" || got["192.0.2.7"] != "sw-7f" {
		t.Errorf("a renamed device: %v", got)
	}
}
