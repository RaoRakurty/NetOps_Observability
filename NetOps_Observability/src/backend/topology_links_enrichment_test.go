// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"reflect"
	"testing"

	"netops/backend/collectors"
)

// Two links between the same two devices are two rows with their own ports. The second report
// of one link, from its other end, is the same row.
func TestAdjacencyRowsKeepEachLinkAndItsPorts(t *testing.T) {
	link := func(a, aIf, b, bIf string) collectors.LLDPNeighbor {
		return collectors.LLDPNeighbor{LocalDevice: a, LocalPort: aIf, RemSysName: b, RemPort: bIf, Proto: "lldp"}
	}
	got := adjacencyRows([]collectors.LLDPNeighbor{
		link("r1", "Gi0/1", "r2", "Gi0/2"), link("r2", "Gi0/2", "r1", "Gi0/1"),
		link("r1", "Gi0/3", "r2", "Gi0/4"), link("r1", "Gi0/5", "r1", "Gi0/6"), link("r1", "Gi0/7", "", ""),
	}, map[string]string{"r1": "tenant-a"})
	want := []topologyLinkExport{
		{TenantID: "tenant-a", A: "r1", B: "r2", AIf: "Gi0/1", BIf: "Gi0/2", Proto: "lldp"},
		{TenantID: "tenant-a", A: "r1", B: "r2", AIf: "Gi0/3", BIf: "Gi0/4", Proto: "lldp"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}
