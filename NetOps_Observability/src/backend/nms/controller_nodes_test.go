// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Each Catalyst SD-WAN control-plane role gets the product name Cisco's
// advisories use for it — from vManage's device-type, never from the model (a
// vBond reports device-model "vedge-cloud", the same as a vEdge Cloud).
func TestControllerNodeProductPerRole(t *testing.T) {
	cases := []struct {
		deviceType, model, want string
	}{
		{"vmanage", "vmanage", "Cisco Catalyst SD-WAN Manager"},
		{"vsmart", "vsmart", "Cisco Catalyst SD-WAN Controller"},
		{"vbond", "vedge-cloud", "Cisco Catalyst SD-WAN Validator"},
		{"VBOND ", "vedge-cloud", "Cisco Catalyst SD-WAN Validator"},
		{"vedge", "vedge-cloud", ""},     // an edge is identified by its own OS
		{"vedge", "vedge-C8000V", ""},    // a cEdge too
		{"vcontainer", "vcontainer", ""}, // no role, no product
		{"", "", ""},
	}
	for _, c := range cases {
		facts := VManageFacts{}.MapFacts(NativeDeviceFacts{Model: c.model, DeviceType: c.deviceType})
		if got := ControllerNodeProduct("vmanage", facts.Role); got != c.want {
			t.Errorf("device-type %q: product %q, want %q", c.deviceType, got, c.want)
		}
	}
	// The vocabulary is the integration's: another source system's roles do
	// not borrow vManage's product names.
	if got := ControllerNodeProduct("meraki", RoleController); got != "" {
		t.Fatalf("meraki controller = %q", got)
	}
	if got := ControllerNodeProduct("vmanage", "made-up"); got != "" {
		t.Fatalf("an unknown role = %q", got)
	}
}

func ctlNode(key, name, role string) ControllerDevice {
	d := cdev(key, name, false)
	d.Role = role
	return d
}

// ControllerNodes lists only the control-plane nodes (never a managed edge,
// never a node with no product), reads every integration under its owner's
// scope, and never reads an integration whose owner admit refuses (§3a).
func TestControllerNodesListsOnlyAdmittedOwnersControlPlane(t *testing.T) {
	f := &fakeLister{
		ints: []Integration{{Tenant: "t_retail", ID: "int-r", Vendor: "vmanage"}, {Tenant: "t_acme", ID: "int-a", Vendor: "vmanage"}},
		devs: map[string][]ControllerDevice{
			"int-r": {
				cdev("10.255.255.20", "vEdge-20", true),
				ctlNode("10.255.255.1", "vManage", RoleManager),
				ctlNode("10.255.255.2", "vSmart", RoleController),
				ctlNode("10.255.255.3", "vBond", RoleOrchestrator),
				ctlNode("10.255.255.9", "mystery", ""),
			},
			"int-a": {ctlNode("10.255.255.2", "acme-vSmart", RoleController)},
		},
	}
	retailOnly := func(owner string) bool { return owner == "t_retail" }
	nodes, err := ControllerNodes(context.Background(), f, retailOnly)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, n := range nodes {
		if n.Device.TenantID != "t_retail" {
			t.Fatalf("CROSS-TENANT: a node of %q was listed for an admit of t_retail only: %+v", n.Device.TenantID, n.Device)
		}
		if n.Device.OSVersion != "20.6.1" || n.Device.OSVersionSource != "api:vmanage" || !strings.HasPrefix(n.Device.ID, "ctl-vmanage-") {
			t.Fatalf("node shape %+v", n.Device)
		}
		got[n.Device.Name] = n.Product
	}
	want := map[string]string{
		"vManage": "Cisco Catalyst SD-WAN Manager",
		"vSmart":  "Cisco Catalyst SD-WAN Controller",
		"vBond":   "Cisco Catalyst SD-WAN Validator",
	}
	if len(got) != len(want) {
		t.Fatalf("nodes %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("nodes %v, want %v", got, want)
		}
	}
	if len(f.calls) != 1 || f.calls[0] != "t_retail|scoped|int-r" {
		t.Fatalf("store reads %v — only the admitted owner's integration, tenant-scoped", f.calls)
	}

	// The same system-ip in two owners is two nodes with different ids.
	f.calls = nil
	all, err := ControllerNodes(context.Background(), f, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, n := range all {
		if n.Device.Address != "10.255.255.2" {
			continue
		}
		if prev, dup := ids[n.Device.ID]; dup {
			t.Fatalf("owners %q and %q share node id %s", prev, n.Device.TenantID, n.Device.ID)
		}
		ids[n.Device.ID] = n.Device.TenantID
	}
	if len(ids) != 2 {
		t.Fatalf("vSmart ids %v, want one per owner", ids)
	}
	for _, c := range f.calls {
		if !strings.Contains(c, "|scoped|") {
			t.Fatalf("a store read was not tenant-scoped: %v", f.calls)
		}
	}
}

func TestControllerNodesFailsClosed(t *testing.T) {
	admitAll := func(string) bool { return true }
	if _, err := ControllerNodes(context.Background(), nil, admitAll); err == nil {
		t.Fatal("an unwired listing must fail")
	}
	f := &fakeLister{ints: []Integration{{Tenant: "t", ID: "i"}}, devs: map[string][]ControllerDevice{"i": {ctlNode("10.0.0.1", "vSmart", RoleController)}}}
	if out, err := ControllerNodes(context.Background(), f, nil); err != nil || len(out) != 0 || len(f.calls) != 0 {
		t.Fatalf("a nil admit must admit nothing and read nothing: %v %v %v", out, err, f.calls)
	}
	f.listErr = errors.New("pg down")
	if _, err := ControllerNodes(context.Background(), f, admitAll); err == nil {
		t.Fatal("a failed integration list must be returned")
	}
	f.listErr, f.devErr = nil, errors.New("rls")
	if out, err := ControllerNodes(context.Background(), f, admitAll); err == nil || out != nil {
		t.Fatalf("a failed device read must be returned, never a partial list: %v %v", out, err)
	}
}
