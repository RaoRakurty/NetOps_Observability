// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// advisory_controller_nodes_isolation_test.go — the Catalyst SD-WAN control
// components (Manager / Controller / Validator) in the advisory register,
// through the REAL wiring (buildAdvisoryExposure over an nms store), and the
// CLAUDE.md §3a rule-5 cross-org test for that new data path:
//
//   - every controller role is assessed against the vendor advisories as a
//     platform of its own, with the version the controller reports;
//   - a version outside the advisory is not affected, an unreported version is
//     unassessed (never a pass);
//   - each org's list / device / detail views carry its OWN controller nodes
//     only; a foreign node id is 404, also with ?as_tenant into the other org;
//   - the rows are written under the node's owner tenant;
//   - the nodes stay out of the inventory (the discovery registry never sees
//     them), so no licence, poller or SSH path reaches them.

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/advisory/advsync"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/discovery"
	"netops/backend/internal/vuln"
	"netops/backend/models"
	"netops/backend/nms"
)

func controllerNode(name, sysIP, role, version string) nms.ControllerDevice {
	return nms.ControllerDevice{KeyKind: nms.KeySystemIP, Key: sysIP, MgmtAddr: sysIP, Name: name,
		SourceSystem: "vmanage", Vendor: "cisco", OS: "Catalyst SD-WAN", OSVersion: version, Role: role, Managed: false}
}

func ctlAdvServer(t *testing.T) (*server, map[string]string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	roles, err := newRoleStore(filepath.Join(dir, "roles.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := discovery.NewDiscoveryAggregator()
	d.Upsert(models.Device{ID: "acme-edge", Name: "acme-edge", Address: "10.1.0.1", Vendor: "cisco",
		OS: "Cisco IOS XE Software, Version 17.03.02", TenantID: "acme"})
	store := nms.NewMemStore()
	now := time.Now().UTC()
	nodes := map[string][]nms.ControllerDevice{
		"acme": {
			controllerNode("acme-vManage", "10.255.255.1", nms.RoleManager, "20.6.1"),
			controllerNode("acme-vSmart", "10.255.255.2", nms.RoleController, "20.6.1"),
			controllerNode("acme-vBond", "10.255.255.3", nms.RoleOrchestrator, "20.6.1"),
			// An edge is inventory (the discovery source's), never a node here.
			{KeyKind: nms.KeySystemIP, Key: "10.255.255.20", Name: "acme-vEdge", SourceSystem: "vmanage",
				Vendor: "cisco", OSVersion: "20.6.1", Role: nms.RoleEdge, Managed: true},
		},
		"globex": {
			controllerNode("globex-vSmart", "10.255.255.2", nms.RoleController, "20.6.1"), // same system-ip, other org
			controllerNode("globex-vBond-fixed", "10.255.255.3", nms.RoleOrchestrator, "20.18.4"),
			controllerNode("globex-vManage-noversion", "10.255.255.1", nms.RoleManager, ""),
		},
	}
	for _, ten := range []string{"acme", "globex"} {
		ic := nms.Integration{Tenant: ten, ID: "int-" + ten, Vendor: "vmanage", Enabled: true}
		if err := store.Upsert(ctx, ic); err != nil {
			t.Fatal(err)
		}
		if err := store.ReplaceDevices(ctx, ten, ic.ID, nodes[ten], now); err != nil {
			t.Fatal(err)
		}
	}
	s := &server{roles: roles, discovery: d, vulns: vuln.NewFeed(filepath.Join(dir, "absent.csv"), nil, nil),
		nms: newNMSRuntime(store)}
	t.Setenv(advsync.EnvCorpusDir, filepath.Join(dir, "corpus"))
	t.Setenv("ADVISORY_MATCHES_FILE", filepath.Join(dir, "matches.json"))
	t.Setenv(advsync.EnvFeatureFlag, "false") // no network in a test
	s.buildAdvisoryExposure()
	if s.advMatchAPI == nil {
		t.Fatal("advisory exposure did not build")
	}
	// The CVE-2026-20127 shape: the tree lists the Manager only, the lead
	// sentence names all three control components.
	adv := corpus.Advisory{Source: "cisco-csaf", // advisory.SourceCiscoCSAF (this file stays off the removable producer)
		ID: "cisco-sa-sdwan-rpa-test", Publisher: "Cisco PSIRT",
		Title:    "Cisco Catalyst SD-WAN Controller Authentication Bypass Vulnerability",
		Summary:  "A vulnerability in the peering authentication in Cisco Catalyst SD-WAN Controller, formerly SD-WAN vSmart, Cisco Catalyst SD-WAN Manager, formerly SD-WAN vManage, and Cisco Catalyst SD-WAN Validator, formerly SD-WAN vBond, could allow an unauthenticated, remote attacker to bypass authentication.",
		Severity: "critical", Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-20127", CVSS: 10, KEV: true,
			Platforms: []corpus.Platform{{Key: "sdwanmanager", Vendor: "Cisco", Product: "Cisco Catalyst SD-WAN Manager",
				Versions: []string{"20.6.1", "20.6.2"}}}}}}
	if err := s.advSync.Store().Put(ctx, adv); err != nil {
		t.Fatal(err)
	}
	if _, err := s.advMatch.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	all, err := nms.ControllerNodes(ctx, store, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range all {
		ids[n.Device.Name] = n.Device.ID
	}
	return s, ids
}

func TestAdvisoryControllerRolesAreAssessed(t *testing.T) {
	s, ids := ctlAdvServer(t)
	ctx := context.Background()
	rows, err := s.advMatchDB.TenantRows(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	byDevice := map[string]string{}
	for _, r := range rows {
		if r.TenantID != "acme" {
			t.Fatalf("an acme row was written under %q", r.TenantID)
		}
		if r.AdvisoryID == "cisco-sa-sdwan-rpa-test" {
			byDevice[r.DeviceID] = r.State + "/" + r.Platform
		}
	}
	for name, platform := range map[string]string{"acme-vManage": "sdwanmanager", "acme-vSmart": "sdwancontroller", "acme-vBond": "sdwanvalidator"} {
		got := byDevice[ids[name]]
		if !strings.HasPrefix(got, "affected") || !strings.HasSuffix(got, "/"+platform) {
			t.Fatalf("%s: row %q, want affected on %s (rows %v)", name, got, platform, byDevice)
		}
	}
	// The controller nodes are NOT inventory.
	for _, dev := range s.discovery.Devices() {
		if strings.Contains(dev.Name, "vSmart") || strings.Contains(dev.Name, "vBond") || strings.Contains(dev.Name, "vManage") {
			t.Fatalf("a controller node entered the inventory: %+v", dev)
		}
	}

	// globex: a fixed release is not affected, an unreported version is
	// unassessed — never a pass.
	grows, err := s.advMatchDB.TenantRows(ctx, "globex")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range grows {
		if r.DeviceID == ids["globex-vBond-fixed"] && r.State != "not_affected" {
			t.Fatalf("a fixed Validator release was recorded %s", r.State)
		}
		if r.DeviceID == ids["globex-vManage-noversion"] {
			t.Fatalf("a versionless node got a row (%s) — it must be unassessed without one", r.State)
		}
	}
	w := advDo(s.handleAdvisoryDevice, "/api/advisories/device?id="+ids["globex-vManage-noversion"], globex())
	var dev struct {
		Assessment string `json:"assessment"`
		Reason     string `json:"reason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dev); err != nil || dev.Assessment != "unassessed" || dev.Reason != corpus.ReasonNoVersion {
		t.Fatalf("versionless controller node: %d %s (%v)", w.Code, w.Body.String(), err)
	}
}

func TestAdvisoryControllerNodesAreOwnTenantOnly(t *testing.T) {
	s, ids := ctlAdvServer(t)
	w := advDo(s.handleAdvisories, "/api/advisories?view=device", acme())
	if w.Code != http.StatusOK {
		t.Fatalf("acme list = %d (%s)", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, own := range []string{"acme-vManage", "acme-vSmart", "acme-vBond"} {
		if !strings.Contains(body, own) {
			t.Fatalf("acme's own controller node %s is missing — the guard would be vacuous: %s", own, body)
		}
	}
	if strings.Contains(body, "globex") || strings.Contains(body, ids["globex-vSmart"]) {
		t.Fatalf("TENANT LEAK: acme's list carried globex's controller nodes: %s", body)
	}
	if ids["acme-vSmart"] == ids["globex-vSmart"] {
		t.Fatal("the same system-ip in two orgs must be two nodes")
	}
	for _, u := range []string{
		"/api/advisories/device?id=" + ids["globex-vSmart"],
		"/api/advisories/device?id=" + ids["globex-vSmart"] + "&as_tenant=globex",
	} {
		if w := advDo(s.handleAdvisoryDevice, u, acme()); w.Code != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", u, w.Code)
		}
	}
	if w := advDo(s.handleAdvisoryDevice, "/api/advisories/device?id="+ids["acme-vSmart"], acme()); w.Code != http.StatusOK {
		t.Fatalf("own controller node = %d", w.Code)
	}
	w = advDo(s.handleAdvisoryDetail, "/api/advisories/detail?source=cisco-csaf&id=cisco-sa-sdwan-rpa-test&as_tenant=globex", acme())
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "acme-vSmart") || strings.Contains(w.Body.String(), "globex") {
		t.Fatalf("detail must list only the caller's controller nodes: %d %s", w.Code, w.Body.String())
	}
	if w := advDo(s.handleAdvisories, "/api/advisories?view=device&as_tenant=globex", acme()); strings.Contains(w.Body.String(), "globex-vSmart") {
		t.Fatalf("as_tenant into another org must be ignored: %s", w.Body.String())
	}
	// And the other way round.
	w = advDo(s.handleAdvisories, "/api/advisories?view=device", globex())
	if !strings.Contains(w.Body.String(), "globex-vSmart") || strings.Contains(w.Body.String(), "acme") {
		t.Fatalf("globex device view: %s", w.Body.String())
	}
}
