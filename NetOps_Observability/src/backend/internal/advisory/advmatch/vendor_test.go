// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

import (
	"context"
	"path/filepath"
	"testing"

	"netops/backend/collectors"
	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/advsync"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/vendorprofile"
)

// labIdentity is the PRODUCTION vendor identity over the shipped profiles.
func labIdentity(t *testing.T) corpus.VendorIdentity {
	t.Helper()
	id, err := advsync.NewVendorIdentity(vendorprofile.Default())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestReconcileRemovesRowsThatDoNotApply(t *testing.T) {
	d := Device{ID: "vedge-100", TenantID: "lab", Vendor: "cisco", Product: "viptela", Version: "20.6.1"}
	row := func(src, id, state string) Match {
		return Match{TenantID: "lab", DeviceID: d.ID, Source: src, AdvisoryID: id, State: state,
			Severity: "high", FirstSeen: t0, LastEvaluated: t0, UpdatedAt: t0, CVEs: []string{}}
	}
	stored := []Match{
		row(advisory.SourceCiscoCSAF, "cisco-sa-vedge", StateUnassessed),
		row(advisory.SourceAristaCSAF, "Arista Networks Security Advisory 203", StateUnassessed),
	}
	ciscoOnly := map[string]bool{advisory.SourceCiscoCSAF + "\x00cisco-sa-vedge": true}

	// Affected by the Cisco advisory: the Arista row is REMOVED, not moved to
	// not_affected (the device was never affected by it).
	c := cand("cisco-sa-vedge", 7.5)
	c.VersionUnverified = true
	w, rm, _ := Reconcile(d, Verdict{State: VerdictAffected, Candidates: []Candidate{c}, Applicable: ciscoOnly}, stored, t0)
	if len(rm) != 1 || rm[0].AdvisoryID != "Arista Networks Security Advisory 203" || rm[0].TenantID != "lab" {
		t.Fatalf("removes = %+v", rm)
	}
	for _, m := range w {
		if m.Source == advisory.SourceAristaCSAF {
			t.Fatalf("the cross-vendor row was rewritten instead of removed: %+v", m)
		}
	}
	// Not affected: same — the Cisco row resolves, the Arista row goes.
	w, rm, _ = Reconcile(d, Verdict{State: VerdictNotAffected, Applicable: ciscoOnly}, stored, t0)
	if len(rm) != 1 || len(w) != 1 || w[0].State != StateNotAffected || w[0].Source != advisory.SourceCiscoCSAF {
		t.Fatalf("not affected: writes %+v removes %+v", w, rm)
	}
	// The platform is not covered for this vendor at all: every row goes.
	_, rm, _ = Reconcile(d, Verdict{State: VerdictUnassessed, Reason: corpus.ReasonPlatformUnknown, Applicable: map[string]bool{}}, stored, t0)
	if len(rm) != 2 {
		t.Fatalf("platform not covered: removes %+v", rm)
	}
	// No version (Applicable nil): nothing is removed — an affected row moves
	// to unassessed, never cleared, exactly as before.
	aff := []Match{row(advisory.SourceCiscoCSAF, "cisco-sa-vedge", StateAffectedExposureNotChecked)}
	w, rm, _ = Reconcile(Device{ID: d.ID, TenantID: "lab", Vendor: "cisco", Product: "viptela"},
		Verdict{State: VerdictUnassessed, Reason: corpus.ReasonNoVersion}, aff, t0)
	if len(rm) != 0 || len(w) != 1 || w[0].State != StateUnassessed {
		t.Fatalf("no version: writes %+v removes %+v", w, rm)
	}
}

func TestFileStoreRemoveIsTenantScoped(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "m.json")
	st := NewFileStore(path)
	row := func(tenant, id string) Match {
		return Match{TenantID: tenant, DeviceID: "r1", Source: advisory.SourceCiscoCSAF, AdvisoryID: id,
			State: StateUnassessed, FirstSeen: t0, LastEvaluated: t0, UpdatedAt: t0}
	}
	if err := st.Apply(ctx, "acme", []Match{row("acme", "sa-1"), row("acme", "sa-2")}); err != nil {
		t.Fatal(err)
	}
	if err := st.Apply(ctx, "globex", []Match{row("globex", "sa-1")}); err != nil {
		t.Fatal(err)
	}
	// acme's batch naming globex's row is confined to acme: it removes acme's
	// (r1, sa-1), never globex's.
	if err := st.Remove(ctx, "acme", []Key{{TenantID: "globex", DeviceID: "r1", Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-1"},
		{DeviceID: "nope", Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-9"}}); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.TenantRows(ctx, "globex"); len(g) != 1 {
		t.Fatalf("acme's removal reached globex: %+v", g)
	}
	if a, _ := st.TenantRows(ctx, "acme"); len(a) != 1 || a[0].AdvisoryID != "sa-2" {
		t.Fatalf("acme rows: %+v", a)
	}
	// Persisted.
	if a, _ := NewFileStore(path).TenantRows(ctx, "acme"); len(a) != 1 {
		t.Fatalf("reload: %+v", a)
	}
}

// TestEvaluatorRewritesTheLabRows replays the 2026-12-03 lab register through
// the real resolver, the real vendor identity and the real corpus matcher:
// the cEdges (inventory OS string read off the lab) are re-identified as
// IOS-XE and matched to the IOS-XE advisory; the row an earlier "ios" match
// wrote for them is removed; the vEdge's cross-vendor Arista row is removed
// and only Cisco's vEdge advisory remains, unassessed (no versions listed).
func TestEvaluatorRewritesTheLabRows(t *testing.T) {
	ctx := context.Background()
	cs, err := corpus.NewFileStore(t.TempDir(), corpus.FileStoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []corpus.Advisory{
		{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-iosxe-webui", Title: "IOS XE Web UI", Publisher: "Cisco PSIRT",
			Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-20198", CVSS: 10, Platforms: []corpus.Platform{
				{Key: "iosxe", Vendor: "Cisco", Product: "Cisco IOS XE Software", Versions: []string{"17.3.1", "17.3.2"}}}}}},
		{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-sdwan-iosxe", Title: "IOS XE Catalyst SD-WAN", Publisher: "Cisco PSIRT",
			Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-20300", CVSS: 7.8, Platforms: []corpus.Platform{
				{Key: corpus.ProductKey("Cisco IOS XE Catalyst SD-WAN Software"), Vendor: "Cisco", Product: "Cisco IOS XE Catalyst SD-WAN Software", Versions: []string{"17.3.2"}}}}}},
		{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-ios-classic", Title: "IOS", Publisher: "Cisco PSIRT",
			Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-20100", CVSS: 6.5, Platforms: []corpus.Platform{
				{Key: "ios", Vendor: "Cisco", Product: "IOS", Versions: []string{"15.2(7)E3"}}}}}},
		{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-vedge", Title: "vEdge", Publisher: "Cisco PSIRT",
			Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-20400", CVSS: 7.5, Platforms: []corpus.Platform{
				{Key: "sdwan", Vendor: "Cisco", Product: "Cisco SD-WAN vEdge Router", AllVersions: true}}}}},
		// Arista's VeloCloud advisory: product "SD-WAN" with NO vendor string,
		// exactly as Arista's CSAF publishes it (lab corpus, SA 203).
		{Source: advisory.SourceAristaCSAF, ID: "Arista Networks Security Advisory 203", Title: "Security Advisory 203", Publisher: "Arista PSIRT",
			Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-98432", CVSS: 9.8, Platforms: []corpus.Platform{
				{Key: "sdwan", Product: "SD-WAN", AllVersions: true}}}}},
	} {
		if err := cs.Put(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	ca, err := NewCorpusAssessor(cs, labIdentity(t))
	if err != nil {
		t.Fatal(err)
	}
	st := NewFileStore("")
	// The stale register as the lab had it before the fix.
	stale := func(dev, src, id, plat string) Match {
		return Match{TenantID: "", DeviceID: dev, Source: src, AdvisoryID: id, State: StateUnassessed,
			Reason: ReasonVersionNotListed, Platform: plat, Severity: "high", FirstSeen: t0, LastEvaluated: t0, UpdatedAt: t0}
	}
	if err := st.Apply(ctx, "", []Match{
		stale("cedge-40", advisory.SourceCiscoCSAF, "cisco-sa-iox-generic", "ios"),
		stale("vedge-100", advisory.SourceAristaCSAF, "Arista Networks Security Advisory 203", "sdwan"),
	}); err != nil {
		t.Fatal(err)
	}
	const cedgeOS = "Cisco IOS Software [Amsterdam], Virtual XE Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.3.2, RELEASE SOFTWARE (fc3)"
	dev := func(id, vendor, os, osVersion string) Device {
		osi := collectors.ResolveDeviceOS(vendor, os, osVersion)
		return Device{ID: id, Vendor: vendor, Product: osi.Product, Version: osi.Version}
	}
	devs := []Device{
		dev("cedge-40", "cisco", cedgeOS, ""),
		dev("vedge-100", "cisco", "Viptela SNMP agent", "Version 20.6.1"),
		dev("eos-1", "arista", "Arista Networks EOS version 4.33.1F running on an Arista cEOSLab", ""),
	}
	if devs[0].Product != "ios_xe" || devs[1].Product != "viptela" {
		t.Fatalf("resolver: %+v", devs)
	}
	e := newEval(t, st, ca, &devs)
	res, err := e.Pass(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Removed != 2 {
		t.Fatalf("removed = %d, want the two stale rows", res.Removed)
	}
	rows, _ := st.TenantRows(ctx, "")
	got := map[string]Match{}
	for _, r := range rows {
		got[r.DeviceID+"/"+r.AdvisoryID] = r
		if r.DeviceID != "eos-1" && r.Source != advisory.SourceCiscoCSAF {
			t.Errorf("cross-vendor row on a Cisco device: %+v", r)
		}
	}
	if m := got["cedge-40/cisco-sa-iosxe-webui"]; m.State != StateAffectedExposureNotChecked || m.Platform != "iosxe" || !m.Critical {
		t.Errorf("cEdge IOS-XE advisory: %+v", m)
	}
	if m := got["cedge-40/cisco-sa-sdwan-iosxe"]; m.State != StateAffectedExposureNotChecked {
		t.Errorf("IOS XE Catalyst SD-WAN advisory must apply to the cEdge: %+v", m)
	}
	if _, ok := got["cedge-40/cisco-sa-ios-classic"]; ok {
		t.Error("a classic IOS advisory matched the cEdge")
	}
	if _, ok := got["cedge-40/cisco-sa-iox-generic"]; ok {
		t.Error("the stale classic-IOS row survived")
	}
	if m := got["vedge-100/cisco-sa-vedge"]; m.State != StateUnassessed || m.Reason != ReasonVersionNotListed {
		t.Errorf("vEdge Cisco advisory: %+v", m)
	}
	if _, ok := got["vedge-100/Arista Networks Security Advisory 203"]; ok {
		t.Error("the cross-vendor Arista row survived")
	}
	// The Arista device is not affected by Arista's SD-WAN advisory (EOS is
	// not SD-WAN) and gets no Cisco rows.
	for k := range got {
		if len(k) > 6 && k[:6] == "eos-1/" {
			t.Errorf("eos-1 row: %s", k)
		}
	}
	if len(rows) != 3 {
		t.Fatalf("rows: %+v", rows)
	}
}
