// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"bytes"
	"context"
	"encoding/csv"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"

	"netops/backend/internal/cloudtenant"
	"netops/backend/internal/credfile"
	"netops/backend/internal/credfp"
	"netops/backend/internal/credscrub"
	"netops/backend/internal/devidentity"
	"netops/backend/internal/devmon"
	"netops/backend/internal/gnmitargets"
	"netops/backend/internal/invfacts"
	"netops/backend/internal/owner"
	"netops/backend/internal/vendorprofile"
	"netops/backend/models"
	"netops/backend/nms"
)

// telemetry_enrichment.go — exports the device→tenant map so the ingest tier
// (Vector aggregator, correlation) can stamp a tenant_id onto every telemetry
// record at the source. This is the Phase 1 substrate of #20 (multi-tenant
// telemetry isolation); see docs/design/multitenant-telemetry-isolation.md.
//
// The Go API's discovery is the source of truth for Device.TenantID, but the
// aggregator has no inventory access — so we periodically write a small CSV
// keyed by EVERY device-identity value that telemetry carries:
//
//   - the inventory device ID — what the in-API collectors stamp as `device`
//     (SNMP traps — collectors/snmptrap.go attributeDevice sets Target.ID —,
//     SNMP metrics, the C7.1 entity-resolver trap rescue). For an SNMP-scanned
//     device that is discovery.ScanDeviceID(sysName, addr), e.g.
//     "vedge-20-1e95f00f", which equals NEITHER the name nor the address;
//   - the device NAME, which appears as syslog `hostname`;
//   - the management ADDRESS, which appears as the flows
//     `sampler_address`/`src/dst_addr` and the trap source `host`.
//
// The aggregator loads it as a Vector enrichment table and looks each event up
// by that identity; the correlation engine's verified_tenant reads the same
// file. (2026-10-25 lab defect: the ID row was missing, so every trap from an
// SNMP-discovered device — whose `device` is its scan id — was a registry MISS
// on the registry-anchored trap lane: quarantined as identity_unattributable
// and never correlated, while its metrics silently fell to the platform tenant.)
//
// Reads do NOT depend on this file — they still use the live read-time device
// matcher (tenancy.go). The exported tag is defense-in-depth groundwork that
// Phase 2 promotes into database-enforced row policies / DLS.
//
// INVENTORY FACTS (tracker 387, telemetry plan §6a layer 2). The same row also
// carries what the inventory knows about the device behind the identity: device
// id, vendor, model, site, role. They arrive on the existing O(1) lookup and the
// existing reload, so the vendor on a syslog line or a trap comes from discovery
// rather than from a guess at its text. identity and tenant_id stay the FIRST TWO
// columns: the engine reads them by position (main.py _tenant_registry).
//
// A fact can never cross a tenant. Facts are collected per identity and the row is
// emitted only when the identity has one owner, so an identity two tenants claim
// is omitted whole, facts included. Facts are never used to attribute anything:
// the tenant on a record is exactly what it was before these columns existed.

const enrichmentFileName = "device_tenant.csv"

// enrichmentCSVHeader is the file's contract with both readers. New columns go on
// the END: the engine reads the first two by position.
var enrichmentCSVHeader = []string{"identity", "tenant_id", "device_id", "vendor", "model", "site", "role", "name"}

// maxEnrichmentCellRunes bounds one fact. It lands on every record of the device,
// so an inventory field somebody pasted a paragraph into must not ride along.
const maxEnrichmentCellRunes = invfacts.MaxCellRunes

// enrichmentRow is one identity's row. Identity is a device id, name or management
// address; Tenant is the normalized owning tenant ("" for global/unassigned, which
// is platform-only under the strict model). The rest are inventory facts; "" means
// the inventory does not state one, or the devices behind the identity disagree.
type enrichmentRow struct {
	Identity string
	Tenant   string
	DeviceID string
	Vendor   string
	Model    string
	Site     string
	Role     string
	// Name is the device's display name (its hostname as the inventory knows
	// it) — what an operator reads. The ingest tier puts it on a syslog frame
	// that carried no hostname (an IOS rfc3164 sender writes none, so the
	// frame's host is its source address); it never replaces a hostname the
	// device sent and never decides a tenant. Owner rule 2026-11-23: show
	// hostnames, never addresses or internal ids, as a device's name.
	Name string
}

// cleanEnrichmentCell makes one inventory value safe to stamp on telemetry: no
// control characters, no surrounding space, bounded. Inventory text is written by
// operators and importers, so it is treated as input like any other (§3).
func cleanEnrichmentCell(v string) string { return invfacts.CleanCell(v) }

// enrichmentSite is the device's site for telemetry, in the precedence the geomap
// uses: the operator's device-to-site binding, then the inventory's own label. The
// binding map is the DEVICE'S OWN tenant's, so another tenant's binding on a
// same-named device is unreachable. The annotation store behind the location editor
// is deliberately not read here: it is keyed by identity token with no tenant, so
// reading it could put one tenant's site on another's record.
func enrichmentSite(d models.Device, bindings map[string]string) string {
	if slug := sotSiteFor(d, bindings); slug != "" {
		return slug
	}
	return d.Labels["location"]
}

// identityFacts gathers the facts of every device claiming one identity.
type identityFacts struct {
	deviceIDs, vendors, models, sites, roles, names map[string]bool
}

func newIdentityFacts() *identityFacts {
	return &identityFacts{
		deviceIDs: map[string]bool{}, vendors: map[string]bool{}, models: map[string]bool{},
		sites: map[string]bool{}, roles: map[string]bool{}, names: map[string]bool{},
	}
}

// soleFact returns the one value the devices behind an identity agree on, or "".
// A device that states nothing does not disagree: the same box found by two sources
// often has the vendor on only one of them. Two different values is a conflict,
// and a conflict is left blank rather than settled by a guess.
func soleFact(values map[string]bool) string { return invfacts.Sole(values) }

// buildEnrichmentRows projects the device inventory onto the identity→tenant
// rows the ingest tier looks up. Pure (no IO) so it is unit-testable.
//
// Rules:
//   - one row per distinct non-empty device ID, device NAME and ADDRESS — the
//     three identities share ONE namespace, because a lane's lookup key is a
//     bare string that does not say which of the three it is;
//   - tenant is the device's normalized TenantID ("" = global/platform);
//   - an identity that maps to MORE THAN ONE distinct tenant is AMBIGUOUS and is
//     omitted entirely (fail-safe: it is a registry MISS — quarantined on the
//     registry-anchored lanes, never leaked to a wrong tenant). NAT can collapse
//     several devices onto one address, and one device's id can equal another
//     tenant's device name, so this guard matters across all three kinds.
//
// Rows are returned sorted by identity for deterministic output (stable file,
// clean diffs, reproducible tests).
func buildEnrichmentRows(devices []models.Device) []enrichmentRow {
	return buildEnrichmentRowsWith(devices, nil)
}

// buildEnrichmentRowsWith is buildEnrichmentRows with a per-tenant source of the
// operator's device-to-site bindings. It is called with the device's own tenant
// only; nil means no bindings are available.
func buildEnrichmentRowsWith(devices []models.Device, siteBindings func(tenant string) map[string]string) []enrichmentRow {
	rows, _ := buildEnrichmentRowsFacts(devices, siteBindings, nil)
	return rows
}

// buildEnrichmentRowsFacts is buildEnrichmentRowsWith with the NMS's votes on
// model, site and role (inventory_facts.go), keyed by (owner, device id). It
// also returns how each fact of each exported device was settled. nmsFacts nil
// is "no NMS facts": the rows are exactly what they were before PR 13a.
func buildEnrichmentRowsFacts(devices []models.Device, siteBindings func(tenant string) map[string]string, nmsFacts map[invfacts.Key]*invfacts.Votes) ([]enrichmentRow, map[invfacts.StatKey]int) {
	rows, stats, _ := buildEnrichmentRowsIdentity(devices, siteBindings, nmsFacts, nil)
	return rows, stats
}

// buildEnrichmentRowsIdentity is buildEnrichmentRowsFacts plus the
// controller-derived rows of tracker 371 (internal/devidentity): every
// controller-only device's id row, and a PLATFORM-owned controller device's
// name, management address and interface addresses (ifAddr, the merged
// device → address → interface map; nil = none read). Those rows are additive
// and tiered: an identity any directly collected device presents is never
// claimed, and an identity more than one device holds names nobody, so every
// row a direct device writes is exactly what it was before.
func buildEnrichmentRowsIdentity(devices []models.Device, siteBindings func(tenant string) map[string]string, nmsFacts map[invfacts.Key]*invfacts.Votes, ifAddr map[string]map[string]string) ([]enrichmentRow, map[invfacts.StatKey]int, map[devidentity.StatKey]int) {
	stats := map[invfacts.StatKey]int{}
	// identity -> set of distinct tenants seen for it.
	seen := map[string]map[string]bool{}
	facts := map[string]*identityFacts{}
	bindingsByTenant := map[string]map[string]string{}
	bindingsFor := func(tenant string) map[string]string {
		if siteBindings == nil {
			return nil
		}
		b, ok := bindingsByTenant[tenant]
		if !ok {
			b = siteBindings(tenant)
			bindingsByTenant[tenant] = b
		}
		return b
	}
	add := func(identity, tenant string, d models.Device, vendor, model, site, role string) {
		if identity == "" {
			return
		}
		if seen[identity] == nil {
			seen[identity] = map[string]bool{}
			facts[identity] = newIdentityFacts()
		}
		seen[identity][tenant] = true
		f := facts[identity]
		for _, c := range []struct {
			into  map[string]bool
			value string
		}{
			{f.deviceIDs, d.ID}, {f.vendors, vendor}, {f.models, model}, {f.sites, site}, {f.roles, role},
			{f.names, d.Name},
		} {
			if v := cleanEnrichmentCell(c.value); v != "" {
				c.into[v] = true
			}
		}
	}
	reg := vendorprofile.Default()
	var controllerOnly []models.Device
	for _, d := range devices {
		// A controller-ONLY device never joins the DIRECT identities: its
		// name/address (a vManage edge reported to RETAIL and also found by
		// the platform's SNMP scan) would make the other owner's identity
		// ambiguous here — and an ambiguous identity is dropped, which would
		// cost that owner its attribution. Its own rows are decided after every
		// direct identity is known (controllerRegistryRows, tracker 371).
		if d.Source == devmon.SourceController {
			controllerOnly = append(controllerOnly, d)
			continue
		}
		t := deviceTenant(d)
		vendor, _ := reg.InventoryVendorID(d.Vendor) // "" = the inventory states none
		// The NMS votes are keyed by the device's OWN owner: another tenant's
		// controller can only ever have voted on its own devices.
		facts := invfacts.Resolve(d, enrichmentSite(d, bindingsFor(t)), nmsFacts[invfacts.KeyFor(t, d.ID)])
		invfacts.Count(stats, facts)
		model, site, role := facts.Model.Value, facts.Site.Value, facts.Role.Value
		add(d.ID, t, d, vendor, model, site, role)
		add(d.Name, t, d, vendor, model, site, role)
		add(d.Address, t, d, vendor, model, site, role)
	}

	rows := make([]enrichmentRow, 0, len(seen))
	for identity, tenants := range seen {
		if len(tenants) != 1 {
			continue // ambiguous identity — omit (fail-safe).
		}
		f := facts[identity]
		for t := range tenants {
			rows = append(rows, enrichmentRow{
				Identity: identity, Tenant: t,
				DeviceID: soleFact(f.deviceIDs), Vendor: soleFact(f.vendors), Model: soleFact(f.models),
				Site: soleFact(f.sites), Role: soleFact(f.roles), Name: soleFact(f.names),
			})
		}
	}
	ctlRows, ctlStats := controllerRegistryRows(controllerOnly, seen, ifAddr, reg, bindingsFor, nmsFacts)
	rows = append(rows, ctlRows...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].Identity < rows[j].Identity })
	return rows, stats, ctlStats
}

// controllerRegistryRows turns devidentity's claims into registry rows, with the
// same facts columns a direct device writes (vendor from the inventory, model /
// site / role settled by invfacts), each read for the device's OWN owner. A
// platform-owned device is written under "" exactly like a direct platform
// device. The NMS-fact stats are not counted here: they describe the direct
// rows only, as they always have.
func controllerRegistryRows(devs []models.Device, directHeld map[string]map[string]bool, ifAddr map[string]map[string]string,
	reg *vendorprofile.Registry, bindingsFor func(string) map[string]string, nmsFacts map[invfacts.Key]*invfacts.Votes) ([]enrichmentRow, map[devidentity.StatKey]int) {
	if len(devs) == 0 {
		return nil, map[devidentity.StatKey]int{}
	}
	held := make(map[string]bool, len(directHeld))
	for identity := range directHeld {
		held[identity] = true
	}
	byID := make(map[string]models.Device, len(devs))
	in := make([]devidentity.Device, 0, len(devs))
	for _, d := range devs {
		byID[d.ID] = d
		in = append(in, devidentity.Device{ID: d.ID, Name: d.Name, Address: d.Address, Owner: deviceTenant(d)})
	}
	claims, stats := devidentity.Claims(held, in, ifAddr)
	rows := make([]enrichmentRow, 0, len(claims))
	for _, c := range claims {
		d := byID[c.DeviceID]
		t := deviceTenant(d)
		if owner.IsPlatform(t) {
			t = ""
		}
		vendor, _ := reg.InventoryVendorID(d.Vendor)
		f := invfacts.Resolve(d, enrichmentSite(d, bindingsFor(t)), nmsFacts[invfacts.KeyFor(t, d.ID)])
		rows = append(rows, enrichmentRow{
			Identity: c.Identity, Tenant: t, DeviceID: cleanEnrichmentCell(d.ID),
			Vendor: cleanEnrichmentCell(vendor), Model: cleanEnrichmentCell(f.Model.Value),
			Site: cleanEnrichmentCell(f.Site.Value), Role: cleanEnrichmentCell(f.Role.Value),
			Name: cleanEnrichmentCell(d.Name),
		})
	}
	return rows, stats
}

// writeEnrichmentCSV atomically writes the rows as a headered CSV to
// dir/device_tenant.csv (temp file + rename, so a reader never sees a partial
// file). The header is enrichmentCSVHeader — matched by the Vector enrichment
// tables and the correlation loader.
//
// F-10: it reports whether the file actually CHANGED, and it skips the rename
// when the bytes are identical to what is already on disk. The Vector-side
// reload wrapper (cx-enrichment-reload.sh) keys off this file — before this
// guard, the every-60s export tick bumped the mtime with identical content,
// which would have translated into a Vector reload a minute, forever.
func writeEnrichmentCSV(dir string, rows []enrichmentRow) (bool, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(enrichmentCSVHeader); err != nil {
		return false, err
	}
	for _, r := range rows {
		if err := w.Write([]string{r.Identity, r.Tenant, r.DeviceID, r.Vendor, r.Model, r.Site, r.Role, r.Name}); err != nil {
			return false, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return false, err
	}

	final := filepath.Join(dir, enrichmentFileName)
	// Unreadable/missing existing file → treat as changed and write; the write
	// path below surfaces any real error.
	if prev, err := os.ReadFile(final); err == nil && bytes.Equal(prev, buf.Bytes()) {
		return false, nil
	}

	tmp, err := os.CreateTemp(dir, ".device_tenant-*.tmp")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename.

	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	// os.CreateTemp creates 0600, but this file IS the shared cross-service plane:
	// the Vector aggregator and the correlation engine (different uids) must read
	// it. 0600 left them with PermissionError → silently empty tenant maps.
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return false, err
	}
	if err := os.Rename(tmpName, final); err != nil {
		return false, err
	}
	return true, nil
}

// writeTenantEnrichmentOnce is one export tick. It reports whether it wrote.
//
// NOT-READY HOLD (tracker 366). Until the SNMP scanner's inventory is complete
// — its memory restored at boot, or one sweep finished — the previous file is
// left exactly as it stands. Writing earlier would publish every scanned
// device that has not been re-found yet as unattributed, and the ingest tier
// and correlation would stamp its telemetry platform-only for the minutes (or,
// with an unreadable store and a down network, the hours) until it answered.
// A stale map is right about everything it lists; a premature one is wrong
// about exactly the devices an outage is about.
//
// The same hold covers the CONTROLLER inventory (tracker 371): until the
// controller device source has answered once, its devices' rows would be
// published as absent. And when platform-owned controller devices exist but the
// merged interface map cannot be read, their interface rows would vanish for a
// tick and come back — a registry flap and a Vector reload each way — so that
// tick also keeps the file. A source that is not registered (no NMS module) has
// nothing to wait for. An NMS-only install with SNMP discovery switched off is
// not held: a disabled scanner's poll answers "nothing to scan" and is ready.
func (s *server) writeTenantEnrichmentOnce(dir string) bool {
	if !s.discovery.Ready("snmp") {
		s.devIdentityMetrics.Held(devidentity.HoldSNMPNotReady)
		log.Printf("tenant-enrichment: SNMP inventory not complete yet (scan memory unread and no sweep finished) — %s/%s left as it stands", dir, enrichmentFileName)
		return false
	}
	if !s.discovery.Ready(nms.ControllerSourceName) {
		s.devIdentityMetrics.Held(devidentity.HoldControllerNotReady)
		log.Printf("tenant-enrichment: controller inventory not read yet — %s/%s left as it stands", dir, enrichmentFileName)
		return false
	}
	devices := s.discovery.Devices()
	var ifAddr map[string]map[string]string
	if hasPlatformControllerDevice(devices) {
		fetch := s.enrichIfAddr
		if fetch == nil {
			fetch = fetchIfAddrMap
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		m, err := fetch(ctx)
		cancel()
		if err != nil && errShareChannelUnread(err) {
			s.devIdentityMetrics.Held(devidentity.HoldInterfacesUnread)
			log.Printf("tenant-enrichment: interface map unread (%v) while platform controller devices exist — %s/%s left as it stands", err, dir, enrichmentFileName)
			return false
		}
		ifAddr = m // no sharing channel configured: no interface rows, truthfully
	}
	rows := s.enrichmentRowsForIdentity(devices, ifAddr)
	// Tracker 392: the cloud lane's registry rows (cloud:<resource_id> → the
	// tenant the inventory was stamped with). An unreadable cloud inventory
	// keeps the previous file, like every hold above: a file without the cloud
	// rows would make every cloud series unattributable for a tick and back.
	cloudRows, held := s.cloudRegistryRows()
	if held {
		return false
	}
	rows = mergeCloudRegistryRows(rows, cloudRows)
	changed, err := writeEnrichmentCSV(dir, rows)
	if err != nil {
		log.Printf("tenant-enrichment: write %s: %v", dir, err)
		return false
	}
	if changed {
		// The mtime bump is the signal the Vector-side reload wrapper
		// (F-10) keys off — log it so a reload has a visible cause here.
		log.Printf("tenant-enrichment: wrote %d identity rows to %s/%s (changed — vector tiers will reload)", len(rows), dir, enrichmentFileName)
	}
	return changed
}

// cloudRegistryRows reads the WHOLE cross-tenant cloud inventory (bounded by
// cloud.ListHardCap) and returns its registry rows (internal/cloudtenant). It
// returns held=true when the inventory cannot be read, so the caller keeps the
// previous file. No cloud store (file backend, dev builds) is no cloud rows.
func (s *server) cloudRegistryRows() (rows []enrichmentRow, held bool) {
	if s.cloud == nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.cloud.ListResources(ctx, "", true)
	if err != nil {
		log.Printf("tenant-enrichment: cloud inventory unread (%v) — device_tenant.csv left as it stands (the cloud lane's tenants come only from it, tracker 392)", err)
		return nil, true
	}
	in := make([]cloudtenant.Resource, 0, len(res))
	for _, r := range res {
		in = append(in, cloudtenant.Resource{ResourceID: r.ResourceID, TenantID: r.TenantID})
	}
	crows, st := cloudtenant.Rows(in)
	if st.Ambiguous > 0 || st.Blank > 0 {
		log.Printf("tenant-enrichment: cloud registry: %d rows, %d resource ids listed under more than one tenant (omitted — a miss on the cloud lane is refused), %d inventory rows without a resource id", st.Rows, st.Ambiguous, st.Blank)
	}
	rows = make([]enrichmentRow, 0, len(crows))
	for _, cr := range crows {
		rows = append(rows, enrichmentRow{Identity: cr.Identity, Tenant: cr.Tenant})
	}
	return rows, false
}

// mergeCloudRegistryRows adds the cloud rows to the device rows. A DEVICE row
// whose identity lies in the reserved cloud namespace is dropped first (logged):
// a tenant could otherwise name a device "cloud:<another tenant's resource id>"
// and make that resource's key ambiguous, or claim it outright.
func mergeCloudRegistryRows(deviceRows, cloudRows []enrichmentRow) []enrichmentRow {
	out := make([]enrichmentRow, 0, len(deviceRows)+len(cloudRows))
	dropped := 0
	for _, r := range deviceRows {
		if cloudtenant.IsReserved(r.Identity) {
			dropped++
			continue
		}
		out = append(out, r)
	}
	if dropped > 0 {
		log.Printf("tenant-enrichment: %d device identities use the reserved %q namespace — omitted (a device can never claim a cloud resource's registry key)", dropped, cloudtenant.Prefix)
	}
	out = append(out, cloudRows...)
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out
}

// enrichmentRowsFor builds the export from the server's stores. Each device's site
// bindings are read for its own tenant, non-cross, so another tenant's are
// unreachable however the identity tokens collide.
func (s *server) enrichmentRowsFor(devices []models.Device) []enrichmentRow {
	return s.enrichmentRowsForIdentity(devices, nil)
}

// enrichmentRowsForIdentity is enrichmentRowsFor with the merged interface map
// the controller-derived rows read (tracker 371; nil = none read).
func (s *server) enrichmentRowsForIdentity(devices []models.Device, ifAddr map[string]map[string]string) []enrichmentRow {
	s.refreshInventoryFacts()
	rows, stats, ctlStats := buildEnrichmentRowsIdentity(devices, func(tenant string) map[string]string {
		return s.deviceSites.Assignments(tenant, false)
	}, s.invFacts.Current(), ifAddr)
	s.invFacts.SetStats(stats)
	s.devIdentityMetrics.Set(ctlStats)
	return rows
}

// hasPlatformControllerDevice: does any controller-only device belong to the
// platform? Only those take interface-address rows (internal/devidentity), so
// only then is the interface map worth a read.
func hasPlatformControllerDevice(devices []models.Device) bool {
	for _, d := range devices {
		if d.Source == devmon.SourceController && owner.IsPlatform(deviceTenant(d)) {
			return true
		}
	}
	return false
}

// refreshInventoryFacts is the registry export's facts step (internal/invfacts):
// bounded, logged on failure, never fatal to the export.
func (s *server) refreshInventoryFacts() {
	if s.invFacts == nil || s.nms == nil || s.nmsResolver == nil {
		return
	}
	var store nms.EnabledLister = s.nms.Store()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := s.invFacts.Refresh(ctx, store, s.nmsResolver.Peek); err != nil {
		logWarn("tenant-enrichment", "NMS inventory facts unread: the registry keeps the previous model/site/role facts this cycle",
			map[string]any{"error": err.Error()})
	}
}

// publishGNMITargets writes the gnmic target list (tracker 526) beside the
// registry: one target per monitored, directly collected inventory device
// labelled gnmi=true whose platform ships a gNMI subscription set, named by its
// device id (internal/gnmitargets). The same SNMP-inventory hold as the
// registry applies — a list written from a half-read inventory would make gnmic
// drop and redial targets for a tick. A failed write keeps the previous file.
func (s *server) publishGNMITargets(dir string) {
	if s.gnmiTargets == nil || s.discovery == nil {
		return
	}
	if !s.discovery.Ready("snmp") {
		return // logged by writeTenantEnrichmentOnce on the same tick
	}
	res := gnmitargets.Build(s.discovery.Devices(), vendorprofile.Default(), gnmitargets.Policy{
		Enabled:       os.Getenv("ENABLE_GNMI_COLLECTION") == "true",
		AllowInsecure: os.Getenv("GNMI_ALLOW_INSECURE") == "true",
		Collected:     collectedDirectly,
	})
	changed, err := gnmitargets.WriteFile(dir, res.Targets)
	if err != nil {
		s.gnmiTargets.Failed()
		log.Printf("gnmi-targets: write %s/%s: %v — the previous list stands", dir, gnmitargets.FileName, err)
		return
	}
	s.gnmiTargets.Set(res, time.Now())
	if changed {
		log.Printf("gnmi-targets: wrote %d gNMI targets to %s/%s (skipped by reason: %v)",
			len(res.Targets), dir, gnmitargets.FileName, res.Skipped)
	}
}

// startTenantEnrichment runs the export loop until ctx is cancelled. It is a
// no-op unless TENANT_ENRICHMENT_DIR is set (so the file backend / dev builds
// without the shared volume are unaffected). It writes once immediately, then
// on every TENANT_ENRICHMENT_INTERVAL tick (default 60s).
func (s *server) startTenantEnrichment(ctx context.Context) {
	dir := os.Getenv("TENANT_ENRICHMENT_DIR")
	if dir == "" {
		return
	}
	interval := 60 * time.Second
	if v := os.Getenv("TENANT_ENRICHMENT_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			interval = d
		}
	}
	write := func() {
		// Not behind the inventory's not-ready hold below: the fingerprints
		// depend only on the configured communities, and a missing set means
		// ConfD's session lines are stored with the community in them.
		s.publishCommunityFingerprints()
		s.writeTenantEnrichmentOnce(dir)
		s.publishGNMITargets(dir)
	}
	go func() {
		write()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				write()
			}
		}
	}()
}

// communityFPKeyEnv names the file holding the per-install fingerprint key
// (install.py renders data/secrets/credscrub/api/password from .env's
// CREDSCRUB_FP_KEY; helm mounts the same key from the operator's Secret).
const communityFPKeyEnv = "CREDSCRUB_FP_KEY_FILE"

// newCommunityFingerprintPublisher builds the D1 at-rest publisher (tracker 387
// (a), internal/credfp): the keyed fingerprints of every community credscrub
// holds, written beside device_tenant.csv for the Vector aggregator, which drops
// a matching community from ConfD's session lines before they are stored. It
// returns nil, and says why, when the shared directory or the key file is not
// configured — then the aggregator's set stays empty and only the lines whose
// shape alone proves a community (a session opened via snmp, a refused request,
// an snmp community command) are scrubbed.
func newCommunityFingerprintPublisher(scrub *credscrub.Scrubber, getenv func(string) string) *credfp.Publisher {
	dir := getenv("TENANT_ENRICHMENT_DIR")
	keyPath := getenv(communityFPKeyEnv)
	switch {
	case scrub == nil:
		return nil
	case dir == "":
		// No shared volume (file backend / dev build): nothing reads a set.
		return nil
	case keyPath == "":
		logError("credscrub", "no community fingerprint key configured, so ConfD's poll-session lines are stored with the SNMP community in them (owner D1); render it with scripts/install.py",
			map[string]any{"env": communityFPKeyEnv})
		return nil
	}
	key, err := credfile.New(keyPath, credfile.Options{OnStateChange: func(err error) {
		if err != nil {
			logError("credscrub", "community fingerprint key unreadable; the published set stays as it stands", map[string]any{"path": keyPath, "error": err.Error()})
		}
	}})
	if err != nil {
		logError("credscrub", "community fingerprint key path refused", errf(err))
		return nil
	}
	return &credfp.Publisher{
		Dir: dir,
		Key: key.Value,
		Pairs: func(fp func(tenant, value string) string) []credfp.Pair {
			held := scrub.Fingerprints(fp)
			out := make([]credfp.Pair, 0, len(held))
			for _, h := range held {
				out = append(out, credfp.Pair{Scope: h.Tenant, FP: h.FP})
			}
			return out
		},
		Report: func(err error, wrote bool, n int) {
			switch {
			case err != nil:
				logError("credscrub", "community fingerprints not published; the previous set stays in force", errf(err))
			case wrote:
				logInfo("credscrub", "community fingerprints published (the aggregator reloads on the change)",
					map[string]any{"file": filepath.Join(dir, credfp.FileName), "fingerprints": n})
			default:
				logInfo("credscrub", "community fingerprints publishing again", map[string]any{"fingerprints": n})
			}
		},
	}
}

// publishCommunityFingerprints is one publish; a nil publisher is a no-op.
// Errors are reported by the publisher itself, once per state change.
func (s *server) publishCommunityFingerprints() {
	if s == nil || s.credFP == nil {
		return
	}
	_, _ = s.credFP.Publish() // discard: Publisher.Report already logged any error, once per change
}
