// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// vulns_http.go — the HTTP surface of Vulnerability Management (#13). The feed
// and all matching logic live in internal/vuln; this file is the tenant-scoped
// handler only (§2: the entrypoint package keeps wiring and HTTP).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/configstore"
	"netops/backend/internal/osprobe"
	"netops/backend/internal/snmpcred"
	"netops/backend/internal/vendorprofile"
	"netops/backend/internal/vuln"
	"netops/backend/models"

	"netops/backend/internal/httppage"
)

type vulnFinding struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Vendor     string `json:"vendor"`
	Product    string `json:"product"`
	Version    string `json:"version"`
	vuln.Entry
}

type vulnUnassessed struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Vendor     string `json:"vendor,omitempty"`
	Reason     string `json:"reason"`
}

var sevRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

// handleVulns — GET /api/vulns. Tenant-scoped (visibleDevices) fleet
// assessment against the loaded feed.
func (s *server) handleVulns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return
	}
	if !s.vulns.Ensure() {
		writeJSON(w, http.StatusOK, map[string]any{"vuln_enabled": false})
		return
	}
	// F-79: the read used to be limit-only with a hard ceiling of 2,000 and no
	// offset, so with 7,560 findings live, 5,560 of them were unreachable at ANY
	// limit — teams triaged 6.6% of fleet exposure believing it was all of it.
	// `offset` makes every finding reachable; the true total was already in
	// summary.findings and is now also on the headers/envelope alongside an
	// explicit `complete`. `unassessed` was fully unbounded — it is paged by the
	// same window and reports its own true total.
	if err := httppage.RejectUnknownQuery(r); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	page, err := httppage.Parse(r, 500, 2000)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	// Read the registry through the chokepoint (tenancy.go). A vuln finding
	// names a device, its OS version and the CVEs it is exposed to — a
	// restricted tenant's weaknesses are the sharpest thing the operator-
	// visibility restriction exists to withhold.
	devices := s.visibleDevicesFor(claims)
	// Stable device order → stable `unassessed` order → an offset walk that
	// reaches every row exactly once (the aggregator is map-backed).
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	findings := make([]vulnFinding, 0, 16)
	unassessed := make([]vulnUnassessed, 0, 8)
	assessed, affected := 0, 0
	critical, kevHits := 0, 0
	for _, d := range devices {
		if d.Vendor == "" {
			unassessed = append(unassessed, vulnUnassessed{DeviceID: d.ID, DeviceName: d.Name, Reason: "vendor unknown (SNMP unreachable or unrecognized sysObjectID)"})
			continue
		}
		// Tracker 231: the version may come from the sysDescr OR from the row's
		// own os_version leaf, for a device whose version was learned over a
		// transport SNMP could not reach. One resolver, so this read and the
		// security lane's advisory findings can never disagree about a version.
		osi := collectors.ResolveDeviceOS(d.Vendor, d.OS, d.OSVersion)
		if osi.Product == "" || osi.Version == "" {
			unassessed = append(unassessed, vulnUnassessed{DeviceID: d.ID, DeviceName: d.Name, Vendor: d.Vendor,
				Reason: "OS version not present in sysDescr or os_version"})
			continue
		}
		assessed++
		hits := s.vulns.Match(d.Vendor, osi.Product, osi.Version)
		if len(hits) == 0 {
			continue
		}
		affected++
		for _, e := range hits {
			if e.Severity == "critical" {
				critical++
			}
			if e.KEV {
				kevHits++
			}
			findings = append(findings, vulnFinding{
				DeviceID: d.ID, DeviceName: d.Name, Vendor: d.Vendor,
				Product: osi.Product, Version: osi.Version, Entry: e,
			})
		}
	}
	// Worst first: KEV > severity > CVSS > newest CVE id.
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] > sevRank[b.Severity]
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		if a.CVE != b.CVE {
			return a.CVE > b.CVE
		}
		// F-79 total tiebreak: sort.Slice is NOT stable, so two findings equal on
		// (KEV, severity, CVSS, CVE) — the same CVE on two devices — could swap
		// order between two calls, and a client walking offsets would see one
		// twice and the other never. device_id makes the order total.
		return a.DeviceID < b.DeviceID
	})
	totalFindings := len(findings)
	totalUnassessed := len(unassessed)
	findings = httppage.SliceOf(findings, page)
	unassessed = httppage.SliceOf(unassessed, page)
	httppage.LogTruncated("/api/vulns", page, len(findings), totalFindings)
	entries, kevEntries, updated := s.vulns.Info()
	httppage.WriteHeaders(w, page, len(findings), totalFindings)
	writeJSON(w, http.StatusOK, map[string]any{
		"vuln_enabled": true,
		"feed":         map[string]any{"entries": entries, "kev_entries": kevEntries, "updated_at": updated.UTC().Format(time.RFC3339)},
		"summary": map[string]any{
			"devices": len(devices), "assessed": assessed, "affected": affected,
			"findings": totalFindings, "critical": critical, "kev": kevHits,
		},
		"findings":   findings,
		"unassessed": unassessed,
		// The bounded-read contract, in-body (this endpoint has always been an
		// object, so it can carry it without an ?envelope=1 opt-in). `complete`
		// is the bit that used to be missing: 500 of 7,560 rows looked exactly
		// like "there are 500".
		"page": map[string]any{
			"limit": page.Limit, "offset": page.Offset, "max_limit": page.Max,
			"returned": len(findings), "total": totalFindings,
			"complete":           httppage.Complete(page, len(findings), totalFindings),
			"unassessed_total":   totalUnassessed,
			"unassessed_partial": !httppage.Complete(page, len(unassessed), totalUnassessed),
		},
	})
}

// ─── OS-VERSION SOURCE LADDER (internal/osprobe) ─────────────────────────────
//
// This is the INPUT side of everything above. `/api/vulns` can only assess a
// device it has a version for, and until now the only version source was the
// SNMP sysDescr — so a device that answers no SNMP was reported UNASSESSED
// forever however reachable it was by other means (the reference lab's two SR
// Linux spines, which run no SNMP agent, are the worked example). The ladder
// asks every transport the platform ALREADY has credentials for, in a fixed
// order, and stamps the row with which one answered.
//
// The wiring lives beside the reader it serves, and it is deliberately thin:
// every rung is an adapter over a transport that already exists elsewhere in
// this binary, and a rung whose transport is not configured reports itself
// UNAVAILABLE rather than being silently absent.

// osProbeSysDescrWith adapts the SNMP identity read to the ladder's top rung.
//
// The credential is the device's OWN SNMP profile, resolved exactly as the
// poller resolves it (resolve = the pool's snmpcred.TargetFor): the sentinel's
// learned override, else the row's credential_ref, both tenant-checked so one
// tenant's profile is never sent to another tenant's device (§3a), v2c or v3.
// Only a device with no usable profile falls back, and to the poller's own
// fallback (SNMP_COMMUNITY, then "public"). It used to read only that env
// community, so a device whose profile an operator set in the UI was probed
// with the wrong credential and stayed unassessed.
//
// It is resolved at PROBE time, not captured at boot, so a profile an operator
// binds or edits does not need a restart for the rung to follow.
func osProbeSysDescrWith(resolve func(dev models.Device) collectors.Target, detect func(ctx context.Context, t collectors.Target) (string, string)) osprobe.SysDescrFunc {
	return func(ctx context.Context, t osprobe.Target) (string, string) {
		dev := models.Device{
			ID: t.DeviceID, Name: t.Name, Address: t.Address,
			TenantID: t.TenantID, CredentialRef: t.CredentialRef,
		}
		tgt := collectors.Target{ID: dev.ID, Name: dev.Name, Address: dev.Address, TenantID: dev.TenantID}
		if resolve != nil {
			tgt = resolve(dev)
		}
		tgt.Address = t.Address
		return detect(ctx, tgt)
	}
}

// snmpTargetFor is the poller pool's per-device SNMP target resolution
// (snmpcred.TargetFor) over this server's credential store and the sentinel's
// learned overrides. Nil stores resolve to "no profile" (the poller fallback).
func (s *server) snmpTargetFor(dev models.Device) collectors.Target {
	return snmpcred.TargetFor(dev, s.snmpCreds, s.credOverrides)
}

// osProbeSSHRunner adapts the config-capture SSH gateway — the SAME vendored
// client, the SAME pinned-host-key custody and the SAME least-privilege
// read-only account the config backup uses — to the ladder's CLI rung.
//
// It deliberately does NOT get its own credential path: a second read-only
// device account would be a second thing to rotate and a second thing to audit,
// and this rung runs strictly less than config capture already does (one
// `show version` instead of a whole running-config).
type osProbeSSHRunner struct {
	gw osProbeGateway
}

// osProbeGateway is the part of the config-capture SSH gateway the rung uses
// (an interface so the exec-vs-PTY choice is testable without a device).
type osProbeGateway interface {
	Run(ctx context.Context, dev configstore.Device, command string, maxBytes int64) (string, error)
	RunInteractive(ctx context.Context, dev configstore.Device, command string, maxBytes int64) (string, error)
}

// osProbeGatewayOf keeps a nil gateway a NIL interface (a typed nil would pass
// the runner's nil check and dereference at probe time).
func osProbeGatewayOf(g *configstore.SSHGateway) osProbeGateway {
	if g == nil {
		return nil
	}
	return g
}

// Run implements osprobe.CommandRunner.
func (r osProbeSSHRunner) Run(ctx context.Context, t osprobe.Target, command string) (string, error) {
	if r.gw == nil {
		return "", osprobe.ErrNotConfigured
	}
	// The account is whatever the config backup uses for this device: the
	// device owner's backup login, else the platform default, else the .env
	// account (set in Infrastructure → Config Drift → Backup login since #457).
	// It used to read only the .env account, so a login set in
	// the product still left every probe "not configured" (2026-12-01).
	//
	// An unset account is NOT a probe failure: the deployment simply has no CLI
	// rung. Reporting it as an error would put every device in the fleet on the
	// error counter and in the log once per cool-down, which is the noise that
	// makes a real failure invisible. The gateway resolves credentials before it
	// dials, so "none" costs no connection.
	dev := configstore.Device{
		ID: t.DeviceID, Name: t.Name, Address: t.Address,
		Vendor: t.Vendor, OS: t.OSText, TenantID: t.TenantID,
		Port: envInt(configstore.EnvSSHPort, 22),
	}
	var (
		out string
		err error
	)
	// A CLI that answers no SSH exec (the vendor profile's interactive capture
	// dialect — Viptela vEdge prints nothing to an exec) is driven through the
	// gateway's PTY path with the dialect's closed pager-off suffix: the SAME
	// read-only command, the same credentials and host-key pinning.
	if interactive, suffix := configstore.CaptureInteractive(configstore.VendorFromPlatform(dev.Platform())); interactive {
		if suffix != "" {
			command += " " + suffix
		}
		out, err = r.gw.RunInteractive(ctx, dev, command, osProbeMaxCommandBytes)
	} else {
		out, err = r.gw.Run(ctx, dev, command, osProbeMaxCommandBytes)
	}
	if errors.Is(err, configstore.ErrNoCredential) {
		return "", fmt.Errorf("%w: no backup login for this device", osprobe.ErrNotConfigured)
	}
	return out, err
}

// osProbeMaxCommandBytes bounds ONE `show version` (§9). A version banner is
// kilobytes at most; this is headroom, not a target.
const osProbeMaxCommandBytes = 64 << 10

// buildOSVersionLadder constructs the ladder and hands it to discovery, which
// runs it on its own enrichment tick. A construction failure disables the
// FEATURE, not the process — the ladder is additive — but it is logged rather
// than swallowed, so an operator is never left wondering why no device ever
// learns a version (§10).
func (s *server) buildOSVersionLadder() {
	if s.discovery == nil {
		return
	}
	reg := vendorprofile.Default()
	// The CLI rung also reads the device's HARDWARE IDENTITY (chassis serial +
	// model) on the same visit; its own non-fatal failures — an identity command
	// that timed out on a device whose version was read fine — go to the SAME
	// structured sink as the ladder's, so one operator view covers both.
	sshRung := osprobe.NewSSHSource(osProbeSSHRunner{gw: osProbeGatewayOf(s.configGateway())}, reg)
	sshRung.Logf = func(msg string, fields map[string]any) { logWarn("osprobe", msg, fields) }
	// The SNMP rung reads the chassis serial + model the SNMP poller publishes
	// from the device's own ENTITY-MIB (collectors.FetchChassisIdentityMap) —
	// keyed by inventory id, so the answer is this row's device and nobody
	// else's (§3a), and no second connection is made to the device.
	snmpRung := osprobe.NewSNMPSource(osProbeSysDescrWith(s.snmpTargetFor, collectors.DetectVendorTarget))
	snmpRung.Chassis = func(ctx context.Context, deviceID string) (string, string, error) {
		m, err := collectors.FetchChassisIdentityMap(ctx)
		if err != nil {
			return "", "", err
		}
		c := m[deviceID]
		return c.Serial, c.Model, nil
	}
	snmpRung.Logf = func(msg string, fields map[string]any) { logWarn("osprobe", msg, fields) }
	ladder, err := osprobe.NewLadder(
		func(msg string, fields map[string]any) { logWarn("osprobe", msg, fields) },
		snmpRung,
		// The gNMI rung is DECLARED with no client. Correlix speaks gNMI through
		// the gnmic sidecar, which SUBSCRIBES and remote-writes samples to
		// VictoriaMetrics; it is not a Get client, and a Get client is gRPC +
		// protobuf, which the dependency rule (§6) does not admit today. Wiring
		// the rung anyway is the honest state: it reports itself UNAVAILABLE on
		// the metric for every device, so an operator can SEE that the ladder
		// has a rung nobody has connected, instead of the rung being invisible.
		// The profile data (paths + extraction patterns) is authored and tested,
		// so connecting a client is the only thing left.
		osprobe.NewGNMISource(nil, reg),
		sshRung,
	)
	if err != nil {
		logWarn("osprobe", "os-version ladder not wired", map[string]any{"error": err.Error()})
		return
	}
	s.discovery.SetOSVersionLadder(ladder)
}
