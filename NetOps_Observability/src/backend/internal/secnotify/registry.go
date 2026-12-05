// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package secnotify is the ONE place a security observation becomes an
// administrator notification (N1, owner policy 2026-12-03).
//
// A producer — a hardening rule, the PSIRT matcher, the sync check, a future
// change detector — never chooses who is told, how loudly or when. It reports an
// Observation of a registered TYPE and later its Resolve; this package owns
// everything after that:
//
//   - SEVERITY and DELIVERY come from the registry below, per observation type:
//     data, not code branches. critical is always immediate; warning is
//     immediate or daily digest; info is shown in the product only, and reaches
//     the digest only when it persists (three digest windows) or spans a fleet.
//   - DEDUP: one episode per (tenant, observation) from open to resolve; one
//     message per change listing every regression it introduced; one message per
//     advisory listing its devices; the same control on N or more devices
//     within ten minutes is one fleet message; more than three re-opens in 24
//     hours becomes one "flapping" message.
//   - MAINTENANCE: a CHANGE type is held while the device is inside one of its
//     tenant's maintenance windows, and when the window closes only what is
//     still failing is sent, as "left behind after the window".
//   - QUIET HOURS (off by default) move warnings to the next digest; critical
//     always goes out.
//   - CAP: an hourly per-tenant budget of immediate messages; what overflows
//     goes to the digest with a count.
//   - USERNAMES never appear in outbound text: an account is "a device user —
//     open Correlix", and every outbound string passes the injected redactor.
//
// Tenancy (§3a): every observation carries the tenant the PRODUCER's server
// side stamped; the platform realm, wildcards and blanks are refused. State is
// keyed by tenant in the store (PG tenant_iso FORCE RLS, migration 0085), and
// delivery goes to the observing tenant's own lanes only.
package secnotify

import (
	"fmt"
	"sort"
	"strings"
)

// Severities the security module assigns.
const (
	SevCritical = "critical"
	SevWarning  = "warning"
	SevInfo     = "info"
)

// Deliveries.
const (
	DeliverImmediate = "immediate"
	DeliverDigest    = "digest"
	DeliverShown     = "shown" // in the product only; digest only when persistent or fleet-wide
)

// Categories group the policy view.
const (
	CatAuth       = "auth"
	CatConfig     = "config"
	CatChange     = "change_regression"
	CatL2         = "l2"
	CatPerimeter  = "perimeter"
	CatCloud      = "cloud"
	CatEvasion    = "evasion"
	CatAdvisory   = "advisory"
	CatCert       = "certificate"
	CatPosture    = "posture"
	CatAnomaly    = "anomaly"
	CatOperations = "operations"
)

// Class is how loudly and when.
type Class struct {
	Severity string `json:"severity"`
	Delivery string `json:"delivery"`
}

// ObservationType is one registered observation: what it is called, how it is
// delivered, and how its alerts behave. The registry is CLOSED — a producer
// reporting an unregistered type is refused and counted.
type ObservationType struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	// Title is the plain-language headline of a message ("Telnet was enabled").
	Title string `json:"title"`
	Class
	// Escalated, when set, is the class used for an observation the producer
	// marks Escalated (a privilege escalation by a new user or from a new
	// source; a firewall threat the firewall ALLOWED).
	Escalated *Class `json:"escalated,omitempty"`
	// EscalatedWhen says, in words, what Escalated means for this type.
	EscalatedWhen string `json:"escalated_when,omitempty"`
	// BySeverity maps a producer-reported severity (a hardening rule's own
	// critical/high/medium/low) onto a class. Used only when non-empty.
	BySeverity map[string]Class `json:"by_severity,omitempty"`
	// Change marks a type that a configuration change produces: it is held
	// during the device's maintenance window.
	Change bool `json:"change"`
	// Event marks a one-shot observation (a reboot, a threat hit): it has no
	// "still failing" state, so its episode closes silently after a quiet
	// period, and a hold that outlives it is dropped, not sent.
	Event bool `json:"event"`
	// Fleet marks a type whose same control on many devices is one message.
	Fleet bool `json:"fleet"`
	// Source names the producer that detects it (for the policy view).
	Source string `json:"source"`
}

func imm(sev string) Class { return Class{Severity: sev, Delivery: DeliverImmediate} }
func dig(sev string) Class { return Class{Severity: sev, Delivery: DeliverDigest} }
func shown() Class         { return Class{Severity: SevInfo, Delivery: DeliverShown} }

// Registry returns the closed set of observation types (owner list,
// 2026-12-03). It is DATA: adding a type, or moving one between classes, is an
// edit here and nowhere else. A fresh slice every call (no package state).
//
// Deliberately NOT registered (owner clarification 2026-12-03): generic VLAN,
// routing-protocol, CoPP and route-map change alerts and route churn — they are
// ordinary changes already visible in logs and drift.
func Registry() []ObservationType {
	esc := func(c Class) *Class { return &c }
	return []ObservationType{
		// ── AUTH ──
		{ID: "auth_failure_burst", Category: CatAuth, Title: "Burst of failed logins",
			Class: imm(SevWarning), Event: true, Fleet: true,
			Source: "device log or trap, pollers excluded, after the dwell"},
		{ID: "local_admin_account_created_or_changed", Category: CatAuth, Title: "Local admin account created or changed",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration change"},
		{ID: "admin_login_new_source_or_outside_window", Category: CatAuth, Title: "Admin login from a new source or outside the allowed window",
			Class: imm(SevWarning), Event: true, Source: "device log (not a jump host, or outside the window)"},
		{ID: "privilege_escalation", Category: CatAuth, Title: "Privilege escalation",
			Class: shown(), Escalated: esc(imm(SevWarning)), EscalatedWhen: "by a new user or from a new source",
			Event: true, Source: "device log"},
		{ID: "all_aaa_servers_dead", Category: CatAuth, Title: "Every AAA server is unreachable",
			Class: imm(SevWarning), Fleet: true, Source: "device log or trap"},

		// ── CONFIG ──
		{ID: "acl_permissive_or_mgmt_exposed", Category: CatConfig, Title: "Permissive ACL or management exposed to the internet",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration (any/any, or SSH/HTTPS/RDP open to the internet)"},
		{ID: "acl_or_firewall_filter_changed", Category: CatConfig, Title: "ACL or firewall filter changed",
			Class: imm(SevWarning), Change: true, Fleet: true, Source: "configuration change (ACLs, Junos firewall filters, security groups)"},
		{ID: "image_or_boot_changed", Category: CatConfig, Title: "Software image or boot settings changed",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration change or inventory"},
		{ID: "unexpected_reboot", Category: CatConfig, Title: "Unexpected reboot",
			Class: imm(SevWarning), Change: true, Event: true, Fleet: true, Source: "device uptime, trap or log"},
		{ID: "vpn_tunnel_created_without_window", Category: CatConfig, Title: "VPN tunnel created outside a maintenance window",
			Class: imm(SevWarning), Change: true, Event: true, Source: "configuration change (IPsec, GRE, SSL)"},
		{ID: "bgp_hijack_signal", Category: CatConfig, Title: "Possible BGP hijack",
			Class: imm(SevCritical), Source: "BGP watch (origin change, RPKI invalid, unexpected route)"},
		{ID: "bgp_peer_change", Category: CatConfig, Title: "BGP peer configuration changed",
			Class: dig(SevWarning), Change: true, Source: "configuration change"},
		{ID: "logging_disabled", Category: CatConfig, Title: "Logging disabled",
			Class: imm(SevWarning), Change: true, Fleet: true, Source: "configuration change"},

		// ── CHANGE REGRESSIONS (one message per change, listing all of them) ──
		{ID: "telnet_enabled", Category: CatChange, Title: "Telnet was enabled",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration change"},
		{ID: "http_without_tls_enabled", Category: CatChange, Title: "HTTP management without TLS was enabled",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration change"},
		{ID: "snmp_default_or_rw_community_added", Category: CatChange, Title: "A default or read-write SNMP community was added",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration change"},
		{ID: "logging_host_removed", Category: CatChange, Title: "A logging host was removed",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration change"},
		{ID: "aaa_removed", Category: CatChange, Title: "AAA configuration was removed",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration change"},
		{ID: "config_regression_medium", Category: CatChange, Title: "Medium-severity configuration regression",
			Class: dig(SevWarning), Change: true, Source: "configuration change"},
		{ID: "config_drift_from_golden", Category: CatChange, Title: "Configuration drifted from golden",
			Class: dig(SevWarning), Change: true, Source: "sync check"},
		{ID: "leftover_config", Category: CatChange, Title: "Leftover configuration",
			Class: shown(), Source: "configuration analysis"},

		// ── L2 ──
		{ID: "span_mirroring_configured", Category: CatL2, Title: "Traffic mirroring (SPAN) configured",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "configuration change"},
		{ID: "port_security_violation", Category: CatL2, Title: "Port-security violation",
			Class: imm(SevWarning), Event: true, Fleet: true, Source: "device log or trap"},
		{ID: "dai_drops", Category: CatL2, Title: "Dynamic ARP inspection dropping packets",
			Class: imm(SevWarning), Event: true, Fleet: true, Source: "device log or trap"},
		{ID: "dhcp_snooping_rogue_server", Category: CatL2, Title: "Rogue DHCP server seen by DHCP snooping",
			Class: imm(SevWarning), Event: true, Fleet: true, Source: "device log or trap"},
		{ID: "bpdu_guard_trip", Category: CatL2, Title: "BPDU guard shut a port",
			Class: imm(SevWarning), Event: true, Fleet: true, Source: "device log or trap"},
		{ID: "stp_root_change", Category: CatL2, Title: "Spanning-tree root changed",
			Class: imm(SevWarning), Event: true, Fleet: true, Source: "device log or trap"},

		// ── PERIMETER ──
		{ID: "firewall_reported_threat", Category: CatPerimeter, Title: "Firewall reported a threat",
			Class: imm(SevWarning), Escalated: esc(imm(SevCritical)), EscalatedWhen: "the firewall allowed it",
			Event: true, Fleet: true, Source: "the firewall's own threat log (IPS high severity, C2, Tor, blocklist)"},

		// ── CLOUD ──
		{ID: "cloud_sg_open_to_world_sensitive_port", Category: CatCloud, Title: "Cloud security group open to the world on a sensitive port",
			Class: imm(SevCritical), Change: true, Fleet: true, Source: "cloud configuration"},
		{ID: "cloud_gateway_or_peering_changed", Category: CatCloud, Title: "Cloud gateway or peering changed",
			Class: imm(SevWarning), Change: true, Event: true, Source: "cloud audit"},
		{ID: "cloud_flow_reject_spike", Category: CatCloud, Title: "Spike in rejected cloud flows",
			Class: shown(), Event: true, Source: "cloud flow logs"},

		// ── EVASION ──
		{ID: "telemetry_stopped", Category: CatEvasion, Title: "Telemetry stopped while the device is up",
			Class: imm(SevCritical), Fleet: true, Source: "syslog, NetFlow or traps silent while the device answers"},
		{ID: "ntp_drift_or_unsynced", Category: CatEvasion, Title: "Clock drifting or not synchronised",
			Class: imm(SevWarning), Fleet: true, Source: "NTP state"},

		// ── ADVISORIES (one message per advisory, listing devices) ──
		// Owner 2026-12-03 (clarified): a critical advisory (vendor Critical,
		// CVSS ≥ 9.0 or CISA KEV) matching the SOFTWARE VERSION of a device the
		// customer owns IS the critical alert — whether or not the vulnerable
		// feature could be checked. The feature check adds evidence to the same
		// episode; only a check that POSITIVELY proves the feature absent keeps
		// it out of the push lanes.
		{ID: "psirt_advisory_exposed", Category: CatAdvisory, Title: "Critical advisory affects your devices",
			Class: imm(SevCritical), Source: "advisory match register (Critical, CVSS 9+ or known-exploited, and the device's version is affected; the feature check, when it ran, is the evidence)"},
		{ID: "psirt_advisory_feature_absent", Category: CatAdvisory, Title: "Critical advisory — vulnerable feature not configured",
			Class: dig(SevInfo), Source: "advisory match register (critical, version affected, the feature check proved the vulnerable feature absent; alerts if it becomes configured)"},
		{ID: "psirt_advisory_new", Category: CatAdvisory, Title: "New advisory",
			Class: dig(SevInfo), Event: true, Source: "advisory match register (new non-critical advisory for this workspace; one line per advisory)"},
		{ID: "psirt_advisory_due_soon", Category: CatAdvisory, Title: "Advisory remediation due soon",
			Class: dig(SevWarning), Source: "PSIRT due dates"},

		// ── CERTIFICATES ──
		{ID: "cert_expired", Category: CatCert, Title: "Certificate expired",
			Class: imm(SevCritical), Fleet: true, Source: "certificate inventory"},
		{ID: "cert_expiring_7d", Category: CatCert, Title: "Certificate expires within 7 days",
			Class: imm(SevWarning), Fleet: true, Source: "certificate inventory"},
		{ID: "cert_expiring_60d", Category: CatCert, Title: "Certificate expires within 30 or 60 days",
			Class: dig(SevInfo), Source: "certificate inventory"},

		// ── POSTURE (hardening rules, by the rule's own severity) ──
		{ID: "hardening_control_failing", Category: CatPosture, Title: "Hardening control failing",
			Class: dig(SevWarning), Fleet: true, Source: "hardening rules (security lane)",
			BySeverity: map[string]Class{
				"critical": imm(SevCritical), "high": imm(SevWarning),
				"medium": dig(SevWarning), "low": shown(), "info": shown(),
			}},

		// ── ANOMALIES ──
		{ID: "anomaly_unusual_for_device", Category: CatAnomaly, Title: "Unusual for this device",
			Class: shown(), Source: "statistical baseline (resolved when the device is back inside it)"},
	}
}

// registryIndex is the lookup form of Registry.
type registryIndex map[string]ObservationType

func newRegistryIndex() registryIndex {
	idx := registryIndex{}
	for _, t := range Registry() {
		idx[t.ID] = t
	}
	return idx
}

// ClassFor resolves the class one observation of this type gets.
func (t ObservationType) ClassFor(escalated bool, producerSeverity string) Class {
	if escalated && t.Escalated != nil {
		return *t.Escalated
	}
	if len(t.BySeverity) > 0 {
		if c, ok := t.BySeverity[strings.ToLower(strings.TrimSpace(producerSeverity))]; ok {
			return c
		}
	}
	return t.Class
}

// validateRegistry is the registry's own contract, asserted by test: unique
// ids, known vocabulary, critical always immediate, info never immediate.
func validateRegistry(types []ObservationType) error {
	seen := map[string]bool{}
	check := func(id string, c Class) error {
		switch c.Severity {
		case SevCritical:
			if c.Delivery != DeliverImmediate {
				return fmt.Errorf("%s: critical must be immediate", id)
			}
		case SevWarning:
			if c.Delivery != DeliverImmediate && c.Delivery != DeliverDigest {
				return fmt.Errorf("%s: warning is immediate or digest", id)
			}
		case SevInfo:
			if c.Delivery == DeliverImmediate {
				return fmt.Errorf("%s: info is never immediate", id)
			}
		default:
			return fmt.Errorf("%s: unknown severity %q", id, c.Severity)
		}
		switch c.Delivery {
		case DeliverImmediate, DeliverDigest, DeliverShown:
		default:
			return fmt.Errorf("%s: unknown delivery %q", id, c.Delivery)
		}
		return nil
	}
	for _, t := range types {
		if t.ID == "" || seen[t.ID] || len(t.ID) > maxTypeLen || strings.ContainsAny(t.ID, " .|\x1f") {
			return fmt.Errorf("registry id %q is empty, duplicated or malformed", t.ID)
		}
		seen[t.ID] = true
		if t.Title == "" || t.Category == "" || t.Source == "" {
			return fmt.Errorf("%s: title, category and source are required", t.ID)
		}
		if err := check(t.ID, t.Class); err != nil {
			return err
		}
		if t.Escalated != nil {
			if err := check(t.ID+" (escalated)", *t.Escalated); err != nil {
				return err
			}
		}
		keys := make([]string, 0, len(t.BySeverity))
		for k := range t.BySeverity {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := check(t.ID+" ("+k+")", t.BySeverity[k]); err != nil {
				return err
			}
		}
	}
	return nil
}
