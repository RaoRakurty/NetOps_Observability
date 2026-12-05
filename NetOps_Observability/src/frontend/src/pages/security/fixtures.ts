// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// fixtures.ts — the typed Security fixture set the section's tests render.
//
// No MSW: the repo's pattern is `vi.mock("../services/api")` with typed
// fixtures, so these objects ARE the contract under test. They are typed
// against the real client types, so a backend contract change that lands in
// services/api.ts breaks the fixtures at compile time rather than producing a
// green suite against a shape that no longer exists.
//
// The set is deliberately awkward: it carries a NotApplicable verdict, an
// untagged finding, a seam with no findings and an asset that was never
// assessed — the honesty rules are only testable against data that could
// tempt the UI into claiming "clear".

import type {
  SecCompliance, SecFacets, SecFinding, SecFindingsPage,
  SecFrameworkCatalog, SecOverview, SecPosture, SecRule, SecTrend, Seam,
} from "../../services/api";

export const finding = (over: Partial<SecFinding> = {}): SecFinding => ({
  id: "doc-1",
  native_id: "nat-1",
  scan_id: "scan-7",
  time: "2026-09-01T10:00:00Z",
  source: "correlix-netrule",
  evidence_class: "exposure",
  status: "Fail",
  status_id: 3,
  standards: ["CIS", "NIST-CSF"],
  control: "NDM-1.2",
  control_title: "Telnet on VTY — ISP seam",
  category_name: "policy",
  severity: "critical",
  resource: { uid: "d-core-01", name: "core-01", type: "network-device", platform: "Cisco IOS-XE 17.9", ip: "10.0.0.1" },
  observed: "transport input telnet ssh; no access-class on vty 0 4",
  intended: "transport input ssh with an access-class bound to the mgmt prefix",
  status_detail: "Telnet enabled on the VTY lines with no access-class; device at the ISP seam.",
  remediation: "transport input ssh",
  evidence_ref: { locator: "netops-secfindings-acme-2026.09.01/doc-1", kind: "config-line", ruleset_version: "netrule-v3", digest: "sha256:abc" },
  raw_rule_id: "netrule.telnet_vty",
  seam: { seam_id: "seam-isp-1", seam_type: "ISP", internet_facing: true },
  ...over,
});

export const FINDINGS: SecFinding[] = [
  finding(),
  finding({
    id: "doc-2", native_id: "nat-2", severity: "high", status: "Fail", status_id: 3,
    evidence_class: "posture", control_title: "Non-TLS HTTP server", control: "NDM-2.1",
    resource: { uid: "d-edge-02", name: "edge-02", type: "network-device", platform: "Juniper Junos 22.4" },
    remediation: "delete system services web-management http",
    seam: undefined, standards: ["CIS"],
  }),
  finding({
    id: "doc-3", native_id: "nat-3", severity: "medium", status: "Warning", status_id: 2,
    evidence_class: "posture", control_title: "SNMP v2c community", control: "NDM-3.4",
    resource: { uid: "d-spine-01", name: "spine-01", platform: "Nokia SR Linux" },
    remediation: "snmp v3 authPriv", standards: ["PCI-DSS"],
  }),
  finding({
    // NotApplicable — the trap: status_id 4 is NOT a pass and must never colour
    // a screen green or be counted as a clean control. Its status_detail is the
    // provider's REASON (secbus attrs.status_detail), not narrative colour.
    id: "doc-4", native_id: "nat-4", severity: "", status: "NotApplicable", status_id: 4,
    evidence_class: "posture", control_title: "AAA / TACACS+ posture", control: "NDM-4.1",
    resource: { uid: "d-fw-01", name: "fw-01" },
    observed: "", intended: "", remediation: "", standards: [], evidence_ref: undefined,
    status_detail: "SR Linux has no telnet server in its model — SSHv2 only",
  }),
  finding({
    id: "doc-5", native_id: "nat-5", severity: "high", status: "Fail", status_id: 3,
    evidence_class: "posture", control_title: "Remote logging host not configured",
    raw_rule_id: "netrule.logging_host", standards: ["CIS"],
    resource: { uid: "d-core-01", name: "core-01" },
    time: "2026-09-01T11:30:00Z",
  }),
  finding({
    id: "doc-6", native_id: "nat-1", status: "Pass", status_id: 1, severity: "critical",
    // a SUPERSEDED verdict for nat-1 — only visible in history mode
    time: "2026-08-20T10:00:00Z", control_title: "Telnet on VTY — ISP seam",
  }),
];

export const PAGE_1: SecFindingsPage = { items: FINDINGS.slice(0, 3), next_cursor: "cur-2", total: 6 };
export const PAGE_2: SecFindingsPage = { items: FINDINGS.slice(3), next_cursor: null, total: 6 };

export const FACETS: SecFacets = {
  severity: { crit: 2, high: 2, medium: 1, low: 0, info: 0 },
  status: { pass: 1, warn: 1, fail: 4 },
  seam: { ISP: 2, internet: 1 },
  framework: { CIS: 3, "NIST-CSF": 1, "PCI-DSS": 1 },
  evidence_class: { posture: 4, exposure: 1 },
};

export const POSTURE: SecPosture = {
  coverage: { assessed_assets: 1900, total_assets: 2547, unassessed: 647 },
  last_scan: { scan_id: "scan-7", time: "2026-09-01T10:00:00Z" },
};

/** The estate nothing has been assessed on — must never read as clear. */
export const POSTURE_UNASSESSED: SecPosture = {
  coverage: { assessed_assets: 0, total_assets: 120, unassessed: 120 },
  last_scan: { scan_id: "", time: "" },
};

export const TREND: SecTrend = {
  buckets: [
    { t: "2026-08-30", fail: 5, warn: 2, pass: 30 },
    { t: "2026-08-31", fail: 4, warn: 3, pass: 31 },
    { t: "2026-09-01", fail: 4, warn: 1, pass: 32 },
  ],
};

export const SEAMS: Seam[] = [
  { seam_id: "seam-isp-1", seam_type: "ISP", state: "active", display_name: "ISP", control_plane_owner: "isp", visibility: "partial" },
  { seam_id: "seam-inet-1", seam_type: "internet", state: "active", display_name: "Internet", control_plane_owner: "enterprise", visibility: "full" },
  // Known to the inventory, never scored — must render "—", never 0.
  { seam_id: "seam-saas-1", seam_type: "SaaS", state: "active", display_name: "SaaS", control_plane_owner: "cloud", visibility: "blind" },
];

export const RULES: SecRule[] = [
  { rule_id: "netrule.telnet_vty", family: "hardening", enabled: true, fidelity: "high", seam_aware: true },
  { rule_id: "netrule.snmp_v3", family: "hardening", enabled: false, fidelity: "medium", seam_aware: false },
  { rule_id: "netrule.logging_host", family: "hardening", enabled: true, fidelity: "low", seam_aware: false },
];

// ── /api/security/rules — the CONTRACT PIN ──────────────────────────────────
//
// RULES above is a hand-written illustrative set. These two are the real wire
// bodies, copied from the running backend, and they exist because the page once
// white-screened on a shape no fixture covered:
//
//  · RULES_WIRE is what the API serves TODAY: hardening, exposure and advisory
//    rules (the threat family and its MITRE tags were removed, owner
//    2026-12-02, security PR0). It is typed SecRule[], so a client-type change
//    that drifts from the served body fails the TypeScript build.
//  · RULES_WIRE_LEGACY is an OLDER backend's body — threat rules with `mitre`
//    as a bare string, the shape that once white-screened the page. It is
//    deliberately `unknown[]` because it does NOT satisfy SecRule: it is kept
//    so the page is proven to survive an api that still serves it.
export const RULES_WIRE: SecRule[] = [
  { rule_id: "bootp-server", family: "hardening", enabled: true, fidelity: "high", seam_aware: false },
  { rule_id: "exposure-ssh", family: "exposure", enabled: true, fidelity: "high", seam_aware: true },
  { rule_id: "openssh-advisory", family: "advisory", enabled: true, fidelity: "medium", seam_aware: false },
];

export const RULES_WIRE_LEGACY: unknown[] = [
  { rule_id: "bootp-server", family: "hardening", enabled: true, fidelity: "high", seam_aware: false },
  { rule_id: "exposure-ssh", family: "exposure", enabled: true, fidelity: "high", seam_aware: true },
  { rule_id: "flow-beaconing", family: "threat", enabled: true, fidelity: "medium", mitre: "T1071", seam_aware: false },
  { rule_id: "log-logging-disabled", family: "threat", enabled: true, fidelity: "high", mitre: "T1562.001", seam_aware: false },
];

/**
 * The unassessed slice, one entry per REASON the producer can state, plus the
 * one that states none. These are the exact strings the hardening engine emits
 * (internal/hardening/engine.go) — the fixture is the contract between the
 * producer's wording and what the screens promise to show.
 */
export const UNASSESSED_FINDINGS: SecFinding[] = [
  finding({
    id: "u-1", native_id: "u-1", status: "Unknown", status_id: 0, severity: "high",
    evidence_class: "posture", control_title: "No NTP time source configured",
    raw_rule_id: "no-ntp-server", resource: { uid: "spine1", name: "spine1", platform: "nokia SR Linux" },
    observed: "", intended: "", remediation: "", evidence_ref: undefined, seam: undefined,
    status_detail: "running-config unavailable — control not assessed (fail-closed)",
  }),
  finding({
    id: "u-2", native_id: "u-2", status: "Unknown", status_id: 0, severity: "high",
    evidence_class: "posture", control_title: "Management TLS profile does not authenticate the client",
    raw_rule_id: "tls-no-client-auth", resource: { uid: "spine2", name: "spine2", platform: "nokia SR Linux" },
    observed: "", intended: "", remediation: "", evidence_ref: undefined, seam: undefined,
    status_detail: "running-config unavailable — control not assessed (fail-closed)",
  }),
  finding({
    id: "u-3", native_id: "u-3", status: "NotApplicable", status_id: 4, severity: "",
    evidence_class: "posture", control_title: "Telnet permitted on management lines",
    raw_rule_id: "telnet-vty-enabled", resource: { uid: "spine1", name: "spine1", platform: "nokia SR Linux" },
    observed: "", intended: "", remediation: "", evidence_ref: undefined, seam: undefined,
    status_detail: "SR Linux has no telnet server in its model — SSHv2 only",
  }),
  finding({
    id: "u-4", native_id: "u-4", status: "Unknown", status_id: 0, severity: "info",
    evidence_class: "posture", control_title: "Device platform unresolved — no hardening control assessed",
    raw_rule_id: "platform-unresolved", resource: { uid: "mystery", name: "mystery", platform: "acme WidgetOS 1.0" },
    observed: "acme WidgetOS 1.0", intended: "", remediation: "", evidence_ref: undefined, seam: undefined,
    status_detail: 'unassessed: platform unresolved — the platform label "acme WidgetOS 1.0" matches no vendor profile, so NO hardening control was evaluated for this device',
  }),
  finding({
    // A provider that stated NO reason — the case the UI must NOT paper over.
    id: "u-5", native_id: "u-5", status: "Unknown", status_id: 0, severity: "",
    evidence_class: "posture", control_title: "Legacy check from an older producer",
    raw_rule_id: "legacy", resource: { uid: "d-old-01", name: "old-01" },
    observed: "", intended: "", remediation: "", evidence_ref: undefined, seam: undefined,
    status_detail: undefined,
  }),
];

export const UNASSESSED_PAGE: SecFindingsPage = {
  items: UNASSESSED_FINDINGS, next_cursor: null, total: UNASSESSED_FINDINGS.length,
};

/**
 * The framework catalogue as a tenant that has NOT chosen reads it: the shipped
 * default set on (NIST 800-53 + CIS Controls), the regulatory three off, and the
 * benchmarks in their own list with the citation join onto controls.
 *
 * The awkward parts are the point: one benchmark whose section taxonomy was
 * never verified (so nothing may cite it), and a framework whose scope this
 * platform cannot fully evidence.
 */
export const FRAMEWORK_CATALOG: SecFrameworkCatalog = {
  configured: false,
  frameworks: [
    {
      id: "nist-800-53-r5", name: "NIST SP 800-53 Rev5", version: "Rev 5 (Release 5.2.0)",
      source: "base", default_on: true, enabled: true,
      scope: "The control catalog this platform models directly.",
    },
    {
      id: "cis-controls-v8", name: "CIS Controls v8.1", version: "8.1",
      source: "projection-of-800-53", default_on: true, enabled: true,
      scope: "The vendor-neutral CIS Critical Security Controls.",
    },
    {
      id: "hipaa-security-rule", name: "HIPAA Security Rule", version: "45 CFR 164.312",
      source: "projection-of-800-53", default_on: false, enabled: false,
      scope: "The §164.312 technical safeguards only.",
    },
    {
      id: "pci-dss-v4", name: "PCI DSS v4.0.1", version: "4.0.1",
      source: "projection-of-800-53", default_on: false, enabled: false,
      scope: "The PCI DSS technical requirements a network device is in scope for.",
    },
  ],
  benchmarks: [
    {
      id: "cis-cisco-ios-xe-17", title: "CIS Cisco IOS XE 17.x Benchmark", version: "v2.2.1",
      platform: "Cisco IOS-XE 17.x", sections_verified: true,
    },
    {
      id: "cis-arista-eos", title: "CIS Arista EOS Benchmark", version: "v1.0.0",
      platform: "Arista EOS", sections_verified: false,
      note: "Its section taxonomy could not be read from a published document, so no rule cites a section of it.",
    },
  ],
  benchmark_citations: [
    {
      rule_id: "telnet-vty-enabled", benchmark_id: "cis-cisco-ios-xe-17", section: "1.2",
      title: "Access Rules", controls: ["AC-17", "SC-8"],
      label: "CIS Cisco IOS XE 17.x Benchmark v2.2.1 §1.2 Access Rules",
    },
  ],
};

/**
 * One scorecard with a real verdict and one with NOTHING assessed — the pair
 * that proves an unassessed framework renders its sentence rather than 0%.
 */
export const COMPLIANCE: SecCompliance = {
  configured: false,
  enabled: ["nist-800-53-r5", "cis-controls-v8"],
  assessed_findings: 1,
  current_findings: 1,
  frameworks: [
    {
      framework: "NIST SP 800-53 Rev5", version: "Rev 5 (Release 5.2.0)",
      controls_in_scope: 4, controls_with_check: 2, coverage_percent: 50,
      assessed: 2, passed: 1, warned: 0, failed: 1, unassessed: 0,
      verdict_id: 3, verdict: "Fail", score_percent: 50,
      caption: "Evidence, not certification.",
      controls: [
        {
          control_id: "AC-17", family: "AC", title: "Remote Access", has_check: true,
          status_id: 3, status: "Fail", findings: 1,
          requirements: [{ framework: "NIST SP 800-53 Rev5", requirement_id: "AC-17", title: "Remote Access" }],
        },
        {
          control_id: "SC-8", family: "SC", title: "Transmission Confidentiality and Integrity",
          has_check: true, status_id: 1, status: "Pass", findings: 1,
          requirements: [{ framework: "NIST SP 800-53 Rev5", requirement_id: "SC-8" }],
        },
        {
          control_id: "SI-7", family: "SI", title: "Software, Firmware, and Information Integrity",
          has_check: false, status_id: 0, status: "Unknown", findings: 0, requirements: [],
        },
        {
          control_id: "AU-2", family: "AU", title: "Event Logging", has_check: true,
          status_id: 0, status: "Unknown", findings: 0, requirements: [],
        },
      ],
    },
    {
      framework: "CIS Controls v8.1", version: "8.1",
      controls_in_scope: 3, controls_with_check: 1, coverage_percent: 33.3,
      assessed: 0, passed: 0, warned: 0, failed: 0, unassessed: 1,
      verdict_id: 0, verdict: "Unknown", score_percent: null,
      caption: "Evidence, not certification.",
      note: "No assessed control maps to this framework yet — this is an absence of assessment, not a passing or failing result.",
      controls: [
        {
          control_id: "CM-7", family: "CM", title: "Least Functionality", has_check: true,
          status_id: 0, status: "Unknown", findings: 0,
          requirements: [{ framework: "CIS Controls v8.1", requirement_id: "CIS-4" }],
        },
      ],
    },
  ],
};

// ── Security Overview (GET /api/security/overview) ───────────────────────────
// Lab-like: four cEdges each carrying ~118 advisory matches, so the counts are
// in the hundreds while the top list and the fix list stay capped; one source
// of every kind of coverage gap; and the three "coming" items, which must
// never render as a count.
export const OVERVIEW: SecOverview = {
  generated_at: "2026-12-03T12:00:00Z",
  attention: [
    { key: "critical_advisories", state: "ok", count: 9, devices: 4 },
    { key: "critical_notifications", state: "ok", count: 2 },
    { key: "critical_controls", state: "ok", count: 3, devices: 4 },
    { key: "drifted_devices", state: "ok", count: 1 },
    { key: "config_regressions", state: "coming", coming_with: "change re-audit" },
    { key: "certificate_expiry", state: "coming", coming_with: "certificate monitoring" },
    { key: "telemetry_stopped", state: "coming", coming_with: "telemetry-stopped detection" },
  ],
  advisories: {
    state: "ok", critical: 9, kev: 2, affected_devices: 4, exposed_devices: 2, devices: 4,
    exposure: { exposed: 6, not_configured: 31, not_checked: 435 },
    top: [
      { source: "cisco-csaf", advisory_id: "cisco-sa-iosxe-webui-privesc-j22SaA4z", title: "Cisco IOS XE Software Web UI Privilege Escalation Vulnerability", severity: "critical", cvss: 10, kev: true, critical: true, devices: 4, exposed: 2 },
      { source: "cisco-csaf", advisory_id: "cisco-sa-sdwan-vman-sc-LRLfu2z", title: "Cisco Catalyst SD-WAN Manager Unauthenticated Access Vulnerability", severity: "critical", cvss: 9.8, kev: false, critical: true, devices: 4, exposed: 0 },
      { source: "cisco-csaf", advisory_id: "cisco-sa-snmp-dos-sdxnSUcW", title: "Cisco IOS and IOS XE Software SNMP Denial of Service Vulnerabilities", severity: "high", cvss: 7.7, kev: true, critical: false, devices: 4, exposed: 0 },
      { source: "cisco-csaf", advisory_id: "cisco-sa-ikev2-dos-g4cmrr7C", title: "Cisco IOS XE Software IKEv2 Denial of Service Vulnerability", severity: "high", cvss: 8.6, kev: false, critical: false, devices: 4, exposed: 0 },
      { source: "cisco-csaf", advisory_id: "cisco-sa-dhcp-dos-T3CXPO9z", title: "Cisco IOS XE Software DHCP Snooping Denial of Service Vulnerability", severity: "high", cvss: 8.6, kev: false, critical: false, devices: 3, exposed: 0 },
    ],
    feed: { state: "partial", last_success: "2026-12-03T09:00:00Z", sources: 6, unreachable: ["fortinet-csaf"] },
    partial: false,
  },
  configuration: {
    drift: {
      state: "ok", drifted: 1, oldest_drift_since: "2026-12-02T08:15:00Z", in_sync: 2, no_baseline: 0, unknown: 1,
      last_checked: "2026-12-03T11:45:00Z",
      unknown_reasons: [{ reason: "The running configuration could not be read", devices: 1 }],
      partial: false,
    },
    hardening: {
      state: "ok", failing_controls: 14, devices_affected: 4, critical_controls: 3, critical_devices: 4,
      last_assessed: "2026-12-03T11:00:00Z", assessed: 4, total: 5, partial: false,
    },
  },
  fixes: {
    items: [
      { kind: "advisory", title: "Cisco IOS XE Software Web UI Privilege Escalation Vulnerability", severity: "critical", kev: true, exposed: true, devices: 4, cvss: 10, fix_kind: "upgrade", fix: "Upgrade to Cisco IOS XE Software Release 17.9.4a or later.", source: "cisco-csaf", id: "cisco-sa-iosxe-webui-privesc-j22SaA4z", rank: 0 },
      { kind: "hardening", title: "Telnet disabled on VTY lines", severity: "critical", kev: false, exposed: true, devices: 4, fix_kind: "configure", fix: "line vty 0 4", rank: 0 },
      { kind: "advisory", title: "Cisco IOS and IOS XE Software SNMP Denial of Service Vulnerabilities", severity: "high", kev: true, exposed: false, devices: 4, cvss: 7.7, fix_kind: "workaround", fix: "Allow only trusted SNMP managers with an SNMP view and an ACL.", source: "cisco-csaf", id: "cisco-sa-snmp-dos-sdxnSUcW", rank: 1 },
      { kind: "advisory", title: "Cisco Catalyst SD-WAN Manager Unauthenticated Access Vulnerability", severity: "critical", kev: false, exposed: false, devices: 4, cvss: 9.8, fix_kind: "vendor", source: "cisco-csaf", id: "cisco-sa-sdwan-vman-sc-LRLfu2z", rank: 2 },
      { kind: "hardening", title: "HTTP server disabled", severity: "high", kev: false, exposed: true, devices: 3, fix_kind: "configure", fix: "no ip http server", rank: 3 },
      { kind: "drift", title: "Configuration drifted from golden", severity: "warning", kev: false, exposed: true, devices: 1, fix_kind: "review", rank: 4 },
    ],
    missing: [],
  },
  notifications: {
    state: "ok", open_critical_unacked: 2,
    items: [
      { id: "ep-1", when: "2026-12-03T11:30:00Z", what: "Critical advisory affects a configured feature: cisco-sa-iosxe-webui-privesc-j22SaA4z", device: "cEdge-40", severity: "critical", state: "open", delivered: "sent" },
      { id: "ep-2", when: "2026-12-03T10:05:00Z", what: "Telnet was enabled", device: "cEdge-41", severity: "critical", state: "open", delivered: "sent" },
      { id: "ep-3", when: "2026-12-03T08:00:00Z", what: "Configuration drifted from golden", device: "cEdge-42", severity: "warning", state: "open", delivered: "digest", acked_by: "a user", acked_at: "2026-12-03T08:20:00Z" },
      { id: "ep-4", when: "2026-12-02T22:10:00Z", what: "Certificate expires within 30 or 60 days", device: "cEdge-43", severity: "info", state: "resolved", delivered: "shown" },
    ],
  },
  coverage: [
    { key: "no_config_backup", devices: 1 },
    { key: "os_version_unknown", devices: 1 },
    { key: "no_hardening_rules", devices: 1, detail: "Viptela vEdge 20.9" },
    { key: "advisory_sources_unreachable", sources: 1, detail: "fortinet-csaf" },
  ],
};

/** The same overview with every source unreadable: no section may show a number. */
export const OVERVIEW_UNREADABLE: SecOverview = {
  generated_at: "2026-12-03T12:00:00Z",
  attention: [
    { key: "critical_advisories", state: "unavailable", source: "unavailable" },
    { key: "critical_notifications", state: "unavailable", source: "denied" },
    { key: "critical_controls", state: "unavailable", source: "unlicensed" },
    { key: "drifted_devices", state: "unavailable", source: "off" },
    { key: "config_regressions", state: "coming", coming_with: "change re-audit" },
    { key: "certificate_expiry", state: "coming", coming_with: "certificate monitoring" },
    { key: "telemetry_stopped", state: "coming", coming_with: "telemetry-stopped detection" },
  ],
  advisories: { ...OVERVIEW.advisories, state: "unavailable", critical: 0, kev: 0, top: [] },
  configuration: {
    drift: { ...OVERVIEW.configuration.drift, state: "off", drifted: 0 },
    hardening: { ...OVERVIEW.configuration.hardening, state: "unlicensed", failing_controls: 0 },
  },
  fixes: { items: [], missing: ["advisory", "hardening", "drift"] },
  notifications: { state: "denied", open_critical_unacked: 0, items: [] },
  coverage: [
    { key: "backup_login_unknown", source: "denied" },
    { key: "config_backup_off" },
    { key: "advisory_coverage_unknown", source: "unavailable" },
    { key: "hardening_coverage_unknown", source: "unlicensed" },
  ],
};
