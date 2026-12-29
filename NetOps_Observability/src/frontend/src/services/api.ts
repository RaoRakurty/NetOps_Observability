// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Minimal typed API client. Paths are relative — nginx (or Vite dev
// proxy) routes /api and /admin to the Go backend.

import { parseDeviceLoginNeeded } from "./deviceLogin";
import { printHtmlDocument } from "../lib/printHtml";

// Port Intelligence workbench row (#94) — flattened port+transceiver+health.
export type PortRow = {
  device: string;
  port_id: string;
  port_name: string;
  if_alias?: string;
  admin_status: string;
  oper_status: string;
  speed_bps: number;
  role?: string;
  seam?: string;
  lag_id?: string;
  breakout_group_id?: string;
  form_factor?: string;
  media_type?: string;
  vendor_name?: string;
  part_number?: string;
  serial_number?: string;
  supported_status?: string;
  health: number;
  health_state: string;
  dominant_issue?: string;
  matched_signature?: string;
  last_change?: string;
};

export type Device = {
  id: string;
  name: string;
  address: string;
  vendor?: string;
  model?: string;
  os?: string;
  type?: string; // router|switch|firewall|load-balancer|ap|wlc|cloud-gw|generic (SNMP-inferred)
  preferred_protocol?: string;
  credential_ref?: string;
  labels?: Record<string, string>;
  source: string;
  last_seen: string;
  /** Owning tenant. Absent / "" / "global" = the Provider (platform) — tracker 365. */
  tenant_id?: string;
  /**
   * Correlix COLLECTS from this device: it has an address and is within the
   * licence limit, first found first (owner decision 2026-10-03). There is no
   * per-device switch. Server-stamped on every read; sending it is ignored.
   */
  monitored?: boolean;
  /** "monitored" | "over_limit" (past the licence limit, not collected) |
   *  "no_address" | "not_polled" (a wireless device whose integration is off). */
  monitor_state?: "monitored" | "over_limit" | "no_address" | "not_polled";
  /** The licence limit an over-limit device is past. */
  monitor_limit?: number;
  /** Why `monitored` has the value it has. Always present on a device read. */
  monitor_reason?: string;
  /** The telemetry configured for the device (snmp, gnmi, …). Several methods
   *  are still ONE monitored device: display, never a count. */
  monitor_methods?: string[];
  /** Live liveness from the collectors' own polls — the ONE status every
   *  inventory surface renders. Server-stamped on read. */
  reachability?: "up" | "down" | "partial" | "unknown";
  /** OS version resolved from the device's own description ("" when absent). */
  software_version?: string;
  /** The location configured ON the device (SNMP sysLocation); "" when unset. */
  configured_location?: string;
  /** The chassis serial as the DEVICE reported it (or an operator entered it). */
  serial_number?: string;
  /** How serial_number was learned: "snmp" | "ssh" | "gnmi" | "manual" ("" = manual). */
  serial_source?: string;
  /** The site id the device or its controller reports (SD-WAN site-id), and
   *  who reported it ("device" or the controller, e.g. "vmanage"). Shown beside
   *  the operator's site, never instead of it. */
  reported_site_id?: string;
  reported_site_source?: string;
  /** Facts the device's sources disagree on (tracker 389). vendor, model,
   *  software_version and serial_number already carry the value the
   *  workspace's source order picks — the same one Iris cites. */
  source_disagreements?: DeviceFactDisagreement[];
};

/** One fact a device's sources disagree on, as Iris states it. */
export type DeviceFactDisagreement = {
  fact: "vendor" | "model" | "software_version" | "serial" | string;
  /** Operator wording, e.g. "software version". */
  label: string;
  /** The value shown (the winner under the source order). */
  value: string;
  /** The winning source, in words ("the controller (vmanage)"). */
  source: string;
  others: { value: string; source: string }[];
  /** The full sentence Iris states. Plain text — render escaped. */
  text: string;
};

/** GET /api/devices/{id}/monitoring — read-only status. */
export type DeviceMonitoring = {
  device_id: string;
  monitored: boolean;
  state: "monitored" | "over_limit" | "no_address" | "";
  reason: string;
  methods?: string[];
  /** false when monitored but no collector for its methods is running. */
  collecting: boolean;
  collecting_methods?: string[];
  limit?: number;
};

// Subnet discovery scan scope (platform-owner). Discovery has no credential of
// its own: the sweep tries the platform-owned SNMP profiles (/api/snmp/credentials)
// in name order and binds each found device to the profile that answered.
export type DiscoveryConfig = {
  enabled: boolean;
  ranges: string[];
  allow_non_private: boolean;
  interval_sec: number;
};
// No `community` field: a PUT carrying one is refused 400 — credentials live in
// SNMP Profiles only.
export type DiscoveryConfigInput = {
  enabled: boolean;
  ranges: string[];
  allow_non_private?: boolean;
  interval_sec?: number;
};
// A device the sweep found; credential_ref = the SNMP profile id that answered.
export type DiscoveryFoundDevice = {
  id: string;
  name: string;
  address: string;
  vendor?: string;
  credential_ref?: string;
};
export type DiscoveryConfigEnvelope = {
  config: DiscoveryConfig;
  limits?: { max_hosts: number; max_ranges: number };
  stats?: { last_poll?: string; last_error?: string; devices?: number };
  // Platform-owned SNMP profiles the sweep will try, in name order.
  scan_profiles?: { total: number; v2c: number; v3: number };
  found?: DiscoveryFoundDevice[];
  config_unavailable?: boolean;
  config_error?: string;
};

// Tenant-owned discovery scans (/api/discovery/scopes, 2026-11-10). The
// platform administrator points a scan at a customer's network on its behalf,
// with the customer's OWN SNMP profiles; every device it finds is the
// customer's. Customers read their own scans; only the platform administrator
// creates, changes or removes one.
export type DiscoveryScopeFound = {
  id: string;
  name: string;
  address: string;
  vendor?: string;
  credential_ref?: string;
  stale?: boolean;
  // The platform scan holds a copy of this address: its telemetry is
  // attributed to nobody until one copy is removed.
  also_found_by_platform: boolean;
  // Other customers' devices at the same address (platform administrator only).
  also_found_by_other_customers?: number;
};
export type DiscoveryScopeStatus = {
  last_sweep?: string;
  last_error?: string;
  answering: number;
  stale: number;
};
export type DiscoveryScope = {
  id: string;
  tenant_id: string;
  tenant_name?: string;
  name: string;
  ranges: string[];
  allow_non_private: boolean;
  credential_refs: string[];
  enabled: boolean;
  created_by?: string;
  created_at?: string;
  updated_at?: string;
  status?: DiscoveryScopeStatus;
  found: DiscoveryScopeFound[];
  found_total: number;
};
export type DiscoveryScopesEnvelope = {
  scopes: DiscoveryScope[];
  // The platform's own scan — platform administrator, All tenants / Provider view only.
  platform?: { id: string; platform: true; ranges: string[]; enabled: boolean; status?: DiscoveryScopeStatus; found_total: number };
  limits?: { max_hosts: number; per_customer: number; max_credential_refs: number };
  scanner_view_stale?: boolean;
};
// The server refuses unknown fields, so this is the whole body. tenant_id is
// honoured only for the platform administrator in the All tenants view.
export type DiscoveryScopeInput = {
  tenant_id?: string;
  name: string;
  ranges: string[];
  allow_non_private: boolean;
  credential_refs: string[];
  enabled: boolean;
};

export type CollectorStatus = {
  kind?: string; // "protocol" | "discovery"
  name: string;
  enabled: boolean;
  healthy: boolean;
  last_tick?: string;
  last_error?: string;
  targets: number;
  reachable?: number;
  last_poll_ms?: number;
};

export type Alert = {
  id: string;
  rule: string;
  severity: string;
  device_id?: string;
  summary: string;
  description?: string;
  labels?: Record<string, string>;
  fired_at: string;
  resolved_at?: string | null;
  /** "unverified": no longer observed, recovery not verified, so the alert
   * stays open and nothing is sent (governance policy 1). Absent = firing. */
  state?: "firing" | "unverified";
  unobserved_since?: string | null;
  recovery_reason?: string;
};

/** The words shown for a held alert. */
export function alertUnverifiedText(a: Pick<Alert, "state" | "unobserved_since">, fmt: (iso: string) => string): string | null {
  if (a.state !== "unverified") return null;
  return a.unobserved_since
    ? `No longer observed since ${fmt(a.unobserved_since)} — recovery not verified`
    : "No longer observed — recovery not verified";
}

export type Rule = {
  name: string;
  expr: string;
  for: number;
  severity: string;
  labels?: Record<string, string>;
  annotations?: Record<string, string>;
};

// Alert episode — repeated firings of the same (resource, signal, state)
// folded into one row with first/last/count, flap detection and triage state.
export type EpisodeNote = { at: string; by: string; text: string };
export type AlertEpisode = {
  id: string;
  tenant_id?: string;
  resource?: string; // device id; absent = platform/stack-level
  signal: string; // monitor rule name
  state: string; // severity facet (critical | warning | …)
  summary?: string;
  status: "active" | "cleared" | "closed";
  first_seen: string;
  last_seen: string;
  count: number;
  flapping?: boolean;
  flip_count?: number;
  acknowledged_by?: string;
  acknowledged_at?: string;
  assigned_to?: string;
  assigned_by?: string;
  muted?: boolean;
  muted_by?: string;
  snoozed_until?: string;
  snoozed_by?: string;
  notes?: EpisodeNote[];
};
// Maintenance windows (item 121). Exactly one shape per window: one-shot
// (starts_at + ends_at) or recurring (schedule, optionally bounded by until).
// Empty scope lists match everything of that dimension.
export type MaintenanceWindowSchedule = {
  tz?: string;
  weekdays?: string[]; // mon..sun; empty = daily
  start_hour: number;
  start_minute: number;
  duration_minutes: number;
};
export type MaintenanceWindowInput = {
  name: string;
  description?: string;
  device_ids?: string[];
  sites?: string[];
  rules?: string[];
  starts_at?: string;
  ends_at?: string;
  schedule?: MaintenanceWindowSchedule;
  until?: string;
  enabled?: boolean;
};
export type MaintenanceWindow = MaintenanceWindowInput & {
  id: string;
  tenant_id?: string;
  enabled: boolean;
  created_by?: string;
  created_at: string;
  updated_at: string;
};

// Pipeline Processors — structured processors compiled to the ingest runtime.
// Never free-form VRL; custom regex is accepted but server-validated (RE2).
export type ProcessorLane = "applogs" | "syslog" | "snmptrap" | "cloudlogs" | "security" | "flows";
export type ProcessorRuleType =
  | "redact_field" | "redact_pattern" | "redact_keys" | "mask" | "hash" | "tag"
  | "drop_field" | "set_field" | "drop_event" | "seal";
export type ProcessorMatchOp = "equals" | "contains" | "prefix" | "regex" | "attribute";
export type ProcessorMatch = { field: string; op: ProcessorMatchOp; value: string };
export type ProcessorRuleInput = {
  name?: string;
  lane: ProcessorLane;
  type: ProcessorRuleType;
  field: string;
  pattern?: string;       // managed-rule id, literal text, or RE2 pattern
  pattern_kind?: "builtin" | "literal" | "regex";
  value?: string;         // set_field
  replacement?: string;   // redact/mask token, e.g. "[EMAIL]"
  keep_last?: number;     // mask: retained tail length
  keys?: string[];        // redact_keys: field NAMES to redact
  data_type?: string;     // seal: semantic type bound INTO the token (card, email, ssn)
  match?: ProcessorMatch;
  description?: string;
  order?: number;
  enabled?: boolean;
};
export type ProcessorRule = ProcessorRuleInput & {
  id: string;
  tenant_id?: string;
  enabled: boolean;
  order: number;
  version: number;
  source?: "custom" | "managed";
  managed_rule_id?: string;
  /** Why a saved rule is not running; absent when it is. */
  problem?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
};
export type ManagedRule = {
  id: string; name: string; category: string; description: string;
  // A detector is EITHER content-scoped (pattern) or key-scoped (keys).
  pattern: string; keys?: string[]; version: number; replacement: string;
  checksum?: string; default_field?: string;
};
export type ProcessorPlugin = {
  type: string; label: string; edge_capable: boolean; targets_field?: boolean;
};
export type SealPreset = {
  data_type: string; label: string; keep_last: number; hint: string;
};
export type ProcessorCatalog = {
  actions: ProcessorPlugin[];
  matchers: ProcessorPlugin[];
  managed_rules: ManagedRule[];
  lanes: ProcessorLane[];
  // Sealing is the one action that can be registered but UNAVAILABLE (it needs
  // key custody), so the wizard disables it with a reason rather than offering
  // a choice that fails on save.
  seal_available?: boolean;
  seal_presets?: SealPreset[];
};
export type ProcessorApplied = {
  rule_id: string; processor: string; type: string; field?: string;
  description?: string; managed_rule?: string;
};
export type ProcessorPreview = {
  original: Record<string, unknown>;
  event: Record<string, unknown>;
  applied: ProcessorApplied[];
  dropped: boolean;
};
export type ProcessorVersion = {
  processor_id: string; version: number; config: ProcessorRule;
  changed_by?: string; changed_by_name?: string; change_kind: string; created_at: string;
};

export type AlertEpisodeList = {
  /** Account id → name, for the people this reader may see. */
  people?: Record<string, string>;
  episodes: AlertEpisode[];
  total: number;
  truncated: boolean;
  close_window_seconds?: number;
  flap_flips?: number;
  flap_window_seconds?: number;
};

export type MetricTile = {
  title: string;
  value: string;
  trend?: string;
};

export type Health = {
  status: string;
  version: string;
  uptime: string;
  // Fleet/collector detail is platform-owner-only (SR-009) — absent for
  // scoped tenants, so these are optional.
  discovery?: Record<string, unknown>;
  collectors?: Record<string, boolean>;
  alerts?: Record<string, unknown>;
};

// ---------- Automation: NetBox source-of-truth config ----------
// GET shape is redacted: `token_set` reflects whether a token is stored; the
// token itself is never returned. On save, send `token` only to change it.
export type NetboxConfig = {
  enabled: boolean;
  url: string;
  interval_sec: number;
  token_set: boolean;
  managed: boolean; // bundled internal NetBox — URL/token auto-wired
  token?: string; // write-only
  // Sync direction: "write" = devices → NetBox only (default; NetBox never read
  // back, no duplicates), "read" = NetBox → platform (intent SoT), "both",
  // "none" = automatic device sync off (NetBox available, but no auto push/pull).
  direction?: "write" | "read" | "both" | "none";
};

// Result of the device→NetBox write-through reconciler.
export type NetboxSyncStatus = {
  enabled: boolean;
  last_run?: string;
  last_error?: string;
  created: number; // devices created in NetBox on the last run
  present: number; // devices already in NetBox (left untouched)
};

// ---------- Platform stack health (platform-owner only) ----------

export type StackComponent = {
  name: string;
  category: string;
  status: "up" | "degraded" | "down";
  latency_ms: number;
  detail?: string;
};
export type StackHealth = {
  overall: "healthy" | "degraded" | "down";
  up: number;
  degraded: number;
  down: number;
  components: StackComponent[];
  subsystems: Record<string, unknown>;
  encryption?: EncryptionHealth;
};

/** One certificate the server checks, as served on the wire. */
export type CertificateState =
  | "valid" | "expiring" | "expired" | "no_certificate" | "unreachable" | "not_checked";
export type CertificateStatus = {
  name: string;
  label: string;
  dashboard?: boolean;
  state: CertificateState;
  not_after?: string;
  checked_at?: string;
};
export type SecurityCheck = { rule: string; control: string; severity: string };
export type EncryptionHealth = {
  enabled: boolean;
  endpoints: CertificateStatus[];
  /** Absent when the checks could not be read: never an empty, passing list. */
  findings?: SecurityCheck[];
};

// ---------- SNMP profiles (vendor OID/metric library) ----------

// ---------- Notification channels ----------

export type SmtpConfig = {
  enabled: boolean;
  host: string;
  port: number;
  from: string;
  user: string;
  pass?: string; // write-only on PUT
  pass_set?: boolean; // read-only on GET
  to: string;
  security: string; // starttls | tls | none
  min_severity: string;
};
export type TwilioConfig = {
  enabled: boolean;
  account_sid: string;
  auth_token?: string;
  token_set?: boolean;
  from: string;
  to: string;
  min_severity: string;
};
export type NtfyConfig = {
  enabled: boolean;
  server: string;
  topic: string;
  token?: string;
  token_set?: boolean;
  min_severity: string;
};

export type SlackConfig = {
  enabled: boolean;
  webhook_url?: string; // write-only on PUT
  webhook_set?: boolean; // read-only on GET
  min_severity: string;
};

export type PagerDutyConfig = {
  enabled: boolean;
  routing_key?: string; // write-only on PUT
  routing_set?: boolean; // read-only on GET
  min_severity: string;
};

// Microsoft Teams — an Incoming Webhook URL embeds a bearer token, so the WHOLE
// URL is the secret and is redacted exactly the way Slack's is: GET returns
// `webhook_set`, PUT accepts `webhook_url`, and a PUT that omits it preserves
// the stored value.
export type TeamsConfig = {
  enabled: boolean;
  webhook_url?: string; // write-only on PUT
  webhook_set?: boolean; // read-only on GET
  min_severity: string;
};

// Amazon SNS — SMS to E.164 numbers and/or publish to a topic ARN. The AWS keys
// are entered here (owner rule 2026-12-07: never in .env): write-only on PUT,
// sealed at rest, and read back only as the *_set booleans. A PUT that omits
// all three keeps the stored keys; clear_credentials removes them.
export type SNSConfig = {
  enabled: boolean;
  topic_arn: string;
  region: string;
  phone_numbers: string; // comma-separated E.164 list
  min_severity: string;
  scope: string; // "all" | "platform"
  access_key_id?: string; // write-only on PUT
  secret_access_key?: string; // write-only on PUT
  session_token?: string; // write-only on PUT (temporary keys only)
  clear_credentials?: boolean; // PUT action: remove the saved keys
  access_key_set?: boolean; // read-only on GET
  secret_key_set?: boolean; // read-only on GET
  session_token_set?: boolean; // read-only on GET
  credentials_set?: boolean; // read-only on GET — a usable key pair exists
  credentials_source?: "saved" | "fallback" | "none"; // read-only on GET
  sealing_available?: boolean; // read-only on GET — false = keys cannot be saved
};

// ---------- Audit trail (tenant-scoped) ----------

export type AuditKind = "change" | "signin" | "access" | "read" | "system";

/** What the Audit Log page asks for. Every field narrows on the server. */
export type AuditQuery = {
  kind?: string; // comma-separated AuditKind
  account?: string;
  result?: "" | "accepted" | "refused";
  since?: string; // RFC 3339
  before?: string;
  routine?: "show" | "hide";
};

export type AuditPage = { audit: AuditEvent[]; total: number; returned: number; complete: boolean };

export type AuditEvent = {
  id: string;
  time: string;
  actor: string;
  tenant?: string;
  cross?: boolean;
  method: string;
  path: string;
  status: number;
  decision: "allow" | "deny" | "error";
  remote?: string;
  // The actor's name, when the API may show it. `actor` is the account's
  // permanent id, which for newer and SSO accounts is not readable.
  actor_name?: string;
  // The person the record is about when that is not the actor: the account a
  // refused sign-in was for, or who asked for a background capture.
  account?: string;
  account_name?: string;
  // What the person types to sign in (an email address for an SSO account).
  actor_username?: string;
  account_username?: string;
  // The role and the way of signing in, as they were when the action ran.
  // role_is_current: an older record did not store them, so these are today's.
  role?: string;
  sign_in?: "password" | "sso" | "ldap" | "tacacs" | "api_key";
  role_is_current?: boolean;
  tenant_name?: string;
  kind?: AuditKind;
  resource?: string;
  client?: string;
  session_id?: string;
  binding_id?: string;
  // Action-specific context for sensitive operations (an unseal's outcome,
  // stated reason, data type and ciphertext fingerprint). Never the value.
  detail?: Record<string, unknown>;
};

// ---------- OpenSearch ------------

export type OSHit = {
  _index: string;
  _id: string;
  _source: Record<string, any>;
  // Names the API resolved beside a flow document (tracker 387 PR 13b):
  // in_if_name/_basis, out_if_name/_basis, proto_name, service_name. Not stored.
  _resolved?: Record<string, any> | null;
  // Named query clauses this record matched. The routine-management-session
  // rules (routine_mgmt.*) say why a shown record is classed routine.
  matched_queries?: string[];
};
// Sampling disclosure the backend injects on sampled stores (today: the flows
// signal, whose OpenSearch index holds the router's 1:50 sample — ClickHouse
// keeps the canonical flow store). Present ⇒ counts/totals are estimates.
export type LogSampling = { rate: number; note?: string };

export type OSResponse = {
  took?: number;
  hits: {
    total?: { value: number };
    hits: OSHit[];
  };
  sampling?: LogSampling;
  // Routine management sessions (owner 2026-11-11): whether the answer shows
  // them and how many match the query. Absent on stores that hold none (flows).
  // Tracker 410: `summarised` counts sessions older than a day that only their
  // per-minute roll-ups still hold; `summarised_note` says why that part was
  // not counted ("text_query" | "unavailable").
  routine_mgmt?: { included: boolean; count: number; summarised?: number; summarised_note?: string };
};

export type LogSearchOpts = {
  query: string;
  from?: string;
  to?: string;
  size?: number;
  signal?: "applogs" | "syslog" | "snmptrap" | "flows" | "cloud" | "";
  // Paging offset ("Load more"); server-clamped to the engine's result window.
  offset?: number;
  // Show routine management sessions (monitoring polls and SD-WAN controller
  // sessions). The server leaves them out unless this is true.
  include_routine_mgmt?: boolean;
};

// Severity counts for a log search (tracker 387): how many records of each STORED
// severity word match the query in the window, counted by the store over the same
// tenant-scoped surface the search reads. The UI maps words to tiles itself.
export type LogSeverityCounts = {
  signal: string;
  total: number;
  counts: { field: "severity" | "level"; value: string; count: number }[];
  unrated: number;
  other: number;
  sampling?: LogSampling;
  routine_mgmt_included?: boolean;
};

// Retention floor for the caller's visible log store: exact doc count + oldest
// timestamp ("logs go back to <date>, N days"). Tenant-scoped server-side.
// `sampling` present (flows) ⇒ `total` counts a 1:N sample, not the stream.
export type LogRetention = { signal: string; total: number; oldest: string | null; days: number; sampling?: LogSampling };

export type ExportFmt = "csv" | "json" | "ndjson" | "xlsx";

export type LogExportOpts = {
  format: ExportFmt;
  query?: string;
  from?: string;
  to?: string;
  signal?: "applogs" | "syslog" | "snmptrap" | "flows" | "cloud" | "";
  mode?: "sync" | "async" | "auto";
  include_routine_mgmt?: boolean;
};

export type ExportStatus = {
  id: string;
  status: string;
  format?: string;
  size_bytes?: number;
  download_url?: string;
  error?: string;
};

export type Incident = {
  id: string;
  tenant_id: string;
  title: string;
  description?: string;
  severity: string;
  status: string;
  source_type: string;
  source_id?: string;
  owner?: string;
  /** The team queue that looks after it while nobody is assigned; absent afterwards. */
  queue?: string;
  /** WHERE (tracker 438): the device the firing alert named, stamped by the
   *  server; absent for stack, Digital Experience and manual incidents. */
  device_id?: string;
  occurrences: number;
  created_at: string;
  updated_at: string;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at?: string;
  external_ticket_id?: string;
  external_url?: string;
  external_system?: string;
  sync_status: string;
  last_synced_at?: string;
  notified_via?: string[]; // recorded notification deliveries (#103 UX-1)
};

export type IncidentEvent = {
  id: string;
  incident_id: string;
  event_type: string;
  payload?: Record<string, unknown>;
  actor: string;
  created_at: string;
};

// TimelineEntry — one item in the merged incident timeline: a lifecycle event
// (kind="lifecycle") or an ITSM sync event (kind="sync"). The discriminator says
// which fields are populated; `at` is the unified sort key.
export type TimelineEntry = {
  kind: "lifecycle" | "sync";
  at: string;
  id: string;
  // lifecycle
  event_type?: string;
  actor?: string;
  payload?: Record<string, unknown>;
  // sync
  provider?: string;
  direction?: string;
  type?: string;
  external_id?: string;
  status?: string;
  reason?: string;
  correlation_id?: string;
};

export type ExportPolicy = {
  rate_per_min: number;
  max_rows: number;
  max_bytes: number;
  max_runtime_seconds: number;
  max_range_hours: number;
  link_ttl_seconds: number;
  sync_max_rows: number;
};

// ---------- ClickHouse rows (passthrough) ----------

export type ClickHouseResponse<T = Record<string, any>> = {
  meta?: { name: string; type: string }[];
  data: T[];
  rows?: number;
  // /api/flows/geo only: false when the GeoIP dictionary has no data yet
  // (operator hasn't run scripts/geoip-prepare.py). Absent = enabled.
  geo_enabled?: boolean;
};

// NetFlow dashboard filter-bar selection. All optional; only set keys are sent.
export type FlowFilters = {
  src?: string; // initiator (source) IP or network (CIDR)
  dst?: string; // responder (destination) IP or network (CIDR)
  addr?: string; // either end: one IP or a network (CIDR)
  device?: string; // exporter / sampler IP
  in_if?: string; // ingress interface (SNMP ifIndex)
  out_if?: string; // egress interface
  if?: string; // either direction on one interface (ifIndex)
  port?: string; // transport port on either end
  proto?: string; // IP protocol number
  // "all" includes the flows Correlix's own pollers caused (tracker 387 PR 13);
  // unset, the API leaves them out and the coverage says how many.
  traffic?: string;
};

// flowQS serializes flow filters (and optional direction) into a query-string
// suffix (leading "&"), skipping empty values. Returns "" when nothing is set.
/**
 * The older flow routes (/api/flows/top, topn, timeseries, by-proto, by-type,
 * flags, geo, coverage, fanout) answer 400 for a window outside 5 min – 30 days
 * (tracker 405) instead of silently reading one hour. A section range can be a
 * custom preset of any length, so the window is clamped to the Flows page's own
 * bounds (flowsModel.ts MIN_WINDOW_S / MAX_WINDOW_S) before it is sent.
 */
export function legacyFlowSince(sinceSeconds: number): number {
  const s = Number.isFinite(sinceSeconds) ? Math.round(sinceSeconds) : 3600;
  return Math.min(30 * 86_400, Math.max(300, s));
}

function flowQS(filters?: FlowFilters, direction = ""): string {
  const p: string[] = [];
  if (filters) {
    for (const [k, v] of Object.entries(filters)) {
      if (v) p.push(`${k}=${encodeURIComponent(v)}`);
    }
  }
  if (direction) p.push(`direction=${encodeURIComponent(direction)}`);
  return p.length ? `&${p.join("&")}` : "";
}

// ---------- link-level flow APIs (tracker 400, Flows page P2) ----------

/** A flow window: seconds back from now, or an exact range in epoch ms. */
export type FlowWindowQ = { since?: number; from?: number; to?: number };

/** The window query string (no leading "&"): from/to as unix seconds, else since. */
export function flowWindowQS(win: number | FlowWindowQ): string {
  const w = typeof win === "number" ? { since: win } : win;
  if (w.from !== undefined && w.to !== undefined) {
    return `from=${Math.floor(w.from / 1000)}&to=${Math.floor(w.to / 1000)}`;
  }
  return `since=${Math.max(1, Math.round(w.since ?? 3600))}s`;
}

/** One link: the exporter's address and the ifIndex; tenant only for an operator. */
export type FlowLinkRef = { exporter: string; ifIndex: string | number; tenant?: string };

function flowLinkQS(l: FlowLinkRef): string {
  const t = l.tenant ? `&tenant=${encodeURIComponent(l.tenant)}` : "";
  return `device=${encodeURIComponent(l.exporter)}&if=${encodeURIComponent(String(l.ifIndex))}${t}`;
}

/** What every link-level answer says about the window it covers. */
export type FlowWindowEcho = {
  from: string;
  to: string;
  seconds: number;
  explicit: boolean;
  prev_from: string;
  retention_days: number;
  /** Part of the window is older than the oldest kept record. */
  starts_before_retention: boolean;
  /** The previous window is partly older than retention: no "change" is given. */
  prev_before_retention: boolean;
};

/** measured · partly_exported (reads low by the share given) · not_exported (null). */
export type FlowExportBasis = "measured" | "partly_exported" | "not_exported";
/** declared: no rate reported; a rate your team declared is applied (tracker 401). */
export type FlowSampling = "reported" | "declared" | "not_reported" | "mixed" | "no_flows";
export type FlowResponseBasis = { flows: number; flows_rate_reported: number; flows_rate_declared?: number; sampling: FlowSampling; bucket_time: string };

/** Declared sampling (GET /api/flows/sampling, tracker 401). */
export type FlowSamplingDeclaration = { tenant_id?: string; exporter: string; rate: number; note: string; updated_by: string; updated_at: string };
export type FlowSamplingExporter = { tenant_id?: string; exporter: string; device_name?: string; flows: number; flows_rate_reported: number; declared_rate?: number; can_declare: boolean };
export type FlowSamplingResp = { declarations: FlowSamplingDeclaration[]; exporters: FlowSamplingExporter[] };

export type FlowLinkRow = {
  tenant_id?: string;
  exporter: string;
  ifindex: number;
  if_name: string;
  if_name_basis: string;
  device_id?: string;
  device_name?: string;
  site?: string;
  /** null = this router does not export the interface for that direction. */
  in_bytes: number | null;
  out_bytes: number | null;
  /** null = the previous window is not known (retention, or no records then). */
  prev_in_bytes: number | null;
  prev_out_bytes: number | null;
  in_packets: number;
  out_packets: number;
  flows: number;
  in_basis: FlowExportBasis;
  out_basis: FlowExportBasis;
  in_unnamed_pct?: number;
  out_unnamed_pct?: number;
  sampling: FlowSampling;
  /** Observation domains (line cards, monitors) the router reported this link from. */
  domains?: number;
};
export type FlowLinksResp = { window: FlowWindowEcho; links: FlowLinkRow[]; count: number; basis: FlowResponseBasis };

export type FlowLinkSeriesResp = {
  window: FlowWindowEcho;
  served: { from: string; to: string };
  step_seconds: number;
  exporter: string;
  ifindex: number;
  t: number[];
  in_bytes: number[] | null;
  out_bytes: number[] | null;
  in_packets: number[] | null;
  out_packets: number[] | null;
  last_bucket_complete: boolean;
  in_basis: FlowExportBasis;
  out_basis: FlowExportBasis;
  in_unnamed_pct?: number;
  out_unnamed_pct?: number;
  basis: FlowResponseBasis;
};

export type FlowMoversBy = "talker" | "app" | "port";
export type FlowMoverStatus = "new" | "gone" | "up" | "down" | "same" | "no_previous";
export type FlowMover = {
  key: string;
  label?: string;
  label_basis?: string;
  bytes: number;
  prev_bytes: number | null;
  delta: number | null;
  change: number | null;
  status: FlowMoverStatus;
};
export type FlowMoversResp = {
  window: FlowWindowEcho;
  exporter: string;
  ifindex: number;
  by: FlowMoversBy;
  dir: "both" | "in" | "out";
  totals: { bytes: number; prev_bytes: number | null };
  movers: FlowMover[];
  coverage?: { top_pairs?: number };
  basis: FlowResponseBasis;
};

export type FlowForecastStatus = "speed_unknown" | "not_enough_history" | "at_or_over_90" | "flat_or_falling" | "unsteady" | "rising";
export type FlowCapacityRow = {
  device_id: string;
  device_name: string;
  site?: string;
  ifindex: string;
  if_name: string;
  exporter?: string;
  speed_bps: number | null;
  speed_basis: "reported" | "unknown" | "implausible";
  p95_in_bps: number | null;
  p95_out_bps: number | null;
  p95_bps: number | null;
  peak_bps: number | null;
  p95_in_pct: number | null;
  p95_out_pct: number | null;
  p95_pct: number | null;
  peak_pct: number | null;
  headroom_bps: number | null;
  headroom_pct: number | null;
  forecast: {
    status: FlowForecastStatus;
    days_to_90: number | null;
    slope_pct_per_day: number | null;
    fitted_pct: number | null;
    r2: number | null;
    history_days: number;
    min_days: number;
  };
};
export type FlowCapacityResp = {
  window: FlowWindowEcho;
  interfaces: FlowCapacityRow[];
  count: number;
  total: number;
  /** unavailable: the daily history could not be read, so no row carries a forecast. */
  forecast: { days: number; min_days: number; min_r2: number; threshold_pct: number; unavailable?: boolean };
};

export type CorrObject = {
  correlation_id: string;
  version: number;
  state: string;
  window_start: string;
  window_end: string;
  trigger_signal?: string;
  top_hypothesis: string;
  top_confidence: number;
  verdict_tier: string;
  // RCA claims C4-3: the Fault claim this case may STATE (fail-closed, from the
  // engine's recorded claim and the tier). Word a list row from this, never
  // from verdict_tier: a confirmed tier is not always a confirmed fault.
  fault?: FaultClaim;
  hypotheses?: string;        // ranking + embedded grounding context (JSON)
  evidence_missing: string;   // JSON array of named shortfalls
  affected: string;           // JSON {devices, paths, interfaces, ...}
  app_impact?: string;        // #81 P5: JSON {apps:[{app,band,state,sources,evidence_score,...}], evidence_missing?}
  signal_count: number;
  node_count: number;
  engine_version: string;
  topology_version?: string;
  catalog_version: string;
  created_at: string;
  // Triage enrichment (list endpoint) — for left-table badges.
  edge_count?: number | string;
  grounding?: string;          // "seam" | "topo" | "seam+topo" | "none"
  plane_count?: number | string;
  owner?: string;              // verdict owner (netops/isp/…)
  debug_excluded?: number;     // 0/1
  low_authority?: number;      // 0/1
  chaos_fixture?: string;      // non-empty = named intentional storm source (#101)
  ticket_status?: TicketStatus; // #78: external ticket state for this RCA object
};

// External ticket state for one RCA correlation object (#78). state is
// not_created | pending | open | updated | resolved | failed; url is a ready
// deep-link into the external system when a ticket exists.
export type TicketStatus = {
  state: string;
  system?: string;
  ticket_number?: string;
  sys_id?: string;
  instance_url?: string;
  last_verdict?: string;
  last_synced_at?: string | null;
  url?: string;
};
export type TicketAuditEntry = {
  action: string;
  actor: string;
  old_status?: string;
  new_status?: string;
  result: string;
  error?: string;
  basis?: string;  // recovery_validated | operator (a resolve only)
  reason?: string; // the operator's own reason (operator resolve only)
  at: string;
};
// What the operator checked before resolving (governance policy 1, P1-3).
export type TicketResolveVerification = "service_restored" | "component_recovered" | "not_verified";
export type CorrelationTickets = {
  status: TicketStatus;
  pagerduty?: TicketStatus | null;   // legacy key (older backends)
  destinations?: TicketStatus[];     // #103 UX: every destination this RCA was filed to
  audit: TicketAuditEntry[];
};
// One tenant ticket link for the "Notified via" join (#103 UX-1): a TicketStatus
// plus the correlation it belongs to.
export type TicketLinkRow = TicketStatus & { corr_object_id: string };

// ── ITSM delivery observability (#78 P3) ────────────────────────────────────
// Mirrors internal/ticketing model.go. An outbox row is one reliable, retryable
// external action; `status` is pending | sent | failed | retrying | dead_letter
// and `last_error` is the provider's own refusal, kept verbatim so an operator
// can act on it.
export type TicketOutboxItem = {
  tenant_id: string;
  id: string;
  corr_object_id: string;
  external_system: string;
  action: string; // create | update | add_work_note | resolve | reopen
  idempotency_key: string;
  payload?: Record<string, unknown>;
  status: string;
  retry_count: number;
  max_retries: number;
  next_retry_at: string;
  last_error: string;
  created_at: string;
  updated_at: string;
};
export type TicketOutboxPage = {
  outbox: TicketOutboxItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
};
export type TicketAuditRow = {
  tenant_id: string;
  id: string;
  corr_object_id: string;
  external_system: string;
  action: string;
  actor: string; // system | user:<id>
  old_status: string;
  new_status: string;
  payload_hash: string;
  result: string;
  error: string;
  at: string;
};
export type TicketAuditPage = {
  audit: TicketAuditRow[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
};

// ── sealed quarantine (F-11 D5) ─────────────────────────────────────────────
// Metadata only. `cx_restored_at` without `cx_restored_produced` is a STRANDED
// claim: an earlier restore took the envelope and may or may not have produced
// it, which is a different state from "waiting" and is rendered as itself.
export type QuarantineDoc = {
  _index: string;
  cx_event_id: string;
  received_at: string;
  lane: string;
  identity_sha: string;
  source_ip?: string;
  reason: string;
  cx_restored_at?: string;
  cx_restored_produced?: string;
};
export type QuarantineListing = {
  quarantine: QuarantineDoc[];
  summary: { total: number; oldest_received_at: string | null };
};

// ---- RCA operator verdict feedback (Project 2 P7) --------------------------
// The record an operator writes after reading a correlation case: "the engine
// got this right / wrong / partly right", and when it was wrong, WHICH claim
// was wrong. Append-only — a revision adds a row, it never edits one. Mirrors
// src/backend/rcafeedback/feedback.go; write = alerts:write, read =
// infrastructure:read.
export type RcaVerdict = "correct" | "wrong" | "partial";
export type RcaWrongPart = "cause" | "owner" | "affected" | "evidence" | "recovery";
export type RcaFeedback = {
  id: string;
  tenant_id: string;
  correlation_id: string;
  verdict: RcaVerdict;
  wrong_part?: RcaWrongPart;
  reason?: string;
  /** The object version the operator actually judged; absent = not stated. */
  correlation_version?: number;
  top_hypothesis?: string;
  verdict_tier?: string;
  created_by: string;
  created_at: string;
};
export type RcaFeedbackList = { correlation_id: string; feedback: RcaFeedback[]; count: number };
/** The write body. No tenant field: the owner is stamped from the resolved object. */
export type RcaFeedbackCreate = {
  verdict: RcaVerdict;
  wrong_part?: RcaWrongPart;
  reason?: string;
  correlation_version?: number;
};
/** One engine template's tally. false_positive_rate is NULL for an empty sample —
 *  "nobody has judged this yet" is never rendered as a 0% false-positive rate. */
export type RcaFeedbackTemplateCounts = {
  template: string;
  correct: number; wrong: number; partial: number; n: number;
  false_positive_rate: number | null;
};
export type RcaFeedbackSummary = {
  days: number;
  since: string;
  n: number;
  counts: { correct: number; wrong: number; partial: number };
  false_positive_rate: number | null;
  by_template: RcaFeedbackTemplateCounts[];
};

// Active Verification (RCA spec item 8): one normalized read-only check result
// and the latest run per case. Statuses: pass | fail | unreachable | skipped.
export type VerificationCheckResult = {
  check: string;
  device_id: string;
  device_name?: string;
  target: string;
  method: string; // tcp | snmp | ssh
  status: "pass" | "fail" | "unreachable" | "skipped";
  observed?: string;
  command?: string; // the exact allowlisted read-only command executed
  ts: string;
  duration_ms: number;
  corroborates_kinds?: string[];
  refutes_kinds?: string[];
};
export type VerificationRun = {
  run_id: string;
  correlation_id: string;
  trigger: "manual" | "auto";
  actor: string;
  started_at: string;
  finished_at?: string;
  status: "running" | "completed";
  devices: string[];
  results?: VerificationCheckResult[];
};
export type VerificationStatus = {
  enabled: boolean; // global feature AND this tenant's opt-in
  run: VerificationRun | null;
};

// Incident policy (#78) — decides when an RCA object opens an external ticket.
export type IncidentPolicy = {
  id: string;
  tenant_id?: string;
  name: string;
  external_system: string; // "servicenow"
  enabled: boolean;
  min_verdict: string;     // "suspected" | "confirmed"
  require_customer_facing: boolean;
  allow_probe_only: boolean;
  allow_internal_monitoring: boolean;
  suspected_requires_critical: boolean;
  require_persistence_seconds: number;
  suppress_flapping_seconds: number;
  assignment_group?: string;
  default_impact: number;  // 1..4
  default_urgency: number; // 1..4
  // Per-verdict priority mapping — 0 = automatic (confirmed+critical → 1/1,
  // confirmed → urgency 1, suspected uses the defaults above).
  impact_confirmed_critical?: number;
  urgency_confirmed_critical?: number;
  impact_confirmed?: number;
  urgency_confirmed?: number;
};
export type IncidentPolicyTestFacts = {
  verdict: string;
  peak_severity?: string;
  internal?: boolean;
  probe_only?: boolean;
  low_authority_probe?: boolean;
  has_affected_entity?: boolean;
  persistence_seconds?: number;
};
export type TicketPolicyDecision = {
  create: boolean;
  reason: string;
  // Which exact saved policy produced this dry-run verdict…
  policy_id?: string;
  policy_name?: string;
  policy_enabled?: boolean;
  policy_updated_at?: string;
  // …and whether that policy is what the runtime would ACTUALLY apply.
  runtime_state?: "active" | "shadowed" | "held" | "opted_out";
  runtime_policy_id?: string;
  runtime_policy_name?: string;
};

// RCA path overlay (#77) — UI-ready path + annotations for a correlation object
// (GET /api/correlations/{id}/rca-path-view; backend rca_path_view.go).
export type RcaPathNode = { id: string; type: string; kind: string; label: string; role?: string; status?: string };
export type RcaPathEdge = { id: string; source: string; target: string; type: string; state: string; label?: string };
export type RcaAnnotation = {
  target_type: string; target_id: string; status: string; verdict: string; confidence: number;
  owner: string; visibility: string; reason: string; evidence_refs: string[]; missing_evidence: string[];
};
// C4 causal-layer stack — the RCA Layer-Stack panel's data (engine-owned taxonomy,
// passed through verbatim; backend rca_path_view.go parseLayerCoverage).
export type RcaLayer = {
  layer: string;          // device | physical | link | network | transport | service | application
  osi: string;            // "L1".."L7" | "device" | ""
  observed: boolean;
  kinds: string[];
  entities: string[];
  peak_severity: string;  // crit | high | warn | info | ""
};
export type RcaLayerCoverage = {
  layers: RcaLayer[];     // full bottom-up ladder, always seven, device→application
  root_layer: string;     // lowest observed = most root-ward cause ("" if none mapped)
  impact_layer: string;   // highest observed = the impact
  unmapped_kinds: string[];
};
export type RcaPathView = {
  // verdict = the engine tier (record); fault = the Fault claim the view words (C4-5).
  corr_object_id: string; verdict: string; fault?: FaultClaim; confidence: number; internal: boolean;
  title: string; summary: string; recommended_action: string;
  path: { source: string; destination: string; nodes: RcaPathNode[]; edges: RcaPathEdge[] };
  annotations: RcaAnnotation[];
  evidence_summary: Record<string, unknown>; missing_evidence_summary: string[];
  layer_coverage?: RcaLayerCoverage;
};

// ── Path-causality RCA P3 (design §5) — the discovered typed SRC→DST path + the
// named on-path cause, as decoded server-side (rca_path_attribution.go). This is a
// PURE render contract: the engine already made the causal decision + applied the
// honesty caps; the UI only draws it. Absent when no on-path cause was attributed.
export type RcaOnPathDevice = {
  address?: string; role: string; label?: string;
  segment_index: number; segment_type?: string; upstream_rank: number; ambiguous: boolean;
};
export type RcaAttributedFault = {
  device: RcaOnPathDevice; kind: string; modality?: string; headline?: string;
};
export type RcaDiscountedFault = { identity: string; kind: string; reason: string };
export type RcaPathKeyDevice = {
  address?: string; role: string; label?: string; confidence?: string;
  // Discovery-driven device role (backend classifier, roles.go): access_switch |
  // distribution_switch | core_router | firewall | load_balancer | wan_edge |
  // carrier_hop | dc_wan_edge | dc_leaf | dc_spine | cloud_edge | unknown.
  // Absent when discovery couldn't classify — never guessed.
  device_role?: string;
  role_confidence?: string; // strong | medium | weak (words, never percentages)
};
export type RcaTypedSegment = {
  index: number; segment_type: string; boundary?: string; provider?: string; confidence?: string;
  key_devices?: RcaPathKeyDevice[]; unknown_hops?: number[]; ambiguous: boolean; reason?: string;
  // Cloud attachment flavor when the backend derived one (dia | direct_connect |
  // expressroute | ipsec_vpn). Absent = not derivable; the UI must not guess.
  attachment?: string;
};
export type RcaPathHead = { query_name?: string; resolved_address?: string };
export type RcaTypedPath = {
  src?: string; dst?: string; ambiguous: boolean;
  head?: RcaPathHead | null; segments?: RcaTypedSegment[]; notes?: string[];
};
export type RcaPathAttribution = {
  src?: string; dst?: string; headline?: string;
  attributed?: RcaAttributedFault | null;
  explained_away?: RcaAttributedFault[];
  discounted?: RcaDiscountedFault[];
  verdict_tier: string; baseline_verdict_tier: string;
  confidence_lifted: boolean; capped: boolean; cap_reason?: string;
  on_path_device_count: number; path?: RcaTypedPath | null;
};
// The RCA report JSON — we type the path-causality slice the P3 render reads and
// the recovery/lifecycle slice the embedded-investigation verification loop reads;
// the report carries much more (rca_report.go), left loose for other consumers.
export type RcaRecoveryScope = { state: string; at?: string; basis: string };
export type RcaReportStatesLite = {
  incident?: string;   // active | recovering | recovered | no_longer_observed | closed | merged | superseded
  lifecycle?: string;
  recovery?: string;   // explicitly_confirmed | component_only | partial | failed_validation | inferred | not_observed
  recovery_basis?: string;
  recovery_component?: RcaRecoveryScope;
  recovery_service?: RcaRecoveryScope;
  recovery_traffic?: RcaRecoveryScope; // real-traffic volume: an indicator, never service verification (RCA v3 R2d)
  monitoring?: string; // not_started | active | completed_no_recurrence | recurred | not_verified
  monitoring_basis?: string; // what the monitoring state rests on (RCA v3 R2b)
  [k: string]: unknown;
};
export type RcaReportTimesLite = {
  first_observed?: string; last_anomalous?: string;
  recovered_at?: string; recovered_captured?: boolean;
  service_verified?: boolean;
  component_recovered_at?: string; monitoring_until?: string;
  [k: string]: unknown;
};
// The canonical claim model (rca_claims.go, governance policies 2 and 4). C1
// carries it; the page reads it from C3. Each claim has its own vocabulary —
// see docs/design/rca-claim-states.md.
export type RcaClaim = { state: string; basis: string; subject?: string; evidence?: string[] };
export type RcaClaims = {
  version: string; // "claims/1"
  fault: RcaClaim;        // observed | suspected | confirmed
  localization: RcaClaim; // not_localized | suspected | localized
  mechanism: RcaClaim;    // not_determined | possible | likely | confirmed
  root_cause: RcaClaim;   // not_determined | possible | likely | confirmed
  observation: RcaClaim;  // still_observed | no_longer_observed
  recovery: RcaClaim;     // not_observed | partial | recovered
  service: RcaClaim;      // not_applicable | not_verified | restored | failed_validation
  case: RcaClaim;         // open | closed | merged
  headline: { key: string; phrase: string; cause?: string; secondary?: string };
};
export type RcaPromotionStatus = {
  promoted: boolean;
  basis: "auto" | "manual" | "not_promoted";
  reason: string;
  criteria?: Array<{ name: string; met: boolean; detail: string }>;
  manual?: { promoted_by: string; promoted_at: string; note?: string };
};

// #113 point 3 — thrown when the server refuses the RCA DOCUMENT because the
// candidate is not a promoted real outage (the JSON/workspace tier stays open).
export class RcaNotPromotedError extends Error {
  constructor(public reason: string) {
    super(reason);
    this.name = "RcaNotPromotedError";
  }
}

export type RcaReportJson = {
  evidence_summary?: { independent_sources?: number };
  path_attribution?: RcaPathAttribution | null;
  states?: RcaReportStatesLite;
  claims?: RcaClaims;
  times?: RcaReportTimesLite;
  promotion?: RcaPromotionStatus;
  // The report's title (RCA v2 §3.1 title rule) and its evidence-gated action
  // plan (rca_actions.go planActions) — both read by the case page through
  // caseExtrasFromReport, which validates them.
  title?: unknown;
  next_actions?: unknown;
  // The ticket policy's own recommendation (the sweeper's facts and rule);
  // read through caseExtrasFromReport.
  decision?: { ticket_recommended?: unknown; ticket_recommend_reason?: unknown } | null;
  document?: { owner?: { owner?: unknown } | null } | null;
  [k: string]: unknown;
};

// #113 — the management RCA library: promoted real outages only. Rows are
// projections of the BUILT server report (never re-derived client-side).
export type RcaLibraryReport = {
  correlation_id: string;
  display_id: string;
  report_type: string;
  title: string;
  at_a_glance: {
    where: string; where_basis?: string; what: string;
    owners_label: string; owners: string[]; owners_reason?: string;
  };
  states: { incident: string; analysis: string; impact: string };
  times: { start: string; end: string; duration_ms: number };
  promotion: RcaPromotionStatus;
  validation: boolean;
};
export type RcaLibraryResponse = {
  reports: RcaLibraryReport[];
  // no silent caps: how many candidates were evaluated, whether the prefilter
  // page was full (older promoted outages may exist beyond it), and the window.
  evaluated: number;
  truncated: boolean;
  window_days: number;
};

// Manual incident lifecycle events (#84 P1d / #7 investigation close): the
// caller-tenant's operator-entered timestamps for one correlation object.
export type TimeEventRow = {
  id: string; correlation_id: string; event_type: string; event_time: string;
  timestamp_source: string; confidence: number; source_system: string;
  note?: string; created_at: string; created_by: string;
};

// Front page (#69) — scope health score, unified event feed, RCA coverage stats.
export type HealthContribution = {
  signal_class: string; entity: string; badness: number; points: number; reason: string; timestamp?: string;
};
export type HealthScoreResp = {
  scope: string; id?: string; score: number | null; band: string; confidence: string;
  coverage_status: string; signal_classes_live: string[]; contributions: HealthContribution[];
  stale_inputs: string[]; updated_at: string;
};
export type FeedItem = {
  signal_id: string; ts: string; source: string; kind: string; severity: string;
  entity_type: string; entity_id: string; site: string; title: string; correlation_id: string | null;
  // attrs is decoded server-side when it is valid JSON (actor/provider/region
  // for change events); a malformed blob passes through as its raw string.
  attrs?: Record<string, unknown> | string;
};
// `total` is the TRUE window count (real COUNT over the same filters; -1 =
// unknown); next_cursor is set only when a full page was returned.
export type EventsFeedResp = { items: FeedItem[]; next_cursor: string; total?: number; facets: Record<string, Record<string, number>> };
export type FaultClaim = 'observed' | 'suspected' | 'confirmed';
// open_confirmed / confirmed_7d_pct count confirmed TIERS (the engine's record);
// open_confirmed_fault / confirmed_fault_7d_pct count confirmed FAULTS, which is
// what a "Confirmed faults" label may show (RCA claims C4-3).
export type CorrStats = {
  open: number; open_confirmed: number; open_suspected: number; open_undetermined: number;
  open_confirmed_fault?: number; open_suspected_fault?: number; confirmed_fault_7d_pct?: number;
  actionable_pct: number; confirmed_7d_pct: number; total_window: number; signatures_matched: number; window_days: number;
};
// True tenant-scoped window counts for the Correlations page (never the capped
// list length): total objects, split by verdict tier and by state.
export type CorrSummary = {
  // total/tier/closed EXCLUDE state='merged' engine tombstones (#111); merged
  // is the separately disclosed duplicate count (don't-hide).
  total: number; confirmed: number; suspected: number; undetermined: number;
  // Window counts by Fault claim (C4-3/C4-5) beside the tier counts above.
  confirmed_fault?: number; suspected_fault?: number; observed_fault?: number;
  open: number; closed: number; merged: number; window_seconds: number;
};
// #80 — recurring undetermined gap-shapes (which signature to write/strengthen next).
export type UndeterminedGap = { clause: string; count: number };
export type UndeterminedCluster = {
  fingerprint: string; label: string;
  nearest_signatures: string[]; top_gaps: UndeterminedGap[]; entity_types: string[];
  count: number; last_seen?: string; examples: string[]; avg_signals: number;
};
export type UndeterminedFeed = { window: string; total_undetermined: number; clusters: UndeterminedCluster[] };
export type ForecastRow = {
  device: string; interface: string; current_util_pct: number; slope_per_day_pct: number;
  days_to_90: number; status: "saturated" | "trending" | "unsteady" | "stable" | "building_baseline"; history_days: number;
};
export type ForecastResp = { class: string; interfaces: ForecastRow[]; count: number; min_days: number };

// Path Behavior Health (docs/design/path-behavior-health.md). Numbers AND
// explanation: the UI shows state/confidence/ranges/reason/owner/evidence/baseline.
export type PathHealthItem = {
  path_id: string;
  agent: string;
  dst: string;
  health_state: "healthy" | "watch" | "degraded" | "severe";
  score: number;
  confidence: "low" | "medium_low" | "medium" | "high";
  severities: Record<string, number | null>; // latency/jitter/loss/route; null = not measured
  baseline_source: string;
  reason: string;
  likely_fault_domain: string;
  evidence: string[];
  current: { latency_p95_5m: number; jitter_p95_5m: number; loss_pct_5m: number };
  baseline: {
    source: string; source_label: string; window: string; sample_count: number;
    latency_p50: number; latency_p99: number; jitter_p50: number; jitter_p99: number;
  };
};
export type PathHealthResponse = { paths: PathHealthItem[]; count: number };

export type CorrEdge = {
  from_node: string;
  to_node: string;
  grounding_kind: string;
  grounding_ref: string;
  weight: number;
  w_temporal: number;
  w_topo: number;
  w_reinforce: number;
  direction_conf: number;
  direction_basis: string;
};

export type CorrReplay = {
  correlation_id: string;
  stored_version: number;
  engine_pin_match: boolean;
  catalog_pin_match: boolean;
  clean: boolean;
  differences: string[];
};

// RCA Time Intelligence (Incident Time Decomposition). Mirrors timeintel_api.go.
export type TimeMetric = {
  metric_name: "ttd" | "ttc" | "tti" | "tte" | "tta" | "ttm" | "ttr_recovery" | "ttr_resolution" | "ttr_service" | "ttr_component";
  complete: boolean;
  started_at?: string;
  ended_at?: string;
  duration_ms: number;
  start_event_type: string;
  end_event_type: string;
  confidence: number;
  is_inferred: boolean;
  blocked_by?: string;
  missing_event?: string;
  /** Provenance classes of the two ends (governance policy 5; lib/provenance.ts). */
  start_class?: string;
  end_class?: string;
  calculation_version: string;
};
export type TimeIntelLifecycleRow = {
  event_type: string;
  at: string;
  timestamp_source: "observed" | "inferred" | "user_entered" | "itsm" | "synthetic" | "imported";
  confidence: number;
  provenance_class?: string;
};
/** The case's reconciled recovery, as the RCA report states it (timeintel_api.go). */
export type TimeIntelRecovery = {
  reconciled: boolean;
  unavailable?: string;
  later_recoveries_unread?: boolean;
  /** The evidence after the window is past its retention and was not read
   *  (TRACKER 555); with from_stored_reconcile the answer is the one
   *  reconciled while it was kept, on reconciled_at. */
  later_evidence_expired?: boolean;
  from_stored_reconcile?: boolean;
  reconciled_at?: string;
  incident?: string;
  state?: string;
  basis?: string;
  service_verified: boolean;
  first_observed?: string;
  recovered_at?: string;
  component_recovered_at?: string;
  component_state?: string;
  service_state?: string;
};
export type Bottleneck =
  | "resolved" | "detection" | "correlation" | "root_isolation" | "owner_assignment"
  | "evidence_bundle" | "ticket_creation" | "acknowledgement" | "provider_repair"
  | "mitigation" | "recovery" | "closure" | "workflow_not_connected" | "unknown";
export type TimeIntel = {
  correlation_id: string;
  verdict_tier: string;
  fault?: FaultClaim; // the Fault claim the view words (C4-5); verdict_tier = the engine record
  owner?: string;
  owner_domain: string;
  owner_label: string;
  seam_type?: string;
  root_domain?: string;
  confidence_label: string; // Evidence-backed | Candidate | Insufficient evidence
  evidence_missing: boolean;
  lifecycle: TimeIntelLifecycleRow[];
  metrics: TimeMetric[];
  current_bottleneck: Bottleneck;
  bottleneck_message: string;
  workflow_connected: boolean;
  calculation_version: string;
  /** Absent on servers older than ti-2. */
  recovery?: TimeIntelRecovery;
};

// Reliability rollups (Operational Recovery Scorecard).
export type MetricStat = { incident_count: number; p50_ms: number; p90_ms: number; p95_ms: number; mean_ms: number };
// Recovery coverage (governance policy 5): on how many incidents the service
// restoration time was measured, and why the rest were not.
export type RecoveryCoverage = { eligible: number; measured: number; component_measured: number; excluded: Record<string, number> };
export type ReliabilityRollup = {
  incident_count: number;
  metrics: Record<string, MetricStat>;
  top_time_loss_phase: string;
  repeat_incident_rate: number;
  mtbf_ms: number;
  // Closed cases whose recovery is not in the recovery stats: they only went
  // quiet (inferred end), so no recovery was measured (RCA v3 R2c).
  inferred_recovery_excluded?: number;
  recovery_coverage?: RecoveryCoverage;
  // The three MTTRs kept apart (governance policy 5): telemetry (service
  // restoration), operator, external. metrics.ttr_recovery is operator only.
  recovery_by_family?: Record<string, MetricStat>;
  recovery_unverified_excluded?: number;
};
export type OwnerDomainStat = {
  domain: string; incident_count: number; mtti_p90_ms: number;
  recovery_p90_ms: number; repeat_incident_rate: number; top_delay_driver: string;
  service_recovery_p90_ms?: number; recovery_coverage?: RecoveryCoverage;
};
export type ReliabilityRollupResp = {
  window_seconds: number; rollup: ReliabilityRollup; by_owner_domain: OwnerDomainStat[];
  mttf_ms: number; mttf_asset_count: number; capped: boolean; scan_cap: number; include_internal: boolean;
  // #84 tail: rollups read persisted phase-metric snapshots; "live_scan" only on
  // cold start before the first backfill pass.
  source?: "snapshots" | "live_scan";
};
export type ReliabilityTrendBucket = {
  bucket_start: string; incident_count: number;
  metrics: Record<string, MetricStat>; repeat_incident_rate: number; mtbf_ms: number;
  recovery_coverage?: RecoveryCoverage;
};
export type ReliabilityTrendsResp = { window_seconds: number; bucket_seconds: number; buckets: ReliabilityTrendBucket[] };
export type ChronicOffender = { group_key: string; incident_count: number; mtbf_ms: number; last_seen: string; owner_domain: string };
export type ReliabilityQuery = { owner?: string; provider?: string; device?: string; severity?: string; signature?: string; include_internal?: boolean };
function reliabilityQS(f: ReliabilityQuery): string {
  const parts = (["owner", "provider", "device", "severity", "signature"] as const)
    .filter((k) => f[k]).map((k) => `&${k}=${encodeURIComponent(String(f[k]))}`);
  if (f.include_internal) parts.push("&include_internal=true");
  return parts.join("");
}

// One evidence link: a signal's role w.r.t. an edge or hypothesis.
export type CorrEvidence = {
  signal_id: string;
  subject_kind: string;   // edge | hypothesis
  subject_id: string;
  role: string;           // supports | contradicts | discriminates
  note: string;
};

// One signal in an object's window slice (corr_signals_archive) enriched with
// its evidence role(s). The timing fields (ts = onset, onset_uncertainty_s,
// clock_quality) and attached flag drive the RCA timeline.
export type CorrSignal = {
  signal_id: string;
  ts: string;
  ingest_ts?: string;
  source: string;
  kind: string;
  observer_type: string;
  observer_id?: string;
  collection_path: string;
  modality_class: string;
  clock_quality: string;
  entity_type: string;
  entity_id: string;
  entity_tokens?: string[];
  severity: string;
  value: number;
  baseline?: number;
  deviation?: number;
  metric_name: string;
  attrs?: string;
  onset_uncertainty_s: number;
  phase: string;
  clear_ts: string;
  attached: boolean;
  is_trigger: boolean;
  evidence: CorrEvidence[] | null;
  // Linkage to the object's causal graph, DERIVED at read time from graph
  // membership (the engine records evidence only at edge level). Explains, per
  // signal, whether/why it was linked — the core of the honest RCA story.
  link_status: "attached" | "recovery" | "unlinked" | "malformed";
  link_role: string;   // supporting | contradicting | discriminating (attached only)
  link_reason: string;
  linked_edges: CorrLinkedEdge[] | null;
  // Probe authority model (Step 3) — set for active_probe signals.
  probe_scope?: string;        // customer_path | service_dependency | internal_self_probe | synthetic_lab_probe | unknown
  probe_authority?: string;    // high | medium | low | debug_only
  classification_source?: string; // registry | inferred | unknown
};

// One grounded edge a signal's episode sits on (peer node + how it's grounded).
export type CorrLinkedEdge = {
  peer: string;
  grounding_kind: string;   // seam | topo
  grounding_ref: string;
  weight: number;
  direction_basis: string;
};

export type CorrTimeline = {
  correlation_id: string;
  version: number;
  window_start: string;
  window_end: string;
  trigger_signal: string;
  verdict_tier: string;
  top_hypothesis: string;
  top_confidence: number;
  evidence_missing: string; // JSON array
  signals: CorrSignal[];
  evidence: CorrEvidence[];
  edges: CorrEdge[];
  counts: {
    total: number;
    attached: number;
    unattached: number;
    recovery: number;
    unlinked: number;
    attached_observers: number;
    by_modality: Record<string, number>;
    attached_by_modality: Record<string, number>;
    by_role: Record<string, number>;
    by_grounding: Record<string, number>;
    by_status: Record<string, number>;
  };
};

// A grounding seam (ownership-transition boundary) — joins to edge grounding_ref.
export type Seam = {
  seam_id: string;
  seam_type?: string;
  state?: string;
  display_name?: string;
  endpoints?: Record<string, string>;
  control_plane_owner: string;  // enterprise | isp | cloud | sdwan_controller
  visibility: string;           // full | partial | blind
};

// A seam GROUP models redundancy at the instance level (#68 §4): the same five
// seam types, with fault semantics that vary by redundancy model and members.
// `suggested_by` and `confidence` say where the grouping came from — the engine
// proposes, a person confirms; a suggestion is never presented as settled.
export type SeamMember = { member_id: string; role: string; seam_type?: string };
export type SeamGroup = {
  group_id: string;
  tenant_id: string;
  seam_type: string;
  redundancy_model: string;
  state: string;            // suggested | confirmed | active | rejected | retired
  display_name: string;
  members: SeamMember[] | null;
  suggested_by: string;
  evidence: Record<string, unknown> | null;
  confidence: number;
  suggestion_key?: string;
  created_at: string;
  updated_at: string;
  updated_by: string;
};

export type Finding = {
  ts: string;
  id: string;
  kind: string;
  severity: string;
  score: number;
  device: string;
  component: string;
  summary: string;
  description: string;
};

// Overlay tunnel (IPsec / SD-WAN / GRE) — one current row per tunnel, served
// from netops.tunnels. Numeric fields may arrive as JSON strings from
// ClickHouse (UInt64), so coerce with Number() at the call site.
// Per-WAN-interface row (GET /api/wan/interfaces) — one WAN (or WAN-connected)
// interface, with live util/status, its DERIVED measurement target (no hub/spoke)
// and the SLA resolved through the 5-tier source ranking. Has* flags distinguish a
// real 0 from "no data".
export type WanTargetKind = "direct_peer" | "next_hop" | "anchor" | "";
/** Why an interface counts as WAN (server-authored). "confirmed" interfaces are
 *  measured; "possible" ones are listed apart and never measured until marked. */
export type WanConfidence = "confirmed" | "possible";
export type WanEvidence = { source: string; detail: string };
export type WanWhy = {
  wan_confidence?: WanConfidence;
  wan_basis?: string;
  wan_reason?: string;
  wan_evidence?: WanEvidence[];
};
export type WanInterfaceRow = WanWhy & {
  device: string;
  interface: string;
  address: string;
  site?: string;
  connected_to_wan?: boolean; // Spine-style: connected to a WAN device, not on one
  in_bps: number;
  out_bps: number;
  util_pct: number;
  has_util: boolean;
  oper_up: boolean;
  has_oper: boolean;
  spark?: number[]; // live throughput history (bits/sec, oldest→newest) for the in-row moving graph
  target?: string; // dst host measured to
  target_kind?: WanTargetKind; // how the target was derived
  target_label?: string; // customer-facing target description
  remote_device?: string;
  remote_if?: string;
  has_target: boolean;
  latency_ms: number;
  jitter_ms: number;
  loss_pct: number;
  qoe: number;
  availability_pct: number;
  has_latency: boolean;
  has_jitter: boolean;
  has_loss: boolean;
  has_qoe: boolean;
  has_availability: boolean;
  source?: string;
  source_label?: string;
  tier?: number; // 1..5 (1 = closest to user experience)
  tier_label?: string; // e.g. "Active path probe"
};

// Platform DNS + NTP system settings.
export type SystemNetworkConfig = {
  dns_servers: string[];
  search_domains?: string[];
  ntp_servers: string[];
  updated_by?: string;
  updated_at?: string;
};
export type NTPResult = {
  server: string;
  reachable: boolean;
  stratum?: number;
  offset_ms?: number;
  rtt_ms?: number;
  error?: string;
};
export type BackupConfig = {
  remote_url: string;
  push_command?: string;
  schedule_enabled: boolean;
  schedule_cron?: string;
  // How many bundle artifacts the host keeps (BACKUP_KEEP). THREE states, and
  // they are not interchangeable: a number the operator chose, a deliberate 0
  // (pruning off — every copy kept), and absent, which means nobody has chosen
  // and the host applier's own fallback is in force. Omitting the key on a PUT
  // leaves the stored value alone; it is never cleared by a partial write.
  // contract: openapi.go PUT /api/system/backup
  retain_count?: number | null;
  updated_by?: string;
  updated_at?: string;
  // A deliberate stop of the daily backup (2026-12-09). Only the REASON is
  // sent on a PUT (with schedule_enabled false); who and when are stamped by
  // the server from the token. Turning the schedule on clears all three.
  schedule_disabled_reason?: string;
  schedule_disabled_by?: string;
  schedule_disabled_at?: string;
};
export type FullBackupRun = {
  status: string;
  ended: string;
  size_bytes: number;
  duration_seconds: number;
  failures: number;
  artifact?: string;
};
export type BackupStatus = {
  remote_configured: boolean;
  schedule_enabled: boolean;
  os_snapshot_repo_ok: boolean;
  os_last_snapshot_age_hours?: number;
  os_snapshot_detail: string;
  on_host_only_warning: boolean;
  last_drill_result?: string;
  last_drill_at?: string;
  full_backup?: FullBackupRun;
};
export type BackupConfigAndStatus = { config: BackupConfig; status: BackupStatus };
// #150: thin truthful view over the OpenSearch netops-daily SM policy.
export type SnapshotRun = { status: string; time?: string; duration_seconds?: number };
export type SnapshotPolicy = {
  enabled: boolean;
  schedule_cron: string;
  retention_max_count: number;
  retention_max_age_days: number; // 0 = no age limit (count-only retention)
  last_run?: SnapshotRun;
  next_run?: string;
  detail?: string;
  // Additive (2026-09-03). The repository itself, so the registration fact
  // survives a failed list read; and the stored operator INTENT behind an off
  // schedule, so a stopped policy can never look like an accident.
  repository?: SnapshotRepositoryView;
  disabled_reason?: string;
  disabled_at?: string;
  disabled_by?: string;
  managed_by?: string;         // "gui" = the intent stored here is authoritative
  /** Who owns it and how the platform knows — shown beside `managed_by`. */
  managed_by_detail?: string;
};
export type SnapshotPolicyUpdate = {
  enabled?: boolean;
  schedule_cron?: string;
  retention_max_count?: number;
  retention_max_age_days?: number; // 0 clears the age condition
  /** The operator's stated reason for an enable/disable; recorded with the intent. */
  reason?: string;
};
// ── Data Protection console (backup & recovery, platform-global) ─────────────
//
// These mirror src/backend/system_backup_contract.go one-for-one. Its governing
// rule, which the page depends on absolutely: A VALUE THE PLATFORM DID NOT
// MEASURE IS `null`, AND IT SHIPS WITH A SIBLING `*_detail` SAYING WHY. Never
// coerce one of these nulls to 0, "", or false on the way in — the whole point
// is that the screen can tell "nobody looked" from "the answer is zero".

/** The snapshot repository itself, not its contents. */
export type SnapshotRepositoryView = {
  name: string;
  registered: boolean;
  type?: string;
  location?: string;
  /** null = no verification was attempted on this read (verification writes). */
  verified: boolean | null;
  verified_detail: string;
  // Headroom on the volume the copies land on. Nullable, with the sibling
  // detail saying WHERE it was read (in the shipped deployment the api cannot
  // mount the repository path, so these are the search tier's own filesystem
  // totals for the same volume). Null + disk_detail = not measured.
  // contract: openapi.go GET /api/system/backup/snapshots
  disk_free_bytes?: number | null;
  disk_total_bytes?: number | null;
  disk_detail?: string;
  detail?: string;
};

export type SnapshotShardTotals = { total: number; successful: number; failed: number };
export type SnapshotShardFailure = { index: string; shard: number; reason: string };

/** One restore point. */
export type SnapshotView = {
  name: string;
  state: string;                      // SUCCESS | PARTIAL | IN_PROGRESS | FAILED | INCOMPATIBLE
  indices: string[];
  index_count: number;
  started_at?: string;
  ended_at?: string;                  // empty while IN_PROGRESS
  duration_seconds: number;
  shards: SnapshotShardTotals;
  failures: SnapshotShardFailure[];   // capped server-side, never null
  failures_trimmed: number;
  /** null unless the caller asked for sizes (?sizes=1) — one call per snapshot. */
  size_bytes: number | null;
  size_detail: string;
  /** true = a restore actually ran and doc counts matched; false = probed and did
   *  not match; null = NEVER PROBED, which is not the same as fine. */
  restorable_verified: boolean | null;
  restorable_verified_at?: string;
  restorable_detail: string;
  /** "never" or a VerifyOutcome. could_not_run / not_comparable are NOT failures. */
  restorable_outcome?: VerifyOutcome | "never";
};

/** GET /api/system/backup/snapshots/list */
export type SnapshotListView = {
  repository: SnapshotRepositoryView;
  snapshots: SnapshotView[];          // newest first, never null
  total: number;
  detail?: string;
};

export type OperationKind = "snapshot_create" | "snapshot_delete" | "snapshot_restore" | "snapshot_verify";
export type OperationState = "running" | "succeeded" | "failed";

export type OperationTarget = {
  snapshot?: string;
  indices?: string[];
  mode?: string;                      // restore only: renamed | in_place
  rename_prefix?: string;
};

/**
 * The restore test's outcome (contract.go VerifyOutcome*). Only "mismatch" is a
 * failed restore test: could_not_run never reached a comparison, and
 * not_comparable restored fine but had no fair live source to compare with.
 */
export type VerifyOutcome = "pass" | "mismatch" | "could_not_run" | "not_comparable";

/** The restorability probe's evidence — counts, not a boolean claim. */
export type VerifyResult = {
  snapshot: string;
  index: string;
  temp_index: string;
  source_docs: number;
  restored_docs: number;
  /** Kept for older servers; derived — true exactly when outcome is "pass". */
  match: boolean;
  /** Absent only from a server older than 2026-12-09. */
  outcome?: VerifyOutcome;
  temp_deleted: boolean;
  duration_seconds: number;
  detail?: string;
};

/** One long-running action. Every POST below answers 202 with one of these. */
export type BackupOperation = {
  id: string;
  kind: OperationKind;
  state: OperationState;
  actor: string;
  started_at: string;
  ended_at: string | null;
  target: OperationTarget;
  progress?: string;                  // the current step, in plain words
  verify?: VerifyResult;              // snapshot_verify only, once it ends
  restored_indices?: string[];        // snapshot_restore only
  error?: string;
};

/** GET /api/system/backup/operations — the bounded ring, newest first. */
export type OperationListView = {
  operations: BackupOperation[];
  capacity: number;                   // so a caller knows what it cannot see
  detail?: string;
};

export type CoverageVerdict = "yes" | "no" | "not_applicable" | "unknown";
export type CoverageTargetKind = "none" | "local" | "remote" | "offsite";

export type CoverageSchedule = {
  enabled: boolean;
  cron?: string;
  timezone?: string;
  /** false ⇒ a host cron owns it: "external, not governed here". */
  governed_by_gui: boolean;
  detail: string;
};

export type CoverageRun = {
  at: string;
  result: string;                     // success | partial | failed | pass | fail
  detail?: string;
};

export type CoverageRetention = {
  max_count: number | null;
  max_age_days: number | null;
  detail: string;
};

export type CoverageTarget = {
  kind: CoverageTargetKind;
  location?: string;                  // a description, never a credentialed URL
  immutable: boolean | null;
  immutable_detail: string;
  encrypted: boolean | null;
  encrypted_detail: string;
  detail?: string;
};

/** One row of the coverage matrix. */
export type EngineCoverage = {
  id: string;                         // opensearch | system_bundle | clickhouse | postgres | victoriametrics | secrets_tls | device_configs
  name: string;
  covered: CoverageVerdict;
  /** Always populated, for EVERY verdict including "yes". */
  covered_reason: string;
  schedule: CoverageSchedule | null;
  last_attempt: CoverageRun | null;
  /** Empty = never succeeded. That is a measurement, not a gap. */
  last_success_at?: string;
  /** The newest RESTORABILITY proof — not the newest copy. */
  last_verified: CoverageRun | null;
  size_bytes: number | null;
  size_detail: string;
  retention: CoverageRetention | null;
  target: CoverageTarget;
  /** Achieved recovery point: the age of the last good copy, in hours. */
  rpo_hours: number | null;
  rpo_detail: string;
  /**
   * The recovery point the engine's own SCHEDULE implies — measured from a real
   * cron, never typed in. Null wherever no schedule is in force, which is the
   * shipped state of most rows on a platform whose bundle schedule is off.
   */
  rpo_target_hours?: number | null;
  /**
   * The platform's DECLARED objective for this engine — policy, not
   * measurement, which is why it is a separate field from `rpo_target_hours`
   * above. 24h for every data store; 0 for the sealed custody material, whose
   * envelope is change-driven rather than time-driven. The page judges against
   * the schedule-derived target when one exists and falls back to this,
   * NAMING which of the two it used: conflating "the cron implies 24h" with
   * "we decided 24h is acceptable" tells an operator their backups comply with
   * a number the platform invented for itself.
   */
  rpo_objective_hours?: number | null;
  rpo_objective_detail?: string;
  detail?: string;
  // ── state codes (2026-12-09): the server decides, the page owns the words ──
  copy_state?: CopyState;
  verify_state?: VerifyState;
  verify_at?: string;
  schedule_state?: ScheduleState;
  schedule_off_by?: string;
  schedule_off_at?: string;
  schedule_off_reason?: string;
  where?: WhereKept;
  /** system_bundle only: each store's verdict inside the newest bundle. */
  components?: CoverageComponent[];
  /** device_configs only: devices with a capture, and those whose newest failed. */
  devices?: number;
  devices_failing?: number;
};

export type CopyState = "never" | "ok" | "partial" | "stale" | "failed" | "unknown" | "not_applicable";
export type VerifyState = "never" | "pass" | "fail" | "could_not_run" | "not_comparable" | "not_applicable";
export type ScheduleState = "on" | "off" | "off_by_choice" | "not_applied" | "apply_failed";
export type WhereKept = "none" | "this_host" | "second_disk" | "off_host_pending" | "off_host" | "off_host_verified";
export type ComponentState = "ok" | "partial" | "failed" | "skipped" | "unknown" | "never";
export type CoverageComponent = {
  id: "postgres" | "clickhouse" | "victoriametrics" | "secrets_tls" | string;
  state: ComponentState;
};

/** A scheduled job that touches this host's data but is not owned by the product. */
export type ExternalMechanism = {
  name: string;
  source: string;                     // "host crontab", "systemd timer", …
  schedule?: string;
  detail: string;
};

/** GET /api/system/backup/coverage */
export type BackupCoverageView = {
  generated_at: string;
  engines: EngineCoverage[];          // never null
  external: ExternalMechanism[];      // never null
  detail?: string;
};

// ── measured bytes on disk (tracker 204) ────────────────────────────────────
// Contract: src/backend/internal/storagemeter (storagemeter.go + http.go).
// THE SHAPE IS THE HONESTY GUARANTEE: `bytes_on_disk` is null wherever nothing
// was measured, and `detail` then says why. A null is never a zero, and
// `total_measured_bytes` is a LOWER BOUND while `unmeasured_stores` is
// non-empty.

/** The closed set of stores the platform can weigh. */
export type StorageStore =
  | "opensearch" | "clickhouse" | "victoriametrics" | "postgres" | "filestore" | "kafka";

/** One addressable piece inside a store — an index, a table, a directory. */
export type StorageComponent = {
  name: string;
  bytes_on_disk: number;
  /** Row/document count where the store reports one; null where it does not. */
  rows: number | null;
  /** Pre-compression size where the store reports it. null is NOT zero. */
  uncompressed_bytes: number | null;
};

/** One store's bytes for one scope, measured or explicitly not. */
export type StorageReading = {
  store: StorageStore;
  /** "__platform__" (ScopePlatform), "untagged" (ScopeUntagged), or a tenant id. */
  scope: string;
  /** null = NOT MEASURED. Read `detail`; never render it as a zero. */
  bytes_on_disk: number | null;
  /** Measured: how the number was taken. Unmeasured: "not measured — <why>". */
  detail: string;
  /** The exact query/API/syscall behind the number; empty when nothing was read. */
  source: string;
  sampled_at: string;
  components?: StorageComponent[];
};

/** GET /api/system/storage/measured */
export type StorageMeasuredReport = {
  /** "__platform__" for a cross-tenant caller, else the caller's tenant. */
  scope: string;
  cross_tenant: boolean;
  generated_at: string;
  readings: StorageReading[];
  /** Sums ONLY measured readings — a lower bound while `unmeasured_stores` is non-empty. */
  total_measured_bytes: number;
  unmeasured_stores: string[];
  /** Always set; starts with "PARTIAL." when the total is incomplete. */
  measurement_note: string;
};

/** POST /api/system/backup/snapshots/restore. `renamed` is the safe default. */
export type SnapshotRestoreRequest = {
  snapshot: string;
  indices?: string[];                 // empty restores every index
  mode?: "renamed" | "in_place";
  rename_prefix?: string;             // ignored for in_place
  confirm?: string;                   // REQUIRED for in_place; must equal snapshot
};

export type SystemNetworkStatus = {
  dns: { servers: string[]; test_host: string; resolved?: string[]; ok: boolean; error?: string };
  ntp: { results: NTPResult[]; ok: boolean; offset_ms: number };
};

// One resolved app name from POST /api/appid/resolve/batch (#81 P3G). `source`
// is the winning provenance (cloud_tag | ngfw_app_id | operator | ip_catalog |
// …) — surfaced as the tooltip on the UI's app-name chip.
export type AppIdBatchVerdict = {
  app: string;
  source: string;
  confidence: number;
};

export type Tunnel = {
  ts: string;
  id: string;
  type: string; // ipsec | sdwan | gre
  local_device: string;
  local_addr: string;
  remote_device: string;
  remote_addr: string;
  status: string; // up | down
  latency_ms: number;
  jitter_ms: number;
  loss_pct: number;
  qoe: number;
  uptime_s: number;
  /** false for a tunnel whose path quality is not measured (SD-WAN tunnels
   *  read from the overlay): latency/jitter/loss/QoE render as "—". */
  measured?: boolean;
  // ── Paths P4 (2026-11-21): SD-WAN rows are ONE per tunnel, both ends folded
  //    under the correlation engine's tunnel id. Absent on IPsec/GRE rows. ──
  /** The engine's tunnel id (sorted TLOC pair); "" when it could not be formed. */
  tunnel_id?: string;
  /** up | down | disagree (the two ends report different states). */
  state?: string;
  /** How many ends reported the tunnel: 1 or 2. */
  ends_reported?: number;
  a?: TunnelEnd;
  b?: TunnelEnd;
  /** The controller's path quality; null when the tunnel has none. */
  quality?: TunnelQuality | null;
  /** The open correlation object naming this tunnel; null when there is none. */
  case?: TunnelCase | null;
  sources?: string[];
};

/** One end of a folded SD-WAN tunnel. device_id/site are null when the caller
 *  cannot see that end's device or the device has no site. */
export type TunnelEnd = {
  device_id: string | null;
  device: string;
  system_ip: string;
  color: string;
  state: string;
  sessions: number;
  up: number;
  /** ref is the matrix's opaque site key ("s1", …), present only when the
   *  response carried a matrix; it is what a matrix cell filters on. */
  site: { label: string; source: string; ref?: string } | null;
};

/** Controller path quality: the worst reading across the reporting ends, as of
 *  the older end's newest sample (it runs 30–60 minutes behind). */
export type TunnelQuality = {
  latency_ms: number;
  jitter_ms: number;
  loss_pct: number;
  qoe: number;
  as_of: string;
  ends: number;
  source: string;
};

export type TunnelCase = { id: string; tier: string; entity_id: string };

export type TunnelMatrixSite = { key: string; label: string; source: string; devices: number };

export type TunnelMatrixCell = {
  a: string;
  b: string;
  state: string;
  tunnels: number;
  up: number;
  down: number;
  disagree: number;
  transports: { color: string; state: string; tunnels: number }[];
  measured: number;
  worst_loss_pct: number | null;
  worst_latency_ms: number | null;
  quality_as_of: string | null;
  cases: string[];
};

export type TunnelMatrix = {
  sites: TunnelMatrixSite[];
  cells: TunnelMatrixCell[];
  sites_total: number;
  unplaced_tunnels: number;
  truncated: boolean;
};

/** /api/tunnels body. The legacy `data`/`rows` are always present; the rest is
 *  sent when SD-WAN tunnels are visible (or the matrix was asked for). */
export type TunnelsResponse = {
  data: Tunnel[];
  rows: number;
  total?: number;
  truncated?: boolean;
  quality?: { status: "ok" | "none" | "unavailable"; window_s: number };
  cases?: { status: "ok" | "unavailable" };
  matrix?: TunnelMatrix;
};

// ---------- Vulnerability Management (#13) ----------

export type VulnFinding = {
  device_id: string;
  device_name: string;
  vendor: string;
  product: string;
  version: string;
  cve: string;
  severity: string; // critical | high | medium | low | ""
  cvss: number;
  kev: boolean; // CISA Known Exploited Vulnerabilities
  published: string;
  summary: string;
};

export type VulnUnassessed = {
  device_id: string;
  device_name: string;
  vendor?: string;
  reason: string;
};

export type VulnsResponse = {
  vuln_enabled: boolean;
  feed?: { entries: number; kev_entries: number; updated_at: string };
  summary?: {
    devices: number;
    assessed: number;
    affected: number;
    findings: number;
    critical: number;
    kev: number;
  };
  findings?: VulnFinding[];
  unassessed?: VulnUnassessed[];
};

// ---------- Advisories & Exposures (vendor PSIRT sync + per-tenant matches) ----------

export type AdvisoryMatchState =
  | "affected_exposed" | "affected_feature_not_configured" | "affected_exposure_not_checked"
  | "not_affected" | "unassessed";

export type AdvisorySyncSource = {
  id: string;
  vendors: string[];
  state: string;
  last_success: string | null;
  docs: number;
};

export type AdvisorySync = {
  enabled: boolean;
  state: "never_synced" | "ok" | "partial" | "unreachable" | "disabled";
  last_success: string | null;
  sources: AdvisorySyncSource[];
  legacy_feed: boolean;
};

/** One REDACTED line that decided an exposure verdict (config line number, or 0 for show-command output). */
export type AdvisoryEvidenceLine = { line?: number; text: string };

/** How a row's exposure verdict was reached (PSIRT A4). */
export type AdvisoryExposure = {
  method?: "config" | "show_command" | "vendor_statement";
  predicate_id?: string;
  predicate_version?: number;
  confidence?: "high" | "medium";
  command_id?: string;
  command?: string;
  config_sha?: string;
  config_captured_at?: string;
  evidence?: AdvisoryEvidenceLine[];
  checked_at?: string;
};

export type AdvisoryDeviceRef = {
  device_id: string;
  device_name: string;
  state: AdvisoryMatchState;
  reason?: string;
  matched_version?: string;
  first_seen: string;
  exposure?: AdvisoryExposure;
  exposure_stale?: boolean;
};

export type AdvisoryItem = {
  source: string;
  advisory_id: string;
  title: string;
  url?: string;
  severity: string;
  cvss: number;
  kev: boolean;
  critical: boolean;
  cves: string[];
  affected: number;
  exposed?: number;
  not_configured?: number;
  not_checked?: number;
  devices: AdvisoryDeviceRef[];
};

export type AdvisoryMatch = {
  device_id: string;
  source: string;
  advisory_id: string;
  cves: string[];
  state: AdvisoryMatchState;
  reason?: string;
  matched_version?: string;
  severity: string;
  cvss: number;
  kev: boolean;
  critical: boolean;
  title?: string;
  url?: string;
  exposure?: AdvisoryExposure;
  exposure_stale?: boolean;
  first_seen: string;
  last_evaluated: string;
};

export type AdvisoryDevice = {
  device_id: string;
  device_name: string;
  vendor?: string;
  product?: string;
  version?: string;
  assessment: "affected" | "not_affected" | "unassessed" | "not_evaluated";
  reason?: string;
  critical: number;
  matches: AdvisoryMatch[];
};

export type AdvisorySummary = {
  devices: number;
  assessed: number;
  unassessed: number;
  version_unknown: number;
  affected_devices: number;
  advisories: number;
  critical_advisories: number;
  kev_advisories: number;
  by_severity: Record<string, number>;
  by_exposure?: Partial<Record<AdvisoryMatchState, number>>;
  exposed_devices?: number;
};

export type AdvisoriesResponse = {
  view: "advisory" | "device";
  summary: AdvisorySummary;
  sync: AdvisorySync;
  advisories?: AdvisoryItem[];
  devices?: AdvisoryDevice[];
  page: { limit: number; offset: number; total: number; complete: boolean };
};

export type AdvisorySourceStatus = {
  id: string;
  vendors: string[];
  kind: string;
  state: string;
  last_success: string | null;
  last_error?: string;
  docs: number;
  backlog: number;
  cadence: string;
  coverage?: string;
  gap?: string;
  /** The shared Outbound network sentence when last_error is an egress failure (internal/egress). */
  hint?: string;
  hint_doc?: string;
};

export type AdvisoryRemediation = { category: string; text?: string; url?: string };

export type AdvisoryDetail = {
  source: string;
  advisory_id: string;
  title?: string;
  summary?: string;
  url?: string;
  publisher?: string;
  published?: string;
  severity?: string;
  cvss?: number;
  kev?: boolean;
  critical?: boolean;
  critical_reasons?: string[];
  cves?: string[];
  remediations?: AdvisoryRemediation[];
  devices: AdvisoryDeviceRef[];
};

// ---------- Compliance Monitoring (build-order #14) ----------

export type ComplianceFinding = {
  check: string;
  title: string;
  class: "drift" | "policy";
  severity: "high" | "medium" | "low";
  framework: string;
  device_id: string;
  device_name: string;
  observed?: string;
  intended?: string;
  detail?: string;
};

export type ComplianceCheck = {
  id: string;
  title: string;
  class: "drift" | "policy";
  framework: string;
  active: boolean;
  reason?: string;
  findings: number;
};

export type ComplianceGap = {
  device_id: string;
  device_name: string;
  reason: string;
};

export type ComplianceResponse = {
  compliance_enabled: boolean;
  sot?: { configured: boolean; provider?: string };
  summary?: {
    devices: number;
    affected: number;
    compliant: number;
    findings: number;
    drift: number;
    policy: number;
    high: number;
    checks_active: number;
    checks_total: number;
  };
  checks?: ComplianceCheck[];
  findings?: ComplianceFinding[];
  gaps?: ComplianceGap[];
};

// ---------- Copilot ----------

export type CopilotMessage = { role: "user" | "assistant" | "system"; content: string };

export type AnthropicChatResponse = {
  id: string;
  type: string;
  role: "assistant";
  content: { type: "text"; text: string }[];
  model: string;
  stop_reason: string;
};
export type OpenAIChatResponse = {
  id: string;
  choices: { message: { role: string; content: string }; finish_reason: string }[];
  model: string;
};
// One retrieved documentation section returned with a chat answer — rendered
// as a "From the docs" link that opens the Help drawer at that page+section.
export type CopilotDocRef = { id: string; label: string; href: string };
// One governed lookup the agent loop ran for this answer (customer-facing label).
export type ChatLookup = { tool: string; label: string; items: number; error?: boolean };
// One evidence citation from an agent-loop lookup — href deep-links into the app.
export type ChatCitation = { id: string; kind: string; label: string; href: string };
// The backend now normalizes every provider (ChatGPT/Gemini/Copilot) to a single
// shape: { provider, text, doc_refs } — plus, when the agent loop investigated,
// lookups/citations/truncated. The old provider-native shapes are kept for
// backward-compatible parsing.
export type NormalizedChatResponse = {
  provider: string;
  text: string;
  doc_refs?: CopilotDocRef[];
  lookups?: ChatLookup[];
  investigated?: number;
  citations?: ChatCitation[];
  truncated?: boolean;
  // The grounded engine answered (evidence-only): "provider_unavailable" — every
  // provider failed this turn (slim, temporary banner); "models_off" — model
  // answers are not available here at all (the AI add-on is not licensed, or
  // the platform switch is off; models_reason says which).
  fallback?: "provider_unavailable" | "models_off";
  models_reason?: "not_licensed" | "switched_off" | "tenant_off" | string;
  grounded?: AiAnswer;
  // Whether the SERVER considers this answer grounded (tracker 330): true for an
  // agent-loop turn that actually ran lookups and for the grounded-engine
  // fallback, false for a plain provider completion with no tenant evidence
  // behind it. The UI labels a false — it never infers grounding on its own, and
  // an absent field is treated as NOT grounded (a pre-330 backend cannot claim it).
  is_grounded?: boolean;
  // Statement classes (N-B4) for an agent-loop answer, and what the statement
  // rules removed or reworded. Optional on older backends.
  statements?: AiStatement[];
  disclaimers?: string[];
};
export type CopilotChatResponse = NormalizedChatResponse | AnthropicChatResponse | OpenAIChatResponse;

// Runtime assistant config (admin). The API key stays server-side and is never
// returned — GET reports key_present instead of the secret.
export type CopilotConfig = {
  provider: string; // "anthropic" | "openai"
  model: string;
  // Optional model-router overrides (blank = use `model` for every answer).
  model_fast?: string;
  model_strong?: string;
  feature_enabled?: boolean;
  key_present?: boolean;
  key_source?: "env" | "stored" | "none";
  providers?: string[];
  model_suggestions?: Record<string, string[]>;
  // C2: what the setup step fills in when a provider is picked.
  recommended?: Record<string, RecommendedModels>;
  // C3: the latest "Test connection" verdict (in memory on the server).
  last_test?: ProviderTestResult | null;
  // D4: budget status — the platform view counts spent workspaces.
  budget?: AIBudgetStatus;
};

export type RecommendedModels = { default: string; fast: string; strong: string };

// The verdict of a connection test. Never the key, never the provider's text.
export type ProviderTestResult = {
  ok: boolean;
  provider: string;
  model: string;
  latency_ms: number;
  error_class?: string;
  http_status?: number;
  tested_at?: string;
  /** The shared Outbound network sentence when the failure is an egress one (internal/egress). */
  hint?: string;
  hint_doc?: string;
  // Every tier model's own verdict (2026-11-12): a blank tier is tested as its
  // provider's recommended model, each distinct model once.
  tiers?: TierTestResult[];
};

export type TierTestResult = {
  tier: "default" | "fast" | "strong";
  model: string;
  ok: boolean;
  latency_ms: number;
  error_class?: string;
  http_status?: number;
};

export type AIBudgetStatus = {
  daily_tokens_default?: number;
  // platform view
  workspaces_exhausted?: number;
  // workspace view
  daily_tokens?: number;
  used_today?: number;
  exhausted?: boolean;
};

// Per-workspace (tenant) AI settings — a tenant admin's own view. The key is
// write-only; entitlement fields are read-only here (platform-controlled).
// ---- Iris vocabulary + NL query (internal/nlquery; tracker 337) ----
// ---- Network context (tracker 337 N-F1, internal/orgcontext) ----
// Facts a workspace writes about its own network; a version reaches Iris only
// after a SECOND administrator approves it. Text is plain and rendered as text.
export interface SourceAuthorityClass {
  class: string;
  label: string;
}
export interface SourceAuthorityView {
  order: SourceAuthorityClass[];
  default: SourceAuthorityClass[];
  customized: boolean;
  editable: boolean;
  updated_by?: string;
  updated_at?: string;
}
export type OrgContextState = "draft" | "pending" | "active" | "superseded" | "rejected" | "retired";
export interface OrgContextVersion {
  version: number;
  body: string;
  body_sha256: string;
  state: OrgContextState;
  author: string;
  approver?: string;
  activated_by?: string;
  decided_by?: string;
  restored_from?: number;
  reason?: string;
  created_at: string;
  decided_at?: string;
}
export interface OrgContextFact {
  id: string;
  scope: string; // "tenant" | "site:<slug>"
  kind: string;
  key: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  versions: OrgContextVersion[];
}
export interface OrgContextList {
  facts: OrgContextFact[];
  kinds: { kind: string; label: string }[];
  you: string;
  limits: { body_bytes: number; key_bytes: number; facts: number };
}
export interface OrgContextPreview {
  block: string;
  facts: number;
  omitted: number;
}

// ---- Iris learning loop (N-F5) ----
export type LearningTarget = "org_context" | "runbook" | "alias";
export type LearningState = "proposed" | "adopted" | "applied" | "dismissed";
export interface LearningEvidence {
  kind: string;
  ref: string;
  at: string;
  label: string;
  /** An operator's own note, for the reviewer only — never part of the draft. */
  quote?: string;
}
export interface LearningProposal {
  id: string;
  target: LearningTarget;
  generator: string;
  subject: string;
  title: string;
  why: string;
  context?: { scope: string; kind: string; key: string; body: string };
  runbook?: { name: string; skill_md: string };
  alias?: { entity_type: string; entity_id: string; alias: string };
  evidence: LearningEvidence[];
  evidence_count: number;
  state: LearningState;
  adopted_by?: string;
  adopted_at?: string;
  decided_by?: string;
  decided_at?: string;
  reason?: string;
  target_id?: string;
  target_version?: number;
  target_state?: string;
  created_at: string;
  updated_at: string;
}
export interface LearningList {
  proposals: LearningProposal[];
  you: string;
  limits: { proposals: number; open: number };
  thresholds: { resolutions: number; alias_people: number; misses: number };
}
export interface LearningEdit {
  key?: string;
  body?: string;
  alias?: string;
  name?: string;
  skill_md?: string;
}

// ---- tenant runbooks/MOPs (N-F2) ----
export type RunbookKind = "investigative" | "mop";
export interface RunbookRecheck {
  fingerprint: string;
  passed: boolean;
  at?: string;
}
export interface RunbookVersion extends Omit<OrgContextVersion, "body"> {
  skill_md: string;
  cases_yaml: string;
  harness_passed: boolean;
  harness_fingerprint?: string;
  harness_at?: string;
  rechecks?: RunbookRecheck[];
}
export interface Runbook {
  id: string;
  name: string;
  kind: RunbookKind;
  when_to_use: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  versions: RunbookVersion[];
  runs_in_iris: boolean;
  needs_recheck: boolean;
}
/** The Add-runbook wizard's starting text (internal/tenantrunbook/starter.go). */
export interface RunbookStarter {
  /** The placeholder name inside the texts; the wizard replaces it with the chosen name. */
  name: string;
  skill_md: string;
  cases_yaml: string;
}
export interface RunbookList {
  runbooks: Runbook[];
  you: string;
  limits: { runbooks: number; versions: number; cases: number; links: number };
  starter?: Partial<Record<RunbookKind, RunbookStarter>>;
}
export interface RunbookCaseProblem {
  case?: string;
  message: string;
}
export interface RunbookCheck {
  passed: boolean;
  cases: number;
  fingerprint: string;
}
export interface RunbookRecheckResult {
  version: number;
  passed: boolean;
  already_current: boolean;
  fingerprint?: string;
  cases: number;
  problems: RunbookCaseProblem[];
}
export type RunbookLinkType = "alert" | "signature" | "entity" | "incident";
export interface RunbookLink {
  link_type: RunbookLinkType;
  link_key: string;
  created_by: string;
  created_at: string;
}
/** A built-in vendor upgrade procedure a workspace can adopt as its own draft. */
export interface RunbookTemplate {
  name: string;
  vendor: string;
  family: string;
  title: string;
  applies_to: string;
  source: { title: string; url: string; version: string; read: string };
  steps: string[];
  checks: string[];
}

// ---- change ledger API (N-D3) ----
export interface ChangeConfigDiff {
  device_id: string;
  from_version: string;
  to_version: string;
  from_at: string;
  to_at: string;
  added: number;
  removed: number;
  unified: string;
  truncated: boolean;
  unavailable?: string;
}
export interface ChangeDiffResponse {
  change_id: string;
  kind: "config" | "values";
  diff?: ChangeConfigDiff;
  before?: string;
  after?: string;
  has_diff?: boolean;
}

/** GET /api/changes/{id} — one change-ledger record (internal/changeapi View). */
export interface ChangeRecord {
  id: string;
  type: string;
  event_at: string;
  actor?: string;
  automation?: boolean;
  object: string;
  object_kind?: string;
  site?: string;
  app?: string;
  summary: string;
  source_system: string;
  ticket_ref?: string;
  has_diff: boolean;
  before?: string;
  after?: string;
}

export interface IrisAlias {
  entity_type: string;
  entity_id: string;
  alias: string;
  /** Who typed (proposed) the name. */
  created_by?: string;
  created_at?: string;
  /** The second administrator; empty on a name approved before the one-approval rule. */
  approved_by?: string;
  approved_at?: string;
}
/** GET /api/ai/aliases — the active names, and the typed names waiting for a second administrator. */
export interface IrisAliasList {
  aliases: IrisAlias[] | null;
  max: number;
  pending?: IrisAlias[] | null;
  max_pending?: number;
  /** The caller's id: the page hides Approve on their own proposals (the server refuses it anyway). */
  you?: string;
  can_approve?: boolean;
}
/** PUT /api/ai/aliases — a typed name waits for a second administrator unless it already means exactly this. */
export interface IrisAliasProposal {
  state: "active" | "waiting_for_second_administrator";
  alias: IrisAlias;
}
export interface IrisRef {
  input_text: string;
  entity_id: string;
  entity_type: string;
  confidence: number;
  resolution_method: string;
  needs_confirmation?: boolean;
  /** The name the AI model suggested (resolution_method "model_suggestion" only). */
  model_suggested_text?: string;
}
export interface IrisResolution {
  refs: IrisRef[] | null;
  ambiguous: boolean;
  /** Every ref is meant (a plural "routers next to X"), not a choice between them. */
  set?: boolean;
  /** Set when any candidate came from the AI model. */
  disclosure?: string;
  /** Set when a model suggestion was asked for and could not be had. */
  suggestion_error?: string;
}
export interface IrisValidationError {
  path: string;
  code: string;
  got?: string;
  suggestions?: string[];
  message?: string;
}
export interface IrisConstraint { path: string; from: string; to: string; reason: string }
export interface IrisValidation {
  valid: boolean;
  errors?: IrisValidationError[];
  constraints_applied?: IrisConstraint[];
}
export interface IrisCompiled {
  intent?: string;
  entities?: IrisRef[] | null;
  clarify?: IrisRef[] | null;
  decline?: string;
  unparsed?: boolean;
  not_understood?: string[] | null;
  ast?: Record<string, unknown>;
  validation?: IrisValidation;
  /** The query-log record of this question (N-C8) — what a correction attaches to. */
  query_log_id?: string;
}
// Query capture + operator corrections (tracker 337 N-C8). A record holds
// counts and references about a question — never the answer's rows.
export type IrisCorrectionKind = "wrong_entity" | "wrong_metric" | "wrong_window" | "wrong_filter" | "other";
export interface IrisCorrection {
  at: string;
  by: string;
  kind: IrisCorrectionKind;
  note?: string;
  corrected_ast?: Record<string, unknown>;
  corrected_ast_hash?: string;
}
export interface IrisQueryRecord {
  id: string;
  principal: string;
  conversation_id?: string;
  source: "router" | "query_compile" | "query_execute" | "conversation";
  at: string;
  question: string;
  intent?: string;
  outcome: "answered" | "compiled" | "clarify" | "declined" | "unparsed" | "invalid" | "error";
  query_type?: string;
  ast_hash?: string;
  catalog_version?: string;
  validation_codes: string[] | null;
  entities: { type: string; id: string; resolution_method: string; confidence?: number }[] | null;
  rows: number;
  series: number;
  duration_ms: number;
  corrections: IrisCorrection[] | null;
  /** Who wrote the stored query (N-C5): "model" means the AI model, not the grammar. Absent when no query was kept. */
  compiled_by?: "grammar" | "model" | "supplied" | "chip_edit";
  /** The validated query — only on GET /api/ai/query/{id}, never in the list. */
  query?: Record<string, unknown>;
  /** Set when the model wrote the query. */
  disclosure?: string;
}
// GET /api/ai/query/{id}/explain (N-C5): what the stored query does, in words.
export interface IrisQueryExplanation {
  id: string;
  asked_via: IrisQueryRecord["source"];
  outcome: IrisQueryRecord["outcome"];
  question: string;
  query_type?: string;
  compiled_by?: "grammar" | "model" | "supplied" | "chip_edit";
  /** "model" when the AI model, not the grammar, wrote the query. */
  source?: "model";
  disclosure?: string;
  catalog_version?: string;
  catalog_current: boolean;
  explanation: { summary: string; parts: { facet: string; text: string }[] } | null;
  /** Why there is no explanation (no query was kept). */
  reason?: string;
  validation_codes?: string[] | null;
  query?: Record<string, unknown>;
  /** Whether the query still passes its checks for you now. */
  still_valid?: boolean;
  validation?: IrisValidation;
}
export interface IrisQueryList {
  queries: IrisQueryRecord[] | null;
  scope: "mine" | "tenant";
  retention_days: number;
  kinds: IrisCorrectionKind[];
}
// Decision ledger (tracker 337 N-A6): one step of one Iris decision. Hashes
// only — the ledger never holds the question, the data or the answer text.
export type AiDecisionEventType =
  | "QUESTION_RECEIVED" | "INVESTIGATION_STARTED" | "PLAN_CREATED" | "TOOL_SELECTED" | "TOOL_EXECUTED"
  | "EVIDENCE_ADDED" | "HYPOTHESIS_CREATED" | "HYPOTHESIS_REJECTED" | "ROOT_CAUSE_SELECTED"
  | "RECOMMENDATION_CREATED" | "ACTION_REQUESTED" | "POLICY_EVALUATED" | "APPROVAL_RECEIVED"
  | "EXECUTION_STARTED" | "VERIFICATION_COMPLETED" | "ROLLBACK_EXECUTED" | "ANSWER_RETURNED";
export interface AiDecisionEntry {
  tenant?: string; // only on the platform owner's all-tenants view
  id: string;
  decision_id: string;
  seq: number;
  event_type: AiDecisionEventType;
  principal: string;
  surface: string;
  at: string;
  incident_ref?: string;
  intent?: string;
  mode?: string;
  skill?: string;
  tool?: string;
  tool_version?: string;
  model_provider?: string;
  model_name?: string;
  model_tier?: string;
  args_sha256?: string;
  result_sha256?: string;
  item_count?: number;
  outcome?: string;
  answer_id?: string;
  query_log_id?: string;
}
export interface AiDecisionList {
  decisions: AiDecisionEntry[] | null;
  scope: "tenant" | "platform";
  event_types: AiDecisionEventType[];
}
// Iris miss triage (model-first point 5): why Iris left questions unanswered.
export type IrisMissClass = "no_tool" | "no_data" | "wrong_route" | "wrong_tool" | "wording" | "provider_error";
export interface IrisMissExample {
  question: string;
  route?: string;
  tenant?: string;
}
export interface IrisMissClassSummary {
  class: IrisMissClass;
  count: number;
  examples: IrisMissExample[];
}
// Iris in Slack and Teams (tracker 337 N-I6). A connection never carries a
// secret back — only whether one is set.
export type ChatPlatform = "slack" | "teams";
export interface ChatConnection {
  platform: ChatPlatform;
  workspace_id: string;
  app_id: string;
  app_tenant?: string;
  public_url: string;
  channel_replies: "private" | "public";
  enabled: boolean;
  has_signing_secret: boolean;
  has_bot_token: boolean;
  has_app_password: boolean;
  webhook_url: string;
  updated_by: string;
  updated_at: string;
}
export interface ChatConnectionInput {
  workspace_id: string;
  app_id?: string;
  app_tenant?: string;
  public_url?: string;
  channel_replies?: "private" | "public";
  enabled: boolean;
  signing_secret?: string;
  bot_token?: string;
  app_password?: string;
  rotate_token?: boolean;
}
export interface ChatLink {
  id: string;
  platform: ChatPlatform;
  workspace_id: string;
  chat_user_id: string;
  chat_name: string;
  user_id: string;
  status: "pending" | "approved" | "revoked";
  requested_at: string;
  decided_by?: string;
  decided_at?: string;
}
// Iris approval-gated writes (N-I4): mirrors internal/irisaction.
export type IrisActionKind = "itsm_note" | "investigation_note";
export type IrisActionStatus = "proposed" | "dry_run" | "executing" | "executed" | "failed" | "rejected" | "expired";
export interface IrisActionSettings {
  enabled: boolean;
  kinds: IrisActionKind[];
  dry_run_only: boolean;
}
export interface IrisActionRequest {
  id: string;
  kind: IrisActionKind;
  kind_label: string;
  tool: string;
  proposed_by: string;
  proposed_via: string;
  correlation_id: string;
  citations: string[];
  summary: string;
  preview: string;
  dry_run: { performed: boolean; ok: boolean; description: string; problem?: string };
  policy: string;
  status: IrisActionStatus;
  created_at: string;
  expires_at: string;
  decided_by?: string;
  decided_at?: string;
  reason?: string;
  executed_at?: string;
  result?: { external_ref?: string; url?: string; message?: string };
  can_approve: boolean;
  can_reject: boolean;
  mine: boolean;
}
export interface IrisActionsView {
  settings: IrisActionSettings;
  available: boolean;
  unavailable_reason: string;
  kinds: { kind: IrisActionKind; label: string; tool: string }[];
  requests: IrisActionRequest[];
  open: number;
}
// Triggered investigations (tracker 337 N-I2).
export type InvestigationTriggerKind = "incident" | "schedule";
export interface InvestigationTriggerFilter {
  min_severity?: string;
  signature?: string;
  site?: string;
  role?: string;
}
export interface InvestigationTriggerInput {
  name: string;
  kind: InvestigationTriggerKind;
  filter: InvestigationTriggerFilter;
  schedule: { every_minutes: number };
  question?: string;
}
export interface InvestigationTrigger extends InvestigationTriggerInput {
  id: string;
  enabled: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  last_run_at?: string;
}
export interface InvestigationTriggerSettings {
  enabled: boolean;
  max_runs_per_day: number;
  max_tokens_per_day: number;
}
export interface InvestigationTriggerRun {
  id: string;
  trigger_id: string;
  trigger_name: string;
  incident_id?: string;
  status: "running" | "done" | "skipped" | "failed";
  reason?: string;
  investigation_id?: string;
  tokens: number;
  summary?: string;
  started_at: string;
  finished_at?: string;
}
export interface InvestigationTriggerOverview {
  settings: InvestigationTriggerSettings;
  triggers: InvestigationTrigger[];
  runs: InvestigationTriggerRun[];
  tokens_today: number;
  investigations_on: boolean;
  durable: boolean;
  limits: { max_triggers: number; min_every_minutes: number; max_every_minutes: number; max_runs_per_day: number; max_tokens_per_day: number };
}
export interface IrisTriage {
  scope: "tenant" | "platform";
  classes: IrisMissClassSummary[] | null;
  class_order: IrisMissClass[];
  window: string;
}
export interface IrisTriageCandidates {
  review: string;
  candidates: { question: string; class?: string; route?: string; source: string; correction_kind?: string; note?: string; pooled?: boolean }[];
}
export interface IrisEvalConsent {
  consented: boolean;
  updated_at?: string;
}
export interface IrisTurn {
  at: string;
  question: string;
  intent?: string;
  outcome: "answered" | "clarify" | "declined" | "unparsed" | "invalid" | "error";
  rows: number;
  /** A turn made by editing a filter chip (N-C7); `question` is the server's description of the edit. */
  edited?: boolean;
}
export interface IrisConversation {
  id: string;
  created_at: string;
  updated_at: string;
  turns: IrisTurn[];
}
export interface IrisConversationAnswer extends IrisCompiled {
  conversation_id: string;
  turn: IrisTurn;
  result?: IrisResultSet;
  error?: string;
  /** The editable filters of the query this answer ran (N-C7), built by the server. */
  chips?: unknown;
  /** The hash of that query — an edit echoes it, so only the latest answer can be edited. */
  chips_for?: string;
  /** A chip edit's description and whether it was filed as a correction (N-C8). */
  edit?: string;
  correction?: "recorded" | "full" | "unavailable";
}
/** One chip edit: the server regenerates and re-validates the query — no query is ever sent. */
export interface IrisChipEdit {
  base: string;
  chip: string;
  op: "set" | "remove";
  value?: string;
}
export interface IrisResultSet {
  query_id: string;
  query_type: string;
  metric?: string;
  unit?: string;
  window: { from: string; to: string };
  series?: { entity: Record<string, string>; points: { t: number; v: number }[] }[] | null;
  rows?: Record<string, unknown>[] | null;
  truncated: boolean;
  notes?: string[] | null;
  provenance: { source: string; executed_at: string; duration_ms: number };
}

export type AITenantConfig = {
  provider: string;
  model: string;
  // Optional model-router overrides (blank = use `model` for every answer).
  model_fast?: string;
  model_strong?: string;
  key_present: boolean;
  no_platform_key: boolean;
  assistant_enabled: boolean;
  investigations_enabled: boolean;
  // N-I3: this workspace's own opt-in to Iris's active probes, and whether the
  // installation offers them at all (the probe switch and AI investigations).
  probes_enabled?: boolean;
  probes_available?: boolean;
  platform_key_available: boolean;
  providers?: string[];
  model_suggestions?: Record<string, string[]>;
  recommended?: Record<string, RecommendedModels>;
  budget?: AIBudgetStatus;
};

export type AITenantRow = {
  tenant_id: string;
  name: string;
  assistant_enabled: boolean;
  investigations_enabled: boolean;
  /** Read-only MCP gateway opt-in (N-I5). Absent from servers that predate it. */
  mcp_enabled?: boolean;
  probes_enabled?: boolean; // N-I3: the workspace's active-probe opt-in
  key_present: boolean;
  no_platform_key: boolean;
  max_calls: number; // 0 = platform default
  daily_tokens: number; // 0 = platform default
};

export const TOKEN_KEY = "netops_token";
export const REFRESH_KEY = "netops_refresh";
// When the server last recorded activity for this session (see the activity
// keep-alive below). Declared here, before setRefresh, which writes it.
let lastRefreshAt = Date.now();

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}
export function setToken(t: string | null): void {
  if (t === null) localStorage.removeItem(TOKEN_KEY);
  else localStorage.setItem(TOKEN_KEY, t);
}
// LANDING_PENDING_KEY marks a FRESH login so the app applies the configured default
// landing on the next authenticated load (a reload of a specific page does NOT set
// it, so deep-links/reloads keep their page). Cleared once the landing is applied.
export const LANDING_PENDING_KEY = "netops_landing_pending";
export function markFreshLogin(): void {
  try { sessionStorage.setItem(LANDING_PENDING_KEY, "1"); } catch { /* sessionStorage unavailable */ }
}
export function getRefresh(): string | null {
  return localStorage.getItem(REFRESH_KEY);
}
export function setRefresh(t: string | null): void {
  if (t === null) localStorage.removeItem(REFRESH_KEY);
  else {
    localStorage.setItem(REFRESH_KEY, t);
    // A fresh refresh token = the server just recorded activity (login or
    // /refresh both Touch the session). The activity keep-alive counts from here.
    lastRefreshAt = Date.now();
  }
}

// sweepScopedUIState clears per-user/per-scope client state that must never
// survive a session boundary on a shared browser (§3a): the FrontPage
// KPI-history family (netops.fp.kpihist*) and the active-scope selection.
// Called on EVERY session edge — logout, the 401 clear path, and each
// successful login BEFORE the new session's first render — so the previous
// principal's counts can never seed the next principal's sparklines (M21).
export function sweepScopedUIState(): void {
  try {
    for (let i = localStorage.length - 1; i >= 0; i--) {
      const k = localStorage.key(i);
      if (k && k.startsWith("netops.fp.kpihist")) localStorage.removeItem(k);
    }
    localStorage.removeItem(ACTIVE_SCOPE_KEY);
  } catch { /* ignore storage errors */ }
}

// clearSession = tokens + scoped UI state, in one place. logout() and the 401
// refresh-failure path MUST both go through here: the 401 path used to drop
// only the tokens, leaving the kpihist family behind for the next user (M21).
export function clearSession(): void {
  setToken(null);
  setRefresh(null);
  sweepScopedUIState();
}

// sessionTenantKey — a storage-key discriminator derived from the SIGNED
// session token's claims (tenant id, falling back to the subject for the
// cross-tenant platform owner). Decode-only, no verification: the server
// enforces authz; this only namespaces client-side UI state per principal so
// two tenants on a shared browser never share a localStorage key (M21).
export function sessionTenantKey(): string {
  const t = getToken();
  if (!t) return "";
  try {
    const seg = t.split(".")[1] ?? "";
    const b64 = seg.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const c = JSON.parse(atob(pad)) as { tenant?: string; sub?: string };
    return c.tenant || (c.sub ? `u.${c.sub}` : "");
  } catch {
    return "";
  }
}

// (Removed the "view as tenant" switcher. Per-tenant data privacy is now a tenant
// config — "hide from global view" — enforced server-side, not a client view mode.)

// SSO_STATE_KEY holds the browser-side login-CSRF nonce (M20). ssoLoginUrl()
// mints it into sessionStorage right before the full-page redirect to
// /api/auth/sso/login; captureSSORedirect() consumes it (single-use) when the
// callback hands the session back via the URL fragment. sessionStorage on
// purpose: per-tab, survives the redirect round-trip, and an attacker's page
// cannot write it — so a fragment DELIVERED to a victim who never started an
// SSO login (login-CSRF / session fixation) is refused.
export const SSO_STATE_KEY = "netops.ssoState";

function newSSOState(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

// SSO_PENDING_COOKIE is the JS-readable, single-use fallback nonce the backend
// sets ONLY on bookmark / IdP-initiated logins (Okta dashboard tile → the full
// page navigates straight to /api/auth/sso/login, so ssoLoginUrl() never ran to
// arm SSO_STATE_KEY). captureSSORedirect() reads and clears it and requires it
// to equal the `state` echoed in the callback fragment, so the token is still
// bound to a browser that actually hit /sso/login. Kept in sync with
// oidc.go's ssoPendingCookie.
const SSO_PENDING_COOKIE = "netops_sso_pending";

// takeSSOPendingCookie reads the bookmark-login fallback nonce and clears it
// (single-use), matching the backend cookie's Path=/. Returns null when absent.
function takeSSOPendingCookie(): string | null {
  let val: string | null = null;
  try {
    const pref = SSO_PENDING_COOKIE + "=";
    for (const part of document.cookie.split(";")) {
      const c = part.trim();
      if (c.startsWith(pref)) {
        val = decodeURIComponent(c.slice(pref.length));
        break;
      }
    }
    if (val) {
      document.cookie = SSO_PENDING_COOKIE + "=; Path=/; Max-Age=0; SameSite=Lax";
    }
  } catch { /* document.cookie unavailable -> null -> fail closed */ }
  return val || null;
}

// SSO_RETURN_KEY remembers the hash route the user was heading for when an SSO
// login started, so a deep link survives the round trip through the IdP. The
// PATH half is kept by the server (a per-tenant flow is dropped back at
// /t/{slug}); only the fragment, which never reaches a server, needs stashing.
// Per-tab sessionStorage, single-use, and it can only ever restore a relative
// "#/…" route — never an absolute URL, so it cannot become an open redirect.
export const SSO_RETURN_KEY = "netops.ssoReturn";

// stashSSOReturn records the current hash route before an SSO redirect.
function stashSSOReturn(): void {
  try {
    const h = window.location.hash;
    if (/^#\/[A-Za-z0-9]/.test(h)) sessionStorage.setItem(SSO_RETURN_KEY, h);
    else sessionStorage.removeItem(SSO_RETURN_KEY);
  } catch { /* sessionStorage unavailable: the deep link is simply not restored */ }
}

// takeSSOReturn consumes the stashed route, validating it again on the way out
// (a stored value is still untrusted input).
function takeSSOReturn(): string | null {
  try {
    const h = sessionStorage.getItem(SSO_RETURN_KEY);
    sessionStorage.removeItem(SSO_RETURN_KEY);
    return h && /^#\/[A-Za-z0-9][A-Za-z0-9/_?&=.-]*$/.test(h) ? h : null;
  } catch { return null; }
}

// loginLocatorPath reads the per-tenant sign-in path out of the address bar.
// "/t/{slug}" and "/org/{org_id}" only; anything else is not a locator.
export function loginLocatorPath(pathname: string): string | null {
  const m = /^\/(t|org)\/([A-Za-z0-9_-]{1,64})(?:\/|$)/.exec(pathname);
  return m ? `/${m[1]}/${m[2]}` : null;
}

// captureSSORedirect inspects the URL fragment the SSO callback redirects to
// (#token=…&refresh=…&sso=1, or #sso_error=…) and, on success, stores the
// session and clears the fragment. Call once at startup before rendering.
// Returns an error string when the SSO round-trip failed, else null.
//
// M20 (login-CSRF / session fixation): the fragment used to be accepted
// unconditionally — any page that navigated this browser to
// app/#token=<attacker's own session> silently signed the victim into the
// attacker's account (and overwrote a real session). Now the token is accepted
// only when THIS tab initiated the SSO login (pending SSO_STATE_KEY nonce,
// consumed single-use), and — once the backend echoes the nonce back in the
// fragment as `state` — only when it round-tripped unchanged. Fail closed:
// no pending nonce, or a mismatched echo, drops the fragment and stores nothing.
export function captureSSORedirect(): string | null {
  const hash = window.location.hash.replace(/^#/, "");
  if (!hash.includes("token=") && !hash.includes("sso_error=")) return null;
  const p = new URLSearchParams(hash);
  const clear = () => history.replaceState(null, "", window.location.pathname + window.location.search);
  // The nonce is single-use: take it out of storage no matter how we exit.
  let pending: string | null = null;
  try {
    pending = sessionStorage.getItem(SSO_STATE_KEY);
    sessionStorage.removeItem(SSO_STATE_KEY);
  } catch { /* sessionStorage unavailable -> pending stays null -> fail closed */ }
  const err = p.get("sso_error");
  if (err) {
    clear();
    return err;
  }
  const token = p.get("token");
  const refresh = p.get("refresh");
  // Bookmark / IdP-initiated login (Okta dashboard tile): ssoLoginUrl() never
  // ran, so SSO_STATE_KEY is empty. Fall back to the single-use cookie the
  // backend set on /sso/login. An attacker who delivers a #token= fragment to a
  // victim who never hit /sso/login has neither the sessionStorage nonce nor the
  // cookie, so this still fails closed.
  let fromCookie = false;
  if (!pending) {
    const c = takeSSOPendingCookie();
    if (c) {
      pending = c;
      fromCookie = true;
    }
  }
  if (!pending) {
    // Token fragment with no matching login started from this tab: forged or
    // replayed. Drop it (and never overwrite an existing session with it).
    clear();
    return "SSO sign-in was not started from this browser tab — please sign in again.";
  }
  const echoed = p.get("state");
  // Bookmark path: the backend ALWAYS echoes the cookie value as `state`, so
  // require an exact match. SP-initiated path is unchanged (lenient if the
  // backend echoed nothing, exact match when it did).
  const echoMismatch = fromCookie
    ? echoed !== pending
    : (echoed !== null && echoed !== pending);
  if (echoMismatch) {
    clear();
    return "SSO state mismatch — please sign in again.";
  }
  if (token) {
    sweepScopedUIState(); // previous principal's UI state must not leak in (M21)
    setToken(token);
    setRefresh(refresh);
    markFreshLogin();
    clear();
    // Deep link kept: the server already put us back on the tenant's own path,
    // so restoring the stashed hash completes the round trip to the exact page
    // the user asked for. replaceState, not assign — no extra history entry and
    // no reload before React has even mounted.
    const back = takeSSOReturn();
    if (back) {
      try {
        history.replaceState(null, "", window.location.pathname + window.location.search + back);
      } catch { /* sandboxed history: the app just opens at its default route */ }
    }
  }
  return null;
}

// When a refresh is rejected because the server-side SESSION ended (idle /
// absolute / revoked), the backend returns a machine code. We stash it so the
// Login screen can explain WHY the user landed there ("signed out due to
// inactivity"), then the normal clear-and-redirect flow takes over. We never
// retry refresh on these — the session is gone, not the access token.
const SESSION_END_KEY = "netops.sessionEnd";
function setSessionEndCode(code: string) {
  try { sessionStorage.setItem(SESSION_END_KEY, code); } catch { /* ignore */ }
}
export function takeSessionEndMessage(): string | null {
  let code: string | null = null;
  try {
    code = sessionStorage.getItem(SESSION_END_KEY);
    if (code) sessionStorage.removeItem(SESSION_END_KEY);
  } catch { /* ignore */ }
  if (!code) return null;
  switch (code) {
    case "SESSION_IDLE_TIMEOUT": return "You were signed out due to inactivity.";
    case "SESSION_ABSOLUTE_TIMEOUT": return "Your session reached its time limit — please sign in again.";
    case "SESSION_REVOKED": return "Your session was ended — please sign in again.";
    default: return "Your session has expired — please sign in again.";
  }
}

// Single-flight refresh: many requests can 401 at once; only one /refresh runs.
let refreshInFlight: Promise<boolean> | null = null;
// Why the last refresh failed: the server REFUSED it (the session or token is
// gone — sign out) or it never got an answer (network — keep the session and
// let the next activity try again). Only the activity keep-alive reads it; the
// 401 path signs out either way because its own request already failed.
let lastRefreshRejected = false;
async function doRefresh(rt: string): Promise<boolean> {
  lastRefreshRejected = false;
  try {
    const res = await fetch("/api/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: rt }),
    });
    if (!res.ok) {
      lastRefreshRejected = res.status === 401 || res.status === 403;
      // Surface a session-end reason (idle/absolute/revoked) for the Login screen.
      try {
        const err = await res.json();
        if (err && typeof err.code === "string" && err.code.startsWith("SESSION_")) {
          setSessionEndCode(err.code);
        }
      } catch { /* non-JSON error body — ignore */ }
      return false;
    }
    const data = await res.json();
    setToken(data.token);
    setRefresh(data.refresh_token);
    return true;
  } catch {
    return false;
  }
}
function tryRefresh(): Promise<boolean> {
  const rt = getRefresh();
  if (!rt) return Promise.resolve(false);
  if (!refreshInFlight) {
    refreshInFlight = doRefresh(rt).finally(() => {
      refreshInFlight = null;
    });
  }
  return refreshInFlight;
}

// ── Activity keep-alive (2026-10-10) ────────────────────────────────────────
// The server records session ACTIVITY only at /api/auth/refresh (auth.go
// handleRefresh → sessions.Touch), and this client used to refresh only when the
// access token expired and a request came back 401. With the shipped defaults —
// a 1 h access token (ACCESS_TOKEN_TTL) and a 30 min idle timeout — the first
// refresh of every session landed ~1 h in, past the idle window, so an operator
// who had been working the whole hour was signed out "for inactivity" (seen on
// the lab: SESSION_IDLE_EXPIRED exactly an hour apart). Refresh on REAL input
// instead, at most once per ACTIVITY_REFRESH_MS. Background polling never calls
// this, so an unattended screen still idles out exactly as the policy intends.
export const ACTIVITY_REFRESH_MS = 5 * 60 * 1000;
// After a refresh that got no answer, try again on activity this soon.
export const ACTIVITY_RETRY_MS = 30 * 1000;

/** Record one user interaction. Returns the refresh it started, or null when
 *  none was due (or there is no session). Exported for tests. */
export function noteUserActivity(now: number = Date.now()): Promise<boolean> | null {
  if (!getRefresh() || refreshInFlight) return null;
  if (now - lastRefreshAt < ACTIVITY_REFRESH_MS) return null;
  lastRefreshAt = now; // claim the slot: a burst of events makes ONE call
  return tryRefresh().then((ok) => {
    if (ok) return true;
    if (lastRefreshRejected) {
      // The session ended (idle / absolute / revoked) or the token was refused:
      // same exit as the 401 path, and the Login screen shows why.
      clearSession();
      fireAuthChange(false);
    } else {
      lastRefreshAt = now - ACTIVITY_REFRESH_MS + ACTIVITY_RETRY_MS;
    }
    return false;
  });
}

const ACTIVITY_EVENTS = ["pointerdown", "keydown", "wheel", "touchstart"] as const;
/** Listen for operator input while signed in. Returns the remover. */
export function startActivityKeepAlive(): () => void {
  const on = () => { void noteUserActivity(); };
  for (const ev of ACTIVITY_EVENTS) window.addEventListener(ev, on, { capture: true, passive: true });
  return () => {
    for (const ev of ACTIVITY_EVENTS) window.removeEventListener(ev, on, { capture: true });
  };
}

type AuthListener = (signedIn: boolean) => void;
const authListeners = new Set<AuthListener>();
export function onAuthChange(fn: AuthListener): () => void {
  authListeners.add(fn);
  return () => authListeners.delete(fn);
}
function fireAuthChange(signedIn: boolean) {
  for (const fn of authListeners) fn(signedIn);
}

// ---- Active scope (the top-bar Org|Region|Tenant selector) ----------------
// The selected tenant is carried on EVERY API call as X-Acting-Tenant; the
// backend's withActingTenant narrows the caller to that scope IFF it is one the
// principal is bound to (it can only narrow, never widen — server-validated).
// Empty = the caller's default view (home tenant, or cross for the platform
// owner). Persisted so a returning multi-scope user lands where they left off.
const ACTIVE_SCOPE_KEY = "netops.activeScope";
export function getActiveScope(): string {
  try { return localStorage.getItem(ACTIVE_SCOPE_KEY) || ""; } catch { return ""; }
}
export function setActiveScope(tenantId: string) {
  try {
    if (tenantId) localStorage.setItem(ACTIVE_SCOPE_KEY, tenantId);
    else localStorage.removeItem(ACTIVE_SCOPE_KEY);
  } catch { /* ignore storage errors */ }
}


/**
 * Serializes the shared security-finding filter set. Undefined/empty values are
 * DROPPED rather than sent blank, so an unset filter never narrows the server's
 * query by accident; `current` is sent explicitly (true|false) because the
 * current-vs-history toggle is a real, user-visible choice, not a default.
 */
export function secFindingParams(q: SecFindingQuery): string {
  const p = new URLSearchParams();
  if (q.cursor) p.set("cursor", q.cursor);
  if (q.limit !== undefined) p.set("limit", String(q.limit));
  if (q.severity) p.set("severity", q.severity);
  if (q.status) p.set("status", q.status);
  if (q.seam) p.set("seam", q.seam);
  if (q.framework) p.set("framework", q.framework);
  if (q.device) p.set("device", q.device);
  if (q.evidence_class) p.set("evidence_class", q.evidence_class);
  if (q.q) p.set("q", q.q);
  if (q.since) p.set("since", q.since);
  if (q.until) p.set("until", q.until);
  if (q.current !== undefined) p.set("current", q.current ? "true" : "false");
  return p.toString();
}

/** The window event a step-up refusal raises. components/ElevationRequired.tsx listens. */
export const ELEVATION_REQUIRED_EVENT = "elevation:required";
export type ElevationRefusal = { error: string; providers: ElevationProviderRef[] };

/**
 * Reads a step-up refusal out of a 403 body. Returns null for every other 403,
 * so an ordinary permission denial is untouched. Deliberately total: a body that
 * is not JSON, or is JSON of another shape, is simply "not a step-up refusal"
 * rather than an exception thrown from inside an error path.
 */
export function parseElevationRefusal(body: string): ElevationRefusal | null {
  try {
    const j = JSON.parse(body) as { code?: string; error?: string; elevation_providers?: ElevationProviderRef[] };
    if (j?.code !== "ELEVATION_REQUIRED") return null;
    return {
      error: j.error || "Elevated access is required.",
      providers: Array.isArray(j.elevation_providers) ? j.elevation_providers : [],
    };
  } catch {
    return null;
  }
}

/**
 * The headers EVERY call to our api carries: the session token, and the tenant
 * the operator is acting in.
 *
 * ONE PATH, NOT A CONVENTION. `request` below is the way almost everything
 * calls the api, but a download or a text/binary body has to hand-roll its
 * fetch, and each of those used to assemble its own headers. Four of them ended
 * up carrying the token and NOT the acting tenant, which is not a cosmetic
 * difference: the call then reads or writes in the caller's HOME tenant while
 * the list beside it shows the tenant they selected, and for the platform owner
 * — who has no home tenant to fall back to — the server refuses it outright.
 *
 * So there is one builder, and every fetch in this file goes through it. The
 * two exceptions are deliberate and are the auth endpoints themselves (refresh
 * and logout), which are about the session, not about a tenant.
 */
export function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const scope = getActiveScope();
  if (scope && !headers["X-Acting-Tenant"]) headers["X-Acting-Tenant"] = scope;
  return headers;
}

/**
 * A 503 from our api: the server could not serve THIS REQUEST right now, and
 * said when to come back. Tracker 322 — under IO pressure a session write times
 * out and the sign-in is refused, while the same credentials succeed seconds
 * later. That is not a failure to report to the operator as a broken server; it
 * is a delay, and a caller that can usefully wait needs the advertised one.
 *
 * The MESSAGE is byte-identical to every other throw from `request`, so
 * `operatorError()` and every existing `catch` behave exactly as before. Only a
 * caller that asks (`e instanceof ServiceBusyError`) sees the extra half.
 */
export class ServiceBusyError extends Error {
  constructor(message: string, public readonly retryAfterSeconds: number) {
    super(message);
    this.name = "ServiceBusyError";
  }
}

/**
 * A 429 from our api: refused for rate or lockout reasons. Like
 * ServiceBusyError the MESSAGE is byte-identical to every other throw from
 * `request`; the extra half is the advertised Retry-After, UNCAPPED (null when
 * absent or not delta-seconds) — the sign-in form uses it to say how long an
 * account lockout lasts, which is not a spinner and must not be clamped.
 */
export class RateLimitedError extends Error {
  constructor(message: string, public readonly retryAfterSeconds: number | null) {
    super(message);
    this.name = "RateLimitedError";
  }
}

function rawRetryAfterSeconds(res: Response): number | null {
  const raw = (res.headers.get("Retry-After") ?? "").trim();
  if (!/^\d+$/.test(raw)) return null;
  return Number(raw);
}

const RETRY_AFTER_FALLBACK_SECONDS = 3;
// A server under pressure can advertise any delay it likes; a UI that honours it
// literally can sit on a spinner for minutes. The cap is what keeps "retry once
// automatically" a convenience rather than a hang.
const RETRY_AFTER_CAP_SECONDS = 10;

/**
 * The delay a 503 advertised, in seconds, clamped to something a person will
 * wait through. Only the delta-seconds form is honoured: Retry-After may also
 * carry an HTTP-date, our api never sends one, and guessing across a clock skew
 * would be worse than the fallback.
 */
export function retryAfterSecondsFrom(res: Response, fallback = RETRY_AFTER_FALLBACK_SECONDS): number {
  const raw = (res.headers.get("Retry-After") ?? "").trim();
  if (!raw) return fallback;
  const seconds = Number(raw);
  if (!Number.isFinite(seconds) || seconds < 0) return fallback;
  return Math.min(seconds, RETRY_AFTER_CAP_SECONDS);
}

async function request<T>(path: string, init?: RequestInit, retried = false): Promise<T> {
  const token = getToken();
  const headers = authHeaders({
    "Content-Type": "application/json",
    ...((init?.headers as Record<string, string>) ?? {}),
  });

  const res = await fetch(path, { ...init, headers });
  if (res.status === 401) {
    // Access token expired? Trade the refresh token for a fresh one and retry
    // the original request exactly once. Skip for the auth endpoints themselves.
    const isAuthEndpoint = path.startsWith("/api/auth/login") || path.startsWith("/api/auth/refresh");
    if (!retried && !isAuthEndpoint && getRefresh()) {
      if (await tryRefresh()) return request<T>(path, init, true);
    }
    // Refresh unavailable/failed — clear and notify so App swaps to Login.
    // clearSession (not bare setToken/setRefresh): this path must sweep the
    // same per-scope UI state logout sweeps, or the kpihist family survives
    // an expired session on a shared browser (M21).
    if (token || getRefresh()) {
      clearSession();
      fireAuthChange(false);
    }
    const text = await res.text().catch(() => "");
    throw new Error(`401 Unauthorized: ${text || "please sign in"}`);
  }
  if (!res.ok) return failedResponse(res);
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

// failedResponse turns a non-OK response into the error request() has always
// thrown — shared with the Iris stream reader (aiAskStream) so a refusal reads
// the same on both paths (403 step-up event, 503 ServiceBusyError, envelope).
async function failedResponse(res: Response): Promise<never> {
  {
    const text = await res.text().catch(() => "");
    // STEP-UP refusal. An elevated-only action refused for a standing session
    // comes back NAMED — it says which identity provider grants the access —
    // and that is the whole point: a generic 403 leaves an operator stuck
    // mid-incident with nothing to act on. Raise it as an app-wide event so the
    // shell can offer the button, and still throw so the caller's own error
    // handling is unchanged.
    if (res.status === 403) {
      const refusal = parseElevationRefusal(text);
      if (refusal) {
        window.dispatchEvent(new CustomEvent<ElevationRefusal>(ELEVATION_REQUIRED_EVENT, { detail: refusal }));
        throw new Error(refusal.error);
      }
    }
    if (res.status === 409) {
      const needed = parseDeviceLoginNeeded(text);
      if (needed) throw needed;
    }
    // BUSY, not broken (tracker 322). Typed so a caller that can retry does not
    // have to re-parse the envelope to find the delay; the message is unchanged,
    // so a caller that does not care is unaffected.
    if (res.status === 503) {
      throw new ServiceBusyError(`${res.status} ${res.statusText}: ${text}`, retryAfterSecondsFrom(res));
    }
    if (res.status === 429) {
      throw new RateLimitedError(`${res.status} ${res.statusText}: ${text}`, rawRetryAfterSeconds(res));
    }
    throw new Error(`${res.status} ${res.statusText}: ${text}`);
  }
}

/** The stream ended without an answer (a proxy cut it, the network dropped). */
export class StreamBrokenError extends Error {}

/**
 * authedFetch — an authenticated fetch for callers that need the raw Response
 * (a streamed body): the device SSH console's HTTPS-streaming fallback. It
 * sends the bearer header and the acting scope (unless the caller pins its
 * own X-Acting-Tenant), never caches, and refreshes an expired access token
 * once, exactly like request(). The session JWT never enters a URL.
 */
export async function authedFetch(
  path: string,
  init: { method?: string; body?: string; headers?: Record<string, string>; signal?: AbortSignal; keepalive?: boolean } = {},
  retried = false,
): Promise<Response> {
  const res = await fetch(path, { ...init, headers: authHeaders(init.headers ?? {}), cache: "no-store" });
  if (res.status === 401 && !retried && getRefresh() && (await tryRefresh())) return authedFetch(path, init, true);
  return res;
}

/** One Iris progress event from the /api/ai/ask stream (closed vocabulary). */
export interface IrisStreamEvent {
  type: string;
  tool?: string;
  outcome?: string;
}

/**
 * aiAskStream asks Iris with `Accept: text/event-stream` (tracker 337 N-E2):
 * onEvent receives the progress, the promise resolves to the SAME answer
 * aiAsk returns. A server that answers JSON (older build, a refusal before the
 * answer started) is read as JSON; an `error` event throws the error aiAsk
 * would have thrown; a stream that ends without an answer throws
 * StreamBrokenError so the caller can fall back to aiAsk once.
 */
async function aiAskStream(
  question: string,
  context: Record<string, string> | undefined,
  conversationId: string | undefined,
  onEvent: (e: IrisStreamEvent) => void,
  signal?: AbortSignal,
  retried = false,
): Promise<AiAnswer> {
  const body = JSON.stringify(conversationId ? { question, context, conversation_id: conversationId } : { question, context });
  const res = await fetch("/api/ai/ask", {
    method: "POST",
    body,
    signal,
    headers: authHeaders({ "Content-Type": "application/json", Accept: "text/event-stream" }),
  });
  if (res.status === 401 && !retried && getRefresh() && (await tryRefresh())) {
    return aiAskStream(question, context, conversationId, onEvent, signal, true);
  }
  if (res.status === 401) return request<AiAnswer>("/api/ai/ask", { method: "POST", body }, true); // the session flow request() owns
  if (!res.ok) return failedResponse(res);
  const ct = res.headers.get("Content-Type") ?? "";
  if (!ct.startsWith("text/event-stream") || !res.body) return res.json() as Promise<AiAnswer>;
  const { readSSE } = await import("../iris/sse");
  for await (const msg of readSSE(res.body)) {
    if (msg.event === "answer") return JSON.parse(msg.data) as AiAnswer;
    if (msg.event === "error") {
      let status = 502;
      let text = msg.data;
      try {
        const e = JSON.parse(msg.data) as { error?: string; status?: number };
        status = typeof e.status === "number" ? e.status : 502;
        text = JSON.stringify({ error: e.error ?? "" });
      } catch {
        /* keep the raw data as the envelope text */
      }
      throw new Error(`${status} ${status === 500 ? "Internal Server Error" : "Bad Gateway"}: ${text}`);
    }
    if (msg.event === "done") break;
    try {
      const ev = JSON.parse(msg.data) as IrisStreamEvent;
      if (ev && typeof ev.type === "string") onEvent({ type: ev.type, tool: ev.tool, outcome: ev.outcome });
    } catch {
      /* a malformed progress event is skipped, never fatal */
    }
  }
  throw new StreamBrokenError("the answer stream ended before the answer");
}

// ---- auth types ----
export type AuthUser = {
  // id = the internal PRINCIPAL ID (tracker 300). This is what the API, the
  // audit trail and every /api/users mutation key on. `username` is a DISPLAY
  // handle: for a federated account it is an opaque `fed_…` string that must
  // never be rendered (use display_name, else email).
  id?: string;
  // identity_status = bound | unresolved | ambiguous (owner Decision 2,
  // 2026-09-13). `unresolved` is a pre-migration federated account whose identity
  // could not be established offline; `ambiguous` needs a human.
  identity_status?: string;
  username: string;
  role: string;
  tenant_id?: string;
  // platform_admin = the cross-tenant platform owner. Gates infra-stack
  // monitoring + platform-wide admin in the UI. Mirrors the backend rule.
  platform_admin?: boolean;
  grafana_enabled?: boolean;
  // org_id = the organization the caller belongs to (its tenant's org; Global
  // for the platform owner).
  org_id?: string;
  // PBAC: the scopes the principal may act in — feeds the top-bar scope selector.
  // all_tenants=true ⇒ platform owner (reaches every tenant).
  accessible_tenants?: string[];
  all_tenants?: boolean;
  org_admin_of?: string[];
  // auth_source = how the account authenticates: local | oidc | saml | ldap |
  // tacacs. Only local accounts can change their password in-app (federated
  // passwords live at the IdP). Empty/undefined = legacy local account.
  auth_source?: string;
  last_login_at?: string;
  // Administratively-configured default landing route (tenant default → platform
  // default). The SPA applies it on a fresh open if it resolves to an accessible leaf.
  default_landing?: string;
};
export type LoginResponse = { token: string; refresh_token?: string; expires_in?: number; user: AuthUser };

// auditParams drops what is not set: a blank filter would be refused by name.
function auditParams(q: AuditQuery): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v) p.set(k, v);
  return p.toString();
}

// downloadResponse turns a fetch Response body into a browser file download.
async function downloadResponse(res: Response, filename: string): Promise<void> {
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// reportFileNameFrom pulls the server's chosen filename out of a
// Content-Disposition header. The SERVER names a usage report — it encodes the
// period and the scope — so the client uses that name rather than inventing a
// second convention that could disagree with what the file says inside.
function reportFileNameFrom(header: string | null): string | null {
  if (!header) return null;
  const m = /filename="?([^";]+)"?/i.exec(header);
  if (!m) return null;
  // Path separators are stripped: a filename is a leaf name, and a header is
  // remote input like any other.
  const name = m[1].trim().replace(/[/\\]/g, "-");
  return name.length > 0 && name.length <= 200 ? name : null;
}

export interface CloudIngestionSource {
  source_type: string;
  status: string;
  volume?: number;
  last_seen_iso?: string;
  capability?: "available" | "planned";
  // Poller-reported error context (Wave 2 #4): when status is
  // permission_denied/misconfigured, what failed and since when.
  detail?: string;
  since_iso?: string;
}

// Provenance of each inventory source file, measured by the backend from the
// live-poller collection stamp (cloud/provider.go ConnectorInfo). Drives the
// data-mode badge: "live" only when the poller actually wrote the inventory.
export interface CloudConnectorInfo {
  provider: string;
  account_id: string;
  kind: "live" | "fixture";
  collected_at?: string;
  resource_count: number;
}

// Live per-app health/traffic enrichment served alongside the app inventory —
// measured from provider status checks, probe outcomes and flow bytes.
export interface CloudAppLive {
  health?: string;
  health_basis?: string;
  traffic_bytes?: number;
}

// ---- Cloud Connectors (onboarding wizard, backlog Wave 1 #3) ----
// Trust-metadata projections of the done 7-step connector API — NEVER a secret.
// Mirrors src/backend/cloud_connectors_handlers.go + cloudconn/*.go.
// CloudProvider is an OPEN token (Wave 5 #17 extensibility): the provider set
// comes from the backend registry via /api/cloud/providers, and the frontend
// resolves display metadata through pages/appobs/providers.tsx — so a newly
// registered provider needs no type edit here. "aws" | "azure" | "gcp" today.
export type CloudProvider = string;
export type CloudAuthMethod =
  | "workload_identity_federation"
  | "cloud_role"
  | "certificate"
  | "client_secret"
  | "static_key"
  | "admin_password";
// Connector lifecycle (cloudconn/connection.go). "" only pre-create.
export type CloudLifecycleState =
  | "DRAFT" | "DEPLOYING" | "VALIDATING" | "ACTIVE" | "DEGRADED"
  | "REAUTHORIZATION_REQUIRED" | "DISABLED" | "REVOKED" | "DELETING" | "";

export interface CloudScope {
  type: string;                 // account|subscription|project|region|vpc|…
  ref: string;                  // provider-native id
  display?: string;
  regions?: string[];
  discovered?: boolean;
}
export interface CloudCapability {
  key: string; title: string; apis: string[]; permissions: string[];
  read_only: boolean; data_collected: string; rca_value: string;
}
export interface CloudCapabilityPack {
  id: string; version: string; provider: CloudProvider; title: string;
  summary: string; read_only: boolean; capabilities: CloudCapability[];
}
export interface CloudProviderMethod {
  method: CloudAuthMethod; rank: number;
  federated: boolean; legacy: boolean; recommended: boolean;
}
export interface CloudProviderCatalogEntry {
  provider: CloudProvider;
  display_name?: string;
  short_label?: string;
  setup_doc_key?: string;
  has_flow_logs?: boolean;
  has_health_lane?: boolean;
  methods: CloudProviderMethod[];
  scope_types: string[];
  org_scope_types?: string[];   // org-level anchor kinds (Wave 5 #17)
  member_scope_type?: string;   // what org enumeration yields
  capability_packs: CloudCapabilityPack[];
}
// Org-level (multi-account) enrollment anchor — non-secret deployment metadata.
export interface CloudOrgScope {
  type: string;           // org | ou | mgmt_group | folder
  ref: string;            // org / management-group / folder id
  role_template?: string; // member-account role name (default correlix-observer)
}
export interface CloudConnHealth { state: string; detail?: string; checked?: string; }
export interface CloudConnFinding {
  severity: "error" | "warning" | "info";
  code: string; message: string; remediation?: string;
}
export interface CloudConnValidation { ok: boolean; findings: CloudConnFinding[] | null; }
export interface CloudConnIdentity {
  role_arn?: string; external_id?: string; azure_tenant_id?: string; client_id?: string;
  audience?: string; issuer?: string; federated_subject?: string; cert_thumbprint?: string;
  project_number?: string; workload_pool?: string; workload_provider?: string;
  service_account?: string; has_legacy_secret: boolean; legacy_key_hint?: string;
  org?: CloudOrgScope | null;
}
export interface CloudConnectorView {
  id: string; provider: CloudProvider; display_name: string;
  auth_method: CloudAuthMethod | ""; auth_federated: boolean; auth_legacy: boolean;
  capability_pack: string; state: CloudLifecycleState; collecting: boolean;
  identity: CloudConnIdentity; scopes: CloudScope[] | null;
  identity_health: CloudConnHealth; telemetry_health: CloudConnHealth;
  last_validation: CloudConnValidation; version: number;
  created_at: string; updated_at: string;
}
export interface CloudSetupArtifact { kind: string; title: string; format: string; content: string; }
export interface CloudSetupBundle {
  provider: CloudProvider; method: CloudAuthMethod; summary: string;
  steps: string[]; artifacts: CloudSetupArtifact[];
}
// The live validate result: pure config findings + the LIVE trust-proof marker
// ("ok" | "deferred" | "failed") from the Identity Broker exchange.
export interface CloudConnValidateResult {
  connector: CloudConnectorView;
  validation: CloudConnValidation;
  live_check: "ok" | "deferred" | "failed" | string;
}
// The identity-trust fields the operator supplies on the auth step. The TENANT and
// the ExternalId are NEVER set here — the backend stamps the owner from the token
// and mints the ExternalId itself (confused-deputy protection).
export interface CloudAuthInput {
  method: CloudAuthMethod;
  role_arn?: string;
  azure_tenant_id?: string; client_id?: string; audience?: string;
  issuer?: string; federated_subject?: string; cert_thumbprint?: string;
  project_number?: string; workload_pool?: string; workload_provider?: string;
  service_account?: string;
}

const ccnPath = (id: string, action = ""): string =>
  `/api/cloud/connectors/${encodeURIComponent(id)}${action ? "/" + action : ""}`;


// ---- BGP Operations (item 10, 2026-08-25) ----------------------------------
export type BgpWatchEntry = { resource: string; kind: "prefix" | "asn"; note: string; added_by: string; created_at: string };
export type BgpRoutingStatus = {
  announced?: boolean;
  last_seen?: { origin?: string; prefix?: string; time?: string };
  visibility?: {
    v4?: { total_ris_peers?: number; ris_peers_seeing?: number };
    v6?: { total_ris_peers?: number; ris_peers_seeing?: number };
  };
  observed_neighbours?: number;
};
export type BgpRpki = { status?: string; validating_roas?: { origin?: string; prefix?: string; max_length?: number; validity?: string }[] };
export type BgpPaths = { rrcs?: { rrc?: string; location?: string; peers?: { asn_origin?: string; as_path?: string; last_updated?: string }[] }[] };
export type BgpStatusResp = {
  resource: string; kind: "prefix" | "asn";
  routing_status?: BgpRoutingStatus; routing_status_error?: string;
  rpki?: BgpRpki; rpki_origin?: string; rpki_error?: string;
  paths?: BgpPaths; paths_error?: string;
};
export type BgpUpdatesResp = {
  resource: string;
  updates: { updates?: { type?: string; timestamp?: string; attrs?: { path?: number[]; source_id?: string } }[]; nr_updates?: number };
};

// ---- BGP depth (item 10 completion: RPKI · ASPA · geofeed · graph · feed) ---
// Wire shapes of the internal/bgpdepth endpoints. Every one of these panels can
// come back "we could not determine this" and SAYS so in its own field — the UI
// renders the gap, never a blank that reads as "fine".

/** The four states the API promises. `unavailable` = the lookup failed; it is
 *  NOT a verdict and must never be rendered as one. */
export type BgpRpkiState = "valid" | "invalid" | "unknown" | "unavailable";

export type BgpRpkiRoa = { origin: string; prefix: string; max_length: number; validity: string };

export type BgpRpkiResult = {
  prefix: string;
  origin?: string;
  state: BgpRpkiState;
  /** Present on invalid: "origin_as" | "max_length". */
  reason?: string;
  validator?: string;
  roas?: BgpRpkiRoa[];
  fetched_at: string;
  error?: string;
};

export type BgpRpkiResp = {
  results: BgpRpkiResult[];
  /** true when the sweep came from the caller's watchlist rather than ?resource. */
  from_watchlist: boolean;
  truncated: boolean;
  max_prefixes: number;
};

/** ASPA has NO public per-ASN source (verified 2026-09-02), so the default
 *  answer is configured:false with an explanation — never a fabricated verdict. */
export type BgpAspaStatus = { configured: boolean; host?: string; reason: string; how_to?: string };
export type BgpAspaRecord = {
  customer_asn: number;
  providers: { asn: number; afi?: string }[];
  found: boolean;
  source: string;
  fetched_at: string;
  truncated?: boolean;
};
export type BgpAspaResp = { resource: string; status: BgpAspaStatus; aspa?: BgpAspaRecord; error?: string };

export type BgpGeofeedEntry = { prefix: string; country?: string; region?: string; city?: string; postal?: string };
export type BgpGeofeedResp = {
  resource: string;
  published: boolean;
  source_url?: string;
  entries: BgpGeofeedEntry[];
  rows_scanned: number;
  rows_kept: number;
  rows_dropped: number;
  truncated: boolean;
  fetched_at: string;
  error?: string;
  note?: string;
};

export type BgpGraphNode = {
  asn: number; name?: string; depth: number;
  origin?: boolean; tenant?: boolean; vantage?: boolean; paths: number;
};
/** peers = how many observed collector paths traverse this adjacency. It is an
 *  observation count, NOT a capacity — the link width means "how many vantage
 *  points agree", nothing about bandwidth. */
export type BgpGraphEdge = { from: number; to: number; peers: number };
export type BgpAsPathGraph = {
  prefix: string;
  nodes: BgpGraphNode[];
  edges: BgpGraphEdge[];
  origins: number[];
  paths: number;
  paths_seen: number;
  max_edges: number;
  edges_capped: boolean;
  nodes_capped: boolean;
  source: "bgp-state" | "looking-glass" | string;
  fetched_at: string;
  error?: string;
};

export type BgpFeedUpdate = {
  seq: number; time: string; type: "A" | "W" | string;
  resource: string; prefix: string; peer: string; path?: number[]; origin?: number;
};
export type BgpFeedStatus = {
  enabled: boolean; polling?: boolean; capped?: boolean;
  resources?: string[]; buffered?: number; written?: number; dropped?: number;
  ring_size: number; interval?: string; producer: string; note?: string; now?: string;
};
export type BgpFeedResp = {
  updates: BgpFeedUpdate[];
  next?: number;
  gap?: boolean;
  status: BgpFeedStatus;
  metrics?: Record<string, number>;
};

// ---- BGP alerting · incident classes · bogons (tracker #1/#5/#10) ----------
// Wire shapes of internal/bgpwatch. Two honesty rules run through all of them
// and the UI must preserve both:
//   * "unknown" is NOT "none". An unmeasured prefix is an ABSENT measurement,
//     never a clean one, and must never render green.
//   * with FEATURE_BGP_ALERTS off, `status.enabled` is false and `status.note`
//     explains it — an empty alert list is "not evaluated", not "all clear".

/** The closed incident vocabulary the API promises. */
export type BgpIncidentClass =
  | "none" | "unknown" | "visibility_loss" | "origin_change"
  | "rpki_invalid" | "route_leak" | "bogon";

export type BgpBogonEntry = { block: string; reason: string; rfc?: string; why: string };

/** WHY a class was asserted, in the operator's terms. `vantages` are the
 *  collector peers that AGREE — the corroboration a path-derived verdict needs. */
export type BgpIncidentEvidence = {
  vantages?: string[];
  paths?: number[][];
  detail: string;
  origins?: Record<string, number>;
  bogon?: BgpBogonEntry;
  peers_seeing?: number;
  peers_total?: number;
};

/** One prefix's remembered origin. It is what a fully propagated origin change
 *  is detected against, and what an operator moves after a legitimate
 *  re-homing. `source` is "first_observation" (recorded from the first
 *  corroborated measurement; confirmed by nobody) or "operator_accepted". */
export type BgpOriginBaseline = {
  prefix: string;
  origins: number[];
  source: "first_observation" | "operator_accepted";
  /** Distinct collector peers that corroborated the set when it was recorded.
   *  0 on an accepted row: a decision is not a measurement. */
  vantages: number;
  first_seen: string;
  updated_at: string;
  updated_by?: string;
};

export type BgpIncident = {
  prefix: string;
  class: BgpIncidentClass;
  also?: BgpIncidentClass[];
  severity: string;
  summary: string;
  evidence: BgpIncidentEvidence;
  /** true when the baseline came from THIS pass's own observation: nothing was
   *  declared and no baseline row is stored for the prefix yet, so only a
   *  minority unexpected origin is detectable. It is FALSE once a baseline is
   *  recorded, because the comparison is then against an earlier pass and a
   *  fully propagated origin change IS detected. `baseline_note` says
   *  what that costs and the UI has to show it. */
  learned_origin?: boolean;
  /** Where the origin baseline came from and what the check therefore cannot
   *  see. Set whenever no origin was declared; blank means it was declared. */
  baseline_note?: string;
  /** The STORED origin baseline this verdict was judged against, when one is
   *  recorded. Absent means the prefix has no baseline row, which is a first
   *  observation, not a clean comparison. */
  origin_baseline?: BgpOriginBaseline;
  /** A class that ALMOST fired but lacked corroboration. Shown, never hidden. */
  corroboration_shortfall?: string;
  first_seen: string;
  last_seen: string;
  /** When the CURRENT class started (resets when the class changes). */
  since: string;
  error?: string;
};

export type BgpAlert = {
  id: string;
  rule: string;
  severity: string;
  resource: string;
  class: BgpIncidentClass;
  summary: string;
  detail?: string;
  labels?: Record<string, string>;
  fired_at: string;
  resolved?: boolean;
  resolved_at?: string;
};

export type BgpAlertStatus = {
  enabled: boolean;
  interval?: string;
  cooldown?: string;
  evidence_topic?: string;
  last_run?: string;
  runs?: number;
  last_error?: string;
  peer_rule_enabled?: boolean;
  notify_wired?: boolean;
  evidence_wired?: boolean;
  note?: string;
};

export type BgpAlertsResp = {
  alerts: BgpAlert[];
  incidents: BgpIncident[];
  classes: BgpIncidentClass[];
  status: BgpAlertStatus;
  metrics?: Record<string, number>;
};

/** ASNs travel as STRINGS ("AS64500") so the operator's notation survives the
 *  round trip; the backend parses every one at its boundary. */
export type BgpAlertPolicyConfig = {
  expected_origins?: string[];
  upstreams?: string[];
  min_visibility?: number;
  min_vantages?: number;
};
export type BgpAlertPolicy = {
  default: BgpAlertPolicyConfig;
  prefixes?: Record<string, BgpAlertPolicyConfig>;
};
export type BgpAlertConfigResp = {
  config: BgpAlertPolicy;
  defaults: { min_visibility: number; min_vantages: number; max_prefixes: number; max_asns_per_set: number };
  updated_by?: string;
  updated_at?: string;
  note?: string;
};

export type BgpBogonSighting = {
  prefix: string;
  entry: BgpBogonEntry;
  source: string;
  peer?: string;
  origin?: number;
  first_seen: string;
  last_seen: string;
  count: number;
};
export type BgpBogonFeedStatus = {
  enabled: boolean;
  url?: string;
  entries: number;
  fetched_at?: string;
  error?: string;
  note?: string;
};
export type BgpBogonsResp = {
  sightings: BgpBogonSighting[];
  set: { source: string; date: string; blocks: number; note: string };
  feed: BgpBogonFeedStatus;
  note?: string;
};

// ---- BMP receiver (internal/bmp) — the Peers tab's first source ------------
// The receiver REPORTS ONLY WHAT A ROUTER SENT IT. `coverage` is the honesty
// block: with no session up, an empty list means "nothing is exporting to us",
// never "your peers are fine".
export type BgpBmpPeer = {
  address: string;
  as: number;
  bgp_id?: string;
  rib: string;
  /** "up" | "down" | "unknown" — unknown means no Peer Up/Down was ever seen,
   *  so an assumed state is never shown as a measured one. */
  state: string;
  changed_at?: string;
  down_reason?: string;
  announced_prefixes: number;
  withdrawn_prefixes: number;
};
export type BgpBmpSession = {
  id: string;
  device_id: string;
  remote_addr: string;
  router?: string;
  router_descr?: string;
  state: string; // "up" | "closed"
  opened_at: string;
  closed_at?: string;
  close_reason?: string;
  peers: BgpBmpPeer[];
  peers_partial: boolean;
  messages: Record<string, number>;
  updates_held: number;
  updates_dropped: number;
  parse_errors: number;
  unsupported_elements: number;
};
export type BgpBmpCoverage = {
  receiver_enabled: boolean;
  sessions_up: number;
  complete: boolean;
  notes: string[];
};
export type BgpBmpSessionsResp = {
  sessions: BgpBmpSession[];
  count: number;
  coverage: BgpBmpCoverage;
};

/** The watchlist response carries the incident class per watched prefix, so the
 *  Prefixes view and the pager read the same verdict. `incidents_note` is the
 *  honest stand-in when the evaluator is off. */
export type BgpWatchlistResp = {
  watchlist: BgpWatchEntry[];
  incidents?: Record<string, BgpIncident>;
  incidents_note?: string;
  incidents_status?: BgpAlertStatus;
};

// ---- Telemetry coverage / parser stats (parser programme A6) ---------------
// Three endpoints, exactly as contracted — nothing invented beyond them.
//   GET  /api/admin/parser/stats                          (platform admin only)
//   GET  /api/telemetry/unrecognized?days&limit&lane      (tenant-scoped)
//   POST /api/telemetry/unrecognized/{template_id}/propose(tenant, alerts:write)
// The propose call returns a DRAFT catalog row generated deterministically from
// the template — there is NO model in this path, and the UI applies nothing.
export type ParserLane = "syslog" | "trap" | "port";
export type ParserFidelity = "code" | "doc_claimed" | "lab_validated" | "live_validated";

export type ParserRuleStat = {
  rule_id: string;
  lane: ParserLane;
  kind: string;
  fidelity: ParserFidelity;
  hits: number;
  shadow: boolean;
};

export type ParserStats = {
  parser_rev: string;
  rules_hash: string;
  generated_at: string;
  // null = no admitted lines in the window yet. NEVER coerce it to 0 — "no data"
  // and "0% promoted" are different facts (honest-empty rule).
  promotion_rate: number | null;
  window_lines: number;
  prefilter: { passed: number; rejected: number; high_severity_skipped?: number };
  generic_fallback: { syslog: number; trap: number };
  rules: ParserRuleStat[];
  // The per-vendor scorecard. Optional: an API older than this page has none.
  vendors?: VendorScore[];
};

// One vendor on one lane. `live` null = no reading was available, which is a
// different fact from { total: 0 } = a reading with no lines (honest-empty rule).
export type VendorLaneStats = {
  grammars: number;
  mib_nodes: number;
  mibs: number;
  trap_definitions: number;
  fixtures: number;
  rules: Record<string, number>;
  live: { total: number; read: number } | null;
};

export type VendorScore = {
  vendor: string;
  display_name: string;
  standard?: boolean;
  unidentified?: boolean;
  lanes: { syslog: VendorLaneStats; snmptrap: VendorLaneStats };
};

export type UnrecognizedItem = {
  template_id: string;
  // Masked template text with <*> wildcards. Rendered as ESCAPED text in a mono
  // cell — never as markup (§15 LLM02 applies to any untrusted string).
  template: string;
  count: number;
  devices: number;
  severity_max: number;
  first_seen: string;
  last_seen: string;
  sample: string;
  appname?: string;
  mnemonic?: string;
};

export type UnrecognizedPage = {
  generated_at: string;
  days: number;
  items: UnrecognizedItem[];
  total: number;
  // Honest state carried by the backend, e.g. "mining not yet run" or
  // "no unrecognized lines in window". Rendered verbatim, never swallowed.
  note?: string;
};

export type CatalogProposal = {
  proposal_id: string;
  status: "drafted";
  catalog_row: string; // YAML text — shown read-only, copied, never executed
  fixture: string;
};

export type UnrecognizedQuery = { days?: number; limit?: number; lane?: "syslog" | "trap" };

/** Query string for the unrecognized-shapes endpoint. Only the three contracted
 *  params are ever sent; everything goes through URLSearchParams. */
export function unrecognizedParams(q: UnrecognizedQuery = {}): string {
  const p = new URLSearchParams();
  if (q.days !== undefined) p.set("days", String(q.days));
  if (q.limit !== undefined) p.set("limit", String(q.limit));
  if (q.lane) p.set("lane", q.lane);
  return p.toString();
}

// ---------- Configuration backup, versions & drift (FEATURE_CONFIG_BACKUP) ---
// Device running-configuration capture, version history, golden-baseline
// comparison and fleet drift. Two standing rules for every consumer:
//  · Config TEXT is device-authored and therefore UNTRUSTED (§3 zero trust).
//    It is redacted server-side but must still be rendered as ESCAPED React
//    text — never through innerHTML/dangerouslySetInnerHTML or any HTML sink.
//  · Tenant isolation (§3a) is a SERVER guarantee: no call here sends a tenant
//    and none offers a cross-tenant path.
// The whole family is dormant unless the backend feature flag is on; a 404/501
// is the "not enabled" answer, not a failure (see classifyError in pages/config).

/** A VERSION's timeline verdict (what this capture was, versus the one before
 *  it and the golden). "unknown" = a failed capture. Not the device's sync. */
export type ConfigDrift = "in_sync" | "changed" | "drifted" | "unknown";

/** The device's SYNC verdict (owner 2026-12-02): is the running configuration
 *  the golden one? `changed` is never a sync state. "unknown" carries a reason
 *  (last_error) and is an absence of assessment, never "clean". */
export type SyncState = "in_sync" | "drifted" | "no_baseline" | "unknown";

export type ConfigVersion = {
  sha: string;
  captured_at: string;
  size_bytes: number;
  status: "ok" | "failed";
  error?: string;
  golden: boolean;
  /** The golden mark was set automatically from the device's first backup, not
   *  chosen by an operator. Only ever true on the golden row. */
  golden_auto?: boolean;
  drift: ConfigDrift;
  added?: number;
  removed?: number;
};

/** Newest first. `next_cursor` is reserved by the contract (always null today). */
export type ConfigVersionsPage = {
  device_id: string;
  items: ConfigVersion[];
  golden_sha: string | null;
  /** True when golden_sha was set automatically (see ConfigVersion.golden_auto). */
  golden_auto?: boolean;
  next_cursor: string | null;
};

export type ConfigText = {
  device_id: string;
  sha: string;
  captured_at: string;
  size_bytes: number;
  golden: boolean;
  golden_auto?: boolean;
  /** Redacted server-side; still untrusted. Render as escaped text ONLY. */
  text: string;
};

export type ConfigDiffResult = {
  device_id: string;
  from: string;
  to: string;
  added: number;
  removed: number;
  /** Unified diff body. Untrusted text — render escaped, line by line. */
  unified: string;
  truncated: boolean;
};

export type ConfigBackupJob = { job_id: string; status: string };
/** A manual choice: golden_auto is always false — it replaces an auto baseline. */
export type ConfigGoldenResult = { device_id: string; golden_sha: string; golden_auto?: boolean };

export type ConfigStatus = {
  device_id: string;
  /** The SYNC verdict (SyncState); untrusted — coerce with syncOf(). */
  state: string;
  last_capture_at?: string;
  last_sha?: string;
  golden_sha?: string | null;
  /** The reason the verdict is unknown (a failed check or capture). */
  last_error?: string;
  next_scheduled_at?: string;
  /** True while a BACKUP of this device is in flight ("Back up now" polls it). */
  capturing?: boolean;
  /** True while a SYNC CHECK of this device is in flight ("Sync now" polls it). */
  checking?: boolean;
  /** When the verdict was last computed (a check or a backup). */
  last_checked_at?: string | null;
  /** The last full comparison that found the device in sync. */
  last_verified_at?: string | null;
  /** scheduled | manual:<principal> | hint:<source> | the backup's trigger. */
  checked_by?: string;
  /** "check" (read-only, nothing stored) or "backup". */
  check_method?: string;
  /** When the device entered "drifted"; null otherwise. */
  drift_since?: string | null;
  /** A golden-vs-observed diff can be shown (configSyncDiff). */
  diff_available?: boolean;
};

/** GET /api/devices/{id}/config/sync/diff — golden (from) vs observed (to). */
export type ConfigSyncDiff = ConfigDiffResult & { observed_at?: string };

/** GET/PUT /api/config/sync-settings — platform-wide; write is platform owner only. */
export type ConfigSyncSettings = {
  cadence_minutes: number;
  allowed: number[];
  can_edit: boolean;
  updated_by?: string;
  updated_at?: string | null;
};

export type ConfigDriftRow = ConfigStatus & { device_name: string };

/** Where the login a backup would use comes from (resolution order). */
export type BackupLoginSource = "tenant" | "platform" | "install" | "none";

/** GET/PUT/DELETE /api/config/backup-login — never carries a secret. */
export type BackupLoginView = {
  /** "tenant": this workspace's own login; "platform": the platform default. */
  scope: "tenant" | "platform";
  login: {
    configured: boolean;
    username?: string;
    method?: "password" | "key" | "key+password";
    updated_at?: string;
    updated_by?: string;
  };
  effective: BackupLoginSource;
  can_edit: boolean;
  where: string;
};

/** The write body. Empty secrets on an update keep the stored ones. */
export type BackupLoginInput = {
  username: string;
  password?: string;
  private_key?: string;
  passphrase?: string;
};

/** How a workspace's people sign in to devices: GET/PUT /api/config/device-signin. */
export type DeviceSignInMode = "ask" | "session" | "saved";
/** The saved account captures use: a separate one, or the workspace's device login. */
export type CaptureAccount = "capture" | "device";
/** Where a device's saved SSH key stands: none saved, not confirmed, confirmed once but changed since, confirmed. */
export type DeviceKeyState = "none" | "unconfirmed" | "changed" | "confirmed";
export type DeviceKeyRow = {
  id: string; name: string; address: string; fingerprint: string; state: DeviceKeyState;
  confirmed_by?: string; confirmed_at?: string;
};
export type DeviceKeysView = {
  workspace: boolean; can_edit: boolean; counts: Partial<Record<DeviceKeyState, number>>;
  /** How many devices fit the filter; `devices` holds at most the first 500. */
  matching: number; devices: DeviceKeyRow[];
};
export type DeviceSignInView = {
  mode: DeviceSignInMode;
  capture_account: CaptureAccount;
  updated_at?: string;
  updated_by?: string;
  /** false in the platform views: there is no workspace to set it for. */
  workspace: boolean;
  can_edit: boolean;
};

/** GET/DELETE /api/devices/{id}/device-login: about the caller's own session. */
export type DeviceLoginState = {
  /** A login typed now is kept in memory until the user signs out. */
  once_per_session: boolean;
  username?: string;
};

export type ConfigDriftPage = {
  items: ConfigDriftRow[];
  next_cursor: string | null;
  total: number;
};

export type ConfigDriftQuery = { state?: string; cursor?: string; limit?: number };

/** ConfigDriftQuery → query string. Only the three contracted params are ever
 *  sent, and everything goes through URLSearchParams (no hand-built URLs). */
export function configDriftParams(q: ConfigDriftQuery = {}): string {
  const p = new URLSearchParams();
  if (q.state) p.set("state", q.state);
  if (q.cursor) p.set("cursor", q.cursor);
  if (q.limit !== undefined) p.set("limit", String(q.limit));
  return p.toString();
}

// ---------- Packet capture (FEATURE_PACKET_CAPTURE) -------------------------
// On-demand, strictly bounded tcpdump-style capture on ONE device interface.
// Standing rules for every consumer of this family:
//  · The capture is a WEAPON if unbounded, so the contract is bounded at both
//    ends: duration 1-60 s, 1-10 000 packets. The client pre-validates to give
//    an honest inline reason; the SERVER is the authority and answers 400.
//  · The BPF filter is operator-authored text that reaches a packet engine.
//    It is validated client-side against the same host/net/port/proto grammar
//    the backend enforces, and shell metacharacters are refused outright.
//  · Capture METADATA (interface, filter, error) is device/operator authored —
//    render it as escaped React text, never through an HTML sink.
//  · Tenant isolation (§3a) is a SERVER guarantee: no call here sends a tenant.
// The whole family is dormant unless the backend flag is on; a 404/501 is the
// "not enabled" answer, not a failure.

/** A before/after change baseline of one device (Iris change assistance).
 *  Read with read-only show commands only; nothing on the device changes. */
export type DeviceBaselineSummary = {
  id: string;
  device_id: string;
  device_name: string;
  taken_at: string;
  taken_by: string;
  label?: string;
  interfaces: number;
  neighbors: number;
  not_read: number;
};
export type DeviceBaselineList = { device_id: string; items: DeviceBaselineSummary[]; keep: number };
export type DeviceBaselineChange = { kind: string; subject: string; before: string; after: string };
/** The comparison of a fresh read with a baseline: OBSERVED lines, worst first. */
export type DeviceBaselineDiff = {
  baseline: DeviceBaselineSummary;
  read_at: string;
  changes: DeviceBaselineChange[];
  unchanged: number;
  cannot_compare: string[];
  lines: string[];
};

/** The status words the server sends (internal/pcap/model.go). */
export type PcapWireStatus = "running" | "stored" | "failed";

/** Lifecycle of one capture as the screen shows it; pcapStatusOf maps the wire
 *  word onto it. "expired" = the retention window closed and the file is gone —
 *  an honest state, never rendered as a successful download. */
export type PcapStatus = "running" | "done" | "failed" | "expired";

export type PcapCapture = {
  capture_id: string;
  /** Device-reported interface name. Untrusted text — render escaped. */
  interface: string;
  started_at: string;
  /** null while the capture is still running. */
  ended_at: string | null;
  status: PcapWireStatus;
  packets: number;
  bytes: number;
  /** The BPF filter the capture ran with ("" = capture everything). */
  filter: string;
  /** Present on a failed capture — the reason the backend gave. */
  error?: string;
  /** What the download is. "text" = the platform gives no packet bytes. */
  format?: PcapFormat;
};

export type PcapFormat = "pcap" | "text";

/** Whether THIS device's platform has a capture command set — the server's
 *  own answer (the same check a start makes), so the console offers a capture
 *  only where one can run. Absent on an older server: treat as unknown. */
export type PcapCapability = {
  supported: boolean;
  /** false = the platform cannot filter; a filtered request would be refused. */
  filter_supported: boolean;
  /** The platform's label ("Cisco IOS-XE"); "" / absent when unrecognised. */
  platform?: string;
  /** What a capture on this device gives. */
  format?: PcapFormat;
  /** The saved account a capture uses when the user types no login. */
  saved_login?: string;
  /** Whose login that is: a saved account, or the one typed earlier this session. */
  login_source?: "saved" | "session";
  /** A login typed now is kept in memory until the user signs out. */
  login_kept?: boolean;
  /** Every platform that can capture, by label. */
  supported_platforms: string[];
};

/** Newest first. */
export type PcapList = { items: PcapCapture[]; capability?: PcapCapability };

/** The user's own login on the device: used for one capture, never stored. */
export type PcapLogin = { username: string; password?: string; key?: string; passphrase?: string };

/** Sent with an action that signs in to a device, when the server asked. */
export type DeviceLoginAnswer = {
  login?: PcapLogin;
  /** Go on without signing in: what needs a login is reported as not done. */
  without_login?: boolean;
};

export type PcapStartRequest = {
  /** Left out: the workspace's saved account is used. */
  login?: PcapLogin;
  interface: string;
  duration_s: number;
  max_packets: number;
  filter?: string;
};

export type PcapStartResult = {
  capture_id: string;
  status: "running";
  expires_at: string;
};


// ── Protocol diagnostics (Troubleshooting → Protocol diagnostics, item 7) ────
// The operator-initiated routing-protocol capture: pick a protocol (BGP / OSPF /
// IS-IS) and one of its five common issues, COLLECT the curated read-only `show`
// bundle from one of your OWN devices (or paste the output by hand), ANALYZE it
// against the version-pinned failure signatures, and export the redacted TAC
// bundle.
//
// SECURITY (§3/§15). Every string below is DEVICE- or OPERATOR-authored text:
// command output, verdicts quoting that output, evidence lines. It is rendered
// as escaped React text (a <pre> text node) and never through an HTML sink.
// Tenant isolation is a SERVER guarantee — no call here sends a tenant, the
// device is resolved in the caller's scope and a foreign/unknown id is a 404.
// The collector may be unwired on a deployment: that is an honest 503 ("paste
// the output instead"), never a fabricated capture.

/** One curated read-only command in an issue's bundle, rendered in the device's
 *  dialect. `spec_id` is the stable key the pasted/collected output is filed
 *  under — the server rejects a spec id that is not part of the issue. */
export type ProtocolDiagCommand = {
  spec_id: string;
  purpose: string;
  command: string;
};

/** One of the 15 catalog issues (5 per protocol). `description` is the symptom
 *  wording an operator matches their outage against. */
export type ProtocolDiagIssue = {
  id: string;
  protocol: string; // bgp | ospf | isis
  title: string;
  description: string;
  commands: ProtocolDiagCommand[];
};

/** GET /catalog — the version-pinned issue matrix, rendered in one dialect. */
export type ProtocolDiagCatalog = {
  ruleset_version: string;
  vendor: string;
  vendor_display: string;
  /** Echoed only when the dialect was chosen by `?device=`: the resolved device
   *  id and the platform string the dialect was derived FROM, so an operator can
   *  see which platform produced these commands rather than trust the selector. */
  device?: string;
  device_platform?: string;
  protocols: string[];
  /** protocol id → its issues, in catalog order. */
  issues: Record<string, ProtocolDiagIssue[]>;
};

/** The single output line a fired signature stands on. Untrusted device text. */
export type ProtocolDiagEvidence = { command: string; spec_id: string; line: string };

export type ProtocolDiagFinding = {
  signature_id: string;
  verdict: string;
  cause: string;
  remediation: string;
  /** high | medium | low — honest, not decorative. */
  confidence: string;
  evidence: ProtocolDiagEvidence;
};

/** POST /analyze body. The server bounds it (2 MiB, ≤64 outputs, ≤256 KiB each)
 *  and rejects unknown JSON fields, so the shape here is exact. */
export type ProtocolDiagAnalyzeRequest = {
  protocol: string;
  issue_id: string;
  device: { hostname: string; platform: string };
  outputs: { spec_id: string; output: string }[];
};

/** POST /analyze result. `matched=false` carries the honest `unmatched` line —
 *  a verdict is never invented. `tac_export` is the REDACTED shareable bundle. */
export type ProtocolDiagAnalysis = {
  protocol: string;
  issue_id: string;
  issue_title: string;
  ruleset_version: string;
  /** False when the request carried NO command output at all: nothing was
   *  scored, so the protocol's state is unknown rather than clean. This is the
   *  state that used to be reported as `matched:false` + "no known signature
   *  matched" — the sentence that made a total collection failure read as a
   *  clean bill of health (QA 2026-09-03, D-4). Older servers omit the field;
   *  `analyzed !== false` therefore means "scored", which is the safe default. */
  analyzed?: boolean;
  /** How many outputs the request carried, and how many of those had content. */
  outputs_received?: number;
  outputs_supplied?: number;
  matched: boolean;
  findings: ProtocolDiagFinding[];
  /** Set only when the signatures RAN and none fired. Empty when `analyzed` is false. */
  unmatched: string;
  /** Set only when `analyzed` is false: why there was nothing to score. */
  not_analyzed?: string;
  tac_export: string;
};

/** One captured command. `error` is the per-command transport failure (an honest
 *  partial capture); `output` is raw device text — redaction happens in the TAC
 *  export, so this is shown to the same-tenant operator as captured. */
export type ProtocolDiagCollectedCommand = {
  spec_id: string;
  command: string;
  purpose: string;
  output: string;
  timestamp: string;
  error: string;
};

/** POST /collect result. */
export type ProtocolDiagCollection = {
  device_id: string;
  hostname: string;
  platform: string;
  vendor: string;
  /** The dialect actually rendered — an unknown vendor falls back to Cisco
   *  IOS-XE and says so here, so the fallback is never silent. */
  rendered_vendor: string;
  protocol: string;
  issue_id: string;
  issue_title: string;
  ruleset_version: string;
  collected_at: string;
  commands: ProtocolDiagCollectedCommand[];
};

/** POST /collect body. Every target field is optional — an empty one renders the
 *  command in its unscoped ("all") form. */
export type ProtocolDiagCollectRequest = {
  device_id: string;
  issue_id: string;
  target: { interface: string; peer: string; prefix: string; vrf: string };
};

// ── TAC escalation pack (Investigate → Troubleshooting, design of record
//    docs/design/TAC_ESCALATION_2026-09-05.md) ────────────────────────────────
//
// One incident-first flow: classify the issue from evidence Correlix already
// holds, show the command plan BEFORE anything runs, collect read-only over the
// SSH gateway, bundle the redacted zip, and open the vendor case from a
// pre-filled form a human presses.
//
// SECURITY (§3/§15). Every string in these shapes is DEVICE- or SERVER-authored
// text — command output, the problem statement, a connector's own note. It is
// rendered as escaped React text and never through an HTML sink. Isolation is a
// SERVER guarantee: no call here sends a tenant, the incident and the device are
// resolved in the caller's own scope, and a foreign or unknown id answers 404
// identically so the routes are not an existence oracle.
//
// HONESTY. `can_collect:false` carries the server's own `collect_note` and the
// paste path stays open; `has_plan:false` means this platform has no authored
// command set and says so; an unbound step is listed with its reason instead of
// being dropped or guessed; `verified:"doc_claimed"` means the command came from
// the vendor's documentation and has never been run here.

/** Why one class scored: the evidence kind, the exact id, and its weight. */
export type TacReason = { kind: string; ref: string; weight: number };

/** A class that scored but did not win, with its own reasons. */
export type TacClassMatch = { class_id: string; title: string; score: number; why: TacReason[] };

/** The classification result. `classified:false` means nothing scored — `note`
 *  says so in the server's words and a class is never invented to fill it. */
export type TacClassification = {
  class_id: string;
  title: string;
  protocol: string;
  tac_first_look?: string;
  classified: boolean;
  why: TacReason[];
  alternatives: TacClassMatch[];
  note: string;
  catalog_version: string;
};

/** One row of the override list — the operator may pick ANY class. */
export type TacClassSummary = { id: string; title: string; protocol: string; summary: string };

/** A citation carried by a plan step. */
export type TacSource = { title: string; url: string; retrieved?: string };

export type TacSection = "baseline" | "deep-dive" | "optional" | "topology";

/** capture = this command shape has been run on this platform; doc_claimed =
 *  taken from the vendor's published documentation and never executed here. */
export type TacVerified = "capture" | "doc_claimed";

/** One planned step. `bound:false` means this dialect binds no command for the
 *  intent; `note` carries the reason and the step is shown, never dropped. */
export type TacStep = {
  intent: string;
  title: string;
  section: TacSection;
  bound: boolean;
  command?: string;
  verified?: TacVerified;
  note?: string;
  sources?: TacSource[];
  max_bytes?: number;
  timeout_seconds?: number;
};

/** Correlix's own neighbourhood for the device — model context, not a command. */
export type TacTopologyNote = { kind: string; ref: string; detail?: string };

export type TacTarget = {
  interface?: string;
  peer?: string;
  prefix?: string;
  vrf?: string;
  router_id?: string;
  area?: string;
};

/** The command plan, shown before anything runs. */
export type TacPlan = {
  id: string;
  incident_id: string;
  device_id: string;
  hostname: string;
  platform: string;
  dialect: string;
  dialect_display: string;
  has_plan: boolean;
  plan_version?: string;
  class_id: string;
  class_title: string;
  tac_first_look?: string;
  target: TacTarget;
  include_optional: boolean;
  steps: TacStep[];
  unbound: TacStep[];
  topology: TacTopologyNote[];
  estimated_bytes: number;
  estimated_seconds: number;
  /** Always true: a plan may be edited before it is collected. */
  editable?: boolean;
  /** True once a human approved an explicit list and the server re-validated it. */
  reviewed?: boolean;
  template?: TacTemplateRef;
  edits?: TacPlanEdit[];
  redaction_note: string;
  note: string;
  catalog_version: string;
  engine_version: string;
};

// ── TAC command review + per-vendor templates (tracker 250, owner 2026-09-05)
// The NOC admin sees the exact command list before collect, edits it, and saves
// the set per vendor dialect. EVERY command — Correlix's own defaults and any
// the customer writes — passes the same output-only policy server-side; the
// client's copy of the rule is a courtesy, never the enforcement.

/** Where an accepted command came from. `custom` is an honesty label, not a
 *  lesser gate: it passed the output-only policy and the read-only grammar, and
 *  Correlix has simply never run it on this platform. */
export type TacCommandOrigin = "catalog" | "custom";

/** One command's verdict. A refusal names the forbidden FAMILY (config |
 *  restart | daemon) and the RULE that matched — never a bare "invalid". */
export type TacLineVerdict = {
  index: number;
  command: string;
  ok: boolean;
  origin?: TacCommandOrigin;
  family?: string;
  rule?: string;
  reason?: string;
  note?: string;
  session_scoped?: boolean;
  intent?: string;
  title?: string;
};

/** The three families in the policy's own words. */
export type TacPolicyFamily = { id: string; title: string; rule: string };

export type TacValidation = {
  dialect: string;
  lines: TacLineVerdict[];
  ok: boolean;
  refused: number;
  policy?: TacPolicyFamily[];
  note?: string;
};

export type TacTemplateStep = {
  intent?: string;
  title: string;
  command: string;
  section?: TacSection;
  note?: string;
};

/** A saved command set. `correlix-default` sets are generated from the authored
 *  plans, identical for every tenant, and read-only. */
export type TacTemplate = {
  id: string;
  dialect: string;
  name: string;
  description?: string;
  source: "correlix-default" | "tenant";
  based_on?: string;
  steps: TacTemplateStep[];
  created_by?: string;
  created_at?: string;
  updated_at?: string;
  version: number;
};

/** GET /api/tac/templates */
export type TacTemplateListResponse = {
  templates: TacTemplate[];
  defaults: TacTemplate[];
  count: number;
  limit: number;
  dialects: string[];
  policy?: TacPolicyFamily[];
  note: string;
};

// ---------- TAC learning backlog (tracker 243) ------------------------------
//
// What a collection produced that the parsers could not read, and the signature
// CANDIDATES an operator writes from a TAC answer. Per-tenant data throughout: a
// record holds redacted excerpts of that tenant's own device output.
//
// A candidate is a PROPOSAL. Nothing on this surface promotes one into the
// shipped catalogue; the only exit is the exported research file, which a human
// reviews and merges with scripts/tac-merge-research.py.

/** Why one collected output was not recognised. */
export type TacGapKind = "no_parser" | "no_dialect" | "unparsed";

/** One command whose output no parser could read. */
export type TacGap = {
  kind: TacGapKind;
  intent: string;
  title?: string;
  command: string;
  dialect: string;
  reason: string;
  /** The redacted, bounded head of the output. */
  excerpt?: string;
  /** The FULL output's size, so an excerpt does not read as the whole answer. */
  bytes: number;
};

/** One collection's unrecognised output. */
export type TacLearningRecord = {
  id: string;
  incident_id: string;
  device_id: string;
  hostname: string;
  platform: string;
  dialect: string;
  class_id: string;
  class_title: string;
  class_from_signature: boolean;
  engine_version: string;
  collected_at: string;
  commands: number;
  recognised: number;
  gaps: TacGap[];
  truncated?: boolean;
};

/** One proposed issue signature, in the research vocabulary. */
export type TacCandidate = {
  id: string;
  issue_id: string;
  dialect: string;
  class_id: string;
  proposed_class: boolean;
  title: string;
  symptoms?: string[];
  log_signatures?: string[];
  likely_causes?: string[];
  commands?: { intent: string; command: string }[];
  tac_first_look?: string;
  sources?: { title?: string; url: string; retrieved?: string }[];
  answer?: string;
  from_incident?: string;
  from_record?: string;
  status: "proposed" | "exported" | "rejected";
  created_by?: string;
  created_at: string;
  updated_at: string;
};

/** The POST/PUT body. There is deliberately no tenant, id, owner or timestamp:
 *  ownership is stamped by the server and `proposed_class` is derived from the
 *  taxonomy, never claimed here. */
export type TacCandidateWrite = {
  issue_id?: string;
  dialect: string;
  class_id: string;
  title: string;
  symptoms?: string[];
  log_signatures?: string[];
  likely_causes?: string[];
  commands?: { intent?: string; command: string }[];
  tac_first_look?: string;
  sources?: { title?: string; url: string; retrieved?: string }[];
  answer?: string;
  from_incident?: string;
  from_record?: string;
  status?: string;
};

/** GET /api/tac/learning */
export type TacLearningResponse = {
  /** True once the backlog exists at all — what lets the page stop saying
   *  "not yet tracked". It is NOT the same as "there are no gaps". */
  tracked: boolean;
  records: TacLearningRecord[];
  candidates: TacCandidate[];
  gap_counts: Record<string, number>;
  gap_total: number;
  gap_kinds: TacGapKind[];
  dialects: string[];
  limit: number;
  note: string;
  engine: string;
  record_cap: number;
  candidate_n: number;
};

/** GET /api/tac/templates/defaults */
export type TacTemplateDefaultsResponse = {
  defaults: TacTemplate[];
  version: number;
  dialects: string[];
  policy?: TacPolicyFamily[];
  note?: string;
};

/** POST|PUT /api/tac/templates[/{id}] — the body carries NO tenant: ownership is
 *  stamped from the token and a tenant on the wire is a 400. */
export type TacTemplateWrite = {
  dialect: string;
  name: string;
  description?: string;
  based_on?: string;
  steps: { command: string; intent?: string; title?: string; section?: string; note?: string }[];
};

export type TacTemplateResponse = { template: TacTemplate; validation?: TacValidation };
export type TacTemplateItemResponse = {
  template: TacTemplate;
  editable: boolean;
  diff_vs_default?: { kind: "added" | "removed" | "reordered"; command: string; intent?: string }[];
};

// ---------- TAC captures (docs/design/TAC_CAPTURES_2026-09-06.md) ------------
//
// A CAPTURE is a named list of commands. Correlix supplies the vendor default
// (derived from the plan, bound steps only, silently); the customer's team may
// save their own; and a file may be uploaded for one escalation. A saved capture
// IS a command template server-side — the same store, the same per-tenant
// isolation — so nothing here is a second ownership model.

/** Where a capture's commands came from. Closed enum, mirroring internal/tac. */
export type TacCaptureSource = "vendor-default" | "uploaded" | "template";

/** One capture's — or one command's — collection state. */
export type TacCaptureStatus = "queued" | "running" | "done" | "partial" | "failed";

export type TacCaptureCommand = {
  command: string;
  note?: string;
  /** The line in the UPLOADED FILE this command came from, 1-based. */
  line?: number;
};

// NOTE the name: `TacCapture` already means "one collection's OUTPUT summary"
// on this surface, and it still does. A TacCommandCapture is what will be RUN.
export type TacCommandCapture = {
  id: string;
  name: string;
  source: TacCaptureSource;
  dialect: string;
  commands: TacCaptureCommand[];
  created_by?: string;
  created_at?: string;
};

/** One command's row. Only FAILED commands are ever sent — successful output
 *  goes to the bundle and is never rendered. */
export type TacCommandStatus = {
  command: string;
  status: TacCaptureStatus;
  reason?: string;
};

/** GET /api/incidents/{id}/tac → state.progress. */
export type TacCaptureProgress = {
  capture_id: string;
  status: TacCaptureStatus;
  total: number;
  done: number;
  failed: number;
  commands: TacCommandStatus[];
};

/** One refused line of an upload: the line number IN THE UPLOADED FILE, and the
 *  rule that refused it by name. One refusal refuses the whole file. */
export type TacCaptureRefusal = {
  line: number;
  command: string;
  family?: string;
  rule?: string;
  reason: string;
};

/** GET /api/tac/captures */
export type TacCaptureListResponse = {
  captures: TacCommandCapture[];
  count: number;
  limit: number;
  formats: string[];
  note: string;
};

/** POST /api/tac/captures/upload — the parsed, policy-checked capture. Nothing
 *  is stored until it is saved. */
export type TacCaptureUploadResponse = {
  capture: TacCommandCapture;
  validation?: TacValidation;
  note?: string;
};

/** POST /api/tac/captures — the body carries NO tenant: ownership is stamped
 *  from the token and a tenant on the wire is a 400. */
export type TacCaptureWrite = {
  dialect: string;
  name: string;
  commands: { command: string; note?: string }[];
};

export type TacCaptureResponse = { capture: TacCommandCapture; validation?: TacValidation };

// ── OUTPUT VIEWS (Iris AI design §5.3, internal/outputshape) ────────────────
// How a captured show command's output READS for this workspace: fields picked
// out into a table, extra text hidden on top of Correlix's own redaction, and
// the team's own column names. Applied when output is read — never stored into
// a capture, never in a TAC bundle.

export type OutputViewField = { group: string; label?: string };
export type OutputViewRedaction = { pattern: string; label?: string };

/** One saved view. `dialect` "" = every platform; `command` "" = every command
 *  (hide-only views). */
export type OutputView = {
  id: string;
  name: string;
  dialect?: string;
  command: string;
  extract?: { pattern: string; fields?: OutputViewField[] };
  redact?: OutputViewRedaction[];
  created_by?: string;
  created_at?: string;
  updated_at?: string;
  version: number;
};

/** POST/PUT body. NO tenant, id or version: identity is stamped server-side. */
export type OutputViewWrite = {
  name: string;
  dialect: string;
  command: string;
  extract?: { pattern: string; fields: OutputViewField[] };
  redact: OutputViewRedaction[];
};

export type OutputViewProblem = { check: "shape" | "pattern" | "complexity" | "scope"; field: string; reason: string };
export type OutputViewValidation = { ok: boolean; problems: OutputViewProblem[] };

export type OutputViewLimits = {
  views: number;
  redactions: number;
  fields: number;
  pattern_bytes: number;
  name_bytes: number;
  command_bytes: number;
  label_bytes: number;
  sample_bytes: number;
  rows: number;
};

/** GET /api/tac/output-views */
export type OutputViewList = {
  views: OutputView[];
  count: number;
  dialects: { dialect: string; display: string }[];
  note: string;
  mask: string;
  limits: OutputViewLimits;
};

/** One command's output as the views shape it. */
export type OutputShapeResult = {
  applied: { id: string; name: string; version: number; fields: boolean; hides: boolean }[];
  text: string;
  hidden: number;
  columns?: string[];
  rows?: string[][];
  truncated?: boolean;
  notes?: string[];
};

/** POST /api/tac/output-views/preview */
export type OutputViewPreview = {
  validation: OutputViewValidation;
  result?: OutputShapeResult;
  applies?: boolean;
  withheld?: boolean;
  reason?: string;
};

/** GET /api/incidents/{id}/tac/output?index=N */
export type TacCommandOutput = {
  output: {
    index: number;
    intent?: string;
    title?: string;
    command: string;
    dialect: string;
    bytes: number;
    truncated: boolean;
    error?: string;
  };
  raw: string;
  view?: OutputShapeResult;
  view_note?: string;
  view_withheld?: string;
  note: string;
};

/** One difference between the plan Correlix proposed and the list a human
 *  approved. It is recorded in the bundle MANIFEST. */
export type TacPlanEdit = {
  kind: "added" | "removed" | "reordered";
  command?: string;
  intent?: string;
  origin?: TacCommandOrigin;
  note?: string;
};

/** Which template a reviewed collection ran from. */
export type TacTemplateRef = {
  id?: string;
  name?: string;
  source?: "correlix-default" | "tenant";
  version?: number;
};

/** One line of live progress from the running collection. */
export type TacProgress = {
  index: number;
  total: number;
  intent: string;
  command: string;
  phase: "start" | "done" | "error";
  bytes?: number;
  error?: string;
};

export type TacJob = {
  id: string;
  status: "running" | "done" | "failed";
  started_at: string;
  finished_at?: string;
  total: number;
  done: number;
  progress: TacProgress[];
  error?: string;
};

/** One collected command. `output` is raw device text. */
export type TacCollectedCommand = {
  intent: string;
  title: string;
  section: TacSection;
  command: string;
  verified: TacVerified | "";
  /** NEVER sent on the state endpoint (the summary omits outputs) — read one
   *  command with api.tacOutput instead. Kept optional for older payloads. */
  output?: string;
  bytes: number;
  error?: string;
  started_at: string;
  duration_ms: number;
};

export type TacCapture = {
  incident_id: string;
  plan_id: string;
  class_id: string;
  class_title: string;
  device_id: string;
  hostname: string;
  platform: string;
  dialect: string;
  dialect_display: string;
  has_plan: boolean;
  started_at: string;
  finished_at: string;
  commands: TacCollectedCommand[];
  unbound: TacStep[];
  topology: TacTopologyNote[];
  target: TacTarget;
  total_bytes: number;
  redacted: boolean;
  stopped?: string;
  reviewed?: boolean;
  template?: TacTemplateRef;
  edits?: TacPlanEdit[];
  catalog_version: string;
  plan_version?: string;
  engine_version: string;
};

/** One stored bundle's metadata (the zip itself is downloaded separately). */
export type TacStoredBundle = {
  name: string;
  bytes: number;
  created_at: string;
  incident_id: string;
  profile: string;
  class_id: string;
  plan_id: string;
};

export type TacCaseCapability = "create" | "attach" | "poll_status" | "link";

/** A case-opening connector. `configured:false` is an honest product state: the
 *  connector exists, this tenant has not brought credentials for it. */
export type TacConnectorInfo = {
  id: string;
  display: string;
  vendor?: string;
  capabilities: TacCaseCapability[];
  max_attachment_bytes: number;
  profile: string;
  configured: boolean;
  /** The connector's STANDING vendor research — attachment ceilings, API
   *  caveats, the dated negative for a vendor with no API. Reference material:
   *  the escalation step keeps it off screen (Iris and Administration → Ticket
   *  delivery carry it) so twelve paragraphs never stack up on one step. */
  note?: string;
  /** The short reason for the CURRENT state: "no credentials yet", the
   *  connector's own validation refusal, or the cause of an unreadable read. */
  status_note?: string;
  /** The stored configuration could not be READ — an error with a cause, never
   *  the ordinary "this tenant has brought no credentials" state. */
  unavailable?: boolean;
  /** Which settings form this path edits ("servicenow", "jira", "email",
   *  "cisco", "juniper", "portal"), or absent when the connector holds no
   *  settings at all. The portal paths hold no CREDENTIAL and do hold the
   *  customer's own portal address, support desk, account and case-number shape
   *  (owner, 2026-09-08). */
  config_section?: string;
  /** The vendor behind this path publishes NO case-creation API, so the
   *  prepared text and the downloaded bundle are the whole path — not a
   *  fallback. The row chips it Manual and never Ready. */
  portal_only?: boolean;
  /** The vendor's name as it reads inside a sentence ("Nokia", "Palo Alto
   *  Networks"), supplied by the server because the id does not title-case. */
  vendor_display?: string;
  /** Where a MANUAL case is opened, server-validated to an http(s) address so
   *  it is safe to render as a link. */
  portal_url?: string;
  /** The shape the case number read back off the portal must take. */
  case_number_pattern?: string;
  /** What the VENDOR demands before a case can be opened at all, declared by
   *  the connector rather than guessed by the caller. It is what lets the
   *  confirmation screen refuse BY NAME and link to where each value is set. */
  required?: TacRequiredField[];
  /** The vendor's accepted severity vocabulary, in the vendor's own tokens.
   *  Empty means the vendor publishes none — a fact, not a gap: the form then
   *  carries Correlix's mapped severity as free text. */
  severity_values?: string[];
  /** A path that cannot read a case STATUS back but CAN learn the case NUMBER
   *  (an email-opened case once the tenant reads the vendor's reply thread). */
  number_lookup?: boolean;
  /** How this connector authenticates for THIS tenant ("oauth", "api_token",
   *  "basic", "smtp"), so the case chip's tooltip can say so. */
  auth_mode?: string;
};

/** One connector's stored settings, as Administration renders them. Exactly one
 *  block is present — the one `section` names — and every secret has been
 *  removed from it: `secrets` reports only which of them are stored. */
export type TacConnectorConfigView = {
  id: string;
  display: string;
  vendor?: string;
  section?: string;
  /** False only for a connector this deployment carries no form for. The
   *  portal paths ARE editable: no credential, and four facts about the
   *  customer's own support arrangement (owner, 2026-09-08). */
  editable: boolean;
  configured: boolean;
  status_note?: string;
  secrets: Record<string, boolean>;
  servicenow?: { enabled: boolean; max_attach_bytes?: number };
  jira?: { enabled: boolean; deployment?: string; max_attach_bytes?: number };
  /** The mailbox block. `auth_mode` decides which of the rest matter; a blank
   *  one is the password relay, exactly as the server reads it. The three
   *  write-only secrets (password, oauth_client_secret, service_account_key)
   *  are NEVER here — `secrets` reports only which of them are stored. */
  email?: {
    enabled: boolean; host: string; from: string; user?: string;
    tls_on_connect?: boolean; reply_to?: string;
    auth_mode?: string; mailbox?: string; oauth_provider?: string;
    entra_tenant_id?: string; oauth_client_id?: string;
    service_account_email?: string; read_replies?: boolean;
  };
  cisco?: {
    enabled: boolean; cco_id?: string; customer_source_id?: string;
    smart_bonding_enabled?: boolean; staging_host?: string; client_id?: string;
    token_url?: string; field_map?: Record<string, string>;
  };
  juniper?: {
    enabled: boolean; app_id?: string; customer_source_id?: string; user_id?: string;
    account_id?: string; default_contact_email?: string; auth_mode?: string; client_id?: string;
  };
  /** A MANUAL vendor path's own details. It holds no secret, so it round-trips
   *  whole. It opens on the vendor's published portal address, which is a
   *  starting point and not a claim about where this customer's cases go. */
  portal?: {
    enabled: boolean; portal_url?: string; support_mailbox?: string;
    support_account?: string; case_number_pattern?: string;
  };
};

/** The read-only connection test's answer. `outcome` is a closed set, so the
 *  page renders a sentence per state rather than a raw error. */
export type TacConnectorProbe = {
  connector_id: string;
  outcome: "ok" | "not_configured" | "refused" | "unreachable" | "timed_out" | "unsupported";
  note: string;
  checked_at: string;
  elapsed_ms: number;
};

/** The pre-filled case form. `missing_fields` names what the vendor requires and
 *  the platform cannot supply — a human fills those before submitting. */
export type TacCaseForm = {
  connector_id: string;
  title: string;
  description: string;
  severity: string;
  product?: string;
  serial_number?: string;
  contract_id?: string;
  contact_name?: string;
  contact_email?: string;
  /** The SR / case / issue this bundle attaches to, for the attach-to-existing
   *  connectors. A case reference, not a credential. */
  existing_case_number?: string;
  bundle_name: string;
  bundle_bytes: number;
  profile: string;
  missing_fields?: string[];
  /** The same refusal in STRUCTURED form: each field with the vendor's reason
   *  and where it is set, so the screen can link to the settings page that
   *  fixes it instead of printing a sentence the operator has to decode. */
  missing_required?: TacRequiredField[];
  /** MissingRequired as one sentence, in the vendor's own terms. */
  missing_note?: string;
  portal_text: string;
  portal_url?: string;
};

export type TacCaseResult = {
  connector_id: string;
  case_id?: string;
  case_url?: string;
  status?: string;
  attached: boolean;
  attach_note?: string;
  submitted_at: string;
  portal_text?: string;
};

/** The escalation's whole server-side state. Null until it is classified. */
export type TacState = {
  incident_id: string;
  classification?: TacClassification;
  plan?: TacPlan;
  job?: TacJob;
  capture?: TacCapture;
  bundles: TacStoredBundle[];
  case?: TacCaseResult;
  /** The connector this escalation will use and WHY (internal/tac/escalate.go).
   *  It is on the STATE, not only on the escalate response, so a browser refresh
   *  mid-escalation does not lose the route — and with it the confirmation
   *  screen. */
  route?: TacEscalationRoute;
  /** The confirmation screen's content: the exact case that would be opened.
   *  Present once prepare has run; the panel seeds from it on a re-read. */
  proposal?: TacProposal;
  updated_at: string;
  /** The vendor default capture, derived from the plan's BOUND steps. Derived
   *  silently: the customer is never asked to review a plan. */
  default_capture?: TacCommandCapture;
  /** The collection state of the capture that ran, carrying ONLY the commands
   *  that failed. */
  progress?: TacCaptureProgress;
};

/** GET /api/incidents/{id}/tac */
export type TacStateResponse = {
  incident_id: string;
  incident_ref: string;
  title: string;
  can_collect: boolean;
  collect_note: string;
  catalog_version: string;
  connectors: TacConnectorInfo[];
  devices: string[];
  state: TacState | null;
  /** Present only when there is no escalation yet — the server's own wording. */
  state_note?: string;
  /** The case this incident carries, when one has been opened. The two chip
   *  strings are computed SERVER-side from the same functions confirm and
   *  refresh use, so the panel, the answer card and the incident list cannot
   *  word one case differently. */
  case?: TacCaseLink;
  case_status_line?: string;
  case_tooltip?: string;
};

/** POST /api/incidents/{id}/tac/classify */
export type TacClassifyResponse = {
  incident_id: string;
  classification: TacClassification;
  /** Which stores actually backed the classification, and which did not. */
  evidence_sources: string[];
  evidence_missing: string[];
  classes: TacClassSummary[];
};

/** POST /api/incidents/{id}/tac/plan */
export type TacPlanRequest = {
  device_id: string;
  class_id?: string;
  include_optional?: boolean;
  target?: TacTarget;
};
export type TacPlanResponse = { plan: TacPlan; can_collect: boolean; collect_note: string };

/** POST /api/incidents/{id}/tac/collect — 202 with the job, or 503 carrying the
 *  server's collect_note when no read-only runner is wired. */
export type TacCollectRequest = DeviceLoginAnswer & {
  outputs?: { intent: string; command: string; output: string }[];
  cancel?: boolean;
  /** The operator's REVIEWED command list. The server re-validates every line;
   *  one refusal fails the whole request and names the line — nothing is
   *  silently dropped. */
  steps?: { command: string; note?: string }[];
  /** Only the ID travels: the name, source and version are resolved server-side
   *  so a client cannot forge the provenance the bundle records. */
  template_id?: string;
};
export type TacCollectResponse = { job: TacJob; state: TacState };
export type TacCancelResponse = { cancelled: boolean; state: TacState | null };

/** POST /api/incidents/{id}/tac/case with submit:false — the form to review. */
export type TacCaseFormResponse = {
  form: TacCaseForm;
  connector: TacConnectorInfo;
  bundle: TacStoredBundle;
};
/** POST … with submit:true — the human-approved action's result. */
export type TacCaseSubmitResponse = {
  result: TacCaseResult;
  bundle: TacStoredBundle;
  /** The case as the incident now records it — the older two-step flow files it
   *  on the same register the one-action flow does. */
  case?: TacCaseLink;
};

// ── the ONE ACTION: escalate → prepare → confirm ────────────────────────────
//
// internal/tac/escalate.go. The split is the safety property, not a
// convenience: escalate and prepare have NO path to a vendor, so "Correlix
// never opens a case on its own" is true by construction. Confirm is the only
// call that can cause a case to exist, and it needs an authenticated person.

/** WHY a connector was chosen. A closed set, because it is rendered as a
 *  sentence and the words must mean the same thing every time. */
export type TacRouteReason =
  | "tenant_route" | "requested" | "vendor_native" | "vendor_email" | "portal_fallback";

/** The chosen path and the reason, for the confirmation screen. */
export type TacEscalationRoute = {
  connector_id: string;
  display: string;
  vendor?: string;
  reason: TacRouteReason;
  /** The operator-facing sentence: "your team routed Cisco cases here". */
  note: string;
  /** Whether the chosen connector actually has credentials for this tenant. A
   *  tenant route naming an unconfigured connector is HONOURED and then refused
   *  by name — never silently rerouted. */
  configured: boolean;
  /** A path that opens nothing: text, a bundle and a link. A complete outcome. */
  portal: boolean;
  auth_mode?: string;
  /** The other connectors that could carry this vendor. */
  alternatives?: string[];
};

/** One piece of data a vendor demands before it will open a case, named the way
 *  the operator has to think about it. `any_of` groups alternatives. */
export type TacRequiredField = {
  key: string;
  label: string;
  why: string;
  settings_hint: string;
  any_of?: string;
  alt?: string;
};

/** The ONE confirmation screen: exactly what will be sent, and nothing has been
 *  sent yet. `ready:false` means Confirm would refuse, and `blockers` says what
 *  is missing BY NAME and where each one is set. */
export type TacProposal = {
  incident_id: string;
  route: TacEscalationRoute;
  form: TacCaseForm;
  bundle: TacStoredBundle;
  ready: boolean;
  blockers?: TacRequiredField[];
  /** The same refusal as one sentence in the vendor's own terms. */
  blocker_note?: string;
  /** Things an operator should see that do not block: an expired contract, a
   *  partial collection, a bundle trimmed to fit a mailbox. */
  warnings?: string[];
  /** The standing redaction promise, restated on the screen that sends. */
  redaction: string;
  /** The sentence the screen carries above the button. */
  approval: string;
  prepared_at: string;
};

/** POST /api/incidents/{id}/tac/escalate and …/prepare share this body. */
export type TacEscalateRequest = DeviceLoginAnswer & {
  device_id: string;
  class_id?: string;
  connector_id?: string;
  capture_id?: string;
  severity?: string;
  title?: string;
  include_optional?: boolean;
  consent?: string[];
  target?: TacTarget;
};

/** 202 from …/tac/escalate — classified, planned, routed, collecting. NOTHING
 *  has left the platform. */
export type TacEscalateResponse = {
  incident_id: string;
  route: TacEscalationRoute;
  state: TacState;
  can_collect: boolean;
  collect_note: string;
  /** Set when this tenant's preferred capture for the platform was configured. */
  capture_note: string;
  evidence_sources: string[];
  evidence_missing: string[];
  connectors: TacConnectorInfo[];
};

/** 200 from …/tac/escalate/prepare — the bundle is built and redacted, the form
 *  is filled, and still nothing has been sent. */
export type TacPrepareResponse = { proposal: TacProposal; state: TacState };

/** POST …/tac/escalate/confirm — the human-approved submit. `upload_token` is
 *  the ephemeral per-case credential a vendor's portal mints (Cisco CXD); it is
 *  never stored and never echoed back. */
export type TacConfirmRequest = {
  form: {
    title: string;
    severity: string;
    product?: string;
    serial_number?: string;
    contract_id?: string;
    contact_name?: string;
    contact_email?: string;
    existing_case_number?: string;
  };
  upload_token?: string;
  upload_host?: string;
};

export type TacConfirmResponse = {
  result: TacCaseResult;
  case: TacCaseLink;
  /** The chip's two strings, computed server-side. */
  status_line?: string;
  tooltip?: string;
};

/** The cadence class a case earns from the severity ACTUALLY SENT to the vendor.
 *  An unrecognised severity tiers DOWN, never up. */
export type TacSeverityTier = "emergency" | "high" | "routine";

/** The case as the incident records it — the chip's whole content.
 *
 *  `last_error` set means the most recent read FAILED: the chip reads "status
 *  unknown since <last_checked_at>" with the cause, never a stale status. */
export type TacCaseLink = {
  connector: string;
  vendor?: string;
  /** Empty on a path that cannot return one — an email-opened case until the
   *  mailbox connector can read the reply. The chip says "number pending". */
  case_id?: string;
  case_url?: string;
  opened_at: string;
  status?: string;
  severity?: string;
  tier: TacSeverityTier;
  auth_mode?: string;
  attached: boolean;
  attach_note?: string;
  /** When the status was last READ SUCCESSFULLY — never "last tried". */
  last_checked_at?: string;
  last_error?: string;
  next_check_at?: string;
  cadence_note?: string;
  cadence_label?: string;
  /** Whether this connector can read a status back at all. */
  pollable: boolean;
  closed: boolean;
};

/** POST /api/incidents/{id}/tac/case/refresh — the operator's "Refresh now".
 *  429 when the 60-second floor has not passed; the body says how long. */
export type TacCaseRefreshResponse = {
  case: TacCaseLink;
  /** The chip's sentence and hover text, computed server-side. */
  status_line: string;
  tooltip: string;
};

// ── GET|PUT|DELETE /api/tac/routing ─────────────────────────────────────────
// The tenant's TAC routing record: the named human a vendor calls back, which
// connector carries which vendor's cases, the preferred capture per platform,
// and the support-contract identifiers a vendor checks before it opens
// anything. Per-tenant data — the body NEVER carries a tenant; the server
// stamps the owner from the token.

/** The NAMED HUMAN a vendor opens the case against. Correlix never substitutes
 *  a shared identity. */
export type TacRoutingContact = { name?: string; email?: string; phone?: string };

/** One vendor's support agreement as this tenant holds it. The field names are
 *  generic and the LABEL is per vendor (Cisco CCO ID, Juniper CSP user, …). */
export type TacVendorContract = {
  vendor: string;
  contract_id?: string;
  account_id?: string;
  site_id?: string;
  support_level?: string;
  /** Coverage end date, YYYY-MM-DD. An expired one WARNS, it never refuses. */
  expires_on?: string;
  note?: string;
};

export type TacRoutingConfig = {
  contact: TacRoutingContact;
  /** Device vendor id → the connector id that opens its cases. */
  route_by_vendor?: Record<string, string>;
  /** CLI dialect slug → the tenant capture id that replaces the default. */
  capture_by_dialect?: Record<string, string>;
  contract_by_vendor?: Record<string, TacVendorContract>;
  /** Per-device override, keyed by SERIAL — what the vendor actually checks. */
  contract_by_serial?: Record<string, TacVendorContract>;
};

/** One platform a preferred capture can be set for. */
export type TacRoutingDialect = { dialect: string; display: string };

export type TacRoutingResponse = {
  routing: TacRoutingConfig;
  /** False for a tenant that has configured nothing — a state, not a failure. */
  configured: boolean;
  connectors: TacConnectorInfo[];
  dialects: TacRoutingDialect[];
};

export type TacRoutingSaveResponse = { routing: TacRoutingConfig; configured: boolean };

// ── POST /api/incidents/{id}/tac/escalate/dry-run ───────────────────────────
// PROVE THE SETUP BEFORE THE FIRST REAL CASE (internal/tac/dryrun.go). It
// AUTHENTICATES against the configured endpoint with the stored credential — a
// real, read-only call — and then DESCRIBES the request a submit would make,
// field by field, with every secret redacted. It creates nothing, and
// `created_nothing` is on the wire so the screen can say so without the client
// asserting it.

/** The closed set of answers a dry run can give. It deliberately mirrors the
 *  connector-test vocabulary: one screen's words, not two. */
export type TacDryRunOutcome =
  | "ok" | "incomplete" | "not_configured" | "refused" | "unreachable" | "unsupported";

/** One field of the payload as it would be sent. `value` is ALWAYS safe to
 *  render — the connector redacted anything sensitive before it got here, and
 *  `secret` says a value exists without carrying it. */
export type TacDryRunField = {
  name: string;
  /** The field as the VENDOR names it, where the tenant's onboarding bound one. */
  vendor_name?: string;
  value: string;
  secret?: boolean;
  note?: string;
};

/** One HTTP call the submit would make — described rather than made, except
 *  the authenticate step. `performed` is on the record so nobody has to take
 *  that on trust. */
export type TacDryRunCall = {
  step: string;
  method: string;
  url: string;
  fields?: TacDryRunField[];
  note?: string;
  performed: boolean;
};

export type TacDryRunReport = {
  connector_id: string;
  display?: string;
  outcome: TacDryRunOutcome;
  auth_mode?: string;
  /** The outcome in one sentence, in the vendor's own words where they gave any. */
  note: string;
  calls: TacDryRunCall[];
  /** What is still missing, by name, with where it is set. */
  blockers?: TacRequiredField[];
  elapsed_ms?: number;
  /** What this path would refuse on size, so a 40 MB bundle meets the ceiling
   *  here rather than at the vendor's mail gateway. */
  limits?: string;
  created_nothing: boolean;
  at: string;
};

export type TacDryRunResponse = { dry_run: TacDryRunReport };

// ── Iris → Knowledge (GET /api/troubleshoot/tac/knowledge) ──────────────────
// Version-pinned REFERENCE data, identical for every tenant: what Correlix knows
// per vendor dialect. It is deliberately unflattering — a dialect with no
// authored plan is listed with zero bound intents rather than left out.

export type TacIntentCoverage = {
  intent: string;
  title: string;
  area: string;
  bound: boolean;
  command?: string;
  verified?: TacVerified;
  sources?: TacSource[];
};

export type TacClassCoverage = {
  class_id: string;
  title: string;
  protocol: string;
  bound: number;
  total: number;
  missing: string[] | null;
};

export type TacDialectCoverage = {
  dialect: string;
  display: string;
  profile: string;
  has_plan: boolean;
  plan_version?: string;
  baseline_intents: number;
  optional_intents: number;
  bound_intents: number;
  total_intents: number;
  verified_commands: number;
  doc_claimed_commands: number;
  /** How many researched commands the owner's output-only policy kept out of
   *  this dialect's knowledge. COUNTS ONLY — the count is known, the command is
   *  not (src/backend/ai/tac/forbidden.yaml). */
  excluded_by_policy: TacPolicyExclusion;
  classes: TacClassCoverage[];
  intents: TacIntentCoverage[];
};

/** One dialect's policy-exclusion counts. No command text, by design. */
export type TacPolicyExclusion = {
  dialect: string;
  config: number;
  restart: number;
  daemon: number;
  total: number;
};

/** The owner's 2026-09-05 output-only command policy, as the coverage view
 *  states it: the three families in the policy's own words, and how many
 *  researched commands each one excluded. Never a command. */
export type TacCommandPolicy = {
  version: string;
  families: { id: string; title: string; rule: string }[];
  total: number;
  by_family: Record<string, number>;
  generated?: string;
};

export type TacKnowledgeIntent = { id: string; area: string; title: string; note?: string };

export type TacKnowledge = {
  catalog_version: string;
  engine_version: string;
  classes: { id: string; title: string; protocol: string; summary?: string }[];
  intents: TacKnowledgeIntent[];
  dialects: TacDialectCoverage[];
  /** Platforms Correlix recognises and has authored NO plan for. */
  unplanned_dialects: TacDialectCoverage[];
  command_policy: TacCommandPolicy;
};

// ---- OSPF / IS-IS advanced monitoring (Project 4 D item 11) ---------------
// GET /api/protocols/{ospf|isis}/{adjacencies,summary,health}. The backend
// collects NOTHING for these routes itself: adjacency history comes from the
// typed syslog/trap adjacency-change signals, and everything else is read from
// series the two collectors emit — the gNMI lane for IS-IS (SR Linux native)
// and the SNMP standard profile (OSPF-MIB) for OSPF.
//
// The advanced depth — LSDB/LSP size, area membership, SPF runs and
// adjacency/interface timers — is defined for both protocols but is only as
// real as the deployment's collectors. On a fabric with no OSPF-speaking SNMP
// device, every OSPF depth block answers null.
//
// THE COVERAGE CONTRACT, and the reason every count below is `| null`: an
// absent source is reported ABSENT — null plus a note naming why — never as a
// zero and never as "healthy". `0` here means "measured, and it is zero";
// `null` means "nobody is watching". The UI must render those differently.

export type IgpProto = "ospf" | "isis";

/** Which evidence classes actually backed the response.
 *
 *  The four depth flags are separate because the backend probes them as four
 *  independent reads that fail independently: one flag for all of them would
 *  say that something is missing without saying what. */
export type IgpCoverage = {
  events: boolean;
  live_series: boolean;
  lsdb: boolean;
  areas: boolean;
  spf_runs: boolean;
  timers: boolean;
};

/** One count inside the protocol's own scope: an IS-IS level ("L2") or an OSPF
 *  area ("0.0.0.0"). The block's `scope_label` names which. */
export type IgpScopeCount = { scope: string; count: number };

/** LSP / LSA database size. `lsp_count` is null when nothing collects it — an
 *  LSDB rendered as 0 reads as "the database is empty". */
export type IgpLsdbBlock = {
  lsp_count: number | null;
  scope_label?: string;
  by_scope?: IgpScopeCount[];
  note?: string;
};

/** Area (OSPF) / area-address (IS-IS) membership. Null, not [], when absent:
 *  an empty list would claim the router belongs to no area. */
export type IgpAreasBlock = { areas: string[] | null; note?: string };

/** SPF runs. `runs` is the lifetime counter as collected; what an operator
 *  reads is the RATE — `runs_in_window` (the counter's reset-aware increase over
 *  the window) and `per_hour`. Both are null when the increase was not read. */
export type IgpSpfBlock = {
  runs: number | null;
  runs_in_window?: number | null;
  per_hour?: number | null;
  scope_label?: string;
  by_scope?: IgpScopeCount[];
  by_scope_in_window?: IgpScopeCount[];
  note?: string;
};

/** One collected IGP timer.
 *
 *  The two protocols are genuinely different and the API does not pretend
 *  otherwise: IS-IS gives a per-ADJACENCY `hold_seconds`, which is the REMAINING
 *  countdown reset by every received hello — not a configured interval — while
 *  OSPF gives per-INTERFACE configured `hello_seconds`/`dead_seconds`, because
 *  OSPF-MIB's ospfNbrTable has no timer column at all. */
export type IgpTimerRow = {
  device: string;
  /** IS-IS: the neighbour system-id. OSPF: the ospfIfTable row index (the
   *  server fills `ifname` from it where the interface bridge names it). */
  scope: string;
  ifname?: string;
  level?: string;
  hold_seconds?: number;
  hello_seconds?: number;
  dead_seconds?: number;
};

export type IgpTimersBlock = {
  /** What a row's `scope` identifies. */
  scope_kind?: "adjacency" | "interface";
  rows: IgpTimerRow[] | null;
  note?: string;
};

/** One adjacency-change signal, from syslog or an SNMP trap. */
export type IgpEvent = {
  ts: string;
  signal_id: string;
  device: string;
  peer?: string;
  ifname?: string;
  state: "up" | "down" | "unknown";
  severity: string;
  source: string; // syslog | trap
};

/** The live verdict, the correlation engine's own rule (src/correlation,
 *  significance PR 5b / 5b.1): `two_way` is an OSPF 2-Way where Full is NOT
 *  required (the DROther steady state — healthy); `forming` is below Full/Up
 *  for less than the engine's dwell or inside a device's restart grace; `gone`
 *  dropped out of the device's live neighbour table while the device reports. */
export type IgpHealth = "up" | "two_way" | "forming" | "down" | "gone";

/** One (device, neighbour) adjacency with its evidence. */
export type IgpAdjacency = {
  device: string;
  peer?: string;
  ifname?: string;
  level?: string; // IS-IS L1/L2; absent for OSPF
  vrf?: string;
  /** Live decoded state, else the newest event's state, else null. */
  current_state: string | null;
  /** Where current_state came from. */
  state_source: "live_series" | "events" | "none";
  /** The LIVE verdict only — null for an event-only adjacency, because
   *  history is not evidence that the adjacency is up right now. */
  up: boolean | null;
  last_change?: string;
  flaps: number;
  changes: number;
  up_events: number;
  down_events: number;
  /** Remaining hold time for this adjacency where a timer series exists
   *  (IS-IS only). A sampled COUNTDOWN, not a configured interval, and null
   *  whenever nothing collects it — 0 would read as "expiring right now". */
  hold_seconds: number | null;
  /** The window's events for this adjacency, NEWEST FIRST. */
  timeline: IgpEvent[];
  /** Live rows only. Absent for an event-only adjacency. */
  health?: IgpHealth;
  /** OSPF: must this adjacency reach Full? null = the collector could not
   *  decide (and always null for IS-IS). */
  full_required?: boolean | null;
  /** When a not-up live row left Full/Up; `below_since_at_least` = longer
   *  than this (the 7-day lookback's start). */
  below_since?: string;
  below_since_at_least?: boolean;
  /** A gone row's last sample. */
  last_seen?: string;
  /** This row's device uptime (sysUpTime), null when not collected. */
  device_uptime_seconds?: number | null;
  /** The far end where the caller's own inventory settles it. */
  peer_device?: string;
  peer_name?: string;
  peer_ifname?: string;
  /** Shared by the two rows that are the two ends of one link. */
  link_id?: string;
};

export type IgpAdjacenciesResponse = {
  protocol: IgpProto;
  device: string;
  window_seconds: number;
  since: string;
  now: string;
  adjacencies: IgpAdjacency[];
  event_count: number;
  lsdb: IgpLsdbBlock;
  areas: IgpAreasBlock;
  spf_runs: IgpSpfBlock;
  timers: IgpTimersBlock;
  coverage: IgpCoverage;
  source: string; // events+live_series | events | live_series | none
  notes: string[];
  limit: number;
  truncated: boolean;
  next_cursor: string;
};

/** Per-device roll-up. The two live counts are null without a live series. */
export type IgpDeviceSummary = {
  device: string;
  flaps: number;
  changes: number;
  up_events: number;
  down_events: number;
  last_change?: string;
  adjacencies: number | null;
  down_adjacencies: number | null;
  /** Below Full/Up but still inside the engine's dwell / restart grace. */
  forming_adjacencies?: number | null;
  /** SPF runs per hour over the window; null when not collected. */
  spf_per_hour?: number | null;
  /** The depth, per device. Null unless that device's OWN series was
   *  collected — a fleet where one router streams an LSDB count and the rest
   *  do not must show the count on that row and "not collected" on the others. */
  lsp_count: number | null;
  spf_runs: number | null;
  areas: string[] | null;
};

export type IgpSummaryResponse = {
  protocol: IgpProto;
  window_seconds: number;
  since: string;
  now: string;
  devices: IgpDeviceSummary[];
  event_count: number;
  coverage: IgpCoverage;
  source: string;
  notes: string[];
  limit: number;
  truncated: boolean;
};

/** The flap-rate verdict — always with the basis it was computed from. */
export type IgpStability = {
  flaps_per_hour: number;
  score: number;
  basis: string;
};

export type IgpHealthResponse = {
  protocol: IgpProto;
  device: string;
  device_name: string;
  window_seconds: number;
  since: string;
  now: string;
  /** IS-IS levels, derived from the live adjacency series' isis_level label.
   *  This says which levels the device has an ADJACENCY on, which is a
   *  different fact from the area addresses the instance is configured with
   *  (`areas` below). */
  levels: string[] | null;
  neighbor_count: number | null;
  adjacencies_up: number | null;
  adjacencies_down: number | null;
  adjacencies_forming?: number | null;
  device_uptime_seconds?: number | null;
  adjacency_changes: number;
  flaps: number;
  last_change: string;
  stability: IgpStability;
  lsdb: IgpLsdbBlock;
  areas: IgpAreasBlock;
  spf_runs: IgpSpfBlock;
  timers: IgpTimersBlock;
  coverage: IgpCoverage;
  source: string;
  notes: string[];
};

/** Window token accepted by ?since= — the server bounds it to 1m..7d and
 *  REFUSES anything outside that (400), it does not silently clamp. */
export type IgpWindow = string;

// ---- BGP sessions (Protocol Monitoring PR 2, owner 2026-12-09) ------------
// GET /api/protocols/bgp/sessions — the routers' OWN BGP sessions, one row per
// (device, VRF, peer), worst first. Same honesty contract as the IGP routes: a
// source nobody collects is null plus a note, never 0.

/** bgpPeerState as collected (RFC 4273), never folded into "down". */
export type BgpFsmState = "idle" | "connect" | "active" | "opensent" | "openconfirm" | "established" | "unknown";

/** The correlation engine's verdict: `starting` is below Established inside
 *  the engine's 300 s dwell or a device's 600 s restart grace; `admin_down` is
 *  a peer the operator stopped (bgpPeerAdminStatus stop) — not a fault. */
export type BgpSessionHealth = "established" | "starting" | "admin_down" | "down";

export type BgpSessionEvent = { ts: string; signal_id: string; state: "up" | "down" | "unknown" };

export type BgpSession = {
  device: string;
  device_id: string;
  vrf?: string;
  peer: string;
  peer_device?: string;
  peer_name?: string;
  peer_ifname?: string;
  peer_as: number | null;
  state: BgpFsmState;
  state_value: number;
  /** bgpPeerAdminStatus; "" when not collected. */
  admin: "start" | "stop" | "";
  health: BgpSessionHealth;
  /** When it last entered (established) or left Established — up to 7 days back. */
  state_since?: string;
  state_since_at_least?: boolean;
  /** The last FSM change of any kind inside the window. */
  last_change?: string;
  /** Sampled state changes in the window. */
  changes: number;
  /** bgpPeerFsmEstablishedTransitions increase in the window; null = not collected. */
  established_transitions: number | null;
  /** null = not collected (gNMI only). Accepted prefixes are not collected anywhere. */
  prefixes_received: number | null;
  last_down?: string;
  /** The device's own words from its NOTIFICATION line, up to 7 days back. */
  last_reason?: string;
  last_reason_code?: string;
  last_reason_at?: string;
  last_reason_source?: string;
  device_uptime_seconds: number | null;
  events: BgpSessionEvent[];
};

export type BgpSessionsResponse = {
  protocol: "bgp";
  device: string;
  window_seconds: number;
  since: string;
  now: string;
  sessions: BgpSession[];
  counts: { total: number; established: number; down: number; starting: number; admin_down: number; changing: number };
  coverage: { live_series: boolean; admin_status: boolean; remote_as: boolean; transitions: boolean; prefixes: boolean; events: boolean };
  notes: string[];
  limit: number;
  truncated: boolean;
};

// ---- Interfaces grouped by routing instance (frontend-wave item 4) ---------
// Wire shape of GET /api/devices/{id}/interfaces/by-vrf (backend
// internal/ifgroup). Every MEASURED field is nullable on purpose: null means
// "no series", which is a different fact from zero. A UI that renders a null
// error rate as "0 errors" is stating something the platform never measured.

/** How an interface's routing-instance binding was established. */
export type VrfMembership = "observed" | "not_collected";

/** The lane the interface series came from. "snmp" is INFERRED from the absence
 *  of a transport stamp (the gNMI lane stamps transport=gnmi, the SNMP lane
 *  stamps nothing today) — coverage.transport_inferred says when that is so. */
export type VrfTransport = "none" | "gnmi" | "snmp" | "mixed";

export interface VrfInterface {
  ifname: string;
  ifalias?: string;
  index?: string;
  vrf?: string;
  transport?: string;
  oper: string;
  oper_value: number | null;
  admin: string;
  admin_value: number | null;
  in_bps: number | null;
  out_bps: number | null;
  speed_bps: number | null;
  in_util_pct: number | null;
  out_util_pct: number | null;
  in_errors_per_s: number | null;
  out_errors_per_s: number | null;
}

export interface VrfInterfaceGroup {
  /** The instance name. EMPTY exactly when membership is "not_collected" — it
   *  is never the string "default", which would be a claim about the device. */
  vrf: string;
  label: string;
  membership: VrfMembership;
  count: number;
  up: number;
  down: number;
  unknown: number;
  members: VrfInterface[];
}

export interface VrfCoverage {
  /** PROBED per request: did any interface series actually carry a vrf label? */
  vrf_labels: boolean;
  transport: VrfTransport;
  transport_inferred: boolean;
  interfaces: number;
  in_groups: number;
  ungrouped: number;
  utilisation: boolean;
  errors: boolean;
  truncated: boolean;
  notes: string[];
}

/** The vendor's own word for the concept — Cisco "VRF", Juniper
 *  "routing-instance", Nokia "VPRN", Huawei "VPN instance". vendor_known=false
 *  means no vendor profile claimed the device and the word is the
 *  industry-majority display default, not an identification. */
export interface VrfDialect {
  term: string;
  term_plural: string;
  vendor?: string;
  vendor_known: boolean;
}

/** A routing instance the device's BGP control-plane series report. That lane
 *  carries the instance NAME but not which interfaces belong to it. */
/** One switchable feature on the Features page (backend feature_flags.go). */
export interface PlatformFeature {
  env: string;
  label: string;
  group: string;
  help: string;
  /** "live": in force when saved. "restart": in force after the api restarts. */
  apply: "live" | "restart";
  /** Reaches into the network or out of the platform; turning it on needs a confirmation. */
  risky: boolean;
  running: boolean;
  desired: boolean;
  restart_pending: boolean;
  source: "console" | "install" | "default";
  install_value: boolean | null;
  updated_by?: string;
  updated_at?: string;
  /** Set only on this page — no install file can set it (the AI switches). */
  console_only?: boolean;
  /** The licence capability it needs ("iris_model" for the AI switches). */
  requires?: string;
  /** False while the licence lacks `requires`: the switch reads off and cannot be turned on. */
  available?: boolean;
  unavailable_reason?: string;
}

export interface PlatformFeatures {
  features: PlatformFeature[];
  restart_pending: boolean;
  can_restart: boolean;
  store_load_error: string;
}

/** Which kinds of platform alert a channel receives (internal/platformalert). */
export interface PlatformAlertTiers {
  page: boolean;
  warning: boolean;
}

/** One certificate as the Outbound network page shows it (internal/egress). */
export interface EgressCertInfo {
  subject: string;
  subject_cn: string;
  subject_org: string;
  issuer: string;
  issuer_cn: string;
  issuer_org: string;
  /** SHA-256 of the DER, upper-case hex pairs joined by colons. */
  fingerprint_sha256: string;
  not_before: string;
  not_after: string;
  is_ca: boolean;
  self_signed: boolean;
}

/** A trusted inspection CA saved on the page. */
export interface EgressCAView extends EgressCertInfo {
  label?: string;
  added_by?: string;
  added_at?: string;
  /** upload = pasted/uploaded; trust = "Trust this CA" after a test. */
  via?: "upload" | "trust" | string;
  state: "ok" | "expiring" | "expired";
}

/** One destination Correlix connects to (Test connection list + allowlist). */
export interface EgressDestination {
  id: string;
  feature: string;
  label: string;
  url: string;
  public: boolean;
}

/** What is in force right now (installation layer + saved record). */
export interface EgressStatus {
  version: number;
  proxy_source: "settings" | "install" | "none";
  proxy_in_use: string;
  http_proxy_in_use: string;
  no_proxy_in_use: string[];
  proxy_problem?: string;
  install_proxy: string;
  install_no_proxy: string[];
  install_ca_file?: string;
  install_ca_error?: string;
  install_cas: EgressCertInfo[];
}

export type EgressProxyMode = "install" | "direct" | "manual";

/** GET /api/platform/outbound-network — the proxy password appears only as proxy_password_set. */
export interface OutboundNetworkView {
  mode: EgressProxyMode;
  proxy_url: string;
  proxy_username: string;
  proxy_password_set: boolean;
  no_proxy: string[];
  cas: EgressCAView[];
  in_force: EgressStatus;
  store_status: "ok" | "stale" | "unreadable";
  destinations: EgressDestination[];
  updated_by?: string;
  updated_at?: string;
  max_cas: number;
  max_pem_bytes: number;
  doc_path: string;
}

/** PUT /api/platform/outbound-network — an empty password keeps the stored one. */
export interface OutboundNetworkUpdate {
  mode: EgressProxyMode;
  proxy_url: string;
  proxy_username: string;
  proxy_password: string;
  clear_proxy_password: boolean;
  no_proxy: string[];
  replace_unreadable?: boolean;
}

export type EgressKind =
  | "ok" | "dns" | "tcp" | "timeout" | "proxy" | "tls_untrusted" | "tls_hostname" | "tls_expired" | "tls" | "blocked" | "other";

/** POST /api/platform/outbound-network/test — one Test connection answer. */
export interface EgressProbeResult {
  target: string;
  host: string;
  ok: boolean;
  kind: EgressKind;
  stage: "dns" | "tcp" | "proxy" | "tls" | "done";
  message: string;
  detail?: string;
  via_proxy?: string;
  elapsed_ms: number;
  chain: EgressCertInfo[];
  trusted_by?: "system" | "inspection";
  inspection_detected: boolean;
  inspection_vendor?: string;
  trust_candidates: EgressCertInfo[];
}

/** Pick a catalogue destination or a free-form allowlisted https URL. */
export type EgressTarget = { destination_id: string } | { url: string };

/** GET /api/platform/alerting/host-route — secrets appear only as *_set. */
export interface PlatformAlertRoute {
  /** topic is empty for an API-key caller (the topic is a credential); topic_set always says whether one exists. */
  ntfy: { enabled: boolean; server: string; topic: string; topic_set: boolean; token_set: boolean; tiers: PlatformAlertTiers };
  sms: {
    enabled: boolean;
    account_sid: string;
    auth_token_set: boolean;
    from: string;
    to: string[];
    tiers: PlatformAlertTiers;
    max_per_hour: number;
  };
  page_routed: boolean;
  warning_routed: boolean;
  /** ok | stale (re-read failing, last good in force) | cached (never read since start-up; the on-host copy is in force) | unreadable (nothing in force). */
  store_status: "ok" | "stale" | "cached" | "unreadable";
  ignored_env: string[];
  updated_by?: string;
  updated_at?: string;
  sms_budget_remaining: number;
}

/** PUT body. An empty secret keeps the saved one; clear_* removes it. */
export interface PlatformAlertRouteUpdate {
  ntfy: { enabled: boolean; server: string; topic: string; token: string; clear_token: boolean; tiers: PlatformAlertTiers };
  sms: {
    enabled: boolean;
    account_sid: string;
    auth_token: string;
    clear_auth_token: boolean;
    from: string;
    to: string[];
    tiers: PlatformAlertTiers;
    max_per_hour: number;
  };
  replace_unreadable: boolean;
}

export type PlatformAlertVerdict = "ok" | "auth_rejected" | "rate_limited" | "unreachable" | "refused" | "not_configured";

export interface PlatformAlertTestResult {
  channel: "ntfy" | "sms";
  verdict: PlatformAlertVerdict;
  message: string;
}

export interface VrfRoutingInstance {
  name: string;
  /** "bgp_control_plane", or the VRF MIB the device answered ("mpls-l3vpn", "viptela-vpn", …). */
  source: string;
  /** The device's own word: vrf / vpn / routing-instance / vprn / vr. */
  kind?: string;
  /** Route distinguisher, when the source reports one. */
  rd?: string;
}

export interface VrfInterfacesResponse {
  device: { id: string; name?: string; vendor?: string };
  window: string;
  dialect: VrfDialect;
  coverage: VrfCoverage;
  groups: VrfInterfaceGroup[];
  routing_instances: VrfRoutingInstance[];
}

// ─────────────────────────────────────────────────────────────────────────────
// Feature→UI coverage set B (2026-09-05 audit). Types for backend capability
// that shipped without a surface: the WAN endpoint/circuit/policy projection,
// the persisted MTTD/MTTR snapshots, App-ID coverage + operator overrides, the
// service catalog and application registry, the app/service views of the flow
// plane, and the active-verification settings.
// ─────────────────────────────────────────────────────────────────────────────

/** One WAN (or WAN-connected) transport interface as the projector derives it
 *  (GET /api/wan/endpoints). `target_kind` is the PROVENANCE of the measurement
 *  target: a directly-connected peer, an operator-declared ISP next-hop, or a
 *  public reachability anchor. */
/** An operator's mark on one interface (GET/PUT /api/wan/marks). */
export type WanInterfaceMark = {
  tenant_id?: string;
  device_id: string;
  interface: string;
  mark: "wan" | "not_wan";
  updated_by?: string;
  updated_at?: string;
};

export type WanEndpoint = WanWhy & {
  device_id?: string;
  device: string;
  interface: string;
  address: string;
  measurable_addr: string;
  site?: string;
  connected_to_wan?: boolean;
  target?: string;
  target_kind?: WanTargetKind;
  target_label?: string;
};

/** One interface → its measurement target (GET /api/wan/circuits). A 1:1 link,
 *  not a mesh: `remote` is the target rendered as an endpoint. */
export type WanCircuit = {
  id: string;
  local: WanEndpoint;
  remote: WanEndpoint;
  kind: WanTargetKind;
  source: string;
  enabled: boolean;
};

/** The tenant's WAN measurement policy (GET/PUT /api/wan/policy) — the only
 *  persisted operator intent behind the projection above. `next_hops` is keyed
 *  by device or `device/interface`; its value is the ISP next-hop to measure. */
export type WanMeasurementPolicy = {
  tenant_id?: string;
  wan_pattern?: string;
  anchors?: string[];
  next_hops?: Record<string, string>;
  include_connected?: boolean;
  updated_by?: string;
  updated_at?: string;
};

/** One lifecycle phase of one incident, as persisted by the time-intelligence
 *  backfill. `complete:false` is the honest state: the phase has no measured
 *  duration and `blocked_by` / `missing_event` say what is still absent. */
export type IncidentTimeMetric = {
  metric_name: string;
  complete: boolean;
  started_at?: string;
  ended_at?: string;
  duration_ms: number;
  start_event_type: string;
  end_event_type: string;
  confidence: number;
  is_inferred: boolean;
  blocked_by?: string;
  missing_event?: string;
  /** End sources and provenance classes (governance policy 5): a recovery
   *  duration is charted only when its end class is a measurement of its
   *  family (timeMetricsSeries.countsAsMeasured). */
  start_source?: string;
  end_source?: string;
  start_class?: string;
  end_class?: string;
  calculated_at: string;
  calculation_version: string;
};

/** Similar past incidents (N-F4). Below the threshold `matches` is empty. */
export interface SimilarIncidentMatch {
  correlation_id: string;
  score: number;
  strength: "similar" | "strong";
  matched_on: string[];
  differences?: string[];
  occurred_at: string;
  partial?: boolean;
  /** How an operator recorded this past case was fixed (N-F4 residue). History, never the present cause. */
  resolution?: PastResolution;
}
/** A past case's recorded fix as similar-incident recall reports it. */
export interface PastResolution {
  kind: RcaResolutionKind;
  label: string;
  note?: string;
  change_id?: string;
  recorded_at: string;
}
/** How an RCA case was resolved — closed vocabulary (server: internal/rcaresolution). */
export type RcaResolutionKind =
  | "config_rollback" | "hardware_replace" | "provider_ticket" | "reboot"
  | "routing_change" | "capacity_add" | "no_action_transient" | "other";
export type RcaResolution = {
  id: string;
  correlation_id: string;
  kind: RcaResolutionKind;
  note?: string;
  change_id?: string;
  created_by: string;
  created_at: string;
};
export type RcaResolutionList = { correlation_id: string; resolutions: RcaResolution[]; count: number };
export type RcaResolutionCreate = { kind: RcaResolutionKind; note?: string; change_id?: string };
export interface SimilarIncidents {
  verdict: "similar_incidents" | "no_similar_incident";
  matches: SimilarIncidentMatch[];
  examined: number;
  incomplete: number;
  window: string;
  note: string;
  caveat: string;
}

/** One persisted phase-metric snapshot (GET /api/reliability/time-metrics). */
export type IncidentTimeMetricRow = {
  correlation_id: string;
  calculation_version: string;
  occurred_at: string;
  owner_domain: string;
  seam_type?: string;
  current_bottleneck: string;
  metrics: IncidentTimeMetric[];
  calculated_at: string;
  owner?: string;
  state?: string;
  internal: boolean;
  group_keys?: Record<string, string>;
  maintenance: boolean;
};

/** App-ID engine coverage (GET /api/appid/status). A count of -1 is the
 *  UNKNOWN sentinel: the override store did not answer, which must never be
 *  rendered as "this tenant declared none". */
export type AppIdStatus = {
  /** Whose numbers these are (appid_catalog.go handleAppIDStatus, CLAUDE.md
   *  §3a): "tenant" — the counts belong to the tenant named in `tenant` alone;
   *  "platform" — the platform owner's cross-tenant view, the ONLY reading in
   *  which the firewall/cloud attribution counts span tenants. */
  scope: "tenant" | "platform";
  /** The tenant the counts describe ("global" in the platform view). */
  tenant: string;
  attribution_precedence: string[];
  precedence_is_default: boolean;
  feeds_configured: boolean;
  catalog_prefixes: number;
  catalog_domains: number;
  ngfw_attributions: number;
  cloud_attributions: number;
  tenant_overrides: number;
  tenant_override_pfx: number;
  tenant_override_dom: number;
  tenant_overrides_unavailable?: boolean;
};

/** One operator-curated attribution override (GET/POST /api/appid/catalog) —
 *  the highest-precedence layer of the attribution ladder. */
export type AppCatalogEntry = {
  catalog_id: string;
  tenant_id: string;
  match_kind: string; // prefix | domain | asn | port
  match_value: string;
  app_label: string;
  confidence: number;
  source: string;
  version: number;
  created_at: string;
};
export type AppCatalogInput = {
  match_kind: string;
  match_value: string;
  app_label: string;
  confidence?: number;
};

/** One row of the application registry (GET/POST /api/applications). */
export type ApplicationRow = {
  application_id: string;
  tenant_id: string;
  name: string;
  owner_team: string;
  criticality: string;
  description: string;
  created_at: string;
  archived_at?: string;
};
/** Which storage backend is responsible for one registry's records, and can it
 *  serve (GET /api/registries/status, tracker 245). `active_backend` is "" when
 *  NOTHING stores the registry on the configured backend; it never names a
 *  different backend than the configured one — there is no failover. */
export type RegistryStorageStatus = {
  registry: string;
  label: string;
  configured_backend: string;      // postgres | file | memory
  active_backend: string;          // "" when unavailable
  persistence: string;             // persistent | ephemeral | ""
  available: boolean;
  healthy: boolean;
  reason?: string;
};
export type RegistryStorageReport = {
  configured_backend: string;
  persistence: string;
  backend_healthy: boolean;
  registries: RegistryStorageStatus[];
};
export type ApplicationInput = {
  name: string;
  owner_team?: string;
  criticality?: string;
  description?: string;
};

/** One row of the service catalog (GET/POST /api/services) — the registry the
 *  flow-plane service view attributes traffic against. Distinct from the cloud
 *  business-service catalog and from the application registry above. */
export type CatalogServiceRow = {
  service_id: string;
  tenant_id: string;
  name: string;
  criticality: string;
  description: string;
  created_at: string;
  archived_at?: string;
};
export type CatalogServiceInput = {
  name: string;
  criticality?: string;
  description?: string;
};
/** A versioned, append-only grouping rule. A new POST creates a new version. */
export type CatalogServiceSelector = {
  service_id: string;
  version: number;
  effective_from: string;
  spec: Record<string, unknown>;
  created_by: string;
  created_at: string;
};
/** An operational attachment: a probe, a path or a seam. */
export type CatalogServiceBinding = {
  binding_id: string;
  service_id: string;
  kind: string; // probe | path | seam
  ref: string;
  created_at: string;
};

/** One application's share of the flow plane (GET /api/flows/apps). `app` is
 *  "unknown" when nothing in the ladder named the destination — a first-class
 *  bucket, never a guess. */
export type FlowAppRow = {
  app: string;
  src_app?: string;
  tier: string; // confirmed | suspected | undetermined
  bytes: number;
  flows: number;
  dests: number;
  /** What the exporter's own DPI called it (IPFIX/NetFlow v9 IE 96), app-kind ids only. */
  exporter_app?: string;
  /** IE 95 as "<engine>:<selector>" or "20:<pen>:<selector>" (RFC 6759). */
  exporter_app_id?: string;
  /** app | service_class | unclassified | unknown */
  exporter_app_kind?: string;
};
export type FlowAppsResp = {
  apps: FlowAppRow[];
  count: number;
  coverage: { top_pairs: number; window_seconds: number; catalog_prefixes: number };
};

/** One catalog service's share of the flow plane (GET /api/flows/services).
 *  `attributed:false` means the service has no usable selector yet, so its
 *  zero bytes are UNMEASURED rather than idle. */
export type FlowServiceRow = {
  service_id: string;
  name: string;
  criticality: string;
  attributed: boolean;
  bytes: number;
  flows: number;
};

/** Active-verification settings for the caller's tenant
 *  (GET/PUT /api/settings/verification). No secret is ever returned:
 *  `ssh_configured` is a sign-in saved here before 2026-12-13 and still in use;
 *  `device_login` says whether a device login resolves for the tenant. */
export type VerificationSettings = {
  tenant_id: string;
  enabled: boolean;
  feature: boolean;
  ssh_configured: boolean;
  ssh_user: string;
  ssh_port: number;
  device_login?: boolean;
  config_unavailable?: boolean;
  config_error?: string;
};
/** Absent fields are left untouched; `clear_ssh` removes an older sign-in. */
export type VerificationSettingsPatch = {
  enabled?: boolean;
  clear_ssh?: boolean;
};


/** GET /api/features — optional UI surfaces, plus the CALLER's atomic AI
 *  entitlements (tracker 337 N-A7; see lib/aiEntitlements). Absent on a
 *  server that predates N-A7. */
export interface FeatureFlags {
  copilot?: boolean;
  device_ssh?: boolean;
  /** Configuration backup + drift (FEATURE_CONFIG_BACKUP). */
  config_backup?: boolean;
  lldp_discovery?: boolean; // neighbor discovery switches (running value)
  cdp_discovery?: boolean;
  active_verification?: boolean;
  processors?: boolean;
  ai_entitlements?: string[];
  /** Model-backed Iris: the AI add-on and the platform switch (platform-level). */
  ai_models?: AIModelsState;
}

/**
 * Model-backed Iris on this installation (owner 2026-11-12/13): the
 * `iris_model` licence add-on, then the platform administrator's console-only
 * switches. "unlicensed" | "off" | "on".
 */
export interface AIModelsState {
  state: "unlicensed" | "off" | "on";
  licensed: boolean;
  models_on: boolean;
  investigations_on: boolean;
}

export const api = {
  // ---- BGP Operations (item 10) ----
  bgpWatchlist: () => request<BgpWatchlistResp>("/api/bgp/watchlist"),
  bgpWatchAdd: (resource: string, note = "") =>
    request<{ ok: boolean; resource: string; kind: string }>("/api/bgp/watchlist", {
      method: "POST", body: JSON.stringify({ resource, note }),
    }),
  bgpWatchDelete: (resource: string) =>
    request<{ ok: boolean }>(`/api/bgp/watchlist?resource=${encodeURIComponent(resource)}`, { method: "DELETE" }),
  bgpStatus: (resource: string) =>
    request<BgpStatusResp>(`/api/bgp/resource?resource=${encodeURIComponent(resource)}&view=status`),
  bgpUpdates: (resource: string, hours = 8) =>
    request<BgpUpdatesResp>(`/api/bgp/resource?resource=${encodeURIComponent(resource)}&view=updates&hours=${hours}`),
  bgpWhois: (resource: string) =>
    request<{ resource: string; rdap: unknown }>(`/api/bgp/resource?resource=${encodeURIComponent(resource)}&view=whois`),
  // ---- BGP depth (item 10 completion) ----
  /** No resource = the caller's own watchlist prefixes (tenant-scoped). */
  bgpRpki: (resource?: string) =>
    request<BgpRpkiResp>(`/api/bgp/rpki${resource ? `?resource=${encodeURIComponent(resource)}` : ""}`),
  bgpAspa: (asn: string) =>
    request<BgpAspaResp>(`/api/bgp/aspa?resource=${encodeURIComponent(asn)}`),
  bgpGeofeed: (resource: string) =>
    request<BgpGeofeedResp>(`/api/bgp/geofeed?resource=${encodeURIComponent(resource)}`),
  bgpAsPathGraph: (prefix: string) =>
    request<BgpAsPathGraph>(`/api/bgp/aspath-graph?prefix=${encodeURIComponent(prefix)}`),
  /** `since` is the cursor from the previous page's `next`. */
  bgpFeed: (since = 0, limit = 200) =>
    request<BgpFeedResp>(`/api/bgp/feed?since=${since}&limit=${limit}`),
  // ---- BGP alerting · incident classes · bogons (tracker #1/#5/#10) ----
  bgpAlerts: (limit = 100) =>
    request<BgpAlertsResp>(`/api/bgp/alerts?limit=${limit}`),
  bgpAlertConfig: () => request<BgpAlertConfigResp>("/api/bgp/alerts/config"),
  setBgpAlertConfig: (config: BgpAlertPolicy) =>
    request<{ ok: boolean; config: BgpAlertPolicy }>("/api/bgp/alerts/config", {
      method: "PUT",
      body: JSON.stringify(config),
    }),
  bgpBogons: (limit = 100) =>
    request<BgpBogonsResp>(`/api/bgp/bogons?limit=${limit}`),
  /** BMP sessions (FEATURE_BMP). A 404 means the receiver is not running — the
   *  Peers tab renders that as its own state, never as "no peer is down". */
  bgpBmpSessions: () => request<BgpBmpSessionsResp>("/api/bgp/bmp/sessions"),

  // ---- tenant display preferences (Wave 4 #11: time display, per-tenant) ----
  getDisplaySettings: () =>
    request<{ tenant_id: string; time_display: "local" | "utc" }>("/api/settings/display"),
  setDisplaySettings: (timeDisplay: "local" | "utc") =>
    request<{ tenant_id: string; time_display: "local" | "utc" }>("/api/settings/display", {
      method: "PUT", body: JSON.stringify({ time_display: timeDisplay }),
    }),
  // The tenant's team-default Overview: one of its own dashboards, or the
  // built-in Overview. GET for everyone; PUT needs administration:admin.
  getOverviewDefault: () => request<OverviewDefault>("/api/settings/overview-default"),
  setOverviewDefault: (dashboardId: string) =>
    request<OverviewDefault>("/api/settings/overview-default", {
      method: "PUT", body: JSON.stringify({ dashboard_id: dashboardId }),
    }),
  resetOverviewDefault: () =>
    request<OverviewDefault>("/api/settings/overview-default", {
      method: "PUT", body: JSON.stringify({ reset: true }),
    }),

  // ---- tenant governance settings (Wave 4 #11: real Settings editors) ----
  // Required tags — the per-tenant list that drives missingTags + the coverage
  // compliance report. PUT is admin-gated + audited server-side.
  getRequiredTags: () => request<RequiredTagsSettings>("/api/settings/required-tags"),
  setRequiredTags: (tags: string[]) =>
    request<RequiredTagsSettings>("/api/settings/required-tags", {
      method: "PUT", body: JSON.stringify({ required_tags: tags }),
    }),
  resetRequiredTags: () =>
    request<RequiredTagsSettings>("/api/settings/required-tags", {
      method: "PUT", body: JSON.stringify({ reset: true }),
    }),
  // RCA window — the tenant's default read window (hours) for the cloud
  // signal/RCA surfaces when a view names none. Server clamps to 1..168.
  getRcaWindow: () => request<RcaWindowSettings>("/api/settings/rca-window"),
  setRcaWindow: (hours: number) =>
    request<RcaWindowSettings>("/api/settings/rca-window", {
      method: "PUT", body: JSON.stringify({ rca_window_hours: hours }),
    }),
  resetRcaWindow: () =>
    request<RcaWindowSettings>("/api/settings/rca-window", {
      method: "PUT", body: JSON.stringify({ reset: true }),
    }),
  // Attribution precedence — tenant ordering of the resolver's precedence
  // classes (must be a permutation of the server's known classes).
  getAttributionPrecedence: () =>
    request<AttributionPrecedenceSettings>("/api/settings/attribution-precedence"),
  setAttributionPrecedence: (order: string[]) =>
    request<AttributionPrecedenceSettings>("/api/settings/attribution-precedence", {
      method: "PUT", body: JSON.stringify({ attribution_precedence: order }),
    }),
  resetAttributionPrecedence: () =>
    request<AttributionPrecedenceSettings>("/api/settings/attribution-precedence", {
      method: "PUT", body: JSON.stringify({ reset: true }),
    }),
  // Seam-ownership registry (#113) — owner class → the tenant's actual
  // responsible party, joined into RCA ownership + ticket assignment.
  getSeamOwners: () => request<SeamOwnersSettings>("/api/settings/seam-owners"),
  setSeamOwners: (owners: Record<string, SeamOwnerEntry>) =>
    request<SeamOwnersSettings>("/api/settings/seam-owners", {
      method: "PUT", body: JSON.stringify({ seam_owners: owners }),
    }),
  resetSeamOwners: () =>
    request<SeamOwnersSettings>("/api/settings/seam-owners", {
      method: "PUT", body: JSON.stringify({ reset: true }),
    }),
  // Recent governance-settings changes (who/when/what) — admin-gated,
  // scoped server-side to the caller's audit visibility.
  getGovernanceAudit: (limit = 50) =>
    request<{ events: GovernanceAuditEvent[]; count: number }>(
      `/api/settings/governance-audit?limit=${limit}`),

  // ---- auth ----
  // Returns { mfaRequired:false } on success (session set), or
  // { mfaRequired:true, mfaToken } when the account has MFA — complete via mfaLogin,
  // or { mustChangePassword:true } when the account's Security Settings withhold
  // the session until the password is reset (F-68: password expiry /
  // reset-on-first-login). In that last case there is NO token in the response —
  // falling through to setToken(undefined) would leave the SPA believing it was
  // signed in with an empty credential.
  login: async (username: string, password: string): Promise<{
    mfaRequired: boolean; mfaToken?: string;
    mustChangePassword?: boolean; message?: string;
  }> => {
    const r = await request<LoginResponse & {
      mfa_required?: boolean; mfa_token?: string;
      must_change_password?: boolean; reason?: string; message?: string;
    }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    if (r.mfa_required && r.mfa_token) return { mfaRequired: true, mfaToken: r.mfa_token };
    if (r.must_change_password) {
      return { mfaRequired: false, mustChangePassword: true, message: r.message };
    }
    sweepScopedUIState(); // previous principal's UI state must not leak in (M21)
    setToken(r.token);
    setRefresh(r.refresh_token ?? null);
    markFreshLogin();
    fireAuthChange(true);
    return { mfaRequired: false };
  },
  // Complete the login MFA challenge with the one-time code → issues the session.
  mfaLogin: async (mfaToken: string, code: string) => {
    const r = await request<LoginResponse>("/api/auth/mfa/login", {
      method: "POST",
      body: JSON.stringify({ mfa_token: mfaToken, code }),
    });
    sweepScopedUIState(); // previous principal's UI state must not leak in (M21)
    setToken(r.token);
    setRefresh(r.refresh_token ?? null);
    markFreshLogin();
    fireAuthChange(true);
    return r;
  },
  // MFA self-service (authed).
  mfaStatus: () => request<{ enabled: boolean; pending: boolean; local: boolean }>("/api/auth/mfa/status"),
  mfaSetup: () => request<{ secret: string; uri: string }>("/api/auth/mfa/setup", { method: "POST" }),
  mfaActivate: (code: string) => request<{ enabled: boolean }>("/api/auth/mfa/activate", { method: "POST", body: JSON.stringify({ code }) }),
  mfaDisable: (code: string) => request<{ enabled: boolean }>("/api/auth/mfa/disable", { method: "POST", body: JSON.stringify({ code }) }),
  // Admin recovery: clear a user's MFA (lost device).
  // The target is named by its PRINCIPAL ID (tracker 300); the field name stays
  // `username` for wire compatibility and carries the id.
  adminResetMfa: (userID: string) => request<{ enabled: boolean }>("/api/users/mfa-reset", { method: "POST", body: JSON.stringify({ user_id: userID, username: userID }) }),
  logout: async () => {
    const rt = getRefresh();
    if (rt) {
      // Best-effort server-side revoke of the refresh token.
      await fetch("/api/auth/logout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: rt }),
      }).catch(() => {});
    }
    // Tokens + per-scope UI state (kpihist family, active scope) in one sweep —
    // shared with the 401 clear path so the two can never drift apart (M21).
    clearSession();
    fireAuthChange(false);
  },
  // SSO (OIDC/SAML/LDAP via Keycloak). Config is public; the login flow is a
  // full-page redirect (the browser must follow 302s to the IdP and back).
  ssoConfig: () => request<SSOConfig>("/api/auth/sso/config"),
  // ssoLoginUrl mints the browser-side login-CSRF nonce (M20) and carries it as
  // `fe_state` — the backend should thread it through its SSO transaction and
  // echo it back in the callback fragment as `state` (captureSSORedirect
  // verifies the round-trip). Until the backend echoes it, the nonce still
  // proves "this tab started an SSO login", which is what blocks a delivered
  // fragment. Call ONLY when actually navigating (it arms the nonce).
  ssoLoginUrl: (idp?: string) => {
    const st = newSSOState();
    try { sessionStorage.setItem(SSO_STATE_KEY, st); } catch { /* fail closed at capture */ }
    stashSSOReturn(); // deep links keep their page across the IdP round trip
    const qs = new URLSearchParams();
    if (idp) qs.set("idp", idp);
    qs.set("fe_state", st);
    return `/api/auth/sso/login?${qs.toString()}`;
  },

  // Auth-method discovery for the login page (which sign-in options are enabled).
  // resolveLoginLocator turns a per-tenant sign-in URL in the address bar into a
  // candidate realm SERVER-SIDE and arms the signed, HttpOnly candidate cookie.
  // A no-op on every other path. The raw slug is never trusted for anything —
  // it is handed to the api, which resolves it to the immutable tenant id.
  resolveLoginLocator: async (): Promise<LoginLocator | null> => {
    // Called on EVERY sign-in page load, locator or not. A blank path is how the
    // generic page says "no candidate": the server clears any candidate cookie
    // an earlier tenant link left behind, so /  always shows the platform's own
    // full sign-in page rather than the last tenant's filtered one.
    const path = loginLocatorPath(window.location.pathname) ?? "";
    try {
      const r = await request<{ locator: LoginLocator | null }>(`/api/auth/locator?path=${encodeURIComponent(path)}`);
      return r.locator ?? null;
    } catch {
      return null; // unresolvable locator => the generic sign-in page
    }
  },
  // authMethods arms the candidate FIRST so the provider list comes back
  // already filtered to that tenant's connections.
  authMethods: async (): Promise<AuthMethods> => {
    await api.resolveLoginLocator();
    return request<AuthMethods>("/api/auth/methods");
  },

  // Direct (native) LDAP / TACACS+ logins — same session-issuing contract as login().
  ldapLogin: async (username: string, password: string) => {
    const r = await request<LoginResponse>("/api/auth/ldap/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    sweepScopedUIState(); // previous principal's UI state must not leak in (M21)
    setToken(r.token);
    setRefresh(r.refresh_token ?? null);
    markFreshLogin();
    fireAuthChange(true);
    return r;
  },
  tacacsLogin: async (username: string, password: string) => {
    const r = await request<LoginResponse>("/api/auth/tacacs/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    sweepScopedUIState(); // previous principal's UI state must not leak in (M21)
    setToken(r.token);
    setRefresh(r.refresh_token ?? null);
    markFreshLogin();
    fireAuthChange(true);
    return r;
  },

  // SSO/OIDC admin config (admin-gated; the client secret is write-only on the
  // server). GET/PUT return the redacted config plus whether the provider is ready.
  oidcConfig: () => request<{ config: OidcConfig; ready: boolean }>("/api/auth/oidc/config"),
  saveOidcConfig: (cfg: Partial<OidcConfig> & { client_secret?: string }) =>
    request<{ config: OidcConfig; ready: boolean }>("/api/auth/oidc/config", { method: "PUT", body: JSON.stringify(cfg) }),

  // GUI-configurable SSO — Keycloak-brokered identity providers (platform-admin
  // gated). The client secret is write-only (GET returns client_secret_set);
  // PUT reports whether the change was applied to Keycloak plus any warnings
  // (e.g. Keycloak unreachable → saved but not applied).
  // The caller's own elevated access: what is held, and how to end it.
  elevation: () => request<ElevationStatus>("/api/auth/elevation"),
  endElevation: () => request<void>("/api/auth/elevation", { method: "DELETE" }),

  ssoIdps: () => request<SsoIdpListResponse>("/api/auth/sso/idp"),
  saveSsoIdp: (idp: SsoIdP) =>
    request<SsoIdpSaveResponse>(`/api/auth/sso/idp/${encodeURIComponent(idp.alias)}`, { method: "PUT", body: JSON.stringify(idp) }),
  deleteSsoIdp: (alias: string) =>
    request<void>(`/api/auth/sso/idp/${encodeURIComponent(alias)}`, { method: "DELETE" }),
  testSsoIdp: (alias: string) =>
    request<SsoIdpTestResult>(`/api/auth/sso/idp/${encodeURIComponent(alias)}/test`, { method: "POST" }),

  // Tenant-managed identity providers (tracker 276). Same store, tenant half:
  // a tenant administrator manages the connections of its OWN tenant, and the
  // owning tenant is stamped from the token — there is deliberately no tenant
  // field to send. Each row carries the per-tenant sign-in and callback URLs an
  // IdP team registers on their side.
  tenantSsoIdps: () => request<TenantSsoIdpListResponse>("/api/auth/sso/tenant-idp"),
  tenantSsoIdp: (alias: string) =>
    request<TenantSsoIdpRow>(`/api/auth/sso/tenant-idp/${encodeURIComponent(alias)}`),
  saveTenantSsoIdp: (alias: string, idp: Omit<SsoIdP, "alias">) =>
    request<TenantSsoIdpRow>(`/api/auth/sso/tenant-idp/${encodeURIComponent(alias)}`, { method: "PUT", body: JSON.stringify(idp) }),
  deleteTenantSsoIdp: (alias: string) =>
    request<void>(`/api/auth/sso/tenant-idp/${encodeURIComponent(alias)}`, { method: "DELETE" }),

  // Native-provider admin config (admin-gated; secrets are write-only on the server).
  ldapConfig: () => request<{ config: LdapConfig }>("/api/auth/ldap/config"),
  saveLdapConfig: (cfg: Partial<LdapConfig> & { bind_password?: string }) =>
    request<{ config: LdapConfig }>("/api/auth/ldap/config", { method: "PUT", body: JSON.stringify(cfg) }),
  testLdap: (username?: string, password?: string) =>
    request<AuthTestResult>("/api/auth/ldap/test", { method: "POST", body: JSON.stringify({ username, password }) }),
  tacacsConfig: () => request<{ config: TacacsConfig }>("/api/auth/tacacs/config"),
  saveTacacsConfig: (cfg: Partial<TacacsConfig> & { secret?: string }) =>
    request<{ config: TacacsConfig }>("/api/auth/tacacs/config", { method: "PUT", body: JSON.stringify(cfg) }),
  testTacacs: (username?: string, password?: string) =>
    request<AuthTestResult>("/api/auth/tacacs/test", { method: "POST", body: JSON.stringify({ username, password }) }),

  // Features page (tracker 348) — platform-owner only; switches are platform-global.
  platformFeatures: () => request<PlatformFeatures>("/api/platform/features"),
  setPlatformFeature: (env: string, value: boolean, acknowledge?: string) =>
    request<{ feature: PlatformFeature; restart_pending: boolean }>("/api/platform/features", {
      method: "PUT",
      body: JSON.stringify(acknowledge ? { env, value, acknowledge } : { env, value }),
    }),
  restartPlatform: () => request<{ status: string }>("/api/platform/restart", { method: "POST" }),

  // Platform alerts (owner 2026-11-11) — where the stack's OWN alerts go.
  // Platform-owner only (requirePlatformAdmin); a tenant admin gets 403.
  platformAlertRoute: () => request<PlatformAlertRoute>("/api/platform/alerting/host-route"),
  savePlatformAlertRoute: (u: PlatformAlertRouteUpdate) =>
    request<PlatformAlertRoute>("/api/platform/alerting/host-route", { method: "PUT", body: JSON.stringify(u) }),
  testPlatformAlertRoute: (channel: "ntfy" | "sms") =>
    request<PlatformAlertTestResult>("/api/platform/alerting/host-route/test", {
      method: "POST",
      body: JSON.stringify({ channel }),
    }),

  // Outbound network (2026-12-03) — the proxy + TLS-inspection CAs every
  // outbound client rides. Platform-owner only (requirePlatformAdmin).
  outboundNetwork: () => request<OutboundNetworkView>("/api/platform/outbound-network"),
  saveOutboundNetwork: (u: OutboundNetworkUpdate) =>
    request<OutboundNetworkView>("/api/platform/outbound-network", { method: "PUT", body: JSON.stringify(u) }),
  addOutboundCA: (pem: string, label: string) =>
    request<OutboundNetworkView>("/api/platform/outbound-network/cas", { method: "POST", body: JSON.stringify({ pem, label }) }),
  removeOutboundCA: (fingerprint: string) =>
    request<OutboundNetworkView>("/api/platform/outbound-network/cas", { method: "DELETE", body: JSON.stringify({ fingerprint }) }),
  testOutbound: (target: EgressTarget) =>
    request<EgressProbeResult>("/api/platform/outbound-network/test", { method: "POST", body: JSON.stringify(target) }),
  trustOutboundCA: (target: EgressTarget, fingerprint: string, label = "") =>
    request<OutboundNetworkView>("/api/platform/outbound-network/trust", {
      method: "POST",
      body: JSON.stringify({ ...target, fingerprint, label }),
    }),

  // Token policy (access/refresh lifetimes) — admin-gated, clamped server-side.
  tokenPolicy: () => request<TokenPolicy>("/api/auth/token-policy"),
  saveTokenPolicy: (p: { access_ttl_seconds: number; refresh_ttl_seconds: number }) =>
    request<TokenPolicy>("/api/auth/token-policy", { method: "PUT", body: JSON.stringify(p) }),

  me: () => request<AuthUser>("/api/auth/me"),
  // username is supplied only by the unauthenticated login-window flow; omit it
  // when already signed in (the server takes the account from the token).
  changePassword: (current_password: string, new_password: string, username?: string) =>
    request<{ status: string }>("/api/auth/change-password", {
      method: "POST",
      body: JSON.stringify(username ? { username, current_password, new_password } : { current_password, new_password }),
    }),

  // The caller's resolved password rules (Security Policy #24) — advisory; the
  // server re-validates authoritatively on change.
  passwordPolicy: () =>
    request<{ min_length: number; complexity_classes: number }>("/api/auth/password-policy"),

  health: () => request<Health>("/api/health"),
  stackHealth: () => request<StackHealth>("/api/stack/health"),
  // hideSystem leaves out accepted calls between Correlix's own services, which
  // are nearly every row of the trail. Filtered by the server, before the limit.
  audit: (q: AuditQuery, limit = 200, offset = 0) =>
    request<AuditPage>(`/api/audit?${auditParams(q)}&limit=${limit}&offset=${offset}&envelope=1`),
  /** Saves the filtered trail as a file. Resolves to false when the file could
   *  not hold all of it. */
  auditExport: async (q: AuditQuery, format: "csv" | "json"): Promise<boolean> => {
    const res = await authedFetch(`/api/audit?${auditParams(q)}&format=${format}`);
    if (!res.ok) return failedResponse(res);
    await downloadResponse(res, reportFileNameFrom(res.headers.get("Content-Disposition")) ?? `audit-log.${format}`);
    return res.headers.get("X-Page-Complete") !== "false";
  },

  // Notification channels (UI-configurable; secrets write-only). _set booleans
  // tell the form whether a secret is stored without revealing it.
  smtpConfig: () => request<SmtpConfig>("/api/notify/smtp"),
  saveSmtpConfig: (c: Partial<SmtpConfig>) => request<SmtpConfig>("/api/notify/smtp", { method: "PUT", body: JSON.stringify(c) }),
  testSmtp: () => request<{ status: string }>("/api/notify/smtp/test", { method: "POST" }),
  twilioConfig: () => request<TwilioConfig>("/api/notify/twilio"),
  saveTwilioConfig: (c: Partial<TwilioConfig>) => request<TwilioConfig>("/api/notify/twilio", { method: "PUT", body: JSON.stringify(c) }),
  testTwilio: () => request<{ status: string }>("/api/notify/twilio/test", { method: "POST" }),
  ntfyConfig: () => request<NtfyConfig>("/api/notify/ntfy"),
  saveNtfyConfig: (c: Partial<NtfyConfig>) => request<NtfyConfig>("/api/notify/ntfy", { method: "PUT", body: JSON.stringify(c) }),
  testNtfy: () => request<{ status: string }>("/api/notify/ntfy/test", { method: "POST" }),
  slackConfig: () => request<SlackConfig>("/api/notify/slack"),
  saveSlackConfig: (c: Partial<SlackConfig>) => request<SlackConfig>("/api/notify/slack", { method: "PUT", body: JSON.stringify(c) }),
  testSlack: () => request<{ status: string }>("/api/notify/slack/test", { method: "POST" }),
  pagerDutyConfig: () => request<PagerDutyConfig>("/api/notify/pagerduty"),
  savePagerDutyConfig: (c: Partial<PagerDutyConfig>) => request<PagerDutyConfig>("/api/notify/pagerduty", { method: "PUT", body: JSON.stringify(c) }),
  testPagerDuty: () => request<{ status: string }>("/api/notify/pagerduty/test", { method: "POST" }),
  // Teams + SNS (G10). Same platform-gated GET/PUT/test shape as the five
  // above; a PUT that omits `webhook_url` keeps the stored Teams secret.
  notifyTeams: () => request<TeamsConfig>("/api/notify/teams"),
  notifyTeamsUpdate: (c: Partial<TeamsConfig>) => request<TeamsConfig>("/api/notify/teams", { method: "PUT", body: JSON.stringify(c) }),
  notifyTeamsTest: () => request<{ status: string }>("/api/notify/teams/test", { method: "POST" }),
  notifySNS: () => request<SNSConfig>("/api/notify/sns"),
  notifySNSUpdate: (c: Partial<SNSConfig>) => request<SNSConfig>("/api/notify/sns", { method: "PUT", body: JSON.stringify(c) }),
  notifySNSTest: () => request<{ status: string }>("/api/notify/sns/test", { method: "POST" }),

  // Contact points — reusable, tenant-scoped delivery audiences (email group /
  // slack / webhook) referenced by reports. Managed in the Notifications section.
  contactPoints: () => request<ContactPoint[]>("/api/notify/contact-points"),
  saveContactPoint: (c: Partial<ContactPoint>) =>
    c.id
      ? request<ContactPoint>(`/api/notify/contact-points/${encodeURIComponent(c.id)}`, { method: "PUT", body: JSON.stringify(c) })
      : request<ContactPoint>("/api/notify/contact-points", { method: "POST", body: JSON.stringify(c) }),
  deleteContactPoint: (id: string) => request<void>(`/api/notify/contact-points/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // Notification contacts (A5) — the workspace's own email addresses and SMS
  // numbers for alerts. The platform's SMTP / Twilio / SNS provider carries
  // them; a workspace never sets a provider secret.
  alertContacts: () => request<AlertContactsView>("/api/notify/alert-contacts"),
  createAlertContact: (c: AlertContactInput) =>
    request<AlertContact>("/api/notify/alert-contacts", { method: "POST", body: JSON.stringify(c) }),
  updateAlertContact: (id: string, c: Partial<AlertContactInput>) =>
    request<AlertContact>(`/api/notify/alert-contacts/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(c) }),
  deleteAlertContact: (id: string) =>
    request<{ deleted: boolean }>(`/api/notify/alert-contacts/${encodeURIComponent(id)}`, { method: "DELETE" }),
  testAlertContact: (id: string) =>
    request<{ status: string }>(`/api/notify/alert-contacts/${encodeURIComponent(id)}/test`, { method: "POST" }),
  // Security notifications (N1/A5): the policy matrix and the episodes.
  securityNotifyPolicy: () => request<SecNotifyPolicy>("/api/security/notifications/policy"),
  securityNotifyEpisodes: (state?: "open" | "resolved") =>
    request<{ episodes: SecNotifyEpisode[] }>(`/api/security/notifications/episodes?limit=200${state ? `&state=${state}` : ""}`),
  ackSecurityNotifyEpisode: (id: string, note: string) =>
    request<SecNotifyEpisode>(`/api/security/notifications/episodes/${encodeURIComponent(id)}/ack`, {
      method: "POST", body: JSON.stringify({ note }),
    }),
  devices: () => request<Device[]>("/api/devices"),

  // Port Intelligence (#94) — the interfaces/ports/optics workbench.
  portInterfaces: (qs = "") => request<{ interfaces: PortRow[]; total: number; limit: number; offset: number }>(`/api/infrastructure/interfaces${qs ? "?" + qs : ""}`),
  portInterfaceDetail: (id: string) => request<PortRow>(`/api/infrastructure/interfaces/${encodeURIComponent(id)}`),
  portSummary: () => request<{ total_ports: number; by_state: Record<string, number>; rca_attached: number }>("/api/infrastructure/port-summary"),
  portModuleTypes: () => request<{ module_families: string[]; media_types: string[]; supported_status: string[]; detection_methods: string[] }>("/api/infrastructure/module-types"),
  portFilterOptions: () => request<Record<string, string[]>>("/api/infrastructure/port-filter-options"),
  portSignatures: () => request<{ signatures: { id: string; name: string; seams: string }[] }>("/api/infrastructure/port-signatures"),
  upsertDevice: (d: Partial<Device>) =>
    request<Device>("/api/devices", { method: "POST", body: JSON.stringify(d) }),
  deleteDevice: (id: string) =>
    request<void>(`/api/devices/${encodeURIComponent(id)}`, { method: "DELETE" }),
  /** Whether Correlix is collecting from one device, and why. */
  deviceMonitoring: (id: string) =>
    request<DeviceMonitoring>(`/api/devices/${encodeURIComponent(id)}/monitoring`),
  collectors: () => request<CollectorStatus[]>("/api/collectors"),
  discoveryConfig: () => request<DiscoveryConfigEnvelope>("/api/discovery/config"),
  saveDiscoveryConfig: (c: DiscoveryConfigInput) =>
    request<DiscoveryConfigEnvelope>("/api/discovery/config", { method: "PUT", body: JSON.stringify(c) }),
  discoveryScopes: () => request<DiscoveryScopesEnvelope>("/api/discovery/scopes"),
  createDiscoveryScope: (s: DiscoveryScopeInput) =>
    request<DiscoveryScope>("/api/discovery/scopes", { method: "POST", body: JSON.stringify(s) }),
  updateDiscoveryScope: (id: string, s: DiscoveryScopeInput) =>
    request<DiscoveryScope>(`/api/discovery/scopes/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(s) }),
  deleteDiscoveryScope: (id: string) =>
    request<void>(`/api/discovery/scopes/${encodeURIComponent(id)}`, { method: "DELETE" }),
  alerts: () => request<Alert[]>("/api/alerts"),
  // Alert episodes: grouped firings + triage. Actor is always the signed-in
  // principal (stamped server-side); mute/snooze pause notifications only.
  alertEpisodes: (status: "open" | "active" | "cleared" | "closed" | "all" = "open") =>
    request<AlertEpisodeList>(`/api/alerts/episodes?status=${encodeURIComponent(status)}`),
  episodeAck: (id: string, acknowledged: boolean) =>
    request<AlertEpisode & { people?: Record<string, string> }>(`/api/alerts/episodes/${encodeURIComponent(id)}/ack`, { method: "POST", body: JSON.stringify({ acknowledged }) }),
  episodeAssign: (id: string, assignee: string) =>
    request<AlertEpisode & { people?: Record<string, string> }>(`/api/alerts/episodes/${encodeURIComponent(id)}/assign`, { method: "POST", body: JSON.stringify({ assignee }) }),
  episodeMute: (id: string, muted: boolean) =>
    request<AlertEpisode & { people?: Record<string, string> }>(`/api/alerts/episodes/${encodeURIComponent(id)}/mute`, { method: "POST", body: JSON.stringify({ muted }) }),
  episodeSnooze: (id: string, until: string) =>
    request<AlertEpisode & { people?: Record<string, string> }>(`/api/alerts/episodes/${encodeURIComponent(id)}/snooze`, { method: "POST", body: JSON.stringify({ until }) }),
  episodeNote: (id: string, text: string) =>
    request<AlertEpisode & { people?: Record<string, string> }>(`/api/alerts/episodes/${encodeURIComponent(id)}/notes`, { method: "POST", body: JSON.stringify({ text }) }),
  // Maintenance windows (item 121): declared planned-work periods. A covering
  // window pauses alert NOTIFICATIONS only (same honesty rule as mute/snooze)
  // and stamps reliability rollups as planned maintenance.
  maintenanceWindows: () =>
    request<{ windows: MaintenanceWindow[]; count: number }>("/api/alerts/maintenance-windows"),
  maintenanceWindowCreate: (body: MaintenanceWindowInput) =>
    request<MaintenanceWindow>("/api/alerts/maintenance-windows", { method: "POST", body: JSON.stringify(body) }),
  maintenanceWindowUpdate: (id: string, body: MaintenanceWindowInput) =>
    request<MaintenanceWindow>(`/api/alerts/maintenance-windows/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(body) }),
  maintenanceWindowDelete: (id: string) =>
    request<{ deleted: string }>(`/api/alerts/maintenance-windows/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // Pipeline processors (item 121): structured per-tenant redact/drop/set rules
  // compiled into the ingest router. Admin-gated server-side.
  processorRules: () =>
    request<{ rules: ProcessorRule[]; count: number }>("/api/pipeline/processors"),
  processorRuleCreate: (body: ProcessorRuleInput) =>
    request<ProcessorRule>("/api/pipeline/processors", { method: "POST", body: JSON.stringify(body) }),
  processorRuleUpdate: (id: string, body: ProcessorRuleInput) =>
    request<ProcessorRule>(`/api/pipeline/processors/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(body) }),
  processorRuleDelete: (id: string) =>
    request<{ deleted: string }>(`/api/pipeline/processors/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // `draft` previews an UNSAVED processor alongside the saved chain, so the
  // wizard can show the effect of the rule being written.
  processorPreview: (lane: string, event: Record<string, unknown>, draft?: ProcessorRuleInput) =>
    request<ProcessorPreview>("/api/pipeline/processors/preview", {
      method: "POST", body: JSON.stringify({ lane, event, processor: draft }),
    }),
  // The engine describes itself: registered actions/matchers + the managed-rule
  // catalog. The wizard renders from this, so a newly-registered plugin shows up
  // with no frontend change.
  processorCatalog: () => request<ProcessorCatalog>("/api/pipeline/processors/catalog"),
  processorClone: (body: { managed_rule_id: string; lane: string; field: string; order?: number }) =>
    request<ProcessorRule>("/api/pipeline/processors/clone", { method: "POST", body: JSON.stringify(body) }),
  // Reveal one sealed value. Requires sensitive_data:admin; every call is
  // audited server-side, including the refusals. `reason` is REQUIRED (1–512
  // characters; owner decision 14): without one the server answers 400.
  processorUnseal: (body: { value: string; reason: string; processor_id?: string; field?: string; data_type?: string }) =>
    request<{ value: string; field?: string; data_type?: string; processor_id?: string; key_version?: number }>(
      "/api/pipeline/processors/unseal", { method: "POST", body: JSON.stringify(body) }),
  // The compliance view: who revealed sensitive data, when, and why. Filtered
  // SERVER-side to reveal events — a client-side filter over a capped page
  // would render empty whenever reveals sit below the newest rows, and a
  // compliance surface that says "nobody read anything" when someone did is
  // the one failure this must not have.
  sealAccessAudit: (limit = 200) =>
    request<AuditEvent[]>(`/api/pipeline/processors/unseal/audit?limit=${limit}`),
  // Advance this tenant's sealing key. Values already sealed keep opening —
  // each names the version that sealed it.
  sealRotate: () =>
    request<{ key_version: number; note: string }>(
      "/api/pipeline/processors/seal/rotate", { method: "POST", body: "{}" }),
  processorVersions: (id: string) =>
    request<{ versions: ProcessorVersion[]; count: number }>(
      `/api/pipeline/processors/${encodeURIComponent(id)}/versions`),
  processorRollback: (id: string, version: number) =>
    request<ProcessorRule>(`/api/pipeline/processors/${encodeURIComponent(id)}/versions/${version}`, { method: "POST" }),
  rules: () => request<Rule[]>("/api/rules"),
  addRule: (r: Rule) =>
    request<Rule>("/api/rules", { method: "POST", body: JSON.stringify(r) }),
  // Only operator-created rules (labels.origin === "ui") are deletable; the
  // built-in rules-file set 404s by design.
  deleteRule: (name: string) =>
    request<void>(`/api/rules?name=${encodeURIComponent(name)}`, { method: "DELETE" }),
  credentials: () => request<Record<string, boolean>>("/api/credentials"),
  // Feature availability for any authenticated user. Distinct from credentials()
  // (platform-owner only): a non-admin asking "should I render the SSH button?"
  // must not depend on an endpoint they are not allowed to read, or a 403 shows
  // up as "the feature does not exist".
  features: () => request<FeatureFlags>("/api/features"),
  // Topology Operating Canvas: resolved, renderer-agnostic TopologyView for a
  // workflow mode. Typed `unknown` to keep services/api.ts decoupled from the
  // feature's contract types; the topology API client casts + normalizes it.
  topologyView: (mode: string, params?: { src?: string; dst?: string }) => {
    const qs = new URLSearchParams({ mode });
    if (params?.src) qs.set("src", params.src);
    if (params?.dst) qs.set("dst", params.dst);
    return request<unknown>(`/api/topology/view?${qs.toString()}`);
  },
  // Persistent topology graph (#77): the reconciler-maintained graph with stable
  // ids + first_seen/last_seen/stale + a coverage summary (vs the per-mode live
  // projection of topologyView). Renderer-agnostic TopologyView shape + coverage.
  topologyGraph: () => request<unknown>("/api/topology/graph"),
  // In-cloud NETWORK topology (VPC/VNet → subnets → route tables → gateways/NVAs),
  // discovered from the provider APIs and mapped to the same renderer-agnostic
  // TopologyView the canvas consumes. Tenant-scoped server-side.
  topologyCloud: () => request<unknown>("/api/topology/cloud"),
  refreshDiscovery: () =>
    request<{ status: string }>("/api/discovery/refresh", { method: "POST" }),

  // Automation → Source of Truth: NetBox discovery config (platform-owner).
  // GET is redacted (token_set bool, never the token); PUT preserves the stored
  // token when `token` is left blank.
  netboxConfig: () =>
    request<{ config: NetboxConfig }>("/api/automation/netbox"),
  saveNetboxConfig: (c: Partial<NetboxConfig>) =>
    request<{ config: NetboxConfig }>("/api/automation/netbox", { method: "PUT", body: JSON.stringify(c) }),
  // Device → NetBox write-through (push discovered devices INTO NetBox as SoT).
  netboxSyncStatus: () => request<NetboxSyncStatus>("/api/automation/netbox/sync"),
  netboxSyncNow: () => request<NetboxSyncStatus>("/api/automation/netbox/sync", { method: "POST" }),

  // Dashboard tile data — same shape /api/events emits via
  // { type: "metric_update", data: <tile> }.
  metricTiles: () =>
    request<MetricTile[]>("/api/metrics"),

  // Logs (OpenSearch)
  searchLogs: (opts: LogSearchOpts) =>
    request<OSResponse>("/api/logs/search", {
      method: "POST",
      body: JSON.stringify(opts),
    }),
  logIndices: () => request<Record<string, any>[]>("/api/logs/indices"),
  // Severity counts for the Logs summary tiles (tenant-scoped server-side, the
  // search's own surface). Same query/signal/window as the search it summarises.
  logSeverityCounts: (opts: { query: string; signal?: string; from: string; to: string; include_routine_mgmt?: boolean }) => {
    const p = new URLSearchParams({ query: opts.query, from: opts.from, to: opts.to });
    if (opts.signal) p.set("signal", opts.signal);
    if (opts.include_routine_mgmt) p.set("include_routine_mgmt", "true");
    return request<LogSeverityCounts>(`/api/logs/severity-counts?${p.toString()}`);
  },
  // Retention floor: how far back the caller's visible log store goes + exact
  // total stored (tenant-scoped server-side; owner directive: DON'T HIDE).
  logsRetention: (signal = "") =>
    request<LogRetention>(`/api/logs/retention${signal ? `?signal=${encodeURIComponent(signal)}` : ""}`),

  // Flows (ClickHouse). `type` filters by source family (netflow|ipfix|sflow);
  // empty = all sources. `filters` narrows by the dashboard filter bar
  // (src/dst IP, exporter device IP, ingress/egress interface); `direction=bi`
  // folds A↔B conversations into one row.
  topTalkers: (sinceSeconds = 3600, limit = 20, type = "", filters?: FlowFilters, direction = "") =>
    request<ClickHouseResponse>(
      `/api/flows/top?since=${legacyFlowSince(sinceSeconds)}s&limit=${limit}${type ? `&type=${type}` : ""}${flowQS(filters, direction)}`,
    ),
  // Generic top-N by a single allowlisted dimension (device | in_if | out_if |
  // src_addr | dst_addr | src_as | dst_as | src_port | dst_port | proto).
  flowsTopN: (by: string, sinceSeconds = 3600, limit = 20, type = "", filters?: FlowFilters) =>
    request<ClickHouseResponse>(
      `/api/flows/topn?by=${by}&since=${legacyFlowSince(sinceSeconds)}s&limit=${limit}${type ? `&type=${type}` : ""}${flowQS(filters)}`,
    ),
  // Batch app-name resolution (#81 P3G): visible IPs → {ip: {app, source,
  // confidence}} through the unified resolver. Unresolved IPs are OMITTED from
  // the response. Callers should go through services/appNames.ts (debounce +
  // TTL cache) rather than calling this directly.
  appIdResolveBatch: (keys: string[]) =>
    request<Record<string, AppIdBatchVerdict>>("/api/appid/resolve/batch", {
      method: "POST",
      body: JSON.stringify({ keys }),
    }),
  // Traffic by country of the initiator (dim=src) or responder (dim=dst),
  // resolved through the server's GeoIP dictionary. Rows: {country, bytes_total,
  // packets_total, flows}; country "" = private/unmatched. The generous default
  // limit returns the full country distribution (≤ ~250) so callers can compute
  // exact shares. geo_enabled=false ⇒ dictionary not provisioned yet.
  flowsGeo: (dim: "src" | "dst", sinceSeconds = 3600, type = "", filters?: FlowFilters) =>
    request<ClickHouseResponse>(
      `/api/flows/geo?dim=${dim}&since=${legacyFlowSince(sinceSeconds)}s${type ? `&type=${type}` : ""}${flowQS(filters)}`,
    ),
  // TCP traffic by tcp_flags combination (tcpControlBits bitmask); the UI
  // decodes bits to SYN/ACK/FIN/RST… names. Rows: {tcp_flags, bytes_total,
  // packets_total, flows}.
  flowsFlags: (sinceSeconds = 3600, limit = 20, type = "", filters?: FlowFilters) =>
    request<ClickHouseResponse>(
      `/api/flows/flags?since=${legacyFlowSince(sinceSeconds)}s&limit=${limit}${type ? `&type=${type}` : ""}${flowQS(filters)}`,
    ),
  flowsByProto: (sinceSeconds = 3600, type = "", filters?: FlowFilters) =>
    request<ClickHouseResponse>(
      `/api/flows/by-proto?since=${legacyFlowSince(sinceSeconds)}s${type ? `&type=${type}` : ""}${flowQS(filters)}`,
    ),
  // Coverage of the window: what the flow records actually carry (TCP, flags,
  // AS numbers, public addresses) so an empty panel can say WHY it is empty.
  flowsCoverage: (sinceSeconds = 3600, type = "", filters?: FlowFilters) =>
    request<ClickHouseResponse>(
      `/api/flows/coverage?since=${legacyFlowSince(sinceSeconds)}s${type ? `&type=${type}` : ""}${flowQS(filters)}`,
    ),
  flowsByType: (sinceSeconds = 3600) =>
    request<ClickHouseResponse>(`/api/flows/by-type?since=${legacyFlowSince(sinceSeconds)}s`),
  // Active-measurement path topology (traceroute).
  probePaths: () => request<ProbePath[]>("/api/probe/paths"),
  /** Paths redesign P3: the caller's own branch edges to trace, by site, plus
   *  whether path discovery is on and how many targets are already traced. */
  probeTargetSuggestions: () => request<ProbeTargetSuggestions>("/api/probe/targets/suggested"),
  // LLDP-discovered topology adjacencies (tenant-scoped, deduped). Empty when the
  // LLDP collector is off — the topology then falls back to tier inference.
  // device: one device's neighbours, filtered server-side (404 for a device
  // the caller cannot see).
  topologyLinks: (device?: string) =>
    request<{ links: TopoLink[]; count: number; source: string }>(
      device ? `/api/topology/links?device=${encodeURIComponent(device)}` : "/api/topology/links"),
  // Device Geomap — sites (SoT intent) + per-site device health.
  geomap: () => request<GeomapResponse>("/api/geomap"),
  deviceLocations: () => request<{ devices: DeviceLocationRow[] }>("/api/devices/locations"),
  deviceLocation: (id: string) =>
    request<{ set: boolean; sot_site?: string; location?: { site?: string; lat: number; lng: number } }>(
      `/api/devices/${encodeURIComponent(id)}/location`),
  setDeviceLocation: (id: string, body: { site: string; lat: number; lng: number }) =>
    request<{ ok: boolean }>(`/api/devices/${encodeURIComponent(id)}/location`, { method: "PUT", body: JSON.stringify(body) }),
  clearDeviceLocation: (id: string) =>
    request<{ ok: boolean }>(`/api/devices/${encodeURIComponent(id)}/location`, { method: "DELETE" }),

  // One-time WebSocket ticket for the device SSH terminal. The session JWT
  // rides THIS request's Authorization header (a normal authenticated call);
  // the returned ticket is opaque, single-use, ~30s, and bound to this device —
  // it is the ONLY credential that goes into the WebSocket URL, so a logged
  // request line yields nothing reusable. Never put getToken() in a WS URL.
  deviceSSHTicket: (id: string) =>
    request<{ ticket: string; expires_in_seconds: number }>(
      `/api/devices/${encodeURIComponent(id)}/ssh-ticket`, { method: "POST" }),

  /** The login this user typed earlier in this session, if it can be used here. */
  deviceLogin: (id: string) =>
    request<DeviceLoginState>(`/api/devices/${encodeURIComponent(id)}/device-login`),
  forgetDeviceLogin: (id: string) =>
    request<DeviceLoginState>(`/api/devices/${encodeURIComponent(id)}/device-login`, { method: "DELETE" }),

  // Operator device→site binding (the internal SoT provider's editable intent):
  // assign a device to a DECLARED site by slug; coords resolve live from the site.
  deviceSite: (id: string) =>
    request<{ site: string }>(`/api/devices/${encodeURIComponent(id)}/site`),
  setDeviceSite: (id: string, site: string) =>
    request<{ ok: boolean; site: string }>(`/api/devices/${encodeURIComponent(id)}/site`, { method: "PUT", body: JSON.stringify({ site }) }),
  clearDeviceSite: (id: string) =>
    request<{ ok: boolean }>(`/api/devices/${encodeURIComponent(id)}/site`, { method: "DELETE" }),

  // The SSH key saved for a device (fingerprint only; "" = none saved).
  deviceSshKey: (id: string) =>
    request<{ fingerprint: string }>(`/api/devices/${encodeURIComponent(id)}/ssh-host-key`),
  forgetDeviceSshKey: (id: string) =>
    request<{ fingerprint: string }>(`/api/devices/${encodeURIComponent(id)}/ssh-host-key`, { method: "DELETE" }),

  // One device's interfaces grouped by routing instance, in the DEVICE's own
  // dialect (frontend-wave item 4, backend internal/ifgroup). `window` is the
  // rate window for utilisation and error rates (1m..24h; the server refuses
  // anything outside that rather than substituting a default).
  //
  // Read `coverage` before rendering anything: on today's telemetry NO
  // interface series carries a vrf label on either transport, so vrf_labels is
  // false and every interface arrives in one ungrouped bucket. That is the
  // honest answer — the API deliberately does not invent a "default" group.
  deviceInterfacesByVrf: (id: string, window?: string) =>
    request<VrfInterfacesResponse>(
      `/api/devices/${encodeURIComponent(id)}/interfaces/by-vrf` +
        (window ? `?window=${encodeURIComponent(window)}` : "")),

  // Internal Source-of-Truth sites (the default SoT provider). `active` reports
  // which provider currently answers ("internal" | "netbox").
  sites: () => request<SitesResponse>("/api/sites"),
  saveSite: (body: SiteInput) =>
    request<SiteRow>("/api/sites", { method: "POST", body: JSON.stringify(body) }),
  updateSite: (slug: string, body: SiteInput) =>
    request<SiteRow>(`/api/sites/${encodeURIComponent(slug)}`, { method: "PUT", body: JSON.stringify(body) }),
  deleteSite: (slug: string) =>
    request<{ ok: boolean }>(`/api/sites/${encodeURIComponent(slug)}`, { method: "DELETE" }),

  // External SoT import — one-way file seed of sites / device→site into the
  // internal SoT. dry_run (default true) returns a plan; dry_run:false applies.
  importSot: (body: { kind: "sites" | "device_sites"; format: "csv" | "json" | "geojson"; data: string; dry_run?: boolean; overwrite?: boolean }) =>
    request<ImportResult>("/api/sot/import", { method: "POST", body: JSON.stringify(body) }),

  // Discovered sites (site ids a device or its controller reports): the
  // adoption PREVIEW, then an explicit adopt. dry_run defaults to true on the
  // server; keys limits the adoption to the selected sites.
  discoveredSites: () => request<DiscoveredSitesResponse>("/api/discovered-sites"),
  adoptDiscoveredSites: (body: { dry_run: boolean; keys?: string[] }) =>
    request<AdoptResponse>("/api/discovered-sites/adopt", { method: "POST", body: JSON.stringify(body) }),
  flowsTimeseries:(sinceSeconds = 3600, stepSeconds = 60, type = "", filters?: FlowFilters) =>
    request<ClickHouseResponse>(
      `/api/flows/timeseries?since=${legacyFlowSince(sinceSeconds)}s&step=${stepSeconds}s${type ? `&type=${type}` : ""}${flowQS(filters)}`,
    ),
  tunnels: (limit = 200, status?: string, opts: { matrix?: boolean } = {}) => {
    const p = new URLSearchParams({ limit: String(limit) });
    if (status) p.set("status", status);
    if (opts.matrix) p.set("include", "matrix");
    return request<TunnelsResponse>(`/api/tunnels?${p}`);
  },
  // `degraded` carries the evidence the SERVER could not read while deriving the
  // table — today: the adjacency evidence, without which every interface falls
  // back to a reachability anchor (tracker 290). Absent/empty on a healthy read.
  // `interfaces` are the confirmed WAN interfaces; `candidates` the possible ones.
  wanInterfaces: () => request<{ interfaces: WanInterfaceRow[]; candidates?: WanEndpoint[]; degraded?: string[] }>(`/api/wan/interfaces`),

  // ---- WAN projection + measurement policy (set B) --------------------------
  // Endpoints and circuits are DERIVED on read (interface-IP table × neighbours
  // × policy); only the policy is persisted, so a PUT here changes what every
  // WAN surface measures next.
  wanEndpoints: () => request<{ endpoints: WanEndpoint[]; candidates?: WanEndpoint[] }>(`/api/wan/endpoints`),
  // Operator marks: "wan" confirms an interface, "not_wan" hides it. The server
  // stamps the owner from the device and the author from the token.
  wanMarks: () => request<{ marks: WanInterfaceMark[] }>(`/api/wan/marks`),
  setWanMark: (deviceId: string, iface: string, mark: "wan" | "not_wan") =>
    request<WanInterfaceMark>(`/api/wan/marks`, {
      method: "PUT", body: JSON.stringify({ device_id: deviceId, interface: iface, mark }),
    }),
  clearWanMark: (deviceId: string, iface: string) =>
    request<{ ok: boolean }>(`/api/wan/marks?device_id=${encodeURIComponent(deviceId)}&interface=${encodeURIComponent(iface)}`, {
      method: "DELETE",
    }),
  wanCircuits: () => request<{ circuits: WanCircuit[] }>(`/api/wan/circuits`),
  wanPolicy: () => request<WanMeasurementPolicy>(`/api/wan/policy`),
  setWanPolicy: (policy: WanMeasurementPolicy) =>
    request<WanMeasurementPolicy>(`/api/wan/policy`, { method: "PUT", body: JSON.stringify(policy) }),

  // ---- persisted MTTD/MTTR snapshots (set B) --------------------------------
  // The trend series behind the Recovery Scorecard. Newest first, bounded.
  reliabilityTimeMetrics: (limit = 500) =>
    request<{ snapshots: IncidentTimeMetricRow[] }>(`/api/reliability/time-metrics?limit=${limit}`),

  // ---- App-ID coverage + operator overrides (set B) -------------------------
  appIdStatus: () => request<AppIdStatus>(`/api/appid/status`),
  appIdOverrides: () => request<{ entries: AppCatalogEntry[]; count: number }>(`/api/appid/catalog`),
  createAppIdOverride: (entry: AppCatalogInput) =>
    request<AppCatalogEntry>(`/api/appid/catalog`, { method: "POST", body: JSON.stringify(entry) }),
  deleteAppIdOverride: (id: string) =>
    request<{ deleted: string }>(`/api/appid/catalog/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // ---- application registry + service catalog (set B) -----------------------
  // Two independent registries: applications name WHAT the traffic is, catalog
  // services group it into an operable unit with a selector.
  registriesStatus: () => request<RegistryStorageReport>(`/api/registries/status`),
  applications: (includeArchived = false) =>
    request<ApplicationRow[]>(`/api/applications${includeArchived ? "?archived=true" : ""}`),
  createApplication: (input: ApplicationInput) =>
    request<ApplicationRow>(`/api/applications`, { method: "POST", body: JSON.stringify(input) }),
  archiveApplication: (id: string) =>
    request<{ archived: string }>(`/api/applications/${encodeURIComponent(id)}`, { method: "DELETE" }),
  catalogServices: (includeArchived = false) =>
    request<CatalogServiceRow[]>(`/api/services${includeArchived ? "?archived=true" : ""}`),
  createCatalogService: (input: CatalogServiceInput) =>
    request<CatalogServiceRow>(`/api/services`, { method: "POST", body: JSON.stringify(input) }),
  archiveCatalogService: (id: string) =>
    request<{ archived: string }>(`/api/services/${encodeURIComponent(id)}`, { method: "DELETE" }),
  catalogServiceSelectors: (id: string) =>
    request<CatalogServiceSelector[]>(`/api/services/${encodeURIComponent(id)}/selectors`),
  addCatalogServiceSelector: (id: string, spec: Record<string, unknown>) =>
    request<CatalogServiceSelector>(`/api/services/${encodeURIComponent(id)}/selectors`, {
      method: "POST", body: JSON.stringify({ spec }),
    }),
  catalogServiceBindings: (id: string) =>
    request<CatalogServiceBinding[]>(`/api/services/${encodeURIComponent(id)}/bindings`),
  addCatalogServiceBinding: (id: string, kind: string, ref: string) =>
    request<CatalogServiceBinding>(`/api/services/${encodeURIComponent(id)}/bindings`, {
      method: "POST", body: JSON.stringify({ kind, ref }),
    }),
  deleteCatalogServiceBinding: (id: string, bindingID: string) =>
    request<{ deleted: string }>(
      `/api/services/${encodeURIComponent(id)}/bindings/${encodeURIComponent(bindingID)}`,
      { method: "DELETE" },
    ),

  // ---- app / service views of the flow plane (set B) ------------------------
  // Both take the window (seconds back, or an exact from/to) and, since tracker
  // 400, the filter bar's link keys (device + if/in_if/out_if), so the lists can
  // answer for one link.
  flowsApps: (win: number | FlowWindowQ = 3600, filters?: FlowFilters, type = "") =>
    request<FlowAppsResp>(`/api/flows/apps?${flowWindowQS(win)}${type ? `&type=${type}` : ""}${flowQS(filters)}`),
  flowsServices: (win: number | FlowWindowQ = 3600, filters?: FlowFilters, type = "") =>
    request<{ services: FlowServiceRow[]; count: number; window?: FlowWindowEcho }>(
      `/api/flows/services?${flowWindowQS(win)}${type ? `&type=${type}` : ""}${flowQS(filters)}`,
    ),

  // ---- link-level flow APIs (tracker 400, Flows page P2) --------------------
  flowsLinks: (win: number | FlowWindowQ, limit = 50, type = "", filters?: FlowFilters) =>
    request<FlowLinksResp>(`/api/flows/links?${flowWindowQS(win)}&limit=${limit}${type ? `&type=${type}` : ""}${flowQS(filters)}`),
  flowsLinkSeries: (link: FlowLinkRef, win: number | FlowWindowQ, type = "", traffic = "") =>
    request<FlowLinkSeriesResp>(
      `/api/flows/links/series?${flowLinkQS(link)}&${flowWindowQS(win)}${type ? `&type=${type}` : ""}${traffic ? `&traffic=${traffic}` : ""}`,
    ),
  flowsLinkMovers: (link: FlowLinkRef, win: number | FlowWindowQ, by: FlowMoversBy = "talker", dir: "both" | "in" | "out" = "both", limit = 10, traffic = "") =>
    request<FlowMoversResp>(
      `/api/flows/links/movers?${flowLinkQS(link)}&${flowWindowQS(win)}&by=${by}&dir=${dir}&limit=${limit}${traffic ? `&traffic=${traffic}` : ""}`,
    ),
  flowsCapacity: (win: number | FlowWindowQ, limit = 100, days = 28) =>
    request<FlowCapacityResp>(`/api/flows/capacity?${flowWindowQS(win)}&limit=${limit}&days=${days}`),
  // Declared sampling per router (tracker 401 (c)).
  flowsSampling: () => request<FlowSamplingResp>("/api/flows/sampling"),
  setFlowSampling: (exporter: string, rate: number, note = "") =>
    request<FlowSamplingDeclaration>("/api/flows/sampling", { method: "PUT", body: JSON.stringify({ exporter, rate, note }) }),
  removeFlowSampling: (exporter: string) =>
    request<{ removed: boolean }>(`/api/flows/sampling?exporter=${encodeURIComponent(exporter)}`, { method: "DELETE" }),

  // ---- active-verification settings (set B) ---------------------------------
  // Secrets are write-only: the GET never returns credential material.
  verificationSettings: () => request<VerificationSettings>(`/api/settings/verification`),
  setVerificationSettings: (patch: VerificationSettingsPatch) =>
    request<VerificationSettings>(`/api/settings/verification`, {
      method: "PUT", body: JSON.stringify(patch),
    }),

  // System network settings (platform admin) — DNS resolvers + NTP servers.
  systemNetwork: () => request<SystemNetworkConfig>(`/api/system/network`),
  setSystemNetwork: (cfg: SystemNetworkConfig) =>
    request<SystemNetworkConfig>(`/api/system/network`, { method: "PUT", body: JSON.stringify(cfg) }),
  backupConfig: () => request<BackupConfigAndStatus>(`/api/system/backup`),
  setBackupConfig: (cfg: BackupConfig) =>
    request<BackupConfigAndStatus>(`/api/system/backup`, { method: "PUT", body: JSON.stringify(cfg) }),
  snapshotPolicy: () => request<SnapshotPolicy>(`/api/system/backup/snapshots`),
  setSnapshotPolicy: (upd: SnapshotPolicyUpdate) =>
    request<SnapshotPolicy>(`/api/system/backup/snapshots`, { method: "PUT", body: JSON.stringify(upd) }),

  // ── Data Protection console (platform-global; requirePlatformAdmin) ────────
  // Contract: src/backend/system_backup_contract.go + internal/openapi/openapi.go
  // ("Data Protection" tag). Every POST here validates, enqueues and answers
  // 202 with an Operation; the caller polls backupOperation(id).

  // contract: openapi.go GET /api/system/backup/coverage
  backupCoverage: () => request<BackupCoverageView>(`/api/system/backup/coverage`),

  // contract: openapi.go GET /api/system/storage/measured
  // Scoped by the TOKEN alone — there is no tenant selector to pass.
  storageMeasured: () => request<StorageMeasuredReport>(`/api/system/storage/measured`),

  // contract: openapi.go GET /api/system/backup/snapshots/list
  // `sizes` costs one _status call per snapshot against the repository, so it is
  // opt-in: the table reads without it and shows each row's size_detail instead.
  snapshotList: (opts: { sizes?: boolean; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (opts.sizes) p.set("sizes", "1");
    if (opts.limit) p.set("limit", String(opts.limit));
    const q = p.toString();
    return request<SnapshotListView>(`/api/system/backup/snapshots/list${q ? `?${q}` : ""}`);
  },

  // contract: openapi.go POST /api/system/backup/snapshots/create
  // The name is generated server-side against a closed grammar — never sent.
  createSnapshot: (note?: string) =>
    request<BackupOperation>(`/api/system/backup/snapshots/create`, {
      method: "POST", body: JSON.stringify(note ? { note } : {}),
    }),

  // contract: openapi.go POST /api/system/backup/snapshots/delete
  // Type-to-confirm: `confirm` must equal `snapshot` exactly (server re-checks).
  deleteSnapshot: (snapshot: string, confirm: string) =>
    request<BackupOperation>(`/api/system/backup/snapshots/delete`, {
      method: "POST", body: JSON.stringify({ snapshot, confirm }),
    }),

  // contract: openapi.go POST /api/system/backup/snapshots/restore
  restoreSnapshot: (req: SnapshotRestoreRequest) =>
    request<BackupOperation>(`/api/system/backup/snapshots/restore`, {
      method: "POST", body: JSON.stringify(req),
    }),

  // contract: openapi.go POST /api/system/backup/snapshots/verify
  // Omitting the snapshot probes the newest SUCCESS — that is the restore drill.
  verifySnapshot: (snapshot?: string) =>
    request<BackupOperation>(`/api/system/backup/snapshots/verify`, {
      method: "POST", body: JSON.stringify(snapshot ? { snapshot } : {}),
    }),

  // contract: openapi.go GET /api/system/backup/operations
  backupOperations: () => request<OperationListView>(`/api/system/backup/operations`),

  // contract: openapi.go GET /api/system/backup/operations/{id}
  backupOperation: (id: string) =>
    request<BackupOperation>(`/api/system/backup/operations/${encodeURIComponent(id)}`),

  // ── Licence (platform-global; requirePlatformAdmin) ───────────────────────
  // Contract: src/backend/internal/licence/api.go. One route, three verbs, and
  // every one of them answers the SAME View, so the page never has to reconcile
  // two reads of the licence taken a moment apart.

  // contract: openapi.go GET /api/system/licence — the SERVER decides the scope
  // of the answer (platform view for a cross-tenant caller, tenant projection
  // for everyone else); there is no parameter for it.
  getLicence: () => request<LicenceView>(`/api/system/licence`),

  // contract: openapi.go PUT /api/system/licence
  // The body is the licence document itself, byte for byte — NOT a JSON
  // envelope around it. The server verifies the signature before anything
  // touches the disk, so a refusal (400) never displaces a working licence; its
  // `error` is the exact reason and the page shows it verbatim.
  putLicence: (document: string) =>
    request<LicenceView>(`/api/system/licence`, { method: "PUT", body: document }),

  // contract: openapi.go DELETE /api/system/licence
  // Removes the installed licence. Nothing is deleted but the licence itself:
  // the platform falls back to Community ceilings and lists what is over them.
  deleteLicence: () => request<LicenceView>(`/api/system/licence`, { method: "DELETE" }),

  // ── Usage metering (tracker 258) ──────────────────────────────────────────
  // Contract: src/backend/internal/metering/api.go. A SEPARATE data contract
  // from the licence: the licence says what a customer may do, this says what
  // they actually used. The SERVER decides the scope from the caller — a tenant
  // admin gets their own tenant, the platform owner gets every tenant plus the
  // installation row — and `tenant` may only NARROW, for a caller who already
  // reads across tenants.

  // contract: openapi.go GET /api/system/licence/usage
  // `from`/`to` are UTC days (YYYY-MM-DD) and default, when omitted, to the last
  // 30 days ending today. A meter with `value: null` was NOT measured and its
  // `reason` says why — never coerce that null to 0 on the way in.
  licenceUsage: (opts: { from?: string; to?: string; tenant?: string } = {}) => {
    const p = new URLSearchParams();
    if (opts.from) p.set("from", opts.from);
    if (opts.to) p.set("to", opts.to);
    if (opts.tenant) p.set("tenant", opts.tenant);
    const q = p.toString();
    return request<LicenceUsageView>(`/api/system/licence/usage${q ? `?${q}` : ""}`);
  },

  // contract: openapi.go GET /api/system/licence/usage/report
  // The SIGNED usage report, as a file. It is fetched by hand rather than
  // through `request` because the response is a document to save, not JSON to
  // render — the same shape every other download on this API uses.
  downloadLicenceUsageReport: async (opts: { from?: string; to?: string; tenant?: string } = {}) => {
    const p = new URLSearchParams();
    if (opts.from) p.set("from", opts.from);
    if (opts.to) p.set("to", opts.to);
    if (opts.tenant) p.set("tenant", opts.tenant);
    const q = p.toString();
    const headers = authHeaders();
    const res = await fetch(`/api/system/licence/usage/report${q ? `?${q}` : ""}`, { headers });
    if (!res.ok) {
      throw new Error(`The usage report could not be produced: ${res.status} ${await res.text().catch(() => "")}`);
    }
    const name = reportFileNameFrom(res.headers.get("Content-Disposition")) ??
      `correlix-usage-${opts.from ?? "period"}_${opts.to ?? "period"}.json`;
    await downloadResponse(res, name);
    return name;
  },

  testSystemNetwork: (host?: string) =>
    request<SystemNetworkStatus>(`/api/system/network/test${host ? `?host=${encodeURIComponent(host)}` : ""}`, { method: "POST" }),
  findings: (limit = 100, severity?: string) => {
    const p = new URLSearchParams({ limit: String(limit) });
    if (severity) p.set("severity", severity);
    return request<ClickHouseResponse<Finding>>(`/api/findings?${p}`);
  },
  // Correlation Engine v2 objects (read-only inspector). `cursor` is the house
  // keyset cursor — the response's next_cursor (set only when a full page was
  // returned) fetches the next page of the same window.
  // `fault` filters by the Fault claim each case states (C4-3), the filter a
  // dashboard should offer; `tier` filters by the engine's verdict tier.
  correlations: (limit = 100, sinceSeconds = 86400, state?: string, tier?: string, cursor?: string, fault?: FaultClaim) => {
    const p = new URLSearchParams({ limit: String(limit), since: `${sinceSeconds}s` });
    if (state) p.set("state", state);
    if (tier) p.set("tier", tier);
    if (fault) p.set("fault", fault);
    if (cursor) p.set("cursor", cursor);
    return request<ClickHouseResponse<CorrObject> & { next_cursor?: string }>(`/api/correlations?${p}`);
  },
  // True window counts behind the Correlations stat chips — real COUNTs, never
  // the capped list length (owner directive: DON'T HIDE).
  correlationsSummary: (sinceSeconds = 86400, state?: string) => {
    const p = new URLSearchParams({ since: `${sinceSeconds}s` });
    if (state) p.set("state", state);
    return request<CorrSummary>(`/api/correlations/summary?${p}`);
  },
  correlationDetail: (id: string) =>
    request<{ object: CorrObject; edges: CorrEdge[] }>(`/api/correlations/${encodeURIComponent(id)}`),
  // RCA path overlay (#77): UI-ready path + per-target overlay annotations for a
  // correlation object — drives the canvas Investigate-mode RCA overlay.
  rcaPathView: (id: string) =>
    request<RcaPathView>(`/api/correlations/${encodeURIComponent(id)}/rca-path-view`),
  correlationReplay: (id: string) =>
    request<CorrReplay>(`/api/correlations/${encodeURIComponent(id)}/replay`),
  // Canonical server-side RCA report (owner directive 2026-07-12). PDF via the
  // backend's controlled renderer (no browser print chrome); when the PDF
  // sidecar is off (always, on a customer bundle — licence audit D6) the SAME
  // server-rendered document goes straight to the browser's Save-as-PDF
  // dialog in place. It used to open in a new tab, which left the operator on
  // a bare page with no way to save it. Returns which path delivered it.
  downloadRcaReport: async (id: string, displayId: string, document?: "assessment"): Promise<"pdf" | "print"> => {
    const headers = authHeaders();
    const base = `/api/correlations/${encodeURIComponent(id)}/rca-report`;
    const which = document ? `&document=${document}` : "";
    const pdf = await fetch(`${base}?format=pdf${which}`, { headers });
    if (pdf.ok) {
      await downloadResponse(pdf, `${document ? "incident-assessment" : "incident-report"}-${displayId || id.slice(0, 8)}.pdf`);
      return "pdf";
    }
    if (pdf.status === 403) {
      // #113 point 3 — RCA promotion gate: the candidate is not a promoted real
      // outage; surface the policy reason so the caller can offer manual promote.
      const j = await pdf.json().catch(() => null) as { error?: string } | null;
      throw new RcaNotPromotedError(j?.error || "This candidate is not promoted to an RCA document.");
    }
    const html = await fetch(`${base}?format=html${which}`, { headers });
    if (!html.ok) throw new Error(`report render failed (${html.status})`);
    // Only a document is ever written into the print frame — never an error
    // body or anything else a misbehaving proxy might return with a 200.
    if (!(html.headers.get("content-type") || "").toLowerCase().startsWith("text/html")) {
      throw new Error("report render returned no document");
    }
    if (!printHtmlDocument(await html.text())) throw new Error("could not open the print dialog");
    return "print";
  },
  // Canonical server-side RCA report as JSON (same endpoint the PDF/HTML render
  // from). The path-causality P3 render reads `path_attribution` off this; the
  // read is tenant-scoped + permission-gated identically to every correlation read.
  rcaReportJson: (id: string) =>
    request<RcaReportJson>(`/api/correlations/${encodeURIComponent(id)}/rca-report?format=json`),
  // #113 — the management RCA library: promoted outages only (auto + manual).
  rcaLibrary: (days = 30) =>
    request<RcaLibraryResponse>(`/api/correlations/rca-reports?days=${encodeURIComponent(days)}`),
  // #113 point 3 — manual RCA promotion (audited, write-gated server-side).
  // Candidates and RCA documents are different tiers: only a promoted case
  // renders the html/pdf document.
  promoteRca: (id: string, note?: string) =>
    request<{ manually_promoted: boolean }>(`/api/correlations/${encodeURIComponent(id)}/rca-promotion`, {
      method: "POST", body: JSON.stringify(note ? { note } : {}),
    }),
  unpromoteRca: (id: string) =>
    request<{ manually_promoted: boolean }>(`/api/correlations/${encodeURIComponent(id)}/rca-promotion`, { method: "DELETE" }),
  // Full window signal slice (attached + concurrent-unattached) for the RCA timeline.
  correlationTimeline: (id: string) =>
    request<CorrTimeline>(`/api/correlations/${encodeURIComponent(id)}/timeline`),
  // RCA Time Intelligence — incident time decomposition (phases + time-loss driver).
  correlationTimeMetrics: (id: string) =>
    request<TimeIntel>(`/api/correlations/${encodeURIComponent(id)}/time-metrics`),
  // Similar past incidents (tracker 337 N-F4) — the same tenant's closed history.
  correlationSimilar: (id: string, window?: string) =>
    request<SimilarIncidents>(`/api/correlations/${encodeURIComponent(id)}/similar${window ? `?window=${encodeURIComponent(window)}` : ""}`),
  // Manual lifecycle events for one investigation (tenant-scoped; the embedded
  // drawer reads WHO closed it + the recorded verification state at close).
  correlationTimeEvents: (id: string) =>
    request<{ events: TimeEventRow[] }>(`/api/correlations/${encodeURIComponent(id)}/time-events`),
  // Record a manual lifecycle event. For a close, `verification` is the
  // allowlisted recovery-verification state — the server composes the labeled
  // note and audits the actor; an override can never be recorded silently.
  correlationTimeEventSet: (id: string, body: {
    event_type: string; event_time: string; note?: string; verification?: string;
  }) =>
    request<TimeEventRow>(`/api/correlations/${encodeURIComponent(id)}/time-events`,
      { method: "POST", body: JSON.stringify(body) }),
  // RCA auto-ticketing (#78): the external ticket link + audit history for one
  // RCA object, and operator-initiated create / sync (enqueued to the outbox).
  correlationTickets: (id: string) =>
    request<CorrelationTickets>(`/api/correlations/${encodeURIComponent(id)}/tickets`),
  // All of the caller-tenant's ticket links (#103 UX-1) — the RCA candidate
  // list joins these by correlation id for the "Notified via" column.
  // Paged on the server (default 500, max 2000). `complete` says outright whether
  // the answer is every link: a miss in a partial answer is "not in this page".
  ticketLinks: (limit?: number) =>
    request<{ links: TicketLinkRow[]; total?: number; complete?: boolean; has_more?: boolean }>(
      limit ? `/api/tickets/links?limit=${limit}` : `/api/tickets/links`),
  // ITSM delivery observability (#78 P3). The outbox is what is still on its
  // way to the ticketing system — pending / retrying / failed / dead_letter —
  // with the provider's own error text on the row. Both reads are paged and
  // tenant-filtered server-side; `total` is the caller's real row count, so a
  // short page is never mistaken for an empty outbox.
  ticketsOutbox: (limit = 50, offset = 0) =>
    request<TicketOutboxPage>(`/api/tickets/outbox?limit=${encodeURIComponent(String(limit))}&offset=${encodeURIComponent(String(offset))}`),
  ticketsAudit: (opts: { limit?: number; offset?: number; corrObjectId?: string } = {}) => {
    const p = new URLSearchParams();
    p.set("limit", String(opts.limit ?? 50));
    p.set("offset", String(opts.offset ?? 0));
    if (opts.corrObjectId) p.set("corr_object_id", opts.corrObjectId);
    return request<TicketAuditPage>(`/api/tickets/audit?${p.toString()}`);
  },
  // On-demand ITSM drift sweep for the caller's tenant ("Sync now"). Only the
  // BIDIRECTIONAL providers are swept, so the count it answers with can be 0
  // while integrations exist — the page says which.
  integrationsReconcile: () =>
    request<{ reconciled_providers: number }>("/api/integrations/reconcile", { method: "POST" }),
  correlationTicketCreate: (id: string) =>
    request<{ enqueued: string; corr_object_id: string; system: string }>(
      `/api/correlations/${encodeURIComponent(id)}/ticket`, { method: "POST", body: "{}" }),
  correlationTicketSync: (id: string) =>
    request<{ enqueued: string; corr_object_id: string; system: string }>(
      `/api/correlations/${encodeURIComponent(id)}/ticket/sync`, { method: "POST", body: "{}" }),
  // A person resolves a live ticket or page, on the record: the server takes
  // the person and the time from the sign-in, never from this body.
  ticketLinkResolve: (body: { corr_object_id: string; external_system: string; reason: string; verification: TicketResolveVerification }) =>
    request<{ queued: boolean; already_queued: boolean }>("/api/tickets/links/resolve", {
      method: "POST", body: JSON.stringify(body),
    }),
  // RCA operator verdict feedback (Project 2 P7). The list is newest-first as
  // the server orders it; the create appends (never overwrites) and returns 201
  // with the stored record. Summary is the windowed false-positive rate for the
  // caller's scope — days is clamped 1..365 server-side.
  correlationFeedback: (id: string) =>
    request<RcaFeedbackList>(`/api/correlations/${encodeURIComponent(id)}/feedback`),
  correlationFeedbackCreate: (id: string, body: RcaFeedbackCreate) =>
    request<RcaFeedback>(`/api/correlations/${encodeURIComponent(id)}/feedback`,
      { method: "POST", body: JSON.stringify(body) }),
  // How the case was resolved (tracker 337 N-F4 residue): newest first; a
  // create appends and returns 201 with the stored record.
  correlationResolutions: (id: string) =>
    request<RcaResolutionList>(`/api/correlations/${encodeURIComponent(id)}/resolution`),
  correlationResolutionCreate: (id: string, body: RcaResolutionCreate) =>
    request<RcaResolution>(`/api/correlations/${encodeURIComponent(id)}/resolution`,
      { method: "POST", body: JSON.stringify(body) }),
  rcaFeedbackSummary: (days = 30) =>
    request<RcaFeedbackSummary>(`/api/correlations/feedback/summary?days=${encodeURIComponent(String(days))}`),
  // Active Verification (RCA spec item 8): latest run for a case + manual
  // "Verify now". 404 = feature dormant or case not visible to this tenant.
  verificationStatus: (id: string) =>
    request<VerificationStatus>(`/api/correlations/${encodeURIComponent(id)}/verify`),
  verificationRun: (id: string, login: DeviceLoginAnswer = {}) =>
    request<{ run_id: string; status: string; devices: string[] }>(
      `/api/correlations/${encodeURIComponent(id)}/verify`, { method: "POST", body: JSON.stringify(login) }),
  // Incident-policy CRUD + pure simulator (#78). Per-tenant: the backend scopes
  // by the caller and stamps the owner from the token.
  // ticketing_running: is the ticketing worker on at all (platform-wide yes/no).
  incidentPolicies: () => request<{ policies: IncidentPolicy[]; ticketing_running?: boolean }>("/api/incident-policies"),
  incidentPolicyCreate: (p: Partial<IncidentPolicy>) =>
    request<IncidentPolicy>("/api/incident-policies", { method: "POST", body: JSON.stringify(p) }),
  incidentPolicyUpdate: (id: string, p: Partial<IncidentPolicy>) =>
    request<IncidentPolicy>(`/api/incident-policies/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(p) }),
  incidentPolicyDelete: (id: string) =>
    request<{ deleted: boolean }>(`/api/incident-policies/${encodeURIComponent(id)}`, { method: "DELETE" }),
  incidentPolicyTest: (id: string, facts: IncidentPolicyTestFacts) =>
    request<TicketPolicyDecision>(`/api/incident-policies/${encodeURIComponent(id)}/test`, { method: "POST", body: JSON.stringify(facts) }),
  // Reliability rollups (Operational Recovery Scorecard).
  reliabilityRollups: (sinceSeconds = 2592000, f: ReliabilityQuery = {}) =>
    request<ReliabilityRollupResp>(`/api/reliability/rollups?since=${sinceSeconds}${reliabilityQS(f)}`),
  reliabilityTrends: (sinceSeconds = 2592000, bucketSeconds = 604800, f: ReliabilityQuery = {}) =>
    request<ReliabilityTrendsResp>(`/api/reliability/trends?since=${sinceSeconds}&bucket=${bucketSeconds}${reliabilityQS(f)}`),
  reliabilityChronicOffenders: (sinceSeconds = 2592000, top = 10, f: ReliabilityQuery = {}) =>
    request<{ offenders: ChronicOffender[] }>(`/api/reliability/chronic-offenders?since=${sinceSeconds}&top=${top}${reliabilityQS(f)}`),
  // Active grounding seams (owner/visibility) — joined to edge grounding_ref in
  // the seam-aware graph. 501 on the file backend → caller degrades gracefully.
  seams: (state = "active") =>
    request<Seam[]>(`/api/seams?state=${encodeURIComponent(state)}`),
  // Seam GROUPS — the redundancy roll-up over the flat seam list. The state
  // filter is server-validated against the closed vocabulary; the PATCH is
  // infrastructure:write and the server enforces the legal transitions, so the
  // page offers the whole vocabulary and renders the refusal when one is not
  // allowed rather than guessing the state machine here.
  seamGroups: (state = "") =>
    request<SeamGroup[]>(`/api/seams/groups${state ? `?state=${encodeURIComponent(state)}` : ""}`),
  seamGroupSetState: (groupId: string, state: string) =>
    request<SeamGroup>(`/api/seams/groups/${encodeURIComponent(groupId)}`,
      { method: "PATCH", body: JSON.stringify({ state }) }),
  // Front page (#69)
  healthScore: (scope = "global", id?: string) => {
    const p = new URLSearchParams({ scope });
    if (id) p.set("id", id);
    return request<HealthScoreResp>(`/api/health/score?${p}`);
  },
  eventsFeed: (params: Record<string, string> = {}) =>
    request<EventsFeedResp>(`/api/events/feed?${new URLSearchParams(params)}`),
  correlationsStats: (sinceSeconds = 604800) =>
    request<CorrStats>(`/api/correlations/stats?since=${sinceSeconds}s`),
  // #80 signature-governance: recurring undetermined gap-shapes ranked by frequency.
  undeterminedFrequency: (sinceSeconds = 604800, top = 20) =>
    request<UndeterminedFeed>(`/api/correlations/undetermined-frequency?since=${sinceSeconds}s&top=${top}`),
  metricsForecast: (days = 28) => request<ForecastResp>(`/api/metrics/forecast?days=${days}`),
  // Path Behavior Health — adaptive baseline-relative path scoring (worst-first).
  pathsHealth: () => request<PathHealthResponse>(`/api/paths/health`),
  vulns: (limit = 500) => request<VulnsResponse>(`/api/vulns?limit=${limit}`),
  advisories: (view: "advisory" | "device" = "advisory", limit = 1000) =>
    request<AdvisoriesResponse>(`/api/advisories?view=${view}&limit=${limit}`),
  advisoryDevice: (id: string) =>
    request<AdvisoryDevice>(`/api/advisories/device?id=${encodeURIComponent(id)}&state=all`),
  // Platform owner only (403 for everyone else): the sync's per-source status.
  advisorySources: () => request<{ enabled: boolean; sources: AdvisorySourceStatus[] }>(`/api/platform/advisory-sources`),
  advisorySyncNow: () => request<{ started: boolean }>(`/api/platform/advisory-sources`, { method: "POST" }),
  advisoryDetail: (source: string, id: string) =>
    request<AdvisoryDetail>(`/api/advisories/detail?source=${encodeURIComponent(source)}&id=${encodeURIComponent(id)}`),
  compliance: (limit = 500) => request<ComplianceResponse>(`/api/compliance?limit=${limit}`),

  // Copilot
  copilotChat: (messages: CopilotMessage[], system?: string) =>
    request<CopilotChatResponse>("/api/copilot/chat", {
      method: "POST",
      body: JSON.stringify({ messages, system }),
    }),

  // Iris AI — application-aware assistant. Ask a question (optionally with a
  // context id like the open RCA's correlation_id); returns a grounded, cited
  // answer in a typed answer-mode schema. Read-only (FEATURE_AI gated server-side).
  // Streamed ask (N-E2): progress via onEvent, then the same answer as aiAsk.
  aiAskStream,
  aiAsk: (question: string, context?: Record<string, string>, conversationId?: string) =>
    request<AiAnswer>("/api/ai/ask", {
      method: "POST",
      body: JSON.stringify(conversationId ? { question, context, conversation_id: conversationId } : { question, context }),
    }),
  // Slash-command registry (the "/" menu) — single source of truth on the server.
  aiCommands: () => request<{ commands: AiCommand[] }>("/api/ai/commands"),
  // Answer feedback (thumbs up/down) — privacy-safe (rating + intent only). 204.
  // `answerId` (AiAnswer.answer_id) names the answer being judged, so the rating
  // lands on exactly that concluded investigation instead of the server's
  // "most recent conclusion" fallback. An absent OR empty id is omitted from the
  // body entirely — "" is not an id and must never be sent as one.
  aiFeedback: (rating: "up" | "down", intent?: string, conversationId?: string, answerId?: string) =>
    request<void>("/api/ai/feedback", {
      method: "POST",
      body: JSON.stringify({
        rating,
        intent,
        conversation_id: conversationId,
        ...(answerId ? { answer_id: answerId } : {}),
      }),
    }),
  // (Re)issue the embedded-console gate cookie for the current session so a raw
  // iframe (/netbox, /search) carries a fresh, correctly-pathed cookie. 204.
  ensureConsoleGate: () => request<void>("/api/auth/console-gate", { method: "POST" }),

  // Source authority (N-F6): which source Iris believes. The tenant always comes from the token.
  sourceAuthority: () => request<SourceAuthorityView>("/api/ai/source-authority"),
  sourceAuthoritySave: (order: string[]) =>
    request<SourceAuthorityView>("/api/ai/source-authority", { method: "PUT", body: JSON.stringify({ order }) }),
  sourceAuthorityReset: () => request<SourceAuthorityView>("/api/ai/source-authority", { method: "DELETE" }),

  // Network context (N-F1). The tenant always comes from the token.
  orgContext: () => request<OrgContextList>("/api/ai/context"),
  orgContextPreview: () => request<OrgContextPreview>("/api/ai/context/preview"),
  orgContextCreate: (f: { scope: string; kind: string; key: string; body: string }) =>
    request<OrgContextFact>("/api/ai/context", { method: "POST", body: JSON.stringify(f) }),
  orgContextDraft: (id: string, body: string) =>
    request<OrgContextFact>(`/api/ai/context/${encodeURIComponent(id)}/draft`, { method: "PUT", body: JSON.stringify({ body }) }),
  orgContextDiscard: (id: string) =>
    request<OrgContextFact | undefined>(`/api/ai/context/${encodeURIComponent(id)}/draft`, { method: "DELETE" }),
  orgContextAct: (
    id: string,
    verb: "submit" | "withdraw" | "approve" | "reject" | "rollback" | "retire",
    body: { version?: number; body_sha256?: string; to_version?: number; reason?: string } = {},
  ) =>
    request<OrgContextFact>(`/api/ai/context/${encodeURIComponent(id)}/${verb}`, { method: "POST", body: JSON.stringify(body) }),

  // Iris learning loop (N-F5). The tenant always comes from the token.
  learning: () => request<LearningList>("/api/ai/learning"),
  learningRefresh: () => request<{ added: number; refreshed: number }>("/api/ai/learning/refresh", { method: "POST" }),
  learningAdopt: (id: string, edit: LearningEdit) =>
    request<LearningProposal>(`/api/ai/learning/${encodeURIComponent(id)}/adopt`, { method: "POST", body: JSON.stringify(edit) }),
  learningApprove: (id: string) =>
    request<LearningProposal>(`/api/ai/learning/${encodeURIComponent(id)}/approve`, { method: "POST", body: "{}" }),
  learningDismiss: (id: string, reason: string) =>
    request<LearningProposal>(`/api/ai/learning/${encodeURIComponent(id)}/dismiss`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  // Tenant runbooks/MOPs (N-F2). The tenant always comes from the token.
  runbooks: () => request<RunbookList>("/api/ai/runbooks"),
  runbookCreate: (r: { name: string; kind: RunbookKind; skill_md: string; cases_yaml: string }) =>
    request<Runbook>("/api/ai/runbooks", { method: "POST", body: JSON.stringify(r) }),
  runbookDraft: (id: string, src: { skill_md: string; cases_yaml: string }) =>
    request<Runbook>(`/api/ai/runbooks/${encodeURIComponent(id)}/draft`, { method: "PUT", body: JSON.stringify(src) }),
  runbookDiscard: (id: string) =>
    request<Runbook | undefined>(`/api/ai/runbooks/${encodeURIComponent(id)}/draft`, { method: "DELETE" }),
  runbookCheck: (id: string) =>
    request<RunbookCheck>(`/api/ai/runbooks/${encodeURIComponent(id)}/check`, { method: "POST" }),
  runbookRecheck: (id: string) =>
    request<RunbookRecheckResult>(`/api/ai/runbooks/${encodeURIComponent(id)}/reprove`, { method: "POST" }),
  runbookAct: (
    id: string,
    verb: "submit" | "withdraw" | "approve" | "reject" | "rollback" | "retire",
    body: { version?: number; body_sha256?: string; to_version?: number; reason?: string } = {},
  ) => request<Runbook>(`/api/ai/runbooks/${encodeURIComponent(id)}/${verb}`, { method: "POST", body: JSON.stringify(body) }),
  runbookTemplates: () => request<{ templates: RunbookTemplate[] }>("/api/ai/runbooks/templates"),
  // Adopt = copy a built-in procedure as a DRAFT; it still needs a second admin's approval.
  runbookAdopt: (template: string, name?: string) =>
    request<Runbook>(`/api/ai/runbooks/templates/${encodeURIComponent(template)}/adopt`, {
      method: "POST",
      body: JSON.stringify(name ? { name } : {}),
    }),
  runbookLinks: (id: string) => request<{ links: RunbookLink[] }>(`/api/ai/runbooks/${encodeURIComponent(id)}/links`),
  runbookLink: (id: string, link_type: RunbookLinkType, link_key: string, remove = false) =>
    request<{ links: RunbookLink[] }>(`/api/ai/runbooks/${encodeURIComponent(id)}/links`, {
      method: remove ? "DELETE" : "PUT",
      body: JSON.stringify({ link_type, link_key }),
    }),

  // Runtime assistant config (admin): provider/model picker. Key never returned.
  copilotConfig: () => request<CopilotConfig>("/api/copilot/config"),
  setCopilotConfig: (cfg: { provider: string; model: string; model_fast?: string; model_strong?: string; key?: string }) =>
    request<CopilotConfig>("/api/copilot/config", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),
  // "Test connection" (C3): one bounded probe; a blank key tests the stored one.
  // The key is used for this call only — never saved by the test.
  testCopilotConfig: (body: { provider: string; key?: string; model?: string; model_fast?: string; model_strong?: string }) =>
    request<ProviderTestResult>("/api/copilot/config/test", { method: "POST", body: JSON.stringify(body) }),
  testAITenantConfig: (body: { provider?: string; key?: string; model?: string; model_fast?: string; model_strong?: string }) =>
    request<ProviderTestResult>("/api/ai/tenant-config/test", { method: "POST", body: JSON.stringify(body) }),
  // Per-workspace AI settings (tenant admin): own provider key + platform-service
  // opt-out. 403 for non-admins, 400 for the platform owner (who uses the above).
  aiTenantConfig: () => request<AITenantConfig>("/api/ai/tenant-config"),
  // Every field is optional: the server keeps a field the request leaves out
  // (ai_tenant_config.go), so a one-change write (remove the key, turn probes
  // on) sends only that change.
  setAITenantConfig: (cfg: { provider?: string; model?: string; model_fast?: string; model_strong?: string; key?: string; no_platform_key?: boolean; clear_key?: boolean; probes_enabled?: boolean; probes_acknowledged?: boolean }) =>
    request<AITenantConfig>("/api/ai/tenant-config", { method: "PUT", body: JSON.stringify(cfg) }),
  // Per-tenant AI access (platform owner): who gets the assistant/investigations.
  aiTenants: () => request<{ tenants: AITenantRow[] | null; tools_feature: boolean; mcp_feature?: boolean; probes_feature?: boolean; models?: AIModelsState; defaults?: { max_calls: number; daily_tokens: number } }>("/api/ai/tenants"),
  setAITenantAccess: (id: string, body: { assistant_enabled: boolean; investigations_enabled: boolean; mcp_enabled?: boolean; max_calls?: number; daily_tokens?: number; probes_enabled?: boolean; probes_acknowledged?: boolean }) =>
    request<AITenantRow>(`/api/ai/tenants/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(body) }),
  // Iris vocabulary (tracker 337 N-C2/N-C5): the workspace's own names for its
  // entities, how a name resolves, and how a question compiles. All four are
  // scoped server-side to the caller's workspace — the tenant is never sent.
  irisAliases: () => request<IrisAliasList>("/api/ai/aliases"),
  putIrisAlias: (a: { entity_type: string; entity_id: string; alias: string }) =>
    request<IrisAliasProposal>("/api/ai/aliases", { method: "PUT", body: JSON.stringify(a) }),
  approveIrisAlias: (entityType: string, alias: string) =>
    request<IrisAliasProposal>("/api/ai/aliases/approve", { method: "POST", body: JSON.stringify({ entity_type: entityType, alias }) }),
  declineIrisAlias: (entityType: string, alias: string) =>
    request<void>("/api/ai/aliases/decline", { method: "POST", body: JSON.stringify({ entity_type: entityType, alias }) }),
  deleteIrisAlias: (entityType: string, alias: string) =>
    request<void>(`/api/ai/aliases?entity_type=${encodeURIComponent(entityType)}&alias=${encodeURIComponent(alias)}`, { method: "DELETE" }),
  // suggest=true also asks the AI model for the name probably meant, only when
  // Iris's own lookup finds nothing; its candidates always need confirmation.
  resolveIrisEntity: (text: string, types: string[] = [], suggest = false) =>
    request<IrisResolution>("/api/ai/entities/resolve", {
      method: "POST", body: JSON.stringify(suggest ? { text, types, suggest } : { text, types }),
    }),
  compileIrisQuery: (question: string, tz?: string) =>
    request<IrisCompiled>("/api/ai/query/compile", { method: "POST", body: JSON.stringify(tz ? { question, tz } : { question }) }),
  executeIrisQuery: (ast: unknown) =>
    request<{ result: IrisResultSet }>("/api/ai/query/execute", { method: "POST", body: JSON.stringify({ ast }) }),
  // Conversations (N-C7): follow-ups ("that device", "what else did they
  // change") resolve against state the server holds — the client sends only
  // the question.
  startIrisConversation: () => request<IrisConversation>("/api/ai/conversations", { method: "POST" }),
  askIrisConversation: (id: string, question: string, tz?: string) =>
    request<IrisConversationAnswer>(`/api/ai/conversations/${encodeURIComponent(id)}/messages`,
      { method: "POST", body: JSON.stringify(tz ? { question, tz } : { question }) }),
  // A filter-chip edit of the conversation's latest answer (N-C7): the server
  // rebuilds the query from the chip it offered, validates it like a typed
  // question and answers it as the next turn.
  editIrisChip: (id: string, edit: IrisChipEdit) =>
    request<IrisConversationAnswer>(`/api/ai/conversations/${encodeURIComponent(id)}/edits`,
      { method: "POST", body: JSON.stringify(edit) }),
  // Query capture (N-C8): the caller's own recent questions (a workspace admin
  // may ask for the workspace's), and "that's not what I meant" on one of
  // them. A corrected query is re-validated by the server; corrections are
  // kept for offline evaluation only.
  irisQueries: (scope: "mine" | "tenant" = "mine", limit = 10) =>
    request<IrisQueryList>(`/api/ai/queries?scope=${scope}&limit=${limit}`),
  correctIrisQuery: (id: string, body: { kind: IrisCorrectionKind; note?: string; ast?: Record<string, unknown> }) =>
    request<IrisQueryRecord>(`/api/ai/queries/${encodeURIComponent(id)}/corrections`, { method: "POST", body: JSON.stringify(body) }),
  // One recorded question's query in plain language (N-C5) — re-checked by
  // the server against what the caller can see now.
  explainIrisQuery: (id: string) => request<IrisQueryExplanation>(`/api/ai/query/${encodeURIComponent(id)}/explain`),
  // Decision ledger (N-A6): how each Iris answer was reached — workspace
  // admins see their workspace's, the platform owner every workspace's. One
  // decision's steps in order when `decisionId` is given, else newest first.
  aiDecisions: (opts: { decisionId?: string; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (opts.decisionId) p.set("decision_id", opts.decisionId);
    if (opts.limit) p.set("limit", String(opts.limit));
    const q = p.toString();
    return request<AiDecisionList>(`/api/ai/decisions${q ? `?${q}` : ""}`);
  },
  // Investigation hypotheses (N-B3): one investigation's lines of
  // investigation by id (its decision id) — the caller's own workspace only;
  // another workspace's id is a 404.
  aiHypotheses: (id: string) => request<AiHypothesisSet>(`/api/ai/hypotheses/${encodeURIComponent(id)}`),
  // Read-only investigations (N-I1): one trace by id (its decision id), or the
  // caller's recent ones — the caller's own workspace only; another
  // workspace's id is a 404.
  aiInvestigation: (id: string) => request<AiInvestigationTrace>(`/api/ai/investigations/${encodeURIComponent(id)}`),
  aiInvestigations: () => request<{ investigations: AiInvestigationSummary[] }>("/api/ai/investigations"),
  // Iris miss triage (model-first point 5): the workspace's unanswered
  // questions by why they missed — workspace admins (own workspace, a
  // colleague's wording withheld) or the platform owner (counts only).
  irisTriage: () => request<IrisTriage>("/api/ai/triage"),
  // Review-gated evaluation candidates from the caller's own misses and
  // corrections; never committed anywhere automatically.
  irisTriageCandidates: () => request<IrisTriageCandidates>("/api/ai/triage/candidates"),
  // N-H3: the caller's OWN opt-in to sharing their Iris questions with their
  // workspace's eval set. Default off; anyone can read and change their own.
  irisEvalConsent: () => request<IrisEvalConsent>("/api/ai/eval-consent"),
  setIrisEvalConsent: (consented: boolean) =>
    request<IrisEvalConsent>("/api/ai/eval-consent", { method: "PUT", body: JSON.stringify({ consented }) }),
  // Iris in Slack and Teams (N-I6): connections and link approvals are a
  // workspace admin's; linking your own chat account is anyone's.
  chatConnections: () => request<{ switch_on: boolean; connections: ChatConnection[] }>("/api/chatops/connections"),
  saveChatConnection: (platform: ChatPlatform, input: ChatConnectionInput) =>
    request<ChatConnection>(`/api/chatops/connections/${platform}`, { method: "PUT", body: JSON.stringify(input) }),
  removeChatConnection: (platform: ChatPlatform) =>
    request<void>(`/api/chatops/connections/${platform}`, { method: "DELETE" }),
  chatLinks: () => request<{ links: ChatLink[] }>("/api/chatops/links"),
  decideChatLink: (id: string, approve: boolean) =>
    request<ChatLink>(`/api/chatops/links/${encodeURIComponent(id)}/${approve ? "approve" : "revoke"}`, { method: "POST" }),
  redeemChatCode: (code: string) =>
    request<ChatLink>("/api/chatops/link-code", { method: "POST", body: JSON.stringify({ code }) }),
  myChatLinks: () => request<{ links: ChatLink[] }>("/api/chatops/me"),
  revokeMyChatLink: (id: string) =>
    request<ChatLink>(`/api/chatops/me/${encodeURIComponent(id)}/revoke`, { method: "POST" }),
  // Triggered investigations (N-I2): a workspace admin's; reads need
  // administration access, changes need admin and AI investigations.
  investigationTriggers: () => request<InvestigationTriggerOverview>("/api/ai/investigation-triggers"),
  createInvestigationTrigger: (input: InvestigationTriggerInput) =>
    request<InvestigationTrigger>("/api/ai/investigation-triggers", { method: "POST", body: JSON.stringify(input) }),
  setInvestigationTriggerEnabled: (id: string, enabled: boolean) =>
    request<InvestigationTrigger>(`/api/ai/investigation-triggers/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ enabled }) }),
  deleteInvestigationTrigger: (id: string) =>
    request<void>(`/api/ai/investigation-triggers/${encodeURIComponent(id)}`, { method: "DELETE" }),
  saveInvestigationTriggerSettings: (s: InvestigationTriggerSettings) =>
    request<InvestigationTriggerSettings>("/api/ai/investigation-triggers/settings", { method: "PUT", body: JSON.stringify(s) }),

  // Iris approval-gated writes (N-I4). There is no "propose" call: Iris
  // proposes at the end of a concluded investigation; people only decide.
  irisActions: (status?: IrisActionStatus) =>
    request<IrisActionsView>(`/api/ai/actions${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  decideIrisAction: (id: string, approve: boolean, reason: string) =>
    request<IrisActionRequest>(`/api/ai/actions/${encodeURIComponent(id)}/${approve ? "approve" : "reject"}`,
      { method: "POST", body: JSON.stringify({ reason }) }),
  saveIrisActionSettings: (s: IrisActionSettings & { acknowledged?: boolean }) =>
    request<{ settings: IrisActionSettings }>("/api/ai/actions/settings", { method: "PUT", body: JSON.stringify(s) }),

  // Native metrics (Prometheus-compatible API via the Go proxy).
  metricNames: () => request<PromNamesResponse>("/api/metrics/names"),
  metricsQueryRange: (query: string, startSec: number, endSec: number, stepSec: number) => {
    const p = new URLSearchParams({
      query,
      start: String(startSec),
      end: String(endSec),
      step: String(stepSec),
    });
    return request<PromRangeResponse>(`/api/metrics/query_range?${p.toString()}`);
  },
  // Instant PromQL evaluation — the New Monitor wizard uses it to preview which
  // series a condition would fire on right now.
  metricsQuery: (query: string) =>
    request<PromInstantResponse>(`/api/metrics/query?${new URLSearchParams({ query })}`),

  // Cloud metric charts (Wave 5 #14): tenant-scoped, bounded series for the
  // resource drawer / App Detail. The backend refuses ids outside the caller's
  // inventory (404) and builds the PromQL itself — no raw query surface here.
  cloudMetricSeries: (resources: string[], metric: string, windowMinutes: number) => {
    const p = new URLSearchParams({ metric, window_minutes: String(windowMinutes) });
    for (const r of resources) p.append("resource", r);
    return request<CloudMetricSeriesResponse>(`/api/cloud/metrics/series?${p.toString()}`);
  },

  // Per-tenant SLOs / error budgets (Wave 5 #14 slice 2). GET returns defs +
  // MEASURED status (absent data = "not measurable", never a fake 100%);
  // PUT replaces the tenant's list (admin-gated, tenant stamped server-side).
  cloudSlos: () => request<CloudSloResponse>("/api/cloud/slos"),
  setCloudSlos: (slos: CloudSloDef[]) =>
    request<CloudSloResponse>("/api/cloud/slos", { method: "PUT", body: JSON.stringify({ slos }) }),
  resetCloudSlos: () =>
    request<CloudSloResponse>("/api/cloud/slos", { method: "PUT", body: JSON.stringify({ reset: true }) }),

  // Per-tenant cloud monitors (Wave 5 #14 slice 3): threshold/anomaly rules on
  // the closed cloud-metric catalog, evaluated by the backend's bounded loop.
  cloudMonitors: () =>
    request<{ monitors: CloudMonitorRow[]; count: number; max_monitors: number }>("/api/cloud/monitors"),
  createCloudMonitor: (m: CloudMonitorInput) =>
    request<CloudMonitorRow>("/api/cloud/monitors", { method: "POST", body: JSON.stringify(m) }),
  updateCloudMonitor: (id: string, m: CloudMonitorInput) =>
    request<CloudMonitorRow>(`/api/cloud/monitors/${encodeURIComponent(id)}`, {
      method: "PUT", body: JSON.stringify(m),
    }),
  deleteCloudMonitor: (id: string) =>
    request<{ deleted: string }>(`/api/cloud/monitors/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Saved objects (searches / dashboards / reports) — Postgres-swappable
  // file-backed store on the API.
  listSaved: (type?: string) =>
    request<SavedObject[]>(`/api/saved${type ? `?type=${encodeURIComponent(type)}` : ""}`),
  createSaved: (type: SavedType, name: string, body: unknown) =>
    request<SavedObject>("/api/saved", {
      method: "POST",
      body: JSON.stringify({ type, name, body }),
    }),
  deleteSaved: (id: string) => request<void>(`/api/saved/${id}`, { method: "DELETE" }),
  // One saved object by id (My dashboards' deep links). Another tenant's id is a
  // 404 from the server — the same answer as an id that never existed.
  getSaved: (id: string) => request<SavedObject>(`/api/saved/${encodeURIComponent(id)}`),

  // Global omni-search — resolves a free-text query to jump targets
  // (devices, alerts, saved objects) plus a raw log-search handoff.
  globalSearch: (q: string) =>
    request<GlobalSearchResponse>(`/api/search/global?q=${encodeURIComponent(q)}`),
  // Unified search (Wave 6 #20) — typed, tenant-scoped, bounded results across
  // devices · cloud resources · services · accounts · correlation cases
  // (P-XXXXXX), each carrying its permanent deep-link href.
  unifiedSearch: (q: string) =>
    request<UnifiedSearchResponse>(`/api/search?q=${encodeURIComponent(q)}`),
  // Permanent per-resource read (Wave 6 #20) behind #/resource/cloud/{id}.
  // A cross-tenant or unknown id is an indistinguishable 404.
  cloudResource: (id: string) =>
    request<CloudResourceDetailResponse>(`/api/cloud/resources/${encodeURIComponent(id)}`),

  // Reports — saved objects (type=report) delivered on a schedule by the
  // server-side scheduler via the notify dispatcher.
  reportRuns: () => request<Record<string, ReportRun>>("/api/reports/runs"),
  // The notify channels actually configured, so "Send now" offers only real
  // delivery destinations.
  reportChannels: () => request<string[]>("/api/reports/channels"),
  // Deliver a report now. channels optionally restricts this one send to named
  // notify channels; omitted/empty => all configured channels.
  runReport: (id: string, channels?: string[]) =>
    request<ReportRun & { execution_id?: string }>("/api/reports/run", {
      method: "POST",
      body: JSON.stringify(channels && channels.length ? { id, channels } : { id }),
    }),
  // Edit an existing report (or any saved object).
  updateSaved: (id: string, name: string, body: unknown) =>
    request<SavedObject>(`/api/saved/${id}`, { method: "PUT", body: JSON.stringify({ name, body }) }),
  // Async pipeline (Postgres backend): per-report execution history + detail.
  reportExecutions: (scheduleId?: string, opts?: { limit?: number; before?: string }) => {
    const p = new URLSearchParams();
    if (scheduleId) p.set("schedule_id", scheduleId);
    if (opts?.limit) p.set("limit", String(opts.limit));
    if (opts?.before) p.set("before", opts.before);
    const qs = p.toString();
    return request<ReportExecution[]>(`/api/reports/executions${qs ? `?${qs}` : ""}`);
  },
  reportExecution: (id: string) => request<ReportExecutionDetail>(`/api/reports/executions/${encodeURIComponent(id)}`),
  // Live preview — renders a report's HTML on demand without scheduling/delivering.
  reportPreview: async (name: string, body: ReportBody, format: ReportFormat = "html"): Promise<string> => {
    const res = await fetch(`/api/reports/preview?format=${encodeURIComponent(format)}`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ name, body }),
    });
    if (!res.ok) throw new Error(`${res.status}: ${await res.text().catch(() => "")}`);
    return res.text();
  },
  // Fetch a stored artifact (auth-protected) and trigger a browser download.
  downloadArtifact: async (execId: string, format: ReportFormat): Promise<void> => {
    const res = await fetch(`/api/reports/executions/${encodeURIComponent(execId)}/artifact?format=${encodeURIComponent(format)}`, {
      headers: authHeaders(),
    });
    if (!res.ok) throw new Error(`${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `report.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  // ----- Logs export -----
  // Mode A: render the rows already loaded in the browser (selected/page) to one
  // file. Excel reuses the server OOXML renderer; csv/json/ndjson share the
  // server encoders so every format matches Mode B byte-for-byte.
  exportLogRows: async (format: ExportFmt, columns: string[], rows: string[][], filename = "logs-export"): Promise<void> => {
    const res = await fetch("/api/logs/export/rows", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ format, columns, rows, filename }),
    });
    if (!res.ok) throw new Error(`Export failed: ${res.status} ${await res.text().catch(() => "")}`);
    await downloadResponse(res, `${filename}.${format}`);
  },

  // Mode B: export the ENTIRE result set. Small sets stream straight back (file
  // download, returns {}); large sets enqueue an async job and return
  // { executionId } to poll via exportStatus → exported download_url.
  exportLogQuery: async (opts: LogExportOpts): Promise<{ executionId?: string; matched?: number }> => {
    const params = new URLSearchParams();
    params.set("format", opts.format);
    if (opts.query) params.set("query", opts.query);
    if (opts.from) params.set("from", opts.from);
    if (opts.to) params.set("to", opts.to);
    if (opts.signal) params.set("signal", opts.signal);
    if (opts.mode) params.set("mode", opts.mode);
    if (opts.include_routine_mgmt) params.set("include_routine_mgmt", "true");
    const res = await fetch(`/api/logs/export?${params.toString()}`, {
      headers: authHeaders(),
    });
    if (res.status === 202) {
      const body = await res.json();
      return { executionId: body.execution_id, matched: body.matched };
    }
    if (!res.ok) throw new Error(`Export failed: ${res.status} ${await res.text().catch(() => "")}`);
    await downloadResponse(res, `logs-export.${opts.format}`);
    return {};
  },

  exportStatus: (id: string) => request<ExportStatus>(`/api/exports/${encodeURIComponent(id)}`),

  // ----- Incidents -----
  listIncidents: (opts: { status?: string; severity?: string; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (opts.status) p.set("status", opts.status);
    if (opts.severity) p.set("severity", opts.severity);
    if (opts.limit) p.set("limit", String(opts.limit));
    const qs = p.toString();
    return request<Incident[]>(`/api/incidents${qs ? `?${qs}` : ""}`);
  },
  // GET /api/incidents?envelope=1 — one page plus the true total (internal/httppage):
  // the Incidents page says "Showing a–b of N" instead of passing a page off as
  // the whole set. A bare array (an older server) reads as a complete page.
  listIncidentsPage: async (opts: { status?: string; severity?: string; limit?: number; offset?: number } = {}) => {
    const p = new URLSearchParams({ envelope: "1" });
    if (opts.status) p.set("status", opts.status);
    if (opts.severity) p.set("severity", opts.severity);
    if (opts.limit) p.set("limit", String(opts.limit));
    if (opts.offset) p.set("offset", String(opts.offset));
    const r = await request<Incident[] | { incidents?: Incident[]; total?: number; offset?: number; complete?: boolean }>(`/api/incidents?${p}`);
    if (Array.isArray(r)) return { incidents: r, total: r.length, offset: 0, complete: true };
    const rows = r?.incidents ?? [];
    return { incidents: rows, total: r?.total ?? rows.length, offset: r?.offset ?? 0, complete: r?.complete ?? true };
  },
  // POST /api/incidents — an operator describes a problem in their own words and
  // gets an investigation record back. The owning tenant is stamped SERVER-SIDE
  // from the token: nothing here sends one, and a tenant in the body is refused.
  // Idempotent by the store's dedup rule (`created:false` = it folded into the
  // open record for the same words), so a double press never mints a twin.
  createIncident: (body: { title: string; description?: string; severity?: string }) =>
    request<{ incident: Incident; created: boolean }>("/api/incidents", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getIncident: (id: string) =>
    request<{ incident: Incident; events: IncidentEvent[] }>(`/api/incidents/${encodeURIComponent(id)}`),
  getIncidentTimeline: (id: string) =>
    request<{ incident: Incident; timeline: TimelineEntry[]; people?: Record<string, string> }>(`/api/incidents/${encodeURIComponent(id)}/timeline`),
  incidentAction: (id: string, action: "ack" | "resolve" | "investigate" | "close" | "reopen" | "note" | "assign" | "promote", body: { note?: string; owner?: string } = {}) =>
    request<Incident>(`/api/incidents/${encodeURIComponent(id)}/${action}`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  // ----- Export limits (runtime policy; platform-owner only to change) -----
  exportPolicy: () => request<ExportPolicy>("/api/exports/policy"),
  saveExportPolicy: (p: ExportPolicy) =>
    request<ExportPolicy>("/api/exports/policy", { method: "PUT", body: JSON.stringify(p) }),

  // ----- Identity & access (admin) -----
  permissions: () => request<{ role: string; permissions: Record<string, number> }>("/api/auth/permissions"),

  listUsers: () => request<AdminUser[]>("/api/users"),
  // The admin work queue (owner Decision 2): accounts whose identity could not be
  // established offline and are waiting for a verified sign-in, and accounts whose
  // derivation collided and need a human. The backend also accepts the retired
  // `?identity=pending` spelling as an alias for `unresolved`.
  listUnresolvedIdentityUsers: () => request<AdminUser[]>("/api/users?identity=unresolved"),
  listAmbiguousIdentityUsers: () => request<AdminUser[]>("/api/users?identity=ambiguous"),
  createUser: (u: Partial<AdminUser> & { password?: string }) =>
    request<AdminUser>("/api/users", { method: "POST", body: JSON.stringify(u) }),
  // Keyed by the PRINCIPAL ID, never the login name (tracker 300 §4.5).
  updateUser: (id: string, patch: Partial<AdminUser> & { password?: string }) =>
    request<AdminUser>(`/api/users/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),
  deleteUser: (id: string) =>
    request<void>(`/api/users/${encodeURIComponent(id)}`, { method: "DELETE" }),

  listRoles: () => request<{ modules: string[]; roles: Role[] }>("/api/roles"),
  saveRole: (r: Role) =>
    r.id
      ? request<Role>(`/api/roles/${encodeURIComponent(r.id)}`, { method: "PUT", body: JSON.stringify(r) })
      : request<Role>("/api/roles", { method: "POST", body: JSON.stringify(r) }),
  deleteRole: (id: string) => request<void>(`/api/roles/${encodeURIComponent(id)}`, { method: "DELETE" }),

  listTenants: () => request<Tenant[]>("/api/tenants"),
  createTenant: (name: string, note?: string, operatorRestricted?: boolean, orgId?: string, region?: string) =>
    request<Tenant>("/api/tenants", { method: "POST", body: JSON.stringify({ name, note, operator_restricted: !!operatorRestricted, org_id: orgId || "", region: region || "" }) }),
  setTenantRegion: (id: string, region: string) =>
    request<Tenant>(`/api/tenants/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ region }) }),
  regionTopology: () => request<RegionTopologyResponse>("/api/regions/topology"),
  // Destructive: requires the exact tenant name echoed back (server-enforced) and
  // refuses a non-empty tenant unless force=true.
  deleteTenant: (id: string, confirm: string, force = false) =>
    request<void>(`/api/tenants/${encodeURIComponent(id)}?confirm=${encodeURIComponent(confirm)}${force ? "&force=true" : ""}`, { method: "DELETE" }),
  // Compliance: toggle whether the platform operator may view this tenant's telemetry.
  setTenantOperatorRestricted: (id: string, restricted: boolean) =>
    request<Tenant>(`/api/tenants/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ operator_restricted: restricted }) }),
  // Lifecycle: suspend (block sign-in) or reactivate a tenant.
  setTenantStatus: (id: string, status: "active" | "suspended") =>
    request<Tenant>(`/api/tenants/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ status }) }),
  // Admin-configurable default landing route for this tenant ("" = inherit the
  // platform default = the global tenant's value). Set on the global tenant to
  // define the platform-wide default.
  setTenantLanding: (id: string, defaultLanding: string) =>
    request<Tenant>(`/api/tenants/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ default_landing: defaultLanding }) }),
  // Operator one-step onboard: create an org + its first tenant (+optional SSO) in
  // one audited call (platform-owner only). Slugs optional (derived from names).
  onboardCustomer: (req: {
    org_name: string; org_slug?: string; home_region?: string; sso_connection?: string;
    tenant_name: string; tenant_slug?: string; isolation_mode?: string; operator_restricted?: boolean;
  }) => request<{ org: Org; tenant: Tenant }>("/api/onboard", { method: "POST", body: JSON.stringify(req) }),

  // ---------- Organizations (the account layer above tenants) ----------
  listOrgs: () => request<Org[]>("/api/orgs"),
  listRegions: () => request<Region[]>("/api/regions"),
  createOrg: (name: string, opts: { note?: string; homeRegion?: string; ssoConnection?: string } = {}) =>
    request<Org>("/api/orgs", { method: "POST", body: JSON.stringify({ name, note: opts.note || "", home_region: opts.homeRegion || "", sso_connection: opts.ssoConnection || "" }) }),
  updateOrg: (id: string, patch: { note?: string; home_region?: string; sso_connection?: string }) =>
    request<Org>(`/api/orgs/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),
  // Refused (409) if the org still owns tenants; the Global org is permanent.
  deleteOrg: (id: string) =>
    request<void>(`/api/orgs/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // ---------- Role bindings (PBAC: principal → role → scope) ----------
  listBindings: (principal?: string) =>
    request<RoleBinding[]>(`/api/bindings${principal ? `?principal=${encodeURIComponent(principal)}` : ""}`),
  grantBinding: (b: { principal_id: string; role_id: string; scope_id: string; effect?: string; expires_at?: string; reason?: string }) =>
    request<RoleBinding>("/api/bindings", { method: "POST", body: JSON.stringify(b) }),
  revokeBinding: (id: string) =>
    request<void>(`/api/bindings/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // ---------- Accessible scopes (the top-bar Org|Region|Tenant selector) ----
  myScopes: () => request<{ scopes: ScopeDetail[]; all_tenants: boolean }>("/api/scopes"),

  // ---------- Security Settings (scope-wide password/lockout/session rules) ----
  getSecuritySettings: (scope = "provider") => request<SecuritySettings>(`/api/security-settings?scope=${encodeURIComponent(scope)}`),
  saveSecuritySettings: (scope: string, s: SecuritySettings) =>
    request<SecuritySettings>(`/api/security-settings?scope=${encodeURIComponent(scope)}`, { method: "PUT", body: JSON.stringify(s) }),


  // ---------- Security CTEM (P3-T8) ---------------------------------------
  // Every call below is tenant-scoped SERVER-side from the bearer token (§3a);
  // the client never sends a tenant, and a foreign id answers 404. Filters are
  // URL-encoded through URLSearchParams — no string concatenation, no injection
  // surface. Only the endpoints in the T8 contract exist here; nothing extra.
  securityFindings: (query: SecFindingQuery = {}) =>
    request<SecFindingsPage>(`/api/security/findings?${secFindingParams(query)}`),
  securityFinding: (id: string) =>
    request<SecFinding>(`/api/security/findings/${encodeURIComponent(id)}`),
  securityFindingFacets: (query: SecFindingQuery = {}) =>
    request<SecFacets>(`/api/security/findings/facets?${secFindingParams(query)}`),
  securityFindingTrend: (query: SecFindingQuery = {}, bucket = "1d") =>
    request<SecTrend>(`/api/security/findings/trend?${secFindingParams({ ...query, cursor: undefined, limit: undefined })}&bucket=${encodeURIComponent(bucket)}`),
  securityPosture: () => request<SecPosture>("/api/security/posture"),
  securityOverview: () => request<SecOverview>("/api/security/overview"),
  // The security PRODUCER lane's own health, and the manual trigger. Both
  // routes are registered only while FEATURE_SECURITY_LANE is on — a dormant
  // deployment answers 404, which the page reads as "the lane is not enabled
  // here", never as "the lane is idle". Status is administration-gated and
  // tenant-filtered server-side (a tenant admin sees only its own row); the
  // scan refuses a cross-tenant caller with 400 and a queued/running one with
  // 429, both of which the page renders as themselves.
  securityLaneStatus: () => request<SecLaneStatus>("/api/security/lane/status"),
  securityScan: () => request<SecScanQueued>("/api/security/scan", { method: "POST" }),
  // Exposure Stories (/api/security/exposure-stories) were removed on
  // 2026-12-03: security is self-contained and no security verdict is
  // correlation evidence any more, so there is no security correlation object.
  securityRules: () => request<SecRule[]>("/api/security/rules"),
  // Admin-gated server-side. The body carries enablement ONLY — fidelity,
  // family, MITRE tags and seam-awareness are server-owned facts, so echoing
  // them back would let a client claim properties it does not own.
  securityRulesUpdate: (updates: SecRuleToggle[]) =>
    request<SecRule[]>("/api/security/rules", {
      method: "PUT",
      body: JSON.stringify(updates.map((u) => ({ rule_id: u.rule_id, enabled: u.enabled }))),
    }),
  // Compliance frameworks are PER-TENANT and opt-in (owner, 2026-09-03:
  // compliance is analyzed per customer requirement). The catalogue read is
  // open to any operator; the selection write is admin-gated server-side and
  // carries enablement ONLY — id, name, version and scope are server-owned
  // facts a client must not be able to assert.
  securityFrameworks: () => request<SecFrameworkCatalog>("/api/security/frameworks"),
  securityFrameworksUpdate: (updates: SecFrameworkToggle[]) =>
    request<SecFrameworkCatalog>("/api/security/frameworks", {
      method: "PUT",
      body: JSON.stringify(updates.map((u) => ({ framework_id: u.framework_id, enabled: u.enabled }))),
    }),
  securityCompliance: () => request<SecCompliance>("/api/security/compliance"),

  // ---------- Sessions (admin: live session listing + revocation) ----------
  listSessions: (user?: string) =>
    request<AdminSession[]>(`/api/sessions${user ? `?user=${encodeURIComponent(user)}` : ""}`),
  revokeSession: (id: string) =>
    request<void>(`/api/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // ---------- Access Explorer (L3: "what can X access, and why?") ----------
  explainAccess: (principal?: string) =>
    request<AccessExplanation>(`/api/access/explain${principal ? `?principal=${encodeURIComponent(principal)}` : ""}`),

  // ---------- Break-glass (time-boxed, audited operator elevation) ----------
  listBreakGlass: () => request<RoleBinding[]>("/api/breakglass"),
  openBreakGlass: (tenantId: string, reason: string, durationMinutes = 60) =>
    request<RoleBinding>("/api/breakglass", { method: "POST", body: JSON.stringify({ tenant_id: tenantId, reason, duration_minutes: durationMinutes }) }),
  endBreakGlass: (id: string) =>
    request<void>(`/api/breakglass/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Self-describing API + ITSM connector status.
  openapi: () => request<OpenAPISpec>("/api/openapi.json"),
  itsmServiceNow: () => request<ServiceNowStatus>("/api/itsm/servicenow"),
  itsmJira: () => request<JiraStatus>("/api/itsm/jira"),
  itsmConfig: () => request<ItsmConfig>("/api/notify/itsm"),
  saveItsmPagerDutyRCA: (c: { enabled: boolean; routing_key?: string; watch_alerts?: boolean }) =>
    request<ItsmConfig>("/api/itsm/pagerduty-rca", { method: "PUT", body: JSON.stringify(c) }),
  saveItsmSlackRCA: (c: { enabled: boolean; webhook_url?: string; watch_alerts?: boolean }) =>
    request<ItsmConfig>("/api/itsm/slack-rca", { method: "PUT", body: JSON.stringify(c) }),
  saveItsmTeamsRCA: (c: { enabled: boolean; webhook_url?: string; watch_alerts?: boolean }) =>
    request<ItsmConfig>("/api/itsm/teams-rca", { method: "PUT", body: JSON.stringify(c) }),
  saveItsmConfig: (c: ItsmConfigInput) =>
    request<ItsmConfig>("/api/notify/itsm", { method: "PUT", body: JSON.stringify(c) }),

  // Integration Platform — bidirectional-sync config (one entry per provider).
  // The webhook signing secret is write-only: omit/blank it on PUT to keep stored.
  integrations: () => request<IntegrationsResponse>("/api/integrations"),
  saveIntegration: (
    provider: string,
    body: Partial<{ enabled: boolean; sync_mode: string; webhook_enabled: boolean; webhook_secret: string; state_map: Record<string, string> }>,
  ) => request<IntegrationConfig>("/api/integrations/" + provider, { method: "PUT", body: JSON.stringify(body) }),

  // NMS vendor-controller integrations (#95) — controller-intelligence
  // ingestion. Credentials are WRITE-ONLY: responses carry set field names
  // only. All routes 404 while FEATURE_NMS_INTEGRATIONS is off (dormant).
  nmsConnectors: () => request<{ connectors: NmsConnector[] }>("/api/nms/connectors"),
  nmsIntegrations: () => request<{ integrations: NmsIntegration[] }>("/api/nms/integrations"),
  // Wireless canonical inventory (#128): read-only, tenant-scoped.
  wirelessControllers: () => request<WirelessController[]>("/api/wireless/controllers"),
  wirelessAPs: () => request<WirelessAP[]>("/api/wireless/aps"),
  wirelessWLANs: () => request<WirelessWLAN[]>("/api/wireless/wlans"),
  wirelessBSSIDs: () => request<WirelessBSSID[]>("/api/wireless/bssids"),
  // Sealed quarantine (F-11 D5) — platform-admin metadata listing plus the
  // depth/age summary. NEVER the payload: the server cannot serialize it.
  // Re-attribution stays a deliberate break-glass operation, not a button.
  quarantineList: (limit = 50, offset = 0) =>
    request<QuarantineListing>(`/api/quarantine?limit=${encodeURIComponent(String(limit))}&offset=${encodeURIComponent(String(offset))}`),
  createNmsIntegration: (body: NmsIntegrationInput) =>
    request<NmsIntegration>("/api/nms/integrations", { method: "POST", body: JSON.stringify(body) }),
  updateNmsIntegration: (id: string, body: Partial<NmsIntegrationInput>) =>
    request<NmsIntegration>("/api/nms/integrations/" + id, { method: "PUT", body: JSON.stringify(body) }),
  deleteNmsIntegration: (id: string) =>
    request<{ deleted: boolean }>("/api/nms/integrations/" + id, { method: "DELETE" }),
  testNmsIntegration: (id: string) =>
    request<{ ok: boolean; error?: string }>("/api/nms/integrations/" + id + "/test", { method: "POST" }),
  pollNmsIntegration: (id: string) =>
    request<NmsPollResult>("/api/nms/integrations/" + id + "/poll", { method: "POST" }),
  nmsHealth: (id: string) => request<NmsHealth>("/api/nms/integrations/" + id + "/health"),
  nmsStates: (id: string) => request<{ states: NmsStateRow[] }>("/api/nms/integrations/" + id + "/states"),

  listApiKeys: () => request<ApiKey[]>("/api/apikeys"),
  createApiKey: (req: CreateApiKeyRequest) =>
    request<{ key: ApiKey; secret: string }>("/api/apikeys", {
      method: "POST",
      body: JSON.stringify(req),
    }),
  revokeApiKey: (id: string) => request<void>(`/api/apikeys/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // ----- SNMP credential profiles -----
  snmpOptions: () => request<SNMPOptions>("/api/snmp/options"),
  listSnmpCreds: () => request<SNMPCredential[]>("/api/snmp/credentials"),
  saveSnmpCred: (c: SNMPCredential) =>
    c.id
      ? request<SNMPCredential>(`/api/snmp/credentials/${encodeURIComponent(c.id)}`, { method: "PUT", body: JSON.stringify(c) })
      : request<SNMPCredential>("/api/snmp/credentials", { method: "POST", body: JSON.stringify(c) }),
  deleteSnmpCred: (id: string) => request<void>(`/api/snmp/credentials/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // SNMP config generator — returns the device CLI block + provisions the
  // matching profile (secrets shown once). Platform-admin only.
  generateSnmpConfig: (body: { vendor: string; version: string; mgmt_subnet?: string; mask?: string; skip_profile?: boolean }) =>
    request<SnmpGenResult>("/api/onboard/snmp-config", { method: "POST", body: JSON.stringify(body) }),

  // ----- Security Policy (#24) — NIST-aligned controls resolved through the
  // System→Tenant→Role→User hierarchy. Admin-gated; system/global = platform
  // owner. The catalog is the source of truth for what's configurable; documents
  // only carry per-scope overrides; effective is the deterministic resolution.
  policyCatalog: () => request<PolicyCatalog>("/api/policy/catalog"),
  policyEffective: (sub: PolicySubject = {}) => {
    const p = new URLSearchParams();
    if (sub.tenant) p.set("tenant", sub.tenant);
    if (sub.role) p.set("role", sub.role);
    if (sub.user) p.set("user", sub.user);
    const qs = p.toString();
    return request<{ subject: PolicySubject; resolved: PolicyResolved[] }>(`/api/policy/effective${qs ? `?${qs}` : ""}`);
  },
  policyDocuments: () => request<{ documents: PolicyDocument[] }>("/api/policy/documents"),
  policyDocument: (scope: PolicyScope, selector = "", tenant = "") => {
    const p = new URLSearchParams({ scope });
    if (selector) p.set("selector", selector);
    if (tenant) p.set("tenant", tenant);
    return request<{ document: PolicyDocument; found: boolean }>(`/api/policy/document?${p}`);
  },
  setPolicyOverride: (ref: PolicyRef, key: string, value: PolicyValue, locked = false) => {
    const p = new URLSearchParams({ scope: ref.scope });
    if (ref.selector) p.set("selector", ref.selector);
    if (ref.tenant) p.set("tenant", ref.tenant);
    return request<{ resolved: PolicyResolved }>(`/api/policy/document?${p}`, {
      method: "PUT",
      body: JSON.stringify({ key, value, locked }),
    });
  },
  clearPolicyOverride: (ref: PolicyRef, key: string, prune = true) => {
    const p = new URLSearchParams({ scope: ref.scope, key });
    if (ref.selector) p.set("selector", ref.selector);
    if (ref.tenant) p.set("tenant", ref.tenant);
    if (prune) p.set("prune", "true");
    return request<void>(`/api/policy/document?${p}`, { method: "DELETE" });
  },
  validatePolicyOverride: (ref: PolicyRef, key: string, value: PolicyValue, locked = false) =>
    request<{ ok: boolean; error?: string }>("/api/policy/validate", {
      method: "POST",
      body: JSON.stringify({ scope: ref.scope, selector: ref.selector ?? "", tenant: ref.tenant ?? "", key, value, locked }),
    }),

  // ----- Cloud App Observability (#81 P3A) -----
  // The IDENTITY surfaces are live from the cloud inventory; health/change/flow
  // telemetry arrive in later phases (UI shows those as "not measured"). Shapes
  // mirror src/backend/cloud/{model,derive}.go.
  cloudResources: (q?: CloudResourceQuery) => request<{ resources: CloudResourceRow[]; console_urls?: Record<string, string>; connectors?: CloudConnectorInfo[]; count: number; required_tags?: string[] }>(`/api/cloud/resources${cloudResourceQS(q)}`),
  cloudApps: () => request<{ apps: CloudAppRow[]; count: number; live?: Record<string, CloudAppLive> }>("/api/cloud/apps"),
  cloudIdentityMap: () => request<{ mappings: CloudIdentityMappingRow[]; count: number }>("/api/cloud/identity-map"),
  cloudCoverage: () => request<{ coverage: CloudCoverageReport; top_unknown: CloudResourceRow[]; required_tags?: string[]; tag_compliance?: CloudTagCompliance }>("/api/cloud/attribution/coverage"),
  // Business services + manual resource→service assignment (2026-07 review #5:
  // these endpoints shipped with the Azure optional-tags epic but had NO UI —
  // the untagged remediation queue dead-ended at the provider console). The
  // assignment is the operator-authoritative override layer: it wins over tag /
  // graph inference on the Resources surface (backend overlayManualMappings).
  cloudBusinessServices: () =>
    request<{ business_services: BusinessServiceRow[]; count: number }>("/api/cloud/business-services"),
  cloudCreateBusinessService: (body: BusinessServiceInput) =>
    request<BusinessServiceRow>("/api/cloud/business-services", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  cloudUpdateBusinessService: (id: string, body: BusinessServiceInput) =>
    request<{ updated: string }>(`/api/cloud/business-services/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  cloudDeleteBusinessService: (id: string) =>
    request<{ deleted: string }>(`/api/cloud/business-services/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  // The resource→service override ledger (catalog UI shows per-service counts).
  cloudResourceMappings: () =>
    request<{ resource_mappings: ResourceMappingRow[]; count: number }>("/api/cloud/resource-mappings"),
  cloudAssignResources: (body: { business_service_id?: string; service_name?: string; resource_ids: string[] }) =>
    request<{ assigned: number }>("/api/cloud/resource-mappings", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  // Resource ids are ARM ids / ARNs / GCP paths — slashes are load-bearing path
  // segments the backend reads back out of the URL. Encode per-segment so a "/"
  // survives while every other reserved char is escaped.
  cloudClearResourceMapping: (resourceId: string) =>
    request<{ cleared: string }>(
      `/api/cloud/resource-mappings/${resourceId.split("/").map(encodeURIComponent).join("/")}`,
      { method: "DELETE" },
    ),
  // Per-source ingestion status, MEASURED from what actually landed (signals,
  // active seams, inventory) — not a hard-coded assumption.
  cloudIngestion: () => request<{
    sources: CloudIngestionSource[];
    // per-provider matrices (audit Azure P0-7): keyed "aws" | "azure" | … —
    // GCP appears automatically once connected. A provider row is only
    // credited with signals that carry that provider's own attribution.
    providers?: Record<string, CloudIngestionSource[]>;
    generated_at: string;
  }>("/api/cloud/ingestion"),
  // #81 P3G — the REAL engine-formed cloud RCA object(s) for an app (corr_objects),
  // tenant-scoped. Empty data[] when the app has no active RCA (unknown stays first-class).
  cloudAppRca: (app: string) => request<ClickHouseResponse<CloudAppRcaRow>>(`/api/cloud/app-rca?app=${encodeURIComponent(app)}`),
  // #81 P3H — the REAL cloud health / change / evidence surfaces (corr_signals +
  // the cloud correlation objects), tenant-scoped and bounded to a 24h window.
  // Empty lists when nothing landed — the UI shows its honest empty state.
  cloudHealth: (app?: string, limit?: number, windowHours?: number, extra?: CloudSignalPage) =>
    request<{ signals: CloudHealthSignalRow[]; count: number; window_hours: number; next_cursor?: string }>(`/api/cloud/health${cloudQS(app, limit, windowHours, extra)}`),
  cloudChanges: (app?: string, limit?: number, windowHours?: number, extra?: CloudSignalPage) =>
    request<{ changes: CloudChangeRow[]; count: number; window_hours: number; next_cursor?: string }>(`/api/cloud/changes${cloudQS(app, limit, windowHours, extra)}`),
  // Change→incident correlation (Wave 4 #12): the change events recorded in the
  // onset-anchored window on ONE investigation's own affected resources/apps.
  cloudInvestigationChanges: (id: string) =>
    request<{
      changes: (CloudChangeRow & { offset_seconds: number })[]; count: number;
      onset: string; basis: "affected_scope" | "no_affected_resources" | "onset_unknown";
      lookback_hours: number;
    }>(`/api/cloud/investigations/${encodeURIComponent(id)}/changes`),
  cloudEvidence: (app?: string, limit?: number, windowHours?: number, extra?: CloudSignalPage) =>
    request<{
      objects: CloudRcaObjectRow[]; evidence: CloudEvidenceRow[];
      // count = the TRUE ledger size; returned = this page; open_object_count =
      // a dedicated COUNT of open investigations (audit D-P1-7 / D-P2-13).
      count: number; returned?: number; open_object_count?: number;
      objects_truncated?: boolean; window_hours: number; next_cursor?: string;
    }>(`/api/cloud/evidence${cloudQS(app, limit, windowHours, extra)}`),
  // Wave 5 #16 — security-relevant rollups from the fidelity lanes (WAF blocks /
  // LB-plane 5xx / DNS failures), tenant-scoped and bounded. lane_counts backs
  // the surface's per-lane coverage note.
  cloudSecurity: (app?: string, limit?: number, windowHours?: number) =>
    request<{
      findings: CloudSecurityFindingRow[]; count: number; window_hours: number;
      lane_counts: Record<string, number>;
    }>(`/api/cloud/security${cloudQS(app, limit, windowHours)}`),
  // Wave 5 #16 — provider-declared incidents/maintenance (AWS Health lane);
  // one row per event, latest observation. Empty = the provider reported
  // nothing (or the lane needs an AWS support plan — see ingestion status).
  cloudProviderEvents: (windowHours?: number, limit?: number) =>
    request<{ events: CloudProviderEventRow[]; count: number; window_hours: number }>(
      `/api/cloud/provider-events${cloudQS(undefined, limit, windowHours)}`),
  // Wave 5 #16 — hybrid-seam telemetry: latest measured state per seam
  // endpoint (#105 lanes). Empty = the seam lanes have observed nothing in the
  // window (the UI renders "awaiting telemetry", never a green guess).
  cloudSeamTelemetry: (windowHours?: number, limit?: number) =>
    request<{ seams: CloudSeamTelemetryRow[]; count: number; window_hours: number }>(
      `/api/cloud/seam-telemetry${cloudQS(undefined, limit, windowHours)}`),

  // ---- Cloud Connectors: the done 7-step onboarding API (Wave 1 #3) ----
  // Every call is tenant-scoped server-side (owner from the token, never the body).
  // The provider catalog needs only infrastructure:read; the create/mutate/validate/
  // activate calls need infrastructure:write.
  cloudProviderCatalog: () =>
    request<{ providers: CloudProviderCatalogEntry[] }>("/api/cloud/providers"),
  cloudConnectors: () =>
    request<{ connectors: CloudConnectorView[] }>("/api/cloud/connectors"),
  cloudCreateConnector: (provider: CloudProvider, displayName: string) =>
    request<CloudConnectorView>("/api/cloud/connectors", {
      method: "POST",
      body: JSON.stringify({ provider, display_name: displayName }),
    }),
  cloudConnector: (id: string) => request<CloudConnectorView>(ccnPath(id)),
  cloudDeleteConnector: (id: string) =>
    request<{ deleted: string }>(ccnPath(id), { method: "DELETE" }),
  cloudConnectorAuth: (id: string, body: CloudAuthInput) =>
    request<CloudConnectorView>(ccnPath(id, "auth"), { method: "POST", body: JSON.stringify(body) }),
  cloudConnectorCapabilities: (id: string, capabilityPack: string) =>
    request<CloudConnectorView>(ccnPath(id, "capabilities"), {
      method: "POST",
      body: JSON.stringify({ capability_pack: capabilityPack }),
    }),
  cloudConnectorScopes: (id: string, scopes: CloudScope[]) =>
    request<CloudConnectorView>(ccnPath(id, "scopes"), { method: "POST", body: JSON.stringify({ scopes }) }),
  // Org-level (multi-account) anchor — {type:""} clears back to single-account.
  cloudConnectorOrg: (id: string, org: { type: string; ref?: string; role_template?: string }) =>
    request<CloudConnectorView>(ccnPath(id, "org"), { method: "POST", body: JSON.stringify(org) }),
  cloudConnectorSetup: (id: string) => request<CloudSetupBundle>(ccnPath(id, "setup")),
  // The HONEST trust proof: config validation + a LIVE broker credential exchange.
  cloudConnectorValidate: (id: string) =>
    request<CloudConnValidateResult>(ccnPath(id, "validate"), { method: "POST" }),
  cloudConnectorActivate: (id: string) =>
    request<CloudConnectorView>(ccnPath(id, "activate"), { method: "POST" }),
  // Legacy-only: encrypt-and-store a reusable secret (federated methods never call this).
  cloudConnectorSecret: (id: string, body: { kind: string; key_hint: string; secret: string }) =>
    request<CloudConnectorView>(ccnPath(id, "secret"), { method: "POST", body: JSON.stringify(body) }),

  // ---------- Telemetry coverage (parser programme A6) ---------------------
  // Platform-admin only; a 403 is a legitimate answer for a tenant admin and the
  // page renders it as a "platform-admin only" card, not as a failure.
  parserStats: () => request<ParserStats>("/api/admin/parser/stats"),
  // Tenant-scoped SERVER-side from the bearer token (§3a) — the client never
  // sends a tenant.
  unrecognizedTemplates: (q: UnrecognizedQuery = {}) => {
    const qs = unrecognizedParams(q);
    return request<UnrecognizedPage>(`/api/telemetry/unrecognized${qs ? `?${qs}` : ""}`);
  },
  // Drafts a catalog row from one template. Requires alerts:write; applies
  // NOTHING — the row is landed by a human through a pull request.
  proposeCatalogRow: (templateId: string) =>
    request<CatalogProposal>(
      `/api/telemetry/unrecognized/${encodeURIComponent(templateId)}/propose`,
      { method: "POST" },
    ),

  // ---------- Configuration backup & drift (FEATURE_CONFIG_BACKUP) ----------
  // Reads need infrastructure:read; backup + golden need infrastructure:write.
  // The device id is path-encoded at every call site (never interpolated raw).
  configVersions: (deviceId: string) =>
    request<ConfigVersionsPage>(`/api/devices/${encodeURIComponent(deviceId)}/config/versions`),
  configVersion: (deviceId: string, sha: string) =>
    request<ConfigText>(
      `/api/devices/${encodeURIComponent(deviceId)}/config/versions/${encodeURIComponent(sha)}`,
    ),
  configDiff: (deviceId: string, from: string, to: string) => {
    const p = new URLSearchParams({ from, to });
    return request<ConfigDiffResult>(
      `/api/devices/${encodeURIComponent(deviceId)}/config/diff?${p.toString()}`,
    );
  },
  /**
   * 202 + {job_id,status} on accept; 429 when a capture is already running;
   * 409 + {error, code?} when it cannot start (code backup_login_missing).
   */
  configBackup: (deviceId: string) =>
    request<ConfigBackupJob>(`/api/devices/${encodeURIComponent(deviceId)}/config/backup`, {
      method: "POST",
    }),
  configSetGolden: (deviceId: string, sha: string) =>
    request<ConfigGoldenResult>(`/api/devices/${encodeURIComponent(deviceId)}/config/golden`, {
      method: "POST",
      body: JSON.stringify({ sha }),
    }),
  configStatus: (deviceId: string) =>
    request<ConfigStatus>(`/api/devices/${encodeURIComponent(deviceId)}/config/status`),
  /**
   * "Sync now": one read-only comparison with the golden baseline; stores no
   * version. 202 + {job_id,status}; 429 when the device is busy; 409 + {error,
   * code?} when sync is off or the check cannot start (code backup_login_missing).
   */
  configSync: (deviceId: string) =>
    request<ConfigBackupJob>(`/api/devices/${encodeURIComponent(deviceId)}/config/sync`, {
      method: "POST",
    }),
  /** Golden vs the observed running configuration of a DRIFTED device (404 otherwise). */
  configSyncDiff: (deviceId: string) =>
    request<ConfigSyncDiff>(`/api/devices/${encodeURIComponent(deviceId)}/config/sync/diff`),
  /** How often sync checks every device (platform-wide). */
  configSyncSettings: () => request<ConfigSyncSettings>("/api/config/sync-settings"),
  configSetSyncSettings: (cadenceMinutes: number) =>
    request<ConfigSyncSettings>("/api/config/sync-settings", {
      method: "PUT",
      body: JSON.stringify({ cadence_minutes: cadenceMinutes }),
    }),
  /** The backup login for the caller's own scope (§3a: no tenant parameter). */
  configBackupLogin: () => request<BackupLoginView>("/api/config/backup-login"),
  configSetBackupLogin: (body: BackupLoginInput) =>
    request<BackupLoginView>("/api/config/backup-login", { method: "PUT", body: JSON.stringify(body) }),
  configClearBackupLogin: () => request<BackupLoginView>("/api/config/backup-login", { method: "DELETE" }),
  /** How this workspace's people sign in to devices. */
  deviceSignIn: () => request<DeviceSignInView>("/api/config/device-signin"),
  setDeviceSignIn: (mode: DeviceSignInMode, account: CaptureAccount) =>
    request<DeviceSignInView>("/api/config/device-signin", {
      method: "PUT", body: JSON.stringify({ mode, capture_account: account }),
    }),
  /** The SSH keys saved for this workspace's devices, and which ones an administrator confirmed. */
  deviceKeys: (q = "") => request<DeviceKeysView>(`/api/config/device-keys${q ? `?q=${encodeURIComponent(q)}` : ""}`),
  confirmDeviceKeys: (devices: { id: string; fingerprint: string }[]) =>
    request<DeviceKeysView>("/api/config/device-keys", { method: "POST", body: JSON.stringify({ devices }) }),
  /** The workspace's separate account for packet captures. */
  captureLogin: () => request<BackupLoginView>("/api/config/capture-login"),
  setCaptureLogin: (body: BackupLoginInput) =>
    request<BackupLoginView>("/api/config/capture-login", { method: "PUT", body: JSON.stringify(body) }),
  clearCaptureLogin: () => request<BackupLoginView>("/api/config/capture-login", { method: "DELETE" }),
  /** Fleet drift list — server-scoped to the caller's tenant (§3a). */
  configDriftList: (q: ConfigDriftQuery = {}) => {
    const qs = configDriftParams(q);
    return request<ConfigDriftPage>(`/api/config/drift${qs ? `?${qs}` : ""}`);
  },

  // ---------- Protocol diagnostics (Troubleshooting, item 7) ---------------
  // catalog + analyze need infrastructure:read; collect performs an operation
  // against a device and needs infrastructure:write. The device is resolved in
  // the caller's own scope server-side (a foreign/unknown id is a 404) and a
  // deployment with no command runner wired answers collect with 503 — never a
  // fabricated capture. The client gate in the panel is a courtesy only; the
  // server is the authority and its 403 is rendered inline.
  /** The 15-issue matrix. `vendor` is a free-form platform string ("Cisco
   *  IOS-XE 17.9") the server normalizes to a dialect for the command text. */
  /** The issue matrix. The rendered CLI dialect is chosen EITHER by a free-form
   *  platform string (`vendor`) OR by a device id resolved in the caller's own
   *  inventory (`device`) — never both, which the server refuses with a 400. */
  protocolDiagCatalog: (vendor?: string, device?: string) => {
    const qs = new URLSearchParams();
    if (device) qs.set("device", device);
    else if (vendor) qs.set("vendor", vendor);
    const q = qs.toString();
    return request<ProtocolDiagCatalog>(
      `/api/troubleshoot/protocol-diagnostics/catalog${q ? `?${q}` : ""}`,
    );
  },
  /** Runs the failure signatures over collected/pasted output. Touches no
   *  device, persists nothing, and returns the redacted TAC export. */
  protocolDiagAnalyze: (req: ProtocolDiagAnalyzeRequest) =>
    request<ProtocolDiagAnalysis>("/api/troubleshoot/protocol-diagnostics/analyze", {
      method: "POST",
      body: JSON.stringify(req),
    }),
  /** Runs an issue's read-only bundle against one of the caller's own devices.
   *  503 = no collector wired on this deployment; 404 = device not visible. */
  protocolDiagCollect: (req: ProtocolDiagCollectRequest) =>
    request<ProtocolDiagCollection>("/api/troubleshoot/protocol-diagnostics/collect", {
      method: "POST",
      body: JSON.stringify(req),
    }),

  // ---------- TAC escalation pack (Investigate → Troubleshooting) ----------
  // docs/design/TAC_ESCALATION_2026-09-05.md. Reads need infrastructure:read;
  // collect and case (they act on a device / open a vendor case) need
  // infrastructure:write. The incident and the device are resolved in the
  // caller's own scope server-side — a foreign or unknown id answers 404
  // identically, so these routes are not an existence oracle. A deployment with
  // no read-only SSH runner answers collect with 503 carrying its own note; the
  // plan, the bundle and the case text still work from pasted output.
  /** The escalation's state, connectors and the incident's affected devices.
   *  `state:null` means nothing has been escalated yet in this api process. */
  tacState: (incidentId: string) =>
    request<TacStateResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac`),
  /** Classifies the incident from evidence the server already holds. The client
   *  sends NO evidence — only the incident id. */
  tacClassify: (incidentId: string) =>
    request<TacClassifyResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/classify`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  /** Builds the command plan for a class on one of the caller's own devices.
   *  Nothing runs — the plan is what the operator reviews first. */
  tacPlan: (incidentId: string, req: TacPlanRequest) =>
    request<TacPlanResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/plan`, {
      method: "POST",
      body: JSON.stringify(req),
    }),
  /** Starts the read-only collection, or files pasted output as the capture.
   *  202 + the job; 503 when no runner is wired; 409 when one is already busy. */
  tacCollect: (incidentId: string, req: TacCollectRequest) =>
    request<TacCollectResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/collect`, {
      method: "POST",
      body: JSON.stringify(req),
    }),
  /** Stops a running collection. What was already collected is kept. */
  tacCancelCollect: (incidentId: string) =>
    request<TacCancelResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/collect`, {
      method: "POST",
      body: JSON.stringify({ cancel: true }),
    }),
  /** Downloads the redacted zip. The SERVER builds and redacts it; the browser
   *  only names the file and hands it to the download sink. */
  tacDownloadBundle: async (incidentId: string, profile: string, filename: string): Promise<void> => {
    const headers = authHeaders();
    const res = await fetch(
      `/api/incidents/${encodeURIComponent(incidentId)}/tac/bundle?profile=${encodeURIComponent(profile)}`,
      { headers },
    );
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(`${res.status} ${res.statusText}: ${text}`);
    }
    await downloadResponse(res, filename);
  },
  /** The pre-filled case form for one connector. Submits nothing. */
  tacCaseForm: (incidentId: string, connectorId: string) =>
    request<TacCaseFormResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/case`, {
      method: "POST",
      body: JSON.stringify({ connector_id: connectorId, submit: false }),
    }),
  /** Opens the case. Always a human's press — never automatic (design §4). */
  tacCaseSubmit: (
    incidentId: string,
    connectorId: string,
    form: {
      title: string; severity: string; product?: string; serial_number?: string;
      contract_id?: string; contact_name?: string; contact_email?: string;
      existing_case_number?: string;
    },
  ) =>
    request<TacCaseSubmitResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/case`, {
      method: "POST",
      body: JSON.stringify({ connector_id: connectorId, submit: true, form }),
    }),
  /** Iris → Knowledge: the per-dialect coverage catalogue. Reference data. */
  tacKnowledge: () => request<TacKnowledge>("/api/troubleshoot/tac/knowledge"),

  // ---------- the ONE ACTION (internal/tac/escalate.go) --------------------
  // Escalate and prepare have NO path to a vendor; confirm is the only call
  // that can cause a case to exist, and it needs an authenticated person. All
  // three are infrastructure:write — they run commands against a device and
  // open a vendor case. The route is decided SERVER-side because the fallback
  // ladder, the connector capabilities and the tenant's settings all live
  // there; a client that computed it would get it subtly different.
  /** CLICK ONE: classify, plan, pick the capture, pick the route, start
   *  collecting. 202. Nothing leaves the platform. */
  tacEscalate: (incidentId: string, req: TacEscalateRequest) =>
    request<TacEscalateResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/escalate`, {
      method: "POST",
      body: JSON.stringify(req),
    }),
  /** The confirmation screen: the redacted bundle and the pre-filled form for
   *  the chosen route, plus whether Confirm could succeed. Still sends nothing. */
  tacEscalatePrepare: (incidentId: string, req: TacEscalateRequest) =>
    request<TacPrepareResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/escalate/prepare`, {
      method: "POST",
      body: JSON.stringify(req),
    }),
  /** CLICK TWO: the human-approved submit. The ONLY call that opens a case. */
  tacEscalateConfirm: (incidentId: string, body: TacConfirmRequest) =>
    request<TacConfirmResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/escalate/confirm`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /** Authenticate with the stored credential and describe the request a submit
   *  would make. Creates NOTHING — there is no path from this route to a
   *  create. Omit the connector and the escalation's routed one is used. */
  tacEscalateDryRun: (incidentId: string, connectorId?: string) =>
    request<TacDryRunResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/escalate/dry-run`, {
      method: "POST",
      body: JSON.stringify(connectorId ? { connector_id: connectorId } : {}),
    }),
  /** The operator's "Refresh now" on an opened case. 429 while the 60-second
   *  floor holds — a person hammering the button must not be the thing that
   *  trips a vendor's rate limit for their whole tenant. */
  tacCaseRefresh: (incidentId: string) =>
    request<TacCaseRefreshResponse>(`/api/incidents/${encodeURIComponent(incidentId)}/tac/case/refresh`, {
      method: "POST",
      body: JSON.stringify({}),
    }),

  // ---------- TAC routing (Administration → Ticket delivery) ---------------
  // The tenant's own contact, per-vendor route, preferred capture per platform
  // and support contracts. Per-tenant data: requirePerm + the store's tenant
  // filter, and the body never carries a tenant.
  /** This tenant's routing record, plus the connectors and platforms it may
   *  choose between. `configured:false` is a tenant that has set nothing. */
  tacRouting: () => request<TacRoutingResponse>("/api/tac/routing"),
  /** Replaces the whole record. A route naming a connector this platform does
   *  not have is refused by name. */
  tacRoutingSave: (routing: TacRoutingConfig) =>
    request<TacRoutingSaveResponse>("/api/tac/routing", {
      method: "PUT",
      body: JSON.stringify(routing),
    }),
  /** Clears this tenant's record. Escalations then arrive with nothing
   *  pre-filled, which is a state and not a failure. */
  tacRoutingDelete: () =>
    request<void>("/api/tac/routing", { method: "DELETE" }),
  /** The case connectors as THIS tenant sees them, with no incident — what
   *  Administration → Ticket delivery reads to show each vendor path and what
   *  it still needs. `configured` is the only per-tenant field. */
  tacConnectors: () =>
    request<{ connectors: TacConnectorInfo[] }>("/api/tac/connectors"),
  /** One connector's stored settings for this tenant. Secrets never come back —
   *  only whether one is stored. */
  tacConnectorConfig: (id: string) =>
    request<TacConnectorConfigView>(`/api/tac/connectors/${encodeURIComponent(id)}`),
  /** Saves this tenant's credentials for one connector. The body carries only
   *  that connector's own fields and NEVER a tenant — the server stamps the
   *  owner from the token. A secret left out keeps the stored one; an empty
   *  string clears it. */
  tacConnectorSave: (id: string, body: Record<string, unknown>) =>
    request<TacConnectorConfigView>(`/api/tac/connectors/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  /** Removes this tenant's settings for one connector. Other connectors keep
   *  theirs. */
  tacConnectorRemove: (id: string) =>
    request<TacConnectorConfigView>(`/api/tac/connectors/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  /** Asks the vendor one READ-ONLY question with the stored credentials. It
   *  opens, updates and attaches nothing. */
  tacConnectorTest: (id: string) =>
    request<TacConnectorProbe>(`/api/tac/connectors/${encodeURIComponent(id)}/test`, {
      method: "POST",
    }),

  // ---------- TAC command templates (tracker 250) --------------------------
  // The command sets a NOC admin saves per vendor dialect and loads into the
  // review step. Reads need infrastructure:read, writes infrastructure:write.
  // Per-tenant data: a cross-tenant principal must scope into a tenant first,
  // and another tenant's id answers the same 404 an absent one does. Correlix's
  // own defaults are reference data — readable by everyone, immutable.
  /** This tenant's saved sets plus Correlix's defaults, optionally for one dialect. */
  tacTemplates: (dialect?: string) =>
    request<TacTemplateListResponse>(
      `/api/tac/templates${dialect ? `?dialect=${encodeURIComponent(dialect)}` : ""}`,
    ),
  /** Correlix's own sets alone — generated from the authored plans. */
  tacTemplateDefaults: (dialect?: string) =>
    request<TacTemplateDefaultsResponse>(
      `/api/tac/templates/defaults${dialect ? `?dialect=${encodeURIComponent(dialect)}` : ""}`,
    ),
  /** One set, with `diff_vs_default` when it was forked from a shipped default. */
  tacTemplate: (id: string) =>
    request<TacTemplateItemResponse>(`/api/tac/templates/${encodeURIComponent(id)}`),
  /** Save a set. The owner is stamped from the token — the body has no tenant. */
  tacTemplateSave: (body: TacTemplateWrite) =>
    request<TacTemplateResponse>("/api/tac/templates", { method: "POST", body: JSON.stringify(body) }),
  /** Replace a set's commands, name or description. Identity is immutable. */
  tacTemplateUpdate: (id: string, body: TacTemplateWrite) =>
    request<TacTemplateResponse>(`/api/tac/templates/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  /** Remove one of this tenant's sets. A Correlix default cannot be deleted. */
  tacTemplateDelete: (id: string) =>
    request<{ deleted: string }>(`/api/tac/templates/${encodeURIComponent(id)}`, { method: "DELETE" }),
  /** Per-line verdicts as the operator types. Reads nothing, stores nothing. */
  tacTemplateValidate: (dialect: string, commands: string[]) =>
    request<{ validation: TacValidation }>("/api/tac/templates/validate", {
      method: "POST",
      body: JSON.stringify({ dialect, commands }),
    }),

  // ---------- output views (Iris AI §5.3) ----------------------------------
  // Same gates as the templates: reads infrastructure:read, writes
  // infrastructure:write. Per-workspace data; another workspace's id is a 404.
  /** This workspace's output views, the platforms, the mask and the limits. */
  outputViews: () => request<OutputViewList>("/api/tac/output-views"),
  /** Save a view. The owner is stamped from the token — the body has no tenant. */
  outputViewCreate: (body: OutputViewWrite) =>
    request<{ view: OutputView; validation: OutputViewValidation }>("/api/tac/output-views", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /** Replace a view's content. Identity is immutable; the version increments. */
  outputViewUpdate: (id: string, body: OutputViewWrite) =>
    request<{ view: OutputView; validation: OutputViewValidation }>(
      `/api/tac/output-views/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
    ),
  /** Remove a view. Collected output is unaffected. */
  outputViewDelete: (id: string) =>
    request<{ deleted: string }>(`/api/tac/output-views/${encodeURIComponent(id)}`, { method: "DELETE" }),
  /** Try an UNSAVED view on pasted text. Reads no stored view, stores nothing. */
  outputViewPreview: (view: OutputViewWrite, sample: string, command?: string) =>
    request<OutputViewPreview>("/api/tac/output-views/preview", {
      method: "POST",
      body: JSON.stringify({ view, sample, command: command ?? "" }),
    }),
  /** One collected command's output: raw, and as this workspace's views shape it. */
  tacOutput: (incidentId: string, index: number) =>
    request<TacCommandOutput>(
      `/api/incidents/${encodeURIComponent(incidentId)}/tac/output?index=${encodeURIComponent(String(index))}`,
    ),

  // ---------- TAC captures --------------------------------------------------
  // A capture is a named list of commands. Saved ones are this tenant's own
  // rows; the vendor default arrives with the escalation state and is never
  // fetched. Same gates as the templates, because they are the same rows.
  /** This tenant's saved captures, optionally for one dialect. */
  tacCaptures: (dialect?: string) =>
    request<TacCaptureListResponse>(
      `/api/tac/captures${dialect ? `?dialect=${encodeURIComponent(dialect)}` : ""}`,
    ),
  /** One saved capture. A cross-tenant or unknown id answers the same 404. */
  tacCapture: (id: string) =>
    request<TacCaptureResponse>(`/api/tac/captures/${encodeURIComponent(id)}`),
  /** Save a capture for this tenant. The owner is stamped from the token. */
  tacCaptureSave: (body: TacCaptureWrite) =>
    request<TacCaptureResponse>("/api/tac/captures", { method: "POST", body: JSON.stringify(body) }),
  /**
   * Upload a command list and get a capture back — it is NOT stored.
   *
   * The file's bytes ARE the body: the name rides on the query string, where the
   * server uses it only to pick a parser. A multipart envelope would buy nothing
   * and would put a boundary between the browser and a 1 MiB bound the server
   * applies to the body itself.
   */
  tacCaptureUpload: (file: File, dialect: string) =>
    request<TacCaptureUploadResponse>(
      `/api/tac/captures/upload?filename=${encodeURIComponent(file.name)}` +
      (dialect ? `&dialect=${encodeURIComponent(dialect)}` : ""),
      { method: "POST", body: file, headers: { "Content-Type": "application/octet-stream" } },
    ),

  // ---------- TAC learning backlog (tracker 243) ---------------------------
  // Reads need infrastructure:read, writes infrastructure:write. Per-tenant
  // data: a cross-tenant principal must scope into a tenant first, and another
  // tenant's candidate id answers the same 404 an absent one does.
  /** This tenant's unrecognised-output backlog and its signature candidates. */
  tacLearning: (dialect?: string) =>
    request<TacLearningResponse>(
      `/api/tac/learning${dialect ? `?dialect=${encodeURIComponent(dialect)}` : ""}`,
    ),
  /** Write a TAC answer down as a candidate. The owner is stamped from the
   *  token — the body has no tenant — and every command is re-validated
   *  server-side against the output-only policy before the row exists. */
  tacCandidateSave: (body: TacCandidateWrite) =>
    request<{ candidate: TacCandidate }>("/api/tac/learning/candidates", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /** Revise a candidate. Identity and provenance are immutable across the edit. */
  tacCandidateUpdate: (id: string, body: TacCandidateWrite) =>
    request<{ candidate: TacCandidate }>(`/api/tac/learning/candidates/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  /** Drop one of this tenant's candidates. */
  tacCandidateDelete: (id: string) =>
    request<{ deleted: string }>(`/api/tac/learning/candidates/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  /** The research YAML for one dialect's candidates, as text.
   *
   *  It is FETCHED with the session header rather than offered as a link: a
   *  bare href would arrive unauthenticated and the route would refuse it, and
   *  the operator would read that as "the export is broken". */
  tacCandidateExport: async (dialect: string): Promise<string> => {
    const res = await fetch(`/api/tac/learning/export?dialect=${encodeURIComponent(dialect)}`, {
      headers: authHeaders(),
    });
    if (!res.ok) throw new Error(`${res.status}: ${await res.text().catch(() => "")}`);
    return res.text();
  },

  // ---------- Change baselines (Iris change assistance) ---------------------
  // Listing needs infrastructure:read; taking and comparing are LIVE device
  // reads (read-only show commands) and need infrastructure:write. 409 = the
  // device could not be read (the reason is in the body); nothing is stored.
  deviceBaselines: (deviceId: string) =>
    request<DeviceBaselineList>(`/api/devices/${encodeURIComponent(deviceId)}/baselines`),
  deviceBaselineTake: (deviceId: string, label: string) =>
    request<DeviceBaselineSummary>(`/api/devices/${encodeURIComponent(deviceId)}/baselines`, {
      method: "POST",
      body: JSON.stringify({ label }),
    }),
  deviceBaselineCompare: (deviceId: string, baselineId?: string) =>
    request<DeviceBaselineDiff>(`/api/devices/${encodeURIComponent(deviceId)}/baselines/compare`, {
      method: "POST",
      body: JSON.stringify(baselineId ? { baseline_id: baselineId } : {}),
    }),
  // ---------- Packet capture (FEATURE_PACKET_CAPTURE) ----------------------
  // Reads need infrastructure:read; start, download and delete need
  // infrastructure:write. The device id and capture id are path-encoded at
  // every call site (never interpolated raw). The client gate in the panel is
  // a courtesy only — a server 403 is caught and shown inline.
  /** 202 + {capture_id,status,expires_at}; 409 when one is already running;
   *  400 when the server's own guardrails refuse the request. */
  pcapStart: (deviceId: string, req: PcapStartRequest) =>
    request<PcapStartResult>(`/api/devices/${encodeURIComponent(deviceId)}/pcap`, {
      method: "POST",
      body: JSON.stringify(req),
    }),
  /** Capture history for one device, newest first. */
  pcapList: (deviceId: string) =>
    request<PcapList>(`/api/devices/${encodeURIComponent(deviceId)}/pcap`),
  /** One capture — the poll target while a capture is running. */
  pcapCapture: (deviceId: string, captureId: string) =>
    request<PcapCapture>(
      `/api/devices/${encodeURIComponent(deviceId)}/pcap/${encodeURIComponent(captureId)}`,
    ),
  pcapDelete: (deviceId: string, captureId: string) =>
    request<void>(
      `/api/devices/${encodeURIComponent(deviceId)}/pcap/${encodeURIComponent(captureId)}`,
      { method: "DELETE" },
    ),
  /**
   * Fetches the .pcap WITH the auth header (a bare <a href> would arrive
   * tokenless and 401) and hands it to the browser through a normal anchor
   * carrying `download`. Some sandboxed viewers block programmatic downloads;
   * the panel therefore reports the byte size next to the button so an
   * operator can tell "nothing arrived" from "there was nothing to fetch".
   * A non-2xx becomes the same `"<status> <statusText>: <body>"` Error every
   * other call throws, so 403/404 classify identically.
   */
  pcapDownload: async (deviceId: string, captureId: string, fileName: string): Promise<void> => {
    const headers = authHeaders();
    const res = await fetch(
      `/api/devices/${encodeURIComponent(deviceId)}/pcap/${encodeURIComponent(captureId)}/download`,
      { headers },
    );
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(`${res.status} ${res.statusText}: ${text}`);
    }
    await downloadResponse(res, fileName);
  },

  // ---------- OSPF / IS-IS monitoring (Project 4 D item 11) ---------------
  // All three need infrastructure:read. The device is resolved in the caller's
  // own scope server-side: a foreign or unknown id answers 404 identically, so
  // these calls are not an existence oracle. `since` and `limit` are REFUSED
  // (400) rather than clamped when out of range — a caller that asked for 30
  // days must learn it cannot have them.
  /** Per-adjacency view. Omit `device` for the fleet; `cursor` pages the
   *  event feed (the response carries next_cursor when truncated). */
  igpAdjacencies: (proto: IgpProto, opts: { device?: string; since?: IgpWindow; limit?: number; cursor?: string } = {}) => {
    const p = new URLSearchParams();
    if (opts.device) p.set("device", opts.device);
    if (opts.since) p.set("since", opts.since);
    if (opts.limit) p.set("limit", String(opts.limit));
    if (opts.cursor) p.set("cursor", opts.cursor);
    const qs = p.toString();
    return request<IgpAdjacenciesResponse>(
      `/api/protocols/${encodeURIComponent(proto)}/adjacencies${qs ? `?${qs}` : ""}`,
    );
  },
  /** Fleet roll-up per device, worst-first. Takes no device — it IS the fleet. */
  igpSummary: (proto: IgpProto, opts: { since?: IgpWindow; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (opts.since) p.set("since", opts.since);
    if (opts.limit) p.set("limit", String(opts.limit));
    const qs = p.toString();
    return request<IgpSummaryResponse>(
      `/api/protocols/${encodeURIComponent(proto)}/summary${qs ? `?${qs}` : ""}`,
    );
  },
  /** The routers' own BGP sessions, worst first. Omit `device` for the fleet. */
  bgpSessions: (opts: { device?: string; since?: IgpWindow } = {}) => {
    const p = new URLSearchParams();
    if (opts.device) p.set("device", opts.device);
    if (opts.since) p.set("since", opts.since);
    const qs = p.toString();
    return request<BgpSessionsResponse>(`/api/protocols/bgp/sessions${qs ? `?${qs}` : ""}`);
  },
  /** One device's IGP health. `device` is REQUIRED (400 without it). */
  igpHealth: (proto: IgpProto, device: string, opts: { since?: IgpWindow } = {}) => {
    const p = new URLSearchParams({ device });
    if (opts.since) p.set("since", opts.since);
    return request<IgpHealthResponse>(
      `/api/protocols/${encodeURIComponent(proto)}/health?${p.toString()}`,
    );
  },

  // ---- Digital Experience Monitoring (DEM) ----
  // The Experience surface: internal/dem (the synthetic target catalogue and
  // the per-target score) plus internal/dem/experience (the published,
  // decomposable experience score, journeys, incidents, changes, synthetic
  // coverage and telemetry health).
  //
  // Every route here is PER-TENANT data. A cross-tenant principal must scope
  // into one tenant with the switcher first — the server refuses a wildcard
  // rather than answering across tenants — and another tenant's id answers 404
  // so an id is never confirmed to exist. `window` is the closed 1h|24h label
  // the server parses; anything else is refused, never clamped.
  //
  // Honesty note for every caller: these payloads carry `measured` flags and a
  // `reason` beside them. A false `measured` is NOT a zero and must never be
  // rendered as one — render the reason sentence.
  /** Overview: score, journeys, incidents, changes, hotspots, telemetry
   *  confidence, and whether the AI investigator is available. */
  demOverview: (window?: DemWindow) =>
    request<DemOverviewResponse>(`/api/dem/overview${demWindowQS(window)}`),
  /** Experience incidents, worst first. Unset filters are DROPPED rather than
   *  sent blank, so an empty control never narrows the server's answer. */
  demIncidents: (opts: DemIncidentQuery = {}) =>
    request<DemIncidentsResponse>(`/api/dem/incidents${demIncidentParams(opts)}`),
  /** One incident's full packet (impact, hypotheses, evidence, verification). */
  demIncident: (id: string, window?: DemWindow) =>
    request<DemIncidentResponse>(
      `/api/dem/incidents/${encodeURIComponent(id)}${demWindowQS(window)}`,
    ),
  /** The incident's evidence, missing evidence and ranked hypotheses. */
  demIncidentEvidence: (id: string, window?: DemWindow) =>
    request<DemIncidentEvidenceResponse>(
      `/api/dem/incidents/${encodeURIComponent(id)}/evidence${demWindowQS(window)}`,
    ),
  /** Impact, evidence and changes on ONE axis, each entry stating whether it
   *  was observed or inferred. */
  demIncidentTimeline: (id: string, window?: DemWindow) =>
    request<DemIncidentTimelineResponse>(
      `/api/dem/incidents/${encodeURIComponent(id)}/timeline${demWindowQS(window)}`,
    ),
  /** The path-observation REFERENCE. `measured:false` carries the reason there
   *  is no path — which is an absent measurement, not a clean path. */
  demIncidentPath: (id: string, window?: DemWindow) =>
    request<DemIncidentPathResponse>(
      `/api/dem/incidents/${encodeURIComponent(id)}/path${demWindowQS(window)}`,
    ),
  /** Promote a DERIVED experience incident into the platform incident record
   *  (source_type "experience"), persisting its evidence packet beside it.
   *  Idempotent: the derived id is the dedup key, so a second promotion folds
   *  into the same incident rather than raising a twin. */
  demPromoteIncident: (id: string, window?: DemWindow, body?: { owner?: string; note?: string }) =>
    request<DemPromoteResponse>(
      `/api/dem/incidents/${encodeURIComponent(id)}/promote${demWindowQS(window)}`,
      { method: "POST", body: JSON.stringify(body ?? {}) },
    ),
  /** Declared journeys with their measured health over the window. */
  demJourneys: (window?: DemWindow) =>
    request<DemJourneysResponse>(`/api/dem/journeys${demWindowQS(window)}`),
  /** Declare a journey. The owning tenant is stamped from the token — the body
   *  carries no tenant field at all, and unknown fields are refused (400). */
  demCreateJourney: (body: DemJourneyWrite) =>
    request<DemJourneyDefinition>("/api/dem/journeys", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /** One journey definition plus its health. Another tenant's id answers 404. */
  demJourney: (id: string, window?: DemWindow) =>
    request<DemJourneyItemResponse>(
      `/api/dem/journeys/${encodeURIComponent(id)}${demWindowQS(window)}`,
    ),
  /** Replace a journey definition; the server increments its version. */
  demUpdateJourney: (id: string, body: DemJourneyWrite) =>
    request<DemJourneyDefinition>(`/api/dem/journeys/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  demDeleteJourney: (id: string) =>
    request<{ deleted: string }>(`/api/dem/journeys/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  /** The synthetic COVERAGE model: what protects each declared user action. */
  demSyntheticCoverage: (window?: DemWindow) =>
    request<DemCoverageResponse>(`/api/dem/synthetics/coverage${demWindowQS(window)}`),
  /** The normalized change feed over the window. */
  // The change ledger's own API (tracker 337 N-D3): one change's diff —
  // a configuration change as the redacted unified diff of its two captured
  // versions, any other change as its redacted before/after.
  changeDiff: (id: string) => request<ChangeDiffResponse>(`/api/changes/${encodeURIComponent(id)}/diff`),
  /** One ledger change (redacted values). Another tenant's id answers 404. */
  change: (id: string) => request<ChangeRecord>(`/api/changes/${encodeURIComponent(id)}`),
  demChanges: (opts: DemChangeQuery = {}) =>
    request<DemChangesResponse>(`/api/dem/changes${demChangeParams(opts)}`),
  /** Record a change event. The owning tenant is stamped from the token. */
  demRecordChange: (body: DemChangeWrite) =>
    request<DemChangeEvent>("/api/dem/changes", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /** Per-source experience telemetry health, coverage and how much each
   *  source's current state is lowering diagnostic confidence. */
  demDataHealth: (window?: DemWindow) =>
    request<DemDataHealthResponse>(`/api/dem/data-health${demWindowQS(window)}`),
  /** Real-user setup check: which apps sent real-user events in the last 24 h
   *  and which went quiet (this tenant only). */
  demRumSources: () => request<DemRumSourcesResponse>("/api/dem/rum/sources"),
  /** The per-tenant synthetic target catalogue (internal/dem). */
  demTargets: () => request<DemTargetsResponse>("/api/dem/targets"),
  /** Create a catalogue target (the tenant is stamped from the token). */
  createDemTarget: (body: DemTargetCreate) =>
    request<DemTarget>("/api/dem/targets", { method: "POST", body: JSON.stringify(body) }),
  /** The per-target experience score with its site and app roll-ups. */
  demExperience: (window?: DemWindow) =>
    request<DemExperienceResponse>(`/api/dem/experience${demWindowQS(window)}`),
};

// ---- Digital Experience Monitoring (DEM) — wire types ----------------------
//
// Mirrors src/backend/internal/dem/{model,score,http}.go and
// src/backend/internal/dem/experience/*.go field for field: the Go `json:` tags
// ARE this contract. Declared here, below `api`, the way CloudSignalPage and
// the cloud signal rows below already are — interfaces are hoisted, so the
// calls above resolve them.
//
// A pointer field in Go (`*float64`, `*int`, `*time.Time`) is `?` here and its
// absence means NOT MEASURED — never zero. Every surface that renders one must
// show the neighbouring `reason`/`detail` sentence instead of a number.

/** The closed measurement window the server parses. Anything else is refused. */
export type DemWindow = "1h" | "24h";

/** Score bands. They never move: good ≥ 70, fair 31–69, poor ≤ 30. */
export type DemBand = "good" | "fair" | "poor" | "not_measured";
/** experience.BandGoodAt / BandPoorAt — the band edges, pinned to the server. */
export const DEM_BAND_GOOD_AT = 70;
export const DEM_BAND_POOR_AT = 30;

/** Hypothesis lifecycle (experience/hypothesis.go). */
export type DemHypothesisState =
  | "CANDIDATE" | "SUSPECTED" | "SUPPORTED" | "CONFIRMED" | "REJECTED";
/** The verdict a hypothesis has EARNED, distinct from its state. */
export type DemVerdictTier = "undetermined" | "suspected" | "confirmed";
/** Whether an item was seen or worked out. Inferred must never look observed. */
export type DemObservation = "observed" | "inferred" | "unknown" | "simulated";
export type DemStance = "supports" | "contradicts" | "neutral";
export type DemSeverity = "info" | "low" | "medium" | "high" | "critical";
/** datahealth.go source states. "flowing" is the only healthy one. */
export type DemSourceState =
  | "flowing" | "stale" | "off" | "permission_denied"
  | "misconfigured" | "no_data" | "not_supported";
/** synthetic.go coverage states. "untested" is a gap, never a pass. */
export type DemCoverageState = "protected" | "thin" | "untested" | "broken" | "stale";
/** synthetic.go reliability grades. "unknown" = nobody has graded it. */
export type DemReliabilityGrade = "solid" | "noisy" | "flaky" | "broken" | "unknown";

/** provenance.Provenance — where a fact came from and how it was obtained. */
export interface DemProvenance {
  source: string;
  source_object?: string;
  producer?: string;
  event_at: string;
  observed_at: string;
  observation: DemObservation;
  data_class: string;
  schema_name: string;
  schema_version: number;
  external_schema?: string;
  external_version?: string;
}

/** journey.Cohort — the population a measurement or a change applies to. */
export interface DemCohort {
  site?: string;
  isp?: string;
  region?: string;
  device_type?: string;
  browser?: string;
  app_version?: string;
  network_type?: string;
  feature_flag?: string;
}

/** score.DimensionScore — one dimension of the published score, decomposed. */
export interface DemDimensionScore {
  name: string;
  measured: boolean;
  reason?: string;
  points: number;
  weight: number;
  max: number;
  score: number;
  /** How many composite points this dimension moved since the previous score.
   *  Absent when there is no previous score to compare with. */
  delta_contribution?: number;
  detail?: string;
  samples: number;
  evidence_ref?: string;
}

/** score.ExperienceScore — never published below the evidence minimum. */
export interface DemExperienceScore {
  subject: string;
  subject_kind: string;
  window: string;
  app_class: string;
  aggregation: string;
  measured: boolean;
  reason?: string;
  detail?: string;
  score?: number;
  band: DemBand;
  previous_score?: number;
  delta?: number;
  dimensions: DemDimensionScore[];
  policy_version: number;
  policy_name: string;
  measured_dimensions: number;
  declared_dimensions: number;
}

/** journey.JourneyStep — a step may branch, loop, or be optional. */
export interface DemJourneyStep {
  id: string;
  label: string;
  optional?: boolean;
  next?: string[];
  terminal_success?: boolean;
  terminal_failure?: boolean;
  /** Empty = the step is DECLARED but NOT MEASURED (a coverage gap). */
  target_id?: string;
  slo_success_pct?: number;
  slo_latency_ms?: number;
}

/** journey.ExperienceSLO — the objective a journey or step is judged against. */
export interface DemExperienceSLO {
  success_pct: number;
  latency_ms?: number;
  window?: string;
}

/** journey.JourneyDefinition — the declared workflow. */
export interface DemJourneyDefinition {
  id: string;
  tenant_id: string;
  name: string;
  app?: string;
  description?: string;
  business_importance: string;
  business_value_per_success?: number;
  currency?: string;
  entry_step_id: string;
  steps: DemJourneyStep[];
  slo: DemExperienceSLO;
  version: number;
  created_by?: string;
  created_at: string;
  updated_at: string;
}

/** POST/PUT body. There is deliberately NO tenant field: ownership comes from
 *  the token, and unknown fields are refused by the server (400). */
export interface DemJourneyWrite {
  name: string;
  app: string;
  description: string;
  business_importance: string;
  business_value_per_success: number;
  currency: string;
  entry_step_id: string;
  steps: DemJourneyStep[];
  slo: DemExperienceSLO;
}

/** journey.StepHealth — `measured:false` makes every number below meaningless. */
export interface DemStepHealth {
  step_id: string;
  label: string;
  optional?: boolean;
  target_id?: string;
  measured: boolean;
  reason?: string;
  detail?: string;
  success_pct?: number;
  samples?: number;
  p95_ms?: number;
  slo_success_pct?: number;
  slo_latency_ms?: number;
  meets_slo: boolean;
  failing?: boolean;
}

/** journey.JourneyHealth — success is the PRODUCT of the required steps. */
export interface DemJourneyHealth {
  journey_id: string;
  name: string;
  app?: string;
  business_importance: string;
  window: string;
  version: number;
  measured: boolean;
  reason?: string;
  detail?: string;
  success_pct?: number;
  steps_measured: number;
  steps_declared: number;
  slo: DemExperienceSLO;
  meets_slo: boolean;
  failing_step_id?: string;
  steps: DemStepHealth[];
  /** Absent unless the operator declared a value per success. */
  business_impact?: number;
  business_impact_currency?: string;
}

/** evidence.EvidenceItem — one normalized observation and what it implicates. */
export interface DemEvidenceItem {
  id: string;
  tenant_id: string;
  incident_id?: string;
  kind: string;
  entity?: string;
  entity_kind?: string;
  summary: string;
  detail?: string;
  value?: number;
  baseline?: number;
  deviation?: number;
  unit?: string;
  stance: DemStance;
  supports_hypothesis_ids?: string[];
  contradicts_hypothesis_ids?: string[];
  /** A contradiction that REFUTES rather than merely weakens. */
  decisive?: boolean;
  app?: string;
  site?: string;
  journey_id?: string;
  step_id?: string;
  cohort?: DemCohort;
  cause_class?: string;
  cause_entity?: string;
  seam?: string;
  owner?: string;
  contradicts_causes?: string[];
  /** The MODALITY class. Two items sharing it are one opinion. */
  independence_group: string;
  observer?: string;
  reliability: number;
  expected_interval_sec?: number;
  provenance: DemProvenance;
}

/** evidence.MissingEvidence — a gap that lowers, or blocks, confirmation. */
export interface DemMissingEvidence {
  source: string;
  independence_group?: string;
  reason: string;
  detail?: string;
  required?: boolean;
}

/** evidence.Independence — why a verdict did, or did not, reach confirmed. */
export interface DemIndependence {
  anchor_modalities: string[];
  modalities: string[];
  observers: string[];
  independent_pair?: string[];
  reasons?: string[];
}

/** confidence.Factor — one multiplicand of a confidence score, with its why. */
export interface DemFactor {
  name: string;
  value: number;
  reason: string;
}

/** hypothesis.Hypothesis — a candidate cause and the evidence behind it. */
export interface DemHypothesis {
  id: string;
  tenant_id: string;
  incident_id?: string;
  cause_class: string;
  cause_entity?: string;
  explanation: string;
  seam?: string;
  owner?: string;
  blast_radius?: string;
  first_impact_at?: string;
  alternative_hypothesis_ids?: string[];
  state: DemHypothesisState;
  verdict_tier: DemVerdictTier;
  confidence: number;
  confidence_factors?: DemFactor[];
  independence: DemIndependence;
  supporting_evidence_ids?: string[];
  contradicting_evidence_ids?: string[];
  missing_evidence?: DemMissingEvidence[];
  /** Why it is NOT confirmed. Empty on a confirmed one; shown verbatim. */
  gate_reasons?: string[];
}

/** change.ChangeEvent — a normalized change from any producer. */
export interface DemChangeEvent {
  id: string;
  tenant_id: string;
  type: string;
  actor?: string;
  object: string;
  object_kind?: string;
  summary: string;
  before?: string;
  after?: string;
  release_id?: string;
  rollback_ref?: string;
  site?: string;
  app?: string;
  seam?: string;
  cohort: DemCohort;
  provenance: DemProvenance;
}

/** POST /api/dem/changes body. No tenant field, by construction. */
export interface DemChangeWrite {
  type: string;
  actor: string;
  object: string;
  object_kind: string;
  summary: string;
  before: string;
  after: string;
  release_id: string;
  rollback_ref: string;
  site: string;
  app: string;
  seam: string;
  cohort: DemCohort;
  event_at: string;
  source: string;
  source_object: string;
}

/** change.ChangeRelevance — how much a change bears on ONE incident. */
export interface DemChangeRelevance {
  change: DemChangeEvent;
  score: number;
  reasons: string[];
  /** False when the change happened AFTER first impact: still shown, never a cause. */
  precedes_impact: boolean;
  touches_affected_cohort: boolean;
}

/** incident.Impact — a nil count means "we cannot count", never "nobody". */
export interface DemImpact {
  users?: number;
  sessions?: number;
  transactions?: number;
  journey_success_pct?: number;
  journey_success_before?: number;
  error_pct?: number;
  p95_ms?: number;
  business_value_lost?: number;
  currency?: string;
  affected_cohorts?: DemCohort[];
  unaffected_cohorts?: DemCohort[];
  /** The impact dimensions nothing produced. Render these, not a zero. */
  not_measured?: string[];
}

/** incident.RemediationAction — always states WHO proposed it. */
export interface DemRemediationAction {
  id: string;
  type: string;
  target?: string;
  proposed_by: string;
  summary: string;
  expected_outcome: string;
  risk: string;
  reversible: boolean;
  rollback_plan?: string;
  evidence_ids?: string[];
  approval_state: string;
  execution_state: string;
  verification_plan: string;
}

export interface DemVerificationCheck {
  name: string;
  source: string;
  measured: boolean;
  passed: boolean;
  detail: string;
}

/** incident.Verification — recovered only when the EVIDENCE agrees. */
export interface DemVerification {
  attempted: boolean;
  recovered: boolean;
  detail: string;
  checks?: DemVerificationCheck[];
}

export interface DemTimelineEntry {
  at: string;
  kind: string;
  summary: string;
  source?: string;
  ref?: string;
  observation: DemObservation;
}

/** hypothesis.Window — the incident's measurement window. */
export interface DemIncidentWindow {
  start: string;
  end: string;
}

/** incident.ExperienceIncident — one incident's whole packet. */
export interface DemExperienceIncident {
  id: string;
  tenant_id: string;
  incident_id?: string;
  promoted: boolean;
  title: string;
  severity: DemSeverity;
  status: string;
  detected_at: string;
  first_impact_at: string;
  recovered_at?: string;
  window: DemIncidentWindow;
  affected_apps?: string[];
  affected_journeys?: string[];
  affected_sites?: string[];
  impact: DemImpact;
  slo_impact_pct?: number;
  hypotheses: DemHypothesis[];
  leading_hypothesis_id?: string;
  confidence: number;
  verdict_tier: DemVerdictTier;
  evidence: DemEvidenceItem[];
  missing_evidence?: DemMissingEvidence[];
  changes?: DemChangeRelevance[];
  path_observation_id?: string;
  owner?: string;
  seam?: string;
  recommended_actions?: DemRemediationAction[];
  verification: DemVerification;
  timeline?: DemTimelineEntry[];
  score_ref?: string;
}

/** http.IncidentSummary — the row the overview and the list render. */
export interface DemIncidentSummary {
  id: string;
  title: string;
  severity: DemSeverity;
  status: string;
  app?: string;
  journey?: string;
  detected_at: string;
  first_impact_at: string;
  duration_sec: number;
  leading_cause?: string;
  leading_cause_class?: string;
  likely_layer?: string;
  confidence: number;
  verdict_tier: DemVerdictTier;
  /** The leading hypothesis's factor breakdown, carried on the LIST row so a
   *  confidence can be decomposed without opening the incident. */
  confidence_factors?: DemFactor[];
  /** Why the verdict is not confirmed. Absent (not empty) when it is. */
  gate_reasons?: string[];
  owner?: string;
  seam?: string;
  journey_success_pct?: number;
  business_impact?: number;
  currency?: string;
  impact_not_measured?: string[];
  evidence_count: number;
  contradiction_count: number;
  missing_evidence_count: number;
}

/** http.Hotspot — a dimension with no producer says so; it is never a zero. */
export interface DemHotspot {
  dimension: string;
  key: string;
  band: DemBand;
  measured: boolean;
  reason?: string;
  score?: number;
  subjects: number;
  failing: number;
}

/** http.AIAvailability — a disabled panel with a reason, never a hidden one. */
export interface DemAIAvailability {
  available: boolean;
  reason?: string;
}

/** datahealth.SourceHealth — per-producer state, coverage and freshness. */
export interface DemSourceHealth {
  source: string;
  label: string;
  independence_group: string;
  configured: boolean;
  state: DemSourceState;
  detail?: string;
  last_seen?: string;
  expected_interval_sec?: number;
  freshness_seconds?: number;
  events_in_window: number;
  lag_seconds?: number;
  errors?: number;
  last_error?: string;
  /** Absent = coverage is not knowable, which is stated, never shown as 100%. */
  coverage?: number;
  coverage_covered: number;
  coverage_total: number;
  confidence_influence: number;
  anchor_capable: boolean;
}

/** datahealth.DataHealth — below two anchor sources nothing can be confirmed. */
export interface DemDataHealth {
  window: string;
  sources: DemSourceHealth[];
  anchor_sources_flowing: number;
  can_confirm: boolean;
  explanation: string;
}

/** synthetic.ActionCoverage — what protects one declared user action. */
export interface DemActionCoverage {
  journey_id: string;
  step_id: string;
  label: string;
  app?: string;
  business_importance: string;
  /** Absent = nobody measures how often people do this; not "nobody does it". */
  interaction_volume?: number;
  synthetics: number;
  vantages: number;
  last_success?: string;
  reliability_grade: DemReliabilityGrade;
  state: DemCoverageState;
  detail: string;
}

/** synthetic.CoverageReport — 100% coverage of zero actions is not a success. */
export interface DemCoverageReport {
  window: string;
  actions: DemActionCoverage[];
  critical_actions: number;
  protected_actions: number;
  untested_actions: number;
  thin_actions: number;
  broken_tests: number;
  flaky_tests: number;
  coverage_pct?: number;
  detail: string;
}

/** dem.Target — one catalogue check (internal/dem). */
export interface DemTarget {
  id: string;
  tenant_id: string;
  name: string;
  kind: string;
  host: string;
  port?: number;
  resolver?: string;
  interval_sec: number;
  site?: string;
  app?: string;
  expect_status?: number;
  latency_budget_ms?: number;
  /** What sort of path the check crosses; "" = not stated. */
  latency_profile?: "lan" | "wan" | "internet";
  availability_budget_pct?: number;
  paused: boolean;
  /** Paths redesign P3: also trace the hop-by-hop path to the host. */
  trace_path?: boolean;
  /** Paths redesign P3: also send STAMP probes to the host's reflector. */
  stamp_probe?: boolean;
  created_by?: string;
  created_at: string;
  updated_at: string;
}

/** POST /api/dem/targets body (internal/dem createWire). No tenant: the
 *  server stamps it from the token. */
export interface DemTargetCreate {
  name: string;
  kind: "icmp" | "tcp" | "dns" | "http";
  host: string;
  port?: number;
  interval_sec?: number;
  latency_profile?: "lan" | "wan" | "internet";
  site?: string;
  app?: string;
  trace_path?: boolean;
  stamp_probe?: boolean;
}

/** One suggested path-discovery target: an inventory edge device of the
 *  caller's own workspace. */
export interface ProbeTargetSuggestion {
  device_id: string;
  name: string;
  address: string;
  site?: string;
  /** Already a traced catalogue target. */
  traced?: boolean;
}

/** GET /api/probe/targets/suggested. */
export interface ProbeTargetSuggestions {
  path_discovery: boolean;
  active_probe: boolean;
  /** This workspace's catalogue targets with trace_path set. */
  tracing: number;
  suggestions: ProbeTargetSuggestion[];
}

/** dem.Component — one scored dimension of a target's verdict. */
export interface DemComponent {
  measured: boolean;
  reason?: string;
  value?: number;
  budget?: number;
  /** Whether the OPERATOR set the budget, or a platform default was applied. */
  budget_declared: boolean;
  met: boolean;
  points: number;
  weight: number;
  samples: number;
}

/** dem.Result — one target's score. `measured:false` is never a 0. */
export interface DemResult {
  tenant: string;
  target: string;
  kind: string;
  site?: string;
  app?: string;
  source: string;
  window: string;
  measured: boolean;
  reason?: string;
  detail?: string;
  score?: number;
  grade: string;
  availability: DemComponent;
  latency: DemComponent;
  path_stability: DemComponent;
  samples: number;
  last_probe?: string;
}

/** dem.Rollup — the site or app aggregate over its targets. */
export interface DemRollup {
  key: string;
  scope: string;
  window: string;
  measured: boolean;
  reason?: string;
  score?: number;
  grade: string;
  targets: number;
  scored: number;
  not_measured: number;
  worst_target_score?: number;
}

/** GET /api/dem/targets. */
export interface DemTargetsResponse {
  targets: DemTarget[];
  count: number;
  limit: number;
  enabled: boolean;
  note?: string;
}

/** GET /api/dem/experience. */
export interface DemExperienceResponse {
  window: string;
  enabled: boolean;
  measured: boolean;
  reason?: string;
  note?: string;
  targets: DemResult[];
  sites: DemRollup[];
  apps: DemRollup[];
  target_count: number;
  scored_count: number;
  generated_at: string;
}

/** GET /api/dem/overview. */
export interface DemOverviewResponse {
  window: string;
  enabled: boolean;
  measured: boolean;
  reason?: string;
  note?: string;
  score: DemExperienceScore;
  journeys: DemJourneyHealth[];
  incidents: DemIncidentSummary[];
  changes: DemChangeEvent[];
  data_health: DemDataHealth;
  hotspots: DemHotspot[];
  /** Absent unless at least one incident carried a declared value. */
  business_impact?: number;
  business_impact_currency?: string;
  /** Explains an ABSENT total — impact declared in more than one currency, so
   *  no single figure is shown. Never set alongside a total. */
  business_impact_note?: string;
  ai_investigator: DemAIAvailability;
  generated_at: string;
  policy_version: number;
}

/** GET /api/dem/incidents. */
export interface DemIncidentsResponse {
  window: string;
  measured: boolean;
  reason?: string;
  note?: string;
  incidents: DemIncidentSummary[];
  total: number;
  returned: number;
  limit: number;
  offset: number;
  complete: boolean;
}

/** GET /api/dem/incidents/{id}. */
export interface DemIncidentResponse {
  window: string;
  incident: DemExperienceIncident;
  ai_investigator: DemAIAvailability;
  evidence_packet_available: boolean;
  /** The durable link to the platform incident record, present only once this
   *  incident has been promoted (tracker 255). `packet` is the evidence AS IT
   *  STOOD at promotion — what the operator actually acted on. */
  promotion?: DemPromotion;
  /** Every field on which the stored packet and the LIVE derivation disagree.
   *  Empty when they agree; never hidden when they do not. */
  drift?: DemPromotionDrift[];
  /** False when the deployment has no incident system of record (it is
   *  Postgres-only), so the UI disables the action WITH a reason rather than
   *  hiding it. */
  can_promote: boolean;
  promotion_note?: string;
}

/** The durable experience-incident → platform-incident link. */
export interface DemPromotion {
  tenant_id: string;
  experience_id: string;
  incident_id: string;
  promoted_at: string;
  promoted_by: string;
  packet: DemExperienceIncident;
}

/** One field on which the frozen packet and the current derivation differ. */
export interface DemPromotionDrift {
  field: string;
  at_promotion: string;
  now: string;
}

/** POST /api/dem/incidents/{id}/promote. */
export interface DemPromoteResponse {
  incident_id: string;
  created: boolean;
  source_type: string;
  promotion: DemPromotion;
  incident: DemExperienceIncident;
  note: string;
}

/** GET /api/dem/incidents/{id}/evidence. */
export interface DemIncidentEvidenceResponse {
  incident_id: string;
  evidence: DemEvidenceItem[];
  missing_evidence?: DemMissingEvidence[];
  hypotheses: DemHypothesis[];
}

/** GET /api/dem/incidents/{id}/timeline. */
export interface DemIncidentTimelineResponse {
  incident_id: string;
  timeline?: DemTimelineEntry[];
  changes?: DemChangeRelevance[];
}

/** GET /api/dem/incidents/{id}/path — the observation REFERENCE only. The
 *  ordered spine is fetched from the service path graph API, never copied. */
export interface DemIncidentPathResponse {
  incident_id: string;
  path_observation_id?: string;
  measured?: boolean;
  reason?: string;
  note?: string;
}

/** GET /api/dem/journeys. */
export interface DemJourneysResponse {
  window: string;
  measured: boolean;
  reason?: string;
  note?: string;
  journeys: DemJourneyDefinition[];
  health: DemJourneyHealth[];
  count: number;
  limit: number;
}

/** GET /api/dem/journeys/{id}. */
export interface DemJourneyItemResponse {
  journey: DemJourneyDefinition;
  window: string;
  health: DemJourneyHealth;
}

/** GET /api/dem/synthetics/coverage. */
export interface DemCoverageResponse {
  window: string;
  coverage: DemCoverageReport;
  reliability_note: string;
}

/** GET /api/dem/changes. */
export interface DemChangesResponse {
  window: string;
  changes: DemChangeEvent[];
  total: number;
  returned: number;
  limit: number;
  offset: number;
  complete: boolean;
  note?: string;
}

/** GET /api/dem/data-health. */
export interface DemDataHealthResponse {
  window: string;
  enabled: boolean;
  data_health: DemDataHealth;
  policy_version: number;
}

/** One app's real-user feed (GET /api/dem/rum/sources). */
export interface DemRumSource {
  app: string;
  /** "attribute" = the page set data-app; "hostname" = labelled by its host. */
  app_source: "attribute" | "hostname" | "";
  state: "reporting" | "quiet";
  events_24h: number;
  page_views_24h: number;
  errors_24h: number;
  last_seen: string;
}

/** GET /api/dem/rum/sources. status "unavailable" means the store could not be
 *  read — never the same as "nothing installed". */
export interface DemRumSourcesResponse {
  status: "ok" | "unavailable";
  window_s: number;
  lookback_s: number;
  reporting: number;
  quiet: number;
  sources: DemRumSource[];
  truncated: boolean;
  restricted?: boolean;
}

/** Filters for GET /api/dem/incidents. Every field is optional. */
export interface DemIncidentQuery {
  window?: DemWindow;
  severity?: DemSeverity;
  app?: string;
  journey?: string;
  limit?: number;
  offset?: number;
}

/** Filters for GET /api/dem/changes. Every field is optional. */
export interface DemChangeQuery {
  window?: DemWindow;
  type?: string;
  app?: string;
  site?: string;
  limit?: number;
  offset?: number;
}

/** `?window=` for the reads that take one. Omitted entirely when unset, so the
 *  server applies its own default rather than parsing a blank label. */
function demWindowQS(window?: DemWindow): string {
  return window ? `?window=${encodeURIComponent(window)}` : "";
}

/** Serializes the incident filters. An unset filter is DROPPED, never sent
 *  blank — a blank `severity` is refused by the server, and a blank `app`
 *  would silently narrow the answer to incidents with no application. */
function demIncidentParams(q: DemIncidentQuery): string {
  const p = new URLSearchParams();
  if (q.window) p.set("window", q.window);
  if (q.severity) p.set("severity", q.severity);
  if (q.app) p.set("app", q.app);
  if (q.journey) p.set("journey", q.journey);
  if (q.limit !== undefined) p.set("limit", String(q.limit));
  if (q.offset !== undefined) p.set("offset", String(q.offset));
  const qs = p.toString();
  return qs ? `?${qs}` : "";
}

/** Serializes the change-feed filters, on the same drop-if-unset rule. */
function demChangeParams(q: DemChangeQuery): string {
  const p = new URLSearchParams();
  if (q.window) p.set("window", q.window);
  if (q.type) p.set("type", q.type);
  if (q.app) p.set("app", q.app);
  if (q.site) p.set("site", q.site);
  if (q.limit !== undefined) p.set("limit", String(q.limit));
  if (q.offset !== undefined) p.set("offset", String(q.offset));
  const qs = p.toString();
  return qs ? `?${qs}` : "";
}


// shared query string for the cloud signal surfaces (optional app + limit).
function cloudQS(app?: string, limit?: number, windowHours?: number, extra?: CloudSignalPage): string {
  const p = new URLSearchParams();
  if (app) p.set("app", app);
  if (limit) p.set("limit", String(limit));
  // Real time-range (Wave 2 #5): the backend clamps to 1..168h and reports the
  // honored value back in window_hours. Only sent when it differs from the 24h
  // default, so existing callers keep byte-identical requests.
  if (windowHours && windowHours !== 24) p.set("window_hours", String(windowHours));
  // Scale-out (Wave 3 #10): server-side search + keyset cursor. Both optional
  // and omitted when empty, so existing callers keep byte-identical requests.
  if (extra?.q) p.set("q", extra.q);
  if (extra?.cursor) p.set("cursor", extra.cursor);
  const qs = p.toString();
  return qs ? `?${qs}` : "";
}

// Wave 3 #10 — the shared paging/search params of the three signal surfaces.
export type CloudSignalPage = { q?: string; cursor?: string };

// Wave 5 #16 — wire rows of the security / provider-event / seam-telemetry reads
// (shapes mirror src/backend/cloud_security.go).
export interface CloudSecurityFindingRow {
  time: string;
  lane: "waf" | "lb" | "dns" | "other";
  signal: string;
  app: string;
  resource: string;
  source: string; // provider (aws|azure|gcp) or "cloud"
  severity: string;
  count: number;
  detail: string;
}

export interface CloudProviderEventRow {
  time: string;
  provider: string;
  service: string;
  region: string;
  category: string; // issue | scheduledChange | accountNotification
  status: string;   // the provider's own lifecycle status
  summary: string;
  severity: string;
}

export interface CloudSeamTelemetryRow {
  seam_id: string;
  state: "up" | "down" | "degraded" | "unknown";
  kind: string;
  severity: string;
  last_seen: string;
  events: number;
  provider: string;
  evidence_class: string;
}

// The relative export path for a signal surface (?format=csv|json) — the SAME
// query the table read uses (tenant scope enforced server-side), so an export
// can never show more than the table could. Fetched with the auth header by
// downloadCloudExport (a bare <a href> would arrive tokenless and 401).
export function cloudSignalExportPath(
  surface: "health" | "changes" | "evidence", format: "csv" | "json",
  app?: string, windowHours?: number, extra?: CloudSignalPage,
): string {
  const base = cloudQS(app, undefined, windowHours, extra);
  return `/api/cloud/${surface}${base ? base + "&" : "?"}format=${format}`;
}

// Multi-value server-side scope filters for /api/cloud/resources (Wave 2 #5 —
// each value list is comma-joined; OR within a dimension, AND across).
export interface CloudResourceQuery {
  providers?: string[];
  accounts?: string[];
  regions?: string[];
}

function cloudResourceQS(q?: CloudResourceQuery): string {
  if (!q) return "";
  const p = new URLSearchParams();
  if (q.providers?.length) p.set("provider", q.providers.join(","));
  if (q.accounts?.length) p.set("account", q.accounts.join(","));
  if (q.regions?.length) p.set("region", q.regions.join(","));
  const qs = p.toString();
  return qs ? `?${qs}` : "";
}

// Rows the backend already shapes for the UI tables (src/backend/cloud_signals.go).
export type CloudHealthSignalRow = {
  time: string; app: string; resource: string; signal: string; state: string;
  metric: string; current: string; baseline: string; severity: string; source: string;
  // Provider-declared cause of a health STATE event (Azure reasonType). Absent
  // for metric anomalies, which carry metric/current/baseline instead.
  reason?: string;
};
// Provider-native identity + server-built console deep-links for a row — the
// id an engineer pastes into the AWS/Azure console, one click away from the
// operator sentence (backend cloudEvidenceRef, cloud_console.go).
export type CloudRefWire = {
  provider?: string; resource_id?: string; account?: string; region?: string;
  log_ref?: string; signal_id?: string; console_url?: string; log_url?: string;
};
export type CloudChangeRow = {
  time: string; app: string; resource: string; change_type: string; actor: string;
  source: string; confidence: string; related_symptoms: string[];
  cloud_ref?: CloudRefWire;
};
export type CloudEvidenceRow = {
  time: string; category: string; signal_type: string; app: string; resource: string;
  source: string; confidence: string; reason: string; grounded: boolean;
  rca_group: string; evidence_ref: string; cloud_ref?: CloudRefWire;
};
export type CloudRcaObjectRow = {
  correlation_id: string; verdict_tier: string; confidence: number; top_hypothesis: string;
  signal_count: number; state: string; window_start: string; apps: string[];
};

export type CloudAppRcaRow = {
  correlation_id: string;
  verdict_tier: string;
  confidence: number;
  top_hypothesis: string;
  signal_count: number;
  state: string;
  window_start: string;
  created_at: string;
  affected: string;
  sources: string[];
  observer_count?: number;
  observers?: string[];
  plane_count?: number;
  cross_plane: number | boolean;
};

// ----- Security Policy types (mirror src/backend/policy/model.go JSON) -----
export type PolicyScope = "system" | "tenant" | "role" | "user";
export type PolicyDomain = "authentication" | "password" | "session" | "account_lifecycle";
export type PolicyKind = "bool" | "int" | "duration" | "enum" | "list";
export type PolicyHarden = "" | "higher" | "lower";

export type PolicyValue = {
  kind: PolicyKind;
  bool?: boolean;
  num?: number; // int count OR duration seconds
  str?: string; // enum selection
  list?: string[]; // list members
};
export type PolicyConstraint = {
  min?: number;
  max?: number;
  unit?: string; // "characters" | "attempts" | "seconds" | "days" | "minutes" | "hours" …
  enum?: string[];
};
export type PolicySetting = {
  key: string;
  domain: PolicyDomain;
  label: string;
  description: string;
  kind: PolicyKind;
  default: PolicyValue;
  constraint: PolicyConstraint;
  tier: "basic" | "advanced";
  nist: string[];
  lockable: boolean;
  harden: PolicyHarden;
  rationale: string;
};
export type PolicyCatalogDomain = { domain: PolicyDomain; settings: PolicySetting[] };
export type PolicyCatalog = { scopes: PolicyScope[]; domains: PolicyCatalogDomain[] };

export type PolicyTrailStep = {
  scope: PolicyScope;
  selector?: string;
  value: PolicyValue;
  locked?: boolean;
  applied: boolean;
  note?: string;
};
export type PolicyResolved = {
  key: string;
  domain: PolicyDomain;
  value: PolicyValue;
  source?: PolicyScope; // empty => from_default
  from_default: boolean;
  locked?: boolean;
  locked_at?: PolicyScope;
  trail?: PolicyTrailStep[];
};
export type PolicyOverride = { value: PolicyValue; locked?: boolean };
export type PolicyDocument = {
  scope: PolicyScope;
  selector: string;
  tenant?: string;
  overrides: Record<string, PolicyOverride>;
  updated_at?: string;
  updated_by?: string;
};
export type PolicySubject = { tenant?: string; role?: string; user?: string };
export type PolicyRef = { scope: PolicyScope; selector?: string; tenant?: string };

export type SNMPOptions = {
  versions: string[];
  security_levels: string[];
  auth_protocols: string[];
  priv_protocols: string[];
};
// Secrets (community/auth_key/priv_key) are write-only: sent on save, never
// returned. has_* booleans report whether one is stored.
export type SnmpGenResult = {
  vendor: string;
  version: string;
  templated: boolean;
  profile_id: string;
  device_config: string;
  community?: string;
  security_name?: string;
  auth_key?: string;
  priv_key?: string;
};

export type SNMPCredential = {
  id?: string;
  name: string;
  tenant_id?: string; // owning tenant; "" / absent = platform-owned
  version: string; // v1 | v2c | v3
  port?: number;
  timeout_ms?: number;
  retries?: number;
  community?: string;
  has_community?: boolean;
  security_name?: string;
  security_level?: string;
  auth_protocol?: string;
  auth_key?: string;
  has_auth_key?: boolean;
  priv_protocol?: string;
  priv_key?: string;
  has_priv_key?: boolean;
  context?: string;
  created_at?: string;
};

// ----- Identity & access types -----
export type AdminUser = {
  // id = the internal PRINCIPAL ID and the ONLY handle a mutation may use
  // (tracker 300 §4.7). A login name is unique only within a tenant, so two
  // tenants can both hold `admin` and a username can no longer address a row.
  id: string;
  // identity_status = bound | unresolved | ambiguous (owner Decision 2,
  // 2026-09-13) — the account's EXPLICIT, stored migration state:
  //   bound      — it holds its canonical identity tuple;
  //   unresolved — it does not, and none could be derived offline (an admin can
  //                disable it if they do not want it bound at the next sign-in);
  //   ambiguous  — deriving it would have collided with another account, so it was
  //                never merged and a human has to decide.
  identity_status?: string;
  // identity_reason = why, for unresolved/ambiguous (provenance-unreconstructable
  // | issuer-unavailable | tuple-claimed | unknown-auth-source | pending-backfill).
  identity_reason?: string;
  username: string;
  role: string;
  email?: string;
  display_name?: string;
  tenant_id?: string;
  status?: string;
  auth_source?: string;
  mfa_enabled?: boolean;
  created_at?: string;
  last_login_at?: string;
};
export type Role = {
  id?: string;
  name: string;
  builtin?: boolean;
  description?: string;
  permissions: Record<string, number>; // module -> 0..3
};
export type Tenant = {
  id: string;
  name: string;
  slug: string;
  note?: string;
  org_id?: string; // the organization this tenant belongs to (blank = Global)
  region?: string; // data-residency region (blank = inherit org home_region)
  operator_restricted?: boolean; // compliance: operator may NOT view this tenant's telemetry
  status?: "active" | "suspended"; // lifecycle: a suspended tenant's users cannot sign in
  default_landing?: string; // admin-configured landing route ("" = inherit platform default)
  created_at?: string;
};
export type DataPlane = { region: string; local: boolean; clickhouse?: string; opensearch?: string; victoria_metrics?: string; kafka?: string };
export type RegionTopologyRow = { id: string; label: string; data_plane: DataPlane; tenants: number; orgs: number };
export type RegionTopologyResponse = { control_plane: { orgs: number; tenants: number; users: number }; regions: RegionTopologyRow[] };
export type Org = {
  id: string;
  name: string;
  slug: string;
  note?: string;
  home_region: string; // data-residency region id
  sso_connection?: string; // bound identity-provider connection (optional)
  created_at?: string;
};
export type Region = { id: string; label: string };
export type ScopeDetail = { tenant_id: string; tenant_name: string; org_id: string; org_name: string; region: string };
export type SecuritySettings = {
  scope: string;
  min_password_length: number;
  require_uppercase: boolean; require_lowercase: boolean; require_number: boolean; require_special: boolean;
  password_expire_enabled: boolean; password_expire_days: number; password_history: boolean;
  reset_on_first_login: boolean;
  login_attempts_allowed: number; unlock_time_seconds: number;
  account_validity_days: number; account_inactivity_days: number;
  concurrent_login: string;
  // Session lifecycle (per scope). idle is operator-facing; absolute is a hidden
  // standard default. enforce_* gate each at /api/auth/refresh.
  idle_timeout_minutes: number; absolute_timeout_minutes: number;
  enforce_idle_timeout: boolean; enforce_absolute_timeout: boolean;
};
export type AdminSession = {
  id: string; user_id: string; display_name?: string; tenant_id?: string;
  created_at: string; last_activity_at: string; last_refresh_at: string;
  issued_ip?: string; user_agent_hash?: string; status: string;
  idle_timeout_sec: number; absolute_timeout_sec: number;
};
export type GrantReason = { role_id: string; scope_id: string; effect: string; granted_by?: string; reason?: string; break_glass?: boolean; expires_at?: string };
export type TenantReach = { tenant_id: string; tenant_name: string; org_id: string; org_name: string; granted_by: GrantReason[] };
export type AccessExplanation = { principal: string; all_tenants: boolean; org_admin_of: string[] | null; bindings: RoleBinding[] | null; reaches: TenantReach[] | null };
export type RoleBinding = {
  id: string;
  principal_id: string;
  role_id: string;
  scope_type: string;
  scope_id: string;
  effect: string; // allow | deny
  expires_at?: string;
  granted_by?: string;
  reason?: string;
  granted_at?: string;
};
export type ApiKey = {
  id: string;
  tenant_id: string;
  label: string;
  prefix: string;
  scopes: string[];
  rate_limit_per_min: number; // effective per-minute cap (0 = unlimited)
  use_count: number; // lifetime authenticated calls
  window_used: number; // calls counted in the current minute
  created_by: string;
  created_at: string;
  last_used_at?: string;
  revoked_at?: string;
  // Client metadata
  grant_types?: string[];
  client_uri?: string;
  logo_uri?: string;
  contacts?: string[];
  contact_phone?: string;
  source_cidrs?: string[];
  client_expires_at?: string;
  secret_expires_at?: string;
};

// CreateApiKeyRequest is the registration payload for minting a new key.
// Only `label` is mandatory; everything else is optional metadata.
export type CreateApiKeyRequest = {
  label: string;
  scopes: string[];
  rate_limit_per_min?: number;
  tenant_id?: string;
  grant_types?: string[];
  client_uri?: string;
  logo_uri?: string;
  contacts?: string[];
  contact_phone?: string;
  source_cidrs?: string[];
  client_expires_at?: string;
  secret_expires_at?: string;
};

export type ReportKind =
  | "alerts_summary"
  | "device_inventory"
  | "health_summary"
  | "wan_utilization"
  | "security_threats"
  | "device_utilization"
  | "latency_jitter_sla";
export type ReportBody = {
  kind: ReportKind;
  interval_minutes: number;
  severity: string;
  enabled: boolean;
  description?: string;
  // Optional delivery-channel restriction (email, slack, pagerduty, sns, twilio…).
  // Empty/undefined => all configured channels.
  channels?: string[];
  // Reusable contact points (by id) this report is delivered to. Email-type
  // points are resolved to addresses and emailed directly.
  contact_points?: string[];
  // How contact-point delivery carries the report: "body" emails the rendered
  // report; "link" emails a secure link (rolling out). Default "body".
  delivery_mode?: "body" | "link";
  // Calendar+timezone schedule (async backend). Supersedes interval_minutes when set.
  schedule?: Recurrence;
  // Output formats to render: html (always), xlsx, pdf. Empty => html only.
  formats?: ReportFormat[];
};

export type ReportFormat = "html" | "xlsx" | "pdf";
export type Weekday = "" | "sun" | "mon" | "tue" | "wed" | "thu" | "fri" | "sat";
export type Recurrence = {
  tz: string; // IANA, e.g. "America/Chicago"; "" => UTC
  hour: number; // 0..23
  minute: number; // 0..59
  weekday?: Weekday; // set => weekly
  dom?: number; // 1..31 => monthly (takes precedence over weekday)
};

export type ArtifactRef = {
  format: ReportFormat;
  content_type: string;
  size_bytes: number;
  sha256: string;
  summary: string;
  key: string;
};
export type DeliveryStatus = {
  channel: string;
  recipient: string;
  ok: boolean;
  attempt: number;
  error?: string;
  at: string;
};
export type ExecEvent = { phase: string; at: string; note?: string };
export type ReportExecution = {
  id: string;
  tenant_id?: string;
  schedule_id: string;
  job_id?: string;
  fire_time: string;
  started_at?: string;
  completed_at?: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  artifacts?: ArtifactRef[];
  delivery_status?: DeliveryStatus[];
  error?: string;
};
export type ReportExecutionDetail = ReportExecution & { events?: ExecEvent[] };

export type ContactPointType = "email" | "slack" | "webhook";
export type ContactPoint = {
  id: string;
  tenant_id?: string;
  name: string;
  type: ContactPointType;
  email?: string[];
  target?: string;
  enabled: boolean;
};
export type ReportRun = {
  last_run?: string;
  next_run?: string;
  status?: string;
  detail?: string;
};

export type GlobalResultKind = "device" | "alert" | "saved" | "logs";
export type GlobalResult = {
  kind: GlobalResultKind;
  id: string;
  title: string;
  sub: string;
  route: string;
};
export type GlobalSearchResponse = { query: string; results: GlobalResult[] };

// Unified search (Wave 6 #20): typed results with a permanent deep-link href
// (hash route without the leading "#/"). The id is the canonical opaque id.
export type SearchHitKind = "device" | "resource" | "app" | "account" | "case";
export type SearchHit = {
  kind: SearchHitKind;
  id: string;
  label: string;
  sublabel?: string;
  href: string;
};
export type UnifiedSearchResponse = { query: string; results: SearchHit[] };

// Single-resource read behind the permanent #/resource/cloud/{id} page.
// Live fields are present only when actually measured — absence is honest.
export type CloudResourceDetailResponse = {
  resource: CloudResourceRow;
  health?: string;
  health_basis?: string;
  traffic_bytes?: number;
  cpu_pct?: number;
  console_url?: string;
};

export type SavedType = "saved_search" | "dashboard" | "report";
export type SavedObject = {
  id: string;
  type: SavedType;
  name: string;
  owner: string;
  body: any;
  created_at: string;
  updated_at: string;
};

/** GET/PUT /api/settings/overview-default. `dashboard` is present only when the
 *  team default still exists, is this tenant's own and the caller may read it;
 *  `unavailable` = a default is set but cannot be shown (deleted, or no read). */
export type OverviewDefault = {
  tenant_id: string;
  dashboard_id: string;
  dashboard: SavedObject | null;
  unavailable: boolean;
};

// ----- SSO / API / ITSM -----
// access = the sign-in button's PURPOSE, as distinct from kind (its wire
// protocol). "standing" is the everyday front door; "elevation" is a separately
// governed second door that creates no account and only mints a time-bound
// grant on one that already exists. Absent reads as standing.
export type SSOAccess = "standing" | "elevation";
export type SSOProvider = { id: string; name: string; kind: "oidc" | "saml" | "ldap" | "tacacs"; access?: SSOAccess };
export type SSOConfig = { enabled: boolean; providers: SSOProvider[] };

// OIDC/SSO provider config (admin-gated). The client secret is write-only: the
// server returns client_secret_set instead of the value, and a PUT that omits
// client_secret preserves the stored one.
export type OidcConfig = {
  enabled: boolean;
  issuer: string;
  client_id: string;
  client_secret_set: boolean;
  scopes: string;
  redirect_url: string;
  post_login_url: string;
  default_role: string;
  default_tenant: string;
  admin_roles: string;
  operator_roles: string;
  providers: string;
  require_mfa?: boolean; // reject SSO sign-ins the IdP didn't MFA (amr/acr)
  mfa_acr?: string; // optional csv of acr values that count as MFA
};

// Keycloak-brokered identity providers (GUI-configurable SSO). One record per
// upstream IdP (SAML or OIDC) registered in the Keycloak realm. The client
// secret is write-only: GET redacts it to client_secret_set. role_mappings is
// an ORDERED array — first match wins, so the UI must preserve row order.
export type SsoIdpAttrMapping = { idp_attr: string; user_attr: string };
export type SsoIdpRoleMapping = { value: string; role: string };
export type SsoIdP = {
  alias: string;
  display_name: string;
  protocol: "saml" | "oidc";
  enabled: boolean;
  // SAML: point at metadata by URL, or paste/upload the XML; optionally pin the
  // IdP signing certificate (drives the client-side expiry banner).
  metadata_url?: string;
  metadata_xml?: string;
  signing_cert_pem?: string;
  // OIDC: discovery + client credentials.
  discovery_url?: string;
  client_id?: string;
  client_secret?: string; // write-only; never returned by GET
  client_secret_set?: boolean; // GET only — whether a secret is stored
  groups_attr: string;
  attr_mappings: SsoIdpAttrMapping[];
  role_mappings: SsoIdpRoleMapping[];
  // Access model. An elevation connection never provisions an account, never
  // moves a tenant and never changes a standing role — a sign-in through it
  // produces one expiring grant on an existing account and nothing else.
  kind?: SSOAccess;
  elevation?: SsoIdpElevation;
  // The tenant this connection is BOUND to (read-only; the server stamps it
  // from the caller's token). Blank is the platform realm — offered on every
  // sign-in page and keeping the generic callback URL.
  tenant_id?: string;
};
// The claim NAMES an elevation connection reads, and the ceiling it enforces.
// A claim can only ever make a grant shorter or narrower, never longer or wider.
export type SsoIdpElevation = {
  ttl_claim?: string;
  max_minutes?: number;
  reason_claim?: string;
  scope_claim?: string;
};
export type SsoIdpListResponse = {
  idps: SsoIdP[];
  keycloak: { reachable: boolean; realm: string; detail?: string };
};
export type SsoIdpSaveResponse = { idp: SsoIdP; applied: boolean; warnings: string[] };

// TenantSsoIdpRow is one tenant-owned connection plus the four URLs its IdP
// team needs. The URLs are absent for a platform-realm connection, which keeps
// the generic /api/auth/sso/callback and has no per-tenant form.
export type TenantSsoIdpRow = {
  idp: SsoIdP;
  sign_in_url?: string;
  callback_url?: string;
  callback_url_immutable?: string;
  idp_initiated_url?: string;
  applied?: boolean;
  warnings?: string[];
};
export type TenantSsoIdpListResponse = { idps: TenantSsoIdpRow[]; sign_in_url: string };
export type SsoIdpTestCheck = { name: string; ok: boolean; detail: string };
export type SsoIdpTestResult = { ok: boolean; checks: SsoIdpTestCheck[]; cert_not_after?: string };

// Native (non-Keycloak) auth providers, configured at runtime via the admin UI.
export type LdapRoleMapping = { group: string; role: string };
export type LdapConfig = {
  enabled: boolean;
  host: string;
  port: number;
  use_tls: boolean;
  start_tls: boolean;
  bind_dn: string;
  bind_password_set: boolean;
  base_dn: string;
  user_filter: string;
  group_base_dn: string;
  group_filter: string;
  role_mappings: LdapRoleMapping[];
  default_role: string;
  default_tenant: string;
  insecure_skip_verify: boolean;
};
export type TacacsConfig = {
  enabled: boolean;
  host: string;
  port: number;
  secret_set: boolean;
  timeout_seconds: number;
  default_role: string;
  default_tenant: string;
};
export type AuthTestResult = {
  ok: boolean;
  stage: string;
  message: string;
  resolved_dn?: string;
  groups?: string[];
  assigned_role?: string;
};
export type TokenPolicy = {
  access_ttl_seconds: number;
  refresh_ttl_seconds: number;
  bounds: {
    access_min_seconds: number; access_max_seconds: number; access_recommended_seconds: number;
    refresh_min_seconds: number; refresh_max_seconds: number; refresh_recommended_seconds: number;
  };
};
// The caller's own elevated-access state (GET /api/auth/elevation).
export type ElevationProviderRef = { id: string; name: string };
export type ElevationStatus = {
  active: boolean;
  binding_id?: string;
  provider?: string;
  role?: string;
  scope?: string;
  reason?: string;
  expires_at?: string;
  configured: boolean;
  elevation_providers: ElevationProviderRef[];
};

export type AuthMethods = {
  local: boolean;
  ldap: { enabled: boolean; name: string };
  tacacs: { enabled: boolean; name: string };
  sso: { enabled: boolean; providers: SSOProvider[] };
  // Present only when the page was entered through a per-tenant sign-in URL
  // (/t/{slug} or /org/{org_id}). The server resolved it; the browser never
  // asserts a tenant. With it present, `sso.providers` is already filtered to
  // the connections that realm reaches.
  locator?: LoginLocator;
};

// LoginLocator is the RESOLVED candidate realm behind a per-tenant sign-in URL:
// a display name and the canonical path, never an id the browser could assert.
export type LoginLocator = { kind: "tenant" | "org"; name: string; path: string };

export type OpenAPIOperation = { tags?: string[]; summary?: string };
export type OpenAPISpec = {
  openapi: string;
  info: { title: string; version: string; description?: string };
  paths: Record<string, Record<string, OpenAPIOperation>>;
};

export type ServiceNowTicket = {
  fingerprint: string;
  number: string;
  sys_id: string;
  severity: string;
  device?: string;
  summary?: string;
  opened_at: string;
  state: string;
};
export type ServiceNowStatus = {
  enabled: boolean;
  configured: boolean;
  threshold?: string;
  auto_close?: boolean;
  open?: ServiceNowTicket[];
  open_count?: number;
};

export type JiraTicket = {
  fingerprint: string;
  key: string;
  issue_id: string;
  severity: string;
  device?: string;
  summary?: string;
  opened_at: string;
  state: string;
};
export type JiraStatus = {
  enabled: boolean;
  configured: boolean;
  project?: string;
  threshold?: string;
  auto_close?: boolean;
  open?: JiraTicket[];
  open_count?: number;
};

// ITSM connector config (admin-editable). GET returns has_password/has_token +
// configured flags (secrets are write-only and never returned); PUT sends the
// secret only when (re)setting it — leave blank to keep the stored one.
export type ItsmServiceNowConfig = {
  enabled: boolean;
  instance_url: string;
  user: string;
  has_password?: boolean;
  password?: string;
  min_severity: string;
  assignment_group: string;
  configured?: boolean;
};
export type ItsmJiraConfig = {
  enabled: boolean;
  base_url: string;
  email: string;
  has_token?: boolean;
  api_token?: string;
  project_key: string;
  issue_type: string;
  min_severity: string;
  resolve_transition: string;
  configured?: boolean;
};
// ITSM Integration Platform — bidirectional-sync config. One entry per provider
// (servicenow | jira | pagerduty | slack). The webhook signing secret is
// write-only: GET reports webhook_secret_set instead of the value, and a PUT
// that omits webhook_secret preserves the stored one. webhook_url is only
// present once a token exists; prepend window.location.origin to get the full
// URL to paste into the provider.
export type IntegrationConfig = {
  provider: string; // servicenow | jira | pagerduty | slack
  enabled: boolean;
  sync_mode: "outbound" | "bidirectional";
  webhook_enabled: boolean;
  webhook_secret_set: boolean;
  webhook_url?: string; // path only, present when a token exists
  state_map: Record<string, string> | null; // {<external>: <internal>}
};
// inbound_enabled mirrors the server's FEATURE_ITSM_INBOUND flag — inbound
// state changes are recorded regardless but only drive incident state when true.
export type IntegrationsResponse = { integrations: IntegrationConfig[]; inbound_enabled: boolean };

// ── NMS vendor-controller integrations (#95) ─────────────────────────────────

// Wireless canonical inventory (#128) — mirrors src/backend/wireless/model.go
// JSON tags (the read-only /api/wireless/* surface).
export type WirelessRadio = {
  radio_id: string;
  ap_id: string;
  slot: number;
  band?: string;
  channel?: number;
  admin_state?: string;
  oper_state?: string;
  generation?: string;
  mlo_capable?: boolean;
};

export type WirelessAP = {
  ap_id: string;
  name: string;
  mac_base?: string;
  serial?: string;
  model?: string;
  vendor?: string;
  controller_ref?: string;
  site_id?: string;
  uplink_switch_ref?: string;
  uplink_port_ref?: string;
  mgmt_address?: string;
  forwarding_mode?: string;
  radios?: WirelessRadio[];
  first_seen?: string;
  last_seen?: string;
  stale?: boolean;
};

export type WirelessControllerMember = {
  member_id: string;
  controller_id: string;
  name: string;
  member_state: string;
  redundancy_role: string;
};

export type WirelessController = {
  controller_id: string;
  name: string;
  vendor: string;
  model?: string;
  kind?: string;
  cluster_role: string;
  management_address?: string;
  forwarding_default?: string;
  visibility?: string;
  members?: WirelessControllerMember[];
  first_seen?: string;
  last_seen?: string;
  stale?: boolean;
};

// One radio's broadcast identity beneath an AP. `stale` means the connector has
// not re-observed it inside its freshness window — the row is history, not a
// live claim.
export type WirelessBSSID = {
  bssid: string;
  radio_ref?: string;
  wlan_ref?: string;
  ap_ref?: string;
  first_seen?: string;
  last_seen?: string;
  stale?: boolean;
};

export type WirelessWLAN = {
  wlan_id: string;
  profile_name: string;
  ssid_name: string;
  ssid_ref?: string;
  controller_ref?: string;
  security_mode?: string;
  auth_method?: string;
  forwarding_mode?: string;
  mobility_domain_ref?: string;
  enabled: boolean;
  stale?: boolean;
};

export type NmsConnector = {
  vendor: string;
  product: string;
  supportedAuth: string[];
  preferredAuth: string;
  webhook: boolean;
  poll: boolean;
  streams: string[];
  /** What a new integration polls; streams not listed are offered but off. */
  defaultStreams?: string[];
  defaultPollS: number;
};

export type NmsIntegration = {
  id: string;
  /** Owning tenant ("global" = the Provider) — labels the All-tenants view (tracker 365). */
  tenantId?: string;
  vendor: string;
  product?: string;
  displayName: string;
  enabled: boolean;
  baseUrl: string;
  authType?: string;
  pollIntervalS: number;
  streams?: string[];
  tlsSkipVerify?: boolean;
  webhookUrl?: string;
  credentialFieldsSet?: string[];
  createdAt?: string;
  updatedAt?: string;
};

export type NmsIntegrationInput = {
  vendor: string;
  displayName: string;
  enabled?: boolean;
  baseUrl: string;
  authType?: string;
  pollIntervalS?: number;
  streams?: string[];
  tlsSkipVerify?: boolean;
  // Write-only: encrypted at rest, never returned.
  credentials?: Record<string, string>;
};

export type NmsPollResult = { status: string; events: number; durationMs: number; error?: string };

export type NmsRun = { runId: string; started: string; finished: string; status: string; events: number; error?: string };

export type NmsHealth = {
  healthy: boolean;
  lastSuccess?: string;
  lastError?: string;
  lastErrorAt?: string;
  eventsIngested: number;
  errorRate: number;
  updatedAt?: string;
  runs?: NmsRun[];
};

export type NmsStateRow = {
  entityKey: string;
  stateKind: string;
  currentState: string;
  previousState: string;
  firstSeen: string;
  lastSeen: string;
  flapCount: number;
  deviceId: string;
  siteId: string;
};

// watch_alerts: whether this lane also receives the tenant's OWN watch alerts
// (BGP-watch prefix classes, cloud monitors) — the effective value, default
// applied server-side (Slack and Teams on, PagerDuty off). Tracker 359.
export type ItsmPagerDutyRCA = { enabled: boolean; has_routing_key?: boolean; configured?: boolean; watch_alerts?: boolean };
export type ItsmSlackRCA = { enabled: boolean; has_webhook?: boolean; configured?: boolean; watch_alerts?: boolean };
export type ItsmTeamsRCA = { enabled: boolean; has_webhook?: boolean; configured?: boolean; watch_alerts?: boolean };
export type ItsmConfig = { servicenow: ItsmServiceNowConfig; jira: ItsmJiraConfig; pagerduty?: ItsmPagerDutyRCA; slack?: ItsmSlackRCA; teams?: ItsmTeamsRCA };
export type ItsmConfigInput = {
  servicenow: Omit<ItsmServiceNowConfig, "has_password" | "configured">;
  jira: Omit<ItsmJiraConfig, "has_token" | "configured">;
};

export type PromNamesResponse = { status: string; data: string[] };
export type PromSeries = { metric: Record<string, string>; values: [number, string][] };

// Active-measurement (traceroute) path topology — from /api/probe/paths.
// `via` is set in priority/auto mode: the fallback method (e.g. "tcp") that
// filled this hop when the primary method (icmp) got no reply.
// rtt_ms/loss_pct are optional: a hop with no reply, or a prober that doesn't
// measure per-hop loss, omits them (the UI must null-check, not assume present).
export type ProbeHop = { ttl: number; ip: string; host?: string; rtt_ms?: number; loss_pct?: number; via?: string };
// A destination can be traced by more than one method (icmp + tcp); they often
// diverge, so each (dst, method) is a distinct ProbePath.
export type ProbePath = { dst: string; method?: string; vantage_id?: string; tenant_id?: string; site?: string; hops: ProbeHop[]; reached: boolean; changed: boolean; ts: string };

// A normalized topology adjacency. source_protocol is one (or a "+"-joined set
// when independently confirmed) of lldp | cdp | bgp_ls. For bgp_ls links igp
// carries the IGP origin (isis-l1/l2, ospfv2/v3) and area the IGP area — these
// drive the Logical (IGP) topology sub-view.
export type TopoLink = {
  source: string; target: string; source_name: string; target_name: string;
  local_port: string; remote_port: string; source_protocol: string;
  igp?: string; area?: string;
  resolved: boolean; bidirectional: boolean; last_observed_at: number;
  /** What the source device heard: the neighbour's chassis id and port description. */
  target_chassis?: string; target_port_desc?: string;
};
// Device Geomap — NetBox DCIM sites (lat/lng intent data) joined with inventory health.
export type DeviceLocationRow = {
  id: string; name: string; vendor?: string; site?: string;
  lat?: number; lng?: number; source: "sot" | "manual" | "none";
};

export type GeoSite = {
  name: string; slug: string; status?: string;
  lat: number; lng: number; has_coords: boolean;
  devices: number; up: number; down: number;
};
export type GeomapResponse = {
  geo_enabled: boolean; reason?: string; error?: string;
  sites?: GeoSite[]; placed?: number; unplaced?: number;
};

// Internal SoT sites (the default provider's editable data).
export type SiteRow = {
  slug: string; name: string; status?: string;
  lat: number; lng: number; has_coords: boolean;
  owner?: string; // operator-declared ownership intent (team / on-call / BU)
  updated_by?: string; updated_at?: string;
};
export type SitesResponse = { sites: SiteRow[]; active: "internal" | "netbox" | string };
export type SiteInput = { slug?: string; name: string; status?: string; owner?: string; lat?: number; lng?: number };

// External SoT import plan/result (POST /api/sot/import).
export type ImportRowResult = { line: number; key: string; action: string; detail?: string };
export type ImportResult = { kind: string; dry_run: boolean; summary: Record<string, number>; rows: ImportRowResult[] };

// Discovered-site adoption (GET /api/discovered-sites, POST …/adopt). A plan's
// sites are "create" (a new SoT site) or "reuse" (the slug already exists);
// device rows are "bind" or "skip" (the device already has a site of record).
// An apply may also report "refused" / "error".
export type AdoptDeviceRow = { device_id: string; name: string; action: string; detail?: string };
export type AdoptSiteRow = {
  key: string; site_id: string; origin: string; label: string; slug: string; name: string;
  action: string; devices: AdoptDeviceRow[];
};
export type AdoptPlan = { sites: AdoptSiteRow[]; summary: Record<string, number> };
export type DiscoveredSitesResponse = { adoptable: boolean; reason?: string; plan: AdoptPlan };
export type AdoptResponse = { dry_run: boolean; plan: AdoptPlan };
export type PromRangeResponse = {
  status: string;
  data?: { resultType: string; result: PromSeries[] };
  error?: string;
};

// Cloud metric charts (Wave 5 #14) — GET /api/cloud/metrics/series. Points are
// [unix_seconds, value] (Prometheus convention; the chart multiplies by 1000).
// An empty points array is an HONEST "nothing ingested", never a flatline.
export type CloudMetricPoint = [number, number];
export type CloudMetricSeriesEntry = {
  resource_id: string;
  resource_name?: string;
  points: CloudMetricPoint[];
};
export type CloudMetricCatalogEntry = { name: string; label: string; unit: string };
export type CloudMetricSeriesResponse = {
  metric: string;
  label: string;
  unit: string; // percent | bytes | count
  window_minutes: number;
  step_seconds: number;
  start: number;
  end: number;
  series: CloudMetricSeriesEntry[];
  catalog: CloudMetricCatalogEntry[];
};

// Per-tenant SLOs (Wave 5 #14 slice 2) — /api/cloud/slos shapes
// (src/backend/cloud_slo.go). status is computed at read time; measurable=false
// carries a basis naming exactly what is missing.
export type CloudSloDef = {
  app_name: string;
  target_pct: number;
  window_days: number;
  description?: string;
};
export type CloudSloStatus = {
  measurable: boolean;
  actual_pct?: number;
  budget_pct: number;
  budget_remaining_pct?: number;
  burn_ratio?: number;
  resources_total: number;
  resources_reporting: number;
  basis: string;
};
export type CloudSloRow = CloudSloDef & { status?: CloudSloStatus };
export type CloudSloResponse = {
  tenant_id: string;
  slos: CloudSloRow[];
  count: number;
  max_slos: number;
};

// Per-tenant cloud monitors (Wave 5 #14 slice 3) — /api/cloud/monitors shapes
// (src/backend/cloud_monitors.go). last_* fields are evaluator-written.
export type CloudMonitorMode = "threshold" | "anomaly";
export type CloudMonitorState =
  | "never_evaluated" | "ok" | "firing" | "no_data" | "error" | "disabled";
export type CloudMonitorInput = {
  name: string;
  metric: string;
  resource_id?: string; // "" = every cloud resource in the tenant inventory
  mode: CloudMonitorMode;
  condition?: "above" | "below"; // threshold mode only
  threshold?: number;            // threshold mode only
  enabled: boolean;
};
export type CloudMonitorRow = CloudMonitorInput & {
  id: string;
  tenant_id: string;
  created_at?: string;
  updated_at?: string;
  last_state: CloudMonitorState;
  last_value?: number;
  last_reason?: string;
  last_eval_at?: string;
};

// Instant query — one sample per matching series.
export type PromInstantSeries = { metric: Record<string, string>; value: [number, string] };
export type PromInstantResponse = {
  status: string;
  data?: { resultType: string; result: PromInstantSeries[] };
  error?: string;
};

// ---------- Cloud App Observability (#81 P3) ----------
// Backend cloud.* JSON shapes (src/backend/cloud/model.go + derive.go). The App
// Observability UI maps these into its view types (pages/appobs/types.ts) — see
// pages/appobs/api.ts. Confidence/source string values match the UI enums 1:1.
export type CloudConfidence = "confirmed" | "strong" | "suspected" | "weak" | "unknown";
export type CloudSource =
  | "cloud_tag" | "cloud_graph" | "operator_catalog" | "firewall_appid"
  | "domain" | "ip_catalog" | "unknown";

export type CloudResourceRow = {
  tenant_id: string;
  cloud_provider: string; // aws | azure | gcp | ""
  account_id: string;
  region: string;
  zone?: string;
  resource_id: string;
  resource_arn_or_uri?: string;
  resource_type: string; // e.g. "AWS::ElasticLoadBalancingV2::LoadBalancer"
  resource_name?: string;
  private_ips?: string[];
  public_ips?: string[];
  network_interface_ids?: string[];
  tags?: Record<string, string>;
  power_state?: string; // provider lifecycle: running | stopped | deallocated…
  owner?: string;
  env?: string;
  app_id?: string;
  app_name?: string;
  discovered_at: string;
  last_seen_at: string;
  source: CloudSource;
  confidence: CloudConfidence;
};

export type CloudAppRow = {
  app_id: string;
  app_name: string;
  owner: string;
  env: string;
  cloud_provider: string;
  account_id: string;
  region: string;
  confidence: CloudConfidence;
  source: CloudSource;
  resources: number;
};

export type CloudCoverageReport = {
  confirmed_tag: number;
  strong_graph: number;
  firewall_appid: number;
  suspected_domain_ip: number;
  unknown: number;
  total: number;
};

// Per-tenant required-tags governance setting (Wave 4 #11 slice 1).
export type RequiredTagsSettings = {
  tenant_id: string;
  required_tags: string[];
  is_default: boolean;
  default_tags: string[];
};

// Per-tenant RCA/signal read-window default (Wave 4 #11 slice 2).
export type RcaWindowSettings = {
  tenant_id: string;
  rca_window_hours: number;
  is_default: boolean;
  default_hours: number;
  max_hours: number;
};

// Per-tenant attribution-precedence ordering (Wave 4 #11 slice 3).
export type AttributionPrecedenceSettings = {
  tenant_id: string;
  attribution_precedence: string[];
  is_default: boolean;
  default_precedence: string[];
};

// Per-tenant seam-ownership registry (#113 slice 2): owner CLASS (isp /
// carrier / cloud_provider / …) → the tenant's actual responsible party.
export type SeamOwnerEntry = { name: string; contact?: string };
export type SeamOwnersSettings = {
  tenant_id: string;
  seam_owners: Record<string, SeamOwnerEntry>;
  is_default: boolean;
  classes: string[];
};

// One governance-settings audit event (backend AuditEvent, filtered to the
// settings actions by /api/settings/governance-audit).
export type GovernanceAuditEvent = {
  id: string;
  time: string;
  actor: string;
  tenant?: string;
  method: string;
  path: string;
  status: number;
  decision: string;
  detail?: Record<string, unknown>;
};

// Required-tag compliance over the tenant's inventory (coverage response).
export type CloudTagCompliance = {
  required_tags: string[];
  total: number;
  fully_tagged: number;
  missing_by_tag: Record<string, number>;
};

// A named business service (backend business_service_store.go BusinessService).
export type BusinessServiceRow = {
  business_service_id: string;
  tenant_id: string;
  name: string;
  description: string;
  criticality: string; // critical | high | normal | low | ""
  owner: string;       // accountable team/person label ("" = unset)
  runbook_url: string; // https-only operational runbook link ("" = unset)
  created_by: string;
  created_at: string;
  updated_at: string;
};

// The editable catalog fields (the id/tenant/audit stamps are server-owned).
export type BusinessServiceInput = {
  name: string;
  description?: string;
  criticality?: string;
  owner?: string;
  runbook_url?: string;
};

// One resource_id → service binding (backend ResourceMapping).
export type ResourceMappingRow = {
  tenant_id: string;
  resource_id: string;
  business_service_id?: string;
  service_name: string;
  source: string;
  confidence: string;
  basis: string;
  is_manual_override: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
};

export type CloudIdentityMappingRow = {
  tenant_id: string;
  match_key_type: string;
  match_key: string;
  app_id: string;
  app_name: string;
  owner?: string;
  env?: string;
  resource_id?: string;
  source: CloudSource;
  confidence: CloudConfidence;
  attribution_reason: string;
  updated_at: string;
};

// ── Security CTEM (P3-T8) ─────────────────────────────────────────────────
// The read model behind the Security section. Every shape here mirrors the
// backend contract 1:1 (src/backend/internal/secfindings/finding.go for the
// finding itself) — the client INVENTS nothing. All of it is tenant-scoped by
// the bearer token server-side (§3a): the UI never asks for, and must never
// assume it can see, another tenant's rows; a foreign id answers 404 and is
// rendered as "not found", never as an empty-but-clean state.

/** Subject of a finding — the device or host it concerns (Resource in Go). */
export type SecResource = {
  uid?: string;
  name?: string;
  hostname?: string;
  ip?: string;
  type?: string;      // host | network-device | container
  platform?: string;  // e.g. "Cisco IOS-XE 17.9"
};

/** By-reference, version-pinned pointer to the raw artifact a verdict came from. */
export type SecEvidenceRef = {
  locator: string;
  kind?: string;            // oval-result | ch-row | config-line | os-doc | arf
  ruleset_version?: string;
  digest?: string;
};

/** Optional seam attribution — set only on seam-aware exposure findings. */
export type SecSeamContext = {
  seam_id?: string;
  seam_type?: string;       // e.g. "ISP", "internet", "mgmt"
  internet_facing?: boolean;
};

/**
 * One normalized security finding: one subject × one evaluated rule, with an
 * OCSF-normalized verdict. `status_id` is 1=Pass 2=Warning 3=Fail
 * 4=NotApplicable 5=Error — 4/5 are NOT a pass, which is why the UI renders
 * them as "unassessed", never green.
 *
 * `id`, `time`, `scan_id` and `native_id` are the read-API additions on top of
 * the stored document (tenant_id is never serialized to a client).
 */
export type SecFinding = {
  id: string;               // OpenSearch doc id
  native_id: string;        // stable provider identity (current-verdict collapse key)
  scan_id?: string;         // read-API alias of scan_uid
  scan_uid?: string;
  uid?: string;
  time: string;
  source?: string;
  evidence_class?: string;  // posture | exposure (signal: the removed threat lane's stored rows)
  status?: string;
  status_id: number;
  standards?: string[];
  control?: string;
  control_title?: string;
  category_name?: string;
  severity?: string;        // critical | high | medium | low | info
  resource: SecResource;
  observed?: string;
  intended?: string;
  status_detail?: string;
  remediation?: string;
  evidence_ref?: SecEvidenceRef;
  raw_rule_id?: string;
  seam?: SecSeamContext;
};

/** GET /api/security/findings — one cursor page. */
export type SecFindingsPage = {
  items: SecFinding[];
  next_cursor: string | null;
  total: number;
};

/** The filter set every findings-family endpoint accepts (all optional). */
export type SecFindingQuery = {
  cursor?: string;
  limit?: number;
  severity?: string;
  status?: string;
  seam?: string;
  framework?: string;
  device?: string;
  /**
   * Comma-separated evidence lanes (posture / exposure). A page that wants
   * one lane asks for it HERE rather than keeping the rows it recognises out
   * of a page of every lane.
   */
  evidence_class?: string;
  q?: string;
  since?: string;
  until?: string;
  /** true = latest verdict per native_id ("current"); false = full history. */
  current?: boolean;
};

/** GET /api/security/findings/facets — counts for the same filter set. */
export type SecFacets = {
  severity: { crit: number; high: number; medium: number; low: number; info: number };
  status: { pass: number; warn: number; fail: number };
  seam: Record<string, number>;
  framework: Record<string, number>;
  evidence_class: Record<string, number>;
};

/** GET /api/security/findings/trend — one bucket per period. */
export type SecTrendBucket = { t: string; fail: number; warn: number; pass: number };
export type SecTrend = { buckets: SecTrendBucket[] };

// ── security producer lane (P3-EMIT) ─────────────────────────────────────────
// Mirrors internal/seclane: ScanStatus (one tenant's last run) and the status
// envelope. `outcome` is one of ok | partial | error | skipped, and `skipped`
// keeps the PREVIOUS real result's numbers — the lane refuses to blank a row
// it did not re-measure.
export type SecLaneScanStatus = {
  tenant_id: string;
  tenant_seg: string;
  last_scan_id: string;
  last_scan_at: string;
  outcome: string;
  trigger: string; // ticker | manual
  duration_ms: number;
  findings_emitted: number;
  /** Owner D2 (2026-11-11): findings that are new, changed or cleared this run
   *  (stored with the rest; nothing goes to correlation since 2026-12-03).
   *  Optional: a lane older than D2 does not send it, and absent is not zero. */
  transitions_emitted?: number;
  /** Findings this run re-confirmed without change (or not failing). */
  unchanged_suppressed?: number;
  findings_truncated: number;
  devices_assessed: number;
  errors?: string[];
};
export type SecLaneStatus = {
  enabled: boolean;
  interval_seconds: number;
  max_findings_per_tenant: number;
  topic: string;
  metrics: Record<string, number>;
  /** What the counter block covers. A tenant admin reads only what is
   *  attributable to its own tenant, so the platform-wide counters are ABSENT
   *  from its block rather than zeroed — absent is honest, zero is a claim. */
  metrics_scope?: "tenant" | "platform";
  tenants: SecLaneScanStatus[];
};
export type SecScanQueued = { queued: boolean; tenant_seg: string };

/**
 * GET /api/security/posture — assessment coverage + the last scan.
 * `coverage.unassessed` is rendered honestly (an unassessed asset is UNKNOWN,
 * never "clear"). The CTEM funnel left the payload on 2026-12-03: its
 * "validate" stage was a constant 0 and "mobilize" meant only a resolvable
 * seam owner.
 */
export type SecPosture = {
  coverage: { assessed_assets: number; total_assets: number; unassessed: number };
  last_scan: { scan_id: string; time: string };
};

/** GET/PUT /api/security/rules — the detection/hardening rule inventory. */
export type SecRule = {
  rule_id: string;
  family: string;
  enabled: boolean;
  fidelity: string;
  seam_aware: boolean;
};
/** PUT body — enablement only; the server owns every other field. */
export type SecRuleToggle = { rule_id: string; enabled: boolean };

/**
 * GET/PUT /api/security/frameworks — the compliance framework catalogue with
 * this tenant's selection, plus the published device benchmarks.
 *
 * A FRAMEWORK is scored (NIST 800-53, CIS Controls, NIST CSF, HIPAA, PCI DSS).
 * A BENCHMARK is a citation on a finding (CIS Cisco IOS XE 17.x Benchmark
 * v2.2.1 §1.5) and is never listed as a framework — that conflation is what put
 * thirty invented "CIS versions" on the Compliance page.
 */
export type SecFramework = {
  id: string;
  name: string;
  version: string;
  /** "base" (the 800-53 catalogue itself) or "projection-of-800-53". */
  source: string;
  scope: string;
  default_on: boolean;
  enabled: boolean;
};
export type SecBenchmark = {
  id: string;
  title: string;
  version: string;
  platform: string;
  /** False = the section taxonomy was never verified, so nothing cites it. */
  sections_verified: boolean;
  note?: string;
};
export type SecBenchmarkCitation = {
  rule_id: string;
  benchmark_id: string;
  section: string;
  title: string;
  /** Pre-rendered chip text, e.g. "CIS Cisco IOS XE 17.x Benchmark v2.2.1 §1.5 SNMP Rules". */
  label: string;
  /** The 800-53 controls the citing rule evidences (the control-row join). */
  controls?: string[];
};
export type SecFrameworkCatalog = {
  frameworks: SecFramework[];
  benchmarks: SecBenchmark[];
  benchmark_citations: SecBenchmarkCitation[];
  /** False = this tenant has not chosen; the shipped default set is shown. */
  configured: boolean;
  notes?: Record<string, string>;
};
/** PUT body — enablement only; the server owns every other field. */
export type SecFrameworkToggle = { framework_id: string; enabled: boolean };

/**
 * GET /api/security/compliance — one independent scorecard per ENABLED
 * framework, computed by projecting a finding's canonical 800-53 control onto
 * that framework's requirements.
 *
 * `score_percent` is NULL (never 0, never 100) when nothing in the framework's
 * scope was assessed — an unassessed control is unknown, not a pass.
 */
export type SecFrameworkRequirement = { framework: string; requirement_id: string; title?: string };
export type SecControlResult = {
  control_id: string;
  family?: string;
  title?: string;
  has_check: boolean;
  status_id: number;
  status: string;
  findings: number;
  requirements?: SecFrameworkRequirement[];
};
export type SecFrameworkCoverage = {
  framework: string;
  version: string;
  controls_in_scope: number;
  controls_with_check: number;
  coverage_percent: number;
  assessed: number;
  passed: number;
  warned: number;
  failed: number;
  unassessed: number;
  verdict_id: number;
  verdict: string;
  score_percent: number | null;
  controls: SecControlResult[];
  caption: string;
  note?: string;
};
export type SecCompliance = {
  frameworks: SecFrameworkCoverage[];
  enabled: string[];
  configured: boolean;
  assessed_findings: number;
  current_findings: number;
  truncated?: boolean;
  notes?: Record<string, string>;
};

// ── Security Overview (internal/secoverview) ───────────────────────────────
// GET /api/security/overview — one read-only aggregate over the security read
// APIs, each read server-side under the caller's own request (so every number
// is scoped exactly as its source is). Honesty contract, mirrored by the page:
// a section whose source could not be read has state !== "ok" and NO numbers
// (never zero); an item whose producer does not exist yet is "coming".
// Vendor and device text is DATA — render it as escaped text only.

/** ok · off (feature not enabled) · denied · unlicensed · unavailable. */
export type SecOverviewSourceState = "ok" | "off" | "denied" | "unlicensed" | "unavailable";

export type SecOverviewAttentionItem = {
  key: string;
  state: "ok" | "unavailable" | "coming";
  /** Present only when state is "ok". */
  count?: number;
  devices?: number;
  source?: SecOverviewSourceState;
  coming_with?: string;
};

export type SecOverviewAdvisoryRow = {
  source: string;
  advisory_id: string;
  title: string;
  severity: string;
  cvss: number;
  kev: boolean;
  critical: boolean;
  devices: number;
  exposed: number;
};

export type SecOverviewAdvisories = {
  state: SecOverviewSourceState;
  critical: number;
  kev: number;
  affected_devices: number;
  exposed_devices: number;
  devices: number;
  exposure: { exposed: number; not_configured: number; not_checked: number };
  top: SecOverviewAdvisoryRow[];
  feed: { state: string; last_success: string | null; sources: number; unreachable: string[] };
  partial: boolean;
};

export type SecOverviewReason = { reason: string; devices: number };

export type SecOverviewDrift = {
  state: SecOverviewSourceState;
  drifted: number;
  oldest_drift_since: string | null;
  in_sync: number;
  no_baseline: number;
  unknown: number;
  last_checked: string | null;
  unknown_reasons: SecOverviewReason[];
  partial: boolean;
};

export type SecOverviewHardening = {
  state: SecOverviewSourceState;
  failing_controls: number;
  devices_affected: number;
  critical_controls: number;
  critical_devices: number;
  last_assessed: string | null;
  /** From the posture source; absent when it was not read. */
  assessed?: number;
  total?: number;
  partial: boolean;
};

export type SecOverviewFix = {
  kind: "advisory" | "hardening" | "drift";
  title: string;
  severity: string;
  kev: boolean;
  exposed: boolean;
  devices: number;
  cvss?: number;
  fix_kind: "upgrade" | "workaround" | "vendor" | "configure" | "review";
  fix?: string;
  source?: string;
  id?: string;
  rank: number;
};

export type SecOverviewNotification = {
  id: string;
  when: string;
  what: string;
  device?: string;
  severity: string;
  state: string;
  /** sent · digest · digested · shown · held · pending · flapping · dropped ("" = unknown). */
  delivered: string;
  /** "a user" for a caller behind the username gate. */
  acked_by?: string;
  acked_at?: string;
};

export type SecOverviewCoverageRow = {
  key: string;
  devices?: number;
  sources?: number;
  detail?: string;
  source?: SecOverviewSourceState;
};

export type SecOverview = {
  generated_at: string;
  attention: SecOverviewAttentionItem[];
  advisories: SecOverviewAdvisories;
  configuration: { drift: SecOverviewDrift; hardening: SecOverviewHardening };
  fixes: { items: SecOverviewFix[]; missing: string[] };
  notifications: { state: SecOverviewSourceState; open_critical_unacked: number; items: SecOverviewNotification[] };
  coverage: SecOverviewCoverageRow[];
};

// ── Iris AI ───────────────────────────────────────────────────────────────
// A citation is the evidence the answer stands on. IRIS Phase A adds the
// PROVENANCE of that evidence — which read-only tool produced it and the ids it
// returned — as OPTIONAL fields, so an older backend (which sends neither) and a
// Phase-A backend both decode against this one type.
export type AiCitation = {
  id: string; kind: string; label: string; href: string;
  tool?: string;      // the read-only IRIS tool that produced this evidence
  ids?: string[];     // the object ids that tool returned
  // The statement class this evidence can support (tracker 337 N-B4), stamped
  // by the server from the tool that produced it: OBSERVED | CORRELIX_RCA |
  // DERIVED | HISTORICAL | DOCUMENTATION. Absent on a path that stamps none.
  class?: string;
};
// One sentence of an Iris answer, classified by the server (tracker 337 N-B4).
// Concatenated, the statements' texts are the answer text. `grounded` false
// marks a sentence kept but carrying no evidence of its own class; `note` is
// the server's per-sentence disclosure (downgraded, or reworded by Correlix).
export type AiStatement = {
  text: string;
  class: string; // OBSERVED | CORRELIX_RCA | DERIVED | HISTORICAL | DOCUMENTATION | RECOMMENDATION
  grounded: boolean;
  citations?: string[];
  note?: string;
};
// The IRIS skill that answered, when the backend names one (Phase A). Absent on
// an older backend — the UI renders the chip only when it is present, never a
// placeholder.
// `version` is an INTEGER on the wire (backend ai.SkillRef.Version is an int) —
// typing it as a string made `v${version}` render from a value TypeScript
// believed was text while the JSON carried a number.
export type AiSkill = { name: string; version?: number; layer?: string };
// One hop of the IRIS Phase-A2 investigation chain: the skill that ran, the
// round it ran in, and HOW it was chosen — "entry" (the deterministic entry
// selection), "rule" (an authored machine condition fired) or "model" (the
// model picked from that skill's own declared handoffs). A superset of AiSkill,
// so the same rendering works for both.
// Investigation hypotheses (tracker 337 N-B3). Every field is server-built;
// none is model text. States are the closed five; an unknown one from a newer
// backend is rendered verbatim as escaped text, never dropped.
export type AiHypothesisState = "PROPOSED" | "TESTING" | "SUPPORTED" | "REJECTED" | "INCONCLUSIVE";
export type AiHypothesisTransition = {
  from?: AiHypothesisState | string;
  to: AiHypothesisState | string;
  round: number;
  skill?: string;
  tool?: string;
  fact?: string;
  reason: string;
};
export type AiHypothesis = {
  id: string;
  statement: string;
  layer: string;
  state: AiHypothesisState | string;
  evidence?: string[];
  engine_note?: string;
  transitions: AiHypothesisTransition[];
};
export type AiHypothesisEngine = {
  // confirmed | suspected | candidate | undetermined; absent = no verdict in scope.
  tier?: string;
  // The case's Fault claim (observed | suspected | confirmed); the heading words
  // it, never the tier. Absent = not read.
  fault?: string;
  // The ENGINE's own verdict line — never Iris's words.
  statement?: string;
  citation_id?: string;
  note: string;
};
export type AiHypothesisSet = {
  id?: string;
  notice: string;
  engine: AiHypothesisEngine;
  hypotheses: AiHypothesis[];
};
export type AiSkillHop = AiSkill & {
  selected?: "entry" | "rule" | "model" | string;
  round?: number;
  reason?: string;
};
// Read-only investigation (tracker 337 N-I1). Every field is server-built:
// step summaries are composed from method names, tool labels and counts —
// never model text. Rendered as escaped text only.
export type AiInvestigationStep = {
  seq: number;
  // bind | context | rca | runbooks | plan | pass | agent | stop | diagnosis
  kind: string;
  // ok | none | skipped | not_found | denied | error | cutoff
  outcome: string;
  summary: string;
};
export type AiInvestigationCandidate = {
  skill: string;
  // runbook_link | selected | entry_method
  source: string;
  customer_authored?: boolean;
  applies: boolean;
  why?: string;
};
export type AiInvestigationPass = {
  pass: number;
  entry: string;
  source: string;
  chain?: AiSkillHop[];
  lookups?: string[];
  tool_calls: number;
  supported: number;
  rejected: number;
  inconclusive: number;
  answered: boolean;
};
export type AiInvestigationTrace = {
  id?: string;
  // concluded | inconclusive | no_evidence | refused
  status: string;
  question?: string;
  target: { device_id?: string; device?: string; correlation_id?: string };
  // The CORRELATION ENGINE's verdict, read first — never Iris's words.
  // fault = the case's Fault claim, what the trace may call it (C4-4c).
  engine?: { tier?: string; fault?: string; statement?: string; citation_id?: string };
  context_applied: boolean;
  candidates?: AiInvestigationCandidate[];
  plan?: { skill: string; tools: string[] }[];
  passes?: AiInvestigationPass[];
  steps: AiInvestigationStep[];
  budget: { max_passes: number; max_tool_calls: number; max_tokens: number; wall_seconds: number };
  used: { passes: number; tool_calls: number; tokens: number; duration_ms: number };
  cutoffs?: string[];
  started_at?: string;
  finished_at?: string;
};
export type AiInvestigationSummary = {
  id: string;
  status: string;
  target: AiInvestigationTrace["target"];
  passes: number;
  started_at: string;
  finished_at: string;
};
export type AiProblemExplanation = {
  problem_id: string;
  title: string;
  verdict: string;
  confidence: string;
  summary: string;
  root_cause_hypothesis: string;
  timeline: string[];
  supporting_evidence: string[];
  contradicting_evidence: string[];
  missing_evidence: string[];
  recommended_owner: string;
  why_first?: string[]; // "why this is the top incident" (spec §4)
};
export type AiNavEntry = { feature: string; ui_route: string; required_permission: string; explanation: string; related_module: string };
// Normalized, labeled incident counts (spec §6) — one definition per number.
export type AiIncidentCounts = {
  active_correlation_groups: number;
  confirmed_count: number;
  suspected_count: number;
  candidate_count: number;
  undetermined_count: number;
  actionable_incidents_count: number;
  low_evidence_watch_items_count: number;
  capped?: boolean;
};
// P4 module-aware answer schema (flow analytics, telemetry, …): a focused,
// evidence-grounded read of ONE module's governed tools, with a model headline.
export type AiModuleHealth = {
  module: string;
  display_name: string;
  headline: string;
  items: string[];
  notes: string[];
};
export type AiCurrentState = {
  summary: string;
  title?: string;
  counts?: AiIncidentCounts;
  active_incidents: string[];
  confirmed: number;
  suspected: number;
  undetermined: number;
  // The same cases by Fault claim (C4-4c): what the card shows. Absent on an
  // answer saved before this field existed.
  confirmed_fault?: number;
  suspected_fault?: number;
  observed_fault?: number;
  impacted_entities: string[];
  recommended_focus: string[];
  focus_reason?: string;
  watch_note?: string;
  actionable_count?: number;
  confidence_notes: string[];
  missing_data: string[];
  // Focus status/confidence label the RECOMMENDED-FOCUS incident only (spec §2/§3)
  // — rendered inside the focus section, never as the whole card's status.
  focus_status?: string;
  focus_confidence?: string;
  suspected_incidents?: string[]; // "Active suspected incidents" section (spec §5/§6)
  why_first?: string[]; // reasons the focus leads (spec §4/§5)
  counts_legend?: string[]; // explains the count categories (spec §6)
};
export type AiCommand = {
  command: string;
  aliases?: string[];
  label: string;
  description: string;
  intent: string;
  risk_level: string;
  requires_context?: boolean;
};
export type AiAnswer = {
  // The question router's DATA arm (tracker 337 N-G4, mode "data_query"): the
  // compile answer + the result set, rendered as data. Untrusted — the
  // presentation renderer validates and bounds it.
  // `presentation` is the server's PresentationPlan (N-E1) — also untrusted,
  // validated by the renderer; absent from servers older than N-E1.
  data?: { result?: unknown; presentation?: unknown; ast?: unknown; [k: string]: unknown };
  // Set when the server recorded this answer in the caller's conversation;
  // absent = the next question starts a new one.
  conversation_id?: string;
  // The kinds of screen subject the server dropped (unknown or another
  // workspace's, N-E4): the Iris box stops carrying them. Absent = none.
  view_unused?: ("incident" | "device")[];
  mode: string;
  intent: string;
  modules: string[];
  text: string;
  problem?: AiProblemExplanation;
  current_state?: AiCurrentState;
  module?: AiModuleHealth;
  navigation?: AiNavEntry[];
  citations: AiCitation[];
  // IRIS Phase B — the id stamped on THIS answer. Optional: it is present only
  // when the answer concluded an investigation that can be remembered. Send it
  // back on POST /api/ai/feedback so the rating judges exactly this answer; a
  // backend that does not stamp one leaves the server to fall back to the
  // principal's most recent conclusion.
  answer_id?: string;
  // Decision ledger (N-A6): the ledger record of how this answer was reached.
  // Absent when the ledger is off or its write failed — never a dangling id.
  decision_id?: string;
  // IRIS Phase A — the answering skill's identity. Optional: a backend that
  // does not send it renders no skill chip (never an invented one).
  skill?: AiSkill;
  // IRIS Phase A2 — the investigation path, in authored order; `skill` above is
  // its LAST hop. Optional: a pre-A2 backend sends no chain and the breadcrumb
  // is simply not drawn.
  chain?: AiSkillHop[];
  // Investigation hypotheses (N-B3) — what each check observed, beside the
  // correlation engine's verdict, which they never replace. Optional: absent
  // when the investigation opened none.
  hypotheses?: AiHypothesisSet;
  // Read-only investigation trace (N-I1) — what was bound, the engine verdict
  // read first, the runbooks and methods considered, each bounded pass, what
  // it spent and why it stopped. Optional: set only by an investigation.
  investigation?: AiInvestigationTrace;
  // Statement classes (N-B4) — every sentence of `text`, classified by the
  // server. Optional: an older backend sends none and the text renders plain.
  statements?: AiStatement[];
  // Who answered and why (2026-11-12 routing policy): the deterministic arms,
  // the model, or the built-in fallback because the model did not answer.
  routing?: { path: "deterministic" | "model" | "model_unavailable"; reason: string };
  disclaimers: string[];
  provider?: string;
  // The model that answered (C6 footnote); absent for an evidence-only answer.
  model?: string;
  // Universal Response-Quality fields (rendered as badges + sections).
  status?: string;
  confidence_label?: string;
  recommended_owner?: string;
  next_actions?: string[];
  // N-I7: the next actions as grounded cards (basis = citation ids of this
  // answer). Optional: an older backend sends none.
  recommendations?: AiRecommendation[];
  // N-I4: writes Iris PROPOSED at the end of a concluded investigation; each
  // waits for someone other than the person Iris answered. Nothing is sent.
  action_proposals?: AiActionProposal[];
  missing_evidence?: string[];
  mode_badges?: string[];
  evidence_only?: boolean;
  provider_note?: string; // single small provider-fallback footer (spec §1)
  title?: string; // card heading (spec §2)
  counts?: AiIncidentCounts; // normalized counts (spec §6)
};

// A proposed write on an answer (N-I4). Never carries the payload text.
export interface AiActionProposal {
  id?: string;
  kind: string;
  label: string;
  summary: string;
  status: "proposed" | "dry_run" | "existing" | "not_proposed";
  policy: string;
  note?: string;
}

// A recommendation card (N-I7). Text and citation ids only — no action field.
export interface AiRecommendation {
  id: string;
  title: string;
  steps: string[];
  why: string;
  basis: string[];
  owner?: string;
  origin: string;
  notice: string;
}

// ── Licence (platform-global) ────────────────────────────────────────────────
//
// These mirror src/backend/internal/licence/api.go and state.go one-for-one,
// plus the 402 refusal body from internal/entitlement/entitlement.go.
//
// The governing rule, which the Licence page depends on absolutely: A CEILING
// THE PLATFORM DOES NOT COUNT IS `current: null` WITH A SIBLING
// `current_reason` SAYING WHY. Never coerce that null to 0 on the way in — the
// whole point is that the screen can tell "nobody counted" from "none in use".
// A `limit` of -1 is the "no limit" sentinel and is never a number on screen.

/** The commercial packaging label. Display only — nothing in the SPA gates on it. */
export type LicenceTier = "community" | "team" | "enterprise";

/** Where the state came from. "community" is the free tier, not a fault. */
export type LicenceSource = "community" | "file";

/** The numeric limits, in the licence signature's canonical field order. */
export type LicenceCeilings = {
  devices: number;
  tenants: number;
  orgs: number;
  retention_days: number;
  watched_prefixes: number;
  skills: number;
  provider_tokens_per_day: number;
};

/** The support entitlement recorded in the licence. Informational only. */
export type LicenceSupport = { level?: string; contact?: string };

/**
 * Where a licence stands against its own expiry (owner decision, 2026-09-05).
 *
 * - "valid"      — not expired. Also the answer for Community, which has no
 *                  expiry to be past, and is NOT a fault state.
 * - "in_grace"   — expired, inside the issuer's grace window. NOTHING changes
 *                  for the user; the page shows how long is left.
 * - "post_grace" — expired and past grace. Creating and configuring paid
 *                  capability refuses; everything already here stays visible
 *                  and exportable, and nothing is disabled or deleted.
 */
export type LicencePhase = "valid" | "in_grace" | "post_grace";

/** The evaluated licence: what is permitted right now. */
export type LicenceState = {
  source: LicenceSource;
  tier: LicenceTier;
  ceilings: LicenceCeilings;
  /** The feature names granted right now; absent/empty means none. */
  features?: string[];
  expires_at?: string;
  /** The expiry phase. The ONE field to switch on — the two booleans below are
   *  the same fact in the older shape and are kept for compatibility. */
  phase: LicencePhase;
  in_grace: boolean;
  /** True exactly when `phase === "post_grace"`. The name predates the phase. */
  degraded: boolean;
  reason?: string;
  /** When the grace window closes (expires_at + grace_days). Present whenever
   *  there is an expiry at all, not only once expired. */
  grace_ends_at?: string;
  /** An EVALUATION licence. Display only: a trial grants exactly what its tier,
   *  ceilings and features say. */
  trial?: boolean;
  /** The features an EXPIRED licence granted, whose existing data stays
   *  readable and exportable past grace. Never contains a feature the licence
   *  did not grant — a lapse cannot hand out capability nobody bought. */
  lapsed_features?: string[];
  /** The tier the FILE names — differs from `tier` only once a licence degraded. */
  licensed_tier?: LicenceTier;
  customer?: string;
  licence_id?: string;
  issued_at?: string;
  grace_days?: number;
  support?: LicenceSupport;
  key_id?: string;
  /** Why an INSTALLED licence is not in force (corrupt, unverifiable, untrusted key). */
  load_error?: string;
};

/** One row of the usage table. */
export type LicenceCeiling = {
  name: string;
  label: string;
  /** -1 = no limit. */
  limit: number;
  /** What the number COUNTS, as a machine token ("monitored_devices" for the
   *  device ceiling — which is not the same thing as inventory rows). */
  unit?: string;
  /** null = NOT COUNTED on this platform; `current_reason` says why. */
  current: number | null;
  current_reason?: string;
  /** A qualifier on a MEASURED number (e.g. devices the ceiling is holding
   *  back). Distinct from `current_reason`, which exists only when there is no
   *  number at all. */
  note?: string;
  /** false = the limit is carried in the licence but nothing gates on it. */
  enforced: boolean;
  over: boolean;
  /** true = going over this ceiling is ALLOWED and recorded for true-up rather
   *  than refused (monitored devices on Team/Enterprise). A soft overage and a
   *  hard one are different things and must not render alike. */
  soft?: boolean;
  lifted_by?: LicenceTier;
};

/** One row of the feature table. */
export type LicenceFeature = {
  name: string;
  label: string;
  entitled: boolean;
  /** The lowest tier that grants it. */
  included_in: LicenceTier;
  /** Sold as an add-on line below included_in (the Iris AI add-on). */
  add_on?: boolean;
  /** false = this release does not have the capability, whatever the license says. */
  available?: boolean;
};

/** One ceiling the current usage exceeds. Listed, never hidden, never pruned. */
export type LicenceOverage = {
  ceiling: string;
  label: string;
  /** What the number counts ("monitored_devices"), not what it is called. */
  unit?: string;
  current: number;
  limit: number;
  over: number;
  /** Soft = allowed and recorded for true-up; hard = state that predates the
   *  ceiling in force, with nothing new admitted. */
  soft?: boolean;
  /** When this overage began. NO window is derived from it — how long an
   *  overage may run is an order-form term, never a number in the product. */
  since?: string;
  lifted_by?: LicenceTier;
  message: string;
};

/** One monitored device beyond the licensed allowance. Listed, never acted on:
 *  every one of these is still being collected from. */
export type LicenceOverCeilingDevice = {
  device_id: string;
  tenant_id?: string;
  name?: string;
  reason: string;
};

// ── Usage metering (tracker 258) ─────────────────────────────────────────────
//
// These mirror src/backend/internal/metering one-for-one. The governing rule is
// the Licence page's, applied to a second contract: A METER WITH NO COUNTER IS
// `value: null` WITH A SIBLING `reason`. Never coerce that null to 0 — a zero
// means "we counted and found none" and a blank means "nobody counted", and the
// screen must be able to tell them apart.

/** Where a recorded number came from. Closed vocabulary. */
export type MeterSource = "configuration" | "counter" | "not_measured";

/** Which row a meter belongs on: one tenant's, the installation's, or both. */
export type MeterScope = "tenant" | "installation" | "any";

/** Whether a meter bounds an entitlement or is recorded because it is useful. */
export type MeterKind = "entitlement" | "diagnostic";

/** How a day's hourly samples become one daily number. */
export type MeterAggregation = "peak" | "unique" | "sum" | "last";

/** One meter's declaration, carried in the payload so the page never hard-codes
 *  a label, a unit or an explanation. */
export type MeterDefinition = {
  name: string;
  label: string;
  unit: string;
  kind: MeterKind;
  aggregation: MeterAggregation;
  scope: MeterScope;
  /** What the meter means and, where it matters, what it is not. */
  doc: string;
};

/** One meter's state over a day or a period. */
export type MeterValue = {
  meter: string;
  /** null = NOT MEASURED on this installation; `reason` says why. */
  value: number | null;
  unit: string;
  source: MeterSource;
  reason?: string;
  /** How many hourly samples contributed. 0 on an unmeasured meter. */
  samples: number;
};

/** One (UTC day, tenant) row. */
export type MeteringDay = {
  day: string;
  /** The owning tenant; "" is the installation row (platform scope only). */
  tenant_id: string;
  meters: Record<string, MeterValue>;
  samples: number;
  updated_at: string;
};

/** The period roll-up. */
export type MeteringTotals = {
  from: string;
  to: string;
  days: number;
  meters?: MeterValue[];
};

/** One tenant's line in the platform breakdown. */
export type MeteringTenant = {
  tenant_id: string;
  /** "the installation" for the installation row — never a blank id on screen. */
  label: string;
  days: number;
  meters?: MeterValue[];
};

/** The entitlement context the usage is read against. */
export type MeteringLicence = {
  tier: string;
  /** Provider scope only. */
  customer?: string;
  licence_id?: string;
  /** -1 = no limit. */
  device_ceiling: number;
};

/** The installation's usage-report signing identity. NOT the licence key. */
export type MeteringKey = {
  id: string;
  base64: string;
  created_at: string;
  note: string;
};

/** GET /api/system/licence/usage. */
export type LicenceUsageView = {
  /** Which payload this is. The SERVER decides it from the caller's scope. */
  scope: LicenceScope;
  /** The tenant the usage was counted for. Absent in the platform view. */
  tenant?: string;
  from: string;
  to: string;
  meter_definitions: MeterDefinition[];
  days: MeteringDay[];
  totals: MeteringTotals;
  /** Provider-only: absent, never empty, in the tenant projection. */
  tenants?: MeteringTenant[];
  licence: MeteringLicence;
  /** When the numbers were last refreshed. null = no snapshot has been taken. */
  last_snapshot: string | null;
  snapshot_note: string;
  notes: string[];
  key?: MeteringKey;
  /** Why there is no signing identity, when there is none. */
  key_note?: string;
  scope_note?: string;
  report_hint: string;
  /** The usage history could not be read — different from "there is none". */
  store_error?: string;
};

/** A trusted public signing key, as the page displays and offers it. */
export type LicenceKey = { id: string; role: string; note?: string; base64: string };

/**
 * Which of the two payloads a read returned. The SERVER decides it from the
 * caller's scope — the page never infers it from a missing field, and never
 * asks for one scope or the other.
 *
 * - "platform" — the provider view (cross-tenant caller): the whole licence,
 *   the trusted keys, the offline recipe, PLATFORM-WIDE usage, and the
 *   install/remove controls.
 * - "tenant" — the tenant projection (any other administration:admin caller,
 *   and the platform owner narrowed with the tenant switcher): tier, entitled
 *   features, the same ceilings with THIS TENANT'S usage beside them, expiry
 *   state and who manages the licence. No customer, no licence id, no key
 *   material, no file path — those are the provider's, not the tenant's.
 */
export type LicenceScope = "platform" | "tenant";

/** GET/PUT/DELETE /api/system/licence all answer this. */
export type LicenceView = {
  /** Which payload this is. Always present. */
  scope: LicenceScope;
  /** The tenant the usage was counted for. Absent in the platform view. */
  tenant?: string;
  /** Who may install or replace this licence. Closed vocabulary: "provider". */
  managed_by: string;
  managed_by_detail: string;
  /**
   * What the usage numbers mean in the tenant projection: a ceiling shared by
   * the whole installation, with only this tenant's slice beside it.
   */
  scope_note?: string;
  state: LicenceState;
  ceilings: LicenceCeiling[];
  features: LicenceFeature[];
  overages: LicenceOverage[];
  /** Provider-only: absent in the tenant projection, never blanked. */
  keys?: LicenceKey[];
  /** Where an operator may drop a licence by hand. Provider-only. */
  path?: string;
  /** The offline verification recipe, shown verbatim. Provider-only. */
  verify_hint?: string;
  /** The expiry, grace and overage policy, stated in the product. */
  expiry_semantics: string;
  /** null when there is nothing to expire. */
  days_to_expiry: number | null;
  /** Whole days until the grace window closes. null unless the licence is IN
   *  grace — "0 days left" and "grace does not apply" are different facts. */
  grace_days_left: number | null;
  /** The monitored devices beyond the allowance. PROVIDER VIEW ONLY: absent in
   *  the tenant projection, because the ordering that decides which devices are
   *  "beyond" is platform-wide and is not a tenant's to read. */
  over_ceiling_devices?: LicenceOverCeilingDevice[];
  /** What that list is, and — just as important — what it is not. */
  over_ceiling_note?: string;
};

/**
 * The 402 body every licence gate answers with
 * (internal/entitlement.RefusalBody). `error` is a stable machine token the SPA
 * switches on — it is never rendered; `message` is the operator sentence.
 */
export type LicenceRefusalBody = {
  error: "licence_ceiling" | "licence_feature" | string;
  ceiling?: string;
  /** What the ceiling counts, as a machine token. Render this, never `ceiling`. */
  unit?: string;
  feature?: string;
  current?: number;
  limit?: number;
  tier?: string;
  lifted_by?: string;
  /**
   * The expiry phase the refusal was issued in. It is what tells "you never
   * bought this" (remedy: upgrade, and `lifted_by` names the tier) apart from
   * "your licence lapsed" (remedy: renew, and `lifted_by` is deliberately
   * empty). Same 402, two entirely different next steps.
   */
  licence_state?: LicencePhase;
  message?: string;
};

// ── Notification contacts (A5) + security notifications ─────────────────────

export type AlertContactKind = "email" | "sms";

export interface AlertContact {
  tenant_id: string;
  id: string;
  kind: AlertContactKind;
  address: string;
  label?: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  last_test_at?: string;
  last_test?: "sent" | "failed";
}

export interface AlertContactInput {
  kind: AlertContactKind;
  address: string;
  label?: string;
  enabled?: boolean;
}

export interface SecNotifyRoute {
  key: "critical" | "warning" | "digest" | string;
  lanes: string[];
  when: string;
}

export interface AlertContactsView {
  contacts: AlertContact[];
  providers: { email: boolean; sms: "twilio" | "sns" | "" | string };
  limits: Record<AlertContactKind, number>;
  routing?: SecNotifyRoute[];
}

export interface SecNotifyClass { severity: "critical" | "warning" | "info" | string; delivery: "immediate" | "digest" | "shown" | string }

export interface SecNotifyType extends SecNotifyClass {
  id: string;
  category: string;
  title: string;
  source: string;
  escalated?: SecNotifyClass;
  escalated_when?: string;
}

export interface SecNotifyPolicy {
  types: SecNotifyType[];
  matrix: Record<string, Record<string, string[]>>;
  routes: SecNotifyRoute[];
  configured_lanes: string[];
  notes: string[];
}

export interface SecNotifyEpisode {
  tenant_id: string;
  id: string;
  type: string;
  subject: string;
  device_id?: string;
  device_name?: string;
  severity: string;
  delivery: string;
  summary?: string;
  details?: string[];
  state: "open" | "resolved" | string;
  opened_at: string;
  last_seen_at: string;
  resolved_at?: string;
  notified: string;
  notified_at?: string;
  /** The acknowledger as this caller may read it: a name for an administrator
   * or auditor (a person in the caller's workspace), else "a user". Never an id. */
  acked_by?: string;
  acked_at?: string;
  ack_note?: string;
}
