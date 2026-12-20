// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package models holds the shared data types exchanged between subsystems
// and over the public HTTP API. Keep this package free of behaviour so it
// can be imported anywhere without creating dependency cycles.
package models

import "time"

// Device is the canonical representation of a managed network element.
type Device struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Vendor  string `json:"vendor,omitempty"`
	// Model is the chassis model / product id. Any source may write it — a
	// NetBox device_type, an SNMP inference, an operator — and, since the
	// hardware-identity probe, the DEVICE ITSELF: a probe fills it when the row
	// has none, and refreshes it only alongside a serial its own method already
	// owns, so a value an inventory supplied is never displaced by a guess.
	Model string `json:"model,omitempty"`
	OS    string `json:"os,omitempty"`
	// OSVersion is the device's software identity as the DEVICE reports it —
	// the description line the device serves ("SRLinux-v26.3.2-426-g2b38957bbca
	// 7220 IXR-D3L …") or the version string it prints. It exists because OS
	// alone is not enough on a
	// device whose row was authored by hand or by an importer: an operator
	// writes `os: "SR Linux"`, which names the PRODUCT and carries no version,
	// and advisory assessment needs a version or it must report the device
	// UNASSESSED (tracker 231).
	//
	// It is a SECOND source, never a replacement: collectors.ResolveDeviceOS
	// reads OS first and consults this only when OS yields no version, so a
	// live sysDescr always wins over a hand-written string. It is parsed by the
	// SAME vendor pattern, never trusted as a number: a value the vendor profile
	// cannot match leaves the device UNASSESSED rather than inventing a version
	// nobody read off a device. Any source may
	// write it — the inventory file's `os_version:` key, the devices API, an
	// importer, or a collector that reached the device over a transport SNMP
	// could not (gNMI, SSH) — which is the point: the row carries the version
	// however it was learned.
	OSVersion string `json:"os_version,omitempty"`
	// OSVersionSource is HOW OSVersion was learned — "snmp" (the sysDescr),
	// "gnmi" (the platform's software-version leaf), "ssh" (a read-only
	// `show version` through the gateway) or "manual" (an operator, an
	// inventory file or an importer). It is the provenance half of the
	// OS-VERSION SOURCE LADDER (internal/osprobe): a version with no stated
	// source is a number nobody can audit, and the ladder's overwrite rule is
	// expressed in terms of this field (a probe never displaces an operator's
	// value; only the SAME source refreshes its own reading).
	//
	// An EMPTY value on a row that carries a version means the provenance
	// predates this field — it is treated as "manual", never as "probed".
	OSVersionSource string `json:"os_version_source,omitempty"`
	// OSVersionAt is when OSVersion was last learned. It is stamped by whoever
	// wrote the version, so a stale reading is visible as stale rather than
	// looking as fresh as the row it sits in.
	// omitzero (not omitempty, which never omits a struct): a device with no
	// probed version must not serve a 0001-01-01 timestamp that reads as a
	// reading taken two thousand years ago.
	OSVersionAt time.Time `json:"os_version_at,omitzero"`
	// SerialNumber is the chassis SERIAL as the DEVICE printed it — the value
	// read out of its own `show version` / `show inventory` /
	// `show chassis hardware` output by internal/deviceident, or supplied by an
	// operator or an importer.
	//
	// WHY IT IS A FIELD and not just labels["serial"]. The label is the
	// IMPORTER's serial: NetBox writes it, the SoT import matches on it and
	// discovery's identity resolution unions records that share it. This field
	// is the DEVICE's own answer, and the two are different claims — an asset
	// register can be wrong about a chassis that was swapped, the chassis
	// cannot. Keeping them apart is what lets the platform say "the row says X,
	// the device says Y" instead of silently overwriting one with the other.
	// The label stays exactly what it was; nothing here writes to it.
	SerialNumber string `json:"serial_number,omitempty"`
	// SerialSource is HOW SerialNumber was learned — "ssh" (a read-only show
	// command through the gateway), "snmp", "gnmi", or "manual" (an operator,
	// an inventory file or an importer). It is the provenance half of the same
	// ladder os_version_source belongs to (internal/osprobe), and the overwrite
	// rule is expressed in terms of it: a probe never displaces a serial a
	// person supplied, and only the SAME source refreshes its own reading.
	//
	// An EMPTY value on a row that carries a serial means the provenance
	// predates this field — treated as "manual", never as "probed".
	SerialSource string `json:"serial_source,omitempty"`
	// SerialAt is when SerialNumber was last learned. omitzero for the same
	// reason OSVersionAt is: a device with no read serial must not serve a
	// 0001-01-01 timestamp that reads as a reading taken two thousand years ago.
	SerialAt time.Time `json:"serial_at,omitzero"`
	// Type — router|switch|firewall|load-balancer|ap|wlc|cloud-gw|generic.
	// SNMP-inferred from vendor/model/sysDescr (InferDeviceType), operator-overridable
	// via labels["device_type"]. Populated on-read by the devices API.
	Type              string `json:"type,omitempty"`
	PreferredProtocol string `json:"preferred_protocol,omitempty"`
	CredentialRef     string `json:"credential_ref,omitempty"`
	// CredentialActive — the profile actually answering (credential sentinel's
	// learned override); "" means the bound CredentialRef is in use. Populated
	// on-read by the devices API, never persisted.
	CredentialActive string            `json:"credential_active,omitempty"`
	TenantID         string            `json:"tenant_id,omitempty"` // owning tenant ("" = global/shared)
	Labels           map[string]string `json:"labels,omitempty"`
	Source           string            `json:"source"`
	LastSeen         time.Time         `json:"last_seen"`
	// DiscoveryStale — the discovery source that reports this device has not
	// heard from it for several completed sweeps (internal/discovery
	// snmp_source.go: three missed sweeps). The device stays in the inventory
	// with its id and tenant — it is evidence, not garbage — until it answers
	// again or has been stale long enough to prune. Stamped by the source; a
	// merged record is stale only if every record merged into it is.
	DiscoveryStale bool `json:"discovery_stale,omitempty"`

	// Monitored — Correlix collects telemetry from this device: it is in the
	// inventory, has a management address, and is within the licence ceiling
	// by first-seen order (internal/devmon, owner decision 2026-10-03). It is
	// the licensed unit and the collector pool polls only devices that carry it.
	//
	// SERVER-STAMPED, NEVER PERSISTED and never read from a request body: the
	// device registry computes it on every read — the same infer-on-read
	// contract Type and CredentialActive follow. A client that sends it is
	// ignored.
	Monitored bool `json:"monitored"`
	// MonitorState is the machine token beside Monitored: "monitored",
	// "over_limit" (addressable but past the licence ceiling), "no_address",
	// or "not_polled" (a wireless entity whose integration is off).
	// Server-stamped, like Monitored.
	MonitorState string `json:"monitor_state,omitempty"`
	// MonitorLimit is the licence ceiling an over-limit device is past, so a
	// client can say "licence limit of 25 reached" without reading the
	// licence. Zero for every other state. Server-stamped.
	MonitorLimit int `json:"monitor_limit,omitempty"`
	// MonitorReason says WHY Monitored has the value it has, in one operator
	// sentence. Never silent: a device that is not collected from always says
	// what would change that.
	MonitorReason string `json:"monitor_reason,omitempty"`
	// MonitorMethods lists the per-device telemetry the device is configured
	// for (e.g. "snmp", "gnmi"). It is DISPLAY, not the count: several methods
	// on one device are still one monitored device.
	MonitorMethods []string `json:"monitor_methods,omitempty"`

	// ── server-stamped on read, never persisted, never request input ──────────
	// (cleared with the monitoring fields before any write.)

	// Reachability is the live liveness verdict from the collectors
	// (internal/devreach: up | down | partial | unknown) — the ONE status every
	// inventory surface renders. LastSeen is discovery bookkeeping, not this.
	Reachability string `json:"reachability,omitempty"`
	// SoftwareVersion is the OS version resolved from the device's own
	// description (collectors.ResolveDeviceOS); "" when it does not carry one.
	SoftwareVersion string `json:"software_version,omitempty"`
	// ConfiguredLocation is the location configured ON the device (SNMPv2-MIB
	// sysLocation, every vendor's agent answers it); "" when not configured.
	ConfiguredLocation string `json:"configured_location,omitempty"`
	// ReportedSiteID is the site id the DEVICE or its controller reports (an
	// SD-WAN edge's system site-id) and ReportedSiteSource says which: "device"
	// (the edge's own SD-WAN MIB) or the controller's name ("vmanage").
	// Server-stamped on read, never request input, never persisted, and never
	// the operator's site: a manually set site always wins (owner decision
	// 2026-10-18) — this is shown beside it, not instead of it.
	ReportedSiteID     string `json:"reported_site_id,omitempty"`
	ReportedSiteSource string `json:"reported_site_source,omitempty"`
	// SourceDisagreements lists the descriptive facts (vendor, model, software
	// version, serial) whose per-source records disagree. Vendor, Model,
	// SerialNumber and SoftwareVersion on a read carry the value that wins
	// under the tenant's source order — the same rule (srcauthority) and the
	// same sentence Iris states, so the device page and Iris never differ
	// (tracker 389). Server-stamped on read, never persisted, never input.
	SourceDisagreements []FactDisagreement `json:"source_disagreements,omitempty"`
}

// FactDisagreement is one fact the device's sources disagree on: the winning
// value and source, every other source's value, and the plain sentence Iris
// would state about it. Values are cleaned for display (srcauthority.Clean).
type FactDisagreement struct {
	Fact   string      `json:"fact"`   // vendor | model | software_version | serial
	Label  string      `json:"label"`  // operator wording: "software version"
	Value  string      `json:"value"`  // the value shown (the winner)
	Source string      `json:"source"` // the winner's source, in words
	Others []FactClaim `json:"others"`
	Text   string      `json:"text"` // the full sentence, as Iris states it
}

// FactClaim is what one losing source reported.
type FactClaim struct {
	Value  string `json:"value"`
	Source string `json:"source"`
}

// Metric is a single time-series sample emitted by a collector.
type Metric struct {
	DeviceID  string            `json:"device_id"`
	Name      string            `json:"name"`
	Value     float64           `json:"value"`
	Labels    map[string]string `json:"labels,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
}

// Alert represents a fired alert ready for notification dispatch.
type Alert struct {
	ID          string            `json:"id"`
	Rule        string            `json:"rule"`
	Severity    string            `json:"severity"`
	DeviceID    string            `json:"device_id,omitempty"`
	Summary     string            `json:"summary"`
	Description string            `json:"description,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	FiredAt     time.Time         `json:"fired_at"`
	ResolvedAt  *time.Time        `json:"resolved_at,omitempty"`
	// State is "firing" or "unverified": the condition no longer matches but
	// recovery is not validated, so the alert stays open (governance policy
	// 1, 2026-12-20; internal/alertrecovery). Empty reads as firing.
	State string `json:"state,omitempty"`
	// UnobservedSince is when an unverified alert was first held.
	UnobservedSince *time.Time `json:"unobserved_since,omitempty"`
	// RecoveryReason says why an unverified alert is held (an
	// alertrecovery reason token).
	RecoveryReason string `json:"recovery_reason,omitempty"`
}
