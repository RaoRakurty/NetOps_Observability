// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import "time"

// specs.go — the verified per-vendor connector specifications (auth matrix,
// streams, rate limits). Facts confirmed against current vendor docs, 2026:
//   - Meraki: OAuth 2.0 (GA 2025, auth-code) or API key; 10 req/s per org.
//   - Catalyst Center: Basic → X-Auth-Token (60m); no OAuth.
//   - vManage / Catalyst SD-WAN Mgr: user/pass → JWT+refresh (≥20.18) or
//     session; no OAuth.
//   - NDFC / Nexus Dashboard: user/pass → JWT (20m) or API key; no OAuth.
//   - Prime (legacy): raw Basic only.
//   - Versa Director: Basic or OAuth. Versa Concerto: OAuth.
//   - Prisma SD-WAN: OAuth client of a service account.
//   - UniFi Network: username/password → session cookie; no OAuth.
//
// Per the auth policy: Basic (or API key for Meraki) is always a supported
// path for testing; OAuth is PreferredAuth wherever the vendor supports it.

// Specs returns the built-in connector specifications, keyed by vendor.
func Specs() map[string]ConnectorSpec {
	return map[string]ConnectorSpec{
		"meraki": {
			Vendor: "meraki", Product: "Cisco Meraki Dashboard", Maker: "cisco", SourceSystem: "meraki",
			DeviceKeyKind: KeySerial, // Meraki keys devices by serial
			// Meraki has no username/password; its testing credential is the API key.
			SupportedAuth: []AuthKind{AuthAPIKey, AuthOAuth},
			PreferredAuth: AuthOAuth,
			Webhook:       true, Poll: true,
			Streams:     []string{"alarms", "inventory"},
			DefaultPoll: 5 * time.Minute,
			RatePerSec:  10, // 10 req/s per org (verified)
		},
		"catalyst_center": {
			Vendor: "catalyst_center", Product: "Cisco Catalyst Center", Maker: "cisco", SourceSystem: "catalyst_center",
			DeviceKeyKind: KeyNone, // Catalyst Center device UUID: not an inventory key
			SupportedAuth: []AuthKind{AuthBasic, AuthToken},
			PreferredAuth: AuthToken, // Basic exchanged for X-Auth-Token
			Webhook:       true, Poll: true,
			Streams:     []string{"assurance_issues", "inventory", "events"},
			DefaultPoll: 5 * time.Minute,
			// unverified vendor limit: conservative default until a recorded
			// controller confirms the real per-API throttle (a cycle is ~3 calls).
			RatePerSec: 2,
		},
		"catalyst_9800": {
			Vendor: "catalyst_9800", Product: "Cisco Catalyst 9800 WLC", Maker: "cisco", SourceSystem: "catalyst_9800",
			DeviceKeyKind: KeyNone,               // APs are already canonical wireless inventory ids
			SupportedAuth: []AuthKind{AuthBasic}, // RESTCONF = HTTP Basic (RFC 8040); no OAuth on IOS-XE
			PreferredAuth: AuthBasic,
			Poll:          true,
			Streams:       []string{"wireless_aps", "wireless_radios", "wireless_wlans", "wireless_clients", "wireless_rf"},
			// Poll budget (#128 report §14): inventory-class streams are cheap;
			// per-client detail deliberately is NOT a stream here. 5 min default
			// keeps a 500-AP estate well under WLC rate limits.
			DefaultPoll: 5 * time.Minute,
			// EVERY capability is doc_claimed (report B7: no live 9800 exists;
			// the ladder is earned, never assumed). Absent = FidelityNone.
			Capabilities: []CapabilityDecl{
				{CapAPInventory, FidelityDocClaimed, 5 * time.Minute, "Cisco-IOS-XE-wireless-access-point-oper: capwap-data"},
				{CapRadioState, FidelityDocClaimed, 5 * time.Minute, "Cisco-IOS-XE-wireless-access-point-oper: radio-oper-data"},
				{CapChannelUtil, FidelityDocClaimed, 5 * time.Minute, "Cisco-IOS-XE-wireless-rrm-oper: rrm-measurement/load"},
				{CapClientSessions, FidelityDocClaimed, 0, "Cisco-IOS-XE-wireless-client-oper: common-oper-data — counts only until Phase 4"},
				{CapAPUplinkMapping, FidelityNone, 0, "not in the wireless oper models — uplink comes from switch-side LLDP/CDP (the rank-1 join)"},
				{CapRoamEvents, FidelityNone, 0, "mobility oper model not yet mapped — do not claim"},
				{CapOnboardingFailures, FidelityNone, 0, "reason detail comes from syslog (Phase 4), not RESTCONF"},
				{CapMLOLinks, FidelityNone, 0, "Wi-Fi 7 MLO oper model not yet mapped — do not claim"},
			},
		},
		"vmanage": {
			Vendor: "vmanage", Product: "Cisco Catalyst SD-WAN Manager", Maker: "cisco", SourceSystem: "vmanage",
			DeviceKeyKind: KeySystemIP, // overlay system-ip
			SupportedAuth: []AuthKind{AuthBasic, AuthToken, AuthSession},
			PreferredAuth: AuthToken, // JWT+refresh (≥20.18); session fallback
			Poll:          true,
			Streams: []string{"alarms", "events", "audit", "inventory", "approute", "interfaces", "qos", "system",
				"counters", "hardware", "certs", "control_connections", "bfd", "tunnels",
				"interface_realtime", "system_realtime", "wan_interfaces"},
			// Fleet-wide first: one aggregation call covers the fabric. The
			// per-device real-time streams cost a call per device; bfd/control
			// stay on for their up/down state, tunnels is opt-in (approute
			// carries the same tunnels' quality and throughput).
			// E3 adds the real-time interface / system streams to the defaults:
			// they are what gives a controller-only device live interface state
			// and the canonical device_* series the engine and device page read.
			DefaultStreams: []string{"alarms", "events", "audit", "inventory", "approute", "interfaces", "qos", "system",
				"counters", "hardware", "certs", "control_connections", "bfd", "interface_realtime", "system_realtime",
				"wan_interfaces"},
			SupersededDefaults: [][]string{
				{"alarms", "events", "audit", "inventory", "approute", "interfaces", "qos", "system",
					"counters", "hardware", "certs", "control_connections", "bfd", "interface_realtime", "system_realtime"},
				{"alarms", "events", "audit", "inventory", "approute", "interfaces", "qos", "system",
					"counters", "hardware", "certs", "control_connections", "bfd"},
				{"alarms", "events", "tunnels", "control_connections", "bfd", "inventory"},
				{"alarms", "events", "inventory", "approute", "interfaces", "system", "counters", "certs", "control_connections", "bfd"},
			},
			DefaultPoll: 2 * time.Minute,
			// unverified vendor limit: conservative default. A cycle fans out
			// up to 2×vmanageMaxDevicesPerCycle per-device calls (bfd +
			// control_connections), so 10/s keeps a 200-edge cycle near 40 s,
			// inside the 120 s poll deadline.
			RatePerSec: 10,
		},
		"ndfc": {
			Vendor: "ndfc", Product: "Cisco Nexus Dashboard / NDFC", Maker: "cisco", SourceSystem: "ndfc",
			DeviceKeyKind: KeySerial, // switch serial (name fallback)
			SupportedAuth: []AuthKind{AuthBasic, AuthToken, AuthAPIKey},
			PreferredAuth: AuthToken, // login → JWT
			Poll:          true,
			Streams:       []string{"fabric_alarms", "switch_health", "interface_alarms", "deployments", "inventory"},
			DefaultPoll:   5 * time.Minute,
			RatePerSec:    5, // unverified vendor limit: conservative default
		},
		"prime": {
			Vendor: "prime", Product: "Cisco Prime Infrastructure", Maker: "cisco", SourceSystem: "prime",
			DeviceKeyKind: KeyIP,                 // device IP
			SupportedAuth: []AuthKind{AuthBasic}, // legacy: raw Basic only
			PreferredAuth: AuthBasic,
			Poll:          true,
			Streams:       []string{"alarms", "inventory"},
			DefaultPoll:   10 * time.Minute, // conservative (legacy)
			RatePerSec:    2,
		},
		"versa_director": {
			Vendor: "versa_director", Product: "Versa Director", Maker: "versa", SourceSystem: "versa_director",
			DeviceKeyKind: KeyName, // appliance name
			SupportedAuth: []AuthKind{AuthBasic, AuthOAuth},
			PreferredAuth: AuthOAuth,
			Poll:          true,
			Streams:       []string{"alarms", "appliances"},
			// Saved before 2026-12-31: three of the five never had an address.
			SupersededDefaults: [][]string{{"alarms", "appliances", "interfaces", "tunnels", "events"}},
			DefaultPoll:        time.Minute, // the alarms; the vendor states up to 50 calls a second
			RatePerSec:         5,           // unverified vendor limit: conservative default
		},
		"versa_concerto": {
			Vendor: "versa_concerto", Product: "Versa Concerto", Maker: "versa", SourceSystem: "versa_concerto",
			DeviceKeyKind: KeyName, // appliance name
			SupportedAuth: []AuthKind{AuthBasic, AuthOAuth},
			PreferredAuth: AuthOAuth,
			Poll:          true,
			Streams:       []string{"tenants", "sase", "policy", "events"},
			DefaultPoll:   5 * time.Minute,
			RatePerSec:    5, // unverified vendor limit: conservative default
		},
		"prisma_sdwan": {
			Vendor: "prisma_sdwan", Product: "Palo Alto Prisma SD-WAN", Maker: "paloalto", SourceSystem: "prisma_sdwan",
			DeviceKeyKind: KeyName, // element name
			SupportedAuth: []AuthKind{AuthOAuth},
			PreferredAuth: AuthOAuth,
			Poll:          true,
			Streams:       []string{"links", "inventory", "events"},
			DefaultPoll:   time.Minute, // the links: one question for all of them
			RatePerSec:    2,           // unverified vendor limit: conservative default (a cycle is at most nine calls, more with many events)
		},
		"unifi": {
			Vendor: "unifi", Product: "Ubiquiti UniFi Network", Maker: "ubiquiti", SourceSystem: "unifi",
			// Metrics only, labelled by device name (unifi.go): nothing is
			// joined to inventory, so the key kind is opaque.
			DeviceKeyKind: KeyNone,
			// Username/password → session cookie (UniFi OS: TOKEN; classic
			// Network application: unifises). No OAuth, no API-key read path.
			SupportedAuth: []AuthKind{AuthBasic, AuthSession},
			PreferredAuth: AuthSession,
			Poll:          true,
			Streams:       []string{"device_health"},
			// The env collector this replaces polled every 60 s; one call
			// per cycle, so a minute costs the controller nothing.
			DefaultPoll: time.Minute,
			RatePerSec:  2, // unverified vendor limit: conservative default (a cycle is 3 calls)
		},
		"generic": {
			Vendor: "generic", Product: "Generic REST/Webhook", SourceSystem: "generic",
			DeviceKeyKind: KeyNone, // caller-defined id
			SupportedAuth: []AuthKind{AuthBasic, AuthAPIKey, AuthToken, AuthOAuth},
			PreferredAuth: AuthBasic,
			Webhook:       true, Poll: true,
			Streams:     []string{"events"},
			DefaultPoll: 5 * time.Minute,
		},
	}
}
