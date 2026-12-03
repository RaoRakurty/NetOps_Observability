// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package egress is the ONE outbound-network layer: every feature that opens
// a connection to the internet or to a customer integration (vendor advisory
// sources, the Iris model providers, cloud connectors, ITSM and notification
// channels, NMS controllers, the BGP registry fetchers) builds its HTTP
// transport here, so it works behind a customer's HTTPS proxy and/or a
// TLS-inspection gateway that re-signs certificates.
//
// Owner design, 2026-12-03 (lab: a Versa gateway re-signs every outbound
// certificate as "Versa Intermediate CA"; customers run their own).
//
// What it applies, on top of each caller's own protections:
//
//   - a proxy: the platform administrator's (Platform → Configuration →
//     Outbound network), else the installation's EGRESS_HTTPS_PROXY /
//     HTTPS_PROXY / NO_PROXY, else none. Loopback, single-label (compose
//     service) names and private-address literals always go direct;
//   - extra trust anchors: the inspection CA certificates the administrator
//     uploaded (or trusted from a Test connection), plus the installation's
//     OUTBOUND_HTTPS_CA_FILE, ADDED to the system pool — never replacing it.
//
// SECURITY PROPERTIES (each one is a test in this package):
//
//   - Certificate verification is never disabled. No code path here sets
//     InsecureSkipVerify, and there is no "insecure" switch; an untrusted
//     certificate is diagnosed (the presented chain is shown) and the
//     administrator decides, by fingerprint, whether to trust its issuer.
//   - The extra anchors reach OUTBOUND connections only. Internal service
//     mTLS (tlsconfig, internalca) builds its own pools from the mesh bundle
//     and never imports this package.
//   - A CA upload is validated: CERTIFICATE blocks only (a private key is
//     refused outright), each a CA (basicConstraints CA:TRUE), within its
//     validity window, the whole upload size-capped.
//   - Each caller keeps its own guard. The SSRF-guarded profile refuses a
//     non-public address after DNS on a direct dial, and screens the TARGET
//     host before a request is handed to the proxy (the proxy, not us,
//     resolves it); only the dial to the configured proxy itself is exempt.
//   - Live reload is bounded: a saved change builds a new snapshot; new
//     requests use it at once, idle connections of the old one are closed,
//     in-flight requests finish on the connection they have.
//
// TENANCY (CLAUDE.md §3a rule 3): platform-GLOBAL plumbing. One record, no
// tenant data, every route behind requirePlatformAdmin.
package egress
