// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

import "strings"

// signature_routes.go: which words a matched signature gives the investigation
// chain (`verdict:phrase=`).
//
// Until 2026-12-24 the chain read the words of the signature's operator sentence.
// Rewording a sentence then moved or removed a next step without anyone choosing
// it, and some steps were accidents: "the ruleset link" sent a DNS fault to the
// interface check. The words now belong to the signature and not to its text.

var signatureRouteWords = map[string]string{
	"sig.ent.access.local-link-fault":                         "link interface",
	"sig.ent.access.admin-link-change-induced":                "link interface",
	"sig.ent.access.duplex-speed-mismatch":                    "link",
	"sig.ent.access.stp-loop-broadcast-storm":                 "stp mac",
	"sig.ent.access.stp-topology-change":                      "stp",
	"sig.ent.access.mac-flap":                                 "mac",
	"sig.ent.fabric.mac-mobility-storm":                       "mac",
	"sig.ent.middle-mile.gcp-proxy-arp-wrong-mac":             "mac",
	"sig.ent.middle-mile.lastmile-circuit-flap":               "interface handoff circuit",
	"sig.ent.middle-mile.private-interconnect-bgp-down":       "bgp prefix",
	"sig.ent.middle-mile.private-interconnect-missing-prefix": "prefix",
	"sig.ent.wan-edge.bgp-session-stuck":                      "bgp",
	"sig.ent.wan-edge.bgp-peer-flap":                          "bgp",
	"sig.ent.wan-edge.sdwan-control-connection-loss":          "link",
	"sig.ent.spdc.coherent-osnr-degradation":                  "link",
	"sig.ent.spdc.fec-masking-highspeed":                      "link",
	"sig.ent.spdc.osfp-incompatible-part":                     "link",
	"sig.ent.spdc.pcs-lane-deskew-failure":                    "link",
}

// routeWords is the text whose words may steer the chain: the table's words for a
// catalogue signature ("" when it names no layer), else the case title, which is
// all there is when no signature matched.
func routeWords(signature, title string) string {
	if signature = strings.TrimSpace(signature); strings.HasPrefix(signature, "sig.ent.") {
		return signatureRouteWords[signature]
	}
	return title
}
