// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
)

const attrBlobConfirmed = `{"src":"10.20.30.40","dst":"52.216.100.6","headline":"h",
"attributed":{"kind":"cloud_lb_log"},"verdict":{"verdict_tier":"confirmed"},
"baseline_verdict":{"verdict_tier":"suspected"},"confidence_lifted":true,"capped":false,"cap_reason":""}`

// TestDecodePathAttributionObeysObjectCaps: a row written before RCA v3 E2 can carry
// a confirmed attribution on an object the engine capped to suspected for non-live
// data or no authoritative edge. The report applies those caps, and only those —
// the designed on-path lift on live data stays.
func TestDecodePathAttributionObeysObjectCaps(t *testing.T) {
	cases := []struct {
		name, em  string
		wantTier  string
		wantLift  bool
		wantInCap string
	}{
		{"lab data", `["data_class=lab: non-live evidence can support but never confirm a customer verdict (contract §1)"]`, "suspected", false, "data_class=lab"},
		{"no authoritative edge", `["no authoritative edge: this object is held together only by inferred (control-plane) relationships"]`, "suspected", false, "no authoritative edge"},
		{"other gaps keep the live lift", `["single modality","path hop 10.0.0.9 did not respond — unknown segment preserved, not bridged"]`, "confirmed", true, ""},
		{"no gaps keep the live lift", ``, "confirmed", true, ""},
		{"malformed evidence_missing keeps it", `not json`, "confirmed", true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pa := DecodePathAttribution(map[string]any{"attribution": attrBlobConfirmed, "evidence_missing": c.em})
			if pa == nil {
				t.Fatal("attribution must decode")
			}
			if pa.VerdictTier != c.wantTier || pa.ConfidenceLifted != c.wantLift {
				t.Fatalf("tier=%q lifted=%v, want %q %v", pa.VerdictTier, pa.ConfidenceLifted, c.wantTier, c.wantLift)
			}
			if c.wantInCap != "" && (!pa.Capped || !strings.Contains(pa.CapReason, c.wantInCap)) {
				t.Fatalf("cap reason must name the object cap: capped=%v %q", pa.Capped, pa.CapReason)
			}
			if c.wantInCap == "" && pa.Capped {
				t.Fatalf("no object cap applies, yet capped: %q", pa.CapReason)
			}
		})
	}
}

// TestCapToObjectCapsIsDowngradeOnlyAndIdempotent: never raises a tier, keeps an
// earlier span cap reason, and a second pass changes nothing.
func TestCapToObjectCapsIsDowngradeOnlyAndIdempotent(t *testing.T) {
	em := []string{"data_class=replay: non-live evidence"}
	sus := &PathAttribution{VerdictTier: "suspected", BaselineTier: "undetermined", ConfidenceLifted: true}
	capToObjectCaps(sus, em)
	if sus.VerdictTier != "suspected" || sus.Capped || !sus.ConfidenceLifted {
		t.Fatalf("a non-confirmed attribution must be unchanged: %+v", sus)
	}
	pa := &PathAttribution{VerdictTier: "confirmed", BaselineTier: "undetermined", ConfidenceLifted: true, Capped: true, CapReason: "span crosses an opaque segment"}
	capToObjectCaps(pa, em)
	if pa.VerdictTier != "suspected" || !pa.ConfidenceLifted {
		t.Fatalf("suspected over an undetermined baseline is still a lift: %+v", pa)
	}
	if pa.CapReason != "span crosses an opaque segment; data_class=replay: non-live evidence" {
		t.Fatalf("cap reason = %q", pa.CapReason)
	}
	tier, reason, lifted := pa.VerdictTier, pa.CapReason, pa.ConfidenceLifted
	capToObjectCaps(pa, em)
	if pa.VerdictTier != tier || pa.CapReason != reason || pa.ConfidenceLifted != lifted {
		t.Fatalf("second pass changed it: %+v", pa)
	}
	capToObjectCaps(nil, em) // nil-safe
}
