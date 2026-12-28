// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alerts

import "testing"

// The BGP summary names a VRF only when the peer has one (vmalert renders the
// conditional natively; the in-API engine must say the same sentence).
func TestRenderSummaryConditionalLabel(t *testing.T) {
	tmpl := "{{ $labels.device }} BGP peer {{ $labels.peer }}{{ if $labels.vrf }} in {{ $labels.vrf }}{{ end }} not established"
	if got := renderSummary(tmpl, map[string]string{"device": "pe1", "peer": "10.0.0.2", "vrf": "CUST-A"}, 3); got != "pe1 BGP peer 10.0.0.2 in CUST-A not established" {
		t.Errorf("vrf peer: %q", got)
	}
	if got := renderSummary(tmpl, map[string]string{"device": "pe1", "peer": "192.0.2.1"}, 1); got != "pe1 BGP peer 192.0.2.1 not established" {
		t.Errorf("global peer: %q", got)
	}
}

// The value of an alert reads like a measurement, and the filters the rules use are applied: a
// certificate "expires in 432000" and memory at "0.0412" told the reader nothing.
func TestSummaryValues(t *testing.T) {
	for _, c := range []struct {
		tmpl  string
		value float64
		want  string
	}{
		{"jitter {{ $value }}ms", 47.2941176471, "jitter 47.3ms"},
		{"loss {{ $value }}%", 22.8291344538, "loss 22.8%"},
		{"loss {{ $value }}%", 0.0412345, "loss 0.0412%"},
		{"{{ $value }} transitions", 5, "5 transitions"},
		{"{{ $value }} documents", 1234567, "1234567 documents"},
		{"uptime {{ $value }} cs", 1234.4, "uptime 1234 cs"},
		{"Rx {{ $value }}dBm", -14.26, "Rx -14.3dBm"},
		{"memory {{ $value | humanizePercentage }}", 0.0412, "memory 4.12%"},
		{"expires in {{ $value | humanizeDuration }}.", 5*86400 + 3*3600, "expires in 5d 3h."},
		{"waited {{ $value | humanizeDuration }}", 3 * 3600, "waited 3h 0m"},
		{"waited {{ $value | humanizeDuration }}", 90, "waited 1m"},
		{"waited {{ $value | humanizeDuration }}", 42, "waited 42s"},
		{`failing at {{ $value | printf "%.2f" }}/s`, 0.5, "failing at 0.50/s"},
		{`rejected {{ $value | printf "%.0f" }} peers`, 3.4, "rejected 3 peers"},
	} {
		if got := renderSummary(c.tmpl, nil, c.value); got != c.want {
			t.Errorf("%s with %v: %q, want %q", c.tmpl, c.value, got, c.want)
		}
	}
}
