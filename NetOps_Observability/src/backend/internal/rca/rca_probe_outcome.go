// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"strings"
)

// rcaProbeClass is what one active-check result says (RCA v3 R5). A check that
// timed out or returned an error FAILED; one that measured more latency or
// some loss than usual is DEGRADED; anything else (a certificate nearing expiry,
// a kind this table does not know) is INFO and is never counted as either. The
// reports used to count every attached check signal as "failed", so a latency
// anomaly read as a failed check and as "complete synthetic path loss".
type rcaProbeClass int

const (
	rcaProbeInfo rcaProbeClass = iota
	rcaProbeDegraded
	rcaProbeFailed
)

// rcaProbeOutcome classifies one active-check result from its kind and, for
// loss, its measured value (percent). Loss is a failure only when it is total.
func rcaProbeOutcome(kind, metric string, value float64) rcaProbeClass {
	k, m := strings.ToLower(kind), strings.ToLower(metric)
	switch {
	case strings.Contains(k, "loss") || strings.Contains(m, "loss"):
		if value >= 100 {
			return rcaProbeFailed
		}
		return rcaProbeDegraded
	case containsAnyOf(k, "fail", "timeout", "5xx", "4xx", "expired", "unreachable", "refused"):
		return rcaProbeFailed
	case containsAnyOf(k, "rtt", "latency", "jitter", "pdv", "owd", "departure", "experience") ||
		containsAnyOf(m, "rtt", "latency", "jitter"):
		return rcaProbeDegraded
	}
	return rcaProbeInfo
}

// rcaProbeHTTPError reports a check result that carries an HTTP error status.
func rcaProbeHTTPError(kind string) bool {
	k := strings.ToLower(kind)
	return strings.Contains(k, "5xx") || strings.Contains(k, "4xx")
}

func containsAnyOf(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// trimFloat renders a measured value with one decimal and no trailing ".0",
// the same shape the report's impact table uses.
func trimFloat(v float64) string {
	return strings.TrimSuffix(fmt.Sprintf("%.1f", v), ".0")
}

// countOf is "1 failed result" / "3 failed results": digits, so it reads the
// same at the start of a sentence and inside one.
func countOf(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// rcaProbeCountBasis states the case's check results, failed and degraded apart.
func rcaProbeCountBasis(p *rcaProbeSummary) string {
	var parts []string
	if p.Failed > 0 {
		parts = append(parts, "Failed outright (timeout, connection, TLS, DNS or HTTP error): "+countOf(p.Failed, "check result")+".")
	}
	if p.Degraded > 0 {
		parts = append(parts, "Measured more latency or some loss than usual: "+countOf(p.Degraded, "check result")+".")
	}
	parts = append(parts, "Counted, never a rate: only check anomalies are recorded, not every run.")
	return strings.Join(parts, " ")
}
