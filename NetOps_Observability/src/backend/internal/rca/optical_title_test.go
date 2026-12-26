// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
)

// One low-light reading: the report names the reading, no cause, and does not offer
// the symptom as its own explanation (owner 2026-12-26).
func TestLowLightAloneNamesNoCause(t *testing.T) {
	const id = "sig.ent.spdc.optical-receive-degraded"
	meta := testMeta("open", "suspected", id, testHyp(id, 0.5, "suspected",
		[]string{"dom_rx_power_low"}, []string{"fec_corrected_rate_high|prefec_ber_rising"}, nil, "netops", false))
	rep := buildTestReport(t, meta, []map[string]any{
		testSig("dom_rx_power_low", "device_telemetry", "spine-2", "interface", "spine-2:Et49", "high", "2026-12-24 09:00:00", true, nil)})
	if strings.Contains(rep.Title, "possible") || !strings.Contains(strings.ToLower(rep.Title), "light") {
		t.Errorf("title = %q", rep.Title)
	}
	if rep.RootCause.PossibleCause != "" || rep.Claims.RootCause.State != CauseNotDetermined {
		t.Errorf("a cause is named: %q, %s", rep.RootCause.PossibleCause, rep.Claims.RootCause.State)
	}
}
