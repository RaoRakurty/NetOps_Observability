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

// A hot transceiver with no error reading: "temperature high while errors rise" would claim
// errors that nobody recorded (owner prompt 2026-12-26, fix E).
func TestHotTransceiverAloneClaimsNoErrors(t *testing.T) {
	const id = "sig.ent.spdc.high-power-module-thermal-throttle"
	temp := testSig("dom_temperature_high", "device_telemetry", "leaf-9", "interface", "leaf-9:Et12", "high", "2026-12-24 09:00:00", true,
		map[string]any{"attrs": `{"temperature_c":78.2,"threshold_c":75}`})
	errs := testSig("fec_corrected_rate_high", "device_telemetry", "leaf-9", "interface", "leaf-9:Et12", "high", "2026-12-24 09:01:00", true, nil)
	report := func(satisfied, missing []string, sigs ...map[string]any) Report {
		h := testHyp(id, 0.5, "suspected", satisfied, missing, nil, "netops", false)
		return buildTestReport(t, testMeta("open", "suspected", id, h), sigs)
	}

	rep := report([]string{"dom_temperature_high"}, []string{"fec_corrected_rate_high|link_flap"}, temp)
	for _, l := range rep.Brief.Executive {
		if strings.Contains(l.Text, "errors") {
			t.Errorf("no error was read, the manager summary says %q", l.Text)
		}
	}
	if got := rep.Brief.Headline.Text; got != "Transceiver temperature is high on Et12 of leaf-9 (78.2 °C, alarm threshold 75 °C)" {
		t.Errorf("headline %q", got)
	}
	if rep.RootCause.PossibleCause != "" || rep.Claims.RootCause.State != CauseNotDetermined || rep.Claims.Headline.Line() != "Cause not determined" {
		t.Errorf("a cause is named: %q, %s, %q", rep.RootCause.PossibleCause, rep.Claims.RootCause.State, rep.Claims.Headline.Line())
	}
	if text := allText(t, rep.Brief); !strings.Contains(text, "78.2") || !strings.Contains(text, "75 °C") {
		t.Errorf("the reading and its limit are missing: %s", text)
	}
	page, err := RenderReportHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"while errors rise", "errors or link drops rise", "thermal throttle", "If the errors fall"} {
		if strings.Contains(string(page), bad) {
			t.Errorf("the document says %q with no error reading", bad)
		}
	}

	rep = report([]string{"dom_temperature_high", "fec_corrected_rate_high|link_flap"}, nil, temp, errs)
	if rep.RootCause.PossibleCause == "" || rep.Claims.RootCause.State != CausePossible {
		t.Errorf("with both readings the explanation is a possible cause, got %q", rep.RootCause.PossibleCause)
	}
}
