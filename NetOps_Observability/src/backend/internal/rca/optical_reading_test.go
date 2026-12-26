// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
)

// Low receive light is a reading, not a cause. The report gives the lane, the value and the
// limit the device stated, and never names a dirty connector, a fiber or a transceiver.
func TestLowLightIsReportedAsMeasured(t *testing.T) {
	obs := func(attrs, id, at string) map[string]any {
		return testSig("dom_rx_power_low", "device_telemetry", "leaf-1", "interface", "leaf-1:Et3", "warn", "2026-07-12 "+at, true,
			map[string]any{"signal_id": id, "attrs": attrs})
	}
	say := func(sigs ...map[string]any) (string, string) {
		b := BuildCaseBrief(ReportInput{Meta: testMeta("open", "suspected", "undetermined", nil), Signals: sigs, Now: rcaTestNow})
		return b.Headline.Text, allText(t, b)
	}
	stated := `{"interface":"Et3","lane":"2","rx_power_dbm":-14.2,"threshold_dbm":-11.9}`
	head, all := say(obs(stated, "a", "18:12:00"))
	if !strings.Contains(head, "lane 2 (-14.2 dBm, alarm threshold -11.9 dBm)") {
		t.Errorf("headline: %q", head)
	}
	for _, claim := range []string{"dirty", "contaminat", "defective", "damaged", "failed transceiver", "too long", "incorrect patch"} {
		if strings.Contains(strings.ToLower(all), claim) {
			t.Errorf("one low reading does not show %q: %s", claim, all)
		}
	}
	if head, _ = say(obs(`{"interface":"Et3"}`, "a", "18:12:00")); strings.ContainsAny(head, "()") || strings.Contains(head, "lane") {
		t.Errorf("the device stated no number: %q", head)
	}
	other := strings.NewReplacer(`"2"`, `"3"`, "-14.2", "-13.8").Replace(stated)
	if head, _ = say(obs(stated, "a", "18:12:00"), obs(other, "b", "18:12:00")); strings.Contains(head, "lane") {
		t.Errorf("two lanes, and the headline names one: %q", head)
	}
	if head, _ = say(obs(`{"interface":"Et3","lane":"<b>"}`, "a", "18:12:00")); strings.Contains(head, "<b>") {
		t.Errorf("a lane is a number: %q", head)
	}
}
