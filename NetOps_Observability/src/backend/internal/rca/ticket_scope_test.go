// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

// A ticket never says "no affected device" about a case whose scope names an
// object, whatever kind of object it is.
func TestTicketScopeCoversEveryAffectedObject(t *testing.T) {
	for _, bucket := range []string{"devices", "interfaces", "paths", "cloud_resources", "routing_sessions", "access_points",
		"radios", "bssids", "wlans", "wireless_controllers", "services", "apps", "segments", "prefixes", "sites"} {
		affected, err := json.Marshal(map[string][]string{bucket: {"object-1"}})
		if err != nil {
			t.Fatal(err)
		}
		meta := testMeta("open", "suspected", "", nil)
		meta["affected"] = string(affected)
		sig := testSig("bfd_down", "control_plane", "cedge-60", "interface", "cedge-60:Tu1", "crit", "2026-07-12 18:00:00", true, nil)
		rep := BuildReport(ReportInput{ID: "a4249340-0000-4000-8000-000000000000", Meta: meta, Signals: []map[string]any{sig},
			Policy: ticketing.DefaultIncidentPolicy("t1"), Now: time.Date(2026, 7, 12, 20, 0, 0, 0, time.UTC)})
		if strings.Contains(rep.Brief.Ticket.Text, "no affected") {
			t.Errorf("%s: %q", bucket, rep.Brief.Ticket.Text)
		}
	}
	// The control: a scope that names nothing is still held, and says so.
	devices, paths, ifaces, others := parseAffectedScope(map[string]any{"affected": `{"wireless_clients":["00:11:22:33:44:55"]}`})
	if len(devices)+len(paths)+len(ifaces)+len(others) != 0 {
		t.Error("a wireless client is personal data and never a ticket scope")
	}
}

// The sentence about confidence and the appendix count the same sources.
func TestConfidenceBasisUsesTheAccounting(t *testing.T) {
	for name, rep := range pathSampleReports(t) {
		a, err := rep.evidenceAccounting()
		if err != nil {
			t.Fatal(err)
		}
		if want := strings.ToLower(CountNoun(a.AnomalyObserverCount(), "source")); !strings.Contains(rep.States.ConfidenceBasis, want) {
			t.Errorf("%s: %q does not state %s", name, rep.States.ConfidenceBasis, want)
		}
	}
}
