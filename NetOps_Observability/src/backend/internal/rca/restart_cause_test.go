// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
)

func linkFaultHyp() map[string]any {
	return map[string]any{"id": "sig.ent.access.local-link-fault", "title": "Local link fault", "confidence": 0.5, "coverage": 0.5, "confidence_label": "suspected",
		"satisfied": []string{"link_state_change"}, "missing": []string{"if_errors"}, "contradicted": false,
		"verdict": map[string]any{"verdict_tier": "suspected", "owner": "carrier", "first_steps": []string{"Check the cable of the port"}}}
}

// The tunnels of a router go down with it. They did not restart it.
func TestARestartIsNotCausedByItsOwnTunnels(t *testing.T) {
	restart := func(at string) map[string]any {
		return testSig(restartKind, "control_plane", "r-1", "device", "r-1", "high", "2026-07-12 18:00:"+at, true, nil)
	}
	tunnel := func(dev, at string) map[string]any {
		return testSig("link_state_change", "control_plane", dev, "interface", dev+":Tunnel1", "high", "2026-07-12 "+at, true, map[string]any{"attrs": `{"state":"down"}`})
	}
	meta := testMeta("closed", "suspected", "sig.ent.access.local-link-fault", linkFaultHyp())
	rep := buildTestReport(t, meta, []map[string]any{restart("00"), restart("00.250"), tunnel("r-1", "18:00:01")})
	if rep.RootCause.PossibleCause != "" || strings.Contains(strings.ToLower(rep.Title), "link fault") || !strings.Contains(rep.Title, "restarted") {
		t.Errorf("the restart is explained by its own effect: title %q, cause %q", rep.Title, rep.RootCause.PossibleCause)
	}
	for _, a := range rep.Actions {
		if strings.Contains(a.Action, "cable") {
			t.Errorf("a step for a ruled out cause: %s", a.Action)
		}
	}
	if len(rep.Ownership.Candidates) != 0 {
		t.Errorf("a ruled out cause names an owner: %+v", rep.Ownership.Candidates)
	}
	// Another device's fault, or one half an hour later, is not an effect of this restart.
	for name, other := range map[string]map[string]any{"another device": tunnel("r-2", "18:00:01"), "much later": tunnel("r-1", "18:31:00")} {
		if got := settleRestart(meta, []map[string]any{restart("00"), other}); asString(got["hypotheses"]) != asString(meta["hypotheses"]) {
			t.Errorf("%s: the explanation was ruled out", name)
		}
	}
}

// The CPU of a router returning to normal is not the end of its restart, and one controller
// session coming back is not the return of another.
func TestARecoveryAnswersOnlyItsOwnFault(t *testing.T) {
	const at = "2026-07-12 18:0"
	session := func(kind, peer, when string) map[string]any {
		return testSig(kind, "control_plane", "edge-1", "device", "edge-1", "warn", at+when, true, map[string]any{"attrs": `{"peer":"` + peer + `","peer_type":"vsmart(3)"}`})
	}
	const lost, back = "controller_control_connection_loss", "controller_control_connection_loss_clear"
	for _, c := range []struct {
		name   string
		faults []map[string]any
		clears []map[string]any
		want   string
	}{
		{"one of two sessions", []map[string]any{session(lost, "10.0.0.1", "0:00"), session(lost, "10.0.0.2", "0:00")}, []map[string]any{session(back, "10.0.0.1", "1:00")}, "partial"},
		{"both sessions", []map[string]any{session(lost, "10.0.0.1", "0:00"), session(lost, "10.0.0.2", "0:00")}, []map[string]any{session(back, "10.0.0.1", "1:00"), session(back, "10.0.0.2", "2:00")}, "explicitly_confirmed"},
		{"the CPU after a tunnel loss", []map[string]any{testSig("tunnel_down", "control_plane", "r-1", "device", "r-1", "high", at+"0:00", true, nil)},
			[]map[string]any{testSig("device_resource_anomaly_clear", "device_telemetry", "r-1", "device", "r-1", "info", at+"5:00", true, nil)}, "not_observed"},
	} {
		if got := ReconcileRecovery(c.faults, RecoveryEvidenceForIncident(c.faults, c.clears)).Component.State; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// The same device under two names, joined by its inventory record.
	faults := []map[string]any{session(lost, "10.0.0.1", "0:00")}
	trap := session(back, "10.0.0.1", "1:00")
	trap["entity_id"] = "Edge-1-old"
	ids := map[string]string{"edge-1": "e1", "edge-1-old": "e1"}
	if n := len(RecoveryEvidenceForIncident(faults, []map[string]any{trap})); n != 0 {
		t.Error("an unresolved name answered a fault")
	}
	if n := len(RecoveryEvidenceForIncident(withDeviceIDs(faults, ids), withDeviceIDs([]map[string]any{trap}, ids))); n != 1 {
		t.Error("the same inventory record did not answer its own fault")
	}
}

func TestStepsThatChangeTheNetwork(t *testing.T) {
	for step, want := range map[string]bool{
		"Dampen the session or pin the route if churn continues": true, "Shut the port": true, "Roll back the change": true,
		"Read the last reset reason": false, "Confirm the backup path carries traffic": false, "Compare the change with its record": false,
	} {
		if got := rcaStepChangesNetwork(step); got != want {
			t.Errorf("%q: %v, want %v", step, got, want)
		}
	}
}
