// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// The recovery of a failing check: which recovery answers which failure, and what the case
// may say afterwards. Owner approval 2026-12-26: missing measurements never mean recovery,
// and a check that passes never brings back the component that failed.

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/casebrief"
)

const crDay = "2026-07-12 "

// checkRow is one stored row of the TCP/443 check from fra-1 to 10.9.0.20.
func checkRow(kind, at string, attrs map[string]any) map[string]any {
	all := map[string]any{"probe_kind": "tcp", "target": "10.9.0.20:443", "site_id": "frankfurt"}
	maps.Copy(all, attrs)
	raw, _ := json.Marshal(all) //nolint:errchkjson // plain strings
	fault := kind == "probe_loss"
	sev := "info"
	if fault {
		sev = "high"
	}
	extra := map[string]any{"signal_id": kind + at, "attrs": string(raw), "observer_id": "fra-1"}
	if fault {
		extra["value"] = float64(100)
	}
	return testSig(kind, "active_probe", "fra-1", "path", "fra-1->10.9.0.20", sev, crDay+at, fault, extra)
}

func passed(at string, attrs map[string]any) map[string]any {
	all := map[string]any{"healthy_intervals": 3, "healthy_since": "2026-07-12T18:15:00+00:00"}
	maps.Copy(all, attrs)
	return checkRow(checkRecovered, at, all)
}

func webFailure(at string) map[string]any {
	raw := `{"raw_kind":"tcp","check_type":"tcp","target":"10.9.0.20:443","host":"10.9.0.20","site_id":"frankfurt"}`
	return testSig("synthetic_tcp_connect_fail", "active_probe", "fra-1", "app", "10.9.0.20", "high", crDay+at, true,
		map[string]any{"signal_id": "web" + at, "attrs": raw, "observer_id": "fra-1"})
}

func recoveryOf(sigs []map[string]any, later ...map[string]any) (RecoveryAssessment, casebrief.Brief) {
	meta := testMeta("closed", "suspected", "undetermined", nil)
	meta["window_end"] = crDay + "18:14:00"
	in := ReportInput{Meta: meta, Signals: sigs, LaterRecoveries: LaterRecoveries(asRows(later)), Now: rcaTestNow}
	return reconcileCaseRecovery(splitOf(in.Signals), in.LaterRecoveries, LaterRead{}, "closed").ra, BuildCaseBrief(in)
}

func splitOf(sigs []map[string]any) (rs recoverySplit) {
	for _, s := range sigs {
		rs.add(s)
	}
	return rs
}

// asRows is what ClickHouse returns for the later read: no observer, the time as seen_at.
func asRows(sigs []map[string]any) []map[string]any {
	var rows []map[string]any
	for _, s := range sigs {
		r := maps.Clone(s)
		r["seen_at"] = r["ts"]
		delete(r, "ts")
		delete(r, "observer_id")
		rows = append(rows, r)
	}
	return rows
}

func TestWhichRecoveryAnswersAFailedCheck(t *testing.T) {
	loss := checkRow("probe_loss", "18:12:00", nil)
	cases := []struct {
		name  string
		sigs  []map[string]any
		later map[string]any
		want  bool
	}{
		{"three healthy intervals of the same check", []map[string]any{loss}, passed("18:16:00", nil), true},
		{"the failed connection and the loss are one check", []map[string]any{loss, webFailure("18:12:00")}, passed("18:16:00", nil), true},
		{"another port", []map[string]any{loss}, passed("18:16:00", map[string]any{"target": "10.9.0.20:8443"}), false},
		{"another protocol", []map[string]any{loss}, passed("18:16:00", map[string]any{"probe_kind": "icmp"}), false},
		{"another site behind the same name", []map[string]any{loss}, passed("18:16:00", map[string]any{"site_id": "munich"}), false},
		{"another declared target at the same address", []map[string]any{checkRow("probe_loss", "18:12:00", map[string]any{"target_id": "t-1"})},
			passed("18:16:00", map[string]any{"target_id": "t-2"}), false},
		{"another network", []map[string]any{checkRow("probe_loss", "18:12:00", map[string]any{"seam_id": "vrf-pay"})},
			passed("18:16:00", map[string]any{"seam_id": "vrf-guest"}), false},
		{"the check reports again, which says nothing about its result", []map[string]any{loss},
			checkRow(checkMonitoringStatus, "18:16:00", map[string]any{"state": "available"}), false},
		{"the check went silent", []map[string]any{loss},
			checkRow(checkMonitoringStatus, "18:16:00", map[string]any{"state": "unavailable", "last_result": "2026-07-12T18:12:00+00:00"}), false},
		{"a failure that arrived late lies inside the healthy run", []map[string]any{loss, checkRow("probe_loss", "18:15:30", nil)},
			passed("18:16:00", nil), false},
	}
	for _, c := range cases {
		if ra, _ := recoveryOf(c.sigs, c.later); ra.Confirmed != c.want {
			t.Errorf("%s: recovered = %v, want %v (%s)", c.name, ra.Confirmed, c.want, ra.Service.Basis)
		}
	}
}

// Another vantage point has its own path entity, so its recovery is another path's.
func TestAnotherVantagePointDoesNotAnswer(t *testing.T) {
	other := passed("18:16:00", nil)
	other["entity_id"], other["observer_id"] = "muc-1->10.9.0.20", "muc-1"
	for _, fault := range []map[string]any{checkRow("probe_loss", "18:12:00", nil), webFailure("18:12:00")} {
		if ra, _ := recoveryOf([]map[string]any{fault}, other); ra.Confirmed {
			t.Errorf("%v: the recovery at muc-1 answered the failure at fra-1", fault["kind"])
		}
	}
}

func TestSlowAnswerAndCertificateHaveTheirOwnRecovery(t *testing.T) {
	for _, kind := range []string{"synthetic_http_latency_high", "synthetic_cert_expiring"} {
		f := webFailure("18:12:00")
		f["kind"] = kind
		if ra, _ := recoveryOf([]map[string]any{f}, passed("18:16:00", nil)); ra.Confirmed {
			t.Errorf("%s: a check that answers without loss does not end it", kind)
		}
	}
}

func TestLaterReadAsksForThePathOfAFailedWebCheck(t *testing.T) {
	meta := testMeta("closed", "suspected", "undetermined", nil)
	meta["window_end"] = crDay + "18:14:00"
	sql, ok := LaterRecoveryQuery(meta, []map[string]any{webFailure("18:12:00")}, time.Date(2026, 7, 12, 19, 0, 0, 0, time.UTC))
	if !ok || !strings.Contains(sql, "'fra-1->10.9.0.20'") {
		t.Errorf("the later read does not ask for the path of the check:\n%s", sql)
	}
}

func TestWhatTheCaseSaysAfterAFailedCheck(t *testing.T) {
	loss := checkRow("probe_loss", "18:12:00", nil)
	cases := []struct {
		name   string
		sigs   []map[string]any
		later  []map[string]any
		state  string
		want   []string
		forbid []string
	}{
		{"recovered", []map[string]any{loss}, []map[string]any{passed("18:16:00", nil)}, "recovered",
			[]string{"Recovered: the check passed 3 times in a row, the last time at 18:16"}, []string{"No result arrived"}},
		{"recovered after a gap", []map[string]any{loss},
			[]map[string]any{passed("18:16:00", map[string]any{"no_result_from": "2026-07-12T18:12:00+00:00", "no_result_to": "2026-07-12T18:15:00+00:00"})},
			"recovered", []string{"No result arrived between 18:12 UTC and 18:15 UTC"}, nil},
		{"keeps failing and recovering", []map[string]any{loss},
			[]map[string]any{passed("18:16:00", map[string]any{"flapping": "yes", "failures": 4, "failures_window_s": 1800})},
			"recovered", []string{"It failed 4 times in 30 minutes, so it may fail again."}, nil},
		{"stopped reporting", []map[string]any{loss},
			[]map[string]any{checkRow(checkMonitoringStatus, "18:16:00", map[string]any{"state": "unavailable", "last_result": "2026-07-12T18:12:00+00:00"})},
			"unknown", []string{"The check has sent no result since, so the present state is unknown."}, []string{"Recovered", "recovered"}},
		{"reports again and still fails", []map[string]any{loss},
			[]map[string]any{checkRow(checkMonitoringStatus, "18:16:00", map[string]any{"state": "unavailable", "last_result": "2026-07-12T18:12:00+00:00"}),
				checkRow(checkMonitoringStatus, "18:20:00", map[string]any{"state": "available", "last_result": "2026-07-12T18:20:00+00:00"})},
			"open", nil, []string{"present state is unknown", "ecovered:"}},
		{"failed again after a recovery", []map[string]any{loss, passed("18:16:00", nil), checkRow("probe_loss", "18:20:00", nil)}, nil,
			"failed_again", []string{"Failed again after a recovery at 12 Jul 18:16 UTC. Last failure at 18:20 UTC. The case closed with no later recovery recorded."}, []string{"Recovered:"}},
	}
	// The manager's summary agrees with the state line.
	managers := map[string]string{"stopped reporting": "The check has stopped reporting, so the present state is unknown.",
		"reports again and still fails": "No recovery has been recorded.", "failed again after a recovery": "It recovered and then failed again."}
	for _, c := range cases {
		_, b := recoveryOf(c.sigs, c.later...)
		said := ""
		for _, l := range b.Executive {
			said += l.Text + " "
		}
		if w := managers[c.name]; !strings.Contains(said, w) || w != "No recovery has been recorded." && strings.Contains(said, "No recovery has been recorded.") {
			t.Errorf("%s: the manager's summary says %q, want %q", c.name, said, w)
		}
		if b.Incident.State != c.state {
			t.Errorf("%s: state = %q, want %q", c.name, b.Incident.State, c.state)
		}
		all := allText(t, b)
		for _, w := range c.want {
			if !strings.Contains(b.Now.Text, w) {
				t.Errorf("%s: %q is not in %q", c.name, w, b.Now.Text)
			}
		}
		for _, w := range c.forbid {
			if strings.Contains(all, w) {
				t.Errorf("%s: %q must not be said: %s", c.name, w, b.Now.Text)
			}
		}
	}
}

func allText(t *testing.T, b casebrief.Brief) string {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The service works again and the link that failed does not: never one "recovered".
func TestServiceRestoredIsNotComponentRecovered(t *testing.T) {
	link := recDown("link_state_change", recA, "18:12:00")
	loss := checkRow("probe_loss", "18:12:10", nil)
	edge := map[string]any{"from_node": "path:fra-1->10.9.0.20:probe_loss", "to_node": "interface:" + recA + ":link_state_change",
		"relation": "same_path", "grounding_ref": "topology:r1"}
	build := func(extra ...map[string]any) (RecoveryAssessment, Report) {
		meta := testMeta("closed", "suspected", "undetermined", nil)
		in := ReportInput{ID: "corr-0000-1111-2222", Meta: meta, Signals: append([]map[string]any{link, loss, passed("18:16:00", nil)}, extra...),
			Edges: []map[string]any{edge}, Now: rcaTestNow}
		return reconcileCaseRecovery(splitOf(in.Signals), nil, LaterRead{}, "closed").ra, BuildReport(in)
	}

	ra, rep := build()
	if ra.Confirmed || rep.States.Recovery != "partial" || rep.States.Incident == "recovered" {
		t.Errorf("the link never came back: confirmed=%v recovery=%s incident=%s", ra.Confirmed, rep.States.Recovery, rep.States.Incident)
	}
	if rep.Claims.Service.State != ServiceRestored || rep.Claims.Recovery.State != RecoveryPartial {
		t.Errorf("service claim %+v, recovery claim %+v", rep.Claims.Service, rep.Claims.Recovery)
	}
	now := rep.Brief.Now.Text
	for _, w := range []string{"The TCP/443 check from fra-1 recovered at 12 Jul 18:16:00 UTC.", "The path in use now is not verified.", "Recovery of the ", "remains unverified"} {
		if !strings.Contains(now, w) {
			t.Errorf("%q is not in %q", w, now)
		}
	}
	if last := rep.Brief.Executive[len(rep.Brief.Executive)-1].Text; !strings.HasPrefix(last, "The service check recovered, but recovery of the fault itself is not verified.") {
		t.Errorf("the manager's summary says %q", last)
	}
	if n := rep.Brief; n.Incident.State != "partial" || strings.HasPrefix(n.Subject, "Recovered") {
		t.Errorf("state %q, subject %q", n.Incident.State, n.Subject)
	}

	ra, rep = build(recClear("link_state_change", recA, "18:15:00"))
	if !ra.Confirmed || rep.States.Incident != "recovered" || rep.Brief.Incident.State != "recovered" {
		t.Errorf("both came back: confirmed=%v incident=%s notice=%s", ra.Confirmed, rep.States.Incident, rep.Brief.Incident.State)
	}
}

// Only a later trace that reached the target around the failed device shows another path.
func TestAnotherPathIsStatedOnlyFromATrace(t *testing.T) {
	at := time.Date(2026, 7, 12, 18, 12, 0, 0, time.UTC)
	hops := func(names ...string) []MeasuredHop {
		var out []MeasuredHop
		for i, n := range names {
			out = append(out, MeasuredHop{TTL: i + 1, Name: n, Replied: n != ""})
		}
		return out
	}
	ra := RecoveryAssessment{openComponents: []*rcaFault{{label: "r1:Gi1", last: at}}}
	find := func(other *OtherPath) PathFinding {
		return PathFinding{Path: &MeasuredPath{SameService: true, Hops: hops("r0", "r1"), Other: other}}
	}
	if r := briefReroute(find(&OtherPath{Reached: true, ObservedAt: at.Add(time.Minute), Hops: hops("r0", "r2")}), ra); r == nil || r.Away != "r1" || r.Via != "r2" {
		t.Errorf("a later trace around r1 was not used: %+v", r)
	}
	for name, o := range map[string]*OtherPath{
		"no other trace":          nil,
		"the trace did not reach": {ObservedAt: at.Add(time.Minute), Hops: hops("r0", "r2")},
		"the trace is older":      {Reached: true, ObservedAt: at.Add(-time.Minute), Hops: hops("r0", "r2")},
		"r1 is on it":             {Reached: true, ObservedAt: at.Add(time.Minute), Hops: hops("r0", "r1")},
	} {
		if r := briefReroute(find(o), ra); r != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// The target answers a trace under its address, and usually has no name.
	toTarget := func(dst string, last MeasuredHop) PathFinding {
		f := find(&OtherPath{Reached: true, ObservedAt: at.Add(time.Minute), Hops: append(hops("r0", "r2"), last)})
		f.Path.Destination = dst
		return f
	}
	end := MeasuredHop{TTL: 3, Address: "10.9.0.20", Replied: true}
	if r := briefReroute(toTarget("10.9.0.20", end), ra); r == nil || r.Away != "r1" {
		t.Errorf("the unnamed target hid the other way: %+v", r)
	}
	if r := briefReroute(toTarget("10.9.0.21", end), ra); r != nil {
		t.Errorf("an unnamed device before the target may be r1: %+v", r)
	}
	failedTarget := toTarget("10.9.0.20", end)
	failedTarget.Path.Hops[1].Address = "10.9.0.20"
	if r := briefReroute(failedTarget, ra); r != nil {
		t.Errorf("no way leads around the target itself: %+v", r)
	}
	silent := &OtherPath{Reached: true, ObservedAt: at.Add(time.Minute), Hops: hops("r0", "", "r3")}
	if r := briefReroute(find(silent), ra); r != nil {
		t.Errorf("a hop that did not answer may be r1: %+v", r)
	}
}
