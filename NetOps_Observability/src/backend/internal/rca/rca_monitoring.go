// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_monitoring.go — RCA v3 R2b: the post-recovery monitoring window is judged
// from evidence, not from the clock. Before this, a window that had ended read
// "completed, no recurrence" whether or not the devices were still sending
// telemetry and whether or not anyone looked for the fault coming back.
//
// The report states "completed, no recurrence" only when BOTH hold:
//   - every faulted device answered its collectors for the whole window
//     (collector_target_up, read by the HTTP layer in the owner's scope), and
//   - a read of the owner's signals after the case found no anomaly of a
//     recovered fault coming back after its own recovery.
//
// Anything it cannot establish is said ("not verified", with the reason); a
// recurrence is said as one. Unknown is never counted as "no recurrence".

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"netops/backend/internal/noclabel"
	"netops/backend/internal/ticketing"
)

const (
	// monitoringSettle is how long after the window ends the check waits before
	// reading: the coverage read looks back 3 minutes per point and late
	// signals are still arriving.
	monitoringSettle = 5 * time.Minute
	// MonitoringMaxDevices bounds the coverage read.
	MonitoringMaxDevices = 50
	monitoringRows       = 500
	defaultMonitorWindow = 30 * time.Minute
)

// Monitoring outcomes (States.Monitoring).
const (
	MonitoringNotStarted   = "not_started"
	MonitoringActive       = "active"
	MonitoringCompleted    = "completed_no_recurrence"
	MonitoringRecurred     = "recurred"
	MonitoringNotVerified  = "not_verified"
	monitoringNotCheckedBy = "recurrence and telemetry coverage were not checked"
)

// MonitoringWindow is the post-recovery window for a policy: its flap
// suppression, else 30 minutes. One definition for the report and its reads.
func MonitoringWindow(pol ticketing.IncidentPolicy) time.Duration {
	if w := time.Duration(pol.SuppressFlappingSeconds) * time.Second; w > 0 {
		return w
	}
	return defaultMonitorWindow
}

// MonitoringPlan is what the HTTP layer must read to judge a case's monitoring
// window. It is derived from the same slice and later recoveries as the report.
type MonitoringPlan struct {
	// Due: the window (plus the settle margin) ended before the build clock.
	Due bool
	// Start is the incident's recovery time; Until = Start + window.
	Start, Until time.Time
	// Devices are the faulted devices as the case's signals name them (an id, a
	// hostname or an address: the caller resolves them in the owner's inventory).
	Devices []string
	// Unmapped are the recovered faults no device names (a path, an app, a
	// controller): no device telemetry can cover them.
	Unmapped []string

	tenant    string
	windowEnd time.Time
	now       time.Time
	labels    []string
}

// PlanMonitoring derives the monitoring check for a case. ok=false when the
// incident has not recovered (there is no window) or the window is not over.
func PlanMonitoring(meta map[string]any, signals, later []map[string]any, window time.Duration, now time.Time) (MonitoringPlan, bool) {
	dated, recoveries := caseRecoveryEvidence(signals, later)
	ra := ReconcileRecovery(dated, recoveries)
	if !ra.Confirmed {
		return MonitoringPlan{}, false
	}
	p := MonitoringPlan{Start: ra.At, Until: ra.At.Add(window), tenant: asString(meta["tenant_id"]), now: now}
	p.Due = !now.Before(p.Until.Add(monitoringSettle))
	if !p.Due {
		return p, false
	}
	p.windowEnd, _ = parseChTS(asString(meta["window_end"]))
	faults := rcaFaults(dated)
	seenDev, seenLabel, seenUnmapped := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, sig := range dated {
		f := rcaFaultOf(faults, sig)
		if f == nil {
			continue
		}
		if f.label != "" && !seenLabel[f.label] {
			seenLabel[f.label] = true
			p.labels = append(p.labels, f.label)
		}
		dev := topoCtxDeviceOf(asString(sig["entity_type"]), strings.TrimSpace(asString(sig["entity_id"])))
		switch {
		case dev != "" && !seenDev[dev]:
			seenDev[dev] = true
			p.Devices = append(p.Devices, dev)
		case dev == "" && !seenUnmapped[f.label]:
			seenUnmapped[f.label] = true
			p.Unmapped = append(p.Unmapped, monitoringName(f.label))
		}
	}
	sort.Strings(p.Devices)
	sort.Strings(p.Unmapped)
	sort.Strings(p.labels)
	return p, true
}

// RecurrenceQuery returns the ClickHouse read for anomalies on the case's own
// faulted entities from the end of its window to the end of the monitoring
// window, in the owner's tenant only, nothing ingested after the build clock.
// The rows feed only the monitoring check — never the case's faults.
func (p MonitoringPlan) RecurrenceQuery() (sql string, ok bool) {
	if !p.Due || len(p.labels) == 0 || p.windowEnd.IsZero() {
		return "", false
	}
	ids := make([]string, 0, len(p.labels))
	for i, id := range p.labels {
		if i == laterRecoveryEntities {
			break
		}
		ids = append(ids, chQuote(id))
	}
	from := p.windowEnd
	if p.Start.Before(from) {
		from = p.Start
	}
	at := func(t time.Time) string {
		return "toDateTime64(" + chQuote(t.UTC().Format("2006-01-02 15:04:05.000")) + ", 3, 'UTC')"
	}
	return `
SELECT kind, modality_class, entity_type, entity_id, severity, metric_name, attrs,
       formatDateTime(s.ts, '%Y-%m-%d %H:%i:%S', 'UTC') AS seen_at
  FROM netops.corr_signals AS s
 WHERE tenant_id = ` + chQuote(p.tenant) + `
   AND s.ts > ` + at(from) + ` AND s.ts <= ` + at(p.Until) + `
   AND ingest_ts <= ` + at(p.now) + `
   AND entity_id IN (` + strings.Join(ids, ", ") + `)
   AND NOT endsWith(kind, '_clear') AND severity != 'info'
 ORDER BY s.ts ASC, signal_id ASC
 LIMIT ` + fmt.Sprint(monitoringRows) + `
 FORMAT JSON`, true
}

// CoveragePoint is one evaluation of "did the device answer its collectors".
type CoveragePoint struct {
	At time.Time
	Up bool
}

// MonitoringEvidence is what the HTTP layer read for a MonitoringPlan.
type MonitoringEvidence struct {
	// Start and Until must be the plan's; Step is the coverage read's step.
	Start, Until time.Time
	Step         time.Duration
	// Coverage holds, per plan device name, the points read. A device with no
	// entry had no series at all.
	Coverage map[string][]CoveragePoint
	// Unresolved are plan devices that are not exactly one device of the owner.
	Unresolved []string
	// Capped is how many devices the coverage read left out (over the cap).
	Capped         int
	CoverageUnread bool
	// Recurrences are RecurrenceQuery's rows; RecurrenceUnread: that read failed.
	Recurrences      []map[string]any
	RecurrenceUnread bool
	// Unmapped is carried over from the plan.
	Unmapped []string
	// Devices is carried over from the plan.
	Devices []string
}

// assessMonitoring judges the window. recovered is the report's own recovery
// time; dated and recoveries are the report's own evidence.
func assessMonitoring(ev *MonitoringEvidence, recovered, until, now time.Time, dated, recoveries []map[string]any) (state, basis string) {
	if now.Before(until.Add(monitoringSettle)) {
		if now.Before(until) {
			return MonitoringActive, fmt.Sprintf("Monitoring for recurrence until %s.", FmtUTC(until))
		}
		return MonitoringActive, fmt.Sprintf("The monitoring window ended at %s; the check runs once late evidence has arrived.", FmtUTC(until))
	}
	if ev == nil {
		return MonitoringNotVerified, fmt.Sprintf("The monitoring window ended at %s; %s.", FmtUTC(until), monitoringNotCheckedBy)
	}
	if !ev.Start.Equal(recovered) || !ev.Until.Equal(until) {
		return MonitoringNotVerified, fmt.Sprintf("The monitoring window ended at %s; the check read a different window, so %s.", FmtUTC(until), monitoringNotCheckedBy)
	}

	// Recurrence first: it is the stronger statement and needs no coverage.
	faults := rcaFaults(dated)
	rcaMatchRecoveries(faults, recoveries)
	var reasons []string
	for _, row := range ev.Recurrences {
		sig := map[string]any{"ts": row["seen_at"]}
		for _, k := range []string{"kind", "modality_class", "entity_type", "entity_id", "severity", "metric_name", "attrs"} {
			sig[k] = row[k]
		}
		kind := asString(sig["kind"])
		if strings.HasSuffix(kind, "_clear") || rcaIsRecoveryStateSignal(sig) || rcaIsChangeKind(kind) {
			continue
		}
		t, ok := parseChTS(asString(sig["ts"]))
		f := rcaFaultOf(faults, sig)
		if !ok || f == nil || !f.recovered() || t.After(until) {
			continue
		}
		switch {
		case t.After(f.recoveredAt):
			return MonitoringRecurred, fmt.Sprintf("%s on %s recurred at %s, %s after it recovered.",
				noclabel.Kind(kind), monitoringName(f.label), FmtUTC(t), FmtDur(t.Sub(f.recoveredAt)))
		case t.Equal(f.recoveredAt):
			reasons = append(reasons, fmt.Sprintf("%s on %s was seen again at the same time it recovered, so their order is not established",
				noclabel.Kind(kind), monitoringName(f.label)))
		}
	}
	if ev.RecurrenceUnread {
		reasons = append(reasons, "recurrence could not be checked (the signal store could not be read)")
	}
	reasons = append(reasons, coverageGaps(ev, recovered, until)...)
	if len(reasons) > 0 {
		return MonitoringNotVerified, fmt.Sprintf("The monitoring window ended at %s, but it is not verified: %s.", FmtUTC(until), strings.Join(reasons, "; "))
	}
	return MonitoringCompleted, fmt.Sprintf("No recurrence through %s; %s answered %s collectors throughout the window.",
		FmtUTC(until), monitoringList(ev.Devices), map[bool]string{true: "its", false: "their"}[len(ev.Devices) == 1])
}

// coverageGaps says, per device, what the coverage read could not establish.
func coverageGaps(ev *MonitoringEvidence, from, until time.Time) []string {
	var out []string
	for _, u := range ev.Unmapped {
		out = append(out, "no device telemetry covers "+u)
	}
	if len(ev.Devices) == 0 && len(ev.Unmapped) == 0 {
		out = append(out, "no faulted device was named")
	}
	for _, d := range ev.Unresolved {
		out = append(out, fmt.Sprintf("%s is not one known device of this organization", monitoringName(d)))
	}
	if ev.Capped > 0 {
		out = append(out, fmt.Sprintf("the coverage check read %d of %d devices", len(ev.Devices)-ev.Capped, len(ev.Devices)))
	}
	if ev.CoverageUnread {
		return append(out, "device telemetry could not be read")
	}
	unresolved := map[string]bool{}
	for _, d := range ev.Unresolved {
		unresolved[d] = true
	}
	step := ev.Step
	if step <= 0 {
		step = time.Minute
	}
	for _, d := range ev.Devices {
		if unresolved[d] {
			continue
		}
		pts, ok := ev.Coverage[d]
		if !ok || len(pts) == 0 {
			out = append(out, fmt.Sprintf("no telemetry from %s during the window", monitoringName(d)))
			continue
		}
		sort.Slice(pts, func(i, j int) bool { return pts[i].At.Before(pts[j].At) })
		prev := from.Add(-step)
		reported := false
		for _, p := range pts {
			if !p.Up {
				out = append(out, fmt.Sprintf("%s stopped answering its collectors at %s", monitoringName(d), FmtUTC(p.At)))
				reported = true
				break
			}
			if p.At.Sub(prev) > step+time.Second {
				out = append(out, fmt.Sprintf("no telemetry from %s between %s and %s", monitoringName(d), FmtUTC(prev.Add(step)), FmtUTC(p.At)))
				reported = true
				break
			}
			prev = p.At
		}
		if !reported && until.Sub(prev) > step+time.Second {
			out = append(out, fmt.Sprintf("no telemetry from %s after %s", monitoringName(d), FmtUTC(prev)))
		}
	}
	return out
}

func monitoringName(s string) string {
	if s == "" {
		return "an unnamed entity"
	}
	return s
}

func monitoringList(xs []string) string {
	switch len(xs) {
	case 0:
		return "no device"
	case 1:
		return xs[0]
	case 2:
		return xs[0] + " and " + xs[1]
	}
	return fmt.Sprintf("%s, %s and %s", xs[0], xs[1], CountNoun(len(xs)-2, "other device"))
}

// caseRecoveryEvidence is the split every reader of a case's recovery uses:
// attached, non-clear observations are anomalies; clears, a status lane's "up"
// seen after the first anomaly, and the recoveries read after the window are
// recovery evidence, kept only when they answer one of the case's own faults.
func caseRecoveryEvidence(signals, later []map[string]any) (dated, recoveries []map[string]any) {
	var anomalous, clears, ups []map[string]any
	for _, sig := range signals {
		kind := fmt.Sprintf("%v", sig["kind"])
		switch {
		case rcaIsRecoveryStateSignal(sig):
			ups = append(ups, sig)
		case strings.HasSuffix(kind, "_clear"):
			clears = append(clears, sig)
		default:
			if attached, _ := sig["attached"].(bool); attached {
				anomalous = append(anomalous, sig)
			}
		}
	}
	dated = rcaDatedAnomalies(anomalous)
	var firstObs time.Time
	for _, sig := range dated {
		if t, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok && (firstObs.IsZero() || t.Before(firstObs)) {
			firstObs = t
		}
	}
	// A healthy assertion from before the fault proves nothing about it.
	for _, sig := range ups {
		if t, ok := parseChTS(fmt.Sprintf("%v", sig["ts"])); ok && !firstObs.IsZero() && t.After(firstObs) {
			clears = append(clears, sig)
		}
	}
	clears = append(clears, later...)
	return dated, RecoveryEvidenceForIncident(dated, clears)
}
