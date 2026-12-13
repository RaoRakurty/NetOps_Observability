// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package dataprotect

import (
	"strings"
	"time"
)

// coverage_state.go — the closed state codes on every coverage row
// (copy_state, verify_state, schedule_state, where, components).
//
// WHY (owner, 2026-12-09: "Page has lots of drill failed and red text. Not sure
// how to read."). The page derived its colours from prose and from booleans
// that meant three things at once, so one deliberate decision — the bundle
// schedule left off — painted five rows red, a probe that could not run read as
// a failed restore, and a covered store with no recorded date read as "never".
// The server now DECIDES each state from the evidence it already holds and
// sends a code; the page owns the words and the colour. The prose fields stay,
// unchanged in meaning, for the detail disclosures and API readers.

// staleSlack is how far past its target a copy may drift before it is "stale".
// A nightly cron that lands a few minutes late is not stale; one that skipped a
// night is.
const staleSlack = 1.25

// applyStateCodes fills every state code on one row. It runs after the RPO
// objective is applied (the stale judgement falls back to it).
func (s *Service) applyStateCodes(row *EngineCoverage, cfg Config, run *FullBackupRun, drill *BackupDrillReport) {
	switch row.ID {
	case "system_bundle":
		row.ScheduleState = s.bundleScheduleState(cfg)
		row.Where = bundleWhere(cfg, run)
		row.Components = bundleComponents(run)
		row.CopyState = bundleCopyState(row, run, s.now())
		row.VerifyState, row.VerifyAt = bundleVerifyState(drill)
	case "postgres", "clickhouse", "victoriametrics", "secrets_tls":
		row.ScheduleState = s.bundleScheduleState(cfg)
		row.Where = bundleWhere(cfg, run)
		row.CopyState = rowCopyState(row, s.now())
		row.VerifyState, row.VerifyAt = legVerifyState(drill, drillLegFor(row.ID))
	}
	if row.ScheduleState == ScheduleOffByChoice {
		row.ScheduleOffBy = cfg.ScheduleDisabledBy
		row.ScheduleOffReason = cfg.ScheduleDisabledReason
		if !cfg.ScheduleDisabledAt.IsZero() {
			row.ScheduleOffAt = cfg.ScheduleDisabledAt.UTC().Format(time.RFC3339)
		}
	}
}

// drillLegFor maps a coverage row to its leg in the bundle restore drill.
func drillLegFor(id string) string {
	switch id {
	case "postgres":
		return DrillLegPostgres
	case "clickhouse":
		return DrillLegClickHouse
	case "victoriametrics":
		return DrillLegVictoriaMetrics
	default:
		return DrillLegSealedMaterial
	}
}

// staleAfterHours is the age past which a good copy is stale: the schedule's
// own cadence when one is in force, else the declared objective, never less
// than a day (the custody material's 0h objective is about CONTENT, not age).
func staleAfterHours(row *EngineCoverage, factor float64) float64 {
	base := 0.0
	switch {
	case row.RPOTargetHours != nil:
		base = *row.RPOTargetHours
	case row.RPOObjectiveHours != nil:
		base = *row.RPOObjectiveHours
	}
	if base <= 0 {
		base = 24
	}
	return base * factor
}

// parseRFC3339 is a nil-safe stamp reader.
func parseRFC3339(v string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(v))
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// isFailedResult reports the attempt words that mean "this attempt produced no
// copy at all".
func isFailedResult(r string) bool {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "failed", "fail", "error", "incompatible":
		return true
	}
	return false
}

// rowCopyState judges a row from the facts it already carries: its newest
// SUCCESS, its newest attempt, and the target. The newest attempt wins when it
// is newer than the last success and produced nothing (or only part).
func rowCopyState(row *EngineCoverage, now time.Time) string {
	if row.Covered == CoverageNotApplicable {
		return CopyNotApplicable
	}
	success, hasSuccess := parseRFC3339(row.LastSuccessAt)
	if row.LastAttempt != nil {
		attemptAt, ok := parseRFC3339(row.LastAttempt.At)
		newer := !hasSuccess || (ok && attemptAt.After(success))
		if newer {
			switch r := strings.ToLower(strings.TrimSpace(row.LastAttempt.Result)); {
			case r == "partial":
				return CopyPartial
			case isFailedResult(r):
				return CopyFailed
			}
		}
	}
	if !hasSuccess {
		if row.Covered == CoverageUnknown {
			return CopyUnknown
		}
		return CopyNever
	}
	factor := staleSlack
	if row.ID == "device_configs" {
		// Full jitter: each capture lands anywhere inside its interval, so two
		// consecutive ones can sit almost two intervals apart without a miss.
		factor = 2
	}
	if now.Sub(success).Hours() > staleAfterHours(row, factor) {
		return CopyStale
	}
	return CopyOK
}

// bundleCopyState is rowCopyState plus one rule: a bundle that succeeded with a
// store inside it partial, failed or skipped is a PARTIAL copy, not a whole one
// (tracker 225d: ClickHouse tables over the size ceiling ship as schema only).
func bundleCopyState(row *EngineCoverage, run *FullBackupRun, now time.Time) string {
	st := rowCopyState(row, now)
	if st != CopyOK && st != CopyStale {
		return st
	}
	for _, c := range bundleComponents(run) {
		switch c.State {
		case ComponentPartial, ComponentFailed, ComponentSkipped:
			return CopyPartial
		}
	}
	return st
}

// bundleComponentKeys is the fixed chip order: coverage-row id → the key the
// bundle report uses for that store.
var bundleComponentKeys = []struct{ id, key string }{
	{"postgres", "postgres"},
	{"clickhouse", "clickhouse"},
	{"victoriametrics", "victoriametrics"},
	{"secrets_tls", "sealed_material"},
}

// bundleComponents is each store's verdict inside the newest bundle run.
func bundleComponents(run *FullBackupRun) []CoverageComponent {
	out := make([]CoverageComponent, 0, len(bundleComponentKeys))
	for _, k := range bundleComponentKeys {
		state := ComponentNever
		if run != nil {
			v, reported := run.componentVerdict(k.key)
			switch {
			case !reported:
				state = ComponentUnknown
			case v == "pass":
				state = ComponentOK
			case v == "partial":
				state = ComponentPartial
			case v == "fail":
				state = ComponentFailed
			case v == "skip":
				state = ComponentSkipped
			default:
				state = ComponentUnknown
			}
		}
		out = append(out, CoverageComponent{ID: k.id, State: state})
	}
	return out
}

// bundleWhere is where the newest bundle artifact lives.
func bundleWhere(cfg Config, run *FullBackupRun) string {
	configured := strings.TrimSpace(cfg.RemoteURL) != ""
	switch {
	case run == nil:
		if configured {
			return WhereOffHostPending
		}
		return WhereNone
	case run.Remote == nil || !run.Remote.Configured:
		if configured {
			return WhereOffHostPending
		}
		return WhereThisHost
	case !run.Pushed():
		return WhereThisHost
	case strings.TrimSpace(run.Remote.VerifiedAt) == "":
		return WhereOffHost
	default:
		return WhereOffHostVerified
	}
}

// bundleVerifyState is the bundle restore drill's overall verdict.
func bundleVerifyState(drill *BackupDrillReport) (string, string) {
	if drill == nil {
		return VerifyNever, ""
	}
	if strings.EqualFold(strings.TrimSpace(drill.Result), DrillPass) {
		return VerifyPass, drill.Ended
	}
	return VerifyFail, drill.Ended
}

// legVerifyState is one store's leg in the bundle restore drill. A SKIPPED leg
// ran nothing, so it is could_not_run — never a failure, never a pass.
func legVerifyState(drill *BackupDrillReport, leg string) (string, string) {
	if drill == nil {
		return VerifyNever, ""
	}
	l, ok := drill.drillLeg(leg)
	switch {
	case !ok:
		return VerifyNever, ""
	case l.Result == DrillPass:
		return VerifyPass, drill.Ended
	case l.Result == DrillFail:
		return VerifyFail, drill.Ended
	default:
		return VerifyCouldNotRun, drill.Ended
	}
}

// probeVerifyState maps the OpenSearch probe's verdict to the verify code.
func probeVerifyState(v snapshotVerdict) string {
	switch v.outcome() {
	case VerifyOutcomePass:
		return VerifyPass
	case VerifyOutcomeCouldNotRun:
		return VerifyCouldNotRun
	case VerifyOutcomeNotComparable:
		return VerifyNotComparable
	default:
		return VerifyFail
	}
}
