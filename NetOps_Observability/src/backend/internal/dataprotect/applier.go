// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package dataprotect

import (
	"encoding/json"
	"strings"
	"time"
)

// applier.go — is anything on the HOST enforcing the schedule stored here?
//
// The api runs in a container and cannot write the host crontab, so a daily
// backup turned on from this page is an INTENT until a host-side applier
// (scripts/stack-watchdog.sh, or the cron install.py offers as an opt-in step:
// scripts/backup-applier-tick.sh) reads it and installs the cron line. Before
// 2026-12-09 the page had no way to know whether such an applier existed, so
// "on" here could mean "on and running" or "on and nothing will ever run it" —
// and a fresh install, which installs no host cron by default, was always the
// second.
//
// The appliers now stamp a small heartbeat file on every run (every minute) in
// the api's /data mount. It carries a time and a closed state code, nothing
// else — no destination, no error text (an applier's output can echo the
// remote URL, which may carry a credential), so there is nothing in it to
// redact.

// applierHeartbeatStale is how old a heartbeat may be before the applier is
// considered gone. Both appliers run every minute; ten minutes rides out a
// reboot, a slow watchdog run and clock jitter without hiding a dead cron for
// long.
const applierHeartbeatStale = 10 * time.Minute

// Applier states, as the heartbeat file and this package spell them.
const (
	applierOK       = "ok"      // the stored intent is in force on the host
	applierFailed   = "failed"  // the applier ran and could NOT apply the intent
	applierAbsent   = "absent"  // no heartbeat file: nothing has ever run it
	applierStale    = "stale"   // a heartbeat, but older than applierHeartbeatStale
	applierGarbled  = "garbled" // a heartbeat file that does not parse
	applierUnknownS = "unknown" // a parseable heartbeat with a state we do not know
)

// applierHeartbeat is the file's shape (written by the host scripts).
type applierHeartbeat struct {
	At    string `json:"at"`    // RFC3339 UTC
	State string `json:"state"` // ok | failed
}

// applierState reads the heartbeat and returns one of the applier* codes.
func (s *Service) applierState() string {
	b, err := readReportFile(s.deps.ApplierHeartbeatPath)
	if err != nil {
		return applierAbsent
	}
	var hb applierHeartbeat
	if json.Unmarshal(b, &hb) != nil {
		return applierGarbled
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(hb.At))
	if err != nil {
		return applierGarbled
	}
	if s.now().Sub(at) > applierHeartbeatStale {
		return applierStale
	}
	switch strings.ToLower(strings.TrimSpace(hb.State)) {
	case applierOK:
		return applierOK
	case applierFailed:
		return applierFailed
	default:
		return applierUnknownS
	}
}

// bundleScheduleState is the schedule code every bundle-backed row shares: is
// the daily backup on, and if so is the host actually enforcing it; if off, was
// that a recorded decision.
func (s *Service) bundleScheduleState(cfg Config) string {
	if !cfg.ScheduleEnabled {
		if strings.TrimSpace(cfg.ScheduleDisabledBy) != "" {
			return ScheduleOffByChoice
		}
		return ScheduleOff
	}
	switch s.applierState() {
	case applierOK:
		return ScheduleOn
	case applierFailed:
		return ScheduleApplyFailed
	default:
		return ScheduleNotApplied
	}
}
