// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// summary.go — the fleet-wide capture picture the Data Protection page needs.
//
// WHY IT EXISTS (2026-12-09). The coverage row for device configurations said
// "covered" with no date at all, because the manager kept counters and no
// timestamp, and the page rendered the missing date as a red "never". The
// version register already holds the answer — every capture, successful or not,
// is a row with its own captured_at (an unchanged capture re-stamps its row) —
// so the date is READ from it, not kept in memory where an api restart would
// wipe it. Tracker 247 asks the same question per device: a dead credential on
// a third of the fleet is invisible while the other two thirds keep succeeding,
// which is why the summary also counts devices whose NEWEST attempt failed.
//
// ISOLATION: this is a platform-GLOBAL aggregate (two timestamps and two
// counts, no device id, no tenant id, no configuration text). Its only caller
// is the Data Protection coverage table behind the platform-admin gate, so it
// reads cross-tenant on purpose — exactly what the backup posture of the
// installation is about.

// CaptureSummary is the newest successful and failed capture across the fleet,
// and how many devices are currently failing. Zero times mean "never".
type CaptureSummary struct {
	LastSuccess time.Time
	LastFailure time.Time
	// Devices is how many devices have at least one recorded attempt.
	Devices int
	// DevicesFailing is how many of those have a FAILED newest attempt.
	DevicesFailing int
}

// captureSummarizer is implemented by every shipped Store. It is a separate
// interface, not a Store method, so the many Store test doubles elsewhere in the
// tree do not each have to grow a method they never exercise.
type captureSummarizer interface {
	CaptureSummary(ctx context.Context) (CaptureSummary, error)
}

// CaptureSummary returns the fleet-wide capture picture. ok=false means the
// configured store cannot answer (a test double), which the caller reports as
// "not measured" — never as "never captured".
func (m *Manager) CaptureSummary(ctx context.Context) (CaptureSummary, bool, error) {
	if m == nil {
		return CaptureSummary{}, false, ErrDisabled
	}
	cs, ok := m.deps.Store.(captureSummarizer)
	if !ok {
		return CaptureSummary{}, false, nil
	}
	sum, err := cs.CaptureSummary(ctx)
	if err != nil {
		return CaptureSummary{}, false, err
	}
	return sum, true, nil
}

// CaptureSummary implements captureSummarizer over the file register.
func (s *FileStore) CaptureSummary(_ context.Context) (CaptureSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out CaptureSummary
	for _, rows := range s.rows {
		if len(rows) == 0 {
			continue
		}
		out.Devices++
		var newest Version
		for _, v := range rows {
			if newest.CapturedAt.IsZero() || v.CapturedAt.After(newest.CapturedAt) {
				newest = v
			}
			switch v.Status {
			case StatusOK:
				if v.CapturedAt.After(out.LastSuccess) {
					out.LastSuccess = v.CapturedAt
				}
			case StatusFailed:
				if v.CapturedAt.After(out.LastFailure) {
					out.LastFailure = v.CapturedAt
				}
			}
		}
		if newest.Status == StatusFailed {
			out.DevicesFailing++
		}
	}
	out.LastSuccess, out.LastFailure = out.LastSuccess.UTC(), out.LastFailure.UTC()
	return out, nil
}

// pgCaptureSummarySQL answers the whole summary in one statement. The newest
// row per device decides "failing"; ties on captured_at break towards a
// failure, so a device is never reported healthy on a coin toss.
const pgCaptureSummarySQL = `WITH newest AS (
    SELECT DISTINCT ON (tenant_id, device_id) status
      FROM config_backup_versions
     ORDER BY tenant_id, device_id, captured_at DESC, (status = $2) DESC
)
SELECT (SELECT max(captured_at) FROM config_backup_versions WHERE status = $1),
       (SELECT max(captured_at) FROM config_backup_versions WHERE status = $2),
       (SELECT count(*) FROM newest),
       (SELECT count(*) FROM newest WHERE status = $2)`

// CaptureSummary implements captureSummarizer over Postgres. It runs CROSS-
// tenant (see the isolation note at the top of this file).
func (p *pgStore) CaptureSummary(ctx context.Context) (CaptureSummary, error) {
	var (
		out              CaptureSummary
		lastOK, lastFail *time.Time
		devices, failing int64
	)
	err := p.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, pgCaptureSummarySQL, StatusOK, StatusFailed).
			Scan(&lastOK, &lastFail, &devices, &failing)
	})
	if err != nil {
		return CaptureSummary{}, err
	}
	if lastOK != nil {
		out.LastSuccess = lastOK.UTC()
	}
	if lastFail != nil {
		out.LastFailure = lastFail.UTC()
	}
	out.Devices, out.DevicesFailing = int(devices), int(failing)
	return out, nil
}
