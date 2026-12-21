// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"errors"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/chschema"
)

// TRACKER 555: the later read searches netops.corr_signals, which is kept
// chschema.CorrSignalsTTLDays. Past that edge an empty answer is not
// "nothing recovered": the evidence is gone, and every surface must say so.

var laterWindowEnd = time.Date(2026, 7, 12, 18, 10, 0, 0, time.UTC) // laterMeta's window_end

func laterExpiryEdge() time.Time {
	return laterWindowEnd.Add(time.Duration(chschema.CorrSignalsTTLDays)*24*time.Hour - LaterEvidenceMargin)
}

func TestLaterRecoveriesExpireAtTheRetentionEdge(t *testing.T) {
	edge := laterExpiryEdge()
	if LaterRecoveriesExpired(laterMeta(), edge.Add(-time.Second)) {
		t.Error("evidence a second inside the retention edge read as expired")
	}
	if !LaterRecoveriesExpired(laterMeta(), edge) {
		t.Error("evidence at the retention edge (TTL less the margin) must read as expired")
	}
	if !LaterRecoveriesExpired(laterMeta(), edge.AddDate(1, 0, 0)) {
		t.Error("year-old evidence read as present")
	}
	if LaterRecoveriesExpired(map[string]any{"window_end": "not a time"}, edge.AddDate(1, 0, 0)) {
		t.Error("an unreadable window end must not claim expiry (the query is not built either)")
	}
}

func TestReadLaterRecoveriesNeverQueriesExpiredEvidence(t *testing.T) {
	down := recDown("link_state_change", recA, "18:00:00")
	calls := 0
	read := func(string) ([]map[string]any, error) {
		calls++
		return []map[string]any{laterRow("link_state_change_clear", recA, "18:20:00", "{}")}, nil
	}
	docNow := time.Date(2026, 7, 12, 23, 0, 0, 0, time.UTC)

	later, res, err := ReadLaterRecoveries(laterMeta(), []map[string]any{down}, docNow, docNow, read)
	if err != nil || res != (LaterRead{}) || len(later) != 1 || calls != 1 {
		t.Fatalf("in retention: later=%d res=%+v err=%v calls=%d", len(later), res, err, calls)
	}

	// The document clock may be old (a pinned revision); expiry is judged at the read clock.
	later, res, err = ReadLaterRecoveries(laterMeta(), []map[string]any{down}, docNow, laterExpiryEdge(), read)
	if !errors.Is(err, ErrLaterEvidenceExpired) || !res.Expired || res.Unread || later != nil || calls != 1 {
		t.Fatalf("expired: later=%v res=%+v err=%v calls=%d", later, res, err, calls)
	}

	boom := errors.New("clickhouse down")
	_, res, err = ReadLaterRecoveries(laterMeta(), []map[string]any{down}, docNow, docNow,
		func(string) ([]map[string]any, error) { return nil, boom })
	if !errors.Is(err, boom) || !res.Unread || res.Expired {
		t.Fatalf("failed read: res=%+v err=%v", res, err)
	}

	// Nothing to look for is not expiry: a case with no fault reads nothing at any age.
	_, res, err = ReadLaterRecoveries(laterMeta(), nil, docNow, laterExpiryEdge().AddDate(1, 0, 0), read)
	if err != nil || res != (LaterRead{}) {
		t.Fatalf("no fault: res=%+v err=%v", res, err)
	}
}

func TestExpiredLaterEvidenceIsSaidNotReadAsSilence(t *testing.T) {
	sigs := []map[string]any{recDown("link_state_change", recA, "18:00:00"), recDown("link_state_change", recA, "18:10:00")}
	meta := laterMeta()
	meta["state"] = "closed"
	now := laterExpiryEdge().AddDate(0, 0, 10)
	rep := BuildReport(ReportInput{ID: "aaaaaaaa-0000-0000-0000-000000000002", Meta: meta,
		Signals: deepCopySignals(sigs), LaterRecoveriesExpired: true, Now: now})
	basis := rep.States.RecoveryBasis
	if rep.States.Incident == "recovered" || !strings.Contains(basis, "no longer kept") ||
		strings.Contains(basis, "no explicit recovery evidence was captured") || strings.Contains(basis, "could not be read") {
		t.Fatalf("expired later evidence must be named as expired: incident=%s basis=%q", rep.States.Incident, basis)
	}
	cr := CaseRecoveryOfRead(meta, deepCopySignals(sigs), nil, LaterRead{Expired: true}, now)
	if cr.RecoveryBasis != basis || cr.Recovery != rep.States.Recovery {
		t.Fatalf("time view and report disagree:\n view  %q %s\n report %q %s", cr.RecoveryBasis, cr.Recovery, basis, rep.States.Recovery)
	}
	// Expired and unread both outrank silence; expired names the reason.
	if (LaterRead{Unread: true, Expired: true}).note() != laterRecoveriesExpiredNote {
		t.Error("expired is the more specific reason and must win")
	}
}
