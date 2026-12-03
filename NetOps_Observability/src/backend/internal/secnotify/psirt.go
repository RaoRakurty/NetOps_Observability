// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

// psirt.go — the PSIRT producer (A5, owner policy 2026-12-03): the advisory
// match register's row changes become observations. A pure mapping onto
// Observe / Resolve / Retire; the composition root feeds it from the register's
// write hook (advmatch Deps.Observer), so this package never imports the
// advisory module.
//
// THE POLICY (owner 2026-12-03, clarified the same day): "critical" = vendor
// rating Critical, or CVSS ≥ 9.0, or CISA KEV — the register's own Critical
// flag, decided once in advmatch. A critical advisory that matches the
// SOFTWARE VERSION of a device the customer owns IS the critical alert; the
// feature check (when it can run) adds evidence, and only a check that
// positively proves the vulnerable feature absent keeps it off the push lanes.
//
//	critical + affected_exposure_not_checked .. psirt_advisory_exposed: CRITICAL, immediate, every
//	                                            configured lane ("version affected; feature not checked")
//	critical + affected_exposed ............... psirt_advisory_exposed: CRITICAL, every lane, with the
//	                                            evidence ("vulnerable feature confirmed configured").
//	                                            not checked → exposed for the SAME device is never a
//	                                            second page: the open episode gains the evidence
//	critical + affected_feature_not_configured  psirt_advisory_feature_absent: shown in Correlix and in
//	                                            the daily digest, never pushed; an open critical alert for
//	                                            the device is resolved (the check proved it safe). It
//	                                            becomes the CRITICAL alert again if the feature later
//	                                            becomes configured
//	non-critical, affected (any state) ........ psirt_advisory_new: ONE line per advisory in the daily
//	                                            digest, when the advisory is new to the workspace
//	not_affected (a fixed version) ............ resolves the device's alert (a "Resolved" message when
//	                                            one was sent)
//	unassessed (the version became unknown) ... nothing: unknown is not fixed
//	row removed (it never applied) ............ the device's alert closes silently
//
// DEDUP AND RE-NOTIFY: one episode per (tenant, advisory, device); one message
// per (tenant, advisory) listing its devices with their evidence. It is re-sent
// only when a NEW device joins it (an update to the same incident — including
// a device whose feature becomes configured), or when a vendor revision raises
// the advisory to critical (the digest line becomes an immediate message).
// Nothing else re-sends.
//
// Usernames: an advisory row carries none; every text still passes the
// notifier's redactor.

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Advisory observation types.
const (
	TypeAdvisoryExposed       = "psirt_advisory_exposed"
	TypeAdvisoryFeatureAbsent = "psirt_advisory_feature_absent"
	TypeAdvisoryNew           = "psirt_advisory_new"
)

// Register states, as advmatch spells them.
const (
	advExposed       = "affected_exposed"
	advNotConfigured = "affected_feature_not_configured"
	advNotChecked    = "affected_exposure_not_checked"
	advNotAffected   = "not_affected"
	advUnassessed    = "unassessed"
)

// AdvisoryRow is the part of a register row the producer needs. Tenant is the
// row's own (server-stamped) tenant.
type AdvisoryRow struct {
	Tenant     string
	DeviceID   string
	DeviceName string
	Source     string
	AdvisoryID string
	Title      string
	URL        string
	State      string
	Critical   bool
	KEV        bool
	CVSS       float64
	Severity   string
	Version    string
}

// AdvisoryChange is one register write: Before nil = a new row; After nil =
// the row was removed.
type AdvisoryChange struct {
	Before *AdvisoryRow
	After  *AdvisoryRow
	At     time.Time
}

func advisorySubject(r AdvisoryRow) string {
	return r.Source + "|" + r.AdvisoryID + "|" + r.DeviceID
}

func advAffected(s string) bool { return strings.HasPrefix(s, "affected_") }

// advisorySummary is the message's first line: the advisory's title, why it is
// critical, and its link.
func advisorySummary(r AdvisoryRow) string {
	var why []string
	if r.CVSS > 0 {
		why = append(why, fmt.Sprintf("CVSS %.1f", r.CVSS))
	}
	if r.KEV {
		why = append(why, "known exploited")
	}
	if strings.EqualFold(r.Severity, "critical") {
		why = append(why, "vendor rating Critical")
	}
	s := strings.TrimSpace(r.Title)
	if s == "" {
		s = r.AdvisoryID
	}
	if len(why) > 0 {
		s += " (" + strings.Join(why, ", ") + ")"
	}
	if u := strings.TrimSpace(r.URL); strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
		s += ". " + u
	}
	return s
}

// AdvisoryChanged maps one register write onto the notifier.
func (n *Notifier) AdvisoryChanged(ctx context.Context, c AdvisoryChange) error {
	if n == nil {
		return nil
	}
	at := c.At
	if c.After == nil {
		if c.Before == nil {
			return nil
		}
		return n.advisoryClose(ctx, *c.Before, at, false)
	}
	r := *c.After
	if r.DeviceID == "" || r.AdvisoryID == "" {
		return nil
	}
	if r.DeviceName == "" {
		r.DeviceName = n.deviceName(r.Tenant, r.DeviceID)
	}
	sub := advisorySubject(r)
	switch {
	case r.State == advNotAffected:
		return n.advisoryClose(ctx, r, at, true)
	case r.State == advUnassessed || !advAffected(r.State):
		return nil
	case !r.Critical:
		// Lowered below critical by a vendor revision: the critical alerts
		// close silently; the advisory is now a digest line.
		if err := n.retireAll(ctx, r.Tenant, sub, at, TypeAdvisoryExposed, TypeAdvisoryFeatureAbsent); err != nil {
			return err
		}
		if c.Before != nil && advAffected(c.Before.State) && !c.Before.Critical {
			return nil // already announced as new (or carried by a digest)
		}
		return n.Observe(ctx, Observation{
			Tenant: r.Tenant, Type: TypeAdvisoryNew, Subject: r.AdvisoryID,
			Summary: advisorySummary(r), Details: []string{"First matched on " + labelOf(r)}, At: at,
		})
	case r.State == advNotConfigured:
		// The check proved the feature absent: resolve the push alert, keep it
		// visible and in the digest.
		if err := n.Resolve(ctx, r.Tenant, TypeAdvisoryExposed, sub, at); err != nil {
			return err
		}
		return n.Observe(ctx, n.advisoryObservation(r, TypeAdvisoryFeatureAbsent, at))
	default: // affected_exposed, affected_exposure_not_checked
		if err := n.Retire(ctx, r.Tenant, TypeAdvisoryFeatureAbsent, sub, at); err != nil {
			return err
		}
		// An open episode for the device (not checked → exposed) gains the
		// evidence and sends nothing; a new one is the critical alert.
		return n.Observe(ctx, n.advisoryObservation(r, TypeAdvisoryExposed, at))
	}
}

func labelOf(r AdvisoryRow) string {
	if r.DeviceName != "" {
		return r.DeviceName
	}
	return r.DeviceID
}

func (n *Notifier) advisoryObservation(r AdvisoryRow, typ string, at time.Time) Observation {
	detail := labelOf(r)
	if r.Version != "" {
		detail += " runs " + r.Version
	}
	switch r.State {
	case advExposed:
		detail += " — vulnerable feature confirmed configured"
	case advNotChecked:
		detail += " — version affected; vulnerable feature not checked"
	case advNotConfigured:
		detail += " — vulnerable feature not configured"
	}
	return Observation{
		Tenant: r.Tenant, Type: typ, Subject: advisorySubject(r),
		DeviceID: r.DeviceID, DeviceName: r.DeviceName, Control: r.AdvisoryID,
		AdvisoryID: r.AdvisoryID, Summary: advisorySummary(r), Details: []string{detail}, At: at,
	}
}

// advisoryClose ends a device's advisory alerts: announced (a fixed version)
// or silent (the row was removed: it never applied).
func (n *Notifier) advisoryClose(ctx context.Context, r AdvisoryRow, at time.Time, announce bool) error {
	sub := advisorySubject(r)
	if announce {
		return n.resolveAll(ctx, r.Tenant, sub, at, TypeAdvisoryExposed, TypeAdvisoryFeatureAbsent)
	}
	return n.retireAll(ctx, r.Tenant, sub, at, TypeAdvisoryExposed, TypeAdvisoryFeatureAbsent)
}

func (n *Notifier) resolveAll(ctx context.Context, tenant, subject string, at time.Time, types ...string) error {
	for _, t := range types {
		if err := n.Resolve(ctx, tenant, t, subject, at); err != nil {
			return err
		}
	}
	return nil
}

func (n *Notifier) retireAll(ctx context.Context, tenant, subject string, at time.Time, types ...string) error {
	for _, t := range types {
		if err := n.Retire(ctx, tenant, t, subject, at); err != nil {
			return err
		}
	}
	return nil
}

// AdvisoryBackfill observes the CRITICAL affected rows a register already holds
// (the rows written before this producer existed, or while the api was down).
// Observe is idempotent for an open episode, so on a persistent store a
// restart re-sends nothing; callers run it only on a persistent store.
// Non-critical rows are not backfilled: the digest announces what is NEW.
func (n *Notifier) AdvisoryBackfill(ctx context.Context, rows []AdvisoryRow, at time.Time) error {
	if n == nil {
		return nil
	}
	for _, r := range rows {
		if !r.Critical || !advAffected(r.State) {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rr := r
		if err := n.AdvisoryChanged(ctx, AdvisoryChange{Before: &rr, After: &rr, At: at}); err != nil {
			return err
		}
	}
	return nil
}
