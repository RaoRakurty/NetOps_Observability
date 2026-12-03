// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

// producers.go — the translations for the two producers that exist today. Each
// is a pure mapping onto Observe/Resolve; the composition root wires them.
//
//   - SYNC (internal/configdrift): a verdict TRANSITION to drifted opens
//     config_drift_from_golden (daily digest); back to in_sync, or the baseline
//     removed, resolves it. unknown is neither: "could not read" is not
//     "fixed", and not a new drift either.
//   - HARDENING (internal/seclane episodes, network-rule lane only): a failing
//     control opens hardening_control_failing with the RULE'S OWN severity
//     (critical → immediate critical, high → immediate warning, medium →
//     digest, low/info → shown); the episode's clear resolves it. Vendor
//     advisory verdicts are left to the PSIRT producer, so one advisory is never
//     announced twice.

import (
	"context"
	"strings"
	"time"
)

// Sync verdict states as configdrift spells them.
const (
	syncDrifted    = "drifted"
	syncInSync     = "in_sync"
	syncNoBaseline = "no_baseline"
)

// DriftTransition maps one sync verdict transition.
func (n *Notifier) DriftTransition(ctx context.Context, tenant, deviceID, from, to string, at time.Time) error {
	if n == nil || deviceID == "" || from == to {
		return nil
	}
	const typ = "config_drift_from_golden"
	switch to {
	case syncDrifted:
		return n.Observe(ctx, Observation{
			Tenant: tenant, Type: typ, Subject: deviceID, DeviceID: deviceID,
			DeviceName: n.deviceName(tenant, deviceID), At: at,
		})
	case syncInSync, syncNoBaseline:
		return n.Resolve(ctx, tenant, typ, deviceID, at)
	}
	return nil
}

// HardeningFinding is the part of a security-lane episode the notifier needs.
type HardeningFinding struct {
	Tenant    string
	EntityID  string
	ControlID string
	RuleID    string
	Severity  string // the rule's own: critical | high | medium | low | info
	At        time.Time
}

func hardeningSubject(entity, control string) string { return entity + "|" + control }

// HardeningFailing maps a failing hardening episode (appear or change).
func (n *Notifier) HardeningFailing(ctx context.Context, f HardeningFinding) error {
	if n == nil || f.EntityID == "" {
		return nil
	}
	control := firstNonBlank(f.ControlID, f.RuleID)
	if control == "" {
		return nil
	}
	name := n.deviceName(f.Tenant, f.EntityID)
	label := name
	if label == "" {
		label = f.EntityID
	}
	return n.Observe(ctx, Observation{
		Tenant: f.Tenant, Type: "hardening_control_failing", Subject: hardeningSubject(f.EntityID, control),
		DeviceID: f.EntityID, DeviceName: name, Control: control, Severity: f.Severity,
		Summary: "Hardening control " + control + " is failing on " + label, At: f.At,
	})
}

// HardeningCleared maps the clear of a hardening episode.
func (n *Notifier) HardeningCleared(ctx context.Context, f HardeningFinding) error {
	if n == nil || f.EntityID == "" {
		return nil
	}
	control := firstNonBlank(f.ControlID, f.RuleID)
	if control == "" {
		return nil
	}
	return n.Resolve(ctx, f.Tenant, "hardening_control_failing", hardeningSubject(f.EntityID, control), f.At)
}

func (n *Notifier) deviceName(tenant, id string) string {
	if n.d.DeviceName == nil {
		return ""
	}
	return clean(n.d.DeviceName(tenant, id), maxSubjectLen)
}

func firstNonBlank(xs ...string) string {
	for _, x := range xs {
		if s := strings.TrimSpace(x); s != "" {
			return s
		}
	}
	return ""
}

// HardeningRetired closes a hardening episode WITHOUT announcing a resolve:
// the lane pruned it because the device left the inventory, which is not a fix.
func (n *Notifier) HardeningRetired(ctx context.Context, f HardeningFinding) error {
	if n == nil || f.EntityID == "" {
		return nil
	}
	control := firstNonBlank(f.ControlID, f.RuleID)
	if control == "" {
		return nil
	}
	return n.Retire(ctx, f.Tenant, "hardening_control_failing", hardeningSubject(f.EntityID, control), f.At)
}

// Retire closes an open episode silently (no resolve message). For an
// observation that ended without being fixed (its subject is gone).
func (n *Notifier) Retire(ctx context.Context, tenant, typeID, subject string, at time.Time) error {
	if n == nil {
		return nil
	}
	t, ok := customerTenant(tenant)
	if !ok {
		return nil
	}
	if at.IsZero() {
		at = n.now()
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	n.mu.Lock()
	defer n.mu.Unlock()
	ep, found, err := n.d.Store.Get(ctx, t, false, EpisodeID(t, typeID, clean(subject, maxSubjectLen)))
	if err != nil {
		n.metrics.storeError()
		return err
	}
	if !found || ep.State != StateOpen {
		return nil
	}
	return n.closeEpisode(ctx, t, ep, at.UTC(), false)
}
