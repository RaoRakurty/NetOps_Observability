// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"netops/backend/notify"
)

// deviceUserNote is the ONLY way an account reaches outbound text (owner
// 2026-12-03): who did it stays in the product, behind its role gate.
const deviceUserNote = "by a device user — open Correlix for who"

// budgetFor is the tenant's hourly immediate-message budget, built full on
// first use. Critical may spend the reserve; warnings stop at it. Caller holds
// n.mu.
func (n *Notifier) budgetFor(tenant string) *notify.PushBudget {
	b, ok := n.budgets[tenant]
	if !ok {
		b = notify.NewPushBudget("secnotify-"+tenant, n.cfg.HourlyCap, n.cfg.CapReserve, n.d.Now)
		n.budgets[tenant] = b
	}
	return b
}

// advisoryMessageID is the stable id of one tenant's message for one advisory
// and observation type: re-sends for new devices and the final resolve all use
// it, so PagerDuty keeps ONE incident per (tenant, advisory, type).
func advisoryMessageID(tenant, groupKey, typ string) string {
	return "sna-" + shortHash(tenant, groupKey, typ)
}

func shortHash(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(h[:12])
}

// deviceLabel is how a message names a device: its name, else its id.
func deviceLabel(ep Episode) string {
	if ep.DeviceName != "" {
		return ep.DeviceName
	}
	return ep.DeviceID
}

// headline is the one-line description of an episode.
func (n *Notifier) headline(typ ObservationType, ep Episode) string {
	s := ep.Summary
	if s == "" {
		s = typ.Title
		if d := deviceLabel(ep); d != "" {
			s += " on " + d
		}
	}
	if ep.ByUser {
		s += " (" + deviceUserNote + ")"
	}
	return s
}

// listDevices names up to MaxListed devices, then a count.
func (n *Notifier) listDevices(eps []Episode) []string {
	seen := map[string]bool{}
	names := []string{}
	for _, e := range eps {
		d := deviceLabel(e)
		if d == "" {
			d = e.Subject
		}
		if !seen[d] {
			seen[d] = true
			names = append(names, d)
		}
	}
	sort.Strings(names)
	if len(names) > n.cfg.MaxListed {
		more := len(names) - n.cfg.MaxListed
		names = append(names[:n.cfg.MaxListed], fmt.Sprintf("… and %d more", more))
	}
	return names
}

// listDeviceEvidence names up to MaxListed devices, each with its first
// detail line when it has one (an advisory's "edge-1 runs 17.9.1 — vulnerable
// feature confirmed configured"), then a count.
func (n *Notifier) listDeviceEvidence(eps []Episode) []string {
	seen := map[string]bool{}
	lines := []string{}
	for _, e := range eps {
		d := deviceLabel(e)
		if d == "" {
			d = e.Subject
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		if len(e.Details) > 0 && strings.HasPrefix(e.Details[0], d) {
			d = e.Details[0]
		}
		lines = append(lines, d)
	}
	sort.Strings(lines)
	if len(lines) > n.cfg.MaxListed {
		more := len(lines) - n.cfg.MaxListed
		lines = append(lines[:n.cfg.MaxListed], fmt.Sprintf("… and %d more", more))
	}
	return lines
}

// compose builds the outbound message for an assembled group. Every string is
// redacted once more on the way out (the stored text already was).
func (n *Notifier) compose(tenant string, o *outgoing, sev string, now time.Time) Message {
	first := o.members[0]
	typ := n.types[first.Type]
	m := Message{Tenant: tenant, Kind: o.kind, Severity: sev, DeviceID: first.DeviceID, Type: first.Type, At: now}
	byUser := false
	for _, e := range o.members {
		byUser = byUser || e.ByUser
	}
	switch o.kind {
	case KindChange:
		m.ID = "snc-" + shortHash(tenant, o.key)
		m.Title = fmt.Sprintf("A configuration change on %s introduced %d security %s", deviceLabel(first), len(o.members), plural(len(o.members), "regression", "regressions"))
		for _, e := range o.members {
			line := n.types[e.Type].Title
			if len(e.Details) > 0 {
				line += ": " + strings.Join(e.Details, "; ")
			}
			m.Lines = append(m.Lines, line)
		}
		m.Summary = m.Title
	case KindAdvisory:
		m.ID = advisoryMessageID(tenant, o.key, first.Type)
		adv := strings.TrimPrefix(o.key, "advisory:")
		all := append(append([]Episode(nil), o.prior...), o.members...)
		devs := distinctDevices(all)
		m.Title = fmt.Sprintf("%s: %s affects %d %s", typ.Title, adv, devs, plural(devs, "device", "devices"))
		if len(o.prior) > 0 {
			fresh := distinctDevices(o.members)
			m.Title += fmt.Sprintf(" (%d new)", fresh)
		}
		if first.Summary != "" {
			m.Lines = append(m.Lines, first.Summary)
		}
		if len(o.prior) > 0 {
			m.Lines = append(m.Lines, "Newly affected: "+strings.Join(n.listDevices(o.members), ", "))
		}
		m.Lines = append(m.Lines, n.listDeviceEvidence(all)...)
		m.Summary = m.Title
	case KindFleet:
		m.ID = "snf-" + shortHash(tenant, o.key, now.Format(time.RFC3339Nano))
		devs := distinctDevices(o.members)
		m.Title = fmt.Sprintf("%s on %d devices", typ.Title, devs)
		m.Lines = n.listDevices(o.members)
		m.Summary = m.Title
	case KindLeftBehind:
		m.ID = "snl-" + first.ID[3:] + fmt.Sprintf("-%d", first.Opens)
		m.Title = "Left behind after the maintenance window: " + typ.Title
		m.Summary = "Still failing after the maintenance window closed: " + n.headline(typ, first)
		m.Lines = first.Details
	default:
		m.ID = "sns-" + first.ID[3:] + fmt.Sprintf("-%d", first.Opens)
		m.Title = typ.Title
		m.Summary = n.headline(typ, first)
		m.Lines = first.Details
	}
	if byUser && o.kind != KindSingle && o.kind != KindLeftBehind {
		m.Lines = append(m.Lines, "Made "+deviceUserNote+".")
	}
	m.Title = n.redact(m.Title, maxTextLen)
	m.Summary = n.redact(m.Summary, maxTextLen)
	lines := make([]string, 0, len(m.Lines))
	for _, l := range m.Lines {
		if s := n.redact(l, maxDetailLen); s != "" {
			lines = append(lines, s)
		}
	}
	m.Lines = lines
	return m
}

func plural(k int, one, many string) string {
	if k == 1 {
		return one
	}
	return many
}

// digestSlot is the most recent digest instant at or before now.
func (n *Notifier) digestSlot(now time.Time) time.Time {
	slot := time.Date(now.Year(), now.Month(), now.Day(), n.cfg.DigestHourUTC, 0, 0, 0, time.UTC)
	if now.Before(slot) {
		slot = slot.Add(-24 * time.Hour)
	}
	return slot
}

// digest sends the tenant's daily digest once per slot, and only when there is
// something new: queued digest items, cap overflow, an info observation that
// persisted PersistWindows digests, or one that spans FleetThreshold devices.
func (n *Notifier) digest(ctx context.Context, tenant string, now time.Time) error {
	slot := n.digestSlot(now)
	st, err := n.d.Store.TenantState(ctx, tenant)
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("tenant state: %w", err)
	}
	if !st.LastDigestAt.Before(slot) {
		return nil
	}
	if st.LastDigestAt.IsZero() {
		// A tenant's first sweep starts the daily rhythm at the most recent
		// slot instead of sending a digest at whatever time the api started.
		st.LastDigestAt = slot
		if err := n.d.Store.PutTenantState(ctx, tenant, st); err != nil {
			n.metrics.storeError()
			return fmt.Errorf("tenant state: %w", err)
		}
		return nil
	}
	queued, err := n.d.Store.List(ctx, tenant, false, Filter{PendingDigest: true, Limit: listLimit})
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("list digest: %w", err)
	}
	shownOpen, err := n.d.Store.List(ctx, tenant, false, Filter{State: StateOpen, Notified: []string{NoteShown}, Limit: listLimit})
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("list shown: %w", err)
	}
	// Info observations: persistent for PersistWindows digests, or fleet-wide.
	byType := map[string][]Episode{}
	fresh := map[string]bool{} // a type with a member no digest has carried yet
	var updates []Episode
	for _, e := range shownOpen {
		e.DigestWindows++
		alreadyDigested := !e.DigestedAt.IsZero() && !e.DigestedAt.Before(e.OpenedAt)
		if e.DigestWindows >= n.cfg.PersistWindows && !alreadyDigested {
			e.PendingDigest, e.DigestReason = true, DigestReasonPersistent
			queued = append(queued, e)
			continue
		}
		byType[e.Type] = append(byType[e.Type], e)
		fresh[e.Type] = fresh[e.Type] || !alreadyDigested
		updates = append(updates, e)
	}
	fleetTypes := []string{}
	for t, eps := range byType {
		if fresh[t] && distinctDevices(eps) >= n.cfg.FleetThreshold {
			fleetTypes = append(fleetTypes, t)
		}
	}
	sort.Strings(fleetTypes)
	inFleet := map[string]bool{}
	for _, t := range fleetTypes {
		inFleet[t] = true
	}

	if len(queued) > 0 || len(fleetTypes) > 0 {
		n.d.Delivery.Notice(tenant, n.composeDigest(tenant, queued, byType, fleetTypes, slot))
		n.metrics.message(KindDigest, SevInfo)
		for _, e := range queued {
			e.PendingDigest, e.DigestedAt = false, now
			if e.Notified == NoteDigest {
				e.Notified = NoteDigested
			}
			if err := n.put(ctx, tenant, e); err != nil {
				return err
			}
		}
		// Members of a fleet-wide line are carried: the same fleet is not
		// "new" tomorrow.
		for i := range updates {
			if inFleet[updates[i].Type] {
				updates[i].DigestedAt = now
			}
		}
	}
	for _, e := range updates {
		if err := n.put(ctx, tenant, e); err != nil {
			return err
		}
	}
	st.LastDigestAt = slot
	if err := n.d.Store.PutTenantState(ctx, tenant, st); err != nil {
		n.metrics.storeError()
		return fmt.Errorf("tenant state: %w", err)
	}
	return nil
}

// composeDigest renders one digest: a line per observation type with its
// count and devices, the cap overflow count, and fleet-wide info types.
func (n *Notifier) composeDigest(tenant string, queued []Episode, shownByType map[string][]Episode, fleetTypes []string, slot time.Time) Message {
	byType := map[string][]Episode{}
	overflow := 0
	order := []string{}
	for _, e := range queued {
		if _, ok := byType[e.Type]; !ok {
			order = append(order, e.Type)
		}
		byType[e.Type] = append(byType[e.Type], e)
		if e.DigestReason == DigestReasonCap {
			overflow++
		}
	}
	sort.Strings(order)
	lines := []string{}
	for _, t := range order {
		eps := byType[t]
		resolved := 0
		for _, e := range eps {
			// A one-shot event closes on a quiet timer, not a fix: it is
			// never "already resolved".
			if e.State == StateResolved && !n.types[t].Event {
				resolved++
			}
		}
		line := fmt.Sprintf("%s: %d — %s", n.types[t].Title, len(eps), strings.Join(n.listDevices(eps), ", "))
		if resolved > 0 {
			line += fmt.Sprintf(" (%d already resolved)", resolved)
		}
		lines = append(lines, n.redact(line, maxDetailLen))
	}
	for _, t := range fleetTypes {
		lines = append(lines, n.redact(fmt.Sprintf("%s: seen on %d devices", n.types[t].Title, distinctDevices(shownByType[t])), maxDetailLen))
	}
	if overflow > 0 {
		lines = append(lines, fmt.Sprintf("%d %s went over the hourly limit and %s listed here instead of being sent.",
			overflow, plural(overflow, "alert", "alerts"), plural(overflow, "is", "are")))
	}
	items := len(queued) + len(fleetTypes)
	title := fmt.Sprintf("Daily security digest: %d %s", items, plural(items, "item", "items"))
	return Message{
		ID: "snd-" + shortHash(tenant, slot.Format(time.RFC3339)), Tenant: tenant, Kind: KindDigest,
		Severity: SevInfo, Title: title, Summary: title, Lines: lines, At: slot,
	}
}
