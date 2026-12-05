// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"net/netip"
	"strings"
	"time"

	"netops/backend/internal/configstore"
	"netops/backend/internal/owner"
)

// hints.go — the PRODUCER side of Hint (Sync PR 2): a device that reports a
// configuration change gets an early sync check instead of waiting for its slot.
//
// The change-ledger bridge (internal/changeledger) already reads every
// device_config_change row of the signal store — SNMP config-change traps and
// the config syslog lines (CONFIG_I, UI_COMMIT_COMPLETED, …) — once per row,
// with the tenant the engine's verified_tenant adjudicated. HintChange is the
// hook it calls for each new row. It owns three decisions the scheduler's Hint
// does not make:
//
//   - IDENTITY. A signal's entity is the correlation engine's device entity,
//     which is the inventory device id when the engine's resolver knew the
//     device. When it did not, the row carries what the device called itself
//     (a hostname, or the address it sent from). The entity is canonicalised to
//     the inventory id against the ROW'S OWN TENANT'S eligible devices only —
//     exact id, then a unique hostname, then a unique management address. No
//     match, or two matches, is counted (unknown_device / ambiguous_device) and
//     dropped: a guessed device would spend a pull on the wrong box.
//   - TENANCY (§3a). The lookup set is Devices(tenant) — the same tenant-filtered
//     list the scheduler sweeps — so a row of tenant A can only ever name one of
//     tenant A's devices, whatever its entity text says. The platform realm is
//     not swept by sync at all, so its rows are ignored.
//   - FRESHNESS. The bridge re-reads a day of signals after an API restart. A
//     change older than HintMaxAge has long been covered by the device's regular
//     slot; it is counted (stale) rather than costing a burst of pulls at boot.
//
// Everything past that is Hint: debounced per device (Debounce, 45 s), bounded
// (maxPendingHints), counted in netops_config_sync_hints_total{source,outcome}.

// DefaultHintMaxAge is the oldest device change that still earns an early check.
// It matches the bridge's steady-state lookback, so every change a running bridge
// sees for the first time qualifies, and the startup re-read does not.
const DefaultHintMaxAge = 30 * time.Minute

// Hint outcomes decided before the scheduler sees the hint.
const (
	HintOutcomeStale     = "stale"
	HintOutcomeUnknown   = "unknown_device"
	HintOutcomeAmbiguous = "ambiguous_device"
	HintOutcomeIgnored   = "ignored"
	// HintOutcomeSelfEcho: the change was reported inside one of Correlix's own
	// sessions on the device (ownsessions.go) — our read, not an operator's change.
	HintOutcomeSelfEcho = "self_echo"
)

// platformRealm reports whether a tenant spelling is the platform's own realm
// (which the sync scheduler never sweeps — configBackupTenants drops it) or the
// "*" scope, which is not an owner at all.
func platformRealm(t string) bool {
	return owner.IsPlatform(t) || NormTenant(t) == "*"
}

// HintChange asks for an early check of the device a reported configuration
// change names. tenant is the signal's adjudicated tenant, entity its device
// entity, source the signal lane (trap, syslog), at the change's event time. It
// returns whether a new check was scheduled.
func (s *Syncer) HintChange(tenant, entity, source string, at time.Time) bool {
	if s == nil {
		return false
	}
	src := boundSource(source)
	m := s.eval.deps.SyncMetrics
	entity = strings.TrimSpace(entity)
	if entity == "" || platformRealm(tenant) {
		m.Hint(src, HintOutcomeIgnored)
		return false
	}
	maxAge := s.d.HintMaxAge
	if maxAge <= 0 {
		maxAge = DefaultHintMaxAge
	}
	if !at.IsZero() && s.now().Sub(at) > maxAge {
		m.Hint(src, HintOutcomeStale)
		return false
	}
	id, outcome := canonicalDevice(s.d.Devices(NormTenant(tenant)), tenant, entity)
	if outcome != "" {
		m.Hint(src, outcome)
		return false
	}
	if s.eval.own.echoes(stateKey{NormTenant(tenant), id}, at) {
		m.Hint(src, HintOutcomeSelfEcho)
		return false
	}
	return s.Hint(tenant, id, source)
}

// canonicalDevice maps a signal's device entity onto one inventory device id of
// the given tenant. The list is already tenant-filtered by the caller; the
// owner check here is defence in depth, so a mis-scoped lister still cannot
// route a hint across tenants. An empty outcome means matched.
func canonicalDevice(devs []configstore.Device, tenant, entity string) (string, string) {
	want := NormTenant(tenant)
	own := devs[:0:0]
	for _, d := range devs {
		if d.ID != "" && NormTenant(d.TenantID) == want {
			own = append(own, d)
		}
	}
	for _, d := range own {
		if d.ID == entity {
			return d.ID, ""
		}
	}
	if id, n := uniqueMatch(own, func(d configstore.Device) bool { return strings.EqualFold(d.Name, entity) }); n > 0 {
		return pick(id, n)
	}
	addr, err := netip.ParseAddr(entity)
	if err != nil {
		return "", HintOutcomeUnknown
	}
	addr = addr.Unmap()
	id, n := uniqueMatch(own, func(d configstore.Device) bool {
		a, err := netip.ParseAddr(strings.TrimSpace(d.Address))
		return err == nil && a.Unmap() == addr
	})
	if n == 0 {
		return "", HintOutcomeUnknown
	}
	return pick(id, n)
}

func uniqueMatch(devs []configstore.Device, match func(configstore.Device) bool) (string, int) {
	id, n := "", 0
	for _, d := range devs {
		if match(d) {
			id = d.ID
			n++
		}
	}
	return id, n
}

func pick(id string, n int) (string, string) {
	if n == 1 {
		return id, ""
	}
	return "", HintOutcomeAmbiguous
}
