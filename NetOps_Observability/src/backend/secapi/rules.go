// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secapi

// rules.go — the DETECTION CATALOG the Security page lists and a tenant
// enables/disables. It is assembled from the shipped rule registries
// (internal/hardening, internal/advisory) rather than
// duplicated, so a rule that ships is a rule that is listed: a hand-maintained
// second list is how a detection silently disappears from the UI while still
// firing (or, worse, appears in the UI while not existing).
//
// `enabled` is per-TENANT state (migration 0037, tenant_iso FORCE-RLS) and
// defaults to TRUE when no row exists: the catalog ships on. That default is
// deliberate and is the §5g honesty rule again — "no row" must not mean "not
// assessed", because an operator reading a clean page would have no way to tell
// the difference between "nothing is wrong" and "nothing ran".
//
// The `threat` family (internal/threatlane's flow and device-log detections)
// was removed on 2026-12-02 (owner decision, INVARIANTS §42). A tenant's stored
// override for one of its ids is ignored by Apply (a retired rule never
// resurrects as a phantom entry) and refused on write (CatalogIDs).

import (
	"sort"

	"netops/backend/internal/advisory"
	"netops/backend/internal/hardening"
)

// Rule families — the lane a catalog entry belongs to.
const (
	FamilyHardening = "hardening" // config-posture rules (internal/hardening)
	FamilyExposure  = "exposure"  // seam-aware management-service exposure probes
	FamilyAdvisory  = "advisory"  // vendor advisory / PSIRT providers
)

// FidelityHigh is the fidelity of every shipped rule. Fidelity is a PROPERTY OF
// THE DETECTION, not a tunable: a deterministic match on a config line, a seam
// or an advisory version constraint is high fidelity. The only medium-fidelity
// rules — the statistical flow detections — left with the threat family
// (2026-12-02); the field stays on the wire so the page's shape is unchanged.
const FidelityHigh = "high"

// Rule is one catalog entry as the API serves it.
type Rule struct {
	RuleID    string `json:"rule_id"`
	Family    string `json:"family"`
	Enabled   bool   `json:"enabled"`
	Fidelity  string `json:"fidelity"`
	SeamAware bool   `json:"seam_aware"`
}

// Catalog builds the full, deterministically ordered rule catalog with every
// entry ENABLED — the shipped default. Apply(states) then overlays a tenant's
// stored overrides. It is pure and allocates fresh (no package-level mutable
// state, §5).
func Catalog() []Rule {
	out := make([]Rule, 0, 64)

	// No DialectPacks: this reads the vendor-neutral CONCEPTS (id, family,
	// fidelity), which are Apache-2.0 core and identical whichever dialects are
	// installed. A pack only supplies per-vendor DETECTION, which nothing here
	// looks at — so secapi never needs to know a commercial package exists.
	hc := hardening.DefaultCatalog()
	for _, r := range hc.Rules() {
		out = append(out, Rule{
			RuleID:   r.ID,
			Family:   FamilyHardening,
			Enabled:  true,
			Fidelity: FidelityHigh, // a config line either matches or it does not
			// Hardening rules reason about the config alone; the seam-aware
			// half of the catalog is the exposure probes below.
			SeamAware: false,
		})
	}
	for _, p := range hc.Probes() {
		out = append(out, Rule{
			RuleID:   p.ID,
			Family:   FamilyExposure,
			Enabled:  true,
			Fidelity: FidelityHigh,
			// The §5e differentiator: the same enabled service is critical on
			// an untrusted seam and informational behind an ACL, so the verdict
			// is a function of the SEAM MODEL, not the config.
			SeamAware: true,
		})
	}

	// The advisory lane has no hand-authored rule list: its "rules" are the
	// swappable VendorAdvisoryProvider identities (§5h), and enabling/disabling
	// one is enabling/disabling that provider's findings for the tenant. They
	// are listed under their provider ids so the toggle addresses something
	// real rather than a synthetic label.
	for _, src := range []string{advisory.SourceOfflineFeed, advisory.SourceCiscoOpenVuln} {
		out = append(out, Rule{
			RuleID: src, Family: FamilyAdvisory, Enabled: true,
			// A CVE either applies to the running version or it does not — the
			// version constraint is an exact, replayable match.
			Fidelity: FidelityHigh,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// CatalogIDs is the set of rule ids the catalog knows, used to REFUSE a write
// naming a rule that does not exist. Storing state for an unknown id would
// create a row nothing ever reads and let a caller grow the table without
// bound — both of which a closed vocabulary prevents.
func CatalogIDs() map[string]bool {
	ids := map[string]bool{}
	for _, r := range Catalog() {
		ids[r.RuleID] = true
	}
	return ids
}

// Apply overlays a tenant's stored enable/disable overrides onto the shipped
// catalog. An id in `states` that is not in the catalog is IGNORED (a rule
// retired since the row was written must not resurrect as a phantom entry).
func Apply(catalog []Rule, states map[string]bool) []Rule {
	out := make([]Rule, len(catalog))
	copy(out, catalog)
	for i := range out {
		if enabled, ok := states[out[i].RuleID]; ok {
			out[i].Enabled = enabled
		}
	}
	return out
}

// SecuritySignalKinds is the engine-facing signal-kind vocabulary the security
// lane emits — the discriminator an Exposure Story query filters correlated
// evidence on.
//
// They are string LITERALS rather than an import of internal/secbus on purpose:
// that package's own contract is that it is a LEAF producer nothing in the core
// imports, and a read API must not be the thing that breaks it.
// rules_contract_test.go pins this list equal to secbus.Kind* so the two can
// never drift apart silently (a drifted list would answer an empty Exposure
// Story page that looks exactly like "the engine found nothing").
var SecuritySignalKinds = []string{
	"security_posture",  // secbus.KindPosture
	"security_exposure", // secbus.KindExposure
}
