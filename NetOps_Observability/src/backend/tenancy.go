// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"net/http"
	"netops/backend/internal/devname"
	"netops/backend/internal/owner"
	"netops/backend/internal/saved"
	"netops/backend/internal/untaggedclaim"
	"sort"
	"strings"

	"netops/backend/models"
)

// tenancy.go — request-scoped tenant isolation.
//
// True multi-tenancy means a tenant-bound principal must never see another
// tenant's resources. We enforce that at the API boundary: every tenant-owned
// resource carries a TenantID, and read/write handlers filter against the
// caller's tenant resolved from their token claims.
//
// Cross-tenant ("sees everything") is reserved for the PLATFORM OWNER only — a
// super-admin in the global/platform tenant. Every other principal, INCLUDING a
// tenant's own super-admin, is strictly confined to its tenant: a tenant is a
// namespace, not a window onto the platform. Resources owned by the global tenant
// (or with an empty TenantID) belong to the platform and are visible only to the
// platform owner — a new tenant therefore starts as an empty namespace and can
// never see another tenant's (or the platform's) data. See docs/IDENTITY_ACCESS.md.

// isPlatformOwner reports whether the principal is the cross-tenant SaaS operator
// — a super-admin whose own token tenant is the global/platform tenant. This is
// the ONLY identity that may read across tenants or scope into a specific one via
// the tenant switcher; it is derived from the token, never from a request header.
func isPlatformOwner(c jwtClaims) bool {
	t := strings.ToLower(strings.TrimSpace(c.Tenant))
	return isSuperAdminRole(c.Role) && (t == "" || t == TenantGlobal)
}

// tenantSuspended reports whether the principal's tenant is suspended (deny-by-
// default lifecycle). The platform owner / global realm is never suspended, so the
// operator can always reach a suspended tenant to reactivate it. A principal whose
// tenant no longer resolves is NOT treated as suspended here (other gates handle
// missing tenants); this answers only "is this caller's live tenant suspended?".
func (s *server) tenantSuspended(c jwtClaims) bool {
	if s.tenants == nil || isPlatformOwner(c) {
		return false
	}
	tenant := strings.ToLower(strings.TrimSpace(c.Tenant))
	if tenant == "" || tenant == TenantGlobal {
		return false
	}
	t, ok := s.tenants.Get(tenant)
	return ok && t.EffectiveStatus() == TenantStatusSuspended
}

// principalTenant resolves the caller's tenant id and whether they may read
// across all tenants. crossTenant is true ONLY for the platform owner with no
// active "view as tenant" override.
//
// The platform owner may narrow their view with the tenant switcher (carried as a
// validated, server-set ActingTenant — see withActingTenant): selecting a specific
// tenant drops them to that tenant's scope (cross=false), and selecting "Provider"
// (the Global tenant, id "global") scopes them to the platform's OWN data only —
// ("global", false), where "" and "global" are one owner (internal/owner).
// No override ("" or "all") is the "All tenants" view. The override can only NARROW —
// it is honored solely for the platform owner, so no other principal can use it to
// widen their reach. Every tenant-scoped read funnels through here, so one override
// scopes the whole app (logs, flows, metrics, findings, devices) at once.
func principalTenant(c jwtClaims) (tenant string, crossTenant bool) {
	if isPlatformOwner(c) {
		// No override is the "All tenants" view, CROSS-TENANT: the platform owner
		// sees everything — every tenant PLUS untagged/platform-owned resources,
		// each row labelled with its tenant in the SPA. Selecting a specific
		// tenant narrows to just that tenant; selecting Provider (ActingTenant
		// "global") narrows to the platform's own rows (tracker 365 — Provider
		// once meant cross-tenant, and an operator deleted another tenant's
		// integration from what looked like their own list).
		if act := strings.ToLower(strings.TrimSpace(c.ActingTenant)); act != "" {
			return act, false
		}
		return TenantGlobal, true
	}
	// A non-owner is confined to its token tenant. Defense-in-depth: ActingTenant is
	// NEVER trusted here for a non-owner — a multi-tenant switch is applied by
	// withActingTenant rewriting the effective Tenant (after a reachesTenant check),
	// so this function ignoring ActingTenant for non-owners stays a hard invariant.
	return strings.ToLower(strings.TrimSpace(c.Tenant)), false
}

// principalOrg resolves the Organization a caller belongs to, by following its
// tenant → org. The platform owner (cross-tenant) maps to the Global org. Used to
// scope org-level views/governance to the caller's own organization.
func (s *server) principalOrg(c jwtClaims) string {
	if isPlatformOwner(c) {
		return OrgGlobal
	}
	tenant, _ := principalTenant(c)
	if s.tenants == nil {
		return OrgGlobal
	}
	if t, ok := s.tenants.Get(tenant); ok {
		return orgOf(t)
	}
	return OrgGlobal
}

// actingAll is the switcher sentinel for the default "All tenants" (cross-tenant)
// view. "global" is NOT a synonym for it: "global" is the Provider tenant, and
// selecting it narrows (tracker 365).
const actingAll = "all"

// withActingTenant applies an optional "view as tenant" override from the request
// (X-Acting-Tenant header, or ?as_tenant= query param) onto the claims. Zero
// trust: the override can only ever NARROW, never widen —
//   - the platform owner may select any real tenant, INCLUDING the Global
//     (Provider) tenant "global". Its default view is cross-tenant "All
//     tenants"; selecting narrows to that tenant, and selecting Provider narrows
//     to the platform's own rows ("" and "global" are one owner — internal/owner);
//   - PBAC Phase B: a NON-owner principal may select any tenant it REACHES via its
//     bindings — the multi-tenant/MSP/SRE switcher — and acts there with the role
//     granted THERE, not the one it has at home (roleIn). A single-tenant
//     user only reaches its own tenant, so this is behaviour-preserving for them.
//     "global" is resolved like any other tenant: honoured only if reached.
//
// Only "" and "all" mean the default view (no narrowing). An unknown/unreachable
// target is ignored. The result feeds principalTenant.
func (s *server) withActingTenant(r *http.Request, c jwtClaims) jwtClaims {
	v := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Acting-Tenant")))
	if v == "" {
		v = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("as_tenant")))
	}
	if v == "" || v == actingAll {
		return c
	}
	if s.tenants == nil {
		return c // no registry to resolve against: fail closed (ignored)
	}
	// `v` is UNTRUSTED (id or slug from a header/query). Resolve it to the
	// canonical opaque tenant id; the override is keyed on the id, never the slug.
	t, ok := s.tenants.Resolve(v)
	if !ok {
		return c // fail closed: an unresolvable reference is ignored
	}
	if isPlatformOwner(c) {
		c.ActingTenant = t.ID
		return c
	}
	// Non-owner: honor the selection only if the principal is actually bound to a
	// scope that reaches this tenant. We rewrite the EFFECTIVE tenant (not
	// ActingTenant) so principalTenant — which ignores ActingTenant for non-owners
	// as a hard invariant — resolves to the target. The reach check is against the
	// opaque tenant id, never the slug. A single-tenant user only reaches its own
	// tenant, so this is a no-op for them.
	//
	// The ROLE moves with the tenant. Keeping the home role made an administrator
	// of one tenant, invited to only READ another, an administrator there too.
	if home, ok := s.tenants.Resolve(c.Tenant); ok && home.ID == t.ID {
		return c // already there: the token's own role stands
	}
	role, ok := s.roleIn(c.Sub, t.ID)
	if !ok {
		return c
	}
	if strings.HasPrefix(c.Sub, "apikey:") {
		// A key's role is what its scopes allow. A grant can take it to another
		// tenant, never past its scopes.
		if !s.roles.Covers(role, c.Role) {
			return c
		}
		role = c.Role
	}
	eff := c
	eff.Tenant, eff.Role = t.ID, role
	if isPlatformOwner(eff) {
		return c // narrowing only: a tenant switch never makes a platform owner
	}
	return eff
}

// orgOf returns the org a tenant belongs to, treating blank as the Global org
// (tenants predating the org layer) — main's side of the tenant/org boundary.
func orgOf(t Tenant) string {
	if t.OrgID == "" {
		return OrgGlobal
	}
	return t.OrgID
}

func deviceTenant(d models.Device) string {
	return strings.ToLower(strings.TrimSpace(d.TenantID))
}

// telemetryRestriction is the device-keyed form of the operator-visibility
// compliance rule, for stores keyed by device (ClickHouse flows by src/dst addr,
// findings by device id/name, VictoriaMetrics by device label) rather than by a
// tenant_id column. deny means the operator scoped INTO a restricted tenant (serve
// nothing); the slices are the identifiers of restricted tenants' devices to
// EXCLUDE from the operator's cross-tenant (Global) view.
type telemetryRestriction struct {
	deny  bool
	keys  []string // device id + name  (findings `device`, log host/hostname)
	addrs []string // device address    (flow src_addr/dst_addr)
	ids   []string // device id         (metric `device` label)
	names []string // device name       (metric hostname/source labels)
	// tenants are the restricted tenant ids themselves (metric tenant_id
	// label): a controller series of an unresolved device carries no
	// inventory id to exclude it by.
	tenants []string
}

// restrictedTelemetry resolves the device-keyed operator-visibility restriction
// for the caller. It is a no-op (zero value) for non-operators, when no tenant is
// restricted, or for an operator in a non-restricted scope — so normal use and
// tenants' own access are unaffected. Mirrors operatorTelemetryRestriction (which
// is the tenant_id form used for the OpenSearch logs path).
func (s *server) restrictedTelemetry(c jwtClaims) telemetryRestriction {
	tenant, cross := principalTenant(c)
	return s.telemetryRestrictionFor(tenant, cross, s.principalRestrictedIDs(c))
}

// principalRestrictedIDs answers "which tenants are hidden from THIS principal
// right now": the OperatorRestricted tenants MINUS any it holds a live
// break-glass session into. It is empty for everyone the restriction cannot
// apply to — every tenant's own users — which is what makes the resolvers below
// a no-op for them.
//
// It is the ONLY place that question is answered FROM CLAIMS. The resolvers take
// the answer as data, so a run with NO live caller (the report scheduler's timer)
// can supply its own hidden set without a synthetic principal, and without a
// second copy of the rule it filters by.
func (s *server) principalRestrictedIDs(c jwtClaims) []string {
	if !isPlatformOwner(c) || s.tenants == nil {
		return nil
	}
	// Break-glass (Phase C): a live session un-hides that tenant for its window.
	return s.effectiveRestrictedIDs(c.Sub)
}

// telemetryRestrictionFor is restrictedTelemetry's body over an ALREADY-RESOLVED
// scope: the (tenant, cross) pair and the hidden set. Split out so a caller that
// resolves its scope some other way reuses this derivation rather than retyping
// it.
func (s *server) telemetryRestrictionFor(tenant string, cross bool, restricted []string) telemetryRestriction {
	if len(restricted) == 0 {
		return telemetryRestriction{}
	}
	if !cross { // operator scoped into a tenant → deny iff it's restricted
		for _, id := range restricted {
			if strings.EqualFold(id, tenant) {
				return telemetryRestriction{deny: true}
			}
		}
		return telemetryRestriction{}
	}
	rset := make(map[string]bool, len(restricted))
	for _, id := range restricted {
		rset[id] = true
	}
	var out telemetryRestriction
	out.tenants = normalizedTenants(restricted)
	seenKey, seenAddr := map[string]bool{}, map[string]bool{}
	for _, d := range s.discovery.Devices() {
		if !rset[deviceTenant(d)] {
			continue
		}
		for _, k := range []string{d.ID, d.Name} {
			if k != "" && !seenKey[k] {
				seenKey[k] = true
				out.keys = append(out.keys, k)
			}
		}
		if d.Address != "" && !seenAddr[d.Address] {
			seenAddr[d.Address] = true
			out.addrs = append(out.addrs, d.Address)
		}
		if d.ID != "" {
			out.ids = append(out.ids, d.ID)
		}
		if d.Name != "" {
			out.names = append(out.names, d.Name)
		}
	}
	return out
}

// operatorTelemetryRestriction enforces the per-tenant operator-visibility
// compliance switch (Tenant.OperatorRestricted) for telemetry reads. Given the
// principal's effective tenant/cross scope it returns:
//   - exclude: tenant ids whose telemetry must be filtered OUT of a cross-tenant
//     (Global) view, or
//   - deny: true when the operator has scoped INTO a restricted tenant (no access).
//
// Only the platform operator is ever restricted — a tenant's OWN users always see
// their own data, so this is a no-op for them. It is also a no-op when no tenant
// is marked restricted (the default), so normal deployments are unaffected.
func (s *server) operatorTelemetryRestriction(c jwtClaims, tenant string, cross bool) (exclude []string, deny bool) {
	return tenantTelemetryRestrictionFor(tenant, cross, s.principalRestrictedIDs(c))
}

// tenantTelemetryRestrictionFor is operatorTelemetryRestriction's body over an
// ALREADY-RESOLVED scope, for the same reason telemetryRestrictionFor exists.
func tenantTelemetryRestrictionFor(tenant string, cross bool, restricted []string) (exclude []string, deny bool) {
	if len(restricted) == 0 {
		return nil, false
	}
	if cross {
		return restricted, false // Global view → hide restricted tenants' telemetry
	}
	for _, id := range restricted { // scoped into a tenant → deny if it's restricted
		if strings.EqualFold(id, tenant) {
			return nil, true
		}
	}
	return nil, false
}

// broadcastRestrictionSalt renders the operator-visibility restriction as it
// applies to THIS principal right now, for use as the extra component of the
// WebSocket broadcast cache key (Hub.scopeSalt).
//
// Why a key component at all: the restriction is resolved per SUBJECT, because
// break-glass is a per-operator, time-boxed session. Two platform owners collapse
// to the same tenant scope but are NOT entitled to the same frames — one may hold
// a live session into a restricted tenant and the other may not.
//
// It returns the resolved HIDDEN SET rather than the subject, on purpose. Keying
// on the subject would give every operator its own cache entry and throw away the
// build-once-per-scope property the hub depends on; keying on the set is exact —
// same hidden set means the builders produce the same frames. Sorted so the key
// is stable across calls. Empty for anyone the restriction cannot apply to, which
// is every tenant principal, so ordinary tenant scopes keep sharing one entry.
func (s *server) broadcastRestrictionSalt(c jwtClaims) string {
	if !isPlatformOwner(c) || s.tenants == nil {
		return ""
	}
	hidden := s.effectiveRestrictedIDs(c.Sub)
	if len(hidden) == 0 {
		return ""
	}
	sorted := make([]string, len(hidden))
	copy(sorted, hidden)
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

// tenantIDExcludeCondFor is the tenant_id-KEYED sibling of addrTenantClauseFor,
// for the ClickHouse tables that carry a tenant_id column — the correlation
// family (corr_current, corr_objects, corr_signals, corr_edges) above all.
//
// It answers the ONE half s.chTenantScopeFor cannot. The scope closes the
// as_tenant door: an operator who scoped INTO a restricted tenant gets the
// read-nothing scope, and the row policies enforce that server-side. But the
// Global door is '__all__', which means all, and the row-policy grammar has no
// "all except" — so the exclusion for an operator reading ACROSS tenants has to
// ride in the SQL. Unified search reached the same conclusion for the same
// reason (search_unified.go).
//
// Returns "" when there is nothing to exclude: a non-operator, no restricted
// tenant, or a caller the read-nothing scope already answered. Callers AND the
// fragment into their WHERE — it narrows, while the scope and the policies
// isolate.
func (s *server) tenantIDExcludeCondFor(claims jwtClaims, col string) string {
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	if deny || len(exclude) == 0 {
		return ""
	}
	return col + " NOT IN (" + sqlInList(exclude) + ")"
}

// sameTenant reports whether a resource owned by resourceTenant is visible to a
// principal scoped to `tenant` (cross-tenant principals see everything). Strict:
// only an exact tenant match — global/unassigned resources are platform-owned.
// Thin adapter over the central policy (authz.go).
func sameTenant(resourceTenant, tenant string, cross bool) bool {
	if cross {
		return true
	}
	return sameTenantStrict(resourceTenant, tenant)
}

// canSeeDevice reports whether a scoped principal may view a device. Strict
// isolation: a scoped principal sees ONLY its own tenant's devices; global/
// unassigned devices belong to the platform and are visible only cross-tenant.
// Decision flows through the central Authorize() policy.
func canSeeDevice(d models.Device, tenant string, cross bool) bool {
	return Authorize(
		Principal{Tenant: tenant, Cross: cross},
		ActionView,
		Resource{Type: ResDevice, Tenant: deviceTenant(d)},
	).Allow
}

// ---- saved objects ---------------------------------------------------------

func savedTenant(o saved.Object) string {
	return strings.ToLower(strings.TrimSpace(o.TenantID))
}

// canSeeSavedTenantOnly is HALF the saved-object visibility rule: TENANCY, and
// nothing else. It is not a surface's answer and no surface may call it — call
// savedVisibility.visible (or .filter), which is this rule PLUS the per-tenant
// operator-visibility restriction (Tenant.OperatorRestricted).
//
// The name carries the warning because the omission is invisible at the call
// site, exactly as it was for alertVisibleTenantOnly. This rule answers TRUE FOR
// EVERYTHING on the cross-tenant path — the platform owner may see every tenant
// — so a reader that asks it looks correct, passes ordinary tenant-isolation
// tests, and silently serves the one class of tenant that has asked not to be
// readable by platform staff. visibleSaved did precisely that (tracker 306): it
// returned the WHOLE store unfiltered to any cross-tenant caller, handing over a
// restricted tenant's saved searches, dashboards and report definitions —
// names AND bodies, which is the query text, the panel definitions, the schedule
// and the recipient contact points a rendered report is delivered to — plus the
// report ids /api/reports/run accepts.
//
// The rule itself: strict isolation. A scoped principal sees only its own
// tenant; global/unassigned objects are platform-owned and visible only
// cross-tenant. Routed through Authorize().
func canSeeSavedTenantOnly(o saved.Object, tenant string, cross bool) bool {
	return Authorize(
		Principal{Tenant: tenant, Cross: cross},
		ActionView,
		Resource{Type: ResSaved, Tenant: savedTenant(o)},
	).Allow
}

// canMutateSavedTenantOnly is the same HALF rule for a write: TENANCY only, true
// for everything cross-tenant. Call savedVisibility.mutable instead.
//
// Scoped principals own only their own tenant's objects — never the
// shared/global ones (which belong to no single tenant), mirroring devices.
func canMutateSavedTenantOnly(o saved.Object, tenant string, cross bool) bool {
	return Authorize(
		Principal{Tenant: tenant, Cross: cross},
		ActionUpdate,
		Resource{Type: ResSaved, Tenant: savedTenant(o)},
	).Allow
}

// savedVisibility is the saved-object decision RESOLVED for one principal: the
// ordinary tenant scope PLUS the operator-visibility restriction
// (Tenant.OperatorRestricted) in its tenant_id form. The saved-object sibling of
// deviceVisibility, and it exists for the same two reasons: the restriction is
// resolved per SUBJECT (break-glass is a per-operator, time-boxed session), so
// resolving it per row would rescan the tenant store for every object; and the
// LIST, the omnibox and the by-id read then ask the same object, so they cannot
// disagree about what the caller may see.
//
// A saved object carries the customer's own work in an opaque body — a saved
// search's query, a dashboard's panels, a report's schedule and contact points.
// That is the same class of disclosure as the site list and the fleet the owner
// has already ruled are per-tenant, so a restricted tenant's saved objects are
// not part of the platform operator's estate either.
type savedVisibility struct {
	// tenantVisibility carries the scope and the restriction. savedVisibility
	// adds only what it means for a saved.Object row.
	tenantVisibility
}

// savedVisibilityFor resolves the saved-object rule ONCE for a principal.
func (s *server) savedVisibilityFor(c jwtClaims) savedVisibility {
	return savedVisibility{tenantVisibility: s.tenantVisibilityFor(c)}
}

// visible reports whether this principal may see one saved object. The
// restriction is applied BEFORE the ordinary tenant rule, so a hidden object
// stays hidden on the cross-tenant path, where canSeeSavedTenantOnly allows
// everything.
func (v savedVisibility) visible(o saved.Object) bool {
	if v.hides(savedTenant(o)) {
		return false
	}
	return canSeeSavedTenantOnly(o, v.tenant, v.cross)
}

// mutable reports whether this principal may update or delete one saved object.
//
// The restriction reaches the WRITE path deliberately, and it is the half that
// was open for the maintenance windows (tracker 305) when only the read was
// fixed: an object platform staff may not READ is not one they may rename,
// overwrite or delete either. A 200 from PUT/DELETE on an id whose GET answers
// 404 confirms the id exists just as loudly as a 403 would, and the write then
// takes a restricted tenant's own saved search, dashboard or report schedule
// away from it. Callers answer 404.
func (v savedVisibility) mutable(o saved.Object) bool {
	if v.hides(savedTenant(o)) {
		return false
	}
	return canMutateSavedTenantOnly(o, v.tenant, v.cross)
}

// creatable reports whether this principal may create a saved object OWNED BY
// tenantID (already resolved from the token, never from the request body).
//
// A restricted tenant is one platform staff may administer but not read, and a
// saved `report` is not inert data: the platform renders it on a timer, against
// that tenant's data, and delivers it to the contact points in its body. Being
// able to plant one inside a tenant whose objects the same operator may not read
// is a write-path route to the read the restriction forbids, so it is refused.
func (v savedVisibility) creatable(tenantID string) bool {
	return !v.hides(tenantID)
}

// filter applies the resolved rule to a saved-object list, preserving order.
func (v savedVisibility) filter(all []saved.Object) []saved.Object {
	if v.unrestricted() {
		return all
	}
	out := make([]saved.Object, 0, len(all))
	for _, o := range all {
		if v.visible(o) {
			out = append(out, o)
		}
	}
	return out
}

// visibleSavedFor reads the saved-object store through the resolved rule — the
// ONE way a request-serving surface lists saved objects. The store's own List
// applies the ordinary tenant scope (RLS on the pg backend, an in-memory filter
// on the file one); what this adds is the operator-visibility restriction.
//
// It replaced a free function that took the claims and returned the whole store
// to any cross-tenant caller, so the restriction now cannot be forgotten by a
// new reader: there is no unfiltered list to reach for.
func (s *server) visibleSavedFor(c jwtClaims, typ string) []saved.Object {
	if s.saved == nil {
		return []saved.Object{}
	}
	v := s.savedVisibilityFor(c)
	if v.deny {
		// The operator scoped INTO a restricted tenant: nothing, not an error.
		return []saved.Object{}
	}
	return v.filter(s.saved.List(typ, v.tenant, v.cross))
}

// visibleDevices filters a device list to those the principal may view.
func visibleDevices(all []models.Device, c jwtClaims) []models.Device {
	tenant, cross := principalTenant(c)
	if cross {
		return all
	}
	out := make([]models.Device, 0, len(all))
	for _, d := range all {
		if canSeeDevice(d, tenant, cross) {
			out = append(out, d)
		}
	}
	return out
}

// deviceVisibility is the device-REGISTRY visibility decision RESOLVED for one
// principal: the ordinary tenant scope, plus the operator-visibility restriction
// (Tenant.OperatorRestricted) in its tenant_id form.
//
// It is the inventory sibling of alertVisibility, and it exists for the same
// reason. The restriction is resolved per SUBJECT (break-glass is a per-operator,
// time-boxed session), so resolving it once per device would rescan the tenant
// store for every row. Resolving it once per principal also means a surface that
// shows a LIST and a tile that shows its COUNT ask the same object, so they can
// never disagree about what the caller may see.
//
// WHAT THE RESTRICTION MEANS HERE IS AN OWNER DECISION. The restriction started
// as a telemetry rule and the device registry was deliberately left outside it.
// The owner has since ruled that devices and sites are counted per tenant, so a
// restricted tenant's inventory does not appear in the platform operator's view
// either.
type deviceVisibility struct {
	// tenantVisibility carries the scope and the restriction. deviceVisibility
	// adds only what it means for a models.Device row.
	tenantVisibility
}

// tenantVisibility is the (tenant, cross) scope PLUS the operator-visibility
// restriction in its tenant_id form, resolved ONCE for one principal. It is the
// single implementation of the restriction for every store whose rows name their
// owning tenant in a field: the device registry, the declared-sites store, and
// the counts derived from either.
//
// It exists because this rule has already been leaked once by hand-transcription.
// A reader that must not show a restricted tenant's rows asks for one of these
// and consults it; it does not re-type "resolve the restriction, lower-case the
// ids, compare" into its own body, because a rule at a call site is a snapshot
// and a rule at a chokepoint is an invariant.
type tenantVisibility struct {
	tenant string
	cross  bool

	// deny is the operator scoped INTO a restricted tenant: it sees no row owned
	// by that tenant at all.
	deny bool
	// hiddenTenants are the restricted tenants' ids, lower-cased, for the
	// operator's Global view. A device and a site both carry their owner in
	// TenantID, so the tenant_id form of the restriction is the exact one.
	hiddenTenants map[string]bool
}

// tenantVisibilityFor resolves the rule ONCE for a principal. The restriction
// comes from the shared resolver (operatorTelemetryRestriction) rather than a
// second copy of it, so it is a no-op for non-operators, for a tenant reading its
// own estate, and when no tenant is restricted.
func (s *server) tenantVisibilityFor(c jwtClaims) tenantVisibility {
	tenant, cross := principalTenant(c)
	return tenantVisibilityForScope(tenant, cross, s.principalRestrictedIDs(c))
}

// tenantVisibilityForScope resolves the SAME rule from an ALREADY-RESOLVED
// scope: the (tenant, cross) pair and the tenant ids hidden from it.
// tenantVisibilityFor is this function plus the principal lookup.
//
// It is the tenant_id twin of alertVisibilityForScope and exists for the same
// reader: the report scheduler renders and DELIVERS on a timer, long after
// whoever created the schedule has gone, so it has no principal to resolve. That
// run still has a scope — the report's own tenant — and its INVENTORY reads
// (the device list a device_inventory report prints, the device key set every
// ClickHouse/VictoriaMetrics read is narrowed by) must be filtered by the same
// object the HTTP surfaces filter by, not by a hand-written copy of the rule.
//
// A plain function, not a method: it needs no server, so a caller holding only a
// scope cannot be tempted to reach for claims it does not have.
func tenantVisibilityForScope(tenant string, cross bool, restricted []string) tenantVisibility {
	v := tenantVisibility{tenant: tenant, cross: cross}
	exclude, deny := tenantTelemetryRestrictionFor(tenant, cross, restricted)
	v.deny = deny
	if len(exclude) > 0 {
		v.hiddenTenants = make(map[string]bool, len(exclude))
		for _, id := range exclude {
			v.hiddenTenants[strings.ToLower(strings.TrimSpace(id))] = true
		}
	}
	return v
}

// hiddenTenantIDs renders the restriction half of this rule as a sorted slice,
// for a store API that takes the hidden set as data (the alert-episode store).
// Sorted so the value is stable across calls; empty when nothing is hidden.
func (v tenantVisibility) hiddenTenantIDs() []string {
	if len(v.hiddenTenants) == 0 {
		return nil
	}
	out := make([]string, 0, len(v.hiddenTenants))
	for id := range v.hiddenTenants {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// hides reports whether a row owned by tenantID is hidden from this principal by
// the RESTRICTION alone (the ordinary tenant scope is a separate question, asked
// by the per-resource rule). Case- and blank-tolerant: the owner id on a row and
// the id in the tenant store are minted by different writers, and a blank owner
// is platform-owned, which the restriction never hides.
func (v tenantVisibility) hides(tenantID string) bool {
	if v.deny {
		return true
	}
	if len(v.hiddenTenants) == 0 {
		return false
	}
	return v.hiddenTenants[strings.ToLower(strings.TrimSpace(tenantID))]
}

// unrestricted reports whether this principal sees the whole store unchanged —
// a cross-tenant caller with nothing to hide. Lets a filter skip a copy.
func (v tenantVisibility) unrestricted() bool {
	return v.cross && !v.deny && len(v.hiddenTenants) == 0
}

// deviceVisibilityFor resolves the device rule ONCE for a principal.
func (s *server) deviceVisibilityFor(c jwtClaims) deviceVisibility {
	return deviceVisibility{tenantVisibility: s.tenantVisibilityFor(c)}
}

// visible reports whether this principal may see one device. The restriction is
// applied BEFORE the ordinary tenant rule, so a hidden device stays hidden on the
// cross-tenant path, where canSeeDevice allows everything.
func (v deviceVisibility) visible(d models.Device) bool {
	if v.hides(deviceTenant(d)) {
		return false
	}
	return canSeeDevice(d, v.tenant, v.cross)
}

// filter applies the resolved rule to a device list, preserving order.
func (v deviceVisibility) filter(all []models.Device) []models.Device {
	if v.unrestricted() {
		return all
	}
	out := make([]models.Device, 0, len(all))
	for _, d := range all {
		if v.visible(d) {
			out = append(out, d)
		}
	}
	return out
}

// platformInfraDeviceVisibility is the UNRESTRICTED platform scope, for the
// background workers that act on behalf of EVERY tenant rather than reading on
// behalf of a principal — today the wan-echo target publisher, which hands the
// prober the addresses it must measure so that each tenant (restricted or not)
// keeps receiving its own path measurements.
//
// It is deliberately NOT derivable from claims: a synthetic platform-owner token
// would pick up the operator-visibility restriction and silently stop measuring
// a restricted tenant, taking that tenant's own data away from itself. The
// restriction is a rule about what the OPERATOR may READ, never an accounting or
// collection rule — a restricted tenant is still discovered, still measured and
// still billed. Anything that answers a REQUEST must use deviceVisibilityFor.
func platformInfraDeviceVisibility() deviceVisibility {
	return deviceVisibility{tenantVisibility: tenantVisibility{tenant: TenantGlobal, cross: true}}
}

// visibleDevicesFor is visibleDevices plus the operator-visibility restriction,
// read straight from the registry. Callers that must not show a restricted
// tenant's inventory ask this instead of visibleDevices.
func (s *server) visibleDevicesFor(c jwtClaims) []models.Device {
	if s.discovery == nil {
		return nil
	}
	return s.deviceVisibilityFor(c).filter(s.discovery.Devices())
}

// deviceNameReplacer is the id → hostname rewrite for OPERATOR TEXT (RCA
// document, ticket body, Iris answer): an operator reads the device's hostname,
// never its internal `<sysName>-<address hash>` id (owner, 2026-11-23). devs is
// the device set the reader may already see; owner, when set, narrows it to the
// ONE tenant the text belongs to, so a cross-tenant reader never carries another
// tenant's device names into this tenant's case or ticket (§3a). Naming rule:
// internal/devname (same-name devices of a tenant told apart by address).
func deviceNameReplacer(devs []models.Device, owner string) *devname.Replacer {
	scoped := owner != ""
	want := canonicalCorrTenant(owner)
	in := make([]devname.Entry, 0, len(devs))
	for _, d := range devs {
		t := deviceTenant(d)
		if scoped && canonicalCorrTenant(t) != want {
			continue
		}
		in = append(in, devname.Entry{ID: d.ID, Name: d.Name, Address: d.Address, Tenant: t})
	}
	return devname.NewReplacer(devname.Names(in))
}

// callerDeviceNames: the rewrite for text shown to this caller about one
// tenant's object (owner "" = whatever the caller may see).
func (s *server) callerDeviceNames(c jwtClaims, owner string) *devname.Replacer {
	return deviceNameReplacer(s.visibleDevicesFor(c), owner)
}

// tenantDeviceNames: the rewrite for text sent on a tenant's behalf with no
// interactive reader (the ticket sweeper's outbound ticket) — that tenant's
// own devices only.
func (s *server) tenantDeviceNames(owner string) *devname.Replacer {
	if s.discovery == nil {
		return nil
	}
	return deviceNameReplacer(s.discovery.Devices(), canonicalCorrTenant(owner))
}

// caseDeviceIDs joins the names a case uses for one device to its inventory id: the case
// OWNER's devices only, whoever reads (§3a). See devname.Identity for what it never joins.
func (s *server) caseDeviceIDs(meta map[string]any) map[string]string {
	if s.discovery == nil {
		return nil
	}
	owner := canonicalCorrTenant(asString(meta["tenant_id"]))
	devs := s.discovery.Devices()
	in := make([]devname.Entry, 0, len(devs))
	for _, d := range devs {
		in = append(in, devname.Entry{ID: d.ID, Name: d.Name, Address: d.Address, Tenant: canonicalCorrTenant(deviceTenant(d))})
	}
	return devname.Identity(in, owner)
}

// visibleSitesFor reads the DECLARED-SITES store (the internal Source of Truth)
// through the same resolved rule the device registry is read through, so the list
// of sites and the count of sites can never disagree about what the caller may
// see.
//
// The store itself already applies the ordinary tenant scope (tenantKV.All), so
// what this adds is exactly the operator-visibility restriction: an operator
// scoped INTO a restricted tenant gets nothing, and the Global view drops the
// restricted tenants' sites. A site name is where a customer operates — the same
// class of disclosure as its fleet size, and the Sites tile already counts this
// way (dashboard.go).
func (s *server) visibleSitesFor(c jwtClaims) []Site {
	return s.visibleSitesForScope(s.tenantVisibilityFor(c))
}

// visibleSitesForScope is visibleSitesFor over an ALREADY-RESOLVED visibility,
// for the same reason tenantVisibilityForScope exists: a caller that must answer
// MANY slugs (the sites importer walks a whole CSV) resolves the rule ONCE and
// reuses it, instead of rescanning the tenant store per row. visibleSitesFor is
// this function plus the principal lookup.
func (s *server) visibleSitesForScope(v tenantVisibility) []Site {
	if s.sites == nil {
		return nil
	}
	if v.deny {
		return nil
	}
	all := s.sites.All(v.tenant, v.cross)
	if len(v.hiddenTenants) == 0 {
		return all
	}
	out := make([]Site, 0, len(all))
	for _, st := range all {
		if v.hides(st.TenantID) {
			continue
		}
		out = append(out, st)
	}
	return out
}

// visibleSiteFor resolves ONE declared site by slug through the same rule
// visibleSitesFor applies to the list, so a slug the list omits cannot be read
// back by naming it. Not-visible is reported as not-found, and the HTTP callers
// map that to 404 — never 403, which would confirm the site exists.
//
// The fallback scan is not belt-and-braces: tenant.Collection.Get walks the map
// in arbitrary order for a cross-tenant caller, so when two tenants declare the
// same slug it can return the HIDDEN one and shadow a site the caller may see.
func (s *server) visibleSiteFor(c jwtClaims, slug string) (Site, bool) {
	st, r := s.resolveSiteForScope(s.tenantVisibilityFor(c), slug)
	return st, r == siteReadable
}

// siteReadability is what ONE declared slug is to a principal. A READ surface
// only ever needs two of these — visibleSiteFor collapses both negatives into
// not-found, because telling a caller "it exists but is not yours" is exactly the
// 403-instead-of-404 disclosure the sites handler must not make.
//
// A WRITE path needs all three. An importer that cannot tell siteAbsent from
// siteHidden has to guess, and both guesses are wrong: treat it as absent and it
// CREATEs a second row under a slug that is already taken (or, with overwrite,
// writes over a tenant's row the caller may not read); treat it as an ordinary
// existing record and the plan compares the CSV against contents the caller may
// not read and reports which fields differ. The third answer lets the importer
// refuse the row and disclose nothing but the collision (tracker 298).
type siteReadability int

const (
	siteAbsent   siteReadability = iota // no site under this slug in the caller's scope
	siteReadable                        // exists, and the caller may read it
	siteHidden                          // exists, and the caller may NOT read it
)

// resolveSiteForScope answers a slug against an ALREADY-RESOLVED visibility and
// keeps "not there" distinct from "there but not yours". It is the ONE
// implementation of that lookup: visibleSiteFor is this function plus the
// principal lookup, and the sites importer is this function plus a refusal, so
// neither carries its own copy of the restriction.
func (s *server) resolveSiteForScope(v tenantVisibility, slug string) (Site, siteReadability) {
	if s.sites == nil {
		return Site{}, siteAbsent
	}
	st, ok := s.sites.Get(v.tenant, v.cross, slug)
	if !ok {
		return Site{}, siteAbsent
	}
	if v.deny { // scoped INTO a restricted tenant: every row of it is hidden
		return Site{}, siteHidden
	}
	if !v.hides(st.TenantID) {
		return st, siteReadable
	}
	// Hidden — but tenant.Collection.Get walks the map in arbitrary order for a
	// cross-tenant caller, so when two tenants declare the same slug it may have
	// handed back the HIDDEN one and shadowed a site this caller may see.
	for _, cand := range s.visibleSitesForScope(v) {
		if cand.Slug == slug {
			return cand, siteReadable
		}
	}
	return Site{}, siteHidden
}

// alertVisibleTenantOnly is HALF the alert visibility rule: TENANCY, and nothing
// else. It is not a surface's answer and no surface may call it — call
// alertVisibility.visible (or .filter), which is this rule PLUS the per-tenant
// operator-visibility restriction (Tenant.OperatorRestricted).
//
// The name carries the warning because the omission is invisible at the call
// site. This function answers TRUE FOR EVERYTHING on the cross-tenant path — the
// platform owner may see every tenant — so a surface that asks it looks correct,
// tests green on ordinary tenant isolation, and silently serves the one class of
// tenant that has asked not to be readable by platform staff. Four surfaces made
// exactly that mistake before it was sealed here (tracker 297): a query
// endpoint since removed, /api/topology/view, /api/search/global and the
// scheduled reports, which DELIVERED it. TestAlertTenancyRuleIsNotCalledOutsideTheChokepoint
// fails the build on a new direct caller.
//
// The rule itself: the platform owner sees all. A scoped principal sees alerts
// on its own devices, and device-less alerts its own tenant owns. A DEVICE-LESS
// alert that nothing else owns belongs to the PLATFORM and is platform-only
// (it was once shown to every tenant — P1 2026-10-18). The Digital Experience
// rules aggregate by target rather than device
// and carry no `device` label, but they DO have an owner, and their summary
// carries that tenant's target hostname, site and app. Treating "no device" as
// "everybody's" handed one tenant's target names to every other tenant.
//
// alertOwner is the DEVICE-LESS alert's resolved owner (alertVisibility.ownerOf —
// s.alertOwner, the same derivation the episode store records); it is ignored
// for a device alert, which is decided by the visible device set.
func alertVisibleTenantOnly(a models.Alert, alertOwner, tenant string, cross bool, ids map[string]bool) bool {
	if cross {
		return true
	}
	if a.DeviceID != "" {
		return ids[a.DeviceID]
	}
	if alertOwner == "" {
		// Platform-owned — a stack-level alert (collectors, the correlation
		// engine, the ingest pipeline, the host). It is the PROVIDER's
		// operational state and names its internals (container addresses,
		// mount points); "nothing owns it" means the platform owns it, so it is
		// platform-only, never every tenant's. Default-closed (§3a): only the
		// cross-tenant path above and the Provider scope itself see it (P1,
		// 2026-10-18: a tenant was shown the platform's collector and pipeline
		// alerts; tracker 365: Provider is the platform's own, non-cross scope).
		// Exactly the Provider scope — an unbound "" caller is not the platform.
		return strings.EqualFold(strings.TrimSpace(tenant), owner.Platform)
	}
	return owner.ScopeReads(tenant, alertOwner)
}

// alertVisibility is the alert-visibility decision RESOLVED for one principal:
// the tenant/cross pair, the device set, and the operator-visibility restriction
// (Tenant.OperatorRestricted). It exists because both halves of the alert lane —
// GET /api/alerts and the WebSocket feed — have to apply the same rule to a whole
// alert set, and resolving the restriction per alert would rescan the fleet for
// every row.
//
// An alert is the customer's live incident: the rule that fired, the device it
// fired on and a summary that names that device. A tenant that has switched the
// restriction on is hidden from the platform owner in flows, findings, logs,
// metrics, tunnels and the BMP feed, and must be hidden here too.
type alertVisibility struct {
	tenant string
	cross  bool
	ids    map[string]bool

	// deny is the operator scoped INTO a restricted tenant: it sees no alert of
	// that tenant at all.
	deny bool
	// hiddenDevices are the device identifiers of restricted tenants, for the
	// operator's Global view. Device-keyed, because that is how an alert names
	// what it fired on.
	hiddenDevices map[string]bool
	// hiddenTenants is the same restriction in its tenant_id form, for the
	// DEVICE-LESS alerts that have an owner instead (ownerOf).
	hiddenTenants []string

	// owner resolves a device-less alert's owning tenant: s.alertOwner, the ONE
	// derivation alertTenant (episodes, incidents) also uses, so a connector
	// alert is owned and shown by the same rule. Nil (a value built without a
	// server) falls back to alertOwnerLabel, under which every server-backed
	// owner — the NMS integration snapshot — is "" (platform-only), the
	// default-closed direction.
	owner func(models.Alert) string
}

// ownerOf is the resolved owner of a DEVICE-LESS alert ("" = platform-owned).
func (v alertVisibility) ownerOf(a models.Alert) string {
	if v.owner != nil {
		return v.owner(a)
	}
	return alertOwnerLabel(a)
}

// alertVisibilityFor resolves the rule ONCE for a principal. Both restriction
// forms come from the shared resolvers (restrictedTelemetry /
// operatorTelemetryRestriction) rather than a second copy of the rule.
func (s *server) alertVisibilityFor(c jwtClaims) alertVisibility {
	ids, cross := s.visibleDeviceIDs(c)
	tenant, _ := principalTenant(c)
	return s.alertVisibilityForScope(tenant, cross, ids, s.principalRestrictedIDs(c))
}

// alertVisibilityForScope resolves the SAME rule from an already-resolved scope:
// the (tenant, cross) pair, the device ids that scope may see, and the tenant ids
// hidden from it. alertVisibilityFor is this function plus the principal lookup.
//
// It exists for the one alert reader that has NO principal to look up: the report
// scheduler renders and DELIVERS on a timer, long after whoever created the
// schedule has gone. That run still has a scope — the report's own tenant — and
// it must be filtered by the same object the HTTP surfaces filter by, not by a
// hand-written copy of the rule that would drift away from it.
func (s *server) alertVisibilityForScope(tenant string, cross bool, ids map[string]bool, restricted []string) alertVisibility {
	v := alertVisibility{tenant: tenant, cross: cross, ids: ids, owner: s.alertOwner}

	rt := s.telemetryRestrictionFor(tenant, cross, restricted)
	v.deny = rt.deny
	if len(rt.keys) > 0 {
		v.hiddenDevices = make(map[string]bool, len(rt.keys))
		for _, k := range rt.keys {
			v.hiddenDevices[k] = true
		}
	}
	v.hiddenTenants, _ = tenantTelemetryRestrictionFor(tenant, cross, restricted)
	return v
}

// filter applies the resolved rule to an alert list, preserving order. The alert
// twin of deviceVisibility.filter: every surface that shows a LIST of alerts runs
// it through this, so no caller has to remember to resolve the rule per row.
func (v alertVisibility) filter(all []models.Alert) []models.Alert {
	out := make([]models.Alert, 0, len(all))
	for _, a := range all {
		if v.visible(a) {
			out = append(out, a)
		}
	}
	return out
}

// visible reports whether this principal may see one alert. The restriction is
// applied BEFORE the ordinary tenant rule, so a hidden alert stays hidden even on
// the cross-tenant path where alertVisibleTenantOnly answers true for everything.
func (v alertVisibility) visible(a models.Alert) bool {
	if v.deny {
		return false
	}
	if a.DeviceID != "" && v.hiddenDevices[a.DeviceID] {
		return false
	}
	// The owner is resolved once, and only for a device-less alert: a device
	// alert is decided by the device set (and hiddenDevices above), exactly as
	// before, with no per-row discovery lookup on the list path.
	owner := ""
	if a.DeviceID == "" {
		owner = v.ownerOf(a)
	}
	if owner != "" {
		for _, x := range v.hiddenTenants {
			if strings.EqualFold(strings.TrimSpace(x), owner) {
				return false
			}
		}
	}
	return alertVisibleTenantOnly(a, owner, v.tenant, v.cross, v.ids)
}

// alertVisibleTo applies the resolved rule to a principal's claims. Used by the
// WebSocket alert feed and the dashboard, which have claims rather than a
// pre-resolved device set.
func (s *server) alertVisibleTo(a models.Alert, c jwtClaims) bool {
	return s.alertVisibilityFor(c).visible(a)
}

// visibleDeviceIDs returns the set of device ids the principal may view, plus a
// cross-tenant flag (when true the set is empty and means "all"). Used to scope
// resources that reference a device (alerts, flows, …).
func (s *server) visibleDeviceIDs(c jwtClaims) (ids map[string]bool, cross bool) {
	tenant, cross := principalTenant(c)
	if cross {
		return nil, true
	}
	ids = map[string]bool{}
	for _, d := range s.discovery.Devices() {
		if canSeeDevice(d, tenant, cross) {
			ids[d.ID] = true
		}
	}
	return ids, false
}

// visibleDeviceMetricLabels returns the distinct device ids and device names a
// scoped principal may view, plus a cross-tenant flag (when true both slices are
// nil and mean "all"). Used to scope time-series metrics, where the device is
// identified by different labels depending on the producer: the Go collectors tag
// samples with `device`=<device id> (poller.go / snmpmetrics.go), the Telegraf
// SNMP edge poller tags `hostname`=<sysName>, and the gnmic sidecar tags
// `source`=<target name> — the latter two corresponding to the device name.
// Returning the two key classes separately lets the metrics scoper constrain each
// label with the right value set.
func (s *server) visibleDeviceMetricLabels(c jwtClaims) (ids, names []string, cross bool) {
	tenant, cross := principalTenant(c)
	if cross {
		return nil, nil, true
	}
	seenID, seenName := map[string]bool{}, map[string]bool{}
	for _, d := range s.discovery.Devices() {
		if !canSeeDevice(d, tenant, cross) {
			continue
		}
		if d.ID != "" && !seenID[d.ID] {
			seenID[d.ID] = true
			ids = append(ids, d.ID)
		}
		if d.Name != "" && !seenName[d.Name] {
			seenName[d.Name] = true
			names = append(names, d.Name)
		}
	}
	return ids, names, false
}

// ---- the untagged-row claim (tracker 370) ----------------------------------

// untaggedClaimFor is the ONE answer to "which device identities may this
// principal use to claim a telemetry row that carries no tenant_id?" — its own
// devices' identities that NO other owner's device also holds (the rule lives
// in internal/untaggedclaim). Every OpenSearch tenant filter and ClickHouse
// clause builder asks it.
//
// visibleDeviceKeys / visibleDeviceAddrs used to answer from the caller's own
// devices alone, which let a tenant claim another owner's rows through a
// colliding name or address; they were removed so no call site can reach for
// the ambiguous form again.
//
// cross=true is the platform owner's cross-tenant view: no narrowing at all, so
// the claim is empty and means "everything" (the old pair's contract).
func (s *server) untaggedClaimFor(c jwtClaims) (claim untaggedclaim.Claim, cross bool) {
	tenant, cross := principalTenant(c)
	if cross {
		return untaggedclaim.Claim{}, true
	}
	return s.untaggedClaimForTenant(tenant), false
}

// untaggedClaimForTenant is the same rule for a caller that holds a tenant id
// rather than claims (the report scheduler, the security lane). It never
// returns the cross-tenant answer: a background reader is always one scope.
//
// Default-closed: with no device registry there is no ownership index to prove
// an identity unambiguous, so nothing is claimed. The registry snapshot is the
// one read the old helpers already made per request — no cache, so a device
// reassigned between owners is never claimed from a stale index.
func (s *server) untaggedClaimForTenant(tenant string) untaggedclaim.Claim {
	if s == nil || s.discovery == nil {
		return untaggedclaim.Claim{}
	}
	return unambiguousClaim(s.discovery.Devices(), tenant)
}

// unambiguousClaim binds the pure rule to this package's device-visibility rule
// (canSeeDevice — so the Provider scope "global" owns the untagged platform
// devices, exactly as the device list shows them). The Provider scope is the
// platform's own realm and keeps every one of its devices; an unbound scope
// ("") claims nothing, even though "" is the platform's ROW owner.
func unambiguousClaim(devices []models.Device, tenant string) untaggedclaim.Claim {
	t := normTenant(tenant)
	if t == "" {
		return untaggedclaim.Claim{}
	}
	return untaggedclaim.Unambiguous(devices,
		func(d models.Device) bool { return canSeeDevice(d, t, false) },
		owner.IsPlatform(t))
}
