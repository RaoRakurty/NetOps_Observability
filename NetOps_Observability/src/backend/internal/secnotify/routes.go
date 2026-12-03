// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

// routes.go — WHICH of a tenant's destinations each message reaches (A5, owner
// policy 2026-12-03). DATA, like the registry: moving a lane between routes is
// an edit here and nowhere else, and the table is what the policy page shows.
// Per-tenant overrides are a tracked follow-up (tracker 501): this is the
// platform default every tenant gets.
//
//	critical  → every lane the tenant configured: Slack, Teams, PagerDuty,
//	            email contacts, SMS contacts
//	warning   → chat (Slack, Teams) + email contacts — never a page or a text
//	digest    → chat + email contacts (the daily digest, flapping notes)
//
// A resolve reaches exactly the lanes its message's start reached (the router
// records them at fire time), so a page that opened is the page that closes.

// Lanes — the destination classes a route names.
const (
	LaneChat   = "chat"   // the tenant's Slack and Teams lanes
	LanePaging = "paging" // the tenant's PagerDuty lane
	LaneEmail  = "email"  // the tenant's email contacts
	LaneSMS    = "sms"    // the tenant's SMS contacts
)

// Route keys.
const (
	RouteCritical = "critical"
	RouteWarning  = "warning"
	RouteDigest   = "digest"
)

// Route is one row of the delivery table.
type Route struct {
	Key   string   `json:"key"`
	Lanes []string `json:"lanes"`
	// When says, in words, which messages take this route.
	When string `json:"when"`
}

// Routes returns the delivery table (a fresh slice every call).
func Routes() []Route {
	return []Route{
		{Key: RouteCritical, Lanes: []string{LaneChat, LanePaging, LaneEmail, LaneSMS},
			When: "critical messages — every destination the workspace configured"},
		{Key: RouteWarning, Lanes: []string{LaneChat, LaneEmail},
			When: "warnings — chat and email, never a page or a text"},
		{Key: RouteDigest, Lanes: []string{LaneChat, LaneEmail},
			When: "the daily digest and flapping notes — chat and email"},
	}
}

// RouteFor names the route of one message: notices (digest, flapping) take the
// digest route; otherwise the message's severity decides.
func RouteFor(m Message) string {
	switch {
	case m.Kind == KindDigest || m.Kind == KindFlapping:
		return RouteDigest
	case m.Severity == SevCritical:
		return RouteCritical
	default:
		return RouteWarning
	}
}

// RouteLanes is the lane set of a route key (nil for an unknown key).
func RouteLanes(key string) []string {
	for _, r := range Routes() {
		if r.Key == key {
			return r.Lanes
		}
	}
	return nil
}

// RouteHas reports whether a route carries a lane.
func RouteHas(key, lane string) bool {
	for _, l := range RouteLanes(key) {
		if l == lane {
			return true
		}
	}
	return false
}
