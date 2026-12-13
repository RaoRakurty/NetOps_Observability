// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"slices"
	"strings"
)

// view.go — what kind of activity a record is, for the Audit Log page.
//
// The trail is complete (owner 2026-10-18) and most of it is upkeep: on the lab
// one terminal session wrote 293 rows of keystrokes. A reader asks "who changed,
// signed in or took a copy", so each record has one Kind, and upkeep that only
// repeats another record is Routine. Both are decided here twice, in Go for the
// file store and in SQL for Postgres, from the same lists; a test runs the same
// records through both. Nothing here decides what is STORED.
type Kind string

const (
	KindChange Kind = "change" // a person or an API key changed something
	KindSignIn Kind = "signin" // signed in or out, was refused, or a session ended
	KindAccess Kind = "access" // took a document, or opened a console
	KindRead   Kind = "read"   // looked something up
	KindSystem Kind = "system" // Correlix's own background work
)

// Kinds is the closed set, in display order.
func Kinds() []Kind { return []Kind{KindChange, KindSignIn, KindAccess, KindRead, KindSystem} }

// ParseKinds reads a comma-separated list. ok=false names an unknown kind.
func ParseKinds(s string) (kinds []Kind, ok bool) {
	for _, p := range strings.Split(s, ",") {
		k := Kind(strings.TrimSpace(p))
		if !slices.Contains(Kinds(), k) {
			return nil, false
		}
		if !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	return kinds, true
}

var (
	// readPaths POST only because their question does not fit a URL, or are the
	// browser's own checks; none changes anything.
	readPaths = []string{"/api/logs/search", "/api/logs/severity-counts", "/api/ai/ask",
		"/api/appid/resolve/batch", "/api/auth/refresh", "/api/auth/osd-gate"}
	signInPaths = []string{"/api/auth/login", "/api/auth/logout", "/api/auth/change-password",
		"/api/auth/mfa/login", "/api/auth/mfa/setup", "/api/auth/mfa/activate", "/api/auth/mfa/disable",
		"/api/auth/ldap/login", "/api/auth/tacacs/login", "/api/auth/sso/login", "/api/auth/sso/callback", "/login.sso"}
	// routinePaths, when accepted, only repeat what another record says: the
	// session records name the person who signed in or out.
	routinePaths = []string{"/api/auth/login", "/api/auth/logout", "/api/auth/mfa/login",
		"/api/auth/ldap/login", "/api/auth/tacacs/login", "/api/auth/refresh", "/api/auth/console-gate",
		"/session/SESSION_REFRESHED"}
	// routineSuffixes are the keystrokes and window sizes of an open terminal;
	// the terminal's own SSH_OPEN and SSH_CLOSE records carry the session.
	routineSuffixes = []string{"/ssh/sessions/input", "/ssh/sessions/resize"}
	accessMethods   = []string{MethodDownload, "CONSOLE"}
	readMethods     = []string{"GET", "HEAD", "LOG_READ"}
)

// KindOf classifies one record. Keep in step with kindSQL.
func KindOf(e Event) Kind {
	switch {
	case strings.HasPrefix(e.Actor, "system") || e.Method == "WORKER" || IsSystemDelivery(e):
		return KindSystem
	case e.Method == "SESSION" || slices.Contains(signInPaths, e.Path):
		return KindSignIn
	case slices.Contains(accessMethods, e.Method):
		return KindAccess
	case slices.Contains(readMethods, e.Method) || slices.Contains(readPaths, e.Path):
		return KindRead
	default:
		return KindChange
	}
}

var kindSQL = `CASE WHEN COALESCE(data->>'actor','') LIKE 'system%' OR data->>'method' = 'WORKER' OR NOT (` + notSystemDelivery + `) THEN 'system'
 WHEN data->>'method' = 'SESSION' OR data->>'path' IN (` + sqlList(signInPaths) + `) THEN 'signin'
 WHEN data->>'method' IN (` + sqlList(accessMethods) + `) THEN 'access'
 WHEN data->>'method' IN (` + sqlList(readMethods) + `) OR data->>'path' IN (` + sqlList(readPaths) + `) THEN 'read'
 ELSE 'change' END`

// IsRoutine reports an accepted record that only repeats another. Keep in step
// with notRoutineSQL.
func IsRoutine(e Event) bool {
	if e.Decision != "allow" {
		return false
	}
	return IsSystemDelivery(e) || slices.Contains(routinePaths, e.Path) ||
		slices.ContainsFunc(routineSuffixes, func(s string) bool { return strings.HasSuffix(e.Path, s) })
}

// notRoutineSQL starts with notSystemDelivery on its own, so the partial index
// of migration 0088 still serves the page.
var notRoutineSQL = notSystemDelivery + ` AND NOT (data->>'decision' = 'allow' AND (data->>'path' IN (` + sqlList(routinePaths) + `)` +
	func() string {
		s := ""
		for _, suffix := range routineSuffixes {
			s += ` OR data->>'path' LIKE '%` + suffix + `'`
		}
		return s
	}() + `))`

// refusedSQL and IsRefused: somebody was turned away, or the request failed. A
// session that ran out is recorded as "deny" but nobody was refused.
const refusedSQL = `(data->>'decision' IN ('deny','error') AND data->>'method' <> 'SESSION')`

// IsRefused is refusedSQL for the file store.
func IsRefused(e Event) bool {
	return (e.Decision == "deny" || e.Decision == "error") && e.Method != "SESSION"
}

// About reports whether a record is by or about an account: the actor, or the
// account a sign-in or a background step was for.
func About(e Event, account string) bool {
	if e.Actor == account {
		return true
	}
	a, ok := e.Detail["account"].(string)
	return ok && a == account
}

// sqlList quotes constants of this file. No caller input ever reaches it.
func sqlList(items []string) string {
	return "'" + strings.Join(items, "','") + "'"
}

// Result filters, the closed set of Query.Result.
const (
	ResultAccepted = "accepted"
	ResultRefused  = "refused"
)

// keep applies the view filters for the file store.
func (q Query) keep(e Event) bool {
	switch {
	case q.HideRoutine && IsRoutine(e):
		return false
	case len(q.Kinds) > 0 && !slices.Contains(q.Kinds, KindOf(e)):
		return false
	case q.Account != "" && !About(e, q.Account):
		return false
	case q.Result == ResultRefused && !IsRefused(e), q.Result == ResultAccepted && IsRefused(e):
		return false
	}
	return true
}

// where adds the same filters as SQL. Only kinds and the account are caller
// input, and both are bound as parameters.
func (q Query) where(conds []string, bind func(any) string) []string {
	if q.HideRoutine {
		conds = append(conds, notRoutineSQL)
	}
	if len(q.Kinds) > 0 {
		kinds := make([]string, len(q.Kinds))
		for i, k := range q.Kinds {
			kinds[i] = string(k)
		}
		conds = append(conds, "("+kindSQL+") = ANY("+bind(kinds)+")")
	}
	if q.Account != "" {
		p := bind(q.Account)
		conds = append(conds, "(data->>'actor' = "+p+" OR data->'detail'->>'account' = "+p+")")
	}
	switch q.Result {
	case ResultRefused:
		conds = append(conds, refusedSQL)
	case ResultAccepted:
		conds = append(conds, "NOT "+refusedSQL)
	}
	return conds
}
