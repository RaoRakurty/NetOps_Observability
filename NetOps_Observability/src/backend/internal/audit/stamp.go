// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import "strings"

// stamp.go — every record says in which role the person acted and how they had
// signed in (owner 2026-12-13). About eighty places write records; asking each
// to remember two more fields is how fields go missing, so both are filled here,
// on the way to the store. They are stored, not looked up later: a role changes,
// and a trail that answers with today's role is wrong about yesterday.

// SignIn values, the closed set of Event.SignIn.
const (
	SignInPassword = "password"
	SignInSSO      = "sso"
	SignInLDAP     = "ldap"
	SignInTACACS   = "tacacs"
	SignInAPIKey   = "api_key"
)

// Identity is what the account store knows about the person acting.
type Identity struct{ Role, SignIn string }

// Identify looks an account or API key up. ok=false: not a known principal.
type Identify func(id string) (Identity, bool)

// Stamped wraps a store so that every record names the role and the sign-in.
func Stamped(inner Repo, who Identify) Repo { return &stamped{Repo: inner, who: who} }

type stamped struct {
	Repo
	who Identify
}

func (s *stamped) Record(e Event)             { s.Repo.Record(s.stamp(e)) }
func (s *stamped) RecordStrict(e Event) error { return s.Repo.RecordStrict(s.stamp(e)) }

func (s *stamped) stamp(e Event) Event {
	id := SubjectOf(e)
	if id == "" || (e.Role != "" && e.SignIn != "") {
		return e
	}
	if who, ok := s.who(id); ok {
		if e.Role == "" {
			e.Role = who.Role
		}
		if e.SignIn == "" {
			e.SignIn = who.SignIn
		}
	}
	return e
}

// SubjectOf is the account a record is about: the actor, or for a sign-in or a
// background step the account it was for. "" when it names none.
func SubjectOf(e Event) string {
	if e.Actor != "" && !strings.HasPrefix(e.Actor, "system") {
		return e.Actor
	}
	for _, k := range []string{"account", "actor"} {
		if a, ok := e.Detail[k].(string); ok && a != "" {
			return a
		}
	}
	return ""
}
