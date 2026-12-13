// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
)

func TestKindOfAndRoutine(t *testing.T) {
	for _, c := range []struct {
		name          string
		e             Event
		kind          Kind
		routine, deny bool
	}{
		{"a change", Event{Actor: "u", Method: "PUT", Path: "/api/roles/noc", Decision: "allow"}, KindChange, false, false},
		{"identity provider settings are a change", Event{Actor: "u", Method: "PUT", Path: "/api/auth/oidc/config", Decision: "allow"}, KindChange, false, false},
		{"opening a terminal", Event{Actor: "u", Method: "SSH_OPEN", Path: "/api/devices/r1/ssh", Decision: "open"}, KindChange, false, false},
		{"keystrokes", Event{Actor: "u", Method: "POST", Path: "/api/devices/r1/ssh/sessions/input", Decision: "allow"}, KindChange, true, false},
		{"refused keystrokes are never routine", Event{Actor: "u", Method: "POST", Path: "/api/devices/r1/ssh/sessions/input", Decision: "deny"}, KindChange, false, true},
		{"session start", Event{Actor: "u", Method: "SESSION", Path: "/session/SESSION_CREATED", Decision: "allow"}, KindSignIn, false, false},
		{"session renewal", Event{Actor: "u", Method: "SESSION", Path: "/session/SESSION_REFRESHED", Decision: "allow"}, KindSignIn, true, false},
		{"a session that ran out refused nobody", Event{Actor: "u", Method: "SESSION", Path: "/session/SESSION_IDLE_EXPIRED", Decision: "deny"}, KindSignIn, false, false},
		{"accepted sign-in request", Event{Method: "POST", Path: "/api/auth/login", Decision: "allow"}, KindSignIn, true, false},
		{"refused sign-in", Event{Method: "POST", Path: "/api/auth/login", Decision: "deny"}, KindSignIn, false, true},
		{"a download", Event{Actor: "u", Method: MethodDownload, Path: "/api/x", Decision: "allow"}, KindAccess, false, false},
		{"a console", Event{Actor: "u", Method: "CONSOLE", Path: "/grafana", Decision: "allow"}, KindAccess, false, false},
		{"a log search", Event{Actor: "u", Method: "LOG_READ", Path: "/api/logs/search", Decision: "allow"}, KindRead, false, false},
		{"a refused read", Event{Actor: "u", Method: "GET", Path: "/api/roles", Decision: "deny"}, KindRead, false, true},
		{"a background step", Event{Actor: "system:packet-capture", Method: "WORKER", Path: "/api/devices/r1/pcap", Decision: "allow"}, KindSystem, false, false},
		{"a service call", Event{Method: "POST", Path: "/api/internal/x", Decision: "allow"}, KindSystem, true, false},
		{"a knock on a service door", Event{Method: "POST", Path: "/api/internal/x", Decision: "deny"}, KindChange, false, true},
	} {
		if got := KindOf(c.e); got != c.kind {
			t.Errorf("%s: kind %q, want %q", c.name, got, c.kind)
		}
		if got := IsRoutine(c.e); got != c.routine {
			t.Errorf("%s: routine %v", c.name, got)
		}
		if got := IsRefused(c.e); got != c.deny {
			t.Errorf("%s: refused %v", c.name, got)
		}
	}
}

func TestParseKinds(t *testing.T) {
	if k, ok := ParseKinds("change, signin,change"); !ok || len(k) != 2 {
		t.Errorf("%v %v", k, ok)
	}
	for _, bad := range []string{"", "change,", "x' OR 1=1"} {
		if _, ok := ParseKinds(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

type captureRepo struct {
	Repo
	got []Event
}

func (c *captureRepo) Record(e Event)             { c.got = append(c.got, e) }
func (c *captureRepo) RecordStrict(e Event) error { c.got = append(c.got, e); return nil }

func TestStampedNamesTheRoleAndTheSignIn(t *testing.T) {
	c := &captureRepo{}
	r := Stamped(c, func(id string) (Identity, bool) {
		return Identity{Role: "operator", SignIn: SignInSSO}, id == "u_1"
	})
	r.Record(Event{Actor: "u_1"})
	if err := r.RecordStrict(Event{Actor: "u_1", Role: "super-admin"}); err != nil { // an elevated role in force
		t.Fatal(err)
	}
	r.Record(Event{Detail: map[string]any{"account": "u_1"}}) // a refused sign-in
	r.Record(Event{Actor: "system:packet-capture", Detail: map[string]any{"account": "u_1"}})
	r.Record(Event{Actor: "u_gone"})
	r.Record(Event{})
	want := []string{"operator/sso", "super-admin/sso", "operator/sso", "operator/sso", "/", "/"}
	for i, w := range want {
		if got := c.got[i].Role + "/" + c.got[i].SignIn; got != w {
			t.Errorf("record %d: %q, want %q", i, got, w)
		}
	}
}

func TestWriteCSVNeverStartsAFormula(t *testing.T) {
	var b bytes.Buffer
	cells := []string{"=1+1", "+1", "-1", "@x", " =x", "plain", "a\"b,c\nd", ""}
	if err := WriteCSV(&b, []string{"a", "b", "c", "d", "e", "f", "g", "h"}, [][]string{cells}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	for i, got := range rows[1] {
		want := cells[i]
		if i < 5 {
			want = "'" + want
		}
		if got != want {
			t.Errorf("cell %d: %q, want %q", i, got, want)
		}
	}
	if strings.Contains(b.String(), "\n=") {
		t.Error("formula")
	}
}
