// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func mustChanges(t *testing.T, before, after any) []Change {
	t.Helper()
	out, err := Changes(before, after)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestChangesListsOnlyWhatDiffers(t *testing.T) {
	before := map[string]any{"role": "read-only", "email": "a@x", "mfa": false, "days": 90,
		"permissions": map[string]any{"devices": "read", "alerts": "read"}, "tags": []string{"a", "b"}}
	after := map[string]any{"role": "operator", "email": "a@x", "mfa": true, "days": 30,
		"permissions": map[string]any{"devices": "write", "alerts": "read"}, "tags": []string{"a"}}
	want := []Change{
		{"days", "90", "30"}, {"mfa", "off", "on"}, {"permissions.devices", "read", "write"},
		{"role", "read-only", "operator"}, {"tags", "a, b", "a"},
	}
	if got := mustChanges(t, before, after); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if got := mustChanges(t, before, before); got == nil || len(got) != 0 {
		t.Fatalf("no change must be an empty list, got %+v", got)
	}
	if got := mustChanges(t, nil, map[string]any{"role": "operator", "email": ""}); !reflect.DeepEqual(got, []Change{{"role", "", "operator"}}) {
		t.Errorf("created: %+v", got)
	}
	if got := mustChanges(t, map[string]any{"role": "operator"}, nil); !reflect.DeepEqual(got, []Change{{"role", "operator", ""}}) {
		t.Errorf("deleted: %+v", got)
	}
}

// A view that gains a secret by mistake must still not show it.
func TestChangesNeverShowsASecret(t *testing.T) {
	for _, field := range []string{"password", "new_password", "SSHPassword", "ssh_key", "private_key", "passphrase",
		"token", "api_key", "client_secret", "snmp_community", "password_hash", "credentials"} {
		for _, v := range []any{"s3cr3t-old", []string{"s3cr3t-old"}} {
			nested := map[string]any{"ssh": map[string]any{field: v}}
			got := mustChanges(t, nested, map[string]any{"ssh": map[string]any{field: "s3cr3t-new"}})
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || strings.Contains(string(b), "s3cr3t") {
				t.Errorf("%s: %s", field, b)
			}
		}
	}
	// A list of objects is not opened: its field names cannot be checked.
	got := mustChanges(t, nil, map[string]any{"users": []any{map[string]any{"password": "s3cr3t"}}})
	if len(got) != 1 || strings.Contains(got[0].New, "s3cr3t") {
		t.Errorf("list of objects: %+v", got)
	}
	// Settings ABOUT passwords are not secrets.
	got = mustChanges(t, map[string]any{"min_password_length": 8, "password_history": false},
		map[string]any{"min_password_length": 14, "password_history": true})
	if !reflect.DeepEqual(got, []Change{{"min_password_length", "8", "14"}, {"password_history", "off", "on"}}) {
		t.Errorf("a password policy must be readable: %+v", got)
	}
}

func TestChangesIsBounded(t *testing.T) {
	big := map[string]any{}
	for i := 0; i < 500; i++ {
		big["f"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26)] = strings.Repeat("é", 5000)
	}
	got := mustChanges(t, nil, big)
	if len(got) != maxChanges+1 || got[maxChanges].Field != "more" {
		t.Fatalf("%d entries", len(got))
	}
	if n := len([]rune(got[0].New)); n != maxValueRunes+1 {
		t.Errorf("value has %d characters", n)
	}
}

func TestChangesRefusesWhatItCannotDescribe(t *testing.T) {
	if _, err := Changes(nil, "just text"); err == nil {
		t.Error("a bare value has no field names")
	}
	if _, err := Changes(make(chan int), nil); err == nil {
		t.Error("a value with no JSON form must be an error, not an empty change")
	}
}
