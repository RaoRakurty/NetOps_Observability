// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"netops/backend/internal/rbac"
	"netops/backend/processors"
)

// Owner decision 14 (2026-12-14): data-handling rules have their own
// permission, sensitive_data:write. A role that holds it — and no
// administration at all — edits its own tenant's rules and nobody else's; a
// role that administers other things but not sensitive data is refused, and so
// is every read-level role, because a rule's pattern can hold what it hides.
func TestHidingRulesNeedTheSensitiveDataPermission(t *testing.T) {
	srv, s := newTestServerState(t)
	s.processors = processors.NewFileStore(filepath.Join(t.TempDir(), "processors.json"))
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	tenants := map[string]string{}
	for _, name := range []string{"A", "B"} {
		st, b := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "Rules org " + name})
		if st != 201 {
			t.Fatalf("org %s: %d %s", name, st, b)
		}
		st, b = do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Rules tenant " + name, "org_id": idOf(t, b)})
		if st != 201 {
			t.Fatalf("tenant %s: %d %s", name, st, b)
		}
		tenants[name] = idOf(t, b)
	}
	role := func(name string, perms map[string]int) string {
		t.Helper()
		st, b := do(t, srv, "POST", "/api/roles", admin, map[string]any{"name": name, "permissions": perms})
		if st != 201 {
			t.Fatalf("role %s: %d %s", name, st, b)
		}
		var r struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &r); err != nil || r.ID == "" {
			t.Fatalf("role %s id: %v %s", name, err, b)
		}
		return r.ID
	}
	user := func(name, roleID, tenant string) string {
		t.Helper()
		if st, b := do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": name, "password": "Passw0rd!2345", "role": roleID, "tenant_id": tenant,
		}); st != 201 {
			t.Fatalf("user %s: %d %s", name, st, b)
		}
		return login(t, srv, name, "Passw0rd!2345").Token
	}
	editorRole := role("Data handling editor", map[string]int{
		"overview": rbac.LevelRead, rbac.ModuleSensitiveData: rbac.LevelWrite, "administration": rbac.LevelNone,
	})
	infraAdminRole := role("Infrastructure writer", map[string]int{
		"infrastructure": rbac.LevelWrite, "administration": rbac.LevelWrite, rbac.ModuleSensitiveData: rbac.LevelRead,
	})
	editorA := user("rules-editor-a", editorRole, tenants["A"])
	editorB := user("rules-editor-b", editorRole, tenants["B"])
	infraA := user("infra-writer-a", infraAdminRole, tenants["A"])
	auditorA := user("auditor-a", "auditor", tenants["A"])

	ruleBody := map[string]any{"lane": "syslog", "type": "redact_pattern", "field": "message", "pattern_kind": "builtin", "pattern": "email"}
	st, b := do(t, srv, "POST", "/api/pipeline/processors", editorA, ruleBody)
	if st != 201 {
		t.Fatalf("editor with sensitive_data:write could not create: %d %s", st, b)
	}
	var mine processors.Rule
	if err := json.Unmarshal(b, &mine); err != nil || mine.TenantID != tenants["A"] {
		t.Fatalf("owner not stamped from the token: %s", b)
	}
	for _, path := range []string{"/api/pipeline/processors", "/api/pipeline/processors/catalog", "/api/pipeline/processors/" + mine.ID, "/api/pipeline/processors/" + mine.ID + "/versions"} {
		if st, b := do(t, srv, "GET", path, editorA, nil); st != http.StatusOK {
			t.Errorf("editor GET %s = %d %s", path, st, b)
		}
	}

	// Another tenant's editor: the rule does not exist for them.
	if st, _ := do(t, srv, "GET", "/api/pipeline/processors/"+mine.ID, editorB, nil); st != http.StatusNotFound {
		t.Errorf("tenant B editor read A's rule: %d, want 404", st)
	}
	if st, _ := do(t, srv, "DELETE", "/api/pipeline/processors/"+mine.ID, editorB, nil); st != http.StatusNotFound {
		t.Errorf("tenant B editor deleted A's rule: %d, want 404", st)
	}
	if st, b := do(t, srv, "GET", "/api/pipeline/processors?as_tenant="+tenants["A"], editorB, nil); st != http.StatusOK || json.Valid(b) && containsID(b, mine.ID) {
		t.Errorf("as_tenant into another org leaked A's rule: %d %s", st, b)
	}

	// No sensitive_data:write → no rules, whatever else the role administers.
	for who, tok := range map[string]string{"infrastructure writer": infraA, "auditor": auditorA} {
		for _, call := range [][2]string{{"GET", "/api/pipeline/processors"}, {"GET", "/api/pipeline/processors/catalog"}, {"POST", "/api/pipeline/processors"}, {"POST", "/api/pipeline/processors/preview"}} {
			var body any
			if call[0] == "POST" {
				body = ruleBody
			}
			if st, _ := do(t, srv, call[0], call[1], tok, body); st != http.StatusForbidden {
				t.Errorf("%s %s %s = %d, want 403", who, call[0], call[1], st)
			}
		}
	}
	// Reveal still needs sensitive_data:admin: the editor cannot read values.
	if st, _ := do(t, srv, "GET", "/api/pipeline/processors/unseal/audit", editorA, nil); st != http.StatusForbidden && st != http.StatusNotImplemented {
		t.Errorf("an editor reached the reveal trail: %d", st)
	}
}

func containsID(b []byte, id string) bool {
	var out struct {
		Rules []processors.Rule `json:"rules"`
	}
	if json.Unmarshal(b, &out) != nil {
		return false
	}
	for _, r := range out.Rules {
		if r.ID == id {
			return true
		}
	}
	return false
}
