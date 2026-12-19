// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rbac

import (
	"encoding/json"
	"netops/backend/internal/platformdb"
	"os"
	"path/filepath"
	"testing"
)

// Owner decision 14 (2026-12-14): data-handling rules move from
// administration:admin to sensitive_data:write. Roles saved before the module
// existed have no entry for it and are never rewritten by NewRoleStore, so
// without this upgrade an Org Admin from mid-2026 would lose the Processors
// page. The upgrade grants exactly the rule editing such a role had — write,
// never reveal — and touches nothing that made a choice about the module.
func TestSavedAdminRolesKeepRuleEditing(t *testing.T) {
	t.Cleanup(platformdb.SwapBackendForTest(platformdb.FileKV{}))
	path := filepath.Join(t.TempDir(), "roles.json")
	saved := []Role{
		{ID: RoleOrgAdmin, Name: "Org Admin", Builtin: true, Permissions: map[string]int{
			"overview": LevelAdmin, "explore": LevelAdmin, "alerts": LevelAdmin, "infrastructure": LevelAdmin,
			"topology": LevelAdmin, "reports": LevelAdmin, "administration": LevelAdmin,
		}},
		{ID: "custom-old-admin", Name: "Old admin", Permissions: map[string]int{"administration": LevelAdmin}},
		{ID: "custom-chose-none", Name: "Admin, no sensitive data", Permissions: map[string]int{
			"administration": LevelAdmin, ModuleSensitiveData: LevelNone,
		}},
		{ID: "custom-writer", Name: "Admin of nothing", Permissions: map[string]int{"administration": LevelWrite}},
		{ID: RoleReadOnly, Name: "Read-only", Builtin: true, Permissions: map[string]int{"overview": LevelRead}},
	}
	b, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := NewRoleStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.UpgradedRoles(); len(got) != 2 || got[0] != "custom-old-admin" || got[1] != RoleOrgAdmin {
		t.Fatalf("upgraded = %v, want [custom-old-admin org-admin]", got)
	}
	for id, want := range map[string]int{
		RoleOrgAdmin:        LevelWrite, // rule editing kept, reveal NOT granted
		"custom-old-admin":  LevelWrite,
		"custom-chose-none": LevelNone, // an explicit choice stands
		"custom-writer":     LevelNone, // never could edit rules
		RoleReadOnly:        LevelNone,
	} {
		if !s.Allows(id, ModuleSensitiveData, want) || (want < LevelAdmin && s.Allows(id, ModuleSensitiveData, want+1)) {
			r, _ := s.Get(id)
			t.Errorf("%s sensitive_data = %d, want %d", id, r.Permissions[ModuleSensitiveData], want)
		}
	}
	// Nothing else in the grid moved.
	if r, _ := s.Get(RoleOrgAdmin); r.Permissions["administration"] != LevelAdmin || r.Permissions["reports"] != LevelAdmin {
		t.Errorf("org admin grid changed: %v", r.Permissions)
	}

	// Saved, so the next start finds the entry and changes nothing.
	again, err := NewRoleStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.UpgradedRoles(); len(got) != 0 {
		t.Errorf("second start upgraded %v again", got)
	}
	if !again.Allows(RoleOrgAdmin, ModuleSensitiveData, LevelWrite) || again.Allows(RoleOrgAdmin, ModuleSensitiveData, LevelAdmin) {
		t.Error("the upgrade did not persist exactly")
	}
}

// A fresh install's built-in roles already carry the module, so nothing is
// upgraded and Org Admin keeps reveal.
func TestFreshRolesNeedNoUpgrade(t *testing.T) {
	t.Cleanup(platformdb.SwapBackendForTest(platformdb.FileKV{}))
	s, err := NewRoleStore(filepath.Join(t.TempDir(), "roles.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.UpgradedRoles(); len(got) != 0 {
		t.Errorf("fresh store upgraded %v", got)
	}
	if !s.Allows(RoleOrgAdmin, ModuleSensitiveData, LevelAdmin) {
		t.Error("a fresh Org Admin lost reveal")
	}
	if s.Allows(RoleOperator, ModuleSensitiveData, LevelWrite) || s.Allows(RoleAuditor, ModuleSensitiveData, LevelWrite) {
		t.Error("operator or auditor can edit hiding rules")
	}
}
