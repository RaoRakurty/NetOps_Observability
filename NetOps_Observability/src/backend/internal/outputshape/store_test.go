// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func hideView(tenant, name, cmd string) View {
	return View{TenantID: tenant, Name: name, Command: cmd, Redact: []Redaction{{Pattern: `SN[0-9A-Z]{8}`}}}
}

func TestFileStoreIsolatesTenants(t *testing.T) {
	ctx := context.Background()
	st := NewFileStore("")
	a, err := st.Create(ctx, hideView("t-a", "A view", "show version"))
	if err != nil {
		t.Fatal(err)
	}
	if !ValidID(a.ID) || a.Version != 1 || a.TenantID != "t-a" {
		t.Fatalf("stamping: %+v", a)
	}
	if _, err := st.Create(ctx, hideView("t-b", "B view", "show version")); err != nil {
		t.Fatal(err)
	}
	listA, _ := st.List(ctx, "t-a")
	if len(listA) != 1 || listA[0].ID != a.ID {
		t.Fatalf("t-a list = %+v", listA)
	}
	if _, err := st.Get(ctx, "t-b", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant get: %v", err)
	}
	if _, err := st.Update(ctx, "t-b", a.ID, hideView("t-b", "stolen", "show version")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant update: %v", err)
	}
	if err := st.Delete(ctx, "t-b", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant delete: %v", err)
	}
	if got, _ := st.Get(ctx, "t-a", a.ID); got.Name != "A view" {
		t.Fatal("a cross-tenant write changed the row")
	}
	for _, scope := range []string{"", "*"} {
		if l, _ := st.List(ctx, scope); len(l) != 0 {
			t.Fatalf("scope %q listed %d rows", scope, len(l))
		}
		if _, err := st.Create(ctx, hideView(scope, "x", "show x")); !errors.Is(err, ErrNoTenant) {
			t.Fatalf("scope %q create: %v", scope, err)
		}
	}
}

func TestFileStoreUpdateKeepsIdentity(t *testing.T) {
	ctx := context.Background()
	st := NewFileStore("")
	a, _ := st.Create(ctx, hideView("t-a", "first", "show version"))
	next := hideView("t-a", "second", "show version")
	next.CreatedBy = "mallory"
	got, err := st.Update(ctx, "t-a", a.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != a.ID || got.Version != 2 || got.CreatedAt != a.CreatedAt || got.CreatedBy != a.CreatedBy || got.Name != "second" {
		t.Fatalf("identity not kept: %+v", got)
	}
}

func TestFileStoreOneViewPerCommandAndCeiling(t *testing.T) {
	ctx := context.Background()
	st := NewFileStore("")
	if _, err := st.Create(ctx, hideView("t-a", "one", "show version")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Create(ctx, hideView("t-a", "two", "SHOW  version")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	other := hideView("t-a", "three", "show version")
	other.Dialect = "arista-eos"
	b, err := st.Create(ctx, other)
	if err != nil {
		t.Fatalf("same command on another platform should be allowed: %v", err)
	}
	moved := hideView("t-a", "three", "show version")
	if _, err := st.Update(ctx, "t-a", b.ID, moved); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("an update onto an existing key: %v", err)
	}
	for i := 0; len(mustList(t, st, "t-a")) < MaxViewsPerTenant; i++ {
		if _, err := st.Create(ctx, hideView("t-a", "n", "show x "+itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Create(ctx, hideView("t-a", "over", "show over")); !errors.Is(err, ErrFull) {
		t.Fatalf("over the ceiling: %v", err)
	}
	if _, err := st.Create(ctx, hideView("t-b", "fine", "show over")); err != nil {
		t.Fatalf("another tenant's ceiling is its own: %v", err)
	}
}

func TestFileStorePersistsAndReloads(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "views.json")
	st := NewFileStore(path)
	a, err := st.Create(ctx, hideView("t-a", "kept", "show version"))
	if err != nil {
		t.Fatal(err)
	}
	re := NewFileStore(path)
	if re.LoadErr() != nil {
		t.Fatal(re.LoadErr())
	}
	got, err := re.Get(ctx, "t-a", a.ID)
	if err != nil || got.Name != "kept" || got.TenantID != "t-a" {
		t.Fatalf("reload: %+v %v", got, err)
	}
}

func TestFileStoreDropsBadRowsAndForgedTenants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "views.json")
	body := `{"": [{"id":"ov-000000000000000000000001","name":"x"}],
	          "t-a": [{"id":"not-an-id","name":"bad"},{"id":"ov-000000000000000000000002","name":"ok"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	st := NewFileStore(path)
	if st.LoadErr() == nil {
		t.Fatal("dropped rows were not reported")
	}
	l := mustList(t, st, "t-a")
	if len(l) != 1 || l[0].ID != "ov-000000000000000000000002" {
		t.Fatalf("list = %+v", l)
	}
}

func TestUnreadableFileRefusesWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "views.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := NewFileStore(path)
	if st.LoadErr() == nil {
		t.Fatal("a corrupt file was not reported")
	}
	if _, err := st.Create(context.Background(), hideView("t-a", "x", "show x")); !errors.Is(err, ErrStoreUnreadable) {
		t.Fatalf("write over an unreadable file: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "{not json" {
		t.Fatal("the unreadable file was replaced")
	}
}

func mustList(t *testing.T, st Store, tenant string) []View {
	t.Helper()
	l, err := st.List(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}
