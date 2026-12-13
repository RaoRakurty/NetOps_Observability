// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_ssh_hostkey_isolation_test.go — saved device SSH keys belong to a
// tenant (§3a). Two tenants may both own a 10.0.0.1: neither may block, read or
// remove the other's pin, through the store or through the route.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netops/backend/models"
)

func TestTenantsAtOneAddressHaveTheirOwnPins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	s := newSSHHostStore(path)
	for tenant, fp := range map[string]string{"acme": "SHA256:a", "globex": "SHA256:g", "": "SHA256:p"} {
		if first, ok := s.check(tenant, "10.0.0.1", fp); !first || !ok {
			t.Fatalf("%q: first=%v ok=%v, want its own first use", tenant, first, ok)
		}
	}
	s = newSSHHostStore(path)
	if _, ok := s.check("acme", "10.0.0.1", "SHA256:g"); ok {
		t.Error("another tenant's key was accepted")
	}
	if was, err := s.forget("acme", "10.0.0.1"); err != nil || was != "SHA256:a" {
		t.Fatalf("forget = %q, %v", was, err)
	}
	if s.pinned("globex", "10.0.0.1") != "SHA256:g" || s.pinned("", "10.0.0.1") != "SHA256:p" {
		t.Error("forgetting one tenant's key touched another's")
	}
	if first, ok := s.check("acme", "10.0.0.1", "SHA256:new"); !first || !ok {
		t.Errorf("after forget: first=%v ok=%v", first, ok)
	}
	if was, err := s.forget("initech", "10.0.0.1"); err != nil || was != "" {
		t.Errorf("forgetting nothing = %q, %v", was, err)
	}
	if sshPinKey("a|b", "c") == sshPinKey("a", "b|c") || sshPinKey("a/b", "c") == sshPinKey("a", "c") {
		t.Error("two tenants can spell one pin key")
	}
}

// A pin written before pins had a tenant still protects: an upgrade must not
// turn every device back into a first use.
func TestAnOlderPinStillBindsUntilAdoptedOrForgotten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(path, []byte(`{"10.0.0.1":"SHA256:old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSSHHostStore(path)
	if _, ok := s.check("acme", "10.0.0.1", "SHA256:other"); ok {
		t.Fatal("a changed key passed because the pin had no tenant")
	}
	if first, ok := s.check("acme", "10.0.0.1", "SHA256:old"); first || !ok {
		t.Fatalf("the known key: first=%v ok=%v, want recognised", first, ok)
	}
	if was, err := s.forget("acme", "10.0.0.1"); err != nil || was != "SHA256:old" {
		t.Fatalf("forget = %q, %v", was, err)
	}
	s = newSSHHostStore(path)
	if got := s.pinned("acme", "10.0.0.1"); got != "" {
		t.Errorf("the old pin came back after a restart: %q", got)
	}
	if first, ok := s.check("acme", "10.0.0.1", "SHA256:new"); !first || !ok {
		t.Errorf("after forget: first=%v ok=%v", first, ok)
	}
	if _, ok := s.check("acme", "10.0.0.1", "SHA256:old"); ok {
		t.Error("the new pin does not bind")
	}
	if _, ok := s.check("globex", "10.0.0.1", "SHA256:new"); ok {
		t.Error("one tenant forgetting the old pin released it for another")
	}
}

func TestAPinThatCannotBeRemovedOnDiskStays(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s := newSSHHostStore(filepath.Join(dir, "pins.json"))
	s.check("acme", "10.0.0.1", "SHA256:a")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil { // the directory is now a file: every write fails
		t.Fatal(err)
	}
	if _, err := s.forget("acme", "10.0.0.1"); err == nil {
		t.Fatal("forget reported success without saving")
	}
	if got := s.pinned("acme", "10.0.0.1"); got != "SHA256:a" {
		t.Errorf("pin after a failed forget = %q, want it kept", got)
	}
	s.loadErr = errors.New("disk")
	if _, err := s.forget("acme", "10.0.0.1"); err == nil {
		t.Error("forget worked on pins nobody could read")
	}
}

func TestDeviceSSHHostKeyIsolation(t *testing.T) {
	srv, s, a, b := experienceFixtures(t)
	s.sshHosts = newSSHHostStore(filepath.Join(t.TempDir(), "pins.json"))
	const addr = "10.0.0.1"
	for id, f := range map[string]*orgFixture{"key-a": a, "key-b": b} {
		if err := s.discovery.Upsert(models.Device{ID: id, Name: id, Address: addr, TenantID: f.tenantID, Source: "manual"}); err != nil {
			t.Fatal(err)
		}
	}
	devA, _ := s.discovery.Get("key-a")
	devB, _ := s.discovery.Get("key-b")
	s.sshHosts.check(deviceTenant(devA), addr, "SHA256:a")
	s.sshHosts.check(deviceTenant(devB), addr, "SHA256:b")

	get := func(token, id string) (int, string) {
		code, body := do(t, srv, "GET", "/api/devices/"+id+"/ssh-host-key", token, nil)
		var v struct {
			Fingerprint string `json:"fingerprint"`
		}
		if code == 200 {
			if err := json.Unmarshal(body, &v); err != nil {
				t.Fatal(err)
			}
		}
		return code, v.Fingerprint
	}
	if code, fp := get(a.token, "key-a"); code != 200 || fp != "SHA256:a" {
		t.Errorf("own key = %d %q", code, fp)
	}
	if code, _ := get(a.token, "key-b"); code != 404 {
		t.Errorf("another tenant's key = %d, want 404", code)
	}
	if code, _ := do(t, srv, "DELETE", "/api/devices/key-b/ssh-host-key?as_tenant="+b.tenantID, a.token, nil); code != 404 {
		t.Errorf("removing another tenant's key = %d, want 404", code)
	}
	if code, _ := do(t, srv, "DELETE", "/api/devices/key-a/ssh-host-key", "", nil); code != 401 {
		t.Errorf("removal without a session = %d, want 401", code)
	}
	if code, _ := do(t, srv, "PUT", "/api/devices/key-a/ssh-host-key", a.token, nil); code != 405 {
		t.Errorf("PUT = %d, want 405", code)
	}
	if got := s.sshHosts.pinned(deviceTenant(devB), addr); got != "SHA256:b" {
		t.Fatalf("tenant B's pin = %q", got)
	}

	if code, body := do(t, srv, "DELETE", "/api/devices/key-a/ssh-host-key", a.token, nil); code != 200 {
		t.Fatalf("own removal = %d %s", code, body)
	}
	if _, fp := get(a.token, "key-a"); fp != "" {
		t.Errorf("key after removal = %q", fp)
	}
	if _, fp := get(b.token, "key-b"); fp != "SHA256:b" {
		t.Errorf("tenant B's key after tenant A's removal = %q", fp)
	}
	events, err := s.audit.List("", true, auditQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range events {
		if e.Detail["action"] == "ssh_host_key_forgotten" {
			found++
			if !strings.EqualFold(e.Tenant, a.tenantID) || e.Actor == "" || e.Detail["fingerprint"] != "SHA256:a" || e.Detail["device"] != "key-a" {
				t.Errorf("audit row = %+v", e)
			}
		}
	}
	if found != 1 {
		t.Errorf("%d audit rows for one removal, want 1", found)
	}

	// A read-only user may look, never remove.
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	if code, body := do(t, srv, "POST", "/api/users", admin, map[string]any{
		"username": "key-viewer", "password": "Passw0rd!2345", "role": "viewer", "tenant_id": b.tenantID}); code != 201 {
		t.Fatalf("create viewer: %d %s", code, body)
	}
	viewer := login(t, srv, "key-viewer", "Passw0rd!2345").Token
	if code, _ := get(viewer, "key-b"); code != 200 {
		t.Errorf("viewer read = %d", code)
	}
	if code, _ := do(t, srv, "DELETE", "/api/devices/key-b/ssh-host-key", viewer, nil); code != 403 {
		t.Errorf("viewer removal = %d, want 403", code)
	}
}
