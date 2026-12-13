// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"netops/backend/alerts"
)

// device_login_vault_test.go — the device-login store needs the vault when it is
// BUILT, because it keeps the one it is given. On 2026-12-13 newServer built the
// store 64 lines before it set srv.vault, and no saved device login could be
// read: backup, diagnostics, capture and verification all failed, while every
// unit test passed because each of them sets the vault itself.

func TestDeviceLoginsAreNotBuiltWithoutTheVault(t *testing.T) {
	s := &server{}
	if err := s.buildDeviceLogins(); err == nil || s.configLogins != nil {
		t.Fatalf("built a login store that can read nothing: %v", err)
	}
}

func TestNewServerHasItsVaultFromTheStart(t *testing.T) {
	src := mainSource(t)
	start := strings.Index(src, "\tsrv := &server{\n")
	if start < 0 {
		t.Fatal("newServer no longer builds the server the way this test reads it")
	}
	literal := src[start:]
	literal = literal[:strings.Index(literal, "\n\t}\n")]
	if !regexp.MustCompile(`(?m)^\t\tvault:\s+vault,`).MatchString(literal) {
		t.Error("the server literal does not set vault; whatever is built before a later assignment copies a nil one")
	}
	if strings.Contains(src, "srv.vault = ") {
		t.Error("srv.vault is assigned after the server was made")
	}
}

func TestPromMetricsReportsDeviceLogins(t *testing.T) {
	_, s := newTestServerState(t)
	s.alerts = alerts.NewEngine("", nil)
	scrape := func() string {
		rec := httptest.NewRecorder()
		s.handlePromMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}
	if body := scrape(); !strings.Contains(body, "netops_device_login_store_up 0\n") {
		t.Error("a server without a login store must say so")
	}
	t.Setenv("CONFIG_BACKUP_LOGINS_FILE", filepath.Join(t.TempDir(), "device_logins.json"))
	s.vault = newTestVault(t)
	if err := s.buildDeviceLogins(); err != nil {
		t.Fatal(err)
	}
	if body := scrape(); !strings.Contains(body, "netops_device_login_store_up 1\n") {
		t.Error("a working login store must read as up")
	}
}
