// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"errors"
	"testing"

	"netops/backend/internal/configstore"
	"netops/backend/internal/osprobe"
)

// The identity probe's CLI rung uses the SAME account as the config backup:
// whatever the gateway resolves for the device (its owner's backup login, the
// platform default, or the .env account). It used to look only at the .env
// variable, so a login set in the product still read "not configured".
func TestOSProbeRunnerUsesTheBackupLoginNotOnlyTheEnv(t *testing.T) {
	t.Setenv(configstore.EnvSSHUser, "") // no .env account
	var asked configstore.Device
	gw := &configstore.SSHGateway{
		Credentials: func(_ context.Context, dev configstore.Device) (configstore.Credential, error) {
			asked = dev
			return configstore.Credential{}, configstore.ErrNoCredential
		},
		HostKeyCheck: func(string, string) (bool, bool) { return true, true },
	}
	_, err := osProbeSSHRunner{gw: gw}.Run(context.Background(),
		osprobe.Target{DeviceID: "dev-1", Address: "192.0.2.10", TenantID: "t_acme"}, "show version")
	if !errors.Is(err, osprobe.ErrNotConfigured) {
		t.Fatalf("no login anywhere must read as not configured (quiet), got %v", err)
	}
	if asked.ID != "dev-1" || asked.TenantID != "t_acme" {
		t.Fatalf("the gateway must be asked for THIS device's login (owner tenant), asked %+v", asked)
	}
}

func TestOSProbeRunnerWithoutAGatewayIsNotConfigured(t *testing.T) {
	_, err := osProbeSSHRunner{}.Run(context.Background(), osprobe.Target{DeviceID: "d"}, "show version")
	if !errors.Is(err, osprobe.ErrNotConfigured) {
		t.Fatalf("got %v", err)
	}
}
