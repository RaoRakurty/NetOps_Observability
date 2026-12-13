// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"errors"
	"testing"

	"netops/backend/collectors"
	"netops/backend/internal/configstore"
	"netops/backend/internal/devicessh"
	"netops/backend/internal/osprobe"
	"netops/backend/internal/vendorprofile"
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
		HostKeys: func(configstore.Device) devicessh.HostKeyPolicy {
			return devicessh.PinCheck{CheckFunc: func(string, string) (bool, bool) { return true, true }}
		},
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

// recordingGateway records which SSH path the rung took.
type recordingGateway struct{ exec, pty []string }

func (g *recordingGateway) Run(_ context.Context, _ configstore.Device, cmd string, _ int64) (string, error) {
	g.exec = append(g.exec, cmd)
	return "Cisco IOS XE Software, Version 17.03.02\n", nil
}

func (g *recordingGateway) RunInteractive(_ context.Context, _ configstore.Device, cmd string, _ int64) (string, error) {
	g.pty = append(g.pty, cmd)
	return "20.6.1\n", nil
}

// A Viptela vEdge prints nothing to an SSH exec, so its show version goes
// through the PTY path with the dialect's pager-off suffix; every other
// platform keeps the exec path. The command is the profile's, read-only.
func TestOSProbeRunnerUsesThePTYForInteractiveDialects(t *testing.T) {
	gw := &recordingGateway{}
	r := osProbeSSHRunner{gw: gw}
	if _, err := r.Run(context.Background(), osprobe.Target{DeviceID: "vedge-51", Vendor: "cisco", OSText: "Viptela SNMP agent"}, "show version"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(context.Background(), osprobe.Target{DeviceID: "cedge-40", Vendor: "cisco", OSText: "Cisco IOS XE Software"}, "show version"); err != nil {
		t.Fatal(err)
	}
	if len(gw.pty) != 1 || gw.pty[0] != "show version | nomore" || len(gw.exec) != 1 || gw.exec[0] != "show version" {
		t.Fatalf("pty %v exec %v", gw.pty, gw.exec)
	}
	// End to end through the rung: the vEdge's version lands as a parseable row value.
	src := osprobe.NewSSHSource(r, vendorprofile.Default())
	got, err := src.Probe(context.Background(), osprobe.Target{DeviceID: "vedge-51", Vendor: "cisco", OSText: "Viptela SNMP agent"})
	if err != nil || got != "Version 20.6.1" {
		t.Fatalf("vEdge probe = %q, %v", got, err)
	}
	osi := collectors.ResolveDeviceOS("cisco", "Viptela SNMP agent", got)
	if osi.Product != "viptela" || osi.Version != "20.6.1" {
		t.Fatalf("resolved %+v — matching needs product viptela + version 20.6.1", osi)
	}
}
