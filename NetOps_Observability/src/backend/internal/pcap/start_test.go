// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// start_test.go — how each platform's capture starts, ends and is read back.

func capture(t *testing.T, device string, seconds int, gw func(*fakeGateway)) (Capture, *fakeGateway, time.Duration) {
	t.Helper()
	fx := newFixture(t, nil)
	fx.devices["acme-eos"] = Device{ID: "acme-eos", Address: "10.1.0.3", Vendor: "arista", OS: "EOS", TenantID: "acme"}
	fx.devices["acme-junos"] = Device{ID: "acme-junos", Address: "10.1.0.4", Vendor: "juniper", OS: "Junos", TenantID: "acme"}
	if gw != nil {
		gw(fx.gw)
	}
	began := time.Now()
	rec, err := fx.mgr.Start(t.Context(), fx.principal, fx.devices[device], StartRequest{Login: testLogin, Interface: "Ethernet1", DurationSec: seconds}, "a@acme")
	if err != nil {
		t.Fatal(err)
	}
	got, err := fx.store.Get(t.Context(), "acme", false, device, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got, fx.gw, time.Since(began)
}

func TestIOSXEReadsThePacketsFromTheCaptureBuffer(t *testing.T) {
	got, gw, _ := capture(t, "acme-iosxe", 1, func(g *fakeGateway) {
		g.answer = func(cmd string) (string, error) {
			if strings.HasPrefix(cmd, "show monitor capture ") {
				return ciscoDump, nil
			}
			return "", nil
		}
	})
	if got.Status != StatusStored || got.Packets != 2 {
		t.Fatalf("capture = %+v", got)
	}
	ran := strings.Join(gw.all(), "\n")
	if strings.Contains(ran, "FETCH") || strings.Contains(ran, "flash:") {
		t.Errorf("nothing is written to flash, so nothing may be copied or deleted there:\n%s", ran)
	}
	if !strings.Contains(gw.all()[len(gw.all())-1], "no monitor capture ") {
		t.Errorf("the capture point was not removed last:\n%s", ran)
	}
}

// The command already waited; waiting again doubled every capture, and one of
// 60 seconds ran out of time before its file was fetched.
func TestACommandThatWaitsIsNotWaitedForTwice(t *testing.T) {
	for _, device := range []string{"acme-eos", "acme-core", "acme-junos"} {
		got, gw, took := capture(t, device, 5, nil)
		if got.Status != StatusStored || took > 3*time.Second {
			t.Errorf("%s: %s after %s (%s)", device, got.Status, took, got.Error)
		}
		if want := device == "acme-junos"; want != (len(gw.limits) == 1 && gw.limits[0] == 5*time.Second) {
			t.Errorf("%s: interrupted after %v", device, gw.limits)
		}
	}
	if got, _, took := capture(t, "acme-iosxe", 1, nil); took < time.Second {
		t.Errorf("IOS-XE captures in the background, so its window must be waited out; took %s (%s)", took, got.Status)
	}
}

func TestACaptureEndedByItsTimeLimitIsStored(t *testing.T) {
	timedOut := func(g *fakeGateway) {
		g.answer = func(string) (string, error) {
			return "tcpdump: listening on et1\n12 packets captured\n", fmt.Errorf("%w: exit status 124", ErrCommandStatus)
		}
	}
	if got, _, _ := capture(t, "acme-eos", 1, timedOut); got.Status != StatusStored {
		t.Errorf("capture = %s (%s)", got.Status, got.Error)
	}
	// A lost connection is not a finished capture.
	got, gw, _ := capture(t, "acme-eos", 1, func(g *fakeGateway) {
		g.answer = func(string) (string, error) { return "", errors.New("connection lost") }
	})
	if got.Status != StatusFailed || strings.Contains(strings.Join(gw.all(), "\n"), "FETCH") {
		t.Errorf("capture = %s, ran %q", got.Status, gw.all())
	}
}

func TestTheOperatorSeesWhyTheDeviceDidNotCapture(t *testing.T) {
	got, gw, _ := capture(t, "acme-iosxe", 1, func(g *fakeGateway) {
		g.answer = func(string) (string, error) { return "  ^\n% Invalid input detected at '^' marker.\n", nil }
	})
	if got.Status != StatusFailed || !strings.Contains(got.Error, "% Invalid input detected") {
		t.Errorf("a refused command: %s, %q", got.Status, got.Error)
	}
	if n := len(gw.all()); n != 3 { // the refused command and the two of cleanup
		t.Errorf("went on after a refusal: %q", gw.all())
	}
	got, _, _ = capture(t, "acme-eos", 1, func(g *fakeGateway) {
		g.answer = func(string) (string, error) {
			return "tcpdump: Ethernet1: No such device exists\n", fmt.Errorf("%w: exit status 1", ErrCommandStatus)
		}
		g.fetchErr = errors.New("no such file")
	})
	if got.Status != StatusFailed || !strings.Contains(got.Error, "no such file") || !strings.Contains(got.Error, "No such device exists") {
		t.Errorf("a capture with no file: %s, %q", got.Status, got.Error)
	}
}

// Over a real connection: output and error stream come back with the failure.
func TestAFailedCommandReturnsWhatItPrinted(t *testing.T) {
	d := newHeldDevice(t, nil)
	h := d.gw.Hold(heldLogin, nil)
	defer h.Close()
	d.status = func(cmd string, ch ssh.Channel) uint32 {
		_, _ = ch.Stderr().Write([]byte("no such interface\n"))
		return 1
	}
	out, err := h.Exec(t.Context(), d.dev, "capture", 1000)
	if !errors.Is(err, ErrCommandStatus) || !strings.Contains(out, "no such interface") {
		t.Errorf("out = %q, err = %v", out, err)
	}
}
