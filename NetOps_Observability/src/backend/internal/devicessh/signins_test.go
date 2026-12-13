// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Against a real SSH server: the text of a refusal comes from the library.
func TestHowASignInEndedIsReported(t *testing.T) {
	for want, change := range map[string]func(*ConnParams){
		SignInOK:      func(*ConnParams) {},
		SignInRefused: func(p *ConnParams) { p.Creds.Password = "changed" },
		SignInHostKey: func(p *ConnParams) {
			p.HostKeys = PinCheck{CheckFunc: func(string, string) (bool, bool) { return false, false }}
		},
		SignInUnreachable: func(p *ConnParams) {
			p.Dialer = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no route") }
		},
		SignInOther: func(p *ConnParams) { p.Creds.Username = "" },
	} {
		_, p := connDevice(t, nil)
		change(&p)
		var got []string
		p.OnSignIn = func(err error) { got = append(got, SignInResult(err)) }
		if c, err := Connect(testCtx(t), p); err == nil {
			c.Close()
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("reported %q, want one %q", got, want)
		}
	}
}

func TestTheLastAnswerOfADeviceCounts(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	s := NewSignIns(func() time.Time { return now })
	refused := errors.New("ssh: handshake failed: ssh: unable to authenticate")
	for range 5 {
		s.Record("acme", "r1", refused)
	}
	s.Record("acme", "r2", refused)
	s.Record("acme", "r2", nil)
	s.Record("globex", "r1", nil) // the same name in another tenant
	s.Record("acme", "r1", fmt.Errorf("aborted: %w", context.Canceled))
	read := func() string {
		var b strings.Builder
		s.WriteMetrics(&b)
		return b.String()
	}
	out := read()
	for _, want := range []string{
		`netops_device_sign_ins_total{result="refused"} 6`, `netops_device_sign_ins_total{result="other"} 0`,
		`netops_device_sign_in_devices{result="refused"} 1`, `netops_device_sign_in_devices{result="ok"} 2`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
	if strings.Contains(out, "acme") || strings.Contains(out, "r1") {
		t.Error("the metrics name a tenant or a device")
	}
	now = now.Add(signInKeep + time.Minute)
	if out := read(); !strings.Contains(out, `netops_device_sign_in_devices{result="refused"} 0`) || len(s.last) != 0 {
		t.Errorf("an old answer still counts:\n%s", out)
	}
	var none *SignIns
	none.Record("acme", "r1", nil)
	none.WriteMetrics(&strings.Builder{})
}
