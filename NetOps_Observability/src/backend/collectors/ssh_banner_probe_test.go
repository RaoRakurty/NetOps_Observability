// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// sshStub answers one connection with greeting, then hands back everything the
// client sent before it stopped, and how the client left.
func sshStub(t *testing.T, greeting string) (addr string, got <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- "accept: " + err.Error()
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, greeting); err != nil {
			ch <- "write: " + err.Error()
			return
		}
		b, err := io.ReadAll(c)
		if err != nil {
			ch <- "left badly: " + err.Error()
			return
		}
		ch <- string(b)
	}()
	return ln.Addr().String(), ch
}

// A client that leaves without identifying itself is an error line in the
// device's log, every two minutes, for every device.
func TestTheBannerProbeIdentifiesItselfBeforeLeaving(t *testing.T) {
	addr, got := sshStub(t, "SSH-2.0-OpenSSH_9.6\r\n"+strings.Repeat("k", 1500))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := sshBannerProbe(ctx, addr, Target{}); err != nil {
		t.Fatal(err)
	}
	if sent := <-got; sent != sshIdent {
		t.Errorf("the server saw %q, want %q and a clean end", sent, sshIdent)
	}
	if len(sshIdent) > 255 || !strings.HasPrefix(sshIdent, "SSH-2.0-") || !strings.HasSuffix(sshIdent, "\r\n") || strings.Count(sshIdent, "-") != 2 {
		t.Errorf("%q is not an RFC 4253 §4.2 identification string", sshIdent)
	}
}

func TestTheBannerProbeSendsNothingToSomethingElse(t *testing.T) {
	addr, got := sshStub(t, "220 mail ready\r\n")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := sshBannerProbe(ctx, addr, Target{}); err == nil {
		t.Fatal("a server that is not SSH was reported as answering")
	}
	if sent := <-got; sent != "" {
		t.Errorf("sent %q to a server that is not SSH", sent)
	}
}

// A server that never stops talking must not hold the poll.
func TestTheBannerProbeIsBoundedByItsDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.WriteString(c, "SSH-2.0-silent\r\n")
		<-t.Context().Done()
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	start := time.Now()
	if err := sshBannerProbe(ctx, ln.Addr().String(), Target{}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the probe took %s to leave a server that says nothing more", took)
	}
}
