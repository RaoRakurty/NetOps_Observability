// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"strings"
	"testing"
)

// The SSH server banner comes from the device; the console shows it. It must
// reach the browser as bounded, printable ASCII.
func TestSSHServerBannerIsBoundedPrintableASCII(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"ordinary", []byte("SSH-2.0-Cisco-1.25"), "SSH-2.0-Cisco-1.25"},
		{"control bytes dropped", []byte("SSH-2.0-x\x1b[31m\r\nevil"), "SSH-2.0-x[31mevil"},
		{"non-ASCII dropped", []byte("SSH-2.0-\xff\xfeOpenSSH"), "SSH-2.0-OpenSSH"},
		{"empty", nil, ""},
	}
	for _, c := range cases {
		if got := sshServerBanner(c.in); got != c.want {
			t.Errorf("%s: sshServerBanner(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
	long := sshServerBanner([]byte("SSH-2.0-" + strings.Repeat("A", 500)))
	if len(long) != 64 {
		t.Fatalf("a long banner is cut to 64 characters, got %d", len(long))
	}
}
