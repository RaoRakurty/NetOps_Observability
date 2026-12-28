// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"slices"
	"testing"
)

func TestSourceNames(t *testing.T) {
	a, b := "vmanage:nmsi-0011223344556677", "vmanage:nmsi-8899aabbccddeeff"
	for _, c := range []struct{ in, want []string }{
		{[]string{a, "r-1"}, []string{"vManage", "r-1"}},
		{[]string{a, b}, []string{"vManage (nmsi-0011223344556677)", "vManage (nmsi-8899aabbccddeeff)"}},
		{[]string{"acme:nmsi-0011223344556677"}, []string{"the controller"}},
		{[]string{"vmanage-lab", "r-1:192.0.2.1"}, []string{"vmanage-lab", "r-1:192.0.2.1"}}, // a device's own name is never replaced
	} {
		if got := SourceNames(c.in); !slices.Equal(got, c.want) {
			t.Errorf("SourceNames(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestNumbersAreRounded(t *testing.T) {
	for v, want := range map[float64]string{42.17857142857143: "42.2", 45: "45", 0.1: "0.1", 0.0123456: "0.012", 0: "0", -14.26: "-14.3", 1200.04: "1200", 99.97: "99.9"} {
		if got := number(v); got != want {
			t.Errorf("number(%v) = %q, want %q", v, got, want)
		}
	}
}
