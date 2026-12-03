// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"errors"
	"strings"
	"testing"
)

// FuzzParse drives arbitrary text through every dialect. `go test` runs the
// seed corpus; `go test -fuzz=FuzzParse` explores. Properties: no panic; a
// refusal wraps one of the package's error classes; an accepted tree is
// internally consistent (line numbers inside the input, Count matches the walk,
// depth within the limit, free text never at the top level).
func FuzzParse(f *testing.F) {
	for _, fx := range fixtures {
		f.Add(uint8(0), readFixture(f, fx.file))
	}
	for _, s := range []string{
		"", "\n", "!", "hostname r\nbanner motd ^C\n", "hostname r\nbanner motd ^Cx^C\n",
		"set system services telnet\ndeactivate system\n", "set /a[b=\"c\"]/d e\n", "set / !!! \"\n",
		`{"PORT":{"a":[1,[2,{"b":null}]]}}`, "configure\n    system\n    exit\nexit all\n",
		"vpn 0\n interface ge0/0\n !\n!\n", "\t\t\tx\n y\n", "set / a \"b\nc\"\n",
	} {
		f.Add(uint8(0), s)
	}
	classes := []error{ErrUnknownDialect, ErrNotRecognized, ErrTooLarge, ErrLineTooLong,
		ErrTooDeep, ErrTooManyNodes, ErrMalformed}
	dialects := Dialects()
	f.Fuzz(func(t *testing.T, _ uint8, text string) {
		lim := Limits{MaxBytes: 1 << 20, MaxDepth: 16, MaxNodes: 5000}
		for _, d := range dialects {
			tree, err := Parse(d, text, lim)
			if err != nil {
				known := false
				for _, c := range classes {
					if errors.Is(err, c) {
						known = true
					}
				}
				if !known {
					t.Fatalf("%s: unclassified error %v", d, err)
				}
				continue
			}
			nLines := strings.Count(text, "\n") + 1
			walked := 0
			tree.Walk(func(n *Node, depth int) bool {
				walked++
				if n.Line < 1 || n.Line > nLines {
					t.Fatalf("%s: line %d outside 1..%d", d, n.Line, nLines)
				}
				if depth >= lim.MaxDepth {
					t.Fatalf("%s: depth %d exceeds limit", d, depth)
				}
				if depth == 0 && n.Kind == KindText {
					t.Fatalf("%s: free text at the top level", d)
				}
				return true
			})
			if walked != tree.Count || tree.Count > lim.MaxNodes {
				t.Fatalf("%s: walked %d, Count %d", d, walked, tree.Count)
			}
		}
	})
}
