// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cfgparse

import (
	"fmt"
	"strconv"
	"strings"

	"netops/backend/internal/srlpath"
)

// recognize.go — the FAIL-CLOSED boundary.
//
// A predicate is a pattern over a grammar. Handed text in a shape it does not
// know, every pattern simply fails to match, and "the insecure statement is
// absent" renders as PASS — a clean bill of health for a device nothing read.
// internal/hardening learned this the hard way (DialectPack.Recognize, tracker
// 296); this is the same test, made once for every consumer of the parser.
//
// Each shape test is CONSERVATIVE in the same sense: rejecting a genuine
// capture would blind every rule for that dialect, so the bar is "not one
// statement of this grammar is visible" or "most of what is visible is another
// grammar" — never "this config looks unusual".

// Recognize reports whether text is a configuration in the hinted dialect's
// grammar, returning the dialect it was recognized as. It refuses — never
// guesses — an unknown hint, an empty capture, a capture in a different
// rendering, or another platform's configuration; the error wraps
// ErrUnknownDialect, ErrNotRecognized or a bound/malformed error and carries an
// operator-facing reason that never quotes the configuration.
//
// It applies the default Limits; Parse with explicit limits answers the same
// question and also returns the tree.
func Recognize(hint Dialect, text string) (Dialect, error) {
	t, err := Parse(hint, text, Limits{})
	if err != nil {
		return DialectUnknown, err
	}
	return t.Dialect, nil
}

// notRecognized builds the refusal error.
func notRecognized(d Dialect, reason string) error {
	return fmt.Errorf("%w as %s: %s", ErrNotRecognized, string(d), reason)
}

// ─── FormSet: shape checked on the lines, before parsing ─────────────────────

// checkSetShape is the set-form test: statements of the hinted grammar must be
// present and must outnumber statements of any other grammar.
func checkSetShape(d Dialect, stmts []stmt) error {
	statements, foreign, considered := 0, 0, 0
	for _, st := range stmts {
		t := st.first
		considered++
		junos := isJunosStatement(t)
		srl := srlpath.IsStatement(t)
		switch d {
		case DialectJunosSet:
			if junos {
				statements++
			} else if srl || isForeignToSet(t) {
				foreign++
			}
		case DialectSRLinux:
			if srl {
				statements++
			} else if junos || isForeignToSet(t) {
				foreign++
			}
		}
	}
	return judge(d, considered, statements, foreign, setHint(d))
}

// isJunosStatement reports a Junos display-set statement: `set` or `deactivate`
// followed by a path that does NOT start with a slash (that would be SR Linux).
func isJunosStatement(t string) bool {
	verb, rest := splitVerb(t)
	if verb != "set" && verb != "deactivate" {
		return false
	}
	return rest != "" && rest[0] != '/'
}

// isForeignToSet reports a line that is unmistakably NOT a set-form statement:
// brace-form configuration (Junos `show configuration`, SR OS MD-CLI, JSON) or
// a statement opening an IOS-family / SR OS classic configuration.
func isForeignToSet(t string) bool {
	if strings.HasSuffix(t, "{") || t == "}" || strings.HasPrefix(t, "{") || strings.HasPrefix(t, "\"") {
		return true
	}
	first, _ := splitVerb(t)
	return isIOSVocabulary(first) || t == "configure" || t == "exit all"
}

func setHint(d Dialect) string {
	if d == DialectJunosSet {
		return "is this the brace-form `show configuration` rather than `| display set`?"
	}
	return "is this the brace-form `info` rather than `info flat`?"
}

// ─── FormIndented: shape checked on the parsed top level ──────────────────────

// checkIndentedShape is the indented-form test, run over the top-level
// statements of the parsed tree. Free text (banner and macro bodies) is not a
// statement and cannot vote.
func checkIndentedShape(d Dialect, nodes []*Node) error {
	statements, foreign, considered := 0, 0, 0
	for _, n := range nodes {
		if n.Kind != KindStatement {
			continue
		}
		considered++
		t := n.Text
		if isForeignToIndented(t) {
			foreign++
			continue
		}
		first, _ := splitVerb(t)
		switch d {
		case DialectIOS, DialectEOS:
			switch {
			case isIOSVocabulary(first):
				statements++
			case isViptelaOnlyTop(t) || t == "configure":
				foreign++
			}
		case DialectViptela:
			switch {
			case isViptelaTop(t):
				statements++
			case isIOSOnlyTop(first) || t == "configure":
				foreign++
			}
		case DialectSROS:
			switch {
			case t == "configure":
				statements++
			case isIOSOnlyTop(first) || isViptelaOnlyTop(t):
				foreign++
			}
		}
	}
	return judge(d, considered, statements, foreign, "")
}

// isForeignToIndented reports a top-level statement no indented dialect
// writes: a set-form statement, or brace / JSON structure.
func isForeignToIndented(t string) bool {
	if strings.HasPrefix(t, "set ") || strings.HasPrefix(t, "deactivate ") {
		return true
	}
	return strings.HasSuffix(t, "{") || t == "}" || strings.HasPrefix(t, "{") || strings.HasPrefix(t, "\"")
}

// isIOSVocabulary reports a first word that opens a top-level statement in the
// Cisco IOS / IOS-XE / NX-OS / Arista EOS configuration grammar. It is a
// positive signal list, not a parser: one hit is enough to accept.
func isIOSVocabulary(first string) bool {
	switch first {
	case "version", "hostname", "interface", "line", "router", "ip", "ipv6", "service",
		"no", "snmp-server", "logging", "aaa", "username", "enable", "ntp", "banner",
		"access-list", "boot", "boot-start-marker", "boot-end-marker", "feature", "vrf",
		"vlan", "spanning-tree", "control-plane", "crypto", "license", "policy-map",
		"class-map", "route-map", "key", "archive", "clock", "transceiver", "management",
		"daemon", "platform", "redundancy", "call-home", "sdwan", "cdp", "lldp", "mpls",
		"tacacs-server", "radius-server", "tacacs", "radius", "alias", "event", "track",
		"errdisable", "monitor", "hw-module", "memory", "power", "sflow", "end", "mac",
		"policy", "object-group", "port-channel", "qos", "copp", "dot1x", "udld",
		"vtp", "multilink", "subscriber", "diagnostic", "file", "parser", "login",
		"rmon", "privilege", "netconf-yang", "restconf", "telemetry", "flow", "zone",
		"zone-pair", "identity", "template", "ethernet", "ptp", "peer-filter", "router-id":
		return true
	}
	return false
}

// isIOSOnlyTop reports a first word that opens a top-level statement in the IOS
// family but never in Viptela vEdge or SR OS classic.
func isIOSOnlyTop(first string) bool {
	switch first {
	case "version", "hostname", "interface", "line", "router", "ip", "ipv6", "service",
		"username", "enable", "access-list", "boot", "feature", "spanning-tree",
		"control-plane", "crypto", "class-map", "route-map", "management", "sdwan":
		return true
	}
	return false
}

// isViptelaTop reports a top-level statement vEdge writes.
func isViptelaTop(t string) bool {
	switch t {
	case "system", "omp", "bfd", "security", "policy", "apps", "app-route", "banner", "snmp", "logging":
		return true
	}
	return isViptelaOnlyTop(t)
}

// isViptelaOnlyTop reports a top-level statement vEdge writes and IOS-XE
// (including an SD-WAN cEdge) does not: `vpn <n>`.
func isViptelaOnlyTop(t string) bool {
	verb, rest := splitVerb(t)
	if verb != "vpn" || rest == "" {
		return false
	}
	_, err := strconv.Atoi(rest)
	return err == nil
}

// ─── FormJSON ─────────────────────────────────────────────────────────────────

// checkJSONPrefix rejects text that is not a JSON object at all, before the
// decoder runs (so a mislabelled text capture reads "not recognized", not
// "malformed JSON").
func checkJSONPrefix(d Dialect, text string) error {
	if !strings.HasPrefix(strings.TrimSpace(text), "{") {
		return notRecognized(d, "the capture is not a JSON object")
	}
	return nil
}

// checkJSONShape requires config_db's TABLE structure: top-level keys are
// upper-case table names (DEVICE_METADATA, PORT, …). Another JSON document — an
// OpenConfig export keyed `openconfig-…:…`, a REST response — is refused.
func checkJSONShape(d Dialect, nodes []*Node) error {
	seen := map[string]bool{}
	tables, other := 0, 0
	for _, n := range nodes {
		if len(n.Path) == 0 || seen[n.Path[0]] {
			continue
		}
		seen[n.Path[0]] = true
		if isTableName(n.Path[0]) {
			tables++
		} else {
			other++
		}
	}
	return judge(d, len(seen), tables, other, "")
}

// isTableName reports a config_db table name: [A-Z][A-Z0-9_]*.
func isTableName(s string) bool {
	if s == "" || s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// judge turns the counts into the verdict shared by every shape test.
func judge(d Dialect, considered, statements, foreign int, hint string) error {
	switch {
	case considered == 0:
		return notRecognized(d, "the capture carries no configuration at all")
	case statements == 0:
		msg := "not one of its " + strconv.Itoa(considered) + " top-level statement(s) is in this grammar"
		if hint != "" {
			msg += " (" + hint + ")"
		}
		return notRecognized(d, msg)
	case foreign > statements:
		return notRecognized(d, strconv.Itoa(foreign)+" of its statements are another grammar's, against "+
			strconv.Itoa(statements)+" in this one — a mislabelled device or a different rendering")
	}
	return nil
}
