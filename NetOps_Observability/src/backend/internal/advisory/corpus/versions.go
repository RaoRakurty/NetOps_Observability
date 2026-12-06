// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"net/url"
	"strings"

	"netops/backend/internal/advisory"
	"netops/backend/internal/vuln"
)

// versions.go — platform keys, version normalization and version-spec
// parsing. Ordering is vuln.CompareVersions (one network-OS ordering for the
// whole platform); this file only decides what is compared.

func parseURL(u string) (*url.URL, error) { return url.Parse(u) }

// vendorPrefixes are stripped from a product name before keying, so
// "Cisco IOS XE Software" and the inventory's "IOS-XE" key identically.
var vendorPrefixes = []string{"cisco", "paloaltonetworks", "fortinet", "juniper", "aristanetworks", "arista", "hpearubanetworking", "arubanetworks", "nokia", "huawei"}

// ProductKey folds a vendor product name — or an inventory platform string —
// onto the platform key space of the vendor profiles (vuln.NormProduct:
// iosxe, iosxr, nxos, asa, ios, panos, fortios, junos, eos, sros, srlinux,
// vrp…). Unknown names keep their normalized form, so two sources that spell
// a product the same way still meet.
func ProductKey(name string) string {
	n := productStem(name)
	switch {
	case n == "":
		return ""
	case strings.Contains(n, "adaptivesecurityappliance"):
		return "asa"
	case strings.Contains(n, "firewallthreatdefense"), strings.Contains(n, "firepowerthreatdefense"):
		return "ftd"
	// The three Catalyst SD-WAN control components are three platforms, one
	// per role, under their current and former (Viptela-era) names. Cisco CSAF
	// names the Manager and the Controller as product families ("Cisco
	// Catalyst SD-WAN Manager", "Cisco Catalyst SD-WAN Controller", live
	// corpus 2026-12-05); the inventory side keys a controller's own node by
	// the same product name (nms.ControllerNodeProduct).
	case n == "catalystsdwanmanager", n == "sdwanmanager", n == "sdwanvmanage", n == "vmanage":
		return "sdwanmanager"
	case n == "catalystsdwancontroller", n == "sdwancontroller", n == "sdwanvsmart", n == "sdwanvsmartcontroller",
		n == "vsmart", n == "vsmartcontroller":
		return "sdwancontroller"
	case n == "catalystsdwanvalidator", n == "sdwanvalidator", n == "sdwanvbond", n == "sdwanvbondorchestrator",
		n == "vbond", n == "vbondorchestrator":
		return "sdwanvalidator"
	case n == "catalystsdwan", n == "sdwan", n == "viptela", n == "vedge", n == "sdwanvedgerouters",
		strings.HasPrefix(n, "sdwanvedge"), n == "vedgerouter", n == "vedgecloud":
		// Cisco CSAF names the Viptela OS edges "Cisco SD-WAN vEdge Router" /
		// "… vEdge Cloud" (live corpus 2026-12-03): one platform.
		return "sdwan"
	case n == "iosxecatalystsdwan", n == "iosxesdwan":
		// IOS XE in SD-WAN (controller) mode — a cEdge — runs IOS XE releases
		// and reports itself as IOS XE. Folded onto iosxe so a cEdge is not
		// missed; whether the device runs in SD-WAN mode is a feature
		// predicate (the next change), and the row says the exposure is not
		// checked until then.
		return "iosxe"
	case n == "junosos", n == "junos":
		return "junos"
	case n == "junososevolved", n == "junosevolved":
		return "junosevolved"
	}
	return vuln.NormProduct(n)
}

// productStem is a product name normalized, without its vendor prefix and
// "software" suffix — what ProductKey's mapping reads.
func productStem(name string) string {
	n := vuln.NormProduct(name)
	for _, p := range vendorPrefixes {
		if strings.HasPrefix(n, p) && len(n) > len(p) {
			n = n[len(p):]
			break
		}
	}
	return strings.TrimSuffix(n, "software")
}

// unmappedKey is the key ProductKey gives a name no mapping case claims. A
// stored platform whose key equals it was keyed before a mapping for its
// product existed (see indexPlatforms).
func unmappedKey(name string) string {
	n := productStem(name)
	if n == "" {
		return ""
	}
	return vuln.NormProduct(n)
}

// NormalizeVersion trims a device- or advisory-side version to its comparable
// core: the first whitespace field, without a FortiOS ",build…" tail or a
// leading "v", lower-cased. Over-long input yields "" (unassessed, never a
// match).
func NormalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexAny(v, " \t\r\n"); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	// AOS-CX reports its image family first ("FL.10.13.1101"); HPE advisories
	// state the bare release ("10.13.1101").
	if len(v) > 3 && isLetter(v[0]) && isLetter(v[1]) && v[2] == '.' && v[3] >= '0' && v[3] <= '9' {
		v = v[3:]
	}
	if len(v) > 64 {
		return ""
	}
	return strings.ToLower(v)
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// validVersion reports whether s is a version token the matcher can order: it
// starts with a digit (after an optional "v") and holds only version
// characters. Anything else — prose such as "7.2.0 through 7.2.5", a
// placeholder, an injected string — is UNPARSED, which makes the device
// unassessed for that advisory, never "not affected".
func validVersion(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	if s == "" || len(s) > 64 || s[0] < '0' || s[0] > '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || isLetter(c) || strings.IndexByte(".()_+-", c) >= 0) {
			return false
		}
	}
	return true
}

// versionTokens splits a version into digit runs and letter runs (separators
// dropped), numeric runs stripped of leading zeros — the same tokenization
// vuln.CompareVersions orders by.
func versionTokens(v string) []string {
	v = NormalizeVersion(v)
	var toks []string
	var cur strings.Builder
	curDigit := false
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		t := cur.String()
		if curDigit {
			t = strings.TrimLeft(t, "0")
			if t == "" {
				t = "0"
			}
		}
		toks = append(toks, t)
		cur.Reset()
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			if cur.Len() > 0 && !curDigit {
				flush()
			}
			curDigit = true
			cur.WriteRune(r)
		case r >= 'a' && r <= 'z':
			if cur.Len() > 0 && curDigit {
				flush()
			}
			curDigit = false
			cur.WriteRune(r)
		default:
			flush()
		}
	}
	flush()
	return toks
}

// VersionKey is the exact-match identity of a version: its tokens, leading
// zeros stripped, joined by ".". 17.03.02a ≡ 17.3.2a, 16.09.01 ≡ 16.9.1,
// 9.3(8) ≡ 9.3.8 — and trailing letters stay significant (17.3.2a ≠ 17.3.2,
// 9.3(7a) ≠ 9.3(7)). A numeric suffix is significant too (ASA 9.16.1.28 is
// its own interim release, not a build of 9.16.1).
func VersionKey(v string) string { return strings.Join(versionTokens(v), ".") }

// hasPrefixTokens reports whether v's tokens start with prefix's tokens.
func hasPrefixTokens(v, prefix string) bool {
	vt, pt := versionTokens(v), versionTokens(prefix)
	if len(pt) == 0 || len(vt) < len(pt) {
		return false
	}
	for i := range pt {
		if vt[i] != pt[i] {
			return false
		}
	}
	return true
}

// Matches reports whether version v falls inside r. An unconstrained range
// matches nothing.
func (r Range) Matches(v string) bool {
	v = NormalizeVersion(v)
	if v == "" || r == (Range{}) {
		return false
	}
	if r.Prefix != "" && !hasPrefixTokens(v, r.Prefix) {
		return false
	}
	if r.StartIncl != "" && vuln.CompareVersions(v, r.StartIncl) < 0 {
		return false
	}
	if r.StartExcl != "" && vuln.CompareVersions(v, r.StartExcl) <= 0 {
		return false
	}
	if r.EndIncl != "" && vuln.CompareVersions(v, r.EndIncl) > 0 {
		return false
	}
	if r.EndExcl != "" && vuln.CompareVersions(v, r.EndExcl) >= 0 {
		return false
	}
	return true
}

// Constraint renders r in the seam's VersionConstraint shape. A train prefix
// becomes [prefix, next-train) when the prefix ends in a number.
func (r Range) Constraint() advisory.VersionConstraint {
	c := advisory.VersionConstraint{StartIncl: r.StartIncl, StartExcl: r.StartExcl, EndIncl: r.EndIncl, EndExcl: r.EndExcl}
	if r.Prefix != "" && c.StartIncl == "" && c.StartExcl == "" {
		c.StartIncl = r.Prefix
		if c.EndIncl == "" && c.EndExcl == "" {
			c.EndExcl = nextTrain(r.Prefix)
		}
	}
	return c
}

// nextTrain bumps the last numeric dot-field: "7.0" → "7.1". "" when the
// prefix does not end in a number.
func nextTrain(p string) string {
	i := strings.LastIndexByte(p, '.')
	last := p[i+1:]
	n := 0
	for _, r := range last {
		if r < '0' || r > '9' || n > 1_000_000 {
			return ""
		}
		n = n*10 + int(r-'0')
	}
	if last == "" {
		return ""
	}
	return p[:i+1] + itoa(n+1)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// spec is one parsed version expression from a CSAF product name.
type spec struct {
	exact    []string
	ranges   []Range
	all      bool
	unparsed string // the raw expression, when it could not be interpreted
}

// parseSpec interprets one CSAF version / range string. It understands the
// spellings the real feeds use:
//
//	"16.9.1a", "7.3(0)D1(1)"              exact (Cisco service_pack)
//	"FortiOS/8.0.0"                       exact after the product prefix (Fortinet)
//	"FortiOS/>=7.6.0|<=7.6.7"             range (Fortinet)
//	"FortiOS/7.0 all versions"            train prefix (Fortinet)
//	"PAN-OS 9.0 All"                      train prefix (Palo Alto)
//	"EOS version 4.34.2"                  exact after "<product> version" (Arista)
//	"vers:semver/>=10.16.0000|<=10.16.1000" vers range (HPE Aruba)
//	"vers:generic/PAN-OS<10.2.0-h3"       vers range with an embedded product (Palo Alto)
//	"vers:generic/>=1.0|<2.0"             vers range (CSAF 2.0 §3.1.3.3.4)
//
// product is the display product name used to strip an embedded prefix.
func parseSpec(raw, product string) spec {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(s), "vers:") {
		if i := strings.IndexByte(s, '/'); i >= 0 {
			s = s[i+1:]
		} else {
			return spec{unparsed: strings.TrimSpace(raw)}
		}
	}
	s = stripProduct(s, product)
	if len(s) > 8 && strings.EqualFold(s[:8], "version ") {
		s = strings.TrimSpace(s[8:])
	}
	low := strings.ToLower(s)
	var out spec
	switch {
	case low == "", low == "*", low == "all", low == "all versions":
		return spec{all: true}
	case strings.HasSuffix(low, " all versions"):
		out = prefixSpec(s[:len(s)-len(" all versions")])
	case strings.HasSuffix(low, " all"):
		out = prefixSpec(s[:len(s)-len(" all")])
	case strings.ContainsAny(s[:1], "<>=!") || strings.Contains(s, "|"):
		out = constraintSpec(s)
	default:
		out = spec{exact: []string{s}}
	}
	if !out.valid() {
		return spec{unparsed: strings.TrimSpace(raw)}
	}
	return out
}

// valid reports whether every version in the spec is interpretable and the
// spec says something.
func (s spec) valid() bool {
	if s.all {
		return true
	}
	if len(s.exact) == 0 && len(s.ranges) == 0 {
		return false
	}
	for _, e := range s.exact {
		if !validVersion(e) {
			return false
		}
	}
	for _, r := range s.ranges {
		for _, b := range []string{r.Prefix, r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
			if b != "" && !validVersion(b) {
				return false
			}
		}
	}
	return true
}

func prefixSpec(p string) spec {
	p = strings.TrimSpace(p)
	if p == "" {
		return spec{all: true}
	}
	return spec{ranges: []Range{{Prefix: p}}}
}

// stripProduct removes a leading product name ("FortiOS/", "PAN-OS ",
// "PAN-OS<") from s, case-insensitively.
func stripProduct(s, product string) string {
	product = strings.TrimSpace(product)
	if product == "" || len(s) < len(product) || !strings.EqualFold(s[:len(product)], product) {
		return s
	}
	rest := s[len(product):]
	if rest != "" && !strings.ContainsAny(rest[:1], "/ <>=!|") {
		return s // "FortiOSX…" is not the product FortiOS
	}
	return strings.TrimSpace(strings.TrimLeft(rest, "/ "))
}

// constraintSpec parses "|"-separated comparator constraints into intervals
// (vers semantics: a lower bound after an upper bound opens a new interval).
// "!=" exclusions are not modelled and are skipped.
func constraintSpec(s string) spec {
	var out spec
	var cur Range
	push := func() {
		if cur != (Range{}) {
			out.ranges = append(out.ranges, cur)
		}
		cur = Range{}
	}
	for _, c := range strings.Split(s, "|") {
		c = strings.TrimSpace(c)
		op := ""
		for _, o := range []string{">=", "<=", "!=", ">", "<", "="} {
			if strings.HasPrefix(c, o) {
				op = o
				break
			}
		}
		v := strings.TrimSpace(c[len(op):])
		if v == "" || len(v) > 64 {
			return spec{} // an empty or over-long bound: uninterpretable
		}
		switch op {
		case ">=", ">":
			if cur.StartIncl != "" || cur.StartExcl != "" || cur.EndIncl != "" || cur.EndExcl != "" {
				push()
			}
			if op == ">=" {
				cur.StartIncl = v
			} else {
				cur.StartExcl = v
			}
		case "<=", "<":
			if cur.EndIncl != "" || cur.EndExcl != "" {
				push()
			}
			if op == "<=" {
				cur.EndIncl = v
			} else {
				cur.EndExcl = v
			}
		case "=", "":
			out.exact = append(out.exact, v)
		}
	}
	push()
	return out
}

// lowerOnly reports a range with only a lower bound (">=X").
func (r Range) lowerOnly() bool {
	return (r.StartIncl != "" || r.StartExcl != "") && r.EndIncl == "" && r.EndExcl == "" && r.Prefix == ""
}

// upperOnly reports a range with only an upper bound ("<X").
func (r Range) upperOnly() bool {
	return (r.EndIncl != "" || r.EndExcl != "") && r.StartIncl == "" && r.StartExcl == "" && r.Prefix == ""
}
