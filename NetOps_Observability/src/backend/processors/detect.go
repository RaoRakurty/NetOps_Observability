// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

// detect.go — how a pattern finds and replaces a value, defined once and read
// twice: redact() runs it in the preview, vrlRewrite() compiles it for the
// pipeline.
//
// A detector is one or more VARIANTS applied in order. A variant is a pattern
// plus, optionally, a CHECK that a candidate must pass before it is touched
// (a 16-digit counter is not a card). Two named groups carry meaning:
//
//	(?P<p>…)  context that is kept ("SSN: "), so the line stays readable
//	(?P<v>…)  the value itself; without it the value is the whole match

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Variant is one shape of a sensitive value.
type Variant struct {
	Pattern string
	// Check names the validator a candidate must pass; "" accepts the shape.
	Check string
	// Numbers also tests values stored as JSON integers. Set only where the
	// check makes a counter that happens to fit the shape unlikely to pass.
	Numbers bool
}

// The checks. Each is checkGo plus checkVRL below, and the corpus runs both.
const (
	checkLuhn   = "luhn"
	checkMod97  = "mod97"
	checkSSN    = "ssn_area"
	checkNotBGP = "not_bgp_community"
	checkIPv4   = "ipv4"
)

// ipv4Octet is 0..255 without a leading-zero form longer than three digits.
const ipv4Octet = `(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]?[0-9])`

var (
	reHasPrefix = regexp.MustCompile(`\(\?P<p>`)
	reHasValue  = regexp.MustCompile(`\(\?P<v>`)
	reNonAlnum  = regexp.MustCompile(`[^0-9A-Za-z]`)
	reBGPComm   = regexp.MustCompile(`^[0-9]+:[0-9]+$`)
	reIPv4      = regexp.MustCompile(`^(?:` + ipv4Octet + `\.){3}` + ipv4Octet + `(?:\.[0-9]{1,5})?$`)
)

// variantsFor resolves a rule's pattern to what actually runs.
func variantsFor(r Rule) []Variant {
	if r.PatternKind == PatternBuiltin {
		mr, ok := ManagedRuleByID(r.Pattern)
		if !ok {
			return nil
		}
		vs := mr.variants()
		if r.Lane == laneFlows {
			// Every number in a flow record is a counter, a port or an
			// interface, stored in a typed column (validateFlowTarget).
			for i := range vs {
				vs[i].Numbers = false
			}
		}
		return vs
	}
	pat := r.Pattern
	if r.PatternKind == PatternLiteral {
		pat = regexEscape(pat)
	}
	if pat == "" {
		return nil
	}
	return []Variant{{Pattern: pat}}
}

// replacementFor is the token a rule writes. A rule adopted from an older
// catalog version may carry that version's default, which spelled out the
// context the detector now keeps by itself.
func replacementFor(r Rule) string {
	repl := r.ReplacementOrDefault()
	if r.PatternKind == PatternBuiltin {
		if mr, ok := ManagedRuleByID(r.Pattern); ok && mr.oldReplacement != "" && repl == mr.oldReplacement {
			return mr.Replacement
		}
	}
	return repl
}

func checkGo(check, v string) bool {
	switch check {
	case checkLuhn:
		d := reNonAlnum.ReplaceAllString(v, "")
		sum := 0
		for i := 0; i < len(d); i++ {
			x := int(d[len(d)-1-i] - '0')
			if i%2 == 1 {
				if x *= 2; x > 9 {
					x -= 9
				}
			}
			sum += x
		}
		return sum%10 == 0
	case checkMod97:
		d := strings.ToUpper(reNonAlnum.ReplaceAllString(v, ""))
		if len(d) < 5 {
			return false
		}
		rem := 0
		for _, c := range d[4:] + d[:4] {
			if c >= 'A' && c <= 'Z' {
				rem = (rem*100 + int(c-'A') + 10) % 97
			} else {
				rem = (rem*10 + int(c-'0')) % 97
			}
		}
		return rem == 1
	case checkSSN:
		d := reNonAlnum.ReplaceAllString(v, "")
		if len(d) != 9 || d[:3] == "000" || d[:3] == "666" || d[3:5] == "00" || d[5:] == "0000" {
			return false
		}
		// 9xx is never an SSN; with a group of 50 or more it is a taxpayer id.
		return d[0] != '9' || d[3:5] >= "50"
	case checkIPv4:
		return reIPv4.MatchString(v) && !strings.HasPrefix(v, "1.3.6.")
	case checkNotBGP:
		return !reBGPComm.MatchString(v)
	}
	return true
}

// checkVRL returns statements that set _ok from the candidate in _c. It is the
// VRL twin of checkGo. split(x, "") yields an empty first element, so a digit's
// index runs from 1 and _n - _i counts from the right.
func checkVRL(check string) string {
	switch check {
	case checkLuhn:
		return `_d = replace(_c, r'[^0-9]', ""); _n = strlen(_d); _sum = 0; ` +
			`for_each(split(_d, "")) -> |_i, _g| { _x = to_int(_g) ?? 0; ` +
			`if mod(_n - _i, 2) == 1 { _x = _x * 2; if _x > 9 { _x = _x - 9 } }; _sum = _sum + _x }; ` +
			`_ok = mod(_sum, 10) == 0`
	case checkMod97:
		return `_d = upcase(replace(_c, r'[^0-9A-Za-z]', "")); _rem = 0; _ok = false; ` +
			`if strlen(_d) >= 5 { ` +
			`for_each(split(slice!(_d, 4) + slice!(_d, 0, 4), "")) -> |_i, _g| { if _g != "" { ` +
			`_x, _xe = to_int(_g); ` +
			`if _xe == null { _rem = mod(_rem * 10 + _x, 97) } else { ` +
			`_rem = mod(_rem * 100 + find("ABCDEFGHIJKLMNOPQRSTUVWXYZ", _g) + 10, 97) } } }; ` +
			`_ok = _rem == 1 }`
	case checkSSN:
		return `_d = replace(_c, r'[^0-9]', ""); ` +
			`_ok = strlen(_d) == 9 && !match(_d, r'^(?:000|666)|^[0-9]{3}00|0000$$|^9[0-9]{2}[0-4]')`
	case checkIPv4:
		return `_ok = match(_c, r'^(?:` + ipv4Octet + `\.){3}` + ipv4Octet + `(?:\.[0-9]{1,5})?$$') && !starts_with(_c, "1.3.6.")`
	case checkNotBGP:
		return `_ok = !match(_c, r'^[0-9]+:[0-9]+$$')`
	}
	return `_ok = true`
}

// redact rewrites one string, reporting whether anything was replaced.
func redact(vs []Variant, s, repl string) (string, bool) {
	out := s
	for _, v := range vs {
		re := compiled(v.Pattern)
		if re == nil {
			continue
		}
		p, val := re.SubexpIndex("p"), re.SubexpIndex("v")
		if v.Check == "" {
			tmpl := repl
			if p >= 0 {
				tmpl = "${p}" + repl
			}
			out = re.ReplaceAllString(out, tmpl)
			continue
		}
		var b strings.Builder
		last := 0
		for _, m := range re.FindAllStringSubmatchIndex(out, -1) {
			group := func(i int) string {
				if i < 0 || m[2*i] < 0 {
					return ""
				}
				return out[m[2*i]:m[2*i+1]]
			}
			cand := group(0)
			if val >= 0 {
				cand = group(val)
			}
			b.WriteString(out[last:m[0]])
			if checkGo(v.Check, cand) {
				b.WriteString(group(p))
				b.WriteString(repl)
			} else {
				b.WriteString(group(0))
			}
			last = m[1]
		}
		b.WriteString(out[last:])
		out = b.String()
	}
	return out, out != s
}

// detects reports whether any variant finds a value in s.
func detects(vs []Variant, s string) bool {
	_, hit := redact(vs, s, "\x00")
	return hit
}

// vrlRewrite compiles the variants into statements that rewrite the string
// variable _s in place. Every variant must compile or none does: a detector
// that silently lost one of its shapes would preview a redaction the pipeline
// never performs. "" means not expressible.
func vrlRewrite(vs []Variant, repl string) string {
	var b strings.Builder
	for _, v := range vs {
		rex, ok := vrlRegex(v.Pattern)
		if !ok {
			return ""
		}
		keep := reHasPrefix.MatchString(v.Pattern)
		if v.Check == "" {
			tmpl := repl
			if keep {
				tmpl = "${p}" + repl
			}
			fmt.Fprintf(&b, "_s = replace(_s, %s, %s); ", rex, vrlString(tmpl))
			continue
		}
		// _m.string is always text to VRL's type checker, which refuses a fallback
		// on it; a named group may be absent, and needs one.
		cand, out := "_m.string", vrlString(repl)
		if reHasValue.MatchString(v.Pattern) {
			cand = `string(_m.v) ?? ""`
		}
		if keep {
			out = "(string(_m.p) ?? \"\") + " + out
		}
		fmt.Fprintf(&b, "_s = replace_with(_s, %s) -> |_m| { _c = %s; %s; if _ok { %s } else { _m.string } }; ",
			rex, cand, checkVRL(v.Check), out)
	}
	return b.String()
}

// wantsNumbers reports whether any variant also reads JSON integers.
func wantsNumbers(vs []Variant) bool {
	for _, v := range vs {
		if v.Numbers {
			return true
		}
	}
	return false
}

// numberVariants keeps only the variants that may touch a JSON integer.
func numberVariants(vs []Variant) []Variant {
	var out []Variant
	for _, v := range vs {
		if v.Numbers {
			out = append(out, v)
		}
	}
	return out
}

// sweepValue applies fn to every string (and, when num is set, every integer)
// inside a decoded JSON value, through objects AND arrays — the Go twin of
// VRL's map_values(recursive: true).
func sweepValue(v any, str, num func(string) (string, bool)) (any, bool) {
	switch t := v.(type) {
	case string:
		if next, hit := str(t); hit {
			return next, true
		}
	case float64:
		if num != nil && t == float64(int64(t)) {
			if next, hit := num(strconv.FormatInt(int64(t), 10)); hit {
				return next, true
			}
		}
	case map[string]any:
		changed := false
		for k, sub := range t {
			if next, hit := sweepValue(sub, str, num); hit {
				t[k] = next
				changed = true
			}
		}
		return t, changed
	case []any:
		changed := false
		for i, sub := range t {
			if next, hit := sweepValue(sub, str, num); hit {
				t[i] = next
				changed = true
			}
		}
		return t, changed
	}
	return v, false
}

// vrlSweepBody is the closure body for map_values: rewrite one value, and set
// _hit when it changed.
func vrlSweepBody(vs []Variant, repl string) string {
	str := vrlRewrite(vs, repl)
	if str == "" {
		return ""
	}
	body := "if is_string(_v) { _o = string(_v) ?? \"\"; _s = _o; " + str + "if _s != _o { _hit = true }; _s }"
	if nums := numberVariants(vs); len(nums) > 0 {
		body += " else if is_integer(_v) { _o = to_string(_v) ?? \"\"; _s = _o; " + vrlRewrite(nums, repl) +
			"if _s != _o { _hit = true; _s } else { _v } }"
	}
	return body + " else { _v }"
}

// ── redaction by field name ─────────────────────────────────────────────────

// keyPattern matches one field name the way people spell it: api_key is also
// apiKey, API-KEY and ApiKey.
func keyPattern(keys []string) string {
	alts := make([]string, 0, len(keys))
	for _, k := range keys {
		alts = append(alts, strings.ReplaceAll(regexEscape(k), "_", "[_-]?"))
	}
	// Longest first: RE2 alternation is leftmost-first.
	sort.SliceStable(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
	return strings.Join(alts, "|")
}

// jsonValuePattern matches one complete JSON value. Objects and arrays are
// bounded to keyValueDepth levels of nesting, because RE2 cannot count; it is
// string-aware, so a brace inside a value cannot end the match early.
func jsonValuePattern() string {
	const str = `"(?:[^"\\]|\\.)*"`
	obj := `\{(?:[^{}"]|` + str + `)*\}`
	arr := `\[(?:[^\[\]"]|` + str + `)*\]`
	for i := 1; i < keyValueDepth; i++ {
		obj = `\{(?:[^{}"]|` + str + `|` + obj + `)*\}`
		arr = `\[(?:[^\[\]"]|` + str + `|` + arr + `)*\]`
	}
	return `(?:` + str + `|-?[0-9][0-9.eE+-]*|true|false|` + obj + `|` + arr + `)`
}

const keyValueDepth = 3

// encodePlain is encode_json's twin: no HTML escaping.
func encodePlain(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// toText is the text of any value: scalars as VRL's to_string gives them, lists
// and objects as JSON. Reading those as "" would hide the value by destroying
// the fact that there was one.
func toText(v any) string {
	switch v.(type) {
	case map[string]any, []any:
		return encodePlain(v)
	}
	return toStr(v)
}
