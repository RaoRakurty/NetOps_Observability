// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package cfgpredicate is a declarative predicate language over a parsed
// device configuration (internal/cfgparse) and its evaluator.
//
// One language serves two consumers: configuration-compliance auditing
// ("every VTY line accepts SSH only") and vendor-PSIRT feature-presence checks
// ("this advisory applies only when the HTTP server is enabled"). A rule is DATA
// — JSON authored by a benchmark or an advisory pack — compiled and validated
// at load, then evaluated with a bounded amount of work. It is pure: stdlib plus
// internal/cfgparse, no I/O, no global mutable state.
//
// # Rule document
//
//	{
//	  "id":           "ios-vty-ssh-only",          // [a-z0-9][a-z0-9._-]{0,127}, required
//	  "title":        "VTY lines accept SSH only", // optional, ≤ 512 bytes
//	  "dialects":     ["cisco-ios", "arista-eos"], // optional; omitted = every dialect
//	  "applies_when": <predicate>,                 // optional precondition
//	  "assert":       <predicate>                  // required
//	}
//
// A rule set (CompileSet) is a JSON array of rule documents with unique ids.
// Unknown fields are refused everywhere — a misspelt key must not silently
// become a rule that checks nothing.
//
// # Predicates
//
// A predicate is an object with EXACTLY ONE of these keys.
//
//	{"present": {"pattern": RE, "top_level": bool}}
//	    Pass when some statement's Text matches RE (Fail otherwise).
//	{"absent":  {"pattern": RE, "top_level": bool}}
//	    Pass when no statement's Text matches RE; Fail with the offending
//	    lines as evidence.
//	{"block": {"header": RE, "has": RE | "lacks": RE,
//	           "match": "every"|"any", "top_level": bool,
//	           "if_none": "pass"|"fail"|"not_applicable"}}
//	    Indented dialects only. Every statement matching header (at any depth,
//	    or only at the top level) is a block; has = some descendant matches,
//	    lacks = no descendant matches. "every" (default) requires every block
//	    to comply, "any" at least one. With no matching block the verdict is
//	    if_none (default not_applicable: "there is no VTY line" is not "every
//	    VTY line is fine").
//	{"path": {"prefix": [SEG, ...], "value": RE}}
//	    Set and JSON dialects only. Pass when some statement's Path starts with
//	    the prefix and — if value is given — the remainder (the tokens after the
//	    prefix, plus a JSON leaf's scalar, joined by single spaces) matches RE.
//	    A SEG is a literal token or a glob in which * matches any run of
//	    characters within ONE token ("ge-*", "*").
//	{"all": [P, ...]}   {"any": [P, ...]}   {"not": P}
//
// RE is a Go regular expression (RE2 syntax — linear-time matching, no
// backreferences or lookaround), unanchored unless you anchor it, matched
// against a statement's normalized Text (see cfgparse.Node): the trimmed line
// for indented dialects; the path tokens joined by single spaces with `set`
// removed for Junos / SR Linux (so `^system services telnet$`, and all three
// SR Linux spellings read the same); `TABLE key field value` for SONiC.
//
// Statement predicates never read free text (banner and macro bodies) and never
// read a Junos statement under a `deactivate`. A block predicate whose header is
// the banner itself may inspect that banner's body.
//
// # Verdicts
//
//	pass            the configuration was read and the assertion holds
//	fail            the configuration was read and the assertion does not hold
//	not_applicable  the rule's dialect scope or applies_when excludes this
//	                device, or a block assertion found no block (if_none)
//	not_assessed    no answer: no tree, a predicate of the wrong form for the
//	                dialect, or the work budget ran out — never render as clean
//
// applies_when: pass → evaluate assert; fail or not_applicable → not_applicable;
// not_assessed → not_assessed. not swaps pass/fail and keeps the others.
// all: any fail → fail, else any not_assessed → not_assessed, else any pass →
// pass, else not_applicable. any: the mirror image (pass decides).
//
// # Evidence
//
// A Result carries up to Options.MaxEvidence lines (line number + text) that
// decided the verdict; when applies_when held, its lines come first (the
// "affected because" context a PSIRT verdict needs). Text goes through the injected Redactor, then built-in
// key-material masks, then truncation; Reason never contains configuration
// text. The raw configuration is never returned.
//
// # Bounds
//
// Load: MaxRuleBytes, MaxPatternBytes, MaxPatternsPerRule, MaxPredicates,
// MaxPredicateDepth, MaxCombinatorArity, MaxPathSegments, and a cap on each
// pattern's compiled program size. Evaluation: Options.Budget weighted bytes of
// matching per rule; exhausting it yields not_assessed.
//
// # Examples
//
// Every interface must disable proxy ARP (IOS):
//
//	{"id": "ios-no-proxy-arp", "dialects": ["cisco-ios"],
//	 "assert": {"block": {"header": "^interface GigabitEthernet", "has": "^no ip proxy-arp$"}}}
//
// Every VTY line accepts SSH only, and has an inbound access-class:
//
//	{"id": "ios-vty-hardened", "dialects": ["cisco-ios"],
//	 "assert": {"all": [
//	   {"block": {"header": "^line vty ", "has": "^transport input ssh$"}},
//	   {"block": {"header": "^line vty ", "has": "^access-class \\S+ in\\b"}}]}}
//
// A PSIRT feature check — vulnerable only if the HTTP server is on and not
// restricted (not_applicable when the server is off):
//
//	{"id": "psirt-example-http", "dialects": ["cisco-ios"],
//	 "applies_when": {"present": {"pattern": "^ip http (secure-)?server$", "top_level": true}},
//	 "assert": {"present": {"pattern": "^ip http access-class ", "top_level": true}}}
//
// Junos: telnet must not be enabled (a deactivated statement does not count):
//
//	{"id": "junos-no-telnet", "dialects": ["junos-display-set"],
//	 "assert": {"not": {"path": {"prefix": ["system", "services", "telnet"]}}}}
//
// SONiC: the control-plane ACL binds SSH:
//
//	{"id": "sonic-ssh-acl", "dialects": ["sonic-config-db"],
//	 "assert": {"path": {"prefix": ["ACL_TABLE", "*", "services"], "value": "^SSH$"}}}
package cfgpredicate
