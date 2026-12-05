// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package vendorprofile

import (
	"fmt"
	"sort"
	"strings"
)

// advisory_checks.go — the READ-ONLY show-command contract for the advisory
// exposure checker (internal/advisory/exposure), which may run a command at a
// device to answer "is the vulnerable feature turned on?" when a vendor
// advisory names a show command for it.
//
// ANY READ-ONLY SHOW COMMAND, RULE-VALIDATED (owner decision 2026-12-03:
// "change allow list show commands for allow all show commands"). A curated
// predicate (internal/advisory/predicates) may carry the command TEXT itself
// (`"show": "show running-config | include ip http"`); it is accepted when it
// passes ValidateAdvisoryShowCommand — the ONE validator, applied when the
// predicate set loads AND again immediately before every run. The
// `show_commands` rows below are no longer a closed list every command must be
// declared in: they are NAMED SHORTCUTS a predicate may still reference by id
// (`"command": "cisco.snmp-user"`), held to the same validator.
//
// PROVENANCE. Commands come ONLY from curated predicate data and vendor
// profiles checked into this repository and reviewed like code. Vendor
// advisory text never chooses or composes a command at run time: an advisory is
// third-party content (CLAUDE.md §15), and the CSAF proposer
// (predicates/propose_test.go) is test-only — it writes proposals to a scratch
// directory for a human curator, never into the loaded set.
//
// THE RULES (ValidateAdvisoryShowCommand):
//
//   - at most MaxAdvisoryShowCommandBytes;
//   - the verb is exactly `show` (Cisco, Arista, Juniper, Nokia, SONiC) or
//     `display` (Huawei, HPE Comware), followed by at least one word — a
//     read-only display command. Device writes are prohibited (owner);
//   - no chaining, redirection or control byte (validateDeviceCommandBytes:
//     `;`, `&`, backtick, `$`, backslash, `>`, `<`, newline, tab …);
//   - no quote characters, and regular single spacing (trimmed, no double
//     space, no tab);
//   - every word before the pipe is plain: letters, digits and `. _ : / , -`
//     (no `>`/`>>` redirect, no `?` help, no glob, no regex);
//   - at most ONE pipe, and only a read-only output filter:
//     `include`, `exclude`, `section`, `begin`, `match`, `except` (each needs
//     a literal), `count` (literal optional: IOS takes one, Junos none) and
//     `no-more` (no argument). The literal is plain words (advisoryFilterLiteral)
//     — never a regex metacharacter. Every other pipe is REFUSED, by name or
//     not: `redirect`, `tee`, `append`, `save`, `file`, `format`, `json`,
//     `display`, `compare` … (several of them write files or change where
//     output goes on the device);
//   - a small DENYLIST of read-only commands that are known to harm a device
//     or are excessively heavy (advisoryDeniedShowCommand): the tech-support
//     bundle in every spelling and abbreviation (`show tech`, `show
//     tech-support …`, `show techsupport`), and `display
//     diagnostic-information` (and its abbreviations).
//
// A command a vendor warns can itself trigger an advisory (the LLDP DoS
// advisory and `show lldp`) is NOT globally denied — it is harmless on an
// unaffected device — but the curated predicate for that advisory reads the
// configuration only. That is a predicate-level choice a curator must keep;
// the runbook (docs/runbooks/advisory-exposure-checks.md) says so.
//
// Interactive families (Viptela vEdge) get the family's closed pager-off suffix
// appended by the executor, exactly as config capture does; the command text
// itself never carries it.

// MaxAdvisoryShowCommands bounds the named-shortcut rows per vendor document.
// It is a document-size bound only: a predicate may carry any command that
// passes the validator without a row here.
const MaxAdvisoryShowCommands = 32

// MaxAdvisoryShowCommandBytes bounds one command's text.
const MaxAdvisoryShowCommandBytes = 256

// AdvisoryChecks is a vendor document's advisory exposure-check block.
type AdvisoryChecks struct {
	ShowCommands []AdvisoryShowCommand `json:"show_commands,omitempty"`
}

// AdvisoryShowCommand is one named read-only command shortcut.
type AdvisoryShowCommand struct {
	// ID is what curated predicate data may reference ("cisco.ip-http-server-status").
	// It must be unique across the whole registry.
	ID string `json:"id"`
	// Command is the EXACT text sent to the device prompt.
	Command string `json:"command"`
	// Families are the config-capture families (ConfigCaptureFamilies) the
	// command may be sent to.
	Families []string `json:"families"`
	// MaxOutputBytes caps the response the executor keeps (0 = the executor's
	// default; never above its ceiling).
	MaxOutputBytes int64 `json:"max_output_bytes,omitempty"`
	// Notes records where the command was established (advisory reference,
	// live device).
	Notes string `json:"notes,omitempty"`
}

// advisoryFilterLiteral is the closed character set of a filter literal:
// words, never a pattern.
func advisoryFilterLiteral(s string) bool {
	if s == "" || strings.TrimSpace(s) != s || strings.Contains(s, "  ") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == ' ' || c == '_' || c == '/' || c == ':' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// advisoryCommandWord is the closed character set of one word before the pipe.
func advisoryCommandWord(w string) bool {
	if w == "" {
		return false
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '/' || c == ',' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// Filter argument policies.
const (
	filterArgRequired = iota + 1
	filterArgOptional
	filterArgNone
)

// advisoryFilterArgPolicy names the read-only output filters a command may
// pipe into, and whether each takes a literal. ok=false: not a read-only
// filter (redirect, tee, append, save, file, format, json, display …).
func advisoryFilterArgPolicy(verb string) (policy int, ok bool) {
	switch verb {
	case "include", "exclude", "section", "begin", "match", "except":
		return filterArgRequired, true
	case "count":
		return filterArgOptional, true
	case "no-more":
		return filterArgNone, true
	}
	return 0, false
}

// advisoryDeniedShowCommand is the DENYLIST of read-only commands that are
// known to harm a device or are excessively heavy. words are the command's
// words before any pipe, lower-cased; words[0] is the verb. CLIs accept
// unique-prefix abbreviations, so each entry matches its abbreviations too.
// It returns the reason, or "" when the command is not denied.
func advisoryDeniedShowCommand(words []string) string {
	if len(words) < 2 {
		return ""
	}
	verb, subject := words[0], words[1]
	// The tech-support bundle: minutes of CPU on the control plane, very
	// large output, and on some platforms an archive written to local flash.
	// `show tec`, `show tech`, `show tech-support …`, `show techsupport`.
	if strings.HasPrefix(subject, "tec") {
		return "the tech-support bundle is heavy on the device's control plane and is never run by a feature check"
	}
	// The display-verb equivalent: `display diagnostic-information` (and
	// `display diagn…` abbreviations). Not keyed on `show diagnostic …`,
	// which is a different, light command on show-verb CLIs.
	const diag = "diagnostic-information"
	if verb == "display" && (strings.HasPrefix(subject, diag) || (len(subject) >= 5 && strings.HasPrefix(diag, subject))) {
		return "the diagnostic-information bundle is heavy on the device's control plane and is never run by a feature check"
	}
	return ""
}

// ValidateAdvisoryShowCommand is the ONE read-only show-command validator
// (the rules are in this file's header). The predicate loader applies it to
// every literal command and the vendor-profile loader to every named row; the
// executor applies it AGAIN immediately before every run (a second gate: the
// data is embedded and reviewed, but the check is cheap and a refactor that
// bypassed load validation would still be caught).
func ValidateAdvisoryShowCommand(cmd string) error {
	if cmd == "" {
		return fmt.Errorf("vendorprofile: advisory show command is empty")
	}
	if len(cmd) > MaxAdvisoryShowCommandBytes {
		return fmt.Errorf("vendorprofile: advisory show command is %d bytes, at most %d", len(cmd), MaxAdvisoryShowCommandBytes)
	}
	if err := validateDeviceCommandBytes("advisory_checks", "show command", cmd); err != nil {
		return err
	}
	if strings.ContainsAny(cmd, "\"'") {
		return fmt.Errorf("vendorprofile: advisory show command %q contains a quote character", cmd)
	}
	parts := strings.Split(cmd, "|")
	head := parts[0]
	switch len(parts) {
	case 1:
	case 2:
		if !strings.HasSuffix(head, " ") || strings.HasSuffix(head, "  ") || !strings.HasPrefix(parts[1], " ") {
			return fmt.Errorf("vendorprofile: advisory show command %q: a filter is written ` | include <literal>`", cmd)
		}
		head = strings.TrimSuffix(head, " ")
		filter := strings.TrimPrefix(parts[1], " ")
		verb, lit, hasLit := strings.Cut(filter, " ")
		policy, ok := advisoryFilterArgPolicy(verb)
		if !ok {
			return fmt.Errorf("vendorprofile: advisory show command %q: `| %s` is not a read-only output filter (allowed: include, exclude, section, begin, match, except, count, no-more)", cmd, verb)
		}
		switch {
		case policy == filterArgNone && hasLit:
			return fmt.Errorf("vendorprofile: advisory show command %q: `| %s` takes no argument", cmd, verb)
		case policy == filterArgRequired && !hasLit:
			return fmt.Errorf("vendorprofile: advisory show command %q: `| %s` needs a literal", cmd, verb)
		case hasLit && !advisoryFilterLiteral(lit):
			return fmt.Errorf("vendorprofile: advisory show command %q: a filter literal is plain words (letters, digits, space, _ / : -)", cmd)
		}
	default:
		return fmt.Errorf("vendorprofile: advisory show command %q chains more than one filter", cmd)
	}
	words := strings.Split(head, " ")
	for _, w := range words {
		if w == "" {
			return fmt.Errorf("vendorprofile: advisory show command %q has irregular spacing", cmd)
		}
		if !advisoryCommandWord(w) {
			return fmt.Errorf("vendorprofile: advisory show command %q: %q is not a plain command word", cmd, w)
		}
	}
	if (words[0] != "show" && words[0] != "display") || len(words) < 2 {
		return fmt.Errorf("vendorprofile: advisory show command %q is not a read-only show/display command", cmd)
	}
	lower := make([]string, len(words))
	for i, w := range words {
		lower[i] = strings.ToLower(w)
	}
	if why := advisoryDeniedShowCommand(lower); why != "" {
		return fmt.Errorf("vendorprofile: advisory show command %q is denied: %s", cmd, why)
	}
	return nil
}

func validAdvisoryCheckID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && (c == '.' || c == '-' || c == '_'))
		if !ok {
			return false
		}
	}
	return true
}

// MaxAdvisoryOutputBytes is the ceiling on any show command's kept output.
const MaxAdvisoryOutputBytes int64 = 1 << 20

// validateAdvisoryChecks is the per-document half (ids, command contract,
// bounds). Family existence is cross-document and checked in build.
func validateAdvisoryChecks(name string, ac AdvisoryChecks) error {
	if len(ac.ShowCommands) > MaxAdvisoryShowCommands {
		return fmt.Errorf("vendorprofile: %s: advisory_checks declares %d show commands, at most %d", name, len(ac.ShowCommands), MaxAdvisoryShowCommands)
	}
	seen := map[string]bool{}
	for _, c := range ac.ShowCommands {
		if !validAdvisoryCheckID(c.ID) {
			return fmt.Errorf("vendorprofile: %s: advisory_checks show command id %q must match [a-z0-9][a-z0-9._-]{0,63}", name, c.ID)
		}
		if seen[c.ID] {
			return fmt.Errorf("vendorprofile: %s: advisory_checks show command id %q declared twice", name, c.ID)
		}
		seen[c.ID] = true
		if err := ValidateAdvisoryShowCommand(c.Command); err != nil {
			return fmt.Errorf("vendorprofile: %s: advisory_checks[%s]: %w", name, c.ID, err)
		}
		if len(c.Families) == 0 {
			return fmt.Errorf("vendorprofile: %s: advisory_checks[%s] names no capture family", name, c.ID)
		}
		for _, f := range c.Families {
			if f == "" || f != strings.ToLower(strings.TrimSpace(f)) {
				return fmt.Errorf("vendorprofile: %s: advisory_checks[%s] family %q must be lower-case and trimmed", name, c.ID, f)
			}
		}
		if c.MaxOutputBytes < 0 || c.MaxOutputBytes > MaxAdvisoryOutputBytes {
			return fmt.Errorf("vendorprofile: %s: advisory_checks[%s] max_output_bytes must be 0..%d", name, c.ID, MaxAdvisoryOutputBytes)
		}
	}
	return nil
}

// validParseDialectToken is the load-time FORMAT check on a config_capture
// parse_dialect. Which tokens are real dialects is internal/cfgparse's
// vocabulary; a test in this package pins every shipped value against it and
// the consumer refuses an unknown one at run time.
func validParseDialectToken(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && c == '-')) {
			return false
		}
	}
	return true
}

// indexAdvisoryChecks registers every document's allowlist once the capture
// families are known (a command naming an unknown family is a defect: it could
// never run, or would run at the wrong CLI).
func (r *Registry) indexAdvisoryChecks(docs []vendorDoc) error {
	families := map[string]bool{}
	for _, f := range r.configFamilies {
		families[f] = true
	}
	r.advShow = map[string]AdvisoryShowCommand{}
	for _, doc := range docs {
		for _, c := range doc.AdvisoryChecks.ShowCommands {
			if _, dup := r.advShow[c.ID]; dup {
				return fmt.Errorf("vendorprofile: advisory show command id %q is declared by two vendor documents", c.ID)
			}
			for _, f := range c.Families {
				if !families[f] {
					return fmt.Errorf("vendorprofile: %s: advisory_checks[%s] names %q, which is not a config capture family", doc.Vendor, c.ID, f)
				}
			}
			cc := c
			cc.Families = append([]string(nil), c.Families...)
			r.advShow[c.ID] = cc
		}
	}
	return nil
}

// AdvisoryShowCommand returns one allowlisted command by id (a copy).
func (r *Registry) AdvisoryShowCommand(id string) (AdvisoryShowCommand, bool) {
	c, ok := r.advShow[id]
	if !ok {
		return AdvisoryShowCommand{}, false
	}
	c.Families = append([]string(nil), c.Families...)
	return c, true
}

// AdvisoryShowCommandIDs returns every allowlisted command id, sorted.
func (r *Registry) AdvisoryShowCommandIDs() []string {
	out := make([]string, 0, len(r.advShow))
	for id := range r.advShow {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ConfigParseDialect returns the internal/cfgparse dialect id a capture
// family's running configuration is written in ("cisco-ios", "viptela-confd").
// ok=false: the family declares none, and a consumer must not guess one.
func (r *Registry) ConfigParseDialect(family string) (string, bool) {
	cc, ok := r.configCap[strings.ToLower(strings.TrimSpace(family))]
	if !ok || cc.ParseDialect == "" {
		return "", false
	}
	return cc.ParseDialect, true
}
