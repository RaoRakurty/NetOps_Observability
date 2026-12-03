// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package vendorprofile

import (
	"fmt"
	"sort"
	"strings"
)

// advisory_checks.go — the CLOSED allowlist of read-only show commands the
// advisory exposure checker (internal/advisory/exposure) may run at a device to
// answer "is the vulnerable feature turned on?" when a vendor advisory names a
// show command for it.
//
// WHY IT LIVES HERE. A show command is vendor vocabulary, and vendor vocabulary
// lives in this registry (the ONE VENDOR VOCABULARY guard). The curated
// predicate data (internal/advisory/predicates) refers to a command only by its
// ID; the command TEXT is authored here, once, and validated at load. Vendor
// advisory text never chooses a command: an advisory is third-party content
// (CLAUDE.md §15), and the most it can do is lead a human curator to add an id
// here, through review.
//
// THE CONTRACT (validateAdvisoryShowCommand, enforced at load):
//
//   - the verb is `show` or `display` — a read-only display command;
//   - no chaining, redirection or control byte (validateDeviceCommandBytes);
//   - no quote characters;
//   - at most ONE pipe, and only `| include <literal>` or `| section <literal>`,
//     where the literal is plain words (letters, digits, space, `_`, `/`, `:`,
//     `-`) — no regex metacharacter, no second filter, no `| redirect`, no
//     `| append`, no `| tee` (the CLI filters that write files on IOS);
//   - the families it may run on are named explicitly and must be config
//     capture families the registry knows (the SSH gateway resolves a device to
//     a capture family, so the allowlist is keyed the same way).
//
// Interactive families (Viptela vEdge) get the family's closed pager-off suffix
// appended by the executor, exactly as config capture does; the command text
// itself never carries it.

// MaxAdvisoryShowCommands bounds the allowlist per vendor document.
const MaxAdvisoryShowCommands = 32

// AdvisoryChecks is a vendor document's advisory exposure-check block.
type AdvisoryChecks struct {
	ShowCommands []AdvisoryShowCommand `json:"show_commands,omitempty"`
}

// AdvisoryShowCommand is one allowlisted read-only command.
type AdvisoryShowCommand struct {
	// ID is what curated predicate data references ("cisco.ip-http-server-status").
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

// advisoryFilterLiteral is the closed character set of an include/section
// literal: words, never a pattern.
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

// ValidateAdvisoryShowCommand enforces the read-only allowlist contract on one
// command string. It is exported so the executor can apply it AGAIN at run time
// (a second gate: the registry is embedded data, but the check is cheap and a
// refactor that bypassed load validation would still be caught).
func ValidateAdvisoryShowCommand(cmd string) error {
	if cmd == "" {
		return fmt.Errorf("vendorprofile: advisory show command is empty")
	}
	if err := validateDeviceCommandBytes("advisory_checks", "show command", cmd); err != nil {
		return err
	}
	if strings.ContainsAny(cmd, "\"'") {
		return fmt.Errorf("vendorprofile: advisory show command %q contains a quote character", cmd)
	}
	lower := strings.ToLower(cmd)
	if !strings.HasPrefix(lower, "show ") && !strings.HasPrefix(lower, "display ") {
		return fmt.Errorf("vendorprofile: advisory show command %q is not a read-only show/display command", cmd)
	}
	parts := strings.Split(cmd, "|")
	switch len(parts) {
	case 1:
	case 2:
		if !strings.HasSuffix(parts[0], " ") || strings.HasSuffix(parts[0], "  ") || !strings.HasPrefix(parts[1], " ") {
			return fmt.Errorf("vendorprofile: advisory show command %q: a filter is written ` | include <literal>`", cmd)
		}
		filter := strings.TrimPrefix(parts[1], " ")
		verb, lit, ok := strings.Cut(filter, " ")
		if !ok || (verb != "include" && verb != "section") || !advisoryFilterLiteral(lit) {
			return fmt.Errorf("vendorprofile: advisory show command %q: the only filters allowed are `| include <words>` and `| section <words>`", cmd)
		}
	default:
		return fmt.Errorf("vendorprofile: advisory show command %q chains more than one filter", cmd)
	}
	head := strings.TrimSpace(parts[0])
	if strings.Contains(head, "  ") || head != strings.TrimRight(parts[0], " ") {
		return fmt.Errorf("vendorprofile: advisory show command %q has irregular spacing", cmd)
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
