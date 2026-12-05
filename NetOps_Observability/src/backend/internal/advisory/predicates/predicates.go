// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package predicates is the CURATED feature-presence data for vendor
// advisories (PSIRT plan A4): for one advisory, which configuration — or which
// read-only show command's output — says the vulnerable feature is on, and
// which says it is off.
//
// RCA framing: this is reference data for the exposure-evidence stage. It turns
// "the device runs an affected version" into "the device runs an affected
// version AND has the feature turned on", which is the difference between a
// background exposure and an exploitable one.
//
// WHAT A PREDICATE IS. One JSON document per advisory under this directory
// (embedded at build time, never loaded from the network):
//
//	{
//	  "schema_version": 1,
//	  "id": "cisco-sa-iosxe-webui-privesc-j22saa4z",        // [a-z0-9][a-z0-9._-]{0,127}
//	  "advisory_ids": ["cisco-sa-iosxe-webui-privesc-j22SaA4z"],
//	  "cves": ["CVE-2023-20198", "CVE-2023-20273"],
//	  "predicate_version": 1,                               // bump on ANY change
//	  "platforms": ["iosxe"],                               // corpus platform keys
//	  "confidence": "high",                                 // high | medium
//	  "summary": "…",                                       // operator-facing, ≤ 300 bytes
//	  "provenance": {"source": "cisco-csaf", "document": "2023/…json",
//	                 "revision": "2.6.0", "note": "Vulnerable Products",
//	                 "excerpt": "…"},                       // the vendor text it rests on
//	  "checks": [ <check>, … ]                              // tried in order
//	}
//
// A check is one of:
//
//	{"method": "config", "dialects": ["cisco-ios"],
//	 "exposed_when": <cfgpredicate predicate>,
//	 "not_configured_when": <cfgpredicate predicate>}       // optional
//	{"method": "show_command", "show": "<read-only command text>", "dialects": [...],
//	 "exposed_when": …, "not_configured_when": …}           // over the output lines
//	{"method": "show_command", "command": "<named shortcut id>", …}  // the same,
//	                                                        // by a vendor-profile row
//	{"method": "vendor_statement"}                          // "regardless of configuration"
//
// exposed_when PASS → exposed. not_configured_when PASS → not configured; when
// it is omitted, an exposed_when FAIL means not configured. A check may carry
// only not_configured_when (a show command that can prove the feature OFF but
// not, alone, every condition for exposure) or only exposed_when with
// not_configured_when (the usual case). Anything else is "not assessed", and
// the next check is tried. The first check with a definitive answer decides.
//
// A show_command check carries EITHER the command text ("show") OR the id of a
// vendor-profile named shortcut ("command"), never both. ANY read-only show
// command is allowed (owner 2026-12-03), provided it passes
// vendorprofile.ValidateAdvisoryShowCommand — show/display verb, plain words,
// at most one read-only output filter with a literal, no chaining/redirect/
// control byte, and a denylist of heavy commands (tech-support,
// diagnostic-information). The same validator runs again before every run.
//
// TRUST. The data is third-party-derived (a vendor's advisory text, §15) but
// HUMAN-REVIEWED: commands come ONLY from these curated documents (and the
// vendor profiles' named shortcuts), checked into the repository. The
// build-time proposer (propose_test.go) only writes proposals to a scratch
// directory; nothing reads vendor advisory text at run time, so an advisory can
// never choose or compose a command. Every document is validated at load —
// unknown keys, unknown shortcut ids, a command the validator refuses,
// malformed rules and duplicate advisory keys are refused, and one bad
// document refuses the whole set.
package predicates

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"netops/backend/internal/cfgparse"
	"netops/backend/internal/cfgpredicate"
	"netops/backend/internal/vendorprofile"
)

//go:embed *.json
var shipped embed.FS

// SchemaVersion is the document schema this package reads.
const SchemaVersion = 1

// Load-time bounds.
const (
	MaxDocumentBytes  = 64 << 10
	MaxDocuments      = 2048
	MaxChecks         = 4
	MaxAdvisoryIDs    = 8
	MaxCVEs           = 64
	MaxPlatforms      = 8
	maxSummaryBytes   = 300
	maxExcerptBytes   = 2000
	maxProvFieldBytes = 256
)

// Methods.
const (
	MethodConfig          = "config"
	MethodShowCommand     = "show_command"
	MethodVendorStatement = "vendor_statement"
)

// Confidence levels.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
)

// ErrInvalid wraps every load refusal.
var ErrInvalid = errors.New("predicates: invalid predicate document")

// Provenance is the vendor text a predicate rests on.
type Provenance struct {
	Source   string `json:"source"`
	Document string `json:"document"`
	Revision string `json:"revision,omitempty"`
	Note     string `json:"note"`
	Excerpt  string `json:"excerpt"`
}

// Check is one compiled check.
type Check struct {
	Method string
	// CommandID is the vendor-profile named shortcut (show_command by id).
	CommandID string
	// Command is the validated read-only command text (show_command by
	// text). Exactly one of CommandID / Command is set on a show_command check.
	Command string
	// Dialects the check's rules read (config / show_command).
	Dialects []cfgparse.Dialect
	// Exposed decides "exposed" on PASS (nil: this check cannot prove exposure).
	Exposed *cfgpredicate.Rule
	// NotConfigured decides "not configured" on PASS; nil = an Exposed FAIL
	// decides it.
	NotConfigured *cfgpredicate.Rule
}

// Predicate is one compiled, validated advisory predicate. Immutable.
type Predicate struct {
	ID          string
	AdvisoryIDs []string
	CVEs        []string
	Version     int
	Platforms   []string
	Confidence  string
	Summary     string
	Provenance  Provenance
	Checks      []Check
	// File is the document name it was loaded from.
	File string
}

// Covers reports whether d is one of the dialects the check reads.
func (c Check) Covers(d cfgparse.Dialect) bool {
	for _, x := range c.Dialects {
		if x == d {
			return true
		}
	}
	return false
}

// Set is the loaded predicate collection.
type Set struct {
	byAdvisory map[string]*Predicate // lower-cased advisory id
	byCVE      map[string]*Predicate // upper-cased CVE id
	all        []*Predicate
	stamp      string
}

// LoadOptions are Load's validators.
type LoadOptions struct {
	// CommandExists reports whether a show-command id is a vendor-profile
	// named shortcut. Required when any document has a show_command check that
	// references an id ("command"); a check that carries the text ("show") is
	// held to vendorprofile.ValidateAdvisoryShowCommand instead.
	CommandExists func(id string) bool
}

type checkDoc struct {
	Method            string          `json:"method"`
	Command           string          `json:"command,omitempty"`
	Show              string          `json:"show,omitempty"`
	Dialects          []string        `json:"dialects,omitempty"`
	ExposedWhen       json.RawMessage `json:"exposed_when,omitempty"`
	NotConfiguredWhen json.RawMessage `json:"not_configured_when,omitempty"`
}

type predicateDoc struct {
	SchemaVersion    int        `json:"schema_version"`
	ID               string     `json:"id"`
	AdvisoryIDs      []string   `json:"advisory_ids"`
	CVEs             []string   `json:"cves,omitempty"`
	PredicateVersion int        `json:"predicate_version"`
	Platforms        []string   `json:"platforms"`
	Confidence       string     `json:"confidence"`
	Summary          string     `json:"summary"`
	Provenance       Provenance `json:"provenance"`
	Checks           []checkDoc `json:"checks"`
}

func invalid(file, format string, args ...any) error {
	return fmt.Errorf("%w %s: %s", ErrInvalid, file, fmt.Sprintf(format, args...))
}

func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the document")
	}
	return nil
}

func validID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && (c == '.' || c == '_' || c == '-'))) {
			return false
		}
	}
	return true
}

func validAdvisoryID(s string) bool {
	if s == "" || len(s) > 128 || strings.TrimSpace(s) != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func validCVE(s string) bool {
	if !strings.HasPrefix(s, "CVE-") || len(s) < 13 || len(s) > 20 {
		return false
	}
	for i := 4; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c == '-' && i == 8)) {
			return false
		}
	}
	return s[8] == '-'
}

// Load reads every *.json under dir.
func Load(fsys fs.FS, dir string, opts LoadOptions) (*Set, error) {
	names, err := fs.Glob(fsys, path.Join(dir, "*.json"))
	if err != nil {
		return nil, fmt.Errorf("predicates: glob: %w", err)
	}
	sort.Strings(names)
	if len(names) > MaxDocuments {
		return nil, fmt.Errorf("%w: %d documents, limit %d", ErrInvalid, len(names), MaxDocuments)
	}
	s := &Set{byAdvisory: map[string]*Predicate{}, byCVE: map[string]*Predicate{}}
	h := sha256.New()
	seenID := map[string]string{}
	for _, name := range names {
		b, rerr := fs.ReadFile(fsys, name)
		if rerr != nil {
			return nil, fmt.Errorf("predicates: read %s: %w", name, rerr)
		}
		base := path.Base(name)
		p, perr := compile(base, b, opts)
		if perr != nil {
			return nil, perr
		}
		if other, dup := seenID[p.ID]; dup {
			return nil, invalid(base, "predicate id %q is also used by %s", p.ID, other)
		}
		seenID[p.ID] = base
		for _, a := range p.AdvisoryIDs {
			k := strings.ToLower(a)
			if other, dup := s.byAdvisory[k]; dup {
				return nil, invalid(base, "advisory %s is already keyed by %s", a, other.File)
			}
			s.byAdvisory[k] = p
		}
		for _, c := range p.CVEs {
			// A CVE can appear in several vendor advisories with different
			// conditions; CVE keying is only a fallback for a CVE-keyed row
			// (the operator CSV feed), and an ambiguous CVE keys nothing.
			if other, dup := s.byCVE[c]; dup && other != p {
				s.byCVE[c] = nil
				continue
			}
			s.byCVE[c] = p
		}
		s.all = append(s.all, p)
		h.Write([]byte(base))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	s.stamp = hex.EncodeToString(h.Sum(nil))[:16]
	return s, nil
}

func compile(file string, b []byte, opts LoadOptions) (*Predicate, error) {
	if len(b) > MaxDocumentBytes {
		return nil, invalid(file, "document is %d bytes, limit %d", len(b), MaxDocumentBytes)
	}
	var d predicateDoc
	if err := decodeStrict(b, &d); err != nil {
		return nil, invalid(file, "%v", err)
	}
	if d.SchemaVersion != SchemaVersion {
		return nil, invalid(file, "schema_version %d, want %d", d.SchemaVersion, SchemaVersion)
	}
	if !validID(d.ID) {
		return nil, invalid(file, "id must match [a-z0-9][a-z0-9._-]{0,127}")
	}
	if file != d.ID+".json" {
		return nil, invalid(file, "file name must be %s.json", d.ID)
	}
	if d.PredicateVersion < 1 {
		return nil, invalid(file, "predicate_version must be ≥ 1")
	}
	if len(d.AdvisoryIDs) == 0 || len(d.AdvisoryIDs) > MaxAdvisoryIDs {
		return nil, invalid(file, "advisory_ids needs 1..%d ids", MaxAdvisoryIDs)
	}
	for _, a := range d.AdvisoryIDs {
		if !validAdvisoryID(a) {
			return nil, invalid(file, "advisory id %q is malformed", a)
		}
	}
	if len(d.CVEs) > MaxCVEs {
		return nil, invalid(file, "more than %d cves", MaxCVEs)
	}
	for _, c := range d.CVEs {
		if !validCVE(c) {
			return nil, invalid(file, "cve %q is malformed", c)
		}
	}
	if len(d.Platforms) == 0 || len(d.Platforms) > MaxPlatforms {
		return nil, invalid(file, "platforms needs 1..%d corpus platform keys", MaxPlatforms)
	}
	for _, p := range d.Platforms {
		if !validID(p) {
			return nil, invalid(file, "platform %q must be a lower-case corpus platform key", p)
		}
	}
	if d.Confidence != ConfidenceHigh && d.Confidence != ConfidenceMedium {
		return nil, invalid(file, "confidence must be high or medium")
	}
	if strings.TrimSpace(d.Summary) == "" || len(d.Summary) > maxSummaryBytes {
		return nil, invalid(file, "summary must be 1..%d bytes", maxSummaryBytes)
	}
	pv := d.Provenance
	if pv.Source == "" || pv.Document == "" || pv.Note == "" || strings.TrimSpace(pv.Excerpt) == "" {
		return nil, invalid(file, "provenance needs source, document, note and excerpt")
	}
	if len(pv.Source) > maxProvFieldBytes || len(pv.Document) > maxProvFieldBytes || len(pv.Revision) > maxProvFieldBytes ||
		len(pv.Note) > maxProvFieldBytes || len(pv.Excerpt) > maxExcerptBytes {
		return nil, invalid(file, "provenance field over its bound")
	}
	if len(d.Checks) == 0 || len(d.Checks) > MaxChecks {
		return nil, invalid(file, "checks needs 1..%d checks", MaxChecks)
	}
	p := &Predicate{ID: d.ID, AdvisoryIDs: d.AdvisoryIDs, CVEs: d.CVEs, Version: d.PredicateVersion,
		Platforms: d.Platforms, Confidence: d.Confidence, Summary: d.Summary, Provenance: pv, File: file}
	for i, cd := range d.Checks {
		c, err := compileCheck(file, d.ID, i, cd, opts)
		if err != nil {
			return nil, err
		}
		p.Checks = append(p.Checks, c)
	}
	return p, nil
}

func compileCheck(file, id string, i int, cd checkDoc, opts LoadOptions) (Check, error) {
	where := fmt.Sprintf("checks[%d]", i)
	c := Check{Method: cd.Method}
	switch cd.Method {
	case MethodVendorStatement:
		if cd.Command != "" || cd.Show != "" || len(cd.Dialects) > 0 || len(cd.ExposedWhen) > 0 || len(cd.NotConfiguredWhen) > 0 {
			return Check{}, invalid(file, "%s: a vendor_statement check carries no command, dialects or rules", where)
		}
		return c, nil
	case MethodConfig:
		if cd.Command != "" || cd.Show != "" {
			return Check{}, invalid(file, "%s: a config check names no command", where)
		}
	case MethodShowCommand:
		switch {
		case cd.Command != "" && cd.Show != "":
			return Check{}, invalid(file, "%s: a show_command check carries either show (the command text) or command (a shortcut id), not both", where)
		case cd.Show != "":
			// The ONE read-only validator; the runner applies it again
			// immediately before the command is sent.
			if err := vendorprofile.ValidateAdvisoryShowCommand(cd.Show); err != nil {
				return Check{}, invalid(file, "%s: show: %v", where, err)
			}
			c.Command = cd.Show
		case cd.Command != "":
			if opts.CommandExists == nil || !opts.CommandExists(cd.Command) {
				return Check{}, invalid(file, "%s: command %q is not a vendor-profile show-command shortcut id (put the command text in show)", where, cd.Command)
			}
			c.CommandID = cd.Command
		default:
			return Check{}, invalid(file, "%s: a show_command check needs show (a read-only command) or command (a shortcut id)", where)
		}
	default:
		return Check{}, invalid(file, "%s: method must be config, show_command or vendor_statement", where)
	}
	if len(cd.Dialects) == 0 {
		return Check{}, invalid(file, "%s: dialects is required", where)
	}
	for _, ds := range cd.Dialects {
		dl, err := cfgparse.ParseDialect(ds)
		if err != nil {
			return Check{}, invalid(file, "%s: unknown dialect %q", where, ds)
		}
		c.Dialects = append(c.Dialects, dl)
	}
	if len(cd.ExposedWhen) == 0 && len(cd.NotConfiguredWhen) == 0 {
		return Check{}, invalid(file, "%s: exposed_when or not_configured_when is required", where)
	}
	var err error
	if len(cd.ExposedWhen) > 0 {
		if c.Exposed, err = compileRule(fmt.Sprintf("%s.%d.exposed", id, i), cd.Dialects, cd.ExposedWhen); err != nil {
			return Check{}, invalid(file, "%s.exposed_when: %v", where, err)
		}
	}
	if len(cd.NotConfiguredWhen) > 0 {
		if c.NotConfigured, err = compileRule(fmt.Sprintf("%s.%d.not-configured", id, i), cd.Dialects, cd.NotConfiguredWhen); err != nil {
			return Check{}, invalid(file, "%s.not_configured_when: %v", where, err)
		}
	}
	return c, nil
}

// compileRule wraps a predicate in a cfgpredicate rule document, so the
// shared engine's validation and bounds apply unchanged.
func compileRule(id string, dialects []string, pred json.RawMessage) (*cfgpredicate.Rule, error) {
	doc, err := json.Marshal(map[string]any{"id": id, "dialects": dialects, "assert": pred})
	if err != nil {
		return nil, err
	}
	return cfgpredicate.Compile(doc)
}

// Lookup returns the predicate for an advisory id (case-insensitive). When the
// advisory id is itself a CVE (an operator CSV feed row), an unambiguous
// CVE-keyed predicate answers.
func (s *Set) Lookup(advisoryID string) (*Predicate, bool) {
	if s == nil {
		return nil, false
	}
	if p, ok := s.byAdvisory[strings.ToLower(strings.TrimSpace(advisoryID))]; ok {
		return p, true
	}
	cve := strings.ToUpper(strings.TrimSpace(advisoryID))
	if validCVE(cve) {
		if p := s.byCVE[cve]; p != nil {
			return p, true
		}
	}
	return nil, false
}

// All returns every predicate, in file order.
func (s *Set) All() []*Predicate {
	if s == nil {
		return nil
	}
	return append([]*Predicate(nil), s.all...)
}

// Stamp changes whenever any document changes.
func (s *Set) Stamp() string {
	if s == nil {
		return "none"
	}
	return s.stamp
}

// LoadShipped loads the embedded, reviewed predicate set.
func LoadShipped(opts LoadOptions) (*Set, error) {
	return Load(shipped, ".", opts)
}
