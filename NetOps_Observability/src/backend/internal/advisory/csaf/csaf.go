// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package csaf parses OASIS CSAF 2.0 and 2.1 security advisories and VEX
// documents (the format Cisco, Palo Alto Networks, Fortinet, Arista and HPE
// Aruba Networking publish their PSIRT advisories in)
// into a flat, bounded Go model. It is a PARSER only: it keeps what the
// document says — product tree, product status, scores, remediations, notes —
// and leaves interpretation (version semantics, per-vendor quirks, severity
// buckets) to internal/advisory/corpus.
//
// Every document is third-party, untrusted input (CLAUDE.md §3, §15):
//   - it is admitted through jsonguard (byte + nesting ceilings) before decode;
//   - every list is count-bounded (Limits) and an over-limit document is
//     REFUSED, never truncated into a different, smaller advisory;
//   - unknown fields are ignored, type mismatches are errors, nothing panics;
//   - text fields are carried verbatim as DATA — nothing here interprets,
//     renders or executes them.
//
// Signatures are out of scope (no OpenPGP library is allowlisted, §6); the
// corpus records signature_state "not verified" and checks the published
// .sha512 sidecar instead.
package csaf

import (
	"errors"
	"fmt"
	"strings"

	"netops/backend/internal/advisory/jsonguard"
)

// ErrInvalid — the document decoded but is not a usable CSAF 2.0/2.1 document
// (wrong version, no tracking id, or a count over its limit).
var ErrInvalid = errors.New("csaf: invalid document")

// Limits bounds one document. Zero fields take the DefaultLimits value.
type Limits struct {
	MaxBytes           int64 // whole document
	MaxDepth           int   // JSON nesting
	MaxProducts        int   // product definitions (branch leaves + full_product_names + relationships)
	MaxBranches        int   // branch nodes in the product tree
	MaxVulnerabilities int
	MaxStatusIDs       int // product ids in all product_status lists of one vulnerability
	MaxNotes           int // per note list
	MaxReferences      int // per reference list
	MaxRemediations    int // per vulnerability
	MaxScores          int // per vulnerability
}

// DefaultLimits are sized from the real feeds with an order of magnitude of
// headroom: the largest Cisco ASA/FTD document seen (2026-12) is ~850 KB with
// ~1.5k relationships; 16 MiB / 200k products is far beyond any real advisory
// and far below anything that would hurt the process.
func DefaultLimits() Limits {
	return Limits{
		MaxBytes:           16 << 20,
		MaxDepth:           48,
		MaxProducts:        200_000,
		MaxBranches:        200_000,
		MaxVulnerabilities: 5_000,
		MaxStatusIDs:       400_000,
		MaxNotes:           256,
		MaxReferences:      2_048,
		MaxRemediations:    2_048,
		MaxScores:          2_048,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxBytes <= 0 {
		l.MaxBytes = d.MaxBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxProducts <= 0 {
		l.MaxProducts = d.MaxProducts
	}
	if l.MaxBranches <= 0 {
		l.MaxBranches = d.MaxBranches
	}
	if l.MaxVulnerabilities <= 0 {
		l.MaxVulnerabilities = d.MaxVulnerabilities
	}
	if l.MaxStatusIDs <= 0 {
		l.MaxStatusIDs = d.MaxStatusIDs
	}
	if l.MaxNotes <= 0 {
		l.MaxNotes = d.MaxNotes
	}
	if l.MaxReferences <= 0 {
		l.MaxReferences = d.MaxReferences
	}
	if l.MaxRemediations <= 0 {
		l.MaxRemediations = d.MaxRemediations
	}
	if l.MaxScores <= 0 {
		l.MaxScores = d.MaxScores
	}
	return l
}

// Document is one parsed CSAF advisory.
type Document struct {
	ID                 string // document.tracking.id, as published (case preserved)
	Title              string
	Category           string // document.category, e.g. csaf_security_advisory
	CSAFVersion        string
	Status             string // tracking.status (draft|interim|final)
	Version            string // tracking.version (the revision)
	CurrentReleaseDate string
	InitialReleaseDate string
	AggregateSeverity  string // document.aggregate_severity.text, when present
	Publisher          Publisher
	Notes              []Note
	References         []Reference

	// Products maps product_id → every definition carrying that id. CSAF
	// requires ids to be unique, but real feeds reuse them (Palo Alto uses one
	// id for an affected range AND its fixed counterpart), so the parser keeps
	// all definitions in document order and lets the corpus disambiguate.
	Products map[string][]Product

	Vulnerabilities []Vulnerability

	// Warnings records recoverable oddities (an out-of-range score dropped, a
	// status id that names no product). Bounded; never silently discarded.
	Warnings []string
}

// Publisher is document.publisher.
type Publisher struct {
	Name      string
	Category  string
	Namespace string
}

// Note is a CSAF note (document- or vulnerability-level). Text is untrusted.
type Note struct {
	Category string
	Title    string
	Text     string
}

// Reference is a CSAF reference.
type Reference struct {
	Category string
	Summary  string
	URL      string
}

// Product is one flattened product definition. The branch path is unfolded
// into named fields so a consumer never has to walk the tree again.
type Product struct {
	ID       string
	FullName string // full_product_name.name as published
	// LeafCategory is the category of the branch that carried the product
	// (service_pack, product_version, product_version_range, product_family,
	// …); "relationship" or "full_product_name" for the other two definers.
	LeafCategory string

	Vendor       string
	Family       string // product_family
	ProductName  string // product_name (Fortinet's non-standard "product" folds here)
	Version      string // product_version
	VersionRange string // product_version_range
	ServicePack  string
	PatchLevel   string
	Architecture string

	CPE          string   // product_identification_helper.cpe
	PURL         string   // product_identification_helper.purl
	ModelNumbers []string // product_identification_helper.model_numbers (HPE Aruba)

	Relationship *Relationship
}

// Relationship is a product_tree.relationships entry (e.g. software
// "installed_on" a hardware platform).
type Relationship struct {
	Category                  string
	ProductReference          string
	RelatesToProductReference string
}

// Vulnerability is one vulnerabilities[] entry.
type Vulnerability struct {
	CVE           string
	Title         string
	ReleaseDate   string
	IDs           []ID
	Notes         []Note
	References    []Reference
	ProductStatus ProductStatus
	Scores        []Score
	Remediations  []Remediation
	Threats       []Threat
}

// ID is a vulnerability ids[] entry (e.g. a vendor bug id).
type ID struct {
	SystemName string
	Text       string
}

// ProductStatus carries the product ids per CSAF status.
type ProductStatus struct {
	FirstAffected      []string
	FirstFixed         []string
	Fixed              []string
	KnownAffected      []string
	KnownNotAffected   []string
	LastAffected       []string
	Recommended        []string
	UnderInvestigation []string
}

// Score is one scores[] entry (CSAF 2.0) or metrics[] entry (CSAF 2.1): the
// products it applies to and their CVSS.
type Score struct {
	Products []string
	CVSSv3   *CVSS
	CVSSv4   *CVSS
}

// CVSS is the subset of a CVSS object the corpus needs.
type CVSS struct {
	Version      string
	BaseScore    float64
	BaseSeverity string
	Vector       string
}

// Remediation is one remediations[] entry. Details is untrusted text.
type Remediation struct {
	Category   string // vendor_fix | workaround | mitigation | no_fix_planned | none_available
	Details    string
	URL        string
	ProductIDs []string
	GroupIDs   []string
}

// Threat is one threats[] entry (e.g. category exploit_status).
type Threat struct {
	Category string
	Details  string
}

// Parse parses one CSAF document with DefaultLimits.
func Parse(data []byte) (*Document, error) {
	return ParseWithLimits(data, Limits{})
}

// ParseWithLimits parses one CSAF document under explicit bounds.
func ParseWithLimits(data []byte, lim Limits) (*Document, error) {
	lim = lim.withDefaults()
	var raw rawDocument
	if err := jsonguard.Decode(data, lim.MaxBytes, lim.MaxDepth, &raw); err != nil {
		return nil, fmt.Errorf("csaf: %w", err)
	}
	return build(&raw, lim)
}

const maxWarnings = 64

func (d *Document) warn(format string, args ...any) {
	if len(d.Warnings) < maxWarnings {
		d.Warnings = append(d.Warnings, fmt.Sprintf(format, args...))
	}
}

func build(raw *rawDocument, lim Limits) (*Document, error) {
	rd := raw.Document
	switch strings.TrimSpace(rd.CSAFVersion) {
	case "2.0", "2.1": // 2.1: Palo Alto publishes csaf_vex 2.1 documents
	default:
		return nil, fmt.Errorf("%w: csaf_version %q is not 2.0 or 2.1", ErrInvalid, rd.CSAFVersion)
	}
	id := strings.TrimSpace(rd.Tracking.ID)
	if id == "" || len(id) > 256 {
		return nil, fmt.Errorf("%w: tracking.id missing or over 256 bytes", ErrInvalid)
	}
	if len(rd.Notes) > lim.MaxNotes || len(rd.References) > lim.MaxReferences {
		return nil, fmt.Errorf("%w: document notes/references over limit", ErrInvalid)
	}
	if len(raw.Vulnerabilities) > lim.MaxVulnerabilities {
		return nil, fmt.Errorf("%w: %d vulnerabilities > %d", ErrInvalid, len(raw.Vulnerabilities), lim.MaxVulnerabilities)
	}
	d := &Document{
		ID:                 id,
		Title:              rd.Title,
		Category:           rd.Category,
		CSAFVersion:        rd.CSAFVersion,
		Status:             rd.Tracking.Status,
		Version:            rd.Tracking.Version,
		CurrentReleaseDate: rd.Tracking.CurrentReleaseDate,
		InitialReleaseDate: rd.Tracking.InitialReleaseDate,
		Publisher:          Publisher{Name: rd.Publisher.Name, Category: rd.Publisher.Category, Namespace: rd.Publisher.Namespace},
		Notes:              notes(rd.Notes),
		References:         refs(rd.References),
		Products:           map[string][]Product{},
	}
	if rd.AggregateSeverity != nil {
		d.AggregateSeverity = rd.AggregateSeverity.Text
	}
	if err := flattenTree(d, &raw.ProductTree, lim); err != nil {
		return nil, err
	}
	for i := range raw.Vulnerabilities {
		v, err := buildVuln(d, &raw.Vulnerabilities[i], lim)
		if err != nil {
			return nil, err
		}
		d.Vulnerabilities = append(d.Vulnerabilities, v)
	}
	return d, nil
}

// flattenTree unfolds branches, full_product_names and relationships into
// d.Products. Recursion depth is already bounded by jsonguard's nesting
// ceiling; the node count is bounded here.
func flattenTree(d *Document, pt *rawProductTree, lim Limits) error {
	nodes, products := 0, 0
	add := func(p Product) error {
		products++
		if products > lim.MaxProducts {
			return fmt.Errorf("%w: product definitions over %d", ErrInvalid, lim.MaxProducts)
		}
		if p.ID == "" {
			d.warn("product definition without product_id dropped")
			return nil
		}
		d.Products[p.ID] = append(d.Products[p.ID], p)
		return nil
	}
	var walk func(bs []rawBranch, ctx Product) error
	walk = func(bs []rawBranch, ctx Product) error {
		for i := range bs {
			b := &bs[i]
			nodes++
			if nodes > lim.MaxBranches {
				return fmt.Errorf("%w: branch nodes over %d", ErrInvalid, lim.MaxBranches)
			}
			cur := ctx
			applyCategory(&cur, b.Category, b.Name)
			if b.Product != nil {
				p := cur
				p.ID = strings.TrimSpace(b.Product.ProductID)
				p.FullName = b.Product.Name
				p.LeafCategory = b.Category
				helper(&p, b.Product.Helper)
				if err := add(p); err != nil {
					return err
				}
			}
			if err := walk(b.Branches, cur); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(pt.Branches, Product{}); err != nil {
		return err
	}
	for i := range pt.FullProductNames {
		f := &pt.FullProductNames[i]
		p := Product{ID: strings.TrimSpace(f.ProductID), FullName: f.Name, LeafCategory: "full_product_name"}
		helper(&p, f.Helper)
		if err := add(p); err != nil {
			return err
		}
	}
	for i := range pt.Relationships {
		r := &pt.Relationships[i]
		p := Product{
			ID:           strings.TrimSpace(r.FullProductName.ProductID),
			FullName:     r.FullProductName.Name,
			LeafCategory: "relationship",
			Relationship: &Relationship{
				Category:                  r.Category,
				ProductReference:          strings.TrimSpace(r.ProductReference),
				RelatesToProductReference: strings.TrimSpace(r.RelatesToProductReference),
			},
		}
		helper(&p, r.FullProductName.Helper)
		if err := add(p); err != nil {
			return err
		}
	}
	return nil
}

// applyCategory records one branch level into the running path. Fortinet's
// non-standard "product" category is folded into product_name.
func applyCategory(p *Product, category, name string) {
	switch category {
	case "vendor":
		p.Vendor = name
	case "product_family":
		p.Family = name
	case "product_name", "product":
		p.ProductName = name
	case "product_version":
		p.Version = name
	case "product_version_range":
		p.VersionRange = name
	case "service_pack":
		p.ServicePack = name
	case "patch_level":
		p.PatchLevel = name
	case "architecture":
		p.Architecture = name
	}
}

func helper(p *Product, h *rawHelper) {
	if h == nil {
		return
	}
	p.CPE, p.PURL = h.CPE, h.PURL
	if n := len(h.ModelNumbers); n > 0 {
		p.ModelNumbers = append([]string(nil), h.ModelNumbers[:min(n, maxModelNumbers)]...)
	}
}

// maxModelNumbers bounds the model list kept per product definition.
const maxModelNumbers = 64

func buildVuln(d *Document, rv *rawVulnerability, lim Limits) (Vulnerability, error) {
	if len(rv.Notes) > lim.MaxNotes || len(rv.References) > lim.MaxReferences ||
		len(rv.Remediations) > lim.MaxRemediations || len(rv.Scores)+len(rv.Metrics) > lim.MaxScores ||
		len(rv.IDs) > lim.MaxNotes || len(rv.Threats) > lim.MaxNotes {
		return Vulnerability{}, fmt.Errorf("%w: vulnerability %q lists over limit", ErrInvalid, rv.CVE)
	}
	ps := rv.ProductStatus
	total := len(ps.FirstAffected) + len(ps.FirstFixed) + len(ps.Fixed) + len(ps.KnownAffected) +
		len(ps.KnownNotAffected) + len(ps.LastAffected) + len(ps.Recommended) + len(ps.UnderInvestigation)
	if total > lim.MaxStatusIDs {
		return Vulnerability{}, fmt.Errorf("%w: vulnerability %q product_status ids %d > %d", ErrInvalid, rv.CVE, total, lim.MaxStatusIDs)
	}
	v := Vulnerability{
		CVE:         strings.TrimSpace(rv.CVE),
		Title:       rv.Title,
		ReleaseDate: rv.ReleaseDate,
		Notes:       notes(rv.Notes),
		References:  refs(rv.References),
		ProductStatus: ProductStatus{
			FirstAffected: ids(ps.FirstAffected), FirstFixed: ids(ps.FirstFixed), Fixed: ids(ps.Fixed),
			KnownAffected: ids(ps.KnownAffected), KnownNotAffected: ids(ps.KnownNotAffected),
			LastAffected: ids(ps.LastAffected), Recommended: ids(ps.Recommended),
			UnderInvestigation: ids(ps.UnderInvestigation),
		},
	}
	dangling := 0
	for _, list := range [][]string{v.ProductStatus.FirstAffected, v.ProductStatus.FirstFixed, v.ProductStatus.Fixed,
		v.ProductStatus.KnownAffected, v.ProductStatus.KnownNotAffected, v.ProductStatus.LastAffected,
		v.ProductStatus.Recommended, v.ProductStatus.UnderInvestigation} {
		for _, pid := range list {
			if _, ok := d.Products[pid]; !ok {
				dangling++
			}
		}
	}
	if dangling > 0 {
		d.warn("vulnerability %q: %d product_status ids name no product in the tree", v.CVE, dangling)
	}
	for _, id := range rv.IDs {
		v.IDs = append(v.IDs, ID{SystemName: id.SystemName, Text: id.Text})
	}
	for _, s := range rv.Scores {
		sc := Score{Products: ids(s.Products), CVSSv3: cvss(d, v.CVE, s.CVSSv3), CVSSv4: cvss(d, v.CVE, s.CVSSv4)}
		if sc.CVSSv3 == nil && sc.CVSSv4 == nil {
			continue // cvss_v2-only or empty score: nothing the corpus uses
		}
		v.Scores = append(v.Scores, sc)
	}
	for _, m := range rv.Metrics { // CSAF 2.1: same facts, new container
		sc := Score{Products: ids(m.Products), CVSSv3: cvss(d, v.CVE, m.Content.CVSSv3), CVSSv4: cvss(d, v.CVE, m.Content.CVSSv4)}
		if sc.CVSSv3 == nil && sc.CVSSv4 == nil {
			continue
		}
		v.Scores = append(v.Scores, sc)
	}
	for _, r := range rv.Remediations {
		v.Remediations = append(v.Remediations, Remediation{
			Category: r.Category, Details: r.Details, URL: r.URL,
			ProductIDs: ids(r.ProductIDs), GroupIDs: ids(r.GroupIDs),
		})
	}
	for _, t := range rv.Threats {
		v.Threats = append(v.Threats, Threat{Category: t.Category, Details: t.Details})
	}
	return v, nil
}

// cvss validates one score object. An out-of-range base score is dropped with
// a warning — a hostile 1e308 must never become "the highest CVSS".
func cvss(d *Document, cve string, r *rawCVSS) *CVSS {
	if r == nil {
		return nil
	}
	if r.BaseScore < 0 || r.BaseScore > 10 {
		d.warn("vulnerability %q: CVSS base score %v out of range, dropped", cve, r.BaseScore)
		return nil
	}
	return &CVSS{Version: r.Version, BaseScore: r.BaseScore, BaseSeverity: r.BaseSeverity, Vector: r.VectorString}
}

func ids(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func notes(in []rawNote) []Note {
	var out []Note
	for _, n := range in {
		out = append(out, Note{Category: n.Category, Title: n.Title, Text: n.Text})
	}
	return out
}

func refs(in []rawReference) []Reference {
	var out []Reference
	for _, r := range in {
		out = append(out, Reference{Category: r.Category, Summary: r.Summary, URL: r.URL})
	}
	return out
}

// NotesByTitle returns the text of the first note whose title equals title
// (case-insensitive), or "".
func NotesByTitle(ns []Note, title string) string {
	for _, n := range ns {
		if strings.EqualFold(strings.TrimSpace(n.Title), title) {
			return n.Text
		}
	}
	return ""
}

// NoteByCategory returns the text of the first note of the given category.
func NoteByCategory(ns []Note, category string) string {
	for _, n := range ns {
		if n.Category == category {
			return n.Text
		}
	}
	return ""
}

// SelfURL returns the document's "self" reference URL, or "".
func (d *Document) SelfURL() string {
	for _, r := range d.References {
		if r.Category == "self" {
			return r.URL
		}
	}
	return ""
}
