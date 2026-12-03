// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/vendorprofile"
)

// sources.go — the sync's source list, DERIVED from the vendor profiles'
// advisory_sources blocks (internal/vendorprofile/advisory_sources.go, which
// already validated them: https only, auth none, fetch_prefixes pinned) plus
// the two cross-vendor sources the catalog says the sync defines itself
// (docs/design/psirt-source-catalog.md §4): CVE JSON 5 and CISA KEV.
//
// No vendor is named here: which feeds exist, where they live and what they
// may link to is profile data. Kinds this build does not sync (rss triggers,
// ghsa, osv, manual) are skipped — a vendor whose only sources are of those
// kinds stays UNASSESSED, never "clear".

// Kinds this build syncs.
const (
	KindCSAF         = "csaf"
	KindCiscoListing = "cisco_listing"
	KindRSSCSAF      = "rss_csaf"
	KindCVE5         = "cve5"
	KindKEV          = "kev"
)

// Global source ids (catalog §4) and their fixed endpoints.
const (
	GlobalCVE5 = "cve5"
	GlobalKEV  = "kev"

	cve5DeltaURL  = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json"
	cve5Prefix    = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
	kevCatalogURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

// Default cadences (owner 2026-12-03: every source, KEV included, is polled
// every 4 h by default — configurable through ADVISORY_SYNC_CADENCE; every
// index read is a conditional GET, so an unchanged feed costs one small
// request). The CVE delta file only ever holds the most recent publication
// run's changes, so it is polled far more often; it is 2 KB and conditional.
const (
	DefaultCadence = 4 * time.Hour
	CVE5Cadence    = 10 * time.Minute
)

// Source is one feed the sync polls.
type Source struct {
	ID       string   // the profile id ("cisco-csaf") or a global id ("cve5", "kev")
	Vendors  []string // vendor profiles that use it (sorted)
	Kind     string
	Role     string
	URL      string
	Index    string
	Prefixes []string
	Cadence  time.Duration
	// SweepEvery is the profile's own cadence. For an index with no per-row
	// timestamps (index.txt) it is how often EVERY listed document is
	// re-checked for content changes; new documents are fetched every run.
	SweepEvery time.Duration
	// Corpus is the corpus source id the documents are stored under
	// (advisory.CorpusSources()); "" for KEV and for an enrich source.
	Corpus string
	// Enriches is, for an enrich source (cisco_listing), the corpus source it
	// adds to.
	Enriches string
	// Robots: honour the host's robots.txt Crawl-delay.
	Robots bool
	// CVE5 holds, for the cve5 source, one selector per vendor that
	// references it (kept per vendor: a union would let one vendor's "n/a"
	// vendor spelling select another vendor's assigner's records).
	CVE5 []CVE5Selector
}

// CVE5Selector picks the CVE records of one vendor out of the global CVE
// list: the record's assigner must be one of Assigners (when set) AND one
// affected[] entry must name one of Vendors (when set) and one of Products
// (when set). Comparison is case-insensitive.
type CVE5Selector struct {
	Vendor    string
	Assigners []string
	Vendors   []string
	Products  []string
}

// Sources derives the sync's source list from the registry. The order is the
// run order: KEV first (new documents are built KEV-joined), enrich sources
// before the primaries they enrich, CVE records last.
func Sources(reg *vendorprofile.Registry) ([]Source, error) {
	if reg == nil {
		return nil, fmt.Errorf("advsync: nil vendor-profile registry")
	}
	byID := map[string]*Source{}
	cve := &Source{ID: GlobalCVE5, Kind: KindCVE5, Role: "backstop", URL: cve5DeltaURL, Index: "delta_json",
		Prefixes: []string{cve5Prefix}, Cadence: CVE5Cadence, Corpus: advisory.SourceCVERecord}
	kevSrc := &Source{ID: GlobalKEV, Kind: KindKEV, Role: "enrich", URL: kevCatalogURL, Index: "none",
		Prefixes: []string{kevCatalogURL}, Cadence: DefaultCadence}
	primaryCorpus := map[string]string{} // vendor → its csaf corpus source
	type pendingRef struct{ vendor, target string }
	var refs []pendingRef

	for _, vendor := range reg.VendorIDs() {
		for _, s := range reg.AdvisorySources(vendor) {
			if target, isRef := s.Ref(); isRef {
				target = strings.TrimPrefix(target, "global/")
				switch target {
				case GlobalCVE5:
					if s.Match != nil && (len(s.Match.CVE5Assigners) > 0 || len(s.Match.CVE5Vendors) > 0) {
						cve.Vendors = append(cve.Vendors, vendor)
						cve.CVE5 = append(cve.CVE5, CVE5Selector{Vendor: vendor,
							Assigners: dedupStrings(s.Match.CVE5Assigners),
							Vendors:   dedupStrings(s.Match.CVE5Vendors),
							Products:  dedupStrings(s.Match.CVE5Products)})
					}
				case GlobalKEV:
					kevSrc.Vendors = append(kevSrc.Vendors, vendor)
				default:
					refs = append(refs, pendingRef{vendor: vendor, target: target})
				}
				continue
			}
			switch s.Kind {
			case KindCSAF, KindRSSCSAF, KindCiscoListing:
			default:
				continue // rss trigger / ghsa / osv / manual: not synced in this build
			}
			src := &Source{ID: s.ID, Vendors: []string{vendor}, Kind: s.Kind, Role: s.Role, URL: s.URL,
				Index: s.Index, Prefixes: append([]string(nil), s.FetchPrefixes...), Cadence: DefaultCadence,
				SweepEvery: DefaultCadence}
			if s.Cadence != "" {
				d, err := time.ParseDuration(s.Cadence)
				if err != nil {
					return nil, fmt.Errorf("advsync: %s: cadence %q: %w", s.ID, s.Cadence, err)
				}
				src.SweepEvery = d
			}
			if len(src.Prefixes) == 0 {
				src.Prefixes = []string{s.URL}
			}
			if s.Kind == KindCSAF || s.Kind == KindRSSCSAF {
				src.Corpus = corpusFor(s.ID, vendor)
				if src.Corpus == "" {
					continue // no corpus home for it: cannot be stored, so not synced
				}
				primaryCorpus[vendor] = src.Corpus
			}
			// The RSS-indexed feeds live on general-purpose web hosts whose
			// robots.txt can publish a Crawl-delay (catalog: Arista 7 s).
			src.Robots = s.Kind == KindRSSCSAF
			byID[s.ID] = src
		}
	}
	for _, r := range refs {
		_, id, ok := strings.Cut(r.target, "/")
		if !ok {
			id = r.target
		}
		if src, ok := byID[id]; ok {
			src.Vendors = append(src.Vendors, r.vendor)
			if src.Corpus != "" {
				primaryCorpus[r.vendor] = src.Corpus
			}
		}
	}
	var enrich, primary []Source
	for _, src := range byID {
		src.Vendors = dedupStrings(src.Vendors)
		if src.Kind == KindCiscoListing {
			for _, v := range src.Vendors {
				if c := primaryCorpus[v]; c != "" {
					src.Enriches = c
				}
			}
			if src.Enriches == "" {
				continue
			}
			enrich = append(enrich, *src)
			continue
		}
		primary = append(primary, *src)
	}
	sort.Slice(enrich, func(i, j int) bool { return enrich[i].ID < enrich[j].ID })
	sort.Slice(primary, func(i, j int) bool { return primary[i].ID < primary[j].ID })
	cve.Vendors = dedupStrings(cve.Vendors)
	sort.Slice(cve.CVE5, func(i, j int) bool { return cve.CVE5[i].Vendor < cve.CVE5[j].Vendor })
	kevSrc.Vendors = dedupStrings(kevSrc.Vendors)

	out := []Source{*kevSrc}
	out = append(out, enrich...)
	out = append(out, primary...)
	out = append(out, *cve)
	return out, nil
}

// corpusFor maps a profile source onto the corpus source its documents are
// stored under: the profile id itself when it is a corpus id, else
// "<vendor>-csaf" (the RSS-indexed feeds record their CSAF content under the
// vendor's CSAF id — see advisory.CorpusSources).
func corpusFor(id, vendor string) string {
	for _, c := range advisory.CorpusSources() {
		if c == id {
			return c
		}
	}
	want := vendor + "-csaf"
	for _, c := range advisory.CorpusSources() {
		if c == want {
			return c
		}
	}
	return ""
}

func dedupStrings(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			m[s] = true
		}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
