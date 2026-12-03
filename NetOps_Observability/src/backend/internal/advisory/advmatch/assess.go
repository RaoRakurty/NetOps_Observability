// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/secfindings"
	"netops/backend/internal/vuln"
)

// assess.go — the providers a device is matched against, behind one small
// seam. Two exist: the synced vendor-PSIRT corpus (CorpusAssessor) and the
// legacy operator CSV feed (FeedAssessor), which keeps working when present.
// Each owns its own rows (by source), so one provider's outage never touches
// the other's verdicts.

// Device is one inventory device as the matcher sees it. Product and Version
// come from the inventory's single OS resolver (collectors.ResolveDeviceOS),
// so this register, /api/vulns and the security lane agree on a version.
type Device struct {
	ID       string
	Name     string
	TenantID string
	Vendor   string
	Product  string
	Version  string
}

// fingerprint is what a re-evaluation is keyed on.
func (d Device) fingerprint() string {
	return strings.ToLower(d.Vendor) + "\x00" + strings.ToLower(d.Product) + "\x00" + d.Version
}

// Verdict states an assessor returns for one device.
const (
	VerdictAffected    = "affected"
	VerdictNotAffected = "not_affected"
	VerdictUnassessed  = "unassessed"
)

// Candidate is one advisory that applies to a device.
type Candidate struct {
	Source         string
	AdvisoryID     string
	Title          string
	URL            string
	Platform       string
	MatchedVersion string
	CVEs           []string
	Severity       string
	CVSS           float64
	KEV            bool
	Critical       bool
	// VersionUnverified: the advisory names the product WITHOUT affected
	// versions (Cisco lists vEdge hardware with no releases and states the
	// fixed release in prose), so the device's version was not checked
	// against it. Such a row is recorded UNASSESSED with that reason — shown,
	// never counted as affected (owner 2026-12-03: matching stays strict on
	// software version).
	VersionUnverified bool
	// Exposure is the feature-presence answer for this candidate, attached by
	// the evaluator from its ExposureChecker (nil: no checker, or the candidate
	// has no curated predicate).
	Exposure *ExposureResult
}

// ReasonVersionNotListed is the row reason for a VersionUnverified match.
const ReasonVersionNotListed = "the vendor's advisory names this product without affected versions; compare the device's version with the fixed releases in the advisory"

// Verdict is an assessor's answer for one device.
type Verdict struct {
	State      string
	Reason     string
	Candidates []Candidate
	// Applicable, when non-nil, is the COMPLETE set of this assessor's
	// advisories that name the device's vendor and platform (keyed
	// source+"\x00"+advisory id), matched or not. A stored row of this
	// assessor outside it never applied to the device — its product was
	// re-identified (a cEdge first read as classic IOS, 2026-12-03) or an
	// earlier, looser match wrote it (a Cisco vEdge matched to an Arista
	// VeloCloud advisory) — and Reconcile REMOVES it: moving it to
	// not_affected would claim the device was once affected by it. nil means
	// the assessor cannot say (no version, no vendor, no data), and every
	// stored row is kept and reconciled by state as before.
	Applicable map[string]bool
}

// Assessor is one advisory provider.
type Assessor interface {
	// Name identifies the assessor (logs, metrics).
	Name() string
	// Owns reports whether a stored row's source belongs to this assessor.
	Owns(source string) bool
	// Stamp changes whenever the assessor's data does (an opaque token).
	Stamp(ctx context.Context) (string, error)
	// Assess answers for one device. An error means "could not assess":
	// the device's rows of this assessor are left exactly as they are.
	Assess(ctx context.Context, d Device) (Verdict, error)
}

// ── synced vendor-PSIRT corpus ───────────────────────────────────────────────

// CorpusAssessor matches against the local corpus (all corpus sources).
type CorpusAssessor struct {
	p       *corpus.LocalProvider
	store   corpus.Store
	sources map[string]bool
}

// NewCorpusAssessor builds the assessor over every corpus source. vid
// resolves vendor families (advsync.VendorIdentity in production): an
// advisory is matched to a device only when both are the same vendor family.
func NewCorpusAssessor(store corpus.Store, vid corpus.VendorIdentity) (*CorpusAssessor, error) {
	srcs := advisory.CorpusSources()
	p, err := corpus.NewLocalProvider(advisory.SourceVendorPSIRT, store, vid, srcs...)
	if err != nil {
		return nil, err
	}
	own := map[string]bool{}
	for _, s := range srcs {
		own[s] = true
	}
	// A fleet pass calls Stamp (→ Refresh) once and then assesses every
	// device against that index; the security lane shares the provider and
	// re-reads the stamps at most once a minute.
	p.StampTTL = time.Minute
	return &CorpusAssessor{p: p, store: store, sources: own}, nil
}

// Provider exposes the underlying LocalProvider (the security lane uses it).
func (a *CorpusAssessor) Provider() *corpus.LocalProvider { return a.p }

// Name implements Assessor.
func (a *CorpusAssessor) Name() string { return advisory.SourceVendorPSIRT }

// Owns implements Assessor.
func (a *CorpusAssessor) Owns(source string) bool { return a.sources[source] }

// Stamp implements Assessor: it re-reads the corpus stamps NOW and rebuilds
// the index when they changed, so every device assessed after it in a pass is
// matched against exactly the data the stamp names.
func (a *CorpusAssessor) Stamp(ctx context.Context) (string, error) {
	return a.p.Refresh(ctx)
}

// Assess implements Assessor: the corpus's three-state answer, grouped to one
// candidate per advisory (an advisory naming several CVEs is one row).
func (a *CorpusAssessor) Assess(ctx context.Context, d Device) (Verdict, error) {
	as, err := a.p.Assess(ctx, advisory.Query{Vendor: d.Vendor, Platform: d.Product, Version: d.Version})
	if err != nil {
		return Verdict{}, err
	}
	var applicable map[string]bool
	if as.Applicable != nil {
		applicable = make(map[string]bool, len(as.Applicable))
		for _, r := range as.Applicable {
			applicable[r.Source+"\x00"+r.ID] = true
		}
	}
	switch as.State {
	case corpus.StateUnassessed:
		return Verdict{State: VerdictUnassessed, Reason: as.Reason, Applicable: applicable}, nil
	case corpus.StateNotAffected:
		return Verdict{State: VerdictNotAffected, Applicable: applicable}, nil
	}
	byID := map[string]*Candidate{}
	var order []string
	for _, m := range as.Matches {
		key := m.Advisory.Source + "\x00" + m.Advisory.ID
		c, ok := byID[key]
		if !ok {
			adv := m.Advisory
			c = &Candidate{Source: adv.Source, AdvisoryID: adv.ID, Title: string(adv.Title), URL: adv.URL,
				Platform: m.Platform, MatchedVersion: d.Version, Severity: adv.Severity, CVSS: adv.MaxCVSS,
				KEV: adv.KEV, Critical: adv.Critical, VersionUnverified: true}
			byID[key] = c
			order = append(order, key)
		}
		// One version-checked match (exact or range) makes the whole
		// advisory version-verified for this device.
		if m.By != "all-versions" {
			c.VersionUnverified = false
		}
		if m.CVE != "" {
			c.CVEs = append(c.CVEs, m.CVE)
		}
		if m.CVSS > c.CVSS {
			c.CVSS = m.CVSS
		}
		if m.KEV {
			c.KEV = true
		}
	}
	out := Verdict{State: VerdictAffected, Applicable: applicable}
	for _, k := range order {
		c := byID[k]
		c.CVEs = dedupCVEs(c.CVEs)
		finishSeverity(c)
		out.Candidates = append(out.Candidates, *c)
	}
	return out, nil
}

// finishSeverity applies the owner's critical rule (vendor rating Critical,
// CVSS ≥ 9.0 or CISA KEV) and gives an unrated advisory a CVSS bucket — every
// match is reported, none is dropped for lacking a rating.
func finishSeverity(c *Candidate) {
	if c.CVSS >= 9.0 || c.KEV || c.Severity == secfindings.SeverityCritical {
		c.Critical = true
	}
	if c.Severity == "" || c.Severity == corpus.SeverityUnknown {
		switch {
		case c.CVSS >= 9.0:
			c.Severity = secfindings.SeverityCritical
		case c.CVSS >= 7.0:
			c.Severity = secfindings.SeverityHigh
		case c.CVSS >= 4.0:
			c.Severity = secfindings.SeverityMedium
		case c.CVSS > 0:
			c.Severity = secfindings.SeverityLow
		default:
			c.Severity = corpus.SeverityUnknown
		}
	}
}

func dedupCVEs(in []string) []string {
	m := map[string]bool{}
	for _, c := range in {
		if c = strings.TrimSpace(c); c != "" {
			m[c] = true
		}
	}
	out := make([]string, 0, len(m))
	for c := range m {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// ── legacy operator CSV feed ─────────────────────────────────────────────────

// FeedAssessor matches against the operator-provisioned CSV feed
// (internal/vuln, data/vuln/advisories.csv). Its rows are CVE-keyed: the
// advisory id is the CVE.
type FeedAssessor struct {
	feed *vuln.Feed
	p    *advisory.OfflineProvider
}

// NewFeedAssessor wraps the feed (nil feed = an assessor that never assesses).
func NewFeedAssessor(feed *vuln.Feed) *FeedAssessor {
	return &FeedAssessor{feed: feed, p: advisory.NewOfflineProvider(feed)}
}

// Name implements Assessor.
func (a *FeedAssessor) Name() string { return advisory.SourceOfflineFeed }

// Owns implements Assessor.
func (a *FeedAssessor) Owns(source string) bool { return source == advisory.SourceOfflineFeed }

// Stamp implements Assessor.
func (a *FeedAssessor) Stamp(_ context.Context) (string, error) {
	if a.feed == nil || !a.feed.Ensure() {
		return "absent", nil
	}
	n, k, at := a.feed.Info()
	return at.UTC().Format("20060102T150405.000000000") + ":" + strconv.Itoa(n) + ":" + strconv.Itoa(k), nil
}

// Assess implements Assessor. An absent feed is "not provisioned": an error,
// so nothing this assessor owns is touched.
func (a *FeedAssessor) Assess(ctx context.Context, d Device) (Verdict, error) {
	if strings.TrimSpace(d.Version) == "" || strings.TrimSpace(d.Product) == "" {
		return Verdict{State: VerdictUnassessed, Reason: corpus.ReasonNoVersion}, nil
	}
	advs, err := a.p.AdvisoriesFor(ctx, advisory.Query{Vendor: d.Vendor, Platform: d.Product, Version: d.Version})
	if errors.Is(err, advisory.ErrNotProvisioned) {
		return Verdict{}, err
	}
	if err != nil {
		return Verdict{}, err
	}
	if len(advs) == 0 {
		return Verdict{State: VerdictNotAffected}, nil
	}
	out := Verdict{State: VerdictAffected}
	seen := map[string]bool{}
	for _, adv := range advs {
		if adv.CVE == "" || seen[adv.CVE] {
			continue
		}
		seen[adv.CVE] = true
		c := Candidate{Source: advisory.SourceOfflineFeed, AdvisoryID: adv.CVE, Title: adv.Summary,
			MatchedVersion: d.Version, Platform: d.Product, CVEs: []string{adv.CVE},
			Severity: adv.Severity, CVSS: adv.CVSS, KEV: adv.KEV}
		finishSeverity(&c)
		out.Candidates = append(out.Candidates, c)
	}
	return out, nil
}

// StrictProvider wraps a VendorAdvisoryProvider for the security lane with the
// same version rule the register uses: a match the provider made WITHOUT a
// version constraint (the advisory lists the product with no versions) is not
// emitted as an exposure; when nothing version-checked remains, the device is
// reported not covered (unassessed), never clear.
type StrictProvider struct {
	P advisory.VendorAdvisoryProvider
}

// Name implements advisory.VendorAdvisoryProvider.
func (s StrictProvider) Name() string { return s.P.Name() }

// AdvisoriesFor implements advisory.VendorAdvisoryProvider.
func (s StrictProvider) AdvisoriesFor(ctx context.Context, q advisory.Query) ([]advisory.Advisory, error) {
	advs, err := s.P.AdvisoriesFor(ctx, q)
	if err != nil {
		return nil, err
	}
	kept := advs[:0:0]
	for _, a := range advs {
		if a.AffectedVersion != (advisory.VersionConstraint{}) {
			kept = append(kept, a)
		}
	}
	if len(kept) == 0 && len(advs) > 0 {
		return nil, fmt.Errorf("%w: %s", advisory.ErrNotCovered, ReasonVersionNotListed)
	}
	return kept, nil
}
