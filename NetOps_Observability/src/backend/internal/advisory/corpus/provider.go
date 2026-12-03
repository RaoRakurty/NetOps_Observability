// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/secfindings"
)

// LocalProvider implements advisory.VendorAdvisoryProvider over the local
// corpus: AdvisoriesFor matches the query against the Store's records for its
// sources, entirely offline (no network, no rate limit — the contract the old
// Cisco openVuln stub described, now met by public CSAF). The match index is
// cached and rebuilt only when a source's Store.Stamp changes.
type LocalProvider struct {
	name    string
	sources []string
	store   Store
	vid     VendorIdentity

	// StampTTL lets index() reuse the cached index without re-reading the
	// store's stamps for this long (0 = check on every call). Checking the
	// stamps lists every source directory, so a caller that assesses a whole
	// fleet sets a TTL and calls Refresh once per pass instead.
	StampTTL time.Duration

	mu      sync.Mutex
	idx     *Index
	stamps  string
	checked time.Time
}

// NewLocalProvider builds a provider named name over the given corpus
// sources (each must be an advisory.CorpusSources() id). vid resolves vendor
// families: an advisory matches a device only when both resolve to the same
// family, so it is required.
func NewLocalProvider(name string, store Store, vid VendorIdentity, sources ...string) (*LocalProvider, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("corpus: provider needs a name")
	}
	if store == nil {
		return nil, fmt.Errorf("corpus: provider %q needs a store", name)
	}
	if vid == nil {
		return nil, fmt.Errorf("corpus: provider %q needs a vendor identity", name)
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("corpus: provider %q needs at least one source", name)
	}
	for _, s := range sources {
		if !knownSource(s) {
			return nil, fmt.Errorf("%w: %q", ErrUnknownSource, s)
		}
	}
	return &LocalProvider{name: name, sources: append([]string(nil), sources...), store: store, vid: vid}, nil
}

// NewCiscoCSAFProvider is the Cisco provider (id advisory.SourceCiscoCSAF):
// Cisco CSAF advisories, SIR-enriched from the publication listing, matched
// locally. It replaces the former design-only openVuln stub.
func NewCiscoCSAFProvider(store Store, vid VendorIdentity) (*LocalProvider, error) {
	return NewLocalProvider(advisory.SourceCiscoCSAF, store, vid, advisory.SourceCiscoCSAF)
}

// Name implements advisory.VendorAdvisoryProvider.
func (p *LocalProvider) Name() string { return p.name }

// Refresh re-reads the store's stamps now, rebuilds the index if they
// changed, and returns the stamp string the index now reflects.
func (p *LocalProvider) Refresh(ctx context.Context) (string, error) {
	if _, err := p.rebuild(ctx); err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stamps, nil
}

// Unattributed reports how many affected platforms the current index left
// out because their vendor family could not be established (0 before the
// first build). Such a platform matches no device.
func (p *LocalProvider) Unattributed() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idx == nil {
		return 0
	}
	return p.idx.Unattributed()
}

// index returns the cached index, rebuilding it when the store changed.
func (p *LocalProvider) index(ctx context.Context) (*Index, error) {
	if p.StampTTL > 0 {
		p.mu.Lock()
		if p.idx != nil && time.Since(p.checked) < p.StampTTL {
			ix := p.idx
			p.mu.Unlock()
			return ix, nil
		}
		p.mu.Unlock()
	}
	return p.rebuild(ctx)
}

func (p *LocalProvider) rebuild(ctx context.Context) (*Index, error) {
	var b strings.Builder
	for _, s := range p.sources {
		st, err := p.store.Stamp(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("corpus: stamp %s: %w", s, err)
		}
		b.WriteString(s + "=" + st + ";")
	}
	stamps := b.String()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idx != nil && p.stamps == stamps {
		p.checked = time.Now()
		return p.idx, nil
	}
	var all []Advisory
	for _, s := range p.sources {
		advs, err := p.store.List(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("corpus: load %s: %w", s, err)
		}
		all = append(all, advs...)
	}
	p.idx, p.stamps, p.checked = BuildIndex(all, p.vid), stamps, time.Now()
	return p.idx, nil
}

// Assess returns the full three-state answer for one device.
func (p *LocalProvider) Assess(ctx context.Context, q advisory.Query) (Assessment, error) {
	if err := ctx.Err(); err != nil {
		return Assessment{}, err
	}
	if NormalizeVersion(q.Version) == "" {
		// Decided before touching the store: no version is unassessed even
		// when the store is unreadable.
		return Assessment{State: StateUnassessed, Reason: ReasonNoVersion}, nil
	}
	ix, err := p.index(ctx)
	if err != nil {
		return Assessment{}, err
	}
	return ix.Assess(q), nil
}

// AdvisoriesFor implements advisory.VendorAdvisoryProvider. Unassessed maps
// onto the seam's errors (ErrNoVersion / ErrNotProvisioned / ErrNotCovered) so
// the security lane reports the device UNASSESSED; (nil, nil) is a genuine
// "assessed, none apply".
func (p *LocalProvider) AdvisoriesFor(ctx context.Context, q advisory.Query) ([]advisory.Advisory, error) {
	a, err := p.Assess(ctx, q)
	if err != nil {
		return nil, err
	}
	switch a.State {
	case StateUnassessed:
		switch a.Reason {
		case ReasonNoVersion:
			return nil, advisory.ErrNoVersion
		case ReasonEmptyCorpus:
			return nil, fmt.Errorf("%w: %s", advisory.ErrNotProvisioned, a.Reason)
		default:
			return nil, fmt.Errorf("%w: %s", advisory.ErrNotCovered, a.Reason)
		}
	case StateNotAffected:
		return nil, nil
	}
	out := make([]advisory.Advisory, 0, len(a.Matches))
	for _, m := range a.Matches {
		out = append(out, toSeam(m))
	}
	return out, nil
}

// toSeam converts one match into the seam's CVE-keyed Advisory. Severity is
// critical whenever the owner's critical classification holds (vendor rating
// critical, CVSS ≥ 9.0 or KEV); otherwise the advisory's bucket, falling back
// to the vulnerability's own CVSS bucket when the advisory publishes none.
func toSeam(m Match) advisory.Advisory {
	a := m.Advisory
	sev := a.Severity
	cvss := m.CVSS
	if cvss == 0 {
		cvss = a.MaxCVSS
	}
	switch {
	case a.VendorRating == "critical" || cvss >= 9.0 || m.KEV:
		sev = secfindings.SeverityCritical
	case sev == SeverityUnknown && cvss > 0:
		sev = cvssBucket(cvss)
	case sev == SeverityUnknown:
		sev = secfindings.SeverityInfo // no published rating: reported, never dropped
	}
	return advisory.Advisory{
		CVE:             m.CVE,
		Severity:        sev,
		CVSS:            cvss,
		KEV:             m.KEV,
		Summary:         string(a.Title),
		Source:          a.Source,
		Published:       a.Published,
		AffectedVersion: m.Constraint,
		AdvisoryID:      a.ID,
		URL:             a.URL,
		Fixed:           append([]string(nil), m.Fixed...),
	}
}
