// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/ciscolisting"
	"netops/backend/internal/advisory/kev"
)

// ErrDigestMismatch — the document does not match its published .sha512.
var ErrDigestMismatch = errors.New("corpus: document does not match its published SHA-512")

// ErrStale — an upsert carried an older revision than the stored record.
var ErrStale = errors.New("corpus: incoming advisory is older than the stored revision")

const maxSidecarBytes = 4_096

// VerifySHA512 checks doc against a published .sha512 sidecar ("HEX  name",
// hex in either case — Cisco publishes upper-case). A nil sidecar means the
// source publishes none: the digest is still recorded, state not-published. A
// mismatch is an error — the document must not enter the corpus. Signatures
// are never verified in this build (SignatureNotVerified).
func VerifySHA512(doc, sidecar []byte) (Integrity, error) {
	sum := sha512.Sum512(doc)
	got := hex.EncodeToString(sum[:])
	in := Integrity{SHA512: got, DigestState: DigestNotPublished, SignatureState: SignatureNotVerified}
	if sidecar == nil {
		return in, nil
	}
	if len(sidecar) > maxSidecarBytes {
		return Integrity{}, fmt.Errorf("%w: sidecar over %d bytes", ErrDigestMismatch, maxSidecarBytes)
	}
	fields := strings.Fields(string(sidecar))
	if len(fields) == 0 || len(fields[0]) != sha512.Size*2 {
		return Integrity{}, fmt.Errorf("%w: sidecar is not a SHA-512 digest", ErrDigestMismatch)
	}
	if _, err := hex.DecodeString(fields[0]); err != nil {
		return Integrity{}, fmt.Errorf("%w: sidecar is not hex", ErrDigestMismatch)
	}
	if !strings.EqualFold(fields[0], got) {
		return Integrity{}, ErrDigestMismatch
	}
	in.DigestState = DigestVerified
	return in, nil
}

// ApplyKEV joins the KEV catalog by CVE id: each listed vulnerability is
// flagged (with its dateAdded), the catalog version is recorded, and the
// derived fields (KEV, Critical) are recomputed. The join only ever ADDS a
// flag: a flag from an earlier catalog or from the CVE record's own CISA ADP
// container is kept (CISA removals are rare; erring toward "critical" is the
// safe side). A nil catalog is a no-op — "no catalog" is not "not exploited".
func ApplyKEV(a *Advisory, cat *kev.Catalog) {
	if a == nil || cat == nil {
		return
	}
	idx := cat.Index()
	for i := range a.Vulnerabilities {
		v := &a.Vulnerabilities[i]
		if e, ok := idx[kev.NormalizeCVE(v.CVE)]; ok {
			v.KEV, v.KEVDateAdded = true, e.DateAdded
		}
	}
	a.KEVCatalog = cat.CatalogVersion
	finalize(a)
}

// ApplyCiscoListing enriches a Cisco CSAF advisory from the publication
// listing (joined on the identifier, case-insensitively): Cisco's SIR becomes
// the vendor rating, plus the workarounds flag and the canonical URL. It
// reports whether a row joined. A missing row changes nothing — the listing
// can only add, never remove or downgrade.
func ApplyCiscoListing(a *Advisory, idx map[string]ciscolisting.Publication) bool {
	if a == nil || a.Source != advisory.SourceCiscoCSAF || len(idx) == 0 {
		return false
	}
	p, ok := idx[ciscolisting.Key(a.ID)]
	if !ok {
		return false
	}
	if p.SIR != "" {
		a.VendorRating = p.SIR
	}
	if p.Workarounds != nil {
		w := *p.Workarounds
		a.Workarounds = &w
	}
	if p.URL != "" {
		a.URL = p.URL
	}
	finalize(a)
	return true
}

// Merge folds the enrichment of a previously stored revision into next where
// next lacks it, so a failed or skipped listing / KEV fetch on this sync never
// downgrades an advisory (owner rule: a listing failure must never drop or
// downgrade). Facts from the primary document (versions, scores) always come
// from next.
func Merge(prev, next Advisory) Advisory {
	if next.VendorRating == "" && prev.VendorRating != "" {
		next.VendorRating = prev.VendorRating
	}
	if next.Workarounds == nil && prev.Workarounds != nil {
		w := *prev.Workarounds
		next.Workarounds = &w
	}
	if next.Source == advisory.SourceCiscoCSAF && prev.URL != "" && strings.Contains(prev.URL, "cisco.com") && next.URL == "" {
		next.URL = prev.URL
	}
	if next.KEVCatalog == "" && prev.KEVCatalog != "" {
		was := map[string]string{}
		for _, v := range prev.Vulnerabilities {
			if v.KEV {
				was[v.CVE] = v.KEVDateAdded
			}
		}
		for i := range next.Vulnerabilities {
			if d, ok := was[next.Vulnerabilities[i].CVE]; ok {
				next.Vulnerabilities[i].KEV, next.Vulnerabilities[i].KEVDateAdded = true, d
			}
		}
		next.KEVCatalog = prev.KEVCatalog
	}
	finalize(&next)
	return next
}

// newerOrEqual reports whether revision date a is not older than b. RFC 3339
// dates compare as instants; anything unparseable falls back to string order.
func newerOrEqual(a, b string) bool {
	ta, ea := parseDate(a)
	tb, eb := parseDate(b)
	if ea == nil && eb == nil {
		return !ta.Before(tb)
	}
	return a >= b
}

func parseDate(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable date %q", s)
}
