// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package csaf

import (
	"fmt"
	"strings"

	"netops/backend/internal/advisory/jsonguard"
)

// ProviderMetadata is a CSAF provider-metadata.json (the discovery document a
// later sync reads: where the advisories live and whether the provider allows
// aggregator mirroring). Parsed here so the corpus model and the sync agree on
// one decoder.
type ProviderMetadata struct {
	CanonicalURL      string
	LastUpdated       string
	MetadataVersion   string
	Role              string
	ListOnAggregators bool
	// MirrorOnAggregators is nil when the provider does not say. Cisco sets
	// false — each install pulls Cisco itself rather than via an aggregator.
	MirrorOnAggregators *bool
	Publisher           Publisher
	Distributions       []Distribution
	OpenPGPKeys         []OpenPGPKey
}

// Distribution is one distributions[] entry: a directory and/or ROLIE feeds.
type Distribution struct {
	DirectoryURL string
	ROLIEFeeds   []string
}

// OpenPGPKey is a public_openpgp_keys[] entry. Recorded for provenance only —
// signatures are NOT verified (no OpenPGP library is allowlisted, §6).
type OpenPGPKey struct {
	Fingerprint string
	URL         string
}

const (
	maxProviderMetadataBytes = 1 << 20
	maxDistributions         = 4_096
)

// ParseProviderMetadata parses a provider-metadata.json document.
func ParseProviderMetadata(data []byte) (*ProviderMetadata, error) {
	var raw struct {
		CanonicalURL        string       `json:"canonical_url"`
		LastUpdated         string       `json:"last_updated"`
		MetadataVersion     string       `json:"metadata_version"`
		Role                string       `json:"role"`
		ListOnAggregators   bool         `json:"list_on_CSAF_aggregators"`
		MirrorOnAggregators *bool        `json:"mirror_on_CSAF_aggregators"`
		Publisher           rawPublisher `json:"publisher"`
		Distributions       []struct {
			DirectoryURL string `json:"directory_url"`
			ROLIE        *struct {
				Feeds []struct {
					URL string `json:"url"`
				} `json:"feeds"`
			} `json:"rolie"`
		} `json:"distributions"`
		Keys []struct {
			Fingerprint string `json:"fingerprint"`
			URL         string `json:"url"`
		} `json:"public_openpgp_keys"`
	}
	if err := jsonguard.Decode(data, maxProviderMetadataBytes, 16, &raw); err != nil {
		return nil, fmt.Errorf("csaf provider metadata: %w", err)
	}
	if !strings.HasPrefix(raw.MetadataVersion, "2.") || raw.CanonicalURL == "" {
		return nil, fmt.Errorf("%w: provider metadata version %q / canonical_url missing", ErrInvalid, raw.MetadataVersion)
	}
	if len(raw.Distributions) > maxDistributions || len(raw.Keys) > maxDistributions {
		return nil, fmt.Errorf("%w: provider metadata lists over limit", ErrInvalid)
	}
	pm := &ProviderMetadata{
		CanonicalURL: raw.CanonicalURL, LastUpdated: raw.LastUpdated, MetadataVersion: raw.MetadataVersion,
		Role: raw.Role, ListOnAggregators: raw.ListOnAggregators, MirrorOnAggregators: raw.MirrorOnAggregators,
		Publisher: Publisher{Name: raw.Publisher.Name, Category: raw.Publisher.Category, Namespace: raw.Publisher.Namespace},
	}
	for _, d := range raw.Distributions {
		dist := Distribution{DirectoryURL: d.DirectoryURL}
		if d.ROLIE != nil {
			for _, f := range d.ROLIE.Feeds {
				dist.ROLIEFeeds = append(dist.ROLIEFeeds, f.URL)
			}
		}
		pm.Distributions = append(pm.Distributions, dist)
	}
	for _, k := range raw.Keys {
		pm.OpenPGPKeys = append(pm.OpenPGPKeys, OpenPGPKey{Fingerprint: k.Fingerprint, URL: k.URL})
	}
	return pm, nil
}
