// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package cverecord parses CVE JSON 5 records (the CVE Program's record
// format, as published in CVEProject/cvelistV5). It is the fallback advisory
// source for vendors that publish no CSAF feed — Juniper, Arista, Nokia, SONiC
// — whose CNAs fill the record's affected[] versions directly.
//
// Like internal/advisory/csaf it is a PARSER only: the CNA container and every
// ADP container (e.g. CISA's "Vulnrichment" SSVC / KEV enrichment) are kept
// side by side; version semantics are the corpus's job. Records are untrusted
// third-party input (§3, §15): admitted through jsonguard, count-bounded,
// HTML "supportingMedia" ignored — only the plain-text values are kept, as data.
package cverecord

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"netops/backend/internal/advisory/jsonguard"
)

// ErrInvalid — the record decoded but is not a usable CVE 5 record.
var ErrInvalid = errors.New("cverecord: invalid record")

const (
	maxRecordBytes = 4 << 20
	maxDepth       = 32
	maxList        = 1_024 // affected / versions / references / metrics / texts per container
	maxADP         = 32
)

// Record is one CVE JSON 5 record.
type Record struct {
	ID            string // cveMetadata.cveId
	State         string // PUBLISHED | REJECTED
	Assigner      string // cveMetadata.assignerShortName
	DatePublished string
	DateUpdated   string
	CNA           Container
	ADP           []Container
}

// Container is the CNA container or one ADP container.
type Container struct {
	ProviderShortName string
	Title             string
	Descriptions      []Text
	Affected          []Affected
	Configurations    []Text
	Workarounds       []Text
	Solutions         []Text
	Exploits          []Text
	Metrics           []Metric
	References        []Reference
	CWEs              []string
	SourceAdvisory    string // source.advisory (e.g. Juniper "JSA75729")
}

// Text is a {lang, value} entry; Value is untrusted plain text.
type Text struct {
	Lang  string
	Value string
}

// Affected is one affected[] entry.
type Affected struct {
	Vendor        string
	Product       string
	Platforms     []string
	DefaultStatus string // affected | unaffected | unknown
	CPEs          []string
	Versions      []Version
}

// Version is one affected[].versions[] entry.
type Version struct {
	Version         string
	LessThan        string
	LessThanOrEqual string
	Status          string // affected | unaffected | unknown
	VersionType     string
}

// Metric is one metrics[] entry, reduced to the CVSS base scores and the CISA
// ADP "other" payloads the corpus reads.
type Metric struct {
	CVSSv40 *CVSS
	CVSSv31 *CVSS
	CVSSv30 *CVSS
	SSVC    *SSVC
	// KEVDateAdded is set when an ADP "other" metric of type "kev" is present.
	KEVDateAdded string
}

// CVSS is a CVSS base score.
type CVSS struct {
	Version      string
	BaseScore    float64
	BaseSeverity string
	Vector       string
}

// SSVC is CISA's Vulnrichment decision-point summary.
type SSVC struct {
	Exploitation    string
	Automatable     string
	TechnicalImpact string
}

// Reference is one references[] entry.
type Reference struct {
	URL  string
	Name string
	Tags []string
}

// Parse parses one CVE JSON 5 record.
func Parse(data []byte) (*Record, error) {
	var raw rawRecord
	if err := jsonguard.Decode(data, maxRecordBytes, maxDepth, &raw); err != nil {
		return nil, fmt.Errorf("cverecord: %w", err)
	}
	if !strings.HasPrefix(raw.DataVersion, "5.") || raw.DataType != "CVE_RECORD" {
		return nil, fmt.Errorf("%w: dataType %q dataVersion %q", ErrInvalid, raw.DataType, raw.DataVersion)
	}
	id := strings.TrimSpace(raw.Meta.CVEID)
	if !strings.HasPrefix(id, "CVE-") || len(id) > 32 {
		return nil, fmt.Errorf("%w: cveId %q", ErrInvalid, raw.Meta.CVEID)
	}
	if len(raw.Containers.ADP) > maxADP {
		return nil, fmt.Errorf("%w: %d ADP containers > %d", ErrInvalid, len(raw.Containers.ADP), maxADP)
	}
	rec := &Record{
		ID: id, State: raw.Meta.State, Assigner: raw.Meta.AssignerShortName,
		DatePublished: raw.Meta.DatePublished, DateUpdated: raw.Meta.DateUpdated,
	}
	var err error
	if rec.CNA, err = container(&raw.Containers.CNA); err != nil {
		return nil, err
	}
	for i := range raw.Containers.ADP {
		c, err := container(&raw.Containers.ADP[i])
		if err != nil {
			return nil, err
		}
		rec.ADP = append(rec.ADP, c)
	}
	return rec, nil
}

func container(rc *rawContainer) (Container, error) {
	for _, n := range []int{len(rc.Affected), len(rc.Descriptions), len(rc.Configurations), len(rc.Workarounds),
		len(rc.Solutions), len(rc.Exploits), len(rc.Metrics), len(rc.References), len(rc.ProblemTypes)} {
		if n > maxList {
			return Container{}, fmt.Errorf("%w: container list over %d", ErrInvalid, maxList)
		}
	}
	c := Container{
		ProviderShortName: rc.ProviderMetadata.ShortName,
		Title:             rc.Title,
		Descriptions:      texts(rc.Descriptions),
		Configurations:    texts(rc.Configurations),
		Workarounds:       texts(rc.Workarounds),
		Solutions:         texts(rc.Solutions),
		Exploits:          texts(rc.Exploits),
	}
	if rc.Source != nil {
		c.SourceAdvisory = rc.Source.Advisory
	}
	for _, a := range rc.Affected {
		if len(a.Versions) > maxList || len(a.Platforms) > maxList || len(a.CPEs) > maxList {
			return Container{}, fmt.Errorf("%w: affected list over %d", ErrInvalid, maxList)
		}
		af := Affected{Vendor: a.Vendor, Product: a.Product, Platforms: a.Platforms, DefaultStatus: a.DefaultStatus, CPEs: a.CPEs}
		for _, v := range a.Versions {
			af.Versions = append(af.Versions, Version{
				Version: v.Version, LessThan: v.LessThan, LessThanOrEqual: v.LessThanOrEqual,
				Status: v.Status, VersionType: v.VersionType,
			})
		}
		c.Affected = append(c.Affected, af)
	}
	for _, m := range rc.Metrics {
		c.Metrics = append(c.Metrics, metric(m))
	}
	for _, r := range rc.References {
		if len(r.Tags) > maxList {
			return Container{}, fmt.Errorf("%w: reference tags over %d", ErrInvalid, maxList)
		}
		c.References = append(c.References, Reference{URL: r.URL, Name: r.Name, Tags: r.Tags})
	}
	for _, pt := range rc.ProblemTypes {
		for _, d := range pt.Descriptions {
			if d.CWEID != "" && len(c.CWEs) < maxList {
				c.CWEs = append(c.CWEs, d.CWEID)
			}
		}
	}
	return c, nil
}

func cvss(r *rawCVSS) *CVSS {
	if r == nil || r.BaseScore < 0 || r.BaseScore > 10 {
		return nil // an out-of-range score is not a score
	}
	return &CVSS{Version: r.Version, BaseScore: r.BaseScore, BaseSeverity: r.BaseSeverity, Vector: r.VectorString}
}

func metric(m rawMetric) Metric {
	out := Metric{CVSSv40: cvss(m.CVSSv40), CVSSv31: cvss(m.CVSSv31), CVSSv30: cvss(m.CVSSv30)}
	if m.Other == nil {
		return out
	}
	switch strings.ToLower(m.Other.Type) {
	case "ssvc":
		var c struct {
			Options []map[string]string `json:"options"`
		}
		// The content shape is ADP-defined; a mismatch only loses enrichment.
		if json.Unmarshal(m.Other.Content, &c) == nil {
			s := &SSVC{}
			for _, o := range c.Options {
				for k, v := range o {
					switch strings.ToLower(k) {
					case "exploitation":
						s.Exploitation = v
					case "automatable":
						s.Automatable = v
					case "technical impact":
						s.TechnicalImpact = v
					}
				}
			}
			out.SSVC = s
		}
	case "kev":
		var c struct {
			DateAdded string `json:"dateAdded"`
		}
		if json.Unmarshal(m.Other.Content, &c) == nil {
			out.KEVDateAdded = c.DateAdded
			if out.KEVDateAdded == "" {
				out.KEVDateAdded = "unknown"
			}
		}
	}
	return out
}

func texts(in []rawText) []Text {
	var out []Text
	for _, t := range in {
		out = append(out, Text{Lang: t.Lang, Value: t.Value})
	}
	return out
}

// English returns the first English (or, failing that, first) value.
func English(ts []Text) string {
	for _, t := range ts {
		if strings.HasPrefix(strings.ToLower(t.Lang), "en") {
			return t.Value
		}
	}
	if len(ts) > 0 {
		return ts[0].Value
	}
	return ""
}

type rawRecord struct {
	DataType    string `json:"dataType"`
	DataVersion string `json:"dataVersion"`
	Meta        struct {
		CVEID             string `json:"cveId"`
		State             string `json:"state"`
		AssignerShortName string `json:"assignerShortName"`
		DatePublished     string `json:"datePublished"`
		DateUpdated       string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA rawContainer   `json:"cna"`
		ADP []rawContainer `json:"adp"`
	} `json:"containers"`
}

type rawContainer struct {
	ProviderMetadata struct {
		ShortName string `json:"shortName"`
	} `json:"providerMetadata"`
	Title        string    `json:"title"`
	Descriptions []rawText `json:"descriptions"`
	Affected     []struct {
		Vendor        string   `json:"vendor"`
		Product       string   `json:"product"`
		Platforms     []string `json:"platforms"`
		DefaultStatus string   `json:"defaultStatus"`
		CPEs          []string `json:"cpes"`
		Versions      []struct {
			Version         string `json:"version"`
			LessThan        string `json:"lessThan"`
			LessThanOrEqual string `json:"lessThanOrEqual"`
			Status          string `json:"status"`
			VersionType     string `json:"versionType"`
		} `json:"versions"`
	} `json:"affected"`
	Configurations []rawText   `json:"configurations"`
	Workarounds    []rawText   `json:"workarounds"`
	Solutions      []rawText   `json:"solutions"`
	Exploits       []rawText   `json:"exploits"`
	Metrics        []rawMetric `json:"metrics"`
	References     []struct {
		URL  string   `json:"url"`
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	} `json:"references"`
	ProblemTypes []struct {
		Descriptions []struct {
			CWEID string `json:"cweId"`
		} `json:"descriptions"`
	} `json:"problemTypes"`
	Source *struct {
		Advisory string `json:"advisory"`
	} `json:"source"`
}

type rawText struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type rawMetric struct {
	CVSSv40 *rawCVSS `json:"cvssV4_0"`
	CVSSv31 *rawCVSS `json:"cvssV3_1"`
	CVSSv30 *rawCVSS `json:"cvssV3_0"`
	Other   *struct {
		Type    string          `json:"type"`
		Content json.RawMessage `json:"content"`
	} `json:"other"`
}

type rawCVSS struct {
	Version      string  `json:"version"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
}
