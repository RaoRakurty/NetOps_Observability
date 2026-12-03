// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package csaf

// wire.go — the decode-side mirror of the CSAF 2.0 JSON schema, limited to the
// fields the corpus consumes. Unknown fields are ignored by encoding/json.

type rawDocument struct {
	Document        rawMeta            `json:"document"`
	ProductTree     rawProductTree     `json:"product_tree"`
	Vulnerabilities []rawVulnerability `json:"vulnerabilities"`
}

type rawMeta struct {
	Category          string         `json:"category"`
	CSAFVersion       string         `json:"csaf_version"`
	Title             string         `json:"title"`
	Publisher         rawPublisher   `json:"publisher"`
	Tracking          rawTracking    `json:"tracking"`
	Notes             []rawNote      `json:"notes"`
	References        []rawReference `json:"references"`
	AggregateSeverity *struct {
		Text string `json:"text"`
	} `json:"aggregate_severity"`
}

type rawPublisher struct {
	Category  string `json:"category"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

type rawTracking struct {
	ID                 string `json:"id"`
	Status             string `json:"status"`
	Version            string `json:"version"`
	CurrentReleaseDate string `json:"current_release_date"`
	InitialReleaseDate string `json:"initial_release_date"`
}

type rawNote struct {
	Category string `json:"category"`
	Title    string `json:"title"`
	Text     string `json:"text"`
}

type rawReference struct {
	Category string `json:"category"`
	Summary  string `json:"summary"`
	URL      string `json:"url"`
}

type rawProductTree struct {
	Branches         []rawBranch          `json:"branches"`
	FullProductNames []rawFullProductName `json:"full_product_names"`
	Relationships    []rawRelationship    `json:"relationships"`
}

type rawBranch struct {
	Category string              `json:"category"`
	Name     string              `json:"name"`
	Product  *rawFullProductName `json:"product"`
	Branches []rawBranch         `json:"branches"`
}

type rawFullProductName struct {
	Name      string     `json:"name"`
	ProductID string     `json:"product_id"`
	Helper    *rawHelper `json:"product_identification_helper"`
}

type rawHelper struct {
	CPE          string   `json:"cpe"`
	PURL         string   `json:"purl"`
	ModelNumbers []string `json:"model_numbers"`
}

type rawRelationship struct {
	Category                  string             `json:"category"`
	FullProductName           rawFullProductName `json:"full_product_name"`
	ProductReference          string             `json:"product_reference"`
	RelatesToProductReference string             `json:"relates_to_product_reference"`
}

type rawVulnerability struct {
	CVE         string `json:"cve"`
	Title       string `json:"title"`
	ReleaseDate string `json:"release_date"`
	IDs         []struct {
		SystemName string `json:"system_name"`
		Text       string `json:"text"`
	} `json:"ids"`
	Notes         []rawNote        `json:"notes"`
	References    []rawReference   `json:"references"`
	ProductStatus rawProductStatus `json:"product_status"`
	Scores        []rawScore       `json:"scores"`
	Metrics       []rawMetric      `json:"metrics"` // CSAF 2.1 successor of scores
	Remediations  []rawRemediation `json:"remediations"`
	Threats       []rawThreat      `json:"threats"`
}

type rawProductStatus struct {
	FirstAffected      []string `json:"first_affected"`
	FirstFixed         []string `json:"first_fixed"`
	Fixed              []string `json:"fixed"`
	KnownAffected      []string `json:"known_affected"`
	KnownNotAffected   []string `json:"known_not_affected"`
	LastAffected       []string `json:"last_affected"`
	Recommended        []string `json:"recommended"`
	UnderInvestigation []string `json:"under_investigation"`
}

type rawScore struct {
	Products []string `json:"products"`
	CVSSv3   *rawCVSS `json:"cvss_v3"`
	CVSSv4   *rawCVSS `json:"cvss_v4"`
}

// rawMetric is a CSAF 2.1 metrics[] entry: {content: {cvss_v3, cvss_v4, …}, products}.
type rawMetric struct {
	Products []string `json:"products"`
	Content  struct {
		CVSSv3 *rawCVSS `json:"cvss_v3"`
		CVSSv4 *rawCVSS `json:"cvss_v4"`
	} `json:"content"`
}

type rawCVSS struct {
	Version      string  `json:"version"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
}

type rawRemediation struct {
	Category   string   `json:"category"`
	Details    string   `json:"details"`
	URL        string   `json:"url"`
	ProductIDs []string `json:"product_ids"`
	GroupIDs   []string `json:"group_ids"`
}

type rawThreat struct {
	Category string `json:"category"`
	Details  string `json:"details"`
}
