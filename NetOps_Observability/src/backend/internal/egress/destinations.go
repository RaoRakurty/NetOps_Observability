// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"net"
	"net/url"
	"sort"
	"strings"
)

// destinations.go — what Correlix connects to, per feature.
//
// The catalogue serves two purposes: the Test connection list on the settings
// page, and the ALLOWLIST for the free-form test. A platform administrator can
// test any https URL whose host is in the catalogue (or under one of its
// suffixes, e.g. *.service-now.com) or is one of the advisory sources the
// running vendor profiles name — and nothing else, on port 443 only, so the
// test can never become a port scanner or an SSRF probe into the network.
// The docs page "Outbound network, proxies & TLS inspection" carries the same
// table; keep them in step.

// Destination is one outbound endpoint.
type Destination struct {
	ID      string `json:"id"`
	Feature string `json:"feature"`
	Label   string `json:"label"`
	URL     string `json:"url"`
	// Public marks a well-known internet host: a certificate it presents that
	// does not chain to a public CA is evidence of TLS inspection.
	Public bool `json:"public"`
}

// Feature names (also the docs table's first column).
const (
	FeatureAdvisories    = "Advisories & exposures"
	FeatureIris          = "Iris AI models"
	FeatureNotifications = "Notifications"
	FeatureTicketing     = "Ticketing / ITSM"
	FeatureCloud         = "Cloud connectors"
	FeatureBGP           = "BGP registry lookups"
)

// Catalogue is the fixed list. Advisory sources from the vendor profiles are
// added at run time (Catalog's extra argument).
func Catalogue() []Destination {
	return []Destination{
		{ID: "cisa-kev", Feature: FeatureAdvisories, Label: "CISA Known Exploited Vulnerabilities", URL: "https://www.cisa.gov/", Public: true},
		{ID: "cve-list", Feature: FeatureAdvisories, Label: "CVE List (GitHub raw)", URL: "https://raw.githubusercontent.com/", Public: true},
		{ID: "cisco-psirt", Feature: FeatureAdvisories, Label: "Cisco PSIRT", URL: "https://sec.cloudapps.cisco.com/", Public: true},
		{ID: "cisco-www", Feature: FeatureAdvisories, Label: "Cisco web site", URL: "https://www.cisco.com/", Public: true},
		{ID: "openai", Feature: FeatureIris, Label: "OpenAI API", URL: "https://api.openai.com/", Public: true},
		{ID: "anthropic", Feature: FeatureIris, Label: "Anthropic API", URL: "https://api.anthropic.com/", Public: true},
		{ID: "gemini", Feature: FeatureIris, Label: "Google Gemini API", URL: "https://generativelanguage.googleapis.com/", Public: true},
		{ID: "slack", Feature: FeatureNotifications, Label: "Slack webhooks", URL: "https://hooks.slack.com/", Public: true},
		{ID: "pagerduty", Feature: FeatureNotifications, Label: "PagerDuty events", URL: "https://events.pagerduty.com/", Public: true},
		{ID: "twilio", Feature: FeatureNotifications, Label: "Twilio SMS", URL: "https://api.twilio.com/", Public: true},
		{ID: "ntfy", Feature: FeatureNotifications, Label: "ntfy.sh push", URL: "https://ntfy.sh/", Public: true},
		{ID: "teams", Feature: FeatureNotifications, Label: "Microsoft Teams webhooks", URL: "https://outlook.office.com/", Public: true},
		{ID: "servicenow", Feature: FeatureTicketing, Label: "ServiceNow (cloud)", URL: "https://www.servicenow.com/", Public: true},
		{ID: "jira", Feature: FeatureTicketing, Label: "Jira Cloud (Atlassian)", URL: "https://api.atlassian.com/", Public: true},
		{ID: "azure-login", Feature: FeatureCloud, Label: "Microsoft Entra ID sign-in", URL: "https://login.microsoftonline.com/", Public: true},
		{ID: "azure-arm", Feature: FeatureCloud, Label: "Azure Resource Manager", URL: "https://management.azure.com/", Public: true},
		{ID: "aws-sts", Feature: FeatureCloud, Label: "AWS STS", URL: "https://sts.amazonaws.com/", Public: true},
		{ID: "gcp-oauth", Feature: FeatureCloud, Label: "Google Cloud OAuth", URL: "https://oauth2.googleapis.com/", Public: true},
		{ID: "ripestat", Feature: FeatureBGP, Label: "RIPEstat", URL: "https://stat.ripe.net/", Public: true},
		{ID: "rdap-arin", Feature: FeatureBGP, Label: "ARIN RDAP", URL: "https://rdap.arin.net/", Public: true},
	}
}

// allowedSuffixes are the tenant-specific SaaS hosts a free-form test may
// name (an instance URL such as https://acme.service-now.com).
var allowedSuffixes = []string{
	".service-now.com", ".servicenowservices.com", ".atlassian.net", ".webhook.office.com",
	".logic.azure.com", ".amazonaws.com", ".googleapis.com", ".slack.com", ".pagerduty.com",
	".cisco.com", ".juniper.net", ".paloaltonetworks.com", ".fortinet.com", ".arista.com", ".nokia.com",
	".hpe.com", ".githubusercontent.com",
}

// Catalog merges the fixed catalogue with extra destinations (advisory
// sources from the vendor profiles), de-duplicated by host.
func Catalog(extra []Destination) []Destination {
	out := Catalogue()
	seen := map[string]bool{}
	for _, d := range out {
		seen[hostOf(d.URL)] = true
	}
	add := append([]Destination(nil), extra...)
	sort.SliceStable(add, func(i, j int) bool { return add[i].ID < add[j].ID })
	for _, d := range add {
		h := hostOf(d.URL)
		if h == "" || seen[h] || !strings.HasPrefix(d.URL, "https://") {
			continue
		}
		seen[h] = true
		out = append(out, d)
	}
	return out
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// notAllowlistedMsg refuses a free-form test of a host outside the catalogue.
const notAllowlistedMsg = "Only the destinations Correlix itself connects to can be tested here (https on port 443). Pick one from the list, or test a self-hosted integration from its own page."

// CheckTestURL validates a free-form test target against the catalogue:
// https only, port 443, no credentials, host in the catalogue or under an
// allowed suffix. Returns the normalized URL.
func CheckTestURL(raw string, catalog []Destination) (*url.URL, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 2048 || hasControl(raw) {
		return nil, false
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return nil, false
	}
	if p := u.Port(); p != "" && p != "443" {
		return nil, false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if net.ParseIP(host) != nil {
		return nil, false
	}
	ok := false
	for _, d := range catalog {
		if hostOf(d.URL) == host {
			ok = true
			break
		}
	}
	if !ok {
		for _, s := range allowedSuffixes {
			if strings.HasSuffix(host, s) {
				ok = true
				break
			}
		}
	}
	if !ok {
		return nil, false
	}
	return &url.URL{Scheme: "https", Host: host}, true
}

// isPublicHost reports whether a host is a well-known internet destination
// (catalogue entry marked Public, or under an allowed SaaS suffix).
func isPublicHost(host string, catalog []Destination) bool {
	host = strings.ToLower(host)
	for _, d := range catalog {
		if d.Public && hostOf(d.URL) == host {
			return true
		}
	}
	for _, s := range allowedSuffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}
