// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"encoding/json"
	"time"
)

// versa.go — the Versa Concerto transformer: SASE, policy and security events.
// Versa Director is in versa_director.go.

// VersaConcertoTransformer normalizes Versa Concerto SASE/policy/security events.
type VersaConcertoTransformer struct{}

func (VersaConcertoTransformer) Transform(tenant, integrationID string, raw []byte) (Batch, error) {
	var resp struct {
		Events []struct {
			ID          string `json:"id"`
			Tenant      string `json:"tenant"`
			Site        string `json:"site"`
			Type        string `json:"type"`
			Category    string `json:"category"`
			Severity    string `json:"severity"`
			PolicyName  string `json:"policyName"`
			Application string `json:"application"`
			EventTime   string `json:"eventTime"`
			Description string `json:"description"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Batch{}, err
	}
	var b Batch
	for _, ev := range resp.Events {
		// Every Concerto event is the generic controller alarm (significance
		// PR 1). Until 2026-12-05 "policy" anywhere in the type or category made
		// it a policy CHANGE — the discriminating "what changed?" evidence — and
		// the documented fixture shows why that was wrong: a `policyViolation`
		// (a security policy BLOCKING an application) is not a change of policy.
		// No Concerto payload has been recorded to key a table on.
		net := "controller_alarm"
		e := ControllerEvent{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "versa_concerto",
			Vendor: "versa", Product: "Versa Concerto",
			EventID:             ev.ID,
			EventTime:           parseTime(ev.EventTime),
			IngestTime:          time.Now().UTC(),
			EventType:           ev.Type,
			NormalizedEventType: net,
			Severity:            normSeverity(ev.Severity),
			Category:            firstNonEmpty(ev.Category, "sase"),
			SiteID:              ev.Site,
			Application:         ev.Application,
			Message:             ev.Description,
			RawPayload:          mustJSON(ev),
			EvidenceRole:        roleForEventType(net),
			CorrelationHints:    map[string]string{"controller_tenant": ev.Tenant, "policy": ev.PolicyName},
		}
		e.DedupeKey = DedupeKey(e)
		b.Events = append(b.Events, e)
	}
	return b, nil
}
