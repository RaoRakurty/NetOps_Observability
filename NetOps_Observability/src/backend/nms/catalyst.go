// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"encoding/json"
	"strings"
	"time"
)

// catalyst.go — Cisco Catalyst Center (DNA Center) transformer. Assurance
// issues (poll or webhook). Each issue → one ControllerEvent; an interface/
// reachability issue also carries a STATE fact.

// CatalystTransformer normalizes a Catalyst Center assurance-issues response.
type CatalystTransformer struct{}

func (CatalystTransformer) Transform(tenant, integrationID string, raw []byte) (Batch, error) {
	var resp struct {
		Response []struct {
			IssueID     string `json:"issueId"`
			Name        string `json:"name"`
			Priority    string `json:"priority"`
			Severity    string `json:"severity"`
			Category    string `json:"category"`
			Status      string `json:"status"`
			DeviceID    string `json:"deviceId"`
			DeviceName  string `json:"deviceName"`
			SiteID      string `json:"siteId"`
			SiteName    string `json:"siteName"`
			EntityType  string `json:"entityType"`
			Entity      string `json:"entity"`
			LastOccTime int64  `json:"lastOccurenceTime"`
		} `json:"response"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Batch{}, err
	}
	var b Batch
	for _, iss := range resp.Response {
		net := catalystIssueKind
		et := msToTime(iss.LastOccTime)
		e := ControllerEvent{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "catalyst_center",
			Vendor: "cisco", Product: "Catalyst Center",
			EventID:             iss.IssueID,
			EventTime:           et,
			IngestTime:          time.Now().UTC(),
			EventType:           iss.Category,
			NormalizedEventType: net,
			Severity:            normSeverity(firstNonEmpty(iss.Priority, iss.Severity)),
			Category:            "assurance_issue",
			DeviceID:            iss.DeviceID,
			DeviceName:          iss.DeviceName,
			SiteID:              iss.SiteID,
			SiteName:            iss.SiteName,
			InterfaceName:       ifaceIfIntf(iss.EntityType, iss.Entity),
			Message:             iss.Name,
			RawPayload:          mustJSON(iss),
			EvidenceRole:        roleForEventType(net),
			CorrelationHints:    map[string]string{"entity_type": iss.EntityType, "entity": iss.Entity},
		}
		// No state fact: the issue's direction was read from its text, which is
		// no longer done (catalystIssueKind).
		e.DedupeKey = DedupeKey(e)
		b.Events = append(b.Events, e)
	}
	return b, nil
}

func ifaceIfIntf(entityType, entity string) string {
	if strings.EqualFold(entityType, "interface") {
		return entity
	}
	return ""
}

// catalystIssueKind: every Catalyst Center issue is the generic controller
// alarm. The assurance-issues response this connector reads carries no stable
// issue-type identifier to key a table on (canonical_alarm_kinds.go): `name` is
// rendered text ("Interface GigabitEthernet1/0/1 is down on switch
// SW-Access-3") and `category` a broad bucket, and no payload has been
// recorded. Until 2026-12-05 the connector guessed link / BGP / reachability /
// configuration faults from substrings of that text (significance PR 1). The
// issue keeps its device, site and interface binding.
const catalystIssueKind = "controller_alarm"
