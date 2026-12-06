// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// generic.go — the generic REST/Webhook connector: the escape hatch for any
// controller not yet first-classed. It accepts a payload already shaped to the
// canonical field names (or a batch of them), so an operator can integrate an
// unlisted vendor by mapping to the canonical schema without new code.

// GenericTransformer normalizes a canonical-shaped event (or array of events).
type GenericTransformer struct{}

type genericEvent struct {
	EventID     string `json:"event_id"`
	EventType   string `json:"event_type"`
	Normalized  string `json:"normalized_event_type"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	DeviceID    string `json:"device_id"`
	DeviceName  string `json:"device_name"`
	SiteID      string `json:"site_id"`
	SiteName    string `json:"site_name"`
	Interface   string `json:"interface_name"`
	TunnelID    string `json:"tunnel_id"`
	Application string `json:"application"`
	Message     string `json:"message"`
	EventTime   string `json:"event_time"`
}

func (GenericTransformer) Transform(tenant, integrationID string, raw []byte) (Batch, error) {
	// Accept a single object or an array.
	var evs []genericEvent
	if err := json.Unmarshal(raw, &evs); err != nil {
		var one genericEvent
		if err2 := json.Unmarshal(raw, &one); err2 != nil {
			return Batch{}, err2
		}
		evs = []genericEvent{one}
	}
	var b Batch
	for _, g := range evs {
		net := genericKind(g.Normalized)
		e := ControllerEvent{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "generic",
			Vendor: "generic", Product: "Generic REST/Webhook",
			EventID:             g.EventID,
			EventTime:           parseTime(g.EventTime),
			IngestTime:          time.Now().UTC(),
			EventType:           g.EventType,
			NormalizedEventType: net,
			Severity:            normSeverity(g.Severity),
			Category:            firstNonEmpty(g.Category, "generic"),
			DeviceID:            g.DeviceID,
			DeviceName:          g.DeviceName,
			SiteID:              g.SiteID,
			SiteName:            g.SiteName,
			InterfaceName:       g.Interface,
			TunnelID:            g.TunnelID,
			Application:         g.Application,
			Message:             g.Message,
			RawPayload:          mustJSON(g),
			EvidenceRole:        roleForEventType(net),
		}
		e.DedupeKey = DedupeKey(e)
		b.Events = append(b.Events, e)
	}
	return b, nil
}

// genericKinds is the closed vocabulary a generic sender may state as its
// `normalized_event_type`: the canonical kinds the engine's controller lane
// binds (src/correlation/controller_events.py _ENTITY_BY_KIND), the activity
// kinds and the security kinds (vmanage_kinds.go). Each also accepts its `_clear`.
var genericKinds = map[string]bool{
	"controller_tunnel_state": true, "controller_bfd_down": true, "controller_control_connection_loss": true,
	"controller_device_unreachable": true, "controller_policy_change": true, "controller_alarm": true,
	"link_state_change": true, "bgp_adjacency_change": true, "ospf_adjacency_change": true,
	"isis_adjacency_change": true, "routing_adjacency_change": true, "device_restart": true,
	"transceiver_unsupported": true, "device_resource_anomaly": true,
	kindLoginActivity: true, kindIPsecRekey: true, kindTLOCChange: true,
	kindControllerActivity: true, kindBFDAdminDown: true,
	// The security kinds (tracker 532 b): accepted so a sender can state one, and
	// kept off the engine's windows like any connector's (controller_events.py
	// CONTROLLER_SECURITY_KINDS).
	kindSecurityLoginFailure: true, kindSecurityAlarm: true,
}

// genericKind is the kind a generic event takes: the sender's stated kind when it
// is in genericKinds (or its `_clear`), else controller_alarm (significance PR 1).
// The payload is untrusted: before 2026-12-05 any string the sender wrote became
// the engine kind verbatim, so a mapping typo or an invented word reached the
// engine as a kind nothing knows.
func genericKind(stated string) string {
	k := strings.ToLower(strings.TrimSpace(stated))
	if genericKinds[strings.TrimSuffix(k, "_clear")] {
		return k
	}
	return kindControllerAlarm
}

// GenericWebhook verifies an HMAC-SHA256 shared-secret signature (header
// X-Correlix-Signature) — the recommended pattern for the generic receiver.
type GenericWebhook struct{}

func (GenericWebhook) Verify(r *http.Request, body, secret []byte) error {
	if len(secret) == 0 {
		return ErrSignatureInvalid // an HMAC with an empty key is forgeable by anyone
	}
	sig := r.Header.Get("X-Correlix-Signature")
	if sig == "" {
		return ErrSignatureInvalid
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) == 1 {
		return nil
	}
	return ErrSignatureInvalid
}

func (GenericWebhook) Extract(body []byte) ([][]byte, error) { return [][]byte{body}, nil }
