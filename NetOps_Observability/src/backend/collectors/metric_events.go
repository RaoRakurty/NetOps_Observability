// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

// Metric events — the live metric signal lane for the correlation engine.
//
// The SNMP stats collector already ships every sampled metric to VictoriaMetrics
// (the dashboard/PromQL/history store — emitMetrics, poller.go). That path stays
// the source of truth for rendering. Separately, this file forwards a FILTERED,
// CANONICAL subset of those samples — only the RCA-relevant families — to the
// platform bus as structured MetricEvents, POSTed to the Vector aggregator's
// metrics HTTP source (METRIC_EVENT_SINK_URL → topic netops.metrics). The
// correlation engine consumes that topic and runs its CUSUM / z-score episode
// detector to produce device_telemetry-modality signals.
//
// Why filtered, not a raw firehose: correlation needs RCA signal context, not
// every counter on every interface. The allowlist below is the ownership/volume
// gate — interface state/counters/errors/discards, BGP peer state, device
// CPU/memory/temperature. Everything else stays in VictoriaMetrics only.
//
// Same shape and contract as probe_events.go: best-effort, bounded-timeout POST
// that never blocks the poll loop; the VM gauges remain the rendering source of
// truth if the bus POST is dropped. Canonical normalization lives here, in typed
// and tested Go — not in a regex-heavy collector YAML chain.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"time"
)

// MetricEvent is one canonical metric sample forwarded to the correlation bus.
// Field names are the wire contract with src/correlation handle_metric — change
// them only together. Provenance fields carry the observer/modality model so the
// correlation engine can stamp signals without guessing (correlation-engine.md).
type MetricEvent struct {
	// Provenance (the observer/modality independence model).
	ObserverType   string `json:"observer_type"`   // always "device" for SNMP poll
	ModalityClass  string `json:"modality_class"`  // always "device_telemetry"
	CollectionPath string `json:"collection_path"` // "snmp_poll"

	// Identity.
	Device  string `json:"device"`             // operator-assigned device id
	Vendor  string `json:"vendor,omitempty"`   // resolved from sysObjectID
	IfName  string `json:"if_name,omitempty"`  // interface families only
	IfAlias string `json:"if_alias,omitempty"` // operator circuit ID (ifAlias), if set
	Index   string `json:"index,omitempty"`    // table row index (ifIndex / scalar)
	Peer    string `json:"peer,omitempty"`     // BGP families: remote peer address
	// Neighbor is the IGP adjacency identity: the ospfNbrTable row index (the
	// neighbour's IP address) for OSPF, the IS-IS neighbour system-id for
	// IS-IS. It is a SEPARATE field from Peer on purpose — a BGP peer address
	// and an IS-IS system-id are different name-spaces and must not collide.
	Neighbor string `json:"neighbor,omitempty"` // igp family: adjacency neighbour id

	// Signal.
	SignalFamily string  `json:"signal_family"` // interface | bgp | igp | device_resource
	Metric       string  `json:"metric"`        // canonical name, e.g. device_if_in_octets
	Value        float64 `json:"value"`
	Unit         string  `json:"unit,omitempty"`
	TS           string  `json:"ts"` // RFC3339Nano event time (poll clock)
}

// metricMeta is the per-family classification: which RCA signal family a metric
// belongs to and its unit. A metric name absent from this map is NOT forwarded
// to the bus (the filter) — it remains in VictoriaMetrics only.
type metricMeta struct {
	family string
	unit   string
}

// rcaMetricFamilies is the EXPLICIT, DOCUMENTED allowlist of metric names that
// reach the correlation bus. Keep it intentional and minimal (the volume/RCA
// gate). Add families here deliberately as the correlation catalog grows; do not
// widen it to the full counter set. gNMI-owned families (e.g. device_mem_percent
// on Nokia SRL, BGP per-AFI) arrive via the gnmic lane in Phase 2, not here.
// RCAMetricFamily reports the RCA signal family and unit of a canonical metric
// name on the SNMP allowlist (ok=false for any other name). Read-only: it lets
// another producer of canonical samples (an NMS connector, nms/
// vmanage_realtime.go) pin its families to this allowlist so the two never drift.
func RCAMetricFamily(name string) (family, unit string, ok bool) {
	m, ok := rcaMetricFamilies[name]
	return m.family, m.unit, ok
}

var rcaMetricFamilies = map[string]metricMeta{
	// Interface state + counters + errors + discards (IF-MIB).
	"device_if_oper_status":  {"interface", "state"},
	"device_if_admin_status": {"interface", "state"},
	"device_if_in_octets":    {"interface", "bytes"},
	"device_if_out_octets":   {"interface", "bytes"},
	"device_if_in_errors":    {"interface", "errors"},
	"device_if_out_errors":   {"interface", "errors"},
	"device_if_in_discards":  {"interface", "discards"},
	"device_if_out_discards": {"interface", "discards"},
	"device_if_fcs_errors":   {"interface", "fcs_errors"}, // L1 fault discriminator (EtherLike-MIB)
	"device_if_speed":        {"interface", "mbps"},
	// BGP peer state (BGP4-MIB) — discrete control-plane RCA evidence.
	"device_bgp_peer_state":      {"bgp", "state"},
	"device_bgp_fsm_transitions": {"bgp", "transitions"},
	// BGP peer admin status, BGP4-MIB bgpPeerAdminStatus stop(1)/start(2); gNMI
	// maps OpenConfig `enabled` and SR Linux `admin-state` onto the same values.
	// Same peer identity as the state. On the bus so the engine can tell an
	// operator-stopped peer from a broken one (significance PR 5c-go, owner D8);
	// the engine stores it and never scores it.
	"device_bgp_peer_admin_status": {"bgp", "state"},
	// IGP adjacency state (tracker 222). A NEW family: the identity is
	// (device, neighbour), which is neither `interface` (no ifName on the OSPF
	// side) nor `bgp` (an IS-IS system-id is not a peer address). OSPF arrives
	// on the SNMP lane (OSPF-MIB ospfNbrState, full(8)); IS-IS arrives on the
	// gNMI lane (SRL adjacency/state, canonicalised to isisISAdjState up(3)).
	// A polled series answers "is it still bad?" without waiting for a recovery
	// line, which is the adjacency-SIGNAL lane's one weakness.
	"device_ospf_nbr_state": {"igp", "state"},
	"device_isis_adj_state": {"igp", "state"},
	// Whether an OSPF neighbour needs a FULL adjacency (RFC 2328 §10.4):
	// 1 required, 2 not required, absent when undecided (significance PR 5b.1,
	// ospf_adjacency.go). Same (device, neighbour) identity as
	// device_ospf_nbr_state and sent ahead of it in a poll. CONTEXT for the
	// engine's OSPF A4 check (2-Way is a fault only where Full is required):
	// never scored, no episode.
	"device_ospf_nbr_adjacency_required": {"igp", "state"},
	// Device resource health.
	"device_cpu_percent":  {"device_resource", "percent"},
	"device_mem_percent":  {"device_resource", "percent"},
	"device_temp_celsius": {"device_resource", "celsius"},
	// SNMPv2-MIB sysUpTime, TimeTicks (hundredths of a second since the SNMP
	// agent last (re)initialised; wraps at 2^32 ≈ 497 days). CONTEXT for the
	// engine's A4 restart grace: a device whose uptime is below the grace has
	// just reloaded, even when its coldStart / warmStart trap was lost
	// (significance PR 5b.1). Never scored, no episode — an engine that would
	// score it must not receive it (deploy the engine first, roll back the
	// collector first).
	"device_sysuptime": {"device_resource", "timeticks"},
}

// buildMetricEvent constructs a canonical MetricEvent for a sample, or returns
// ok=false when the metric is not in the RCA allowlist (the bus filter). The
// caller already holds device/vendor/index/ifName from the SNMP walk.
func buildMetricEvent(metric, device, vendor, index, ifName, ifAlias string, value int64, tsMillis int64) (MetricEvent, bool) {
	meta, ok := rcaMetricFamilies[metric]
	if !ok {
		return MetricEvent{}, false
	}
	ev := MetricEvent{
		ObserverType:   "device",
		ModalityClass:  "device_telemetry",
		CollectionPath: "snmp_poll",
		Device:         device,
		Vendor:         vendor,
		SignalFamily:   meta.family,
		Metric:         metric,
		Value:          float64(value),
		Unit:           meta.unit,
		TS:             time.UnixMilli(tsMillis).UTC().Format(time.RFC3339Nano),
	}
	switch meta.family {
	case "interface":
		ev.IfName = ifName
		ev.IfAlias = ifAlias
		ev.Index = index
	case "bgp":
		// BGP4-MIB tables are indexed by the remote peer address.
		ev.Peer = index
		ev.Index = index
	case "igp":
		// OSPF-MIB ospfNbrTable is indexed by the neighbour's IP address (the
		// profile renames the index label to "neighbor"). IS-IS reaches the bus
		// on the gNMI lane, not here, but the field is the same one.
		ev.Neighbor = index
		ev.Index = index
	default:
		ev.Index = index
	}
	return ev, true
}

// metricEventSink returns the bus ingest URL for metric events. Defaults to the
// Vector aggregator's metrics source; METRIC_EVENT_SINK_URL=off disables the
// lane (VM remote_write is unaffected — it is a separate path).
func metricEventSink() string {
	v := os.Getenv("METRIC_EVENT_SINK_URL")
	switch v {
	case "":
		return "http://vector-aggregator:8690/"
	case "off", "false", "disabled":
		return ""
	}
	return v
}

// forwardMetricEvents POSTs the batch as newline-delimited JSON (one event per
// line) to the bus ingest source. Best-effort: a failed POST is dropped (the VM
// gauges remain the rendering source of truth; the bus lane is RCA evidence).
// Returns the number of events successfully sent — the caller folds it into the
// collector_metric_events_* observability gauges (built vs sent → failed).
func forwardMetricEvents(ctx context.Context, events []MetricEvent) int {
	sink := metricEventSink()
	if sink == "" || len(events) == 0 {
		return 0
	}
	body, err := encodeMetricNDJSON(events)
	if err != nil {
		return 0
	}
	// #nosec G704 -- sink is the operator-configured Vector bus source, not user input
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sink, bytes.NewReader(body))
	if err != nil {
		return 0
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	SetIngestAuth(req, LaneMetrics) // F-08
	resp, err := meshHTTPClient(5 * time.Second).Do(req)
	if err != nil {
		// bus unreachable: collector keeps running; VM path unaffected — but
		// counted, so an expired client SVID is not a quiet lane (tracker 351).
		logIngestDeliveryError("metrics", sink, err)
		return 0
	}
	defer func() { _ = resp.Body.Close() }() // best-effort: nothing actionable on close failure
	if resp.StatusCode >= 300 {
		// F-08: a 401/403 here means the ingest credential is wrong, and the
		// symptom — this whole lane going quiet — is indistinguishable from a
		// quiet network. Name it. (The count is already folded into the
		// collector_metric_events_* built-vs-sent gauges by the caller.)
		logIngestRejection("metrics", sink, resp.StatusCode)
		return 0
	}
	return len(events)
}

// encodeMetricNDJSON serializes events as newline-delimited JSON. json.Encoder
// already appends a newline after each value, so the result is NDJSON the Vector
// http_server source decodes (codec json + newline_delimited framing).
func encodeMetricNDJSON(events []MetricEvent) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
