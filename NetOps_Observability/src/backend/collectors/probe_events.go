// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

// Probe events — Correlation Engine v2 build ⑦ (#67).
//
// Every active-measurement observation (STAMP, ICMP/TCP/HTTP synthetics) is
// forwarded to the platform bus as a structured event — POSTed to the Vector
// aggregator's HTTP source (PROBE_EVENT_SINK_URL, → topic netops.probes) in
// addition to the VictoriaMetrics gauges emitMetrics already ships. The
// correlation engine consumes the topic and turns each event into an
// active_probe-modality signal with vantage-agent observer provenance — the
// evidence class device telemetry cannot supply (gray failures are invisible
// to SNMP counters; rca-market-research.md, verified 3-0).
//
// Same pattern as the SNMP trap forwarder: best-effort POST with a bounded
// timeout, never blocking the measurement loop.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"
)

// ProbeEvent is one active-measurement observation. Field names are the wire
// contract with src/correlation handle_probe — change them only together.
//
// The enrichment block is optional (omitempty): synthetic HTTP/TCP checks fill
// what they measured, STAMP/ICMP leave it empty. The correlation side
// (synthetic_normalize.py) degrades gracefully when fields are absent —
// coarse-but-correct semantic kinds from ok/loss_pct alone.
type ProbeEvent struct {
	Kind     string  `json:"kind"`   // stamp | icmp | tcp | http
	Prober   string  `json:"prober"` // observer id (vantage-point instance)
	Target   string  `json:"target"` // host[:port] / URL as configured
	OK       bool    `json:"ok"`
	RTTms    float64 `json:"rtt_ms"`
	JitterMs float64 `json:"jitter_ms,omitempty"`
	LossPct  float64 `json:"loss_pct"`
	TS       string  `json:"ts"` // RFC3339Nano event time (sender clock)
	// IntervalS is the time between two runs of this check. The engine counts healthy
	// intervals before it says that a failing check recovered, and this tells it how long
	// one is; without it the engine measures the usual gap itself.
	IntervalS float64 `json:"interval_s,omitempty"`

	// LatencyBudgetMs and LatencyProfile are what the operator stated for the
	// check. The engine lets a small rise in response time open no case; an
	// answer above the budget is exempt, and the profile picks the minimum
	// (src/correlation/latency_minimum.py).
	LatencyBudgetMs float64 `json:"latency_budget_ms,omitempty"`
	LatencyProfile  string  `json:"latency_profile,omitempty"`

	// Synthetic application-experience enrichment (docs/
	// application-experience-correlation.md). A zero timing means the phase
	// did not occur (IP literal → no DNS, plain http → no TLS) and is omitted.
	SiteID    string `json:"site_id,omitempty"`    // vantage site (PROBER_SITE_ID)
	FailClass string `json:"fail_class,omitempty"` // dns|tls|connect_refused|connect_timeout|timeout|reset|unknown
	// TLSError refines fail_class "tls": what the certificate check found, or
	// "handshake" when the connection failed for another reason. Only the first
	// kind is a certificate fault.
	TLSError string `json:"tls_error,omitempty"` // expired|not_yet_valid|name_mismatch|untrusted|handshake
	// DNSServer is the resolver a DNS check was declared to ask. Empty when the
	// check used the collector's own resolver: that one is not named here.
	DNSServer    string  `json:"dns_server,omitempty"`
	StatusCode   int     `json:"status_code,omitempty"`
	Method       string  `json:"method,omitempty"`
	Path         string  `json:"path,omitempty"`
	DNSMs        float64 `json:"dns_ms,omitempty"`
	TCPConnectMs float64 `json:"tcp_connect_ms,omitempty"`
	TLSMs        float64 `json:"tls_ms,omitempty"`
	TTFBMs       float64 `json:"ttfb_ms,omitempty"`
	TotalMs      float64 `json:"total_ms,omitempty"`
	// Pointer: 0 and negative days (expired) are meaningful values, distinct
	// from "no TLS / not measured".
	CertDaysToExpiry *float64 `json:"cert_days_to_expiry,omitempty"`
	CertSubject      string   `json:"cert_subject,omitempty"`
	CertIssuer       string   `json:"cert_issuer,omitempty"`

	// Provenance + declared classification (RCA truthfulness epic §2/§11).
	// ExecutionID joins every signal derived from ONE check execution — the
	// correlation side must never count two rows sharing it as independent
	// observers. The declaration block is registry-authoritative when present:
	// intent × vantage drive probe authority (signals.py), and a non-production
	// SignalPurpose (validation | lab | fault_injection | debug | demo | staging)
	// demotes the evidence so it can never confirm production customer impact.
	ExecutionID   string `json:"execution_id,omitempty"`
	ScheduleID    string `json:"schedule_id,omitempty"`
	ProbeIntent   string `json:"probe_intent,omitempty"`
	VantageType   string `json:"vantage_type,omitempty"`
	Environment   string `json:"environment,omitempty"`
	SignalPurpose string `json:"signal_purpose,omitempty"`

	// Digital Experience grounding (S17, 2026-09-05). ADDITIVE and omitempty:
	// the STAMP / traceroute / env-synthetics producers leave all four empty
	// and their events are byte-identical to before, which is what keeps the
	// probe-lane wire contract (src/contracts/probe_event_wire.json) and every
	// correlation-side consumer working unchanged.
	//
	// Tenant is the CLAIMED owner of the measured target. It is a claim, not a
	// fact: the correlation side still runs it through verified_tenant, so a
	// claim that contradicts the registry deadletters instead of being trusted.
	// It must never become a grounding TOKEN — signals.py forbids a `tenant:`
	// prefix precisely to stop cross-tenant merges.
	Tenant string `json:"tenant,omitempty"`
	// TargetID is the catalogue id of the measured subject. It is the stable
	// identity a rename of the host does not change, and the join key between
	// this event and the dem_* series.
	TargetID string `json:"target_id,omitempty"`
	// AppID is the operator's application label, so RCA can say "experience
	// degraded for app X at site Y" instead of naming a bare host.
	AppID string `json:"app_id,omitempty"`
	// Source is the evidence class that produced this measurement
	// (synthetic | sdwan | wireless | flow | agent | rum). Declared now so the
	// later experience sources land on the same lane without a schema break.
	Source string `json:"source,omitempty"`
}

// probeEventSink returns the bus ingest URL for probe events. Defaults to the
// Vector aggregator's probe source; PROBE_EVENT_SINK_URL=off disables.
func probeEventSink() string {
	v := os.Getenv("PROBE_EVENT_SINK_URL")
	switch v {
	case "":
		return "http://vector-aggregator:8689/"
	case "off", "false", "disabled":
		return ""
	}
	return v
}

// proberSite is the operator-declared site/vantage label for this prober
// (PROBER_SITE_ID). Optional: empty means the event carries no site token and
// the correlation side simply skips site grounding.
func proberSite() string {
	return os.Getenv("PROBER_SITE_ID")
}

// proberID identifies this vantage point as an observer (PROBER_ID, falling
// back to the container hostname). Evidence independence (§4.5) buckets by
// this id, so two collectors on the same compose stack must not share one.
// ProberID is the exported form of proberID: the vantage identity (PROBER_ID) that
// every published path is attributed to. Exported because the path contract's §2.2
// identity includes the vantage, so the API and the path registry both need it.
func ProberID() string { return proberID() }

func proberID() string {
	if v := os.Getenv("PROBER_ID"); v != "" {
		return v
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "prober"
}

// proberDeclaration is the operator-declared probe classification, stamped on
// every emitted ProbeEvent (RCA truthfulness §11). Intent/vantage feed the
// correlation-side authority derivation; a non-production purpose marks the
// probe as validation/lab traffic that must never confirm production impact
// or open production tickets. All optional — absent fields keep today's
// registry/inference behavior on the correlation side.
type proberDeclaration struct {
	Intent      string
	Vantage     string
	Environment string
	Purpose     string
}

func loadProberDeclaration() proberDeclaration {
	return proberDeclaration{
		Intent:      os.Getenv("PROBE_INTENT"),
		Vantage:     os.Getenv("PROBE_VANTAGE_TYPE"),
		Environment: os.Getenv("PROBE_ENVIRONMENT"),
		Purpose:     os.Getenv("PROBE_SIGNAL_PURPOSE"),
	}
}

// newExecutionID mints the lineage id joining every signal derived from one
// check execution (§2). 16 random bytes, hex; empty on the (never-observed)
// rand failure — the correlation side treats absence as "lineage unknown".
func newExecutionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return "ex-" + hex.EncodeToString(b[:])
}

// probeDeliveryAttempts bounds the tries for one event. The ingest source is away for a
// moment when it reloads or the host is busy, and a check that failed in that moment is
// exactly the one the engine must not miss.
const probeDeliveryAttempts = 3

// forwardProbeEvents POSTs each event to the bus ingest source. A POST that got no answer,
// or an answer that says "try later", is tried again a moment later. A second copy does no
// harm: the engine knows a result by its own time and counts it once. An event that still
// cannot be delivered is dropped (the VM gauges remain the rendering source of truth; the
// bus lane is evidence for the correlation engine), but never silently: rejections and
// no-response failures are both counted and logged.
func forwardProbeEvents(ctx context.Context, events []ProbeEvent) {
	sink := probeEventSink()
	if sink == "" || len(events) == 0 {
		return
	}
	client := meshHTTPClient(5 * time.Second)
	attempts := probeDeliveryAttempts
	for _, ev := range events {
		body, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		status, err := deliverProbeEvent(ctx, client, sink, body, attempts)
		if err != nil {
			logIngestDeliveryError("probes", sink, err)
			// The source is down, not slow for a moment: one try for each of the rest, so
			// that a long outage never holds the next round of checks.
			attempts = 1
			continue
		}
		attempts = probeDeliveryAttempts
		// F-08: the status code used to be discarded outright, so a rejected
		// probe event was byte-for-byte indistinguishable from an accepted
		// one — and with authentication now in front of this source, a wrong
		// token would silently delete the entire active-measurement lane.
		if status >= 300 {
			logIngestRejection("probes", sink, status)
		}
	}
}

// deliverProbeEvent POSTs one event, up to `attempts` times. It returns the last answer: a
// status, or the error when nothing answered.
func deliverProbeEvent(ctx context.Context, client *http.Client, sink string, body []byte, attempts int) (int, error) {
	for try := 1; ; try++ {
		status, err := postProbeEvent(ctx, client, sink, body)
		later := err != nil || status >= http.StatusInternalServerError || status == http.StatusTooManyRequests
		if !later || try >= attempts {
			return status, err
		}
		// 250 ms, then 500 ms, each with up to 250 ms of jitter.
		pause := time.Duration(try)*250*time.Millisecond + time.Duration(time.Now().UnixNano()%250)*time.Millisecond
		select {
		case <-ctx.Done():
			return status, errors.Join(err, ctx.Err())
		case <-time.After(pause):
		}
	}
}

func postProbeEvent(ctx context.Context, client *http.Client, sink string, body []byte) (int, error) {
	// #nosec G704 -- sink is the operator-configured Vector bus source, not user input
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sink, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	SetIngestAuth(req, LaneProbes) // F-08
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close() // best-effort: nothing actionable on close failure
	return resp.StatusCode, nil
}
