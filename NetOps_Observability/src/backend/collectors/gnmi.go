// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"netops/backend/internal/logredact"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GNMI reports the live state of streaming gNMI telemetry.
//
// Real gNMI is a gRPC Subscribe stream (protobuf over HTTP/2) that needs a
// client library outside the stdlib zero-dependency budget, so the actual
// subscription is run by the `gnmic` sidecar, which streams the fabric's
// OpenConfig/SR-Linux counters into VictoriaMetrics (metric prefix "gnmi_",
// every sample tagged with a `source` label = the target name). Probing device
// TCP ports here counted nothing useful (the lab devices prefer SNMP), so this
// collector instead asks VictoriaMetrics how many distinct gNMI sources have
// produced telemetry in the recent window — i.e. the targets actually streaming
// right now. That count rises as gnmic brings subscriptions up, which is exactly
// the "gNMI targets" signal operators expect to see climb.
//
// Targets == Reachable here: a source that reported within the freshness window
// is, by definition, an established, healthy gNMI stream. Stays stdlib
// (net/http + encoding/json) — it reads telemetry, it doesn't speak gRPC.
type gnmiCollector struct {
	interval time.Duration
	window   string // PromQL lookback for "recently streamed", e.g. "5m"

	mu     sync.RWMutex
	status Status
	// expected returns the gnmic target names the api published (tracker 526:
	// inventory device ids). nil, or a nil answer, = no published list: the
	// collector then counts what streams, as before — it has nothing to check
	// a stream AGAINST.
	expected func() []string
}

// maxSilentNamed bounds how many silent targets LastError names.
const maxSilentNamed = 10

// NewGNMI builds the gNMI streaming-telemetry status collector. The targets
// func is unused — liveness comes from the telemetry gnmic has already written;
// the targets it should have come from are installed with SetExpected.
func NewGNMI(_ TargetFunc) Collector {
	return &gnmiCollector{
		interval: 60 * time.Second,
		window:   "5m",
		status:   Status{Name: "gnmi", Healthy: true, Kind: "protocol"},
	}
}

func (g *gnmiCollector) Name() string { return "gnmi" }

// SetExpected installs the published target list (tracker 526). Safe at any time.
func (g *gnmiCollector) SetExpected(fn func() []string) {
	g.mu.Lock()
	g.expected = fn
	g.mu.Unlock()
}

func (g *gnmiCollector) Status() Status {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.status
}

func (g *gnmiCollector) Run(ctx context.Context) error {
	t := time.NewTicker(g.interval)
	defer t.Stop()
	g.pollOnce(ctx) // populate status within seconds of boot
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			g.pollOnce(ctx)
		}
	}
}

func (g *gnmiCollector) pollOnce(ctx context.Context) {
	g.mu.RLock()
	expectedFn := g.expected
	g.mu.RUnlock()
	if expectedFn != nil {
		if ids := expectedFn(); ids != nil {
			g.pollExpected(ctx, ids)
			return
		}
	}
	start := time.Now()
	// Distinct gNMI sources that streamed ANY telemetry within the window.
	// Match all gnmi_* metrics so both the Arista OpenConfig models and the
	// Nokia SR Linux native models count toward the live-target total.
	q := `count(count by (source) (last_over_time({__name__=~"gnmi_.+"}[` + g.window + `])))`
	n, err := g.vmScalar(ctx, q)

	g.mu.Lock()
	g.status.LastTick = start.UTC()
	g.status.LastPollMillis = time.Since(start).Milliseconds()
	// This collector's entire job is to read gNMI liveness out of VictoriaMetrics.
	// If VM does not answer, it knows NOTHING — reporting "healthy" then is the
	// platform asserting sight it does not have. A loop that is merely running is
	// not a healthy collector.
	g.status.Healthy = err == nil
	if err != nil {
		// Couldn't reach VictoriaMetrics — report the error rather than a
		// misleading zero, and leave the last known counts in place.
		g.status.LastError = err.Error()
	} else {
		g.status.Targets = n
		g.status.Reachable = n // in-window => an established, healthy stream
		g.status.LastError = ""
	}
	g.mu.Unlock()
}

// pollExpected checks every published target (tracker 526): a target whose
// name has produced no gnmi_* sample in the window is silent — undialable,
// refused credentials, a TLS failure or a rejected subscription all look the
// same from here, and before this nothing reported any of them (gnmic redialled
// seven unreachable lab addresses every 10 s on every install). Each target is
// exported as collector_target_up{collector="gnmi",device=<id>}, the shape every
// polling collector uses, with collector_targets / _reachable beside it.
func (g *gnmiCollector) pollExpected(ctx context.Context, ids []string) {
	start := time.Now()
	q := `count by (source) (last_over_time({__name__=~"gnmi_.+"}[` + g.window + `]))`
	streaming, err := g.vmSources(ctx, q)
	now := start.UnixMilli()
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		// Not knowing is not "all silent": no per-target sample is written, so
		// no target alert can fire on a metric-store outage, and the collector
		// says it is blind.
		g.mu.Lock()
		g.status.LastTick = start.UTC()
		g.status.LastPollMillis = elapsed
		g.status.Targets = len(ids)
		g.status.Healthy = false
		g.status.LastError = err.Error()
		g.mu.Unlock()
		emitMetrics(ctx, collectorUpLine("gnmi", false, now))
		return
	}
	lines := make([]string, 0, len(ids)+4)
	var silent []string
	up := 0
	for _, id := range ids {
		v := 0
		if streaming[id] {
			v = 1
			up++
		} else {
			silent = append(silent, id)
		}
		lines = append(lines, fmt.Sprintf(`collector_target_up{collector="gnmi",device=%q} %d %d`, id, v, now))
	}
	healthy := cycleHealthy(len(ids), up)
	lines = append(lines,
		collectorUpLine("gnmi", healthy, now),
		fmt.Sprintf(`collector_targets{collector="gnmi"} %d %d`, len(ids), now),
		fmt.Sprintf(`collector_targets_reachable{collector="gnmi"} %d %d`, up, now),
	)
	g.mu.Lock()
	g.status.LastTick = start.UTC()
	g.status.LastPollMillis = elapsed
	g.status.Targets = len(ids)
	g.status.Reachable = up
	g.status.Healthy = healthy
	g.status.LastError = silentError(silent, len(ids))
	g.mu.Unlock()
	// The push is IO: outside the lock, so Status() never waits on it.
	emitMetrics(ctx, strings.Join(lines, "\n"))
}

// silentError names the silent targets (bounded) for /api/collectors.
func silentError(silent []string, total int) string {
	if len(silent) == 0 {
		return ""
	}
	named := silent
	more := ""
	if len(named) > maxSilentNamed {
		named = named[:maxSilentNamed]
		more = fmt.Sprintf(" and %d more", len(silent)-maxSilentNamed)
	}
	return fmt.Sprintf("%d/%d gNMI targets sent no telemetry in the window: %s%s",
		len(silent), total, strings.Join(named, ", "), more)
}

// vmSources runs an instant `count by (source)` query and returns the set of
// source label values present.
func (g *gnmiCollector) vmSources(ctx context.Context, query string) (map[string]bool, error) {
	res, err := g.vmQuery(ctx, query)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(res))
	for _, r := range res {
		if src := r.Metric["source"]; src != "" {
			out[src] = true
		}
	}
	return out, nil
}

// vmScalar runs an instant PromQL query against VictoriaMetrics and returns the
// first result's value as an int (0 when the result set is empty).
func (g *gnmiCollector) vmScalar(ctx context.Context, query string) (int, error) {
	res, err := g.vmQuery(ctx, query)
	if err != nil {
		return 0, err
	}
	if len(res) == 0 {
		return 0, nil // nothing streaming yet
	}
	// value is [ <ts float>, "<number string>" ]
	if s, ok := res[0].Value[1].(string); ok {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, err
		}
		return int(f), nil
	}
	return 0, nil
}

// vmResult is one row of an instant-query vector.
type vmResult struct {
	Metric map[string]string `json:"metric"`
	Value  [2]any            `json:"value"`
}

// vmQuery runs an instant PromQL query against VictoriaMetrics.
func (g *gnmiCollector) vmQuery(ctx context.Context, query string) ([]vmResult, error) {
	base := os.Getenv("VICTORIA_URL")
	if base == "" {
		base = os.Getenv("METRICS_URL")
	}
	if base == "" {
		base = "http://victoria:8428"
	}
	endpoint := strings.TrimRight(base, "/") + "/api/v1/query?query=" + url.QueryEscape(query)
	// #nosec G704 -- endpoint is the operator-configured VICTORIA_URL/METRICS_URL backend, not user input
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := meshHTTPClient(5 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// A non-2xx reply is a failure to LOOK, not an observation of zero streams —
	// without this check a 500 from the metric store decoded to an empty result
	// and was published as "no gNMI sources are streaming".
	if resp.StatusCode >= 300 {
		// tracker 367: the endpoint is built from VICTORIA_URL, which may carry
		// the vmauth credential as userinfo; this error is stored in LastError
		// and served by /api/collectors.
		return nil, fmt.Errorf("victoria %d for %s", resp.StatusCode, logredact.URL(endpoint))
	}

	var out struct {
		Data struct {
			Result []vmResult `json:"result"`
		} `json:"data"`
	}
	// F-27 class: the reply size is the peer's business, not ours.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out.Data.Result, nil
}
