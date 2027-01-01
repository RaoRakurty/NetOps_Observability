// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"netops/backend/wireless"
)

// runner.go — the connector runtime driver: a rate-limited, retrying HTTP Doer
// (the client every connector is handed), and the routing Pipeline that turns a
// normalized Batch into deduped, state-tracked, class-routed output. This is
// where the framework's reliability guarantees live (§9): bounded rate, retry
// with backoff + 429/Retry-After, dedup, flap-tracked state.

// RetryDoer wraps an http.Client with a RateLimiter + RetryPolicy. It is the
// Doer handed to connectors so they never manage rate/retry themselves.
type RetryDoer struct {
	Client  *http.Client
	Limiter RateLimiter
	Retry   RetryPolicy
	now     func() time.Time // injectable clock (Retry-After date form)
	sleep   func(context.Context, time.Duration) error
}

// NewRetryDoer builds a RetryDoer. A nil limiter/retry gets sane defaults.
func NewRetryDoer(client *http.Client, limiter RateLimiter, retry RetryPolicy) *RetryDoer {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if limiter == nil {
		limiter = NewTokenBucket(0) // unlimited
	}
	if retry == nil {
		r := DefaultRetry()
		retry = r
	}
	return &RetryDoer{Client: client, Limiter: limiter, Retry: retry, now: time.Now, sleep: sleepCtx}
}

// Do performs the request with rate limiting and retry. On a retriable response
// it drains+closes the body before retrying (so the connection can be reused).
// The returned response (success or final failure) is the caller's to close.
func (d *RetryDoer) Do(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	var lastErr error
	for attempt := 1; ; attempt++ {
		if err := d.Limiter.Wait(ctx); err != nil {
			return nil, err
		}
		if attempt > 1 && req.GetBody != nil {
			// The attempt before consumed the body: a sign-in or a query by POST needs it again.
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			req.Body = body
		}
		resp, err := d.Client.Do(req)
		status := 0
		var retryAfter time.Duration
		if err == nil {
			status = resp.StatusCode
			if status < 400 {
				return resp, nil // success
			}
			retryAfter = ParseRetryAfter(resp.Header, d.now())
		} else {
			lastErr = err
		}
		delay, retry := d.Retry.Next(attempt, status, retryAfter)
		if !retry {
			if err != nil {
				return nil, err
			}
			return resp, nil // return the final non-2xx to the caller to inspect
		}
		if resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16)) // best-effort: drain for connection reuse
			_ = resp.Body.Close()                                        // best-effort: nothing actionable on close failure
		}
		if serr := d.sleep(ctx, delay); serr != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, serr
		}
	}
}

// Routed is the class-routed output of the Pipeline for one poll/webhook batch.
type Routed struct {
	MetricLines []string // exposition lines for VictoriaMetrics
	// Canonical holds the canonical device_* samples (vmanage_realtime.go),
	// AFTER device keys were resolved to inventory ids — the correlation
	// engine's metric lane reads these (Sinks.EmitMetricEvents).
	Canonical    []ControllerMetric
	Events       []ControllerEvent   // deduped, ready for netops.controller_events
	States       []StateRecord       // EVERY state applied this batch (first sightings + refreshes) — persist these
	StateChanges []StateChange       // the subset that TRANSITIONED — emit these as change-events
	Wireless     *wireless.Inventory // canonical wireless inventory (#128) — upserted by the scheduler
	// Devices is the validated controller device list (inventory.go).
	// DevicesComplete is set by the poll runner only when an inventory stream
	// was polled AND transformed with no error this cycle: only a complete
	// snapshot may replace what is stored (an incomplete one deletes nothing).
	Devices         []ControllerDevice
	DevicesComplete bool
	// Interfaces are the controller's interface records with their inventory
	// device resolved (interfaces.go); unresolved ones are kept, counted, and
	// bridge nothing.
	Interfaces []ControllerInterface
}

// Pipeline routes normalized batches: dedupes events, folds state (flap
// tracking), renders metrics. It is the single place that enforces the
// three-class routing so no connector can bypass it.
type Pipeline struct {
	Seen  *SeenSet
	State *StateTracker
	// Resolver + KeyKind join controller device keys to inventory ids before
	// anything is routed (identity.go). Nil resolver = keys pass through.
	Resolver DeviceResolver
	KeyKind  KeyKind
	names    deviceNames
}

// NewPipeline builds a pipeline with a bounded seen-set + a state tracker.
func NewPipeline(seenCap int) *Pipeline {
	return &Pipeline{Seen: NewSeenSet(seenCap), State: NewStateTracker()}
}

// controlSessionFlip: for a control-session state the CONTROLLER's own row
// reported (its peer is an edge), the edge and controller ids the change event
// is emitted with (tracker 397). s has been canonicalized: its DeviceID is the
// controller's inventory id where known, and the native key it replaced rides in
// Data["controller_device_id"]. The peer (the edge) is resolved here with the
// same lookup. nil for any other state.
func (p *Pipeline) controlSessionFlip(s ControllerState) *ControlSessionFlip {
	if !isControlSessionKind(s.StateKind) || strings.TrimSpace(s.PeerID) == "" {
		return nil
	}
	pt, _ := s.Data["peer_type"].(string) // discard: a non-string type is no type
	if !isEdgePeerType(pt) {
		return nil // an edge's own row (peer = a controller) is already edge-centred
	}
	ctrlNative := s.DeviceID
	if v, ok := s.Data["controller_device_id"].(string); ok && v != "" {
		ctrlNative = v
	}
	edge := s.PeerID
	if id, ok := resolveDeviceKey(p.Resolver, p.KeyKind, &p.names, s.TenantID, s.PeerID); ok {
		edge = id
	}
	return &ControlSessionFlip{EdgeID: edge, EdgeNative: s.PeerID, ControllerID: s.DeviceID, ControllerNative: ctrlNative}
}

// Route processes one Batch: metrics → lines, states → tracker (emitting
// changes), events → deduped. Pure aside from the tracker/seen-set it owns.
func (p *Pipeline) Route(b Batch) Routed {
	b = canonicalize(p.Resolver, p.KeyKind, &p.names, b)
	var out Routed
	for _, m := range b.Metrics {
		if line := MetricLine(m); line != "" {
			out.MetricLines = append(out.MetricLines, line)
		}
		if _, ok := CanonicalDeviceMetricFamily(m.Name); ok {
			out.Canonical = append(out.Canonical, m)
		}
	}
	for _, s := range b.States {
		rec, chg := p.State.Apply(s)
		out.States = append(out.States, rec)
		if chg != nil {
			chg.Session = p.controlSessionFlip(s)
			chg.NearWorks, _ = s.Data[dataNearWorks].(bool) // discard: absent on every other kind
			chg.FarWorks, _ = s.Data[dataFarWorks].(bool)   // discard: as above
			out.StateChanges = append(out.StateChanges, *chg)
		}
	}
	out.Events = p.Seen.DedupeEvents(b.Events)
	if !b.Wireless.Empty() {
		out.Wireless = &wireless.Inventory{}
		out.Wireless.Merge(b.Wireless)
	}
	// Controller devices are validated HERE, the one chokepoint every
	// connector's output passes, and are never canonicalised (they ARE the
	// identities the join resolves to).
	if b.Devices != nil {
		out.Devices = ValidateSnapshot(b.Devices)
	}
	if len(b.Interfaces) > 0 {
		out.Interfaces = resolveInterfaces(p.Resolver, p.KeyKind, b.Interfaces)
	}
	return out
}
