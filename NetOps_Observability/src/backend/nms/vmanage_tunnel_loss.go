// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"fmt"
	"strconv"
	"sync"
	"time"
)

// vmanage_tunnel_loss.go turns the measured loss of an SD-WAN tunnel into an event the
// correlation engine can read (`tunnel_degraded`), and its return to normal into the clear.
//
// The measurement is the controller's: application-route statistics, the average of one
// 10-minute bucket, as each edge reported it. It is not a check of a customer path, and the
// controller that states it is the same witness as for the tunnel's BFD state. The alarm
// TunnelLossHigh reads the same readings from the metric store and is not an engine input, so
// one loss is counted once.
//
// The controller settles a bucket about 30 minutes after it ends (vmanageAggSettle). The event
// carries the time of the bucket, so it is dated correctly and arrives late: it is on record
// for the engine and for search, and cannot open a live case with the fault it belongs to.

const (
	tunnelLossHigh   = 2.0 // percent; the threshold of the alarm TunnelLossHigh
	tunnelLossNormal = 1.0 // the loss has ended at or below this; between the two nothing changes
	tunnelLossMax    = 16384
)

// vmTunnelLoss remembers which end of which tunnel is over the threshold, across polls. Keys
// start with the tenant and the integration (§3a). Bounded: past the cap a new tunnel is not
// followed. After a restart a loss still present is reported once more.
type vmTunnelLoss struct {
	mu  sync.Mutex
	max int
	m   map[string]map[string]time.Time // tunnel → reporting end → last bucket read
}

func newVMTunnelLoss(maxTunnels int) *vmTunnelLoss {
	return &vmTunnelLoss{max: maxTunnels, m: map[string]map[string]time.Time{}}
}

// event returns the event of one reading, or false when nothing changed. nil-safe.
func (l *vmTunnelLoss) event(tenant, integrationID, name string, loss, readings float64, at time.Time) (ControllerEvent, bool) {
	lip, lcol, rip, rcol, ok := vmParseTunnelName(name)
	id := CanonicalTunnelID(lip, lcol, rip, rcol)
	if l == nil || !ok || id == "" || loss < 0 || loss > 100 {
		return ControllerEvent{}, false
	}
	key := tenant + "\x00" + integrationID + "\x00" + id
	l.mu.Lock()
	defer l.mu.Unlock()
	ends := l.m[key]
	last, over := ends[lip]
	kind, severity := "tunnel_degraded", "warn"
	switch {
	case loss > tunnelLossHigh && !over:
		if ends == nil {
			if len(l.m) >= l.max {
				return ControllerEvent{}, false
			}
			ends = map[string]time.Time{}
			l.m[key] = ends
		}
		ends[lip] = at
	case over && loss <= tunnelLossNormal && at.After(last):
		delete(ends, lip)
		if len(ends) > 0 {
			return ControllerEvent{}, false // the other end still measures the loss
		}
		delete(l.m, key)
		kind, severity = kind+"_clear", "info"
	default:
		if over && at.After(last) {
			ends[lip] = at
		}
		return ControllerEvent{}, false
	}
	return ControllerEvent{
		TenantID: tenant, IntegrationID: integrationID, SourceSystem: "vmanage", Vendor: "Cisco", Product: "Catalyst SD-WAN",
		EventID:   fmt.Sprintf("%s|%s|%s|%d", id, lip, kind, at.UnixMilli()),
		EventTime: at, IngestTime: time.Now().UTC(),
		EventType: "approute_statistics", NormalizedEventType: kind, Severity: severity, Category: "sdwan_measurement",
		DeviceID: lip, PeerID: rip, TunnelID: id, EvidenceRole: RoleSupporting,
		CorrelationHints: map[string]string{
			"tunnel_scheme": "tloc_pair", "measured_by": "controller application-route statistics",
			"loss_pct": strconv.FormatFloat(loss, 'f', -1, 64), "interval_s": strconv.Itoa(int(vmanageAggBucket.Seconds())),
			"readings": strconv.FormatFloat(readings, 'f', -1, 64), "transport": lcol + "-" + rcol,
		},
	}, true
}
