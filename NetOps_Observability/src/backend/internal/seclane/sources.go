// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package seclane

// sources.go — the seam INPUT adapter that feeds the exposure probes, plus the
// jitter primitive and small document helpers. The seam read is tenant-scoped
// and fails CLOSED: an unreadable seam model makes the exposure probes report
// "unassessed", never an empty (falsely clean) result.
//
// The device-log and flow readers that fed the threat-detection lane were
// removed with that lane (owner decision 2026-12-02): the device-log
// configuration acts it matched now reach the engine as change evidence from
// the syslog lane itself, and the flow rules are gone.

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
	"time"

	"netops/backend/internal/hardening"
	"netops/backend/internal/oslog"
)

// osResponseCap bounds the bytes read from one OpenSearch response (§9).
const osResponseCap = 32 << 20

// jitter returns base shifted by a uniform offset within ±(frac·base).
// crypto/rand because gosec forbids math/rand; on any rand failure the plain
// base is returned — jitter is best-effort, the schedule must never fail.
func jitter(base time.Duration, frac float64) time.Duration {
	if base <= 0 || frac <= 0 {
		return base
	}
	span := int64(float64(base) * frac * 2)
	if span <= 0 {
		return base
	}
	n, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return base
	}
	return base - time.Duration(int64(float64(base)*frac)) + time.Duration(n.Int64())
}

// ── seam resolver (the §5e exposure input) ──────────────────────────────────

// UntrustedSeamType is the canonical seam that hands packets to the public
// internet. DX / VPN / SDWAN / CLOUD_BACKBONE are private or tunnelled
// transports and are NOT, on their own, evidence that a management service is
// internet-reachable — calling them untrusted would manufacture critical
// exposure findings the topology does not support.
const UntrustedSeamType = "DIA"

// seamResolver builds the per-device seam view for one tenant. Fail CLOSED: if
// the seam model is unreadable or silent for a device, the exposure evaluator
// gets ok=false and emits StatusUnknown — it must never conclude "not exposed"
// from an absence of data.
func (l *Lane) seamResolver(ctx context.Context, tenant string) hardening.SeamResolver {
	res := &seamResolver{byDevice: map[string][]hardening.SeamInfo{}}
	rows, err := l.deps.Seams(ctx, tenant)
	if err != nil {
		l.deps.LogWarn("seam inventory unreadable — exposure probes report UNASSESSED, never clear",
			map[string]any{"tenant_seg": l.deps.TenantSeg(tenant), "err": err.Error()})
		return res
	}
	for _, r := range rows {
		dev := strings.ToLower(strings.TrimSpace(r.OnPrem))
		if dev == "" {
			continue
		}
		res.byDevice[dev] = append(res.byDevice[dev], hardening.SeamInfo{
			SeamID:    r.SeamID,
			SeamType:  r.SeamType,
			Interface: r.Interface,
			Untrusted: r.SeamType == UntrustedSeamType,
		})
	}
	return res
}

type seamResolver struct {
	byDevice map[string][]hardening.SeamInfo
}

// DeviceSeams implements hardening.SeamResolver.
func (r *seamResolver) DeviceSeams(_ context.Context, deviceID string) ([]hardening.SeamInfo, bool, error) {
	seams, ok := r.byDevice[strings.ToLower(strings.TrimSpace(deviceID))]
	if !ok {
		return nil, false, nil
	}
	out := make([]hardening.SeamInfo, len(seams))
	copy(out, seams)
	return out, true, nil
}

// ── small helpers ───────────────────────────────────────────────────────────

func str(m map[string]any, key string) string {
	if v, ok := m[key]; ok && v != nil {
		return strings.TrimSpace(fmt.Sprintf("%v", v))
	}
	return ""
}

// compile-time assertion that the adapter satisfies the producer contract.
var _ hardening.SeamResolver = (*seamResolver)(nil)

// TenantSeg renders a tenant id as the storage/metric segment token. It
// delegates to the SINGLE derivation the ingest pipeline uses, so a metric
// label and an index name can never disagree about which tenant a run was for.
func TenantSeg(tenant string) string { return oslog.IndexTenantSeg(tenant) }
