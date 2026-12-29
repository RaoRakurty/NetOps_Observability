// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RCA v3 R5: a check result says what it measured. This table is the same one
// the server pins (internal/rca/rca_probe_outcome_test.go), so the browser and
// the report never disagree about whether a check FAILED.
import { describe, it, expect } from "vitest";
import type { CorrSignal } from "../../services/api";
import { buildAffectedAxes, probeOutcome, type ProbeOutcome } from "./rcaDocument";

const TABLE: Array<[string, string, number, ProbeOutcome]> = [
  ["probe_loss", "loss_pct", 100, "failed"],
  ["probe_loss", "loss_pct", 30, "degraded"],
  ["probe_loss", "", 0, "degraded"],
  ["synthetic_icmp_loss", "", 100, "failed"],
  ["synthetic_http_5xx", "", 0, "failed"],
  ["synthetic_http_4xx", "", 0, "failed"],
  ["synthetic_http_fail", "", 0, "failed"],
  ["synthetic_timeout", "", 0, "failed"],
  ["synthetic_tcp_connect_fail", "", 0, "failed"],
  ["synthetic_dns_failure", "", 0, "failed"],
  ["synthetic_cert_expired", "", 0, "failed"],
  ["icmp_unreachable", "", 0, "failed"],
  ["tcp_connect_refused", "", 0, "failed"],
  ["probe_rtt_anomaly", "rtt_ms", 180, "degraded"],
  ["synthetic_http_latency_high", "", 0, "degraded"],
  ["probe_latency_departure", "", 0, "degraded"],
  ["dem_experience", "", 0, "degraded"],
  ["probe_anomaly", "dem_probe_latency_ms", 300, "degraded"],
  ["synthetic_cert_expiring", "", 0, "info"],
  ["cert_expiry_warning", "", 0, "info"],
  ["probe_ok", "", 0, "info"],
  ["something_new", "", 0, "info"],
];

const sig = (kind: string, metric_name: string, value: number): CorrSignal =>
  ({ kind, metric_name, value, attached: true, probe_scope: "customer_path", modality_class: "active_probe", entity_type: "path" } as unknown as CorrSignal);

const synAxis = (signals: CorrSignal[], synthetic?: string) =>
  buildAffectedAxes(signals, [], [], synthetic === undefined ? undefined : { synthetic }).find((a) => a.axis === "Synthetic checks")!;

describe("probeOutcome (R5)", () => {
  it.each(TABLE)("%s / %s / %d → %s", (kind, metric, value, want) => {
    expect(probeOutcome(kind, metric, value)).toBe(want);
  });
});

describe("buildAffectedAxes synthetic axis (R5)", () => {
  it("a degraded report axis is measured, and never says a check failed", () => {
    const ax = synAxis([sig("probe_rtt_anomaly", "rtt_ms", 180)], "degraded");
    expect(ax.state).toBe("measured");
    expect(ax.detail).toContain("none failed outright");
    expect(ax.detail).toContain("1 degraded result");
    expect(ax.detail).not.toMatch(/checks failed/);
  });
  it("without the server's axis, a latency anomaly alone is degraded, not failed", () => {
    const ax = synAxis([sig("probe_rtt_anomaly", "rtt_ms", 180)]);
    expect(ax.state).toBe("measured");
    expect(ax.detail).toContain("none failed outright");
  });
  it("failed results are counted apart from degraded ones", () => {
    const ax = synAxis([sig("synthetic_http_5xx", "", 0), sig("probe_loss", "loss_pct", 100), sig("probe_rtt_anomaly", "rtt_ms", 180)], "confirmed");
    expect(ax.detail).toBe("Configured checks failed (2 failed results).");
  });
  it("an expiring certificate alone is not a synthetic impact", () => {
    expect(synAxis([sig("synthetic_cert_expiring", "", 0)]).state).toBe("not measured");
  });
});

describe("buildAffectedAxes: checks the report names on page 1", () => {
  const axis = (checks?: string) => buildAffectedAxes([], [], [], { synthetic: "not_measured", checks }).find((a) => a.axis === "Synthetic checks")!;
  it.each([["passing", "measured"], ["loss", "indicated"], ["failed", "indicated"], ["not_measured", "not measured"], [undefined, "not measured"]])("%s → %s", (checks, state) => {
    expect(axis(checks).state).toBe(state);
  });
});
