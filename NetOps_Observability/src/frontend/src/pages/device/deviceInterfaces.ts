// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// deviceInterfaces.ts — one device's interfaces, by the name the DEVICE reports.
//
// Source: the IF-MIB status series we already collect (device_if_oper_status /
// device_if_admin_status in VictoriaMetrics), keyed by the device ID label —
// the same source the Interfaces tab's own picker uses. The interface name is
// `ifName`, which is exactly what the device calls the port in its own dialect
// (GigabitEthernet1, ge-0/0/0, Ethernet1), so it can be handed to a capture
// unchanged. A series that carries only an ifIndex has no name an operator
// could act on and is left out rather than shown as a bare number.
//
// Untrusted text: names and descriptions are device-authored; this module
// returns DATA only and every consumer renders it as an escaped React text node.

import { useEffect, useState } from "react";
import { api, type PromInstantSeries } from "../../services/api";
import { operatorError } from "../../lib/errors";

export type IfState = "up" | "down" | "other" | "unknown";

export type DeviceInterface = {
  /** ifName — the device's own name for the interface. */
  name: string;
  /** ifAlias — the operator's description on the device ("" when none). */
  alias: string;
  oper: IfState;
  admin: IfState;
};

/** IF-MIB ifOperStatus / ifAdminStatus: 1 up, 2 down, anything else "other". */
export function ifState(v: string | undefined): IfState {
  const n = Number(v);
  if (!Number.isFinite(n) || v === undefined || v === "") return "unknown";
  if (n === 1) return "up";
  if (n === 2) return "down";
  return "other";
}

/** A PromQL label value, escaped so a device id can never break the selector. */
export function promLabel(v: string): string {
  return v.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "");
}

/** Pure: build the sorted interface list from the two instant-query answers. */
export function interfacesFromSeries(oper: PromInstantSeries[], admin: PromInstantSeries[]): DeviceInterface[] {
  const byName = new Map<string, DeviceInterface>();
  for (const s of oper) {
    const name = String(s.metric?.ifName ?? "").trim();
    if (!name) continue;
    const prev = byName.get(name);
    const alias = String(s.metric?.ifAlias ?? "").trim();
    byName.set(name, {
      name,
      alias: prev?.alias || alias,
      oper: ifState(s.value?.[1]),
      admin: prev?.admin ?? "unknown",
    });
  }
  for (const s of admin) {
    const name = String(s.metric?.ifName ?? "").trim();
    const row = name ? byName.get(name) : undefined;
    if (row) row.admin = ifState(s.value?.[1]);
  }
  return Array.from(byName.values()).sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }));
}

/**
 * The interfaces of one device. `rows` is null until the first answer; an
 * unread query is reported in `error` (UNKNOWN), never turned into "no
 * interfaces" — the tracker-290 rule the Neighbors tab follows.
 */
export function useDeviceInterfaces(deviceId: string): { rows: DeviceInterface[] | null; error: string | null } {
  const [rows, setRows] = useState<DeviceInterface[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    const sel = `{device="${promLabel(deviceId)}"}`;
    Promise.all([
      api.metricsQuery(`device_if_oper_status${sel}`),
      api.metricsQuery(`device_if_admin_status${sel}`).catch(() => null),
    ])
      .then(([o, a]) => {
        if (!alive) return;
        setRows(interfacesFromSeries(o?.data?.result ?? [], a?.data?.result ?? []));
        setError(null);
      })
      .catch((e: unknown) => {
        if (!alive) return;
        setRows([]);
        setError(operatorError(e, "The interface list could not be read."));
      });
    return () => { alive = false; };
  }, [deviceId]);
  return { rows, error };
}
