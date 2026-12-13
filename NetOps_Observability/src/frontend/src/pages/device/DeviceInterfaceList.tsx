// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceInterfaceList — the list of a device's interfaces at the top of the
// device page's Interfaces tab, with a per-interface "Capture packets" action.
//
// The path an operator walks (owner, 2026-12-12): Inventory → device →
// Interfaces → Capture packets on THIS interface → the Packet capture tab opens
// with the interface already chosen. The action only navigates; every capture
// guardrail (60 s / 10,000 packets, the filter grammar, the permission gate,
// bounded polling) stays in the capture tab and on the server.
//
// The action is offered only where a capture can actually run. Whether this
// device's platform has a capture command set is the SERVER's answer (the
// capture list's `capability`) — the UI keeps no vendor list of its own. A
// platform without one, a deployment with the feature off, or an unreadable
// answer each get a calm, disabled action and one sentence saying why — never a
// button that can only fail.

import { useEffect, useState, type ReactNode } from "react";
import { api, type Device, type PcapCapability } from "../../services/api";
import { StatusChip } from "../../components/kit";
import FeatureOffNotice from "../../components/FeatureOffNotice";
import { classifyError } from "../config/configModel";
import {
  CAPABILITY_UNKNOWN_MESSAGE,
  FEATURE_LABEL,
  FEATURE_OFF_HINT,
  availabilityOf,
  unsupportedMessage,
  type CaptureAvailability,
} from "../capture/pcapModel";
import { useDeviceInterfaces, type IfState } from "./deviceInterfaces";

const STATE_WORD: Record<IfState, string> = { up: "Up", down: "Down", other: "Other", unknown: "Unknown" };
const STATE_KIND = { up: "up", down: "down", other: "warn", unknown: "unknown" } as const;

/** Reads whether this device can capture; "off" when the feature is switched off. */
export function useCaptureAvailability(deviceId: string): { availability: CaptureAvailability | null; capability: PcapCapability | null } {
  const [availability, setAvailability] = useState<CaptureAvailability | null>(null);
  const [capability, setCapability] = useState<PcapCapability | null>(null);
  useEffect(() => {
    let alive = true;
    api.pcapList(deviceId)
      .then((r) => {
        if (!alive) return;
        setCapability(r?.capability ?? null);
        setAvailability(availabilityOf(r?.capability));
      })
      .catch((e: unknown) => {
        if (!alive) return;
        setAvailability(classifyError(e) === "off" ? "off" : "unknown");
      });
    return () => { alive = false; };
  }, [deviceId]);
  return { availability, capability };
}

export default function DeviceInterfaceList({ device, onCapture }: {
  device: Device;
  /** Opens the Packet capture tab with this interface chosen. */
  onCapture: (ifName: string) => void;
}) {
  const { rows, error } = useDeviceInterfaces(device.id);
  const { availability, capability } = useCaptureAvailability(device.id);
  const ready = availability === "ready";
  const reasonId = `ifl-capture-reason-${device.id}`;

  let reason: ReactNode = null;
  if (availability === "off") {
    reason = <FeatureOffNotice feature={FEATURE_LABEL} purpose={FEATURE_OFF_HINT} />;
  } else if (availability === "unsupported") {
    reason = <p className="ddp-note">{unsupportedMessage(capability, device.vendor, device.model)}</p>;
  } else if (availability === "unknown") {
    reason = <p className="ddp-note">{CAPABILITY_UNKNOWN_MESSAGE}</p>;
  }

  const meta = error ? "couldn’t read" : rows ? `${rows.length} interface${rows.length === 1 ? "" : "s"}` : "loading…";

  return (
    <section className="cc-panel ddp-section" aria-labelledby={`ifl-h-${device.id}`} data-testid="device-interface-list">
      <div className="cc-panel-h">
        <h3 className="cc-panel-t" id={`ifl-h-${device.id}`}>Interfaces</h3>
        <span className="cc-panel-meta">{meta}</span>
      </div>
      {reason && <div className="ddp-section-body" id={reasonId} data-testid="ifl-capture-reason">{reason}</div>}
      {error ? (
        <p className="ddp-note ddp-bad ddp-section-body" role="alert">
          Couldn&rsquo;t read this device&rsquo;s interfaces, so we don&rsquo;t know which it has. {error}
        </p>
      ) : rows === null ? (
        <p className="cc-empty" role="status">Loading interfaces…</p>
      ) : rows.length === 0 ? (
        <p className="cc-empty">No interface names collected yet.</p>
      ) : (
        <div className="ddp-table-scroll">
          <table className="ddp-table" aria-label={`Interfaces of ${device.name || device.id}`}>
            <thead>
              <tr>
                <th scope="col">Interface</th>
                <th scope="col">Description</th>
                <th scope="col">Admin</th>
                <th scope="col">Oper</th>
                <th scope="col"><span className="sr-only">Packet capture</span></th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.name}>
                  {/* Device-authored text — escaped React text nodes. */}
                  <th scope="row" className="mono">{r.name}</th>
                  <td>{r.alias || <span className="ddp-muted">—</span>}</td>
                  <td><StatusChip kind={STATE_KIND[r.admin]} label={STATE_WORD[r.admin]} /></td>
                  <td><StatusChip kind={STATE_KIND[r.oper]} label={STATE_WORD[r.oper]} /></td>
                  <td className="ddp-cell-action">
                    <button
                      type="button"
                      className="btn"
                      disabled={!ready}
                      aria-describedby={!ready && reason ? reasonId : undefined}
                      aria-label={`Capture packets on ${r.name}`}
                      title={ready ? `Open Packet capture with ${r.name} chosen` : undefined}
                      onClick={() => { if (ready) onCapture(r.name); }}
                    >
                      Capture packets
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
