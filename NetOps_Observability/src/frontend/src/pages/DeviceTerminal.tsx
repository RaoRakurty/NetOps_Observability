// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceTerminal — the lazily loaded entry of the SSH console (Devices →
// Connect). It wires the real xterm.js dependencies into the console
// (terminal/TerminalWorkspace.tsx): tabs, split panes, search, snippets,
// themes and a status bar over the unchanged Go WebSocket→SSH gateway
// (/api/devices/{id}/ssh, FEATURE_DEVICE_SSH). The operator authenticates to
// the device with their OWN credentials, held in memory only and never stored.

import { useMemo } from "react";
import { api, type Device } from "../services/api";
import TerminalWorkspace, { type TerminalRequest } from "../terminal/TerminalWorkspace";
import { xtermDeps } from "../terminal/xtermDeps";

// The socket URL builder stays importable from here (DeviceTerminal.ticket.test.ts
// pins its security property: the only credential in the URL is the ticket).
export { sshSocketUrl } from "../terminal/session";

export function requestFor(device: Device, nonce: number): TerminalRequest {
  return { device: { id: device.id, name: device.name || device.id, address: device.address || "" }, nonce };
}

export default function DeviceTerminal({ device, nonce = 0, onClose }: { device: Device; nonce?: number; onClose: () => void }) {
  const deps = useMemo(() => xtermDeps(api), []);
  const request = useMemo(() => requestFor(device, nonce), [device, nonce]);
  return <TerminalWorkspace request={request} deps={deps} onClose={onClose} />;
}
