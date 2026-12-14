// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// The server's "enter your login for this device" answer (a 409 with the code
// DEVICE_LOGIN_REQUIRED): no login is saved for the device.

/** `kept`: what the person types is held in the server's memory until they sign out. */
export class DeviceLoginNeededError extends Error {
  constructor(message: string, public readonly kept: boolean) {
    super(message);
    this.name = "DeviceLoginNeededError";
  }
}

/** Null for every other 409. */
export function parseDeviceLoginNeeded(body: string): DeviceLoginNeededError | null {
  try {
    const j = JSON.parse(body) as { code?: string; error?: string; login_kept?: boolean } | null;
    if (j?.code !== "DEVICE_LOGIN_REQUIRED") return null;
    return new DeviceLoginNeededError(j.error || "Enter your login for this device.", j.login_kept === true);
  } catch {
    return null;
  }
}
