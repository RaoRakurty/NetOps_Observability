// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { canEdit, runState, signInState } from "./verificationSettings";
import type { VerificationSettings } from "../services/api";

const stored = (over: Partial<VerificationSettings> = {}): VerificationSettings => ({
  tenant_id: "t-1",
  enabled: false,
  feature: true,
  ssh_configured: false,
  ssh_user: "",
  ssh_port: 0,
  ...over,
});

describe("canEdit", () => {
  it("refuses while the stored config could not be read", () => {
    expect(canEdit(stored({ config_unavailable: true, config_error: "unreadable" }))).toBe(false);
  });
  it("allows a normal read", () => {
    expect(canEdit(stored())).toBe(true);
  });
  it("refuses before the first read", () => {
    expect(canEdit(null)).toBe(false);
  });
});

describe("signInState", () => {
  it("names the account in use: an older sign-in wins over the device login", () => {
    const older = { ssh_configured: true, ssh_user: "netops", ssh_port: 2222 };
    expect(signInState(stored({ ...older, device_login: true })).text).toMatch(/as netops on port 2222.*Remove it to use your device login/);
    expect(signInState(stored(older)).text).toMatch(/Set a device login before you remove it/);
    expect(signInState(stored({ device_login: true })).kind).toBe("device");
  });
  it("separates unknown from absent", () => {
    expect(signInState(stored()).kind).toBe("none");
    expect(signInState(stored({ config_unavailable: true })).kind).toBe("unknown");
    expect(signInState(null).kind).toBe("unknown");
  });
});

describe("runState", () => {
  it("keeps the tenant opt-in and the platform capability apart", () => {
    expect(runState(stored({ feature: false, enabled: true })).tone).toBe("warn");
    expect(runState(stored({ feature: false, enabled: true })).text).toMatch(/stored and takes effect/);
    expect(runState(stored({ feature: true, enabled: false })).tone).toBe("off");
    expect(runState(stored({ feature: true, enabled: true })).tone).toBe("ok");
  });
  it("reports unknown when the settings could not be read", () => {
    expect(runState(stored({ config_unavailable: true, enabled: true })).tone).toBe("unknown");
  });
});
