// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// The saved SSH key card: shows the key, asks before removing it, offers
// nothing to a read-only user, and says so when the server refuses.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import type { Device } from "../../services/api";

const deviceSshKey = vi.fn();
const forgetDeviceSshKey = vi.fn();
const permissions = vi.fn();
vi.mock("../../services/api", () => ({
  api: {
    deviceSshKey: (...a: unknown[]) => deviceSshKey(...a),
    forgetDeviceSshKey: (...a: unknown[]) => forgetDeviceSshKey(...a),
    permissions: (...a: unknown[]) => permissions(...a),
  },
}));

import DeviceSshKey from "./DeviceSshKey";

const DEVICE = { id: "leaf1", name: "leaf1", address: "10.0.0.1", source: "static", last_seen: "2026-12-13T00:00:00Z" } as Device;

beforeEach(() => {
  deviceSshKey.mockResolvedValue({ fingerprint: "SHA256:abc" });
  forgetDeviceSshKey.mockResolvedValue({ fingerprint: "" });
  permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
});
afterEach(() => { cleanup(); vi.clearAllMocks(); });

describe("DeviceSshKey", () => {
  it("asks first, then removes the key and says what happens next", async () => {
    render(<DeviceSshKey device={DEVICE} />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove saved key…" }));
    expect(screen.getByText(/trust the next key that answers at 10\.0\.0\.1/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(forgetDeviceSshKey).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Remove saved key…" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove key" }));
    await screen.findByText(/Key removed\./);
    expect(forgetDeviceSshKey).toHaveBeenCalledWith("leaf1");
    expect(screen.queryByText("SHA256:abc")).toBeNull();
  });

  it("offers no removal to a read-only user", async () => {
    permissions.mockResolvedValue({ role: "viewer", permissions: { infrastructure: 1 } });
    render(<DeviceSshKey device={DEVICE} />);
    await screen.findByText("SHA256:abc");
    await waitFor(() => expect(permissions).toHaveBeenCalled());
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("says when no key is saved, and never claims that when loading failed", async () => {
    deviceSshKey.mockResolvedValue({ fingerprint: "" });
    render(<DeviceSshKey device={DEVICE} />);
    await screen.findByText(/None yet\./);
    cleanup();
    deviceSshKey.mockRejectedValue(new Error("boom"));
    render(<DeviceSshKey device={DEVICE} />);
    await waitFor(() => expect(screen.getByRole("status").textContent).not.toBe(""));
    expect(screen.queryByText(/None yet/)).toBeNull();
  });

  it("keeps the key on screen when the server refuses the removal", async () => {
    forgetDeviceSshKey.mockRejectedValue(new Error("nope"));
    render(<DeviceSshKey device={DEVICE} />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove saved key…" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove key" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).not.toBe(""));
    expect(screen.getByText("SHA256:abc")).toBeTruthy();
  });
});
