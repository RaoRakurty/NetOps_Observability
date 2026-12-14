// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceKeys.test.tsx — pinned: what is confirmed is exactly what was on screen; a
// pasted list selects only keys that match and names those that differ; only an
// administrator can confirm; nothing sent names a workspace.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import type { DeviceKeyRow, DeviceKeysView } from "../../services/api";

const m = vi.hoisted(() => ({ deviceKeys: vi.fn(), confirmDeviceKeys: vi.fn() }));
vi.mock("../../services/api", () => ({ api: m }));

import DeviceKeys, { comparePasted } from "./DeviceKeys";

const fp = (c: string) => `SHA256:${c.repeat(43)}`;
const core: DeviceKeyRow = { id: "d1", name: "core-1", address: "10.0.0.1", fingerprint: fp("a"), state: "changed" };
const edge: DeviceKeyRow = { id: "d2", name: "edge-1", address: "10.0.0.2", fingerprint: fp("b"), state: "unconfirmed" };
const fresh: DeviceKeyRow = { id: "d3", name: "new-1", address: "10.0.0.3", fingerprint: "", state: "none" };
const done: DeviceKeyRow = { id: "d4", name: "wan-1", address: "10.0.0.4", fingerprint: fp("d"), state: "confirmed", confirmed_by: "alice", confirmed_at: "2026-12-14T09:00:00Z" };
const VIEW: DeviceKeysView = {
  workspace: true, can_edit: true, matching: 4, devices: [core, edge, fresh, done],
  counts: { changed: 1, unconfirmed: 1, none: 1, confirmed: 1 },
};

beforeEach(() => { m.deviceKeys.mockReset().mockResolvedValue(VIEW); m.confirmDeviceKeys.mockReset().mockResolvedValue(VIEW); });
afterEach(cleanup);

describe("comparePasted", () => {
  it("reads ssh-keygen output, other layouts and several keys for one device", () => {
    const text = [
      `256 ${fp("x")} 10.0.0.1 (ED25519)`, `3072 ${fp("a")} 10.0.0.1 (RSA)`,
      `EDGE-1,${fp("z")}`, `[10.0.0.4]:22 ${fp("d")}`, "10.0.0.3 no key here", `${fp("q")} elsewhere`,
    ].join("\n");
    expect(comparePasted(text, VIEW.devices)).toEqual({ same: ["d1"], differ: ["edge-1"] });
  });
  it("says nothing about devices that are not in the list", () => {
    expect(comparePasted("", VIEW.devices)).toEqual({ same: [], differ: [] });
  });
});

describe("DeviceKeys", () => {
  it("confirms exactly the fingerprints that were shown", async () => {
    render(<DeviceKeys />);
    expect(await screen.findByText("2 to confirm")).toBeTruthy();
    const button = screen.getByRole("button", { name: "Confirm selected" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    expect(screen.queryByLabelText("Select new-1")).toBeNull();
    expect(screen.queryByLabelText("Select wan-1")).toBeNull();
    fireEvent.click(screen.getByLabelText("Select edge-1"));
    fireEvent.click(screen.getByRole("button", { name: "Confirm 1 selected" }));
    await waitFor(() => expect(m.confirmDeviceKeys).toHaveBeenCalledWith([{ id: "d2", fingerprint: fp("b") }]));
    expect(await screen.findByText("1 fingerprint confirmed.")).toBeTruthy();
  });

  it("selects what matches a pasted list and warns about what differs", async () => {
    render(<DeviceKeys />);
    fireEvent.change(await screen.findByLabelText("Your list of fingerprints"), { target: { value: `core-1 ${fp("a")}\nedge-1 ${fp("z")}` } });
    expect((screen.getByLabelText("Select core-1") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("Select edge-1") as HTMLInputElement).checked).toBe(false);
    expect(screen.getByText(/Different from your list: edge-1\. Do not confirm it\./)).toBeTruthy();
  });

  it("says why nothing was confirmed and loads the new keys", async () => {
    m.confirmDeviceKeys.mockRejectedValue(new Error("409 Conflict: the saved key of core-1 is not the one you were shown; nothing was confirmed"));
    render(<DeviceKeys />);
    fireEvent.click(await screen.findByLabelText("Select all"));
    fireEvent.click(screen.getByRole("button", { name: "Confirm 2 selected" }));
    expect(await screen.findByText(/The saved key of core-1 is not the one/)).toBeTruthy();
    await waitFor(() => expect(m.deviceKeys).toHaveBeenCalledTimes(2));
  });

  it("only shows them to someone who is not an administrator", async () => {
    m.deviceKeys.mockResolvedValue({ ...VIEW, can_edit: false });
    render(<DeviceKeys />);
    expect(await screen.findByText("Only the workspace administrator can confirm a fingerprint.")).toBeTruthy();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("asks for one workspace in the platform views, and searches on the server", async () => {
    m.deviceKeys.mockResolvedValueOnce({ workspace: false, can_edit: false, counts: {}, matching: 0, devices: [] });
    const { unmount } = render(<DeviceKeys />);
    expect(await screen.findByText(/Open one workspace/)).toBeTruthy();
    unmount();
    render(<DeviceKeys />);
    fireEvent.change(await screen.findByLabelText("Find a device"), { target: { value: " edge " } });
    await waitFor(() => expect(m.deviceKeys).toHaveBeenLastCalledWith("edge"));
  });
});
