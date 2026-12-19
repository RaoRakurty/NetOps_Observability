// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SNMP logins: deleting one asks first and says how many devices name it; a
// tenant administrator is not offered "Set up a device", which the server
// refuses them.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";

const mocks = vi.hoisted(() => ({
  listSnmpCreds: vi.fn(), snmpOptions: vi.fn(), devices: vi.fn(), deleteSnmpCred: vi.fn(), saveSnmpCred: vi.fn(),
}));
vi.mock("../services/api", () => ({ api: { ...mocks } }));
vi.mock("../components/AskIris", () => ({ default: () => null }));
const auth = vi.hoisted(() => ({ useAuth: vi.fn() }));
vi.mock("../hooks/useAuth", () => auth);
vi.mock("./SnmpConfigGenerator", () => ({ default: () => <div>generator</div> }));

import SnmpCredentials, { boundDevices, usedByText } from "./SnmpCredentials";
import SnmpProfileManager from "./SnmpProfileManager";

const CORE = { id: "core", name: "Core Switches", version: "v2c", port: 161, timeout_ms: 2000, retries: 1, has_community: true };

beforeEach(() => {
  Object.values(mocks).forEach((m) => m.mockReset());
  mocks.listSnmpCreds.mockResolvedValue([CORE]);
  mocks.snmpOptions.mockResolvedValue(null);
  mocks.deleteSnmpCred.mockResolvedValue(undefined);
  auth.useAuth.mockReturnValue({ user: { username: "root", platform_admin: true } });
});
afterEach(() => cleanup());

describe("deleting an SNMP login", () => {
  it("asks first, names the devices that use it, and deletes only on yes", async () => {
    mocks.devices.mockResolvedValue([
      { id: "a", credential_ref: "core" }, { id: "b", credential_ref: "CORE SWITCHES" }, { id: "c", credential_ref: "edge" }, { id: "d" },
    ]);
    render(<SnmpCredentials />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    const q = await screen.findByRole("alert");
    await waitFor(() => expect(q).toHaveTextContent("Delete Core Switches? 2 devices use this login. After it is deleted they are polled only if another login answers them."));
    expect(mocks.deleteSnmpCred).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Keep it" }));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(mocks.deleteSnmpCred).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const again = await screen.findByRole("alert");
    fireEvent.click(again.querySelector("button.danger")!);
    await waitFor(() => expect(mocks.deleteSnmpCred).toHaveBeenCalledWith("core"));
  });

  it("does not claim zero devices when the device list cannot be read", async () => {
    mocks.devices.mockRejectedValue(new Error("down"));
    render(<SnmpCredentials />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    await waitFor(() => expect(mocks.devices).toHaveBeenCalled());
    expect(await screen.findByRole("alert")).toHaveTextContent("Some devices may use this login.");
  });
});

describe("the words", () => {
  it.each([
    [0, "No device names this login."],
    [1, "1 device uses this login. After it is deleted they are polled only if another login answers them."],
    [null, "Some devices may use this login. After it is deleted they are polled only if another login answers them."],
  ])("%s", (n, want) => expect(usedByText(n)).toBe(want));

  it("matches by id exactly and by name without case, and ignores blanks", () => {
    const c = { ...CORE, name: " Core Switches " };
    expect(boundDevices([{ credential_ref: "core" }, { credential_ref: "core switches" }, { credential_ref: "" }, {}] as never, c)).toBe(2);
    expect(boundDevices([{ credential_ref: "Core" }] as never, c)).toBe(0);
  });
});

describe("the SNMP section", () => {
  it("offers set-up commands to a platform administrator, and no metric library to anyone", async () => {
    render(<SnmpProfileManager />);
    expect(await screen.findByRole("button", { name: "Set up a device" })).toBeInTheDocument();
    expect(screen.queryByText(/metric library|Profiles pane|Vendor OID/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Set up a device" }));
    expect(screen.getByText("generator")).toBeInTheDocument();
  });

  it("does not show a tenant administrator a button the server refuses", async () => {
    auth.useAuth.mockReturnValue({ user: { username: "ops", platform_admin: false } });
    render(<SnmpProfileManager />);
    expect(await screen.findByRole("button", { name: "Delete" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Set up a device" })).toBeNull();
    expect(screen.queryByText("generator")).toBeNull();
  });
});
