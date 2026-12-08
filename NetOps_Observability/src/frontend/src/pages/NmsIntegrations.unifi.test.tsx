// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// The UniFi controller is connected from the console, never from .env (owner
// rule 2026-12-07). The UniFi tile's wizard asks for a username, a masked
// password and an optional site id, and sends them as write-only credentials
// of a `unifi` integration — then runs the live authentication test.
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";

const mockApi = vi.hoisted(() => ({
  nmsConnectors: vi.fn(),
  nmsIntegrations: vi.fn(),
  nmsHealth: vi.fn(),
  nmsStates: vi.fn(),
  myScopes: vi.fn(),
  createNmsIntegration: vi.fn(),
  testNmsIntegration: vi.fn(),
  pollNmsIntegration: vi.fn(),
}));

vi.mock("../services/api", () => ({ api: mockApi, getActiveScope: () => "" }));
vi.mock("../components/AskIris", () => ({ default: () => <span /> }));
vi.mock("../components/Icon", () => ({ default: () => <span /> }));
vi.mock("../components/NmsControllerArt", () => ({ NmsDashArt: () => <span />, NmsMark: () => <span /> }));

import NmsIntegrations from "./NmsIntegrations";

const UNIFI = {
  vendor: "unifi", product: "Ubiquiti UniFi Network", supportedAuth: ["basic", "session"], preferredAuth: "session",
  webhook: false, poll: true, streams: ["device_health"], defaultStreams: ["device_health"], defaultPollS: 60,
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function input(label: string): HTMLInputElement {
  return screen.getByText(label, { selector: ".nms-field-l" }).closest("label")!.querySelector("input")!;
}

describe("UniFi controller setup", () => {
  it("collects the login in the wizard and saves it as write-only credentials", async () => {
    mockApi.nmsConnectors.mockResolvedValue({ connectors: [UNIFI] });
    mockApi.nmsIntegrations.mockResolvedValue({ integrations: [] });
    mockApi.myScopes.mockResolvedValue({ scopes: [], all_tenants: false });
    mockApi.createNmsIntegration.mockResolvedValue({ id: "nmsi-u1" });
    mockApi.testNmsIntegration.mockResolvedValue({ ok: true });
    mockApi.pollNmsIntegration.mockResolvedValue({});

    render(<NmsIntegrations />);
    fireEvent.click(await screen.findByRole("button", { name: "Set up Ubiquiti UniFi Network" }));

    fireEvent.change(input("Display name"), { target: { value: "Branch UniFi" } });
    fireEvent.change(input("Base URL"), { target: { value: "https://unifi.example:8443/" } });
    fireEvent.click(screen.getByRole("button", { name: "Next" }));

    const next = screen.getByRole("button", { name: "Next" }) as HTMLButtonElement;
    expect(input("Password").type).toBe("password");
    expect(input("Site ID")).toBeTruthy();
    fireEvent.change(input("Username"), { target: { value: "ro-viewer" } });
    expect(next.disabled).toBe(true); // a username alone is not a login
    const pw = "pw-" + Math.random().toString(36).slice(2);
    fireEvent.change(input("Password"), { target: { value: pw } });
    expect(next.disabled).toBe(false); // site is optional
    fireEvent.click(next);
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));

    await waitFor(() => expect(mockApi.createNmsIntegration).toHaveBeenCalledTimes(1));
    const body = mockApi.createNmsIntegration.mock.calls[0][0];
    expect(body).toMatchObject({
      vendor: "unifi", baseUrl: "https://unifi.example:8443", pollIntervalS: 60, streams: ["device_health"],
      credentials: { username: "ro-viewer", password: pw },
    });
    expect(body.credentials).not.toHaveProperty("site"); // blank → the default site, server-side
    await waitFor(() => expect(mockApi.testNmsIntegration).toHaveBeenCalledWith("nmsi-u1"));
  });
});
