// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// VerificationSettingsCard.test.tsx — Administration → Settings → Active verification.
//
// What can go wrong here, and a test each:
//
//   1. THE WRONG ACCOUNT. The card names the one verification signs in with: the
//      device login, or an older sign-in saved here that is still in use.
//   2. A SAVE SENDING MORE THAN THE OPERATOR CHANGED.
//   3. UNKNOWN RENDERING AS OFF. When the stored config could not be read, the
//      values shown are not the stored state — the card says so and refuses to
//      write over a configuration nobody has seen.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import { scanCopy } from "../copyVoice.test";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import type { VerificationSettings } from "../services/api";

const mockApi = vi.hoisted(() => ({
  verificationSettings: vi.fn(),
  setVerificationSettings: vi.fn(),
}));
vi.mock("../services/api", () => ({ api: mockApi }));

import { VerificationSettingsForm } from "./VerificationSettingsCard";

const stored = (over: Partial<VerificationSettings> = {}): VerificationSettings => ({
  tenant_id: "t-1",
  enabled: false,
  feature: true,
  ssh_configured: false,
  ssh_user: "",
  ssh_port: 0,
  ...over,
});

beforeEach(() => {
  mockApi.verificationSettings.mockReset();
  mockApi.setVerificationSettings.mockReset();
});
afterEach(cleanup);

describe("VerificationSettingsCard", () => {
  it("reads the tenant's settings from /api/settings/verification on mount", async () => {
    mockApi.verificationSettings.mockResolvedValue(stored());
    render(<VerificationSettingsForm />);
    await waitFor(() => expect(mockApi.verificationSettings).toHaveBeenCalledTimes(1));
  });

  it("sends only the opt-in when only the opt-in changed", async () => {
    mockApi.verificationSettings.mockResolvedValue(stored());
    mockApi.setVerificationSettings.mockResolvedValue(stored({ enabled: true }));
    render(<VerificationSettingsForm />);
    const box = await screen.findByLabelText("Verify cases against this tenant's devices");
    // The box is on screen, but inactive, until the settings are read.
    await waitFor(() => expect((box as HTMLInputElement).disabled).toBe(false));
    fireEvent.click(box);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(mockApi.setVerificationSettings).toHaveBeenCalledWith({ enabled: true }));
  });

  it("asks for no login and points at the one place that has it", async () => {
    mockApi.verificationSettings.mockResolvedValue(stored());
    const { container } = render(<VerificationSettingsForm />);
    expect(await screen.findByText(/No device login is set/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Device Logins" }).getAttribute("href")).toBe("#/admin/discovery/logins");
    expect(container.querySelector("input[type=password], textarea, input[type=text]")).toBeNull();
    expect(screen.queryByRole("button", { name: "Remove the older sign-in" })).toBeNull();
  });

  it("shows an older sign-in that is still in use and removes only that", async () => {
    mockApi.verificationSettings.mockResolvedValue(stored({ ssh_configured: true, ssh_user: "netops", device_login: true }));
    mockApi.setVerificationSettings.mockResolvedValue(stored({ device_login: true }));
    render(<VerificationSettingsForm />);
    expect(await screen.findByText(/Signs in as netops/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText("Verify cases against this tenant's devices"));
    fireEvent.click(screen.getByRole("button", { name: "Remove the older sign-in" }));
    await screen.findByText(/Signs in with your device login/);
    expect(mockApi.setVerificationSettings).toHaveBeenCalledWith({ clear_ssh: true });
    // The unsaved opt-in is still there to save.
    expect((screen.getByLabelText("Verify cases against this tenant's devices") as HTMLInputElement).checked).toBe(true);
  });

  it("keeps the choice and says so when the save is refused", async () => {
    mockApi.verificationSettings.mockResolvedValue(stored());
    mockApi.setVerificationSettings.mockRejectedValue(new Error("403 Forbidden"));
    render(<VerificationSettingsForm />);
    const box = await screen.findByLabelText("Verify cases against this tenant's devices");
    // The box is on screen, but inactive, until the settings are read.
    await waitFor(() => expect((box as HTMLInputElement).disabled).toBe(false));
    fireEvent.click(box);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("alert")).textContent).not.toBe("");
    expect((box as HTMLInputElement).checked).toBe(true);
  });

  it("renders an unreadable configuration as unknown and refuses to write over it", async () => {
    mockApi.verificationSettings.mockResolvedValue(
      stored({
        enabled: true,
        config_unavailable: true,
        config_error: "stored verification config could not be read — settings shown are not the stored state",
      }),
    );
    render(<VerificationSettingsForm />);
    // The run-state line says the state is unknown, and the alert repeats the
    // server's own reason — neither renders as a deliberate "off".
    expect(await screen.findByText(/so this state is unknown/)).toBeTruthy();
    const alert = screen.getByText(/settings shown are not the stored state/);
    expect(alert.getAttribute("role")).toBe("alert");
    expect((screen.getByLabelText("Verify cases against this tenant's devices") as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("keeps the tenant opt-in and the platform capability apart", async () => {
    mockApi.verificationSettings.mockResolvedValue(stored({ feature: false, enabled: true }));
    render(<VerificationSettingsForm />);
    expect(await screen.findByText(/has not turned on active verification/)).toBeTruthy();
  });

  it("offers a retry, not an empty form, when the settings could not be read", async () => {
    mockApi.verificationSettings.mockRejectedValue(new Error("503 Service Unavailable"));
    render(<VerificationSettingsForm />);
    expect(await screen.findByRole("button", { name: "Read the settings again" })).toBeTruthy();
  });
});

describe("copy", () => {
  it("holds the NOC voice", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    for (const f of ["VerificationSettingsCard.tsx", "../lib/verificationSettings.ts"]) {
      const src = readFileSync(join(here, f), "utf8");
      expect(scanCopy(src, join("tabs", f))).toEqual([]);
    }
  });
});
