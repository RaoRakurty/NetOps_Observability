// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceSignIn.test.tsx — pinned: the card says what a capture does NOW, not only
// what was chosen; a choice without an account says captures still ask; only an
// administrator can change it; nothing sent names a workspace.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import type { BackupLoginView, DeviceSignInView } from "../../services/api";

const m = vi.hoisted(() => ({
  deviceSignIn: vi.fn(), setDeviceSignIn: vi.fn(), captureLogin: vi.fn(),
  setCaptureLogin: vi.fn(), clearCaptureLogin: vi.fn(), configBackupLogin: vi.fn(),
}));
vi.mock("../../services/api", () => ({ api: m }));

import DeviceSignIn, { captureSummary } from "./DeviceSignIn";

const ASK: DeviceSignInView = { mode: "ask", capture_account: "capture", workspace: true, can_edit: true };
const SAVED: DeviceSignInView = { ...ASK, mode: "saved" };
const NONE: BackupLoginView = { scope: "tenant", login: { configured: false }, effective: "none", can_edit: true, where: "x" };
const account = (username: string): BackupLoginView =>
  ({ ...NONE, effective: "tenant", login: { configured: true, username, method: "password", updated_at: "2026-12-13T12:00:00Z" } });

beforeEach(() => {
  for (const f of Object.values(m)) f.mockReset();
  m.captureLogin.mockResolvedValue(NONE);
  m.configBackupLogin.mockResolvedValue(NONE);
});
afterEach(cleanup);

const pick = (name: RegExp) => screen.getByRole("radio", { name }) as HTMLInputElement;

describe("DeviceSignIn", () => {
  it("asks by default, and needs an account before a saved one is used", async () => {
    m.deviceSignIn.mockResolvedValue(ASK);
    m.setDeviceSignIn.mockResolvedValue(SAVED);
    m.setCaptureLogin.mockResolvedValue(account("capture-svc"));
    render(<DeviceSignIn />);
    expect(await screen.findByText("Asks each time")).toBeTruthy();
    expect(pick(/^Ask each time/).checked).toBe(true);
    expect(screen.queryByLabelText("Username")).toBeNull();

    fireEvent.click(pick(/^Use a saved account/));
    await waitFor(() => expect(m.setDeviceSignIn).toHaveBeenCalledWith("saved", "capture"));
    expect(await screen.findByText("Account needed")).toBeTruthy();
    expect(screen.getByText(/No account is saved yet, so packet capture still asks/)).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "capture-svc" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "S3cret!" } });
    fireEvent.click(screen.getByRole("button", { name: "Save login" }));
    await waitFor(() => expect(m.setCaptureLogin).toHaveBeenCalledWith({ username: "capture-svc", password: "S3cret!" }));
    expect(await screen.findByText("Packet capture signs in as capture-svc.")).toBeTruthy();
    expect((screen.getByLabelText("Password") as HTMLInputElement).value).toBe("");
  });

  it("offers the Correlix sign-in only where people sign in with a directory", async () => {
    m.deviceSignIn.mockResolvedValue(ASK);
    const { unmount } = render(<DeviceSignIn />);
    await screen.findByText("Asks each time");
    expect(pick(/^Use the Correlix sign-in/).disabled).toBe(true);
    unmount();

    m.deviceSignIn.mockResolvedValue({ ...ASK, directory: true });
    m.setDeviceSignIn.mockResolvedValue({ ...ASK, directory: true, mode: "correlix" });
    render(<DeviceSignIn />);
    await screen.findByText("Asks each time");
    fireEvent.click(pick(/^Use the Correlix sign-in/));
    expect(await screen.findByText("Correlix sign-in")).toBeTruthy();
    expect(m.setDeviceSignIn).toHaveBeenCalledWith("correlix", "capture");
    expect(captureSummary({ ...ASK, mode: "correlix" }, null, null)).toEqual({ ok: false, text: expect.stringMatching(/so people are asked/) });
  });

  it("asks once per session without needing an account, and says why when it cannot", async () => {
    m.deviceSignIn.mockResolvedValue(ASK);
    m.setDeviceSignIn.mockRejectedValueOnce(new Error("400 Bad Request: asking once per session needs HTTPS: turn on TLS for Correlix first"))
      .mockResolvedValueOnce({ ...ASK, mode: "session" });
    render(<DeviceSignIn />);
    await screen.findByText("Asks each time");
    fireEvent.click(pick(/^Ask once per session/));
    await waitFor(() => expect(screen.getByRole("status").textContent).toMatch(/needs HTTPS/));
    expect(pick(/^Ask each time/).checked).toBe(true);
    fireEvent.click(pick(/^Ask once per session/));
    expect(await screen.findByText("Asks once")).toBeTruthy();
    expect(m.setDeviceSignIn).toHaveBeenLastCalledWith("session", "capture");
    expect(screen.queryByLabelText("Username")).toBeNull();
  });

  it("keeps what was typed when the save is refused", async () => {
    m.deviceSignIn.mockResolvedValue(SAVED);
    m.setCaptureLogin.mockRejectedValue(new Error("400 Bad Request: username is required"));
    render(<DeviceSignIn />);
    fireEvent.change(await screen.findByLabelText("Username"), { target: { value: "a b" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "S3cret!" } });
    fireEvent.click(screen.getByRole("button", { name: "Save login" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toMatch(/username is required|not saved/i));
    expect((screen.getByLabelText("Password") as HTMLInputElement).value).toBe("S3cret!");
  });

  it("shows a reader the choice without a way to change it", async () => {
    m.deviceSignIn.mockResolvedValue({ ...SAVED, can_edit: false });
    m.captureLogin.mockResolvedValue(account("capture-svc"));
    render(<DeviceSignIn />);
    expect(await screen.findByText("Only the workspace administrator can change this.")).toBeTruthy();
    expect(screen.getAllByRole("radio").every((r) => (r as HTMLInputElement).disabled)).toBe(true);
    expect(screen.queryByRole("button", { name: "Save login" })).toBeNull();
  });

  it("asks nothing of the server's accounts where there is no workspace", async () => {
    m.deviceSignIn.mockResolvedValue({ ...ASK, workspace: false, can_edit: false });
    render(<DeviceSignIn />);
    expect(await screen.findByText(/Open one workspace/)).toBeTruthy();
    expect(m.captureLogin).not.toHaveBeenCalled();
  });

  it("never counts the platform's login as the workspace's own", () => {
    const v: DeviceSignInView = { ...SAVED, capture_account: "device" };
    expect(captureSummary(v, null, { ...NONE, effective: "platform" }).ok).toBe(false);
    expect(captureSummary(v, null, account("ro")).text).toBe("Packet capture signs in as ro.");
  });
});
