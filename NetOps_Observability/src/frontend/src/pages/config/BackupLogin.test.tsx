// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// BackupLogin.test.tsx — the backup login card on Config Drift.
//
// Pinned: it says plainly whether backups can log in; it sends the caller's
// login with NO tenant field; the password is write-only (cleared after save,
// never prefilled); a reader without write access sees no form; server
// refusals are shown inline.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import type { BackupLoginView } from "../../services/api";

const configBackupLogin = vi.fn();
const configSetBackupLogin = vi.fn();
const configClearBackupLogin = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    configBackupLogin: (...a: unknown[]) => configBackupLogin(...a),
    configSetBackupLogin: (...a: unknown[]) => configSetBackupLogin(...a),
    configClearBackupLogin: (...a: unknown[]) => configClearBackupLogin(...a),
  },
}));

import BackupLogin, { loginSummary } from "./BackupLogin";

const NONE: BackupLoginView = { scope: "tenant", login: { configured: false }, effective: "none", can_edit: true, where: "x" };
const SET: BackupLoginView = {
  scope: "tenant", effective: "tenant", can_edit: true, where: "x",
  login: { configured: true, username: "backup-ro", method: "password", updated_at: "2026-11-30T12:00:00Z", updated_by: "ops@acme" },
};

beforeEach(() => { for (const m of [configBackupLogin, configSetBackupLogin, configClearBackupLogin]) m.mockReset(); });
afterEach(cleanup);

describe("BackupLogin", () => {
  it("says no device can be backed up when no login is set, and saves one without a tenant", async () => {
    configBackupLogin.mockResolvedValue(NONE);
    configSetBackupLogin.mockResolvedValue(SET);
    render(<BackupLogin />);
    expect(await screen.findByText("No login is set, so Correlix cannot back up, diagnose or capture on any device yet.")).toBeTruthy();
    expect(screen.getByText("No login")).toBeTruthy();

    const save = screen.getByRole("button", { name: "Save login" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true); // no username, no password yet
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: " backup-ro " } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "S3cret!" } });
    expect(save.disabled).toBe(false);
    fireEvent.click(save);

    await waitFor(() => expect(configSetBackupLogin).toHaveBeenCalledTimes(1));
    const body = configSetBackupLogin.mock.calls[0][0];
    expect(body).toEqual({ username: "backup-ro", password: "S3cret!" });
    expect(Object.keys(body)).not.toContain("tenant_id");
    expect(await screen.findByText(/Saved\. Back up a device now/)).toBeTruthy();
    // write-only: the password field is cleared after a save
    expect((screen.getByLabelText("Password") as HTMLInputElement).value).toBe("");
    expect(screen.getByText(/Correlix logs in to devices as backup-ro \(password\)/)).toBeTruthy();
  });

  it("lets a username change keep the saved password, and removes the login", async () => {
    configBackupLogin.mockResolvedValue(SET);
    configSetBackupLogin.mockResolvedValue({ ...SET, login: { ...SET.login, username: "renamed" } });
    configClearBackupLogin.mockResolvedValue(NONE);
    render(<BackupLogin />);
    const user = await screen.findByLabelText("Username");
    expect((screen.getByLabelText("Password") as HTMLInputElement).placeholder).toMatch(/keep the saved one/);
    fireEvent.change(user, { target: { value: "renamed" } });
    fireEvent.click(screen.getByRole("button", { name: "Save login" }));
    await waitFor(() => expect(configSetBackupLogin).toHaveBeenCalledWith({ username: "renamed" }));

    fireEvent.click(await screen.findByRole("button", { name: "Remove login" }));
    expect(await screen.findByText("Login removed.")).toBeTruthy();
    expect(screen.getByText("No login")).toBeTruthy();
  });

  // A PEM-looking fixture, assembled at run time so no key-shaped literal sits
  // in the source (the gitleaks private-key rule scans full history).
  const KEY = ["-----BEGIN", "OPENSSH", "PRIVATE", "KEY-----"].join(" ") + "\nx";

  it("sends a private key and passphrase when SSH key is chosen", async () => {
    configBackupLogin.mockResolvedValue(NONE);
    configSetBackupLogin.mockResolvedValue({ ...SET, login: { ...SET.login, method: "key" } });
    render(<BackupLogin />);
    fireEvent.click(await screen.findByLabelText("Use an SSH key"));
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "ro" } });
    fireEvent.change(screen.getByLabelText("Private key (OpenSSH or PEM)"), { target: { value: KEY } });
    fireEvent.change(screen.getByLabelText("Key passphrase (if any)"), { target: { value: "pp" } });
    fireEvent.click(screen.getByRole("button", { name: "Save login" }));
    await waitFor(() => expect(configSetBackupLogin).toHaveBeenCalledWith({
      username: "ro", private_key: KEY, passphrase: "pp",
    }));
  });

  it("shows a server refusal inline", async () => {
    configBackupLogin.mockResolvedValue(NONE);
    configSetBackupLogin.mockRejectedValue(new Error('400 Bad Request: {"error":"private key is not a readable OpenSSH/PEM private key (or the passphrase is wrong)"}'));
    render(<BackupLogin />);
    fireEvent.change(await screen.findByLabelText("Username"), { target: { value: "ro" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "p" } });
    fireEvent.click(screen.getByRole("button", { name: "Save login" }));
    const msg = await screen.findByText(/not a readable OpenSSH\/PEM private key/);
    expect(msg.className).toContain("cfg-bad");
  });

  it("shows no form to a reader who cannot change it", async () => {
    configBackupLogin.mockResolvedValue({ ...NONE, scope: "platform", can_edit: false });
    render(<BackupLogin />);
    expect(await screen.findByText(/Only the platform administrator can change/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Save login" })).toBeNull();
    expect(screen.queryByLabelText("Password")).toBeNull();
  });

  it("summarises every source in plain words", () => {
    expect(loginSummary({ ...NONE, effective: "platform" }).text).toMatch(/platform default device login/);
    expect(loginSummary({ ...NONE, effective: "install" }).text).toMatch(/temporary login set by Correlix support/);
    expect(loginSummary({ ...SET, scope: "platform", effective: "platform" }).text).toMatch(/This is the platform default/);
    expect(loginSummary(NONE).ok).toBe(false);
  });
});
