// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { DeviceLoginAnswer } from "../services/api";
import { DeviceLoginNeededError, parseDeviceLoginNeeded } from "../services/deviceLogin";
import { useDeviceLogin } from "./DeviceLoginPrompt";

afterEach(cleanup);

const done = vi.fn();
function Page({ start }: { start: (l: DeviceLoginAnswer) => Promise<string> }) {
  const { withLogin, prompt } = useDeviceLogin("Verify without it");
  return <>{prompt}<button onClick={() => { withLogin(start).then(done, done); }}>Go</button></>;
}
const go = (start: (l: DeviceLoginAnswer) => Promise<string>) => {
  done.mockReset();
  render(<Page start={start} />);
  fireEvent.click(screen.getByText("Go"));
};
const asksOnce = (kept = false) => vi.fn<(l: DeviceLoginAnswer) => Promise<string>>()
  .mockRejectedValueOnce(new DeviceLoginNeededError("enter your login", kept)).mockResolvedValue("started");

describe("useDeviceLogin", () => {
  it("asks nothing when the server has a login", async () => {
    const start = vi.fn(async () => "started");
    go(start);
    await waitFor(() => expect(done).toHaveBeenCalledWith("started"));
    expect(start).toHaveBeenCalledWith({});
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("sends the same action again with what was typed, and closes", async () => {
    const start = asksOnce();
    go(start);
    expect(await screen.findByRole("dialog", { name: "Device login" })).toBeTruthy();
    expect(screen.getByText("Used for this action only. Never stored.")).toBeTruthy();
    const send = screen.getByRole("button", { name: "Sign in" }) as HTMLButtonElement;
    fireEvent.change(screen.getByLabelText("Device username"), { target: { value: " noc " } });
    expect(send.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Device password"), { target: { value: " pw " } });
    fireEvent.click(send);
    await waitFor(() => expect(done).toHaveBeenCalledWith("started"));
    expect(start).toHaveBeenLastCalledWith({ login: { username: "noc", password: " pw " } });
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("takes a private key, and drops a password typed before choosing it", async () => {
    const start = asksOnce(true);
    go(start);
    fireEvent.change(await screen.findByLabelText("Device password"), { target: { value: "pw" } });
    expect(screen.getByText("Kept in memory until you sign out, for confirmed devices only. Never stored.")).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: "Private key" }));
    fireEvent.change(screen.getByLabelText("Device username"), { target: { value: "noc" } });
    fireEvent.change(screen.getByLabelText("Private key", { selector: "textarea" }), { target: { value: "KEY" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(start).toHaveBeenLastCalledWith({ login: { username: "noc", key: "KEY" } }));
  });

  it("can go on without signing in", async () => {
    const start = asksOnce();
    go(start);
    fireEvent.click(await screen.findByRole("button", { name: "Verify without it" }));
    await waitFor(() => expect(start).toHaveBeenLastCalledWith({ without_login: true }));
  });

  it("starts nothing when the prompt is closed", async () => {
    const start = asksOnce();
    go(start);
    fireEvent.click(await screen.findByRole("button", { name: "Close" }));
    await waitFor(() => expect(done).toHaveBeenCalledWith(undefined));
    expect(start).toHaveBeenCalledTimes(1);
  });

  it("leaves every other error to the page", async () => {
    go(vi.fn(async () => { throw new Error("409 Conflict: busy"); }));
    await waitFor(() => expect(done.mock.calls[0][0]).toBeInstanceOf(Error));
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("parseDeviceLoginNeeded", () => {
  it("reads only the server's own code", () => {
    expect(parseDeviceLoginNeeded('{"code":"DEVICE_LOGIN_REQUIRED","error":"e","login_kept":true}')).toMatchObject({ message: "e", kept: true });
    for (const other of ['{"error":"busy"}', "null", "<html>", ""]) expect(parseDeviceLoginNeeded(other)).toBeNull();
  });
});
