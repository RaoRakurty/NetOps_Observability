// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TerminalWorkspace.test.tsx — the console around the sessions: each Connect
// request opens a tab; tabs and panes split and close, disposing their
// sessions; the workspace shortcuts work and Tab is left to the device; a
// multi-line paste is confirmed first; preferences persist and never hold a
// credential; the status bar says the state in words.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, act, within } from "@testing-library/react";
import TerminalWorkspace from "./TerminalWorkspace";
import type { SessionDeps, TerminalLike } from "./session";
import { TerminalSession } from "./session";
import { fmtDuration, phaseWord, shortServer } from "./panels";
import { themeById } from "./themes";
import { DEFAULT_PREFS, needsPasteConfirm, normalisePrefs, normaliseSnippets, pasteLines, DEFAULT_SNIPPETS, MAX_SNIPPETS } from "./prefs";

const term = (): TerminalLike => ({
  cols: 80, rows: 24, options: {},
  open: vi.fn(), write: vi.fn(), writeln: vi.fn(), paste: vi.fn(), focus: vi.fn(), clear: vi.fn(),
  getSelection: () => "", hasSelection: () => false,
  onData: () => ({ dispose: vi.fn() }), onSelectionChange: () => ({ dispose: vi.fn() }),
  loadAddon: vi.fn(), dispose: vi.fn(),
});
const deps: SessionDeps = {
  getTicket: async () => ({ ticket: "t" }),
  openSocket: () => ({ send: vi.fn(), close: vi.fn(), readyState: 0 }) as unknown as WebSocket,
  createTerminal: term,
};
const dev = (id: string) => ({ id, name: id.toUpperCase(), address: "10.0.0.1" });

afterEach(() => { cleanup(); localStorage.clear(); vi.restoreAllMocks(); });
beforeEach(() => localStorage.clear());

describe("TerminalWorkspace — tabs and panes", () => {
  it("each Connect request opens a tab; the first shows the sign-in card", () => {
    const { rerender } = render(<TerminalWorkspace request={{ device: dev("r1"), nonce: 1 }} deps={deps} onClose={vi.fn()} />);
    expect(screen.getAllByTestId("terminal-tab")).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Connect" })).toBeTruthy();
    rerender(<TerminalWorkspace request={{ device: dev("r2"), nonce: 2 }} deps={deps} onClose={vi.fn()} />);
    const tabs = screen.getAllByTestId("terminal-tab");
    expect(tabs).toHaveLength(2);
    expect(tabs[1]).toHaveAttribute("aria-selected", "true");
    expect(tabs[1]).toHaveTextContent("R2");
    // The same request (no new nonce) opens nothing.
    rerender(<TerminalWorkspace request={{ device: dev("r2"), nonce: 2 }} deps={deps} onClose={vi.fn()} />);
    expect(screen.getAllByTestId("terminal-tab")).toHaveLength(2);
  });

  it("split adds a second pane; closing the tab disposes both sessions", () => {
    const disposed = vi.spyOn(TerminalSession.prototype, "dispose");
    const onClose = vi.fn();
    render(<TerminalWorkspace request={{ device: dev("r1"), nonce: 1 }} deps={deps} onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "Split side by side" }));
    expect(screen.getAllByTestId("terminal-pane")).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Close R1" }));
    expect(disposed).toHaveBeenCalledTimes(2);
  });

  it("closing the last tab closes the console", async () => {
    vi.useFakeTimers();
    const onClose = vi.fn();
    render(<TerminalWorkspace request={{ device: dev("r1"), nonce: 1 }} deps={deps} onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "Close R1" }));
    act(() => { vi.runAllTimers(); });
    expect(onClose).toHaveBeenCalled();
    vi.useRealTimers();
  });

  it("unmounting disposes every session", () => {
    const disposed = vi.spyOn(TerminalSession.prototype, "dispose");
    const { unmount } = render(<TerminalWorkspace request={{ device: dev("r1"), nonce: 1 }} deps={deps} onClose={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "New tab" }));
    unmount();
    expect(disposed).toHaveBeenCalledTimes(2);
  });
});

describe("TerminalWorkspace — shortcuts", () => {
  it("Ctrl+Shift+T opens a tab, Ctrl+Tab switches, Ctrl+Shift+F finds; plain Tab is left alone", () => {
    render(<TerminalWorkspace request={{ device: dev("r1"), nonce: 1 }} deps={deps} onClose={vi.fn()} />);
    const ws = screen.getByTestId("terminal-workspace");
    fireEvent.keyDown(ws, { key: "T", ctrlKey: true, shiftKey: true });
    expect(screen.getAllByTestId("terminal-tab")).toHaveLength(2);
    fireEvent.keyDown(ws, { key: "Tab", ctrlKey: true });
    expect(screen.getAllByTestId("terminal-tab")[0]).toHaveAttribute("aria-selected", "true");
    const plainTab = new KeyboardEvent("keydown", { key: "Tab", bubbles: true, cancelable: true });
    ws.dispatchEvent(plainTab);
    expect(plainTab.defaultPrevented).toBe(false); // tab completion reaches the device
    fireEvent.keyDown(ws, { key: "F", ctrlKey: true, shiftKey: true });
    expect(screen.getByTestId("terminal-search")).toBeTruthy();
  });

  it("Ctrl+= and Ctrl+- change the text size, within bounds, and persist", () => {
    render(<TerminalWorkspace request={{ device: dev("r1"), nonce: 1 }} deps={deps} onClose={vi.fn()} />);
    const ws = screen.getByTestId("terminal-workspace");
    for (let i = 0; i < 10; i++) fireEvent.keyDown(ws, { key: "=", ctrlKey: true });
    expect(JSON.parse(localStorage.getItem("correlix.terminal.prefs.v1")!).fontSize).toBe(18);
    fireEvent.keyDown(ws, { key: "-", ctrlKey: true });
    expect(JSON.parse(localStorage.getItem("correlix.terminal.prefs.v1")!).fontSize).toBe(17);
  });
});

describe("TerminalWorkspace — a login typed earlier in the session", () => {
  const request = { device: dev("r1"), nonce: 1 };

  it("connects with it without sending or asking for a password", async () => {
    const connect = vi.spyOn(TerminalSession.prototype, "connect").mockResolvedValue();
    const kept = { ...deps, keptLogin: vi.fn(async () => ({ once_per_session: true, username: "noc" })) };
    render(<TerminalWorkspace request={request} deps={kept} onClose={vi.fn()} />);
    expect((await screen.findByTestId("terminal-kept-login")).textContent).toContain("Signs in as noc");
    expect(screen.queryByLabelText("Username")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    await vi.waitFor(() => expect(connect).toHaveBeenCalledTimes(1));
    expect(connect.mock.calls[0][0]).toEqual({ username: "", password: "", key: "", passphrase: "", port: 22, useSession: true });
  });

  it("forgets it when the user wants another login, and says how long that one is kept", async () => {
    const forgetLogin = vi.fn(async () => ({ once_per_session: true }));
    render(<TerminalWorkspace request={request} onClose={vi.fn()}
      deps={{ ...deps, keptLogin: async () => ({ once_per_session: true, username: "noc" }), forgetLogin }} />);
    fireEvent.click(await screen.findByRole("button", { name: "Use another login" }));
    expect(forgetLogin).toHaveBeenCalledWith("r1");
    expect(screen.getByLabelText("Username")).toBeTruthy();
    expect(screen.getByText("Kept in memory until you sign out. Never stored.")).toBeTruthy();
  });

  it("uses the Correlix sign-in, and another login once without giving it up", async () => {
    const forgetLogin = vi.fn(async () => ({ once_per_session: false }));
    render(<TerminalWorkspace request={request} onClose={vi.fn()}
      deps={{ ...deps, keptLogin: async () => ({ once_per_session: false, username: "anna", correlix: true }), forgetLogin }} />);
    expect((await screen.findByTestId("terminal-kept-login")).textContent).toContain("Signs in as anna, your Correlix sign-in.");
    fireEvent.click(screen.getByRole("button", { name: "Use another login" }));
    expect(screen.getByLabelText("Username")).toBeTruthy();
    expect(forgetLogin).not.toHaveBeenCalled();
  });

  it("says why the Correlix sign-in is not used", async () => {
    render(<TerminalWorkspace request={request} onClose={vi.fn()}
      deps={{ ...deps, keptLogin: async () => ({ once_per_session: false, reason: "an administrator has not confirmed this device's fingerprint" }) }} />);
    expect(await screen.findByText("An administrator has not confirmed this device's fingerprint.")).toBeTruthy();
    expect(screen.getByLabelText("Username")).toBeTruthy();
  });

  it("asks when that cannot be looked up", async () => {
    render(<TerminalWorkspace request={request} onClose={vi.fn()} deps={{ ...deps, keptLogin: async () => { throw new Error("503"); } }} />);
    expect(await screen.findByLabelText("Username")).toBeTruthy();
  });
});

describe("TerminalWorkspace — settings, snippets, storage", () => {
  it("a theme choice persists, and storage never holds a credential", () => {
    render(<TerminalWorkspace request={{ device: dev("r1"), nonce: 1 }} deps={deps} onClose={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("Password", { selector: "input" }), { target: { value: "hunter2" } });
    fireEvent.click(screen.getByRole("button", { name: "Terminal settings" }));
    fireEvent.click(within(screen.getByTestId("terminal-settings")).getByRole("radio", { name: /Tokyo Night/ }));
    expect(JSON.parse(localStorage.getItem("correlix.terminal.prefs.v1")!).theme).toBe("tokyo-night");
    // The console's own surface follows the theme at once.
    expect(screen.getByTestId("terminal-workspace").style.getPropertyValue("--ct-bg")).toBe(themeById("tokyo-night").chrome.bg);
    const all = Object.keys(localStorage).map((k) => localStorage.getItem(k) ?? "").join("\n");
    expect(all).not.toContain("hunter2");
  });

  it("a new snippet is kept per browser", () => {
    render(<TerminalWorkspace request={{ device: dev("r1"), nonce: 1 }} deps={deps} onClose={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "Snippets" }));
    const pop = screen.getByTestId("terminal-snippets");
    fireEvent.click(within(pop).getByRole("button", { name: /New snippet/ }));
    fireEvent.change(within(pop).getByLabelText("Snippet name"), { target: { value: "OSPF" } });
    fireEvent.change(within(pop).getByLabelText("Command"), { target: { value: "show ip ospf neighbor" } });
    fireEvent.click(within(pop).getByRole("button", { name: "Add" }));
    const saved = JSON.parse(localStorage.getItem("correlix.terminal.snippets.v1")!);
    expect(saved.at(-1)).toMatchObject({ name: "OSPF", command: "show ip ospf neighbor" });
  });
});

describe("terminal helpers", () => {
  it("prefs are validated and clamped; junk falls back to defaults", () => {
    expect(normalisePrefs(undefined)).toEqual(DEFAULT_PREFS);
    expect(normalisePrefs({ fontSize: 99, theme: "nope", cursorStyle: "x", scrollback: 5, lineHeight: 9 }))
      .toMatchObject({ fontSize: 18, theme: DEFAULT_PREFS.theme, cursorStyle: "block", scrollback: 1000, lineHeight: 1.6 });
  });
  it("snippets are validated and capped", () => {
    expect(normaliseSnippets("junk")).toEqual(DEFAULT_SNIPPETS);
    const many = Array.from({ length: 150 }, (_, i) => ({ id: `s${i}`, name: `n${i}`, command: "x" }));
    expect(normaliseSnippets(many)).toHaveLength(MAX_SNIPPETS);
    expect(normaliseSnippets([{ id: "a", name: " ", command: "x" }, { id: 1 }])).toEqual([]);
  });
  it("paste protection: any newline asks; lines are counted as an operator reads them", () => {
    expect(needsPasteConfirm("show clock", DEFAULT_PREFS)).toBe(false);
    expect(needsPasteConfirm("show clock\n", DEFAULT_PREFS)).toBe(true);
    expect(needsPasteConfirm("a\nb", { pasteProtection: false })).toBe(false);
    expect(pasteLines("a\nb\nc")).toBe(3);
    expect(pasteLines("a\r\nb\r\n")).toBe(2);
    expect(pasteLines("")).toBe(0);
  });
  it("status words, durations and server banners read cleanly", () => {
    expect(phaseWord({ phase: "open", openedAt: 1 })).toBe("Connected");
    expect(phaseWord({ phase: "error", openedAt: null })).toBe("Failed");
    expect(phaseWord({ phase: "error", openedAt: 5 })).toBe("Disconnected");
    expect(fmtDuration(7_000)).toBe("0:07");
    expect(fmtDuration(3_729_000)).toBe("1:02:09");
    expect(shortServer("SSH-2.0-Cisco-1.25")).toBe("Cisco-1.25");
    expect(shortServer(null)).toBeNull();
  });
});
