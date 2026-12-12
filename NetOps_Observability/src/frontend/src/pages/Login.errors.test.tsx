// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Login.errors.test.tsx — what a FAILED sign-in looks and sounds like
// (owner, 2026-12-12: "better looking UI error output when admin password is
// wrong").
//
// Before: the form printed the thrown message minus "401 Unauthorized: ", so
// the operator read the raw envelope `{"error":"invalid username or
// password"}`. Now every refusal the auth doors really send is a titled alert
// with one helpful line (loginFailure.ts), and these tests pin, per class:
//   - the wording (plain, no status line, no JSON, no HTML);
//   - the accessibility contract: role="alert", the refused fields marked
//     aria-invalid and pointing at the alert, focus back in an EMPTY password
//     field — and BOTH fields marked, so the UI never says which part was wrong;
//   - Caps Lock, read from KeyboardEvent.getModifierState, shown live and
//     folded into the refusal.
//
// The fetch layer is stubbed (not the api module), so request()'s real error
// shapes — including the 429 Retry-After — are what the classifier sees.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import Login from "./Login";

const type = (el: HTMLElement, value: string) => fireEvent.change(el, { target: { value } });

const json = (body: unknown, status: number, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });

type Handler = (url: string, init?: RequestInit) => Promise<Response>;

function stubAuth(login: Handler, mfa?: Handler) {
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    if (url.startsWith("/api/auth/locator")) return json({ locator: null }, 200);
    if (url.startsWith("/api/auth/methods")) {
      return json({
        local: true,
        ldap: { enabled: false, name: "LDAP" },
        tacacs: { enabled: false, name: "TACACS+" },
        sso: { enabled: false, providers: [] },
      }, 200);
    }
    if (url.startsWith("/api/auth/mfa/login") && mfa) return mfa(url, init);
    if (url.startsWith("/api/auth/login")) return login(url, init);
    return json({}, 200);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

/** A key event whose getModifierState reports Caps Lock as the OS would.
 *  jsdom ignores the modifierCapsLock init flag, so the method is pinned. */
function capsKey(el: HTMLElement, type: "keydown" | "keyup", on: boolean) {
  const ev = new KeyboardEvent(type, { key: on ? "A" : "a", bubbles: true });
  Object.defineProperty(ev, "getModifierState", { value: (k: string) => k === "CapsLock" && on });
  fireEvent(el, ev);
}

async function signIn(user = "admin", pw = "Wr0ng-pass") {
  type(await screen.findByLabelText("Username"), user);
  type(screen.getByLabelText("Password"), pw);
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

const invalid = () => json({ error: "invalid username or password" }, 401);

beforeEach(() => { localStorage.clear(); sessionStorage.clear(); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

/** Nothing an operator reads may be a status line, an envelope or a page. */
function expectPlain(text: string) {
  expect(text).not.toMatch(/\b[1-5]\d\d\b/);
  expect(text).not.toContain("{");
  expect(text).not.toMatch(/<\/?[a-z]/i);
  expect(text).not.toMatch(/Unauthorized|Too Many Requests|Bad Gateway|Internal Server Error/);
}

describe("wrong credentials", () => {
  it("shows a titled alert, clears and refocuses the password, marks both fields", async () => {
    stubAuth(async () => invalid());
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("That username and password don't match");
    expect(alert.textContent).toContain("Check both and try again — passwords are case-sensitive.");
    expectPlain(alert.textContent ?? "");
    expect(alert.getAttribute("aria-live")).toBe("assertive");
    expect(alert.getAttribute("aria-atomic")).toBe("true");
    expect(alert.getAttribute("data-kind")).toBe("credentials");
    // The glyph is decorative beside the words.
    expect(alert.querySelector(".login-alert-icon")?.getAttribute("aria-hidden")).toBe("true");

    const pw = screen.getByLabelText("Password") as HTMLInputElement;
    const user = screen.getByLabelText("Username") as HTMLInputElement;
    await waitFor(() => expect(document.activeElement).toBe(pw));
    expect(pw.value).toBe("");
    expect(user.value).toBe("admin"); // retyping the name is busywork
    // BOTH fields: marking only the password would say the username was right.
    for (const el of [pw, user]) {
      expect(el.getAttribute("aria-invalid")).toBe("true");
      expect(el.getAttribute("aria-describedby")).toContain(alert.id);
    }
  });

  it("says exactly the same thing for an unknown username — no enumeration", async () => {
    // The backend sends the same sentence for both (auth.go localLoginRefusal);
    // the UI must not invent a difference.
    stubAuth(async () => invalid());
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn("admin", "wrong");
    const first = (await screen.findByRole("alert")).textContent;
    cleanup();

    stubAuth(async () => invalid());
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn("no-such-user", "whatever");
    const second = (await screen.findByRole("alert")).textContent;

    expect(second).toBe(first);
    expect(second).not.toMatch(/not found|no such|unknown user|wrong password|incorrect password/i);
  });

  it("passes on the URL-scoped sign-in-address hint as a second line", async () => {
    stubAuth(async () => json({
      error: "invalid username or password — if your organisation has its own sign-in address, use that",
    }, 401));
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("That username and password don't match");
    expect(alert.textContent).toContain("If your organisation has its own sign-in address, use that instead.");
  });

  it("un-marks the fields as soon as the operator types again", async () => {
    stubAuth(async () => invalid());
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    await screen.findByRole("alert");
    const pw = screen.getByLabelText("Password");
    type(pw, "n");
    expect(pw.getAttribute("aria-invalid")).toBeNull();
    expect(screen.getByLabelText("Username").getAttribute("aria-invalid")).toBeNull();
  });

  it("announces a repeated failure again (the alert is a fresh node)", async () => {
    stubAuth(async () => invalid());
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    const first = await screen.findByRole("alert");

    type(screen.getByLabelText("Password"), "again-wrong");
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByRole("alert")).not.toBe(first));
    expect(screen.getAllByRole("alert")).toHaveLength(1);
  });
});

describe("Caps Lock", () => {
  it("is shown live under the password field and folded into the refusal", async () => {
    stubAuth(async () => invalid());
    render(<Login onLoggedIn={vi.fn()} />);
    type(await screen.findByLabelText("Username"), "admin");
    const pw = screen.getByLabelText("Password");
    type(pw, "PASSWORD");
    capsKey(pw, "keyup", true);

    const hint = await screen.findByText("Caps Lock is on");
    expect(pw.getAttribute("aria-describedby")).toContain(hint.id);

    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("That username and password don't match");
    expect(alert.textContent).toContain("Caps Lock is on. Passwords are case-sensitive");
  });

  it("disappears when Caps Lock is released", async () => {
    stubAuth(async () => invalid());
    render(<Login onLoggedIn={vi.fn()} />);
    const pw = await screen.findByLabelText("Password");
    capsKey(pw, "keydown", true);
    expect(await screen.findByText("Caps Lock is on")).toBeTruthy();
    capsKey(pw, "keyup", false);
    await waitFor(() => expect(screen.queryByText("Caps Lock is on")).toBeNull());
  });
});

describe("refusals that are not the credentials", () => {
  it("lockout (429): says how long, keeps the password, marks nothing invalid", async () => {
    stubAuth(async () => json(
      { error: "account temporarily locked due to failed sign-ins; try again later" }, 429, { "Retry-After": "300" }));
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();

    const alert = await screen.findByRole("alert");
    expect(alert.getAttribute("data-kind")).toBe("locked");
    expect(alert.textContent).toContain("Sign-in is paused after too many attempts");
    expect(alert.textContent).toContain("Try again in about 5 minutes");
    expect(alert.textContent).toContain("administrator to unlock");
    expectPlain(alert.textContent ?? "");
    const pw = screen.getByLabelText("Password") as HTMLInputElement;
    expect(pw.value).toBe("Wr0ng-pass");
    expect(pw.getAttribute("aria-invalid")).toBeNull();
  });

  it("failed-login pressure (429) is a short pause, not a lockout", async () => {
    stubAuth(async () => json(
      { error: "sign-in temporarily unavailable due to failed-login pressure; try again shortly" }, 429, { "Retry-After": "60" }));
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    const alert = await screen.findByRole("alert");
    expect(alert.getAttribute("data-kind")).toBe("throttled");
    expect(alert.textContent).toContain("Sign-in is paused for a moment");
  });

  it("server unreachable (fetch rejects): says so, keeps what was typed", async () => {
    stubAuth(async () => { throw new TypeError("Failed to fetch"); });
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    const alert = await screen.findByRole("alert");
    expect(alert.getAttribute("data-kind")).toBe("unreachable");
    expect(alert.textContent).toContain("Can't reach Correlix");
    expect((screen.getByLabelText("Password") as HTMLInputElement).value).toBe("Wr0ng-pass");
  });

  it("a proxy's 502 HTML page reads as unreachable, never as markup", async () => {
    stubAuth(async () => new Response("<html><body><h1>502 Bad Gateway</h1></body></html>", {
      status: 502, statusText: "Bad Gateway", headers: { "Content-Type": "text/html" },
    }));
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    const alert = await screen.findByRole("alert");
    expect(alert.getAttribute("data-kind")).toBe("unreachable");
    expectPlain(alert.textContent ?? "");
  });

  it("a 500 is a server problem, not the operator's", async () => {
    stubAuth(async () => json({ error: "sign-in could not be completed" }, 500));
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    const alert = await screen.findByRole("alert");
    expect(alert.getAttribute("data-kind")).toBe("server");
    expect(alert.textContent).toContain("Sign-in couldn't be completed");
    expect(screen.getByLabelText("Password").getAttribute("aria-invalid")).toBeNull();
  });

  it("a disabled account and a suspended organisation are named as blocks", async () => {
    stubAuth(async () => json({ error: "account disabled" }, 401));
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    let alert = await screen.findByRole("alert");
    expect(alert.getAttribute("data-kind")).toBe("blocked");
    expect(alert.textContent).toContain("This account can't sign in");
    cleanup();

    stubAuth(async () => json({ error: "tenant suspended" }, 403));
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn();
    alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Your organisation's access is suspended");
  });
});

describe("the two-step verification code", () => {
  it("a wrong code: titled alert, code cleared and refocused, field marked", async () => {
    stubAuth(
      async () => json({ mfa_required: true, mfa_token: "chal" }, 200),
      async () => json({ error: "invalid authentication code" }, 401),
    );
    render(<Login onLoggedIn={vi.fn()} />);
    await signIn("admin", "Right-pass");

    const code = await screen.findByLabelText("Authentication code") as HTMLInputElement;
    type(code, "123456");
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("That code didn't work");
    expectPlain(alert.textContent ?? "");
    await waitFor(() => expect(document.activeElement).toBe(code));
    expect(code.value).toBe("");
    expect(code.getAttribute("aria-invalid")).toBe("true");
    expect(code.getAttribute("aria-describedby")).toBe(alert.id);
  });
});

describe("single sign-on", () => {
  it("an error stashed by the SSO callback is shown as a titled alert", async () => {
    sessionStorage.setItem("netops_sso_error", "identity provider refused the request");
    stubAuth(async () => invalid());
    render(<Login onLoggedIn={vi.fn()} />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Single sign-on didn't complete");
    expect(alert.textContent).toContain("Identity provider refused the request.");
  });
});
