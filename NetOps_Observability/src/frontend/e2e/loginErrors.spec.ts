// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Sign-in failure alert (owner, 2026-12-12: "better looking UI error output
// when admin password is wrong"). Drives the real login page in a browser with
// the auth doors mocked at the network boundary, in BOTH appearances, and
// checks what jsdom cannot: the alert is actually painted with the scene's
// tone tokens, the entrance animation is dropped under reduced motion, and
// focus really lands in the emptied password field.
//
// Screenshots go to LOGIN_SHOTS_DIR when it is set (never committed). Nothing
// is written otherwise.

import { test, expect, type Page, type Route } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { join } from "node:path";

const SHOTS = process.env.LOGIN_SHOTS_DIR ?? "";

type LoginAnswer = { status: number; body: unknown; headers?: Record<string, string> };

async function mockAuth(page: Page, answer: LoginAnswer, scene: "dark" | "light") {
  await page.addInitScript((s) => {
    localStorage.removeItem("netops_token");
    localStorage.setItem("netops.theme", s);
  }, scene);
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const p = new URL(route.request().url()).pathname;
    const json = (b: unknown, status = 200, headers: Record<string, string> = {}) =>
      route.fulfill({ status, contentType: "application/json", headers, body: JSON.stringify(b) });
    if (p === "/api/auth/methods") {
      return json({
        local: true,
        ldap: { enabled: false, name: "LDAP" },
        tacacs: { enabled: false, name: "TACACS+" },
        sso: { enabled: false, providers: [] },
      });
    }
    if (p === "/api/auth/locator") return json({ locator: null });
    if (p === "/api/auth/login") return json(answer.body, answer.status, answer.headers ?? {});
    if (p.startsWith("/api/auth/me")) return json({ error: "please sign in" }, 401);
    return json({});
  });
}

async function shot(page: Page, name: string) {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await page.locator(".login-card").screenshot({ path: join(SHOTS, `${name}.png`) });
  await page.screenshot({ path: join(SHOTS, `${name}-page.png`) });
}

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByLabel("Username", { exact: true }).fill("admin");
  await page.getByLabel("Password", { exact: true }).fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
}

for (const scene of ["dark", "light"] as const) {
  test(`wrong password, ${scene}: titled alert, emptied + focused password, both fields marked`, async ({ page }) => {
    await mockAuth(page, { status: 401, body: { error: "invalid username or password" } }, scene);
    await signIn(page);

    const alert = page.getByRole("alert");
    await expect(alert).toContainText("That username and password don't match");
    await expect(alert).not.toContainText("{");
    const pw = page.getByLabel("Password", { exact: true });
    await expect(pw).toBeFocused();
    await expect(pw).toHaveValue("");
    await expect(pw).toHaveAttribute("aria-invalid", "true");
    await expect(page.getByLabel("Username", { exact: true })).toHaveAttribute("aria-invalid", "true");
    await expect(page.getByLabel("Username", { exact: true })).toHaveValue("admin");

    // Painted with the scene's tone, not transparent — the tokens resolved.
    const bg = await alert.evaluate((el) => getComputedStyle(el).backgroundColor);
    expect(bg).not.toBe("rgba(0, 0, 0, 0)");
    const title = alert.locator(".login-alert-title");
    expect(parseFloat(await title.evaluate((el) => getComputedStyle(el).fontSize))).toBeGreaterThanOrEqual(14);
    expect(parseFloat(await alert.locator(".login-alert-detail").first().evaluate((el) => getComputedStyle(el).fontSize))).toBeGreaterThanOrEqual(14);

    // Let the 220 ms entrance settle before the picture.
    await page.waitForTimeout(400);
    await shot(page, `login-error-credentials-${scene}`);
  });

  test(`account lockout, ${scene}: a warning tone that says how long`, async ({ page }) => {
    await mockAuth(page, {
      status: 429,
      body: { error: "account temporarily locked due to failed sign-ins; try again later" },
      headers: { "Retry-After": "300" },
    }, scene);
    await signIn(page);
    const alert = page.getByRole("alert");
    await expect(alert).toContainText("Sign-in is paused after too many attempts");
    await expect(alert).toContainText("about 5 minutes");
    await expect(alert).toHaveClass(/login-alert--warn/);
    await page.waitForTimeout(400);
    await shot(page, `login-error-locked-${scene}`);
  });
}

test("server unreachable: says so in plain language", async ({ page }) => {
  await mockAuth(page, { status: 502, body: "<html>502 Bad Gateway</html>" }, "dark");
  await signIn(page);
  const alert = page.getByRole("alert");
  await expect(alert).toContainText("Can't reach Correlix");
  await expect(alert).not.toContainText("502");
  await page.waitForTimeout(400);
  await shot(page, "login-error-unreachable-dark");
});

test("Caps Lock: the live hint appears from the real key event", async ({ page }) => {
  await mockAuth(page, { status: 401, body: { error: "invalid username or password" } }, "light");
  await page.goto("/");
  const pw = page.getByLabel("Password", { exact: true });
  await pw.click();
  // Chromium reports CapsLock through getModifierState on a dispatched event
  // whose init dict sets modifierCapsLock.
  await pw.evaluate((el) => {
    el.dispatchEvent(new KeyboardEvent("keyup", { key: "A", bubbles: true, modifierCapsLock: true } as KeyboardEventInit));
  });
  await expect(page.getByText("Caps Lock is on")).toBeVisible();
  await shot(page, "login-capslock-light");
});

test.describe("reduced motion", () => {
  test.use({ contextOptions: { reducedMotion: "reduce" } });
  test("the alert appears without an entrance animation", async ({ page }) => {
    await mockAuth(page, { status: 401, body: { error: "invalid username or password" } }, "dark");
    await signIn(page);
    const alert = page.getByRole("alert");
    await expect(alert).toBeVisible();
    const name = await alert.evaluate((el) => getComputedStyle(el).animationName);
    expect(name).toBe("none");
  });
});
