// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// loginFailure.test.ts — the classifier alone, against the exact strings the
// auth doors send (auth.go, mfa.go, ldap_wiring.go, tacacs_wiring.go). The
// rendered behaviour is Login.errors.test.tsx.

import { describe, expect, it } from "vitest";
import { RateLimitedError, ServiceBusyError } from "../services/api";
import { BUSY_DETAIL, CREDENTIALS_TITLE, classifyLoginError, parseApiError, sentence } from "./loginFailure";

const thrown = (status: number, statusText: string, body: unknown) =>
  new Error(`${status} ${statusText}: ${typeof body === "string" ? body : JSON.stringify(body)}`);

describe("parseApiError", () => {
  it("recovers status and the envelope's sentence", () => {
    expect(parseApiError(thrown(401, "Unauthorized", { error: "invalid username or password" })))
      .toEqual({ status: 401, message: "invalid username or password" });
  });
  it("copes with the empty statusText HTTP/2 gives", () => {
    expect(parseApiError(new Error('429 : {"error":"x"}'))).toEqual({ status: 429, message: "x" });
  });
  it("drops a proxy's HTML page", () => {
    expect(parseApiError(thrown(502, "Bad Gateway", "<html><body>bad</body></html>")).message).toBe("");
  });
  it("leaves a non-HTTP error as its message", () => {
    expect(parseApiError(new Error("boom"))).toEqual({ status: null, message: "Boom." });
  });
});

describe("classifyLoginError", () => {
  const cases: [string, Error, string][] = [
    ["credentials", thrown(401, "Unauthorized", { error: "invalid username or password" }), "credentials"],
    ["ldap credentials", thrown(401, "Unauthorized", { error: "invalid username or password" }), "credentials"],
    ["disabled", thrown(401, "Unauthorized", { error: "account disabled" }), "blocked"],
    ["mfa account unavailable", thrown(401, "Unauthorized", { error: "account unavailable" }), "blocked"],
    ["mfa code", thrown(401, "Unauthorized", { error: "invalid authentication code" }), "code"],
    ["mfa expired", thrown(401, "Unauthorized", { error: "invalid or expired MFA challenge — sign in again" }), "expired"],
    ["suspended", thrown(403, "Forbidden", { error: "tenant suspended" }), "blocked"],
    ["policy", thrown(403, "Forbidden", { error: "account expired; contact your administrator" }), "blocked"],
    ["not configured", thrown(404, "Not Found", { error: "ldap authentication not configured" }), "method"],
    ["tacacs down", thrown(502, "Bad Gateway", { error: "tacacs authentication unavailable" }), "directory"],
    ["proxy 502", thrown(502, "Bad Gateway", "<html></html>"), "unreachable"],
    ["proxy 504", thrown(504, "Gateway Timeout", ""), "unreachable"],
    ["500", thrown(500, "Internal Server Error", { error: "store write failed" }), "server"],
    ["network", new TypeError("Failed to fetch"), "unreachable"],
  ];
  it.each(cases)("%s", (_name, err, kind) => {
    const f = classifyLoginError(err);
    expect(f.kind).toBe(kind);
    expect(f.title).not.toMatch(/\d{3}|[{}<>]/);
    expect(f.detail).not.toMatch(/[{}<>]/);
  });

  it("never echoes an unrecognised 401 on the password step", () => {
    const f = classifyLoginError(thrown(401, "Unauthorized", { error: "user rao not found in tenant x" }));
    expect(f.kind).toBe("credentials");
    expect(f.title).toBe(CREDENTIALS_TITLE);
    expect(`${f.title} ${f.detail}`).not.toContain("not found");
  });

  it("an unrecognised 401 on the MFA step is about the code", () => {
    expect(classifyLoginError(thrown(401, "Unauthorized", { error: "nope" }), { step: "mfa" }).kind).toBe("code");
  });

  it("a lockout states its duration from the uncapped Retry-After", () => {
    const msg = '429 Too Many Requests: {"error":"account temporarily locked due to failed sign-ins; try again later"}';
    expect(classifyLoginError(new RateLimitedError(msg, 900)).detail).toContain("about 15 minutes");
    expect(classifyLoginError(new RateLimitedError(msg, 61)).detail).toContain("about a minute");
    expect(classifyLoginError(new RateLimitedError(msg, 7200)).detail).toContain("about 2 hours");
    expect(classifyLoginError(new RateLimitedError(msg, null)).detail).toContain("Try again later");
  });

  it("busy keeps tracker 322's sentence", () => {
    const f = classifyLoginError(new ServiceBusyError('503 Service Unavailable: {"error":"busy"}', 3));
    expect(f.kind).toBe("busy");
    expect(f.detail).toBe(BUSY_DETAIL);
  });

  it("caps lock changes the helpful line, not the title", () => {
    const err = thrown(401, "Unauthorized", { error: "invalid username or password" });
    const off = classifyLoginError(err);
    const on = classifyLoginError(err, { capsLock: true });
    expect(on.title).toBe(off.title);
    expect(on.detail).toContain("Caps Lock is on");
    expect(off.detail).not.toContain("Caps Lock");
  });
});

describe("sentence", () => {
  it("capitalises and terminates", () => {
    expect(sentence("account expired")).toBe("Account expired.");
    expect(sentence("Done!")).toBe("Done!");
    expect(sentence("  ")).toBe("");
  });
});
