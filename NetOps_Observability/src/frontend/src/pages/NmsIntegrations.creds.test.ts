// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, expect, it } from "vitest";
import { credsValid } from "./NmsIntegrations";

describe("the credentials of Versa Director", () => {
  const user = { username: "u", password: "p" };
  it("takes a user, and a user with an OAuth client", () => {
    expect(credsValid("versa_director", user)).toBe(true);
    expect(credsValid("versa_director", { ...user, client_id: "c", client_secret: "s" })).toBe(true);
  });
  it("refuses a client without a user, and half a client", () => {
    expect(credsValid("versa_director", { client_id: "c", client_secret: "s" })).toBe(false);
    expect(credsValid("versa_director", { ...user, client_id: "c" })).toBe(false);
    expect(credsValid("versa_director", { ...user, client_secret: "s" })).toBe(false);
  });
});
