// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, expect, it } from "vitest";
import { hypothesisNocTitle, signatureName, signatureNocTitle } from "./labels";

describe("a case about what its losses have in common", () => {
  const id = "sig.shared-cause.transport|WAN transport biz-internet is down";
  it("is called what the engine named, in every list", () => {
    expect(signatureNocTitle(id)).toBe("WAN transport biz-internet is down");
    expect(signatureName(id)).toBe("WAN transport biz-internet is down");
    expect(hypothesisNocTitle(id, "WAN transport biz-internet is down")).toBe("WAN transport biz-internet is down");
  });
  it("is not read for words of a technology", () => {
    expect(signatureNocTitle("sig.shared-cause.device|cloud-bgp-1 is down or cut off")).toBe("cloud-bgp-1 is down or cut off");
  });
  it("names no cause when several fit equally well", () => {
    expect(signatureNocTitle("sig.shared-cause.several")).toBe("Several losses at about the same time");
  });
});
