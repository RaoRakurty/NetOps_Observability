// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { ifState, interfacesFromSeries, promLabel } from "./deviceInterfaces";

const s = (ifName: string | undefined, v: string, ifAlias = "", index = "1") => ({
  metric: { device: "d1", index, ...(ifName ? { ifName } : {}), ...(ifAlias ? { ifAlias } : {}) },
  value: [0, v] as [number, string],
});

describe("deviceInterfaces", () => {
  it("maps IF-MIB status values to words", () => {
    expect(ifState("1")).toBe("up");
    expect(ifState("2")).toBe("down");
    expect(ifState("7")).toBe("other");
    expect(ifState(undefined)).toBe("unknown");
    expect(ifState("")).toBe("unknown");
    expect(ifState("x")).toBe("unknown");
  });

  it("builds one row per named interface, sorted the way an operator counts", () => {
    const rows = interfacesFromSeries(
      [s("Gi10", "1"), s("Gi2", "2", "to-isp"), s("Gi1", "1", "uplink"), s(undefined, "1", "", "99")],
      [s("Gi10", "1"), s("Gi2", "2"), s("Gi1", "1")],
    );
    expect(rows.map((r) => r.name)).toEqual(["Gi1", "Gi2", "Gi10"]);
    expect(rows[1]).toEqual({ name: "Gi2", alias: "to-isp", oper: "down", admin: "down" });
    // A series with only an ifIndex has no name to act on and is left out.
    expect(rows.find((r) => r.name === "99")).toBeUndefined();
  });

  it("keeps admin unknown when the admin series is missing", () => {
    expect(interfacesFromSeries([s("Eth1", "1")], [])[0].admin).toBe("unknown");
  });

  it("escapes a device id so it cannot break out of the PromQL selector", () => {
    expect(promLabel('a"b\\c')).toBe('a\\"b\\\\c');
    expect(promLabel("x\ny")).toBe("xy");
  });
});
