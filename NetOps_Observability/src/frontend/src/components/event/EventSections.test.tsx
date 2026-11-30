// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, expect, it } from "vitest";
import { render } from "@testing-library/react";
import { Breakable, EventHeader, KvRow } from "./EventSections";
import { toEventView } from "../../lib/eventModel";
import { CPU_GOLDEN, CPU_INFO } from "../../lib/eventFixtures";

describe("Breakable identifiers", () => {
  it("wraps only after its separators and keeps the text whole", () => {
    const { container } = render(<p><Breakable text="cpu:vedge-51-0a0b4db5:device" /></p>);
    expect(container.textContent).toBe("cpu:vedge-51-0a0b4db5:device");
    expect(container.querySelectorAll("wbr")).toHaveLength(4);
  });
  it("leaves a plain word alone", () => {
    const { container } = render(<p><Breakable text="Critical" /></p>);
    expect(container.querySelector("wbr")).toBeNull();
  });
  it("escapes a hostile id as text", () => {
    const { container } = render(<p><Breakable text={'<img src=x onerror="1">:x'} /></p>);
    expect(container.querySelector("img")).toBeNull();
  });
});

describe("KvRow", () => {
  it("puts the copy control inline after an identifier", () => {
    const { container } = render(
      <dl><KvRow row={{ key: "event_id", label: "Event ID", value: "snmptrap:cisco:x:1.3.6", mono: true, copy: true }} /></dl>,
    );
    const line = container.querySelector(".evd-kv-line")!;
    expect(line.querySelector(".evd-kv-val.evd-ident")?.textContent).toBe("snmptrap:cisco:x:1.3.6");
    expect(line.querySelector("button[aria-label='Copy Event ID']")).not.toBeNull();
  });
  it("sets a number in Inter, not mono", () => {
    const { container } = render(<dl><KvRow row={{ key: "uptime", label: "Device Uptime", value: "16d 13h 59m" }} /></dl>);
    expect(container.querySelector(".evd-mono")).toBeNull();
  });
});

describe("EventHeader", () => {
  it("shows the headline only: the raw device line lives in the Original Frame tab", () => {
    const v = toEventView(CPU_GOLDEN);
    expect(v.subtitle).not.toBe(""); // the model still knows the vendor's words
    const { container } = render(<EventHeader view={v} titleId="t" />);
    expect(container.querySelector(".evd-title")?.textContent).toBe(v.title);
    expect(container.textContent).not.toContain(v.subtitle);
  });
  it("says the severity once: one glyph (the tile) and one word (the pill)", () => {
    for (const hit of [CPU_GOLDEN, CPU_INFO]) {
      const v = toEventView(hit);
      const { container, unmount } = render(<EventHeader view={v} titleId="t" />);
      const head = container.querySelector(".evd-head-main")!;
      // No glyph beside the word: the tile already draws it.
      expect(head.querySelectorAll("svg")).toHaveLength(head.querySelectorAll(".evd-chip svg").length);
      expect(container.querySelector(".evd-head-tile svg")).not.toBeNull();
      const word = v.severity.label;
      expect(word).not.toBe("");
      expect(container.querySelector("[data-testid='event-severity']")?.textContent).toBe(word);
      // The headline line holds the word once and the title, nothing else.
      const line = container.querySelector(".evd-head-line")!;
      expect(line.textContent).toBe(`${word}${v.title}`);
      unmount();
    }
  });
});
