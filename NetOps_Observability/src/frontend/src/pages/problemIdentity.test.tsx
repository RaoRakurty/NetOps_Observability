// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { problemReferenceRows, problemSupportRows } from "./problemIdentity";
import { CopyButton, KvList } from "../components/event/EventSections";

// The Problem panel's reference, in NOC words (owner 2026-12-22: "Problem ID is
// showing this raw number. How does this help a NOC engineer?").

const ID = "1aaeeccf-856f-50db-96ab-d58645c7d91a";
const LAB = { version: 14, top_hypothesis: "undetermined", engine_version: "3.13.0+cfg.f44646e296ba", catalog_version: "cat-aa39ee71f1b7", topology_version: "" };
const row = (rows: ReturnType<typeof problemReferenceRows>, key: string) => rows.find((r) => r.key === key);

describe("Problem reference rows", () => {
  it("leads with the short Problem ID search and Iris resolve, and copies that", () => {
    const r = row(problemReferenceRows(ID, LAB), "event_id");
    expect(r?.value).toBe("P-1AAEEC");
    expect(r?.copy).toBe(true);
    expect(problemReferenceRows(ID, LAB).some((x) => x.value === ID)).toBe(false);
  });
  it("says in words when no fault pattern matched, never 'undetermined'", () => {
    const rows = problemReferenceRows(ID, LAB);
    expect(row(rows, "pattern")?.value).toBe("None. No known fault pattern matches the evidence yet.");
    expect(rows.map((x) => x.value).join(" ")).not.toMatch(/undetermined|sig\./);
  });
  it("names a matched pattern in NOC words, not its catalogue id", () => {
    const v = row(problemReferenceRows(ID, { ...LAB, top_hypothesis: "sig.ent.wan-edge.bgp-peer-down" }), "pattern")?.value ?? "";
    expect(v).not.toMatch(/sig\.|undetermined/);
    expect(v.length).toBeGreaterThan(0);
  });
  it("labels the version as the analysis revision, with what it means", () => {
    const r = row(problemReferenceRows(ID, LAB), "version");
    expect(r?.label).toBe("Analysis revision");
    expect(r?.value).toBe("14");
    expect(r?.tip).toMatch(/new revision/);
  });
  it("keeps the full reference and build versions in the support rows", () => {
    const s = problemSupportRows(ID, LAB);
    expect(s.find((x) => x.key === "full_id")).toMatchObject({ value: ID, copy: true });
    expect(s.find((x) => x.key === "engine")).toMatchObject({ value: "3.13.0", secondary: "Build 3.13.0+cfg.f44646e296ba" });
    expect(s.find((x) => x.key === "topology")?.value).toBe("None recorded");
  });
  it("renders without the raw labels the owner flagged", () => {
    render(<KvList rows={[...problemReferenceRows(ID, LAB), ...problemSupportRows(ID, LAB)]} />);
    for (const raw of ["Signature", "Engine", "Catalog", "Topology", "Version"]) expect(screen.queryByText(raw)).toBeNull();
  });
});

describe("CopyButton", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("keeps no hidden duplicate of the value, so select-and-paste shows it once", () => {
    const { container } = render(<KvList rows={problemReferenceRows(ID, LAB)} />);
    expect(container.textContent?.match(/P-1AAEEC/g)?.length).toBe(1);
  });
  it("copies to the clipboard when it can", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    render(<CopyButton text="P-1AAEEC" label="Problem ID" />);
    fireEvent.click(screen.getByRole("button", { name: "Copy Problem ID" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Copied"));
    expect(writeText).toHaveBeenCalledWith("P-1AAEEC");
  });
  it("without a clipboard, mounts the text and selects it for Ctrl+C", async () => {
    vi.stubGlobal("navigator", { ...navigator, clipboard: undefined });
    const { container } = render(<CopyButton text="P-1AAEEC" label="Problem ID" />);
    expect(container.querySelector(".evd-sr")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Copy Problem ID" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Selected: press Ctrl+C"));
    expect(container.querySelector(".evd-sr")?.textContent).toBe("P-1AAEEC");
    expect(window.getSelection()?.toString()).toBe("P-1AAEEC");
  });
});
