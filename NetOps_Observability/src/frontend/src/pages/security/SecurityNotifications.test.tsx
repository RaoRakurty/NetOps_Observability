// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SecurityNotifications.test.tsx — Security → Notifications: the delivery
// table against the workspace's configured lanes, the class list, and the
// episodes with acknowledge-with-a-note.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";

const securityNotifyPolicy = vi.fn();
const securityNotifyEpisodes = vi.fn();
const ackSecurityNotifyEpisode = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    securityNotifyPolicy: (...a: unknown[]) => securityNotifyPolicy(...a),
    securityNotifyEpisodes: (...a: unknown[]) => securityNotifyEpisodes(...a),
    ackSecurityNotifyEpisode: (...a: unknown[]) => ackSecurityNotifyEpisode(...a),
  },
}));

import SecurityNotifications, { laneCell } from "./SecurityNotifications";

const POLICY = {
  types: [
    { id: "psirt_advisory_exposed", category: "advisory", title: "Critical advisory affects your devices", severity: "critical", delivery: "immediate", source: "register" },
    { id: "psirt_advisory_new", category: "advisory", title: "New advisory", severity: "info", delivery: "digest", source: "register" },
  ],
  matrix: {},
  routes: [
    { key: "critical", lanes: ["chat", "paging", "email", "sms"], when: "" },
    { key: "warning", lanes: ["chat", "email"], when: "" },
    { key: "digest", lanes: ["chat", "email"], when: "" },
  ],
  configured_lanes: ["chat", "email"],
  notes: [],
};

const EP = {
  tenant_id: "acme", id: "sn-0001", type: "psirt_advisory_exposed", subject: "cisco|sa|edge-1",
  device_id: "edge-1", device_name: "EDGE-1", severity: "critical", delivery: "immediate",
  summary: "IOS XE web UI (CVSS 10.0)", state: "open", opened_at: "2026-12-03T10:00:00Z",
  last_seen_at: "2026-12-03T10:00:00Z", notified: "sent",
};

afterEach(cleanup);
beforeEach(() => {
  securityNotifyPolicy.mockReset(); securityNotifyEpisodes.mockReset(); ackSecurityNotifyEpisode.mockReset();
  securityNotifyPolicy.mockResolvedValue(POLICY);
  securityNotifyEpisodes.mockResolvedValue({ episodes: [EP] });
  ackSecurityNotifyEpisode.mockImplementation(async (_id: string, note: string) => ({ ...EP, acked_by: "admin@acme", acked_at: "2026-12-03T11:00:00Z", ack_note: note }));
});

describe("laneCell", () => {
  it("is sent only when the route carries the lane AND the workspace set it up", () => {
    expect(laneCell(["chat", "sms"], ["chat"], "chat")).toBe("sent");
    expect(laneCell(["chat", "sms"], ["chat"], "sms")).toBe("not-set-up");
    expect(laneCell(["chat"], ["chat", "sms"], "sms")).toBe("no");
  });
});

describe("Security notifications", () => {
  it("shows which destinations each message reaches for this workspace", async () => {
    render(<SecurityNotifications />);
    const table = await screen.findByRole("table", { name: "Delivery routes" });
    const critical = within(table).getByText("Critical").closest("tr")!;
    expect(within(critical).getAllByText("Sent")).toHaveLength(2); // chat + email
    expect(within(critical).getAllByText("Not set up")).toHaveLength(2); // paging + SMS
    const warning = within(table).getByText("Warning").closest("tr")!;
    expect(within(warning).queryByText("Not set up")).toBeNull(); // warning never pages or texts
  });

  it("lists the classes and the open episodes", async () => {
    render(<SecurityNotifications />);
    expect(await screen.findByText("Critical advisory affects your devices")).toBeTruthy();
    expect(await screen.findByText("IOS XE web UI (CVSS 10.0)")).toBeTruthy();
    expect(securityNotifyEpisodes).toHaveBeenCalledWith("open");
    fireEvent.click(screen.getByText("Resolved"));
    await waitFor(() => expect(securityNotifyEpisodes).toHaveBeenCalledWith("resolved"));
  });

  it("acknowledges with a note", async () => {
    render(<SecurityNotifications />);
    fireEvent.click(await screen.findByText("Acknowledge"));
    fireEvent.change(screen.getByLabelText("Acknowledgement note"), { target: { value: "patching tonight" } });
    fireEvent.click(screen.getByText("Confirm"));
    await waitFor(() => expect(ackSecurityNotifyEpisode).toHaveBeenCalledWith("sn-0001", "patching tonight"));
    expect(await screen.findByText(/admin@acme — patching tonight/)).toBeTruthy();
  });

  it("shows the masked acknowledger the server sends, and never invents an id", async () => {
    securityNotifyEpisodes.mockResolvedValue({ episodes: [
      { ...EP, id: "sn-0002", acked_by: "a user", acked_at: "2026-12-03T11:00:00Z", ack_note: "patching" },
      { ...EP, id: "sn-0003", acked_at: "2026-12-03T11:00:00Z" },
    ] });
    render(<SecurityNotifications />);
    expect(await screen.findByText("a user — patching")).toBeTruthy();
    expect(screen.getByText("a user")).toBeTruthy(); // acknowledged, no name sent
  });

  it("says so when nothing is open", async () => {
    securityNotifyEpisodes.mockResolvedValue({ episodes: [] });
    render(<SecurityNotifications />);
    expect(await screen.findByText("Nothing open right now.")).toBeTruthy();
  });
});
