// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// OverviewPanels.test.tsx — each Security Overview section, including its
// empty, unreadable and "coming" states. The assertions that matter are the
// honesty ones: a section whose source could not be read shows the REASON and
// no number; an item with no producer shows "Coming with …", never a zero; no
// section claims "compliant", "secure" or a percentage; usernames never appear
// for a caller behind the gate (the server sends "a user").

import { describe, it, expect, afterEach } from "vitest";
import { render, screen, cleanup, within } from "@testing-library/react";
import {
  AdvisoriesPanel, AttentionStrip, ConfigurationPanel, CoveragePanel, RecentNotifications, TopFixes,
} from "./OverviewPanels";
import { OVERVIEW, OVERVIEW_UNREADABLE } from "./fixtures";

afterEach(cleanup);

const noClaims = (root: HTMLElement) => {
  expect(root.textContent ?? "").not.toMatch(/compliant|\bsecure\b|%/i);
};

describe("Needs attention now", () => {
  it("shows each open critical item as a count with a deep link", () => {
    const { container } = render(<AttentionStrip items={OVERVIEW.attention} />);
    const adv = container.querySelector('[data-key="critical_advisories"]')!;
    expect(within(adv as HTMLElement).getByText("9")).toBeTruthy();
    expect(within(adv as HTMLElement).getByText("4 devices")).toBeTruthy();
    expect(adv.querySelector("a")!.getAttribute("href")).toBe("#/security/advisories");
    expect(container.querySelector('[data-key="critical_controls"] a')!.getAttribute("href")).toBe("#/security/compliance/exposures");
    expect(container.querySelector('[data-key="drifted_devices"] a')!.getAttribute("href")).toBe("#/infrastructure/config-drift");
    // Unacknowledged alerts scroll to the notifications section on this page.
    expect(container.querySelector('[data-key="critical_notifications"] button')).toBeTruthy();
    noClaims(container);
  });

  it("renders a producer that does not exist yet as 'Coming with', never as a zero", () => {
    const { container } = render(<AttentionStrip items={OVERVIEW.attention} />);
    const coming = screen.getByRole("list", { name: "Not tracked yet" });
    for (const [key, feature] of [
      ["config_regressions", "change re-audit"],
      ["certificate_expiry", "certificate monitoring"],
      ["telemetry_stopped", "telemetry-stopped detection"],
    ]) {
      const li = coming.querySelector(`[data-key="${key}"]`)!;
      expect(li.textContent).toContain(`Coming with ${feature}`);
      expect(li.textContent).not.toMatch(/\d/);
      // ...and it is not one of the counted tiles.
      expect(container.querySelector(`.sec-ov-attn [data-key="${key}"]`)).toBeNull();
    }
  });

  it("an unreadable source shows a dash and the reason, never a zero or a link", () => {
    const { container } = render(<AttentionStrip items={OVERVIEW_UNREADABLE.attention} />);
    const want: Record<string, string> = {
      critical_advisories: "Could not be read",
      critical_notifications: "No access",
      critical_controls: "Not in your licence",
      drifted_devices: "Not enabled",
    };
    for (const [key, words] of Object.entries(want)) {
      const li = container.querySelector(`.sec-ov-attn [data-key="${key}"]`) as HTMLElement;
      expect(within(li).getByText("—")).toBeTruthy();
      expect(within(li).getByText(words)).toBeTruthy();
      expect(li.textContent).not.toMatch(/\b0\b/);
      expect(li.querySelector("a, button")).toBeNull();
    }
  });

  it("a real zero from a working producer is a neutral 0, not a red one", () => {
    const items = [{ key: "drifted_devices", state: "ok" as const, count: 0 }];
    const { container } = render(<AttentionStrip items={items} />);
    const n = container.querySelector(".sec-ov-attn-n")!;
    expect(n.textContent).toBe("0");
    expect(n.getAttribute("data-tone")).toBeNull();
  });
});

describe("Advisories panel", () => {
  it("states the critical / known-exploited counts, the exposure split and the feed", () => {
    const { container } = render(<AdvisoriesPanel p={OVERVIEW.advisories} />);
    const figs = container.querySelector(".sec-ov-figs")!;
    expect(figs.textContent).toMatch(/9\s*Critical/);
    expect(figs.textContent).toMatch(/2\s*Known exploited/);
    expect(screen.getByTestId("sec-ov-exposure").textContent).toMatch(/6 exposed · 31 feature not configured · 435 not checked/);
    expect(screen.getByTestId("sec-ov-feed").textContent).toMatch(/6 sources, last sync .* · unreachable: fortinet-csaf/);
    expect(screen.getByRole("link", { name: /Advisories & Exposures/ }).getAttribute("href")).toBe("#/security/advisories");
    noClaims(container);
  });

  it("lists the top five with CVSS, a KEV chip and device counts", () => {
    render(<AdvisoriesPanel p={OVERVIEW.advisories} />);
    const table = screen.getByRole("table", { name: "Top advisories" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(5);
    expect(rows[0].textContent).toContain("Web UI Privilege Escalation");
    expect(within(rows[0]).getByText("10.0")).toBeTruthy();
    expect(within(rows[0]).getByText("KEV")).toBeTruthy();
    expect(rows[0].textContent).toContain("4 (2 exposed)");
    expect(within(rows[3]).queryByText("KEV")).toBeNull();
  });

  it("an unreadable source names why and shows no numbers", () => {
    const { container } = render(<AdvisoriesPanel p={OVERVIEW_UNREADABLE.advisories} />);
    expect(screen.getByRole("status").textContent).toBe("Advisories: Could not be read");
    expect(container.querySelector(".sec-ov-figs")).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("says when there is nothing open and when the sync is off", () => {
    render(<AdvisoriesPanel p={{ ...OVERVIEW.advisories, top: [], feed: { ...OVERVIEW.advisories.feed, state: "disabled", unreachable: [] } }} />);
    expect(screen.getByText("No open advisories on your devices.")).toBeTruthy();
    expect(screen.getByTestId("sec-ov-feed").textContent).toBe("Advisory sync is turned off");
  });

  it("declares a partial top list", () => {
    render(<AdvisoriesPanel p={{ ...OVERVIEW.advisories, partial: true }} />);
    expect(screen.getByText(/first 1,000 devices/)).toBeTruthy();
  });
});

describe("Configuration panel", () => {
  it("states drift from golden, its age, check coverage with reasons, and failing controls", () => {
    const { container } = render(<ConfigurationPanel drift={OVERVIEW.configuration.drift} hardening={OVERVIEW.configuration.hardening} />);
    expect(container.textContent).toMatch(/1\s*Drifted from golden/);
    expect(screen.getByTestId("sec-ov-drift-line").textContent).toMatch(/Drifted since .* · Last sync check/);
    const reasons = screen.getByRole("list", { name: "Why sync was not checked" });
    expect(reasons.textContent).toMatch(/1\s*The running configuration could not be read/);
    expect(container.textContent).toMatch(/14\s*Failing controls/);
    expect(container.textContent).toMatch(/4\s*Devices affected/);
    expect(screen.getByTestId("sec-ov-hardening-line").textContent).toMatch(/Assessed 4 of 5 devices/);
    expect(screen.getByRole("link", { name: /Config Drift/ }).getAttribute("href")).toBe("#/infrastructure/config-drift");
    expect(screen.getByRole("link", { name: /Compliance/ }).getAttribute("href")).toBe("#/security/compliance");
    noClaims(container);
  });

  it("each half shows its own reason when its source could not be read", () => {
    const { container } = render(<ConfigurationPanel drift={OVERVIEW_UNREADABLE.configuration.drift} hardening={OVERVIEW_UNREADABLE.configuration.hardening} />);
    expect(screen.getByText("Configuration drift: Not enabled")).toBeTruthy();
    expect(screen.getByText("Hardening controls: Not in your licence")).toBeTruthy();
    expect(container.querySelector(".sec-ov-figs")).toBeNull();
  });

  it("does not claim a coverage figure the posture source did not give", () => {
    const h = { ...OVERVIEW.configuration.hardening, assessed: undefined, total: undefined, last_assessed: null };
    render(<ConfigurationPanel drift={OVERVIEW.configuration.drift} hardening={h} />);
    const line = screen.getByTestId("sec-ov-hardening-line").textContent ?? "";
    expect(line).not.toMatch(/Assessed/);
    expect(line).toMatch(/not run yet/);
  });
});

describe("Top fixes", () => {
  it("lists the ranked fixes with their devices, the fix in one line and a link", () => {
    render(<TopFixes fixes={OVERVIEW.fixes} />);
    const table = screen.getByRole("table", { name: "Top fixes" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(6);
    expect(rows[0].textContent).toContain("Upgrade: Upgrade to Cisco IOS XE Software Release 17.9.4a or later.");
    expect(rows[1].textContent).toContain("Configure: line vty 0 4");
    expect(rows[2].textContent).toContain("Workaround:");
    expect(within(rows[3]).getByText("Exposure not checked")).toBeTruthy();
    expect(rows[3].textContent).toContain("See the vendor advisory");
    expect(rows[5].textContent).toContain("Compare with golden");
    const links = within(table).getAllByRole("link");
    expect(links[0].getAttribute("href")).toBe("#/security/advisories");
    expect(links[1].getAttribute("href")).toBe("#/security/compliance/exposures");
    expect(links[5].getAttribute("href")).toBe("#/infrastructure/config-drift");
  });

  it("says which sources are missing rather than presenting a short list as complete", () => {
    render(<TopFixes fixes={OVERVIEW_UNREADABLE.fixes} />);
    expect(screen.getByText("Nothing ranked from the sources read.")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe(
      "Not included, could not be read: advisories, hardening controls, configuration drift");
  });

  it("an empty list from complete sources says so", () => {
    render(<TopFixes fixes={{ items: [], missing: [] }} />);
    expect(screen.getByText("Nothing to fix from the checks that ran.")).toBeTruthy();
  });
});

describe("Recent security notifications", () => {
  it("lists when, what, severity, delivery and the acknowledgement", () => {
    render(<RecentNotifications n={OVERVIEW.notifications} />);
    const table = screen.getByRole("table", { name: "Recent security notifications" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(4);
    expect(rows[0].textContent).toContain("cEdge-40");
    expect(rows[0].textContent).toContain("Sent");
    expect(rows[0].textContent).toContain("Not acknowledged");
    expect(rows[2].textContent).toContain("Waiting for the daily digest");
    expect(rows[2].textContent).toMatch(/a user · /);
    expect(within(rows[3]).getByText("Resolved")).toBeTruthy();
    expect(rows[3].textContent).toContain("Shown in Correlix only");
  });

  it("is the anchor the attention strip scrolls to", () => {
    const { container } = render(<RecentNotifications n={OVERVIEW.notifications} />);
    expect(container.querySelector("#sec-ov-notifications")).toBeTruthy();
  });

  it("an unreadable source says why; an empty one says so", () => {
    render(<RecentNotifications n={OVERVIEW_UNREADABLE.notifications} />);
    expect(screen.getByText("Security notifications: No access")).toBeTruthy();
    cleanup();
    render(<RecentNotifications n={{ state: "ok", open_critical_unacked: 0, items: [] }} />);
    expect(screen.getByText("No security notifications yet.")).toBeTruthy();
  });
});

describe("What was not checked", () => {
  it("states each gap as a count with its reason", () => {
    render(<CoveragePanel rows={OVERVIEW.coverage} />);
    const list = screen.getByRole("list", { name: "Coverage gaps" });
    const text = (key: string) => list.querySelector(`[data-key="${key}"]`)!.textContent;
    expect(text("no_config_backup")).toMatch(/1\s*device\s*No configuration backup yet/);
    expect(text("os_version_unknown")).toMatch(/OS version unknown, so advisories are not assessed/);
    expect(text("no_hardening_rules")).toMatch(/Not checked: no rules for this platform: Viptela vEdge 20.9/);
    expect(text("advisory_sources_unreachable")).toMatch(/1\s*source\s*Advisory sources unreachable: fortinet-csaf/);
  });

  it("an unreadable source is a dash and the reason, never a zero", () => {
    render(<CoveragePanel rows={OVERVIEW_UNREADABLE.coverage} />);
    const list = screen.getByRole("list", { name: "Coverage gaps" });
    for (const li of Array.from(list.querySelectorAll("li"))) {
      expect(li.querySelector(".sec-ov-reason-n")!.textContent).toBe("—");
    }
    expect(list.textContent).toContain("Backup login: no access");
    expect(list.textContent).toContain("Configuration backup is turned off");
    expect(list.textContent).toContain("Hardening coverage: not in your licence");
  });

  it("no gaps reported says so, and still hosts the lane panel", () => {
    render(<CoveragePanel rows={[]}><p>lane</p></CoveragePanel>);
    expect(screen.getByText("No gaps reported by the checks.")).toBeTruthy();
    expect(screen.getByText("lane")).toBeTruthy();
  });
});
