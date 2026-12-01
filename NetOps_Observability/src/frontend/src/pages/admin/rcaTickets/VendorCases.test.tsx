// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// VendorCases.test.tsx — Administration → RCA Tickets → Vendor cases: the case
// connectors and their settings pop-up. Ported from TicketDelivery.test.tsx
// (2026-11-30 redesign): every honesty rule of the connector rows and the
// credential forms still holds; the settings now open in a pop-up.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";

const ticketsOutbox = vi.fn();
const ticketsAudit = vi.fn();
const integrationsReconcile = vi.fn();
const correlationTicketSync = vi.fn();
const tacConnectors = vi.fn();
const tacConnectorConfig = vi.fn();
const tacConnectorSave = vi.fn();
const tacConnectorRemove = vi.fn();
const tacConnectorTest = vi.fn();
// TAC routing (the section beside the connector configuration). This file
// covers the outbox, the audit trail and the credential forms; the routing
// section has its own file, and these stubs keep it out of the way here.
const tacRouting = vi.fn();
const tacRoutingSave = vi.fn();
const tacRoutingDelete = vi.fn();
const tacCaptures = vi.fn();

vi.mock("../../../services/api", () => ({
  api: {
    ticketsOutbox: (...a: unknown[]) => ticketsOutbox(...a),
    ticketsAudit: (...a: unknown[]) => ticketsAudit(...a),
    integrationsReconcile: (...a: unknown[]) => integrationsReconcile(...a),
    correlationTicketSync: (...a: unknown[]) => correlationTicketSync(...a),
    tacConnectors: (...a: unknown[]) => tacConnectors(...a),
    tacConnectorConfig: (...a: unknown[]) => tacConnectorConfig(...a),
    tacConnectorSave: (...a: unknown[]) => tacConnectorSave(...a),
    tacConnectorRemove: (...a: unknown[]) => tacConnectorRemove(...a),
    tacConnectorTest: (...a: unknown[]) => tacConnectorTest(...a),
    tacRouting: (...a: unknown[]) => tacRouting(...a),
    tacRoutingSave: (...a: unknown[]) => tacRoutingSave(...a),
    tacRoutingDelete: (...a: unknown[]) => tacRoutingDelete(...a),
    tacCaptures: (...a: unknown[]) => tacCaptures(...a),
  },
}));

import VendorCases from "./VendorCases";
import { CONNECTOR_CHIP } from "../../troubleshoot/tacModel";

const CASE_A = "11111111-2222-4333-8444-555555555555";
const CASE_B = "66666666-7777-4888-8999-aaaaaaaaaaaa";

const FAILED = {
  tenant_id: "acme",
  id: "ob-1",
  corr_object_id: CASE_A,
  external_system: "servicenow",
  action: "create",
  idempotency_key: "k1",
  status: "failed",
  retry_count: 3,
  max_retries: 5,
  next_retry_at: "2026-09-05T11:00:00Z",
  last_error: "ServiceNow rejected the payload: u_correlix_seam is mandatory",
  created_at: "2026-09-05T10:00:00Z",
  updated_at: "2026-09-05T10:30:00Z",
};
const PENDING = { ...FAILED, id: "ob-2", corr_object_id: CASE_B, status: "pending", retry_count: 0, last_error: "" };
const SENT = { ...FAILED, id: "ob-3", corr_object_id: CASE_B, status: "sent", retry_count: 1, last_error: "" };

const AUDIT = {
  tenant_id: "acme",
  id: "au-1",
  corr_object_id: CASE_A,
  external_system: "servicenow",
  action: "create",
  actor: "system",
  old_status: "not_created",
  new_status: "failed",
  payload_hash: "abc",
  result: "error",
  error: "u_correlix_seam is mandatory",
  at: "2026-09-05T10:30:00Z",
};

// The vendor research that used to print twelve-deep on the escalation step and
// now lives here, behind each connector's own disclosure.
const NOKIA_RESEARCH =
  "NSP publishes exactly five APIs (NSP REST, RESTCONF, Kafka, NFM-P REST, NFM-P XML) and none is a " +
  "case/ticket/TSR API (checked 2026-09-05). phone is the vendor-preferred channel for outages.";
const JIRA_RESEARCH =
  "Cloud defaults to 1 GB per attachment on /rest/api/3, Data Center to 10 MB on /rest/api/2. " +
  "Jira Cloud rate-limits 20 writes per 2 s PER ISSUE.";

const CONNECTORS = [
  {
    id: "jira", display: "Jira issue", vendor: "jira",
    capabilities: ["create", "attach", "poll_status", "link"],
    max_attachment_bytes: 1_073_741_824, profile: "full", configured: true, note: JIRA_RESEARCH,
    config_section: "jira",
  },
  {
    id: "email-arista", display: "Arista support email", vendor: "arista",
    capabilities: ["attach"], max_attachment_bytes: 14_000_000, profile: "email",
    configured: false, status_note: "No credentials for this tenant yet — bring your own to use it.",
    config_section: "email",
  },
  {
    id: "portal-nokia", display: "Nokia portal", vendor: "nokia", vendor_display: "Nokia",
    portal_only: true, config_section: "portal",
    capabilities: [], max_attachment_bytes: 0, profile: "link_only", configured: false, note: NOKIA_RESEARCH,
    status_note: "No portal details for this tenant yet — add the portal address in RCA Tickets → Vendor case routing.",
  },
  {
    id: "juniper", display: "Juniper Service Case", vendor: "juniper",
    capabilities: ["create", "attach"], max_attachment_bytes: 8_589_934_592, profile: "full",
    configured: false, status_note: "No credentials for this tenant yet — bring your own to use it.",
    config_section: "juniper",
  },
];

/** One connector's stored settings, as the server sends them: the block, the
 *  presence of each secret, and NEVER a secret's value. */
const EMAIL_CONFIG = {
  id: "email-arista",
  display: "Arista support email",
  vendor: "arista",
  section: "email",
  editable: true,
  configured: true,
  secrets: { password: true },
  email: {
    enabled: true, host: "smtp.acme.example:587", from: "noc@acme.example",
    user: "acme-relay", tls_on_connect: false, reply_to: "jane.doe@acme.example",
  },
};

afterEach(cleanup);
beforeEach(() => {
  for (const m of [ticketsOutbox, ticketsAudit, integrationsReconcile, correlationTicketSync, tacConnectors,
    tacConnectorConfig, tacConnectorSave, tacConnectorRemove, tacConnectorTest,
    tacRouting, tacRoutingSave, tacRoutingDelete, tacCaptures]) m.mockReset();
  tacRouting.mockResolvedValue({
    routing: { contact: { name: "", email: "", phone: "" } },
    configured: false, connectors: CONNECTORS, dialects: [],
  });
  tacCaptures.mockResolvedValue({ captures: [], count: 0, limit: 200, formats: [], note: "" });
  tacConnectorConfig.mockResolvedValue(EMAIL_CONFIG);
  tacConnectorSave.mockResolvedValue(EMAIL_CONFIG);
  tacConnectorRemove.mockResolvedValue({ ...EMAIL_CONFIG, configured: false, secrets: {}, email: undefined });
  tacConnectorTest.mockResolvedValue({
    connector_id: "email-arista", outcome: "ok", note: "The vendor answered and accepted the stored credential.",
    checked_at: "2026-09-07T00:00:00Z", elapsed_ms: 42,
  });
  tacConnectors.mockResolvedValue({ connectors: CONNECTORS });
  ticketsOutbox.mockResolvedValue({ outbox: [FAILED, PENDING, SENT], total: 3, limit: 50, offset: 0, has_more: false });
  ticketsAudit.mockResolvedValue({ audit: [AUDIT], total: 1, limit: 50, offset: 0, has_more: false });
});

describe("VendorCases — case connectors", () => {
  it("lists each vendor path with what it does and its state", async () => {
    render(<VendorCases />);
    const list = await screen.findByTestId("ticket-connectors");
    expect(tacConnectors).toHaveBeenCalled();

    const jira = within(list).getByTestId("ticket-conn-jira");
    expect(jira).toHaveTextContent("Opens the case and attaches the bundle");
    expect(jira).toHaveTextContent("Ready");
    expect(jira).toHaveTextContent("attaches up to 1.0 GB");

    const juniper = within(list).getByTestId("ticket-conn-juniper");
    expect(juniper).toHaveTextContent("Not configured");
    expect(juniper).toHaveTextContent("No credentials for this tenant yet");
  });

  it("keeps the research paragraph off the row, behind a closed disclosure in the pop-up", async () => {
    render(<VendorCases />);
    const list = await screen.findByTestId("ticket-connectors");
    const nokia = within(list).getByTestId("ticket-conn-portal-nokia");
    expect(nokia.textContent).not.toContain("NSP publishes exactly five APIs");
    fireEvent.click(within(list).getByTestId("ticket-conn-configure-portal-nokia"));
    const pop = await screen.findByTestId("ticket-conn-settings-portal-nokia");
    const fold = pop.querySelector("details") as HTMLDetailsElement;
    expect(fold).toBeTruthy();
    expect(fold.open).toBe(false);
    expect(within(fold).getByText("What this vendor path needs")).toBeTruthy();
    expect(fold).toHaveTextContent("NSP publishes exactly five APIs");
    expect(fold).toHaveTextContent("checked 2026-09-05");
  });

  it("puts an (i) on every connector, keyed on its id", async () => {
    render(<VendorCases />);
    const list = await screen.findByTestId("ticket-connectors");
    expect(within(list).getByTestId("ticket-conn-portal-nokia").querySelector("button.ask-iris"))
      .toHaveAttribute("data-topic", "tac.connector.portal-nokia");
  });

  it("a failed read says so and never renders as 'no connectors'", async () => {
    tacConnectors.mockRejectedValue(new Error("TypeError: fetch failed"));
    render(<VendorCases />);
    expect(await screen.findByText(/case connectors could not be read/i)).toBeTruthy();
    expect(screen.queryByTestId("ticket-connectors")).toBeNull();
  });

  it("offers set-up wherever there is something to configure", async () => {
    render(<VendorCases />);
    const list = await screen.findByTestId("ticket-connectors");
    expect(within(list).getByTestId("ticket-conn-configure-jira")).toBeTruthy();
    expect(within(list).getByTestId("ticket-conn-configure-email-arista")).toBeTruthy();
    // And that now INCLUDES the manual vendor paths. They publish no API and
    // they still hold this customer's own portal address, support desk, account
    // and case-number shape (owner, 2026-09-08: this page is where vendor
    // portals are set up, Troubleshooting is where the case is opened).
    expect(within(list).getByTestId("ticket-conn-configure-portal-nokia")).toBeTruthy();
  });

  // The chip is the owner's own complaint, on the settings page too: a vendor
  // with no case API is never "Ready".
  it("chips a manual vendor path Manual and not Ready", async () => {
    render(<VendorCases />);
    const list = await screen.findByTestId("ticket-connectors");
    const nokia = within(list).getByTestId("ticket-conn-portal-nokia");
    expect(nokia).toHaveTextContent(CONNECTOR_CHIP.manual);
    expect(nokia).not.toHaveTextContent(CONNECTOR_CHIP.ready);
    expect(nokia).toHaveTextContent("Nokia publishes no case API; this is the shortest path");
  });
});

// ── the settings form (the missing half: nothing could WRITE these) ──────────

describe("VendorCases — bringing your own credentials", () => {
  const openEmailForm = async () => {
    render(<VendorCases />);
    const list = await screen.findByTestId("ticket-connectors");
    fireEvent.click(within(list).getByTestId("ticket-conn-configure-email-arista"));
    return await screen.findByTestId("ticket-conn-form-email-arista");
  };

  it("opens on the stored settings and shows the secret as stored, never as a value", async () => {
    const form = await openEmailForm();
    expect(tacConnectorConfig).toHaveBeenCalledWith("email-arista");
    expect((within(form).getByLabelText(/Mail relay/i) as HTMLInputElement).value)
      .toBe("smtp.acme.example:587");
    expect(within(form).getByTestId("ticket-conn-secret-email-arista-password")).toHaveTextContent("stored");
    // The password never arrives, so there is no box holding one to leak.
    expect(form.querySelector('input[type="password"]')).toBeNull();
  });

  it("a save that did not touch the secret sends nothing for it", async () => {
    const form = await openEmailForm();
    fireEvent.change(within(form).getByLabelText(/Mail relay/i), {
      target: { value: "smtp.acme.example:465" },
    });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(tacConnectorSave).toHaveBeenCalled());
    const [id, body] = tacConnectorSave.mock.calls[0] as [string, Record<string, unknown>];
    expect(id).toBe("email-arista");
    expect(body.host).toBe("smtp.acme.example:465");
    expect(body).not.toHaveProperty("password");
    expect(Object.keys(body).some((k) => /tenant/i.test(k))).toBe(false);
  });

  it("Replace opens a password box and sends the new value", async () => {
    const form = await openEmailForm();
    fireEvent.click(within(form).getByRole("button", { name: "Replace" }));
    const box = form.querySelector('input[type="password"]') as HTMLInputElement;
    expect(box).toBeTruthy();
    fireEvent.change(box, { target: { value: "rotated" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(tacConnectorSave).toHaveBeenCalled());
    expect((tacConnectorSave.mock.calls[0] as [string, Record<string, unknown>])[1].password).toBe("rotated");
  });

  it("Remove on the secret says what will happen, and sends the empty string", async () => {
    const form = await openEmailForm();
    fireEvent.click(within(form).getAllByRole("button", { name: "Remove" })[0]);
    expect(within(form).getByTestId("ticket-conn-secret-email-arista-password"))
      .toHaveTextContent("will be removed");
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(tacConnectorSave).toHaveBeenCalled());
    expect((tacConnectorSave.mock.calls[0] as [string, Record<string, unknown>])[1].password).toBe("");
  });

  it("Test reports the vendor's own outcome and opens no case", async () => {
    const form = await openEmailForm();
    fireEvent.click(within(form).getByRole("button", { name: "Test" }));
    const result = await screen.findByTestId("ticket-conn-probe-email-arista");
    expect(result).toHaveTextContent("ok");
    expect(result).toHaveTextContent("The vendor answered.");
    expect(tacConnectorTest).toHaveBeenCalledWith("email-arista");
  });

  it("a refused test is reported as a refusal, in the vendor's own words", async () => {
    tacConnectorTest.mockResolvedValue({
      connector_id: "email-arista", outcome: "refused",
      note: "smtp: the relay rejected the stored credentials",
      checked_at: "2026-09-07T00:00:00Z", elapsed_ms: 12,
    });
    const form = await openEmailForm();
    fireEvent.click(within(form).getByRole("button", { name: "Test" }));
    const result = await screen.findByTestId("ticket-conn-probe-email-arista");
    expect(result).toHaveTextContent("The vendor refused these credentials.");
    expect(result).toHaveTextContent("rejected the stored credentials");
  });

  // ── the MANUAL vendor paths (owner, 2026-09-08) ──────────────────────────
  //
  // "Administrator → Ticket Delivery should be the place where customer
  // configures all the details of vendors portals and necessary details."

  const PORTAL_CONFIG = {
    id: "portal-nokia",
    display: "Nokia portal",
    vendor: "nokia",
    section: "portal",
    editable: true,
    configured: false,
    status_note: "No portal details for this tenant yet — add the portal address in RCA Tickets → Vendor case routing.",
    secrets: {},
    portal: {
      enabled: false,
      portal_url: "https://customer.nokia.com/support/s/",
      case_number_pattern: "[A-Za-z0-9][A-Za-z0-9._/-]{2,63}",
    },
  };

  const openPortalForm = async () => {
    tacConnectorConfig.mockResolvedValue(PORTAL_CONFIG);
    tacConnectorSave.mockResolvedValue({ ...PORTAL_CONFIG, configured: true });
    render(<VendorCases />);
    const list = await screen.findByTestId("ticket-connectors");
    fireEvent.click(within(list).getByTestId("ticket-conn-configure-portal-nokia"));
    return await screen.findByTestId("ticket-conn-form-portal-nokia");
  };

  it("opens the portal form on the vendor's published address, and holds no secret", async () => {
    const form = await openPortalForm();
    expect(tacConnectorConfig).toHaveBeenCalledWith("portal-nokia");
    expect((within(form).getByLabelText(/Portal address/i) as HTMLInputElement).value)
      .toBe("https://customer.nokia.com/support/s/");
    expect(within(form).getByLabelText(/Your support account/i)).toBeTruthy();
    expect(within(form).getByLabelText(/What a case number looks like/i)).toBeTruthy();
    expect(form.querySelector('input[type="password"]')).toBeNull();
    // There is nothing to connect to, so there is nothing to test.
    expect(within(form).queryByRole("button", { name: "Test" })).toBeNull();
  });

  it("saves the customer's own portal details, and never a tenant", async () => {
    const form = await openPortalForm();
    fireEvent.click(within(form).getByLabelText(/Open cases with this vendor by portal/i));
    fireEvent.change(within(form).getByLabelText(/Portal address/i), {
      target: { value: "https://partner.example/tac" },
    });
    fireEvent.change(within(form).getByLabelText(/Your support account/i), { target: { value: "NOK-99" } });
    fireEvent.change(within(form).getByLabelText(/What a case number looks like/i), {
      target: { value: "TSR\\d{6}" },
    });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(tacConnectorSave).toHaveBeenCalled());
    const [id, body] = tacConnectorSave.mock.calls[0] as [string, Record<string, unknown>];
    expect(id).toBe("portal-nokia");
    expect(body).toEqual({
      enabled: true,
      portal_url: "https://partner.example/tac",
      support_mailbox: "",
      support_account: "NOK-99",
      case_number_pattern: "TSR\\d{6}",
    });
    expect(Object.keys(body).some((k) => /tenant/i.test(k))).toBe(false);
  });

  it("removing the settings states its one consequence before it happens", async () => {
    const form = await openEmailForm();
    // The row's own Remove is the LAST one: the secret's comes first.
    const removes = within(form).getAllByRole("button", { name: "Remove" });
    fireEvent.click(removes[removes.length - 1]);
    expect(within(form).getByText("Escalations stop offering this path.")).toBeTruthy();
    expect(tacConnectorRemove).not.toHaveBeenCalled();
    fireEvent.click(within(form).getByRole("button", { name: "Remove for good" }));
    await waitFor(() => expect(tacConnectorRemove).toHaveBeenCalledWith("email-arista"));
    // The list re-reads, so the row's chip cannot go stale.
    await waitFor(() => expect(tacConnectors.mock.calls.length).toBeGreaterThan(1));
  });

  it("a refused save keeps the form open and says why", async () => {
    tacConnectorSave.mockRejectedValue(new Error("email: SMTP host must be host:port"));
    const form = await openEmailForm();
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect(await within(form).findByText(/host must be host:port/i)).toBeTruthy();
    expect(screen.getByTestId("ticket-conn-form-email-arista")).toBeTruthy();
  });
});
