// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// AlertContacts — the workspace's own email addresses and SMS numbers for
// alerts (A5, owner policy 2026-12-03: critical alerts go out "in all the
// possible ways the customer configures"). Rendered on Notifications for every
// administrator; the platform's SMTP relay / Twilio / SNS provider carries the
// messages, so this card never asks for a provider secret. What reaches which
// kind of contact (critical → every contact; warnings and the digest → email)
// is the explain topic behind the (i), not a paragraph here.

import { useEffect, useState } from "react";
import { api, AlertContact, AlertContactKind, AlertContactsView } from "../../services/api";
import { operatorError } from "../../lib/errors";
import AskIris from "../../components/AskIris";
import { StatusChip } from "../../components/kit";

const RECEIVES: Record<AlertContactKind, string> = {
  email: "Critical, warnings, digest",
  sms: "Critical only",
};

export function contactName(c: AlertContact): string {
  return c.label ? `${c.label} (${c.address})` : c.address;
}

export default function AlertContacts() {
  const [view, setView] = useState<AlertContactsView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [kind, setKind] = useState<AlertContactKind>("email");
  const [address, setAddress] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const load = () => {
    let alive = true;
    api.alertContacts()
      .then((v) => { if (alive) { setView(v); setErr(null); } })
      .catch((e: unknown) => { if (alive) setErr(operatorError(e, "Alert contacts could not be loaded.")); });
    return () => { alive = false; };
  };
  useEffect(load, []);

  const run = async (key: string, fn: () => Promise<unknown>, done: string) => {
    setBusy(key); setMsg(null); setErr(null);
    try {
      await fn();
      setMsg(done);
      load();
    } catch (e) {
      setErr(operatorError(e, "That did not work."));
    } finally {
      setBusy(null);
    }
  };

  const add = () => {
    const a = address.trim();
    if (!a) { setErr(kind === "email" ? "Enter an email address." : "Enter a phone number, such as +14155550123."); return; }
    void run("add", async () => {
      await api.createAlertContact({ kind, address: a, label: label.trim() || undefined });
      setAddress(""); setLabel("");
    }, "Contact added.");
  };

  const contacts = view?.contacts ?? [];
  const providers = view?.providers;
  const smsProvider = providers?.sms === "twilio" ? "Twilio" : providers?.sms === "sns" ? "Amazon SNS" : "";

  return (
    <div className="card" data-testid="alert-contacts">
      <div className="admin-card-head">
        <h2>Alert contacts</h2>
      </div>
      <p className="mini-meta">
        Critical alerts reach every contact.
        <AskIris topic="notify.alert-contacts" label="alert contacts" />
      </p>

      {providers && (
        <div className="admin-actions" aria-label="Delivery providers">
          <StatusChip kind={providers.email ? "ok" : "neutral"} label={providers.email ? "Email ready" : "Email not set up"}
            title={providers.email ? "The platform's email relay carries email contacts." : "The platform administrator has not set up an email relay."} />
          <StatusChip kind={smsProvider ? "ok" : "neutral"} label={smsProvider ? `SMS ready (${smsProvider})` : "SMS not set up"}
            title={smsProvider ? "The platform's SMS provider carries SMS contacts." : "The platform administrator has not set up Twilio or Amazon SNS."} />
        </div>
      )}

      {err && <div className="adm-line" role="alert" style={{ color: "var(--bad)" }}>{err}</div>}
      {msg && <div className="adm-line" role="status">{msg}</div>}

      {contacts.length === 0 ? (
        <div className="empty">No alert contacts yet.</div>
      ) : (
        <table className="ds-table" style={{ width: "100%", marginBottom: 12 }}>
          <thead>
            <tr><th>Kind</th><th>Address</th><th>Receives</th><th>Status</th><th></th></tr>
          </thead>
          <tbody>
            {contacts.map((c) => (
              <tr key={c.id}>
                <td>{c.kind === "sms" ? "SMS" : "Email"}</td>
                <td>{contactName(c)}</td>
                <td>{RECEIVES[c.kind]}</td>
                <td>
                  <StatusChip kind={c.enabled ? "ok" : "off"} label={c.enabled ? "On" : "Off"} />
                  {c.last_test && (
                    <> <StatusChip kind={c.last_test === "sent" ? "ok" : "failed"} label={c.last_test === "sent" ? "Test sent" : "Test failed"}
                      title={c.last_test_at ? `Last test ${new Date(c.last_test_at).toLocaleString()}` : undefined} /></>
                  )}
                </td>
                <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                  <button className="btn" type="button" disabled={busy !== null}
                    onClick={() => void run(`test-${c.id}`, () => api.testAlertContact(c.id), `Test sent to ${contactName(c)}.`)}>
                    {busy === `test-${c.id}` ? "Sending…" : "Send test"}
                  </button>
                  <button className="btn" type="button" disabled={busy !== null}
                    onClick={() => void run(`toggle-${c.id}`, () => api.updateAlertContact(c.id, { enabled: !c.enabled, label: c.label ?? "" }),
                      c.enabled ? "Contact turned off." : "Contact turned on.")}>
                    {c.enabled ? "Turn off" : "Turn on"}
                  </button>
                  <button className="btn danger" type="button" disabled={busy !== null}
                    onClick={() => void run(`del-${c.id}`, () => api.deleteAlertContact(c.id), "Contact removed.")}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <div className="form-grid">
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: "var(--fs-meta)", color: "var(--muted)" }}>
          <span>Kind</span>
          <select aria-label="Contact kind" value={kind} onChange={(e) => setKind(e.target.value as AlertContactKind)}
            style={{ padding: 8, color: "var(--fg)", border: "1px solid var(--panel-border)", borderRadius: 6, background: "var(--bg)" }}>
            <option value="email">Email</option>
            <option value="sms">SMS</option>
          </select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: "var(--fs-meta)", color: "var(--muted)" }}>
          <span>{kind === "email" ? "Email address" : "Phone number"}</span>
          <input aria-label={kind === "email" ? "Email address" : "Phone number"} value={address}
            placeholder={kind === "email" ? "noc@example.com" : "+14155550123"}
            onChange={(e) => setAddress(e.target.value)}
            style={{ padding: 8, color: "var(--fg)", border: "1px solid var(--panel-border)", borderRadius: 6, background: "var(--bg)" }} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: "var(--fs-meta)", color: "var(--muted)" }}>
          <span>Label</span>
          <input aria-label="Label" value={label} placeholder="NOC on-call" onChange={(e) => setLabel(e.target.value)}
            style={{ padding: 8, color: "var(--fg)", border: "1px solid var(--panel-border)", borderRadius: 6, background: "var(--bg)" }} />
        </label>
      </div>
      <div className="admin-actions">
        <button className="btn accent" type="button" disabled={busy !== null} onClick={add}>
          {busy === "add" ? "Adding…" : "Add contact"}
        </button>
        {view && (
          <span className="adm-line">
            {contacts.filter((c) => c.kind === "email").length} of {view.limits.email} email ·{" "}
            {contacts.filter((c) => c.kind === "sms").length} of {view.limits.sms} SMS
          </span>
        )}
      </div>
    </div>
  );
}
