// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DetailsDialog — the paperwork: ids and dates, limits nothing enforces, what
// expiry does, and how to check the license without us.

import { useState } from "react";
import type { LicenceKey, LicenceView } from "../../services/api";
import {
  capitalise, day, fmtLimit, keyFileBody, keyFileName, keyRoleLabel, verifyCommand,
} from "../../pages/licence.model";
import Icon from "../Icon";
import { Modal } from "../ui";

/** Hands over a text file. False when the browser cannot. */
function saveText(filename: string, body: string): boolean {
  if (typeof URL?.createObjectURL !== "function") return false;
  const url = URL.createObjectURL(new Blob([body], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return true;
}

function factsOf(view: LicenceView): Array<[string, string]> {
  const st = view.state;
  if (st.source === "community" && !st.expires_at) return [];
  const grace = st.grace_days === undefined
    ? ""
    : st.grace_days === 0
      ? "None"
      : `${st.grace_days} days${st.grace_ends_at ? `, until ${day(st.grace_ends_at)}` : ""}`;
  const rows: Array<[string, string]> = [
    ["License ID", st.licence_id ?? ""],
    ["Type", st.trial ? "Trial" : "Subscription"],
    ["Issued", st.issued_at ? day(st.issued_at) : ""],
    ["Expires", st.expires_at ? day(st.expires_at) : ""],
    ["Grace period", grace],
  ];
  return rows.filter(([, value]) => value !== "");
}

function Verify({ keys }: { keys: readonly LicenceKey[] }) {
  const [said, setSaid] = useState<string | null>(null);
  if (keys.length === 0) {
    return <p className="lic-line">This build trusts no signing key, so it can install no license. Report this to Correlix.</p>;
  }
  const command = verifyCommand(keys.find((k) => k.role === "current") ?? keys[0]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setSaid("Copied.");
    } catch {
      setSaid("The browser did not copy it. Select the text instead.");
    }
  };
  const save = (k: LicenceKey) => {
    setSaid(saveText(keyFileName(k.id), keyFileBody(k)) ? `Saved ${keyFileName(k.id)}.` : "The browser did not save the file.");
  };
  return (
    <>
      <pre className="lic-cmd">{command}</pre>
      <div className="lic-actions lic-left">
        <button type="button" className="btn sm" onClick={() => { void copy(); }}>Copy command</button>
      </div>
      <ul className="lic-keys">
        {keys.map((k) => (
          <li key={k.id}>
            <span className="mono">{k.id}</span>
            <span className="lic-quiet">{keyRoleLabel(k.role)}</span>
            <button type="button" className="btn sm" onClick={() => save(k)}>
              <Icon name="key" size={14} /> Download public key
            </button>
          </li>
        ))}
      </ul>
      {said && <p className="lic-line" role="status">{said}</p>}
    </>
  );
}

export default function DetailsDialog({ view, onClose, onRemove }: {
  view: LicenceView; onClose: () => void; onRemove: () => void;
}) {
  const facts = factsOf(view);
  const others = view.ceilings.filter((c) => !c.enforced);
  const provider = view.scope === "platform";
  const removable = provider && (view.state.source === "file" || !!view.state.load_error);
  return (
    <Modal title="License details" onClose={onClose}>
      <div className="lic-dlg">
        {facts.length > 0
          ? <dl className="lic-dl">{facts.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
          : <p className="lic-line">No license installed.</p>}

        {others.length > 0 && (
          <section aria-label="Not enforced">
            <h3>Not enforced</h3>
            <p className="lic-line lic-quiet">Recorded in the license. Nothing is blocked.</p>
            <dl className="lic-dl">
              {others.map((c) => <div key={c.name}><dt>{capitalise(c.label)}</dt><dd>{capitalise(fmtLimit(c.limit))}</dd></div>)}
            </dl>
          </section>
        )}

        <section aria-label="After expiry">
          <h3>After expiry</h3>
          <ul className="lic-plain">
            <li>Grace period: nothing changes.</li>
            <li>After that: Community limits apply, and paid features become view only.</li>
            <li>Devices past the limit stop being monitored.</li>
            <li>Data, sign-in, permissions and tenant separation never change.</li>
          </ul>
        </section>

        {provider && (
          <section aria-label="Verify offline">
            <h3>Verify offline</h3>
            <Verify keys={view.keys ?? []} />
          </section>
        )}

        {provider && (
          <div className="lic-actions lic-foot">
            <a href="#/admin/audit">View audit log</a>
            {removable && <button type="button" className="btn danger" onClick={onRemove}>Remove license…</button>}
          </div>
        )}
      </div>
    </Modal>
  );
}
