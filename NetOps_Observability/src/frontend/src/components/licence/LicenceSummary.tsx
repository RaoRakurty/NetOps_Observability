// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// LicenceSummary — am I licensed, as what, until when. One sentence only when
// something needs attention; a refused file is the loudest thing here.

import { StatusChip } from "../kit";
import { capitalise, expiryText, licenceStatus } from "../../pages/licence.model";
import type { LicenceView } from "../../services/api";

export default function LicenceSummary({ view, platformAdmin }: { view: LicenceView; platformAdmin: boolean }) {
  const st = view.state;
  const status = licenceStatus(view);
  // A refused file's dates are not in force, so they are not shown as facts.
  const expires = status.reason ? null : expiryText(view);
  const support = [capitalise(st.support?.level ?? ""), st.support?.contact].filter(Boolean).join(" · ");
  // Customer and support are not in a tenant's payload: the row is left out, not
  // shown as "missing".
  const facts = [
    ["Licensed to", st.customer],
    ["Expires", expires],
    ["Support", support],
  ].filter((f): f is [string, string] => !!f[1]);

  return (
    <section className="lic-sec" aria-label="License">
      <div className="lic-edition">
        <h2>{status.edition}</h2>
        <StatusChip kind={status.chip.kind} label={status.chip.label} />
      </div>
      {status.sentence && (
        <p className="lic-line">
          {status.sentence}
          {status.reason && <> Reason: <span className="lic-verbatim">{status.reason}</span></>}
        </p>
      )}
      {facts.length > 0 && (
        <dl className="lic-dl">
          {facts.map(([label, value]) => (
            <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
          ))}
        </dl>
      )}
      {view.scope === "tenant" && (
        <p className="lic-line lic-quiet">
          {platformAdmin
            ? "Read-only here. Switch to All tenants to change it."
            : "Read-only. Your platform administrator manages this license."}
        </p>
      )}
    </section>
  );
}
