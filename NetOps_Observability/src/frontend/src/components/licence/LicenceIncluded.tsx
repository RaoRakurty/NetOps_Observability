// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// LicenceIncluded — the paid capabilities and whether this license has them. A
// capability this release does not have says so, even when the license lists it.

import AskIris from "../AskIris";
import { StatusChip } from "../kit";
import { includedRows } from "../../pages/licence.model";
import type { LicenceView } from "../../services/api";

export default function LicenceIncluded({ view }: { view: LicenceView }) {
  const rows = includedRows(view);
  return (
    <section className="lic-sec" aria-label="What your license includes">
      <h2>What your license includes<AskIris topic="licence.features" label="What your license includes" /></h2>
      {rows.length === 0
        ? <p className="lic-line">The server listed no capabilities. Refresh to read them again.</p>
        : (
          <ul className="lic-included">
            {rows.map((r) => (
              <li key={r.name} data-included={r.text === "Included"}>
                <span>{r.label}</span>
                <StatusChip kind={r.kind} label={r.text} />
              </li>
            ))}
          </ul>
        )}
    </section>
  );
}
