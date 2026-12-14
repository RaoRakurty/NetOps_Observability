// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RemoveDialog — says what removing a license really does: the Community device
// limit is a hard one, so devices past it stop being monitored.

import { useState } from "react";
import { api, type LicenceView } from "../../services/api";
import { operatorError } from "../../lib/errors";
import { confirmMatches } from "../../pages/licence.model";
import { Modal } from "../ui";

export default function RemoveDialog({ view, onClose, onRemoved }: {
  view: LicenceView; onClose: () => void; onRemoved: (next: LicenceView) => void;
}) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const token = view.state.licence_id || "remove";

  const remove = async () => {
    setBusy(true);
    setError(null);
    try {
      onRemoved(await api.deleteLicence());
    } catch (e: unknown) {
      setError(operatorError(e, "The server gave no reason."));
      setBusy(false);
    }
  };

  return (
    <Modal title="Remove license?" onClose={onClose}>
      <div className="lic-dlg">
        <p className="lic-line">
          Community limits apply right away. Devices past the limit stop being monitored. No data is deleted.
        </p>
        <label className="lic-field">
          <span>Type <span className="mono">{token}</span> to confirm</span>
          <input className="lic-input mono" value={typed} disabled={busy} onChange={(e) => setTyped(e.target.value)} />
        </label>
        {error && <div className="lic-failure" role="alert"><strong>License not removed.</strong><span>{error}</span></div>}
        <div className="lic-actions">
          <button type="button" className="btn" disabled={busy} onClick={onClose}>Keep license</button>
          <button type="button" className="btn danger" disabled={busy || !confirmMatches(typed, token)} onClick={() => { void remove(); }}>
            {busy ? "Removing…" : "Remove license"}
          </button>
        </div>
      </div>
    </Modal>
  );
}
