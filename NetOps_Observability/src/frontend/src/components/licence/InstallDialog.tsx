// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// InstallDialog — choose or paste a license, see what it says, install it.
// Choosing a file only fills the box. The server alone decides whether a file is
// good, and its refusal is shown word for word.

import { useMemo, useState } from "react";
import { api, type LicenceView } from "../../services/api";
import { httpFailure, operatorError } from "../../lib/errors";
import { checkDocument, previewDocument, refusalReason } from "../../pages/licence.model";
import { Modal } from "../ui";

type Failure = { title: string; reason?: string };

function failureOf(e: unknown): Failure {
  const http = httpFailure(e);
  if (!http) return { title: "No answer from the server. Refresh to see whether it was installed." };
  if (http.status === 400) {
    return { title: "License refused. Nothing changed.", reason: refusalReason(e, "The server gave no reason.") };
  }
  return { title: "License not installed.", reason: operatorError(e, "The server gave no reason.") };
}

export default function InstallDialog({ view, onClose, onInstalled }: {
  view: LicenceView; onClose: () => void; onInstalled: (next: LicenceView) => void;
}) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const replacing = view.state.source === "file" || !!view.state.load_error;
  const title = replacing ? "Replace license" : "Install license";
  const preview = useMemo(() => previewDocument(text, view), [text, view]);

  const choose = async (file: File | undefined) => {
    if (!file) return;
    setFailure(null);
    try {
      setText(await file.text());
    } catch {
      setFailure({ title: "This file could not be read. Paste its text instead." });
    }
  };

  const install = async () => {
    const check = checkDocument(text);
    if (!check.ok) { setFailure({ title: check.reason }); return; }
    setBusy(true);
    setFailure(null);
    try {
      onInstalled(await api.putLicence(check.document));
    } catch (e: unknown) {
      setFailure(failureOf(e));
      setBusy(false);
    }
  };

  return (
    <Modal title={title} onClose={onClose}>
      <div className="lic-dlg">
        <label className="lic-field">
          <span>Choose file</span>
          <input type="file" disabled={busy} onChange={(e) => { void choose(e.target.files?.[0]); }} />
        </label>
        <label className="lic-field">
          <span>License text</span>
          <textarea
            className="lic-input mono" rows={6} spellCheck={false} value={text} disabled={busy}
            onChange={(e) => { setText(e.target.value); setFailure(null); }}
          />
        </label>
        {preview && (
          <div className="lic-line" role="status">
            {preview.text}
            {preview.warnings.map((w) => <strong key={w} className="lic-warnline">{w}</strong>)}
          </div>
        )}
        {failure && (
          <div className="lic-failure" role="alert">
            <strong>{failure.title}</strong>
            {failure.reason && <span>Reason: <span className="lic-verbatim">{failure.reason}</span></span>}
          </div>
        )}
        <p className="lic-line lic-quiet">
          Checked on this server. No internet needed.
          {replacing && " Keep a copy of the old file. Correlix does not."}
        </p>
        <div className="lic-actions">
          <button type="button" className="btn" disabled={busy} onClick={onClose}>Cancel</button>
          <button type="button" className="btn accent" disabled={busy || !text.trim()} onClick={() => { void install(); }}>
            {busy ? "Installing…" : "Install license"}
          </button>
        </div>
        {view.path && <p className="lic-line lic-quiet">Or place the file at <span className="mono">{view.path}</span>.</p>}
      </div>
    </Modal>
  );
}
