// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceSshKey — the SSH key Correlix saved for this device, and the one way to
// replace it. Correlix refuses a device whose key changed, which is right when
// somebody is impersonating it and a dead end when it was simply replaced; this
// is the way out of the dead end. It shows a fingerprint, never a login.
//
// The server is the authority on who may do this and records it in the audit
// log; hiding the button for a read-only user is a courtesy.

import { useEffect, useState } from "react";
import { api, type Device } from "../../services/api";
import { operatorError } from "../../lib/errors";

export default function DeviceSshKey({ device }: { device: Device }) {
  const [key, setKey] = useState<string | null>(null);
  const [canWrite, setCanWrite] = useState(false);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setKey(null); setAsking(false); setNote(null); setFailed(null);
    api.deviceSshKey(device.id)
      .then((r) => { if (live) setKey(r.fingerprint); })
      .catch((e) => { if (live) setFailed(operatorError(e, "The saved SSH key could not be loaded.")); });
    api.permissions()
      .then((p) => { if (live) setCanWrite((p.permissions.infrastructure ?? 0) >= 2); })
      .catch(() => { if (live) setCanWrite(false); });
    return () => { live = false; };
  }, [device.id]);

  const forget = async () => {
    setBusy(true); setFailed(null);
    try {
      await api.forgetDeviceSshKey(device.id);
      setKey(""); setAsking(false);
      setNote("Key removed. Correlix will save the key the device presents on the next connection.");
    } catch (e) {
      setFailed(operatorError(e, "The saved SSH key was not removed."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="ddp-sshkey" aria-label="Saved SSH key">
      <h3>Saved SSH key</h3>
      {key !== null && (key
        ? <p><span className="mono">{key}</span></p>
        : !note && <p>None yet. Correlix saves the device&apos;s key the first time it connects over SSH.</p>)}
      {key && canWrite && !asking && (
        <button type="button" className="btn" onClick={() => setAsking(true)}>Remove saved key…</button>
      )}
      {key && asking && (
        <div role="group" aria-label="Confirm removing the saved key">
          <p>
            Remove it only if this device was replaced or its SSH key was changed on purpose.
            Correlix will trust the next key that answers at {device.address}.
          </p>
          <button type="button" className="btn" disabled={busy} onClick={() => { void forget(); }}>
            {busy ? "Removing…" : "Remove key"}
          </button>{" "}
          <button type="button" className="btn" disabled={busy} onClick={() => setAsking(false)}>Cancel</button>
        </div>
      )}
      <p role="status" aria-live="polite" className={failed ? "cfg-bad" : undefined}>{failed ?? note ?? ""}</p>
    </section>
  );
}
