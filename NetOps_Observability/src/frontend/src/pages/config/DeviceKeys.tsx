// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceKeys — the SSH key Correlix saved for each device, and the administrator's
// confirmation that it is really that device's (owner, 2026-12-14). Confirming
// sends back the fingerprints that were on screen, so a key that changed meanwhile
// is refused. The server takes the workspace from the caller (§3a).

import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type DeviceKeyRow, type DeviceKeyState, type DeviceKeysView } from "../../services/api";
import { operatorError } from "../../lib/errors";
import { fmtDateTime } from "../../lib/time";
import { StatusChip, type StatusKind } from "../../components/kit";

const SHOWN: Record<DeviceKeyState, { kind: StatusKind; label: string }> = {
  none: { kind: "neutral", label: "Not seen yet" },
  unconfirmed: { kind: "warn", label: "Not confirmed" },
  changed: { kind: "bad", label: "Changed" },
  confirmed: { kind: "ok", label: "Confirmed" },
};

const confirmable = (d: DeviceKeyRow) => d.state === "unconfirmed" || d.state === "changed";

/** Compares a pasted list (one device and SHA256 fingerprint on each line, as
 *  `ssh-keygen -l` prints them) with the saved keys. A device may have several
 *  keys, so it differs only when none of its lines match. */
export function comparePasted(text: string, devices: DeviceKeyRow[]): { same: string[]; differ: string[] } {
  const listed = new Map<string, Set<string>>();
  for (const line of text.split("\n")) {
    const fp = /SHA256:[A-Za-z0-9+/]{43}/.exec(line)?.[0];
    if (!fp) continue;
    for (const word of line.replace(fp, " ").split(/[\s,;]+/)) {
      const host = word.replace(/^\[(.+)\](:\d+)?$/, "$1").toLowerCase();
      if (host) listed.set(host, (listed.get(host) ?? new Set()).add(fp));
    }
  }
  const same: string[] = [], differ: string[] = [];
  for (const d of devices) {
    const keys = [...(listed.get(d.address.toLowerCase()) ?? []), ...(listed.get(d.name.toLowerCase()) ?? [])];
    if (!d.fingerprint || !keys.length) continue;
    if (!keys.includes(d.fingerprint)) differ.push(d.name);
    else if (confirmable(d)) same.push(d.id);
  }
  return { same, differ };
}

export default function DeviceKeys() {
  const [view, setView] = useState<DeviceKeysView | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [pasted, setPasted] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ bad: boolean; text: string } | null>(null);

  const load = useCallback(async (filter: string, live: () => boolean) => {
    try {
      const v = await api.deviceKeys(filter);
      if (!live()) return;
      setView(v);
      setPicked(new Set());
      setLoadErr(null);
    } catch (e) {
      if (live()) setLoadErr(operatorError(e, "The saved fingerprints could not be loaded."));
    }
  }, []);
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => { void load(q.trim(), () => live); }, q ? 300 : 0);
    return () => { live = false; clearTimeout(t); };
  }, [load, q]);

  const devices = useMemo(() => view?.devices ?? [], [view]);
  const open = useMemo(() => devices.filter(confirmable), [devices]);
  const differ = useMemo(() => comparePasted(pasted, devices).differ, [pasted, devices]);

  const toggle = (id: string) => setPicked((was) => {
    const next = new Set(was);
    if (!next.delete(id)) next.add(id);
    return next;
  });
  const paste = (text: string) => {
    setPasted(text);
    setPicked(new Set(comparePasted(text, devices).same));
  };
  const confirm = async () => {
    const chosen = open.filter((d) => picked.has(d.id));
    setBusy(true);
    setNotice(null);
    try {
      await api.confirmDeviceKeys(chosen.map((d) => ({ id: d.id, fingerprint: d.fingerprint })));
      setNotice({ bad: false, text: `${chosen.length === 1 ? "1 fingerprint" : `${chosen.length} fingerprints`} confirmed.` });
      setPasted("");
    } catch (e) {
      setNotice({ bad: true, text: operatorError(e, "Nothing was confirmed.") });
    }
    await load(q.trim(), () => true);
    setBusy(false);
  };

  const heading = <h3 id="devkeys-h" style={{ margin: "20px 0 8px", fontSize: 16 }}>Device fingerprints</h3>;
  if (loadErr) return <section aria-labelledby="devkeys-h">{heading}<p className="empty cfg-bad" role="alert">{loadErr}</p></section>;
  if (!view) return <section aria-labelledby="devkeys-h">{heading}<p className="empty" role="status">Loading…</p></section>;
  if (!view.workspace) {
    return <section aria-labelledby="devkeys-h">{heading}<p className="empty" role="note">Each workspace confirms its own devices. Open one workspace to see them.</p></section>;
  }

  const left = (view.counts.unconfirmed ?? 0) + (view.counts.changed ?? 0);
  const known = left + (view.counts.confirmed ?? 0);
  const canPick = view.can_edit && open.length > 0;
  return (
    <section aria-labelledby="devkeys-h" style={{ fontSize: 14 }} data-testid="device-keys">
      {heading}
      <p style={{ display: "flex", alignItems: "center", gap: 10, margin: "4px 0 10px" }}>
        <StatusChip kind={left ? "warn" : known ? "ok" : "neutral"} label={left ? `${left} to confirm` : known ? "All confirmed" : "None saved"} />
        <span>Compare each fingerprint with the device&apos;s own, then confirm it.</span>
      </p>
      <div className="devkeys-tools">
        <input type="search" className="form-input" aria-label="Find a device" placeholder="Name or address" value={q} onChange={(e) => setQ(e.target.value)} />
        {view.can_edit && (
          <button type="button" className="btn" disabled={busy || picked.size === 0} onClick={() => { void confirm(); }}>
            {busy ? "Confirming…" : picked.size ? `Confirm ${picked.size} selected` : "Confirm selected"}
          </button>
        )}
        {view.matching > devices.length && <span>Showing {devices.length} of {view.matching}. Search to find the rest.</span>}
      </div>
      {canPick && (
        <details className="devkeys-paste">
          <summary>Compare with a list</summary>
          <textarea aria-label="Your list of fingerprints" className="form-input mono" spellCheck={false} value={pasted} onChange={(e) => paste(e.target.value)}
            placeholder="One device on each line: its name or address, and its SHA256 fingerprint" />
          {pasted && (
            <p role="status" className={differ.length ? "cfg-bad" : undefined}>
              {picked.size} selected.{differ.length > 0 && ` Different from your list: ${differ.join(", ")}. Do not confirm ${differ.length === 1 ? "it" : "them"}.`}
            </p>
          )}
        </details>
      )}
      {devices.length === 0 ? <p className="empty">{q ? "No device matches." : "No devices yet."}</p> : (
        <div className="devkeys-scroll">
          <table className="ds-table" aria-label="Device fingerprints">
            <thead>
              <tr>
                {view.can_edit && (
                  <th scope="col">
                    <input type="checkbox" aria-label="Select all" disabled={busy || !canPick} checked={canPick && open.every((d) => picked.has(d.id))}
                      onChange={(e) => setPicked(new Set(e.target.checked ? open.map((d) => d.id) : []))} />
                  </th>
                )}
                <th scope="col">Device</th><th scope="col">Address</th><th scope="col">Fingerprint</th><th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.id}>
                  {view.can_edit && (
                    <td>{confirmable(d) && <input type="checkbox" aria-label={`Select ${d.name}`} disabled={busy} checked={picked.has(d.id)} onChange={() => toggle(d.id)} />}</td>
                  )}
                  <th scope="row" style={{ textAlign: "left", fontWeight: 500, textTransform: "none", letterSpacing: "normal" }}>{d.name}</th>
                  <td className="mono">{d.address}</td>
                  <td className="mono">{d.fingerprint || "—"}</td>
                  <td>
                    <StatusChip kind={SHOWN[d.state].kind} label={SHOWN[d.state].label}
                      title={d.confirmed_by ? `${d.confirmed_by}, ${fmtDateTime(d.confirmed_at)}` : undefined} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className={`mini-meta cfg-note${notice?.bad ? " cfg-bad" : ""}`} role="status" aria-live="polite">
        {notice?.text ?? (view.can_edit ? "" : "Only the workspace administrator can confirm a fingerprint.")}
      </p>
    </section>
  );
}
