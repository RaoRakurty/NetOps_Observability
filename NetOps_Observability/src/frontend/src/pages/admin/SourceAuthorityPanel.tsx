// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SourceAuthorityPanel — Administration → Iris → Knowledge → Details, "Source
// order": which source Iris believes (tracker 337 N-F6).
//
// When several sources report the same device and disagree, Iris uses the
// highest source in this order, says which one it used and what the others
// said. A workspace administrator may reorder it for their own workspace; the
// platform default stays as it is.
//
// §3a: every call is the caller's own workspace (from the token); the panel
// never sends a tenant. Labels come from the server and render as text.

import { useCallback, useEffect, useState } from "react";
import { api, SourceAuthorityClass, SourceAuthorityView } from "../../services/api";
import { operatorError } from "../../lib/errors";
import { OutlinedButton } from "../../components/kit";
import "./iris/irisAdmin.css";

export default function SourceAuthorityPanel() {
  const [view, setView] = useState<SourceAuthorityView | null>(null);
  const [order, setOrder] = useState<SourceAuthorityClass[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const show = (raw: SourceAuthorityView) => {
    // A missing list is an empty one (never trust the shape of an answer).
    const v = { ...raw, order: Array.isArray(raw?.order) ? raw.order : [] };
    setView(v);
    setOrder(v.order);
    setError(null);
  };

  const load = useCallback(async () => {
    try {
      show(await api.sourceAuthority());
    } catch (e) {
      setError(operatorError(e, "The source order could not be loaded."));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const move = (i: number, by: number) => {
    const next = [...order];
    const [item] = next.splice(i, 1);
    next.splice(i + by, 0, item);
    setOrder(next);
    setNotice(null);
  };

  const run = async (what: () => Promise<SourceAuthorityView>, done: string) => {
    setBusy(true);
    setNotice(null);
    try {
      show(await what());
      setNotice(done);
    } catch (e) {
      setError(operatorError(e, "The source order could not be saved."));
    } finally {
      setBusy(false);
    }
  };

  const key = (o: SourceAuthorityClass[]) => o.map((c) => c.class).join(",");
  const changed = view !== null && key(order) !== key(view.order);
  const editable = view?.editable === true;

  // A plain reorder list (Administration → Iris → Knowledge → Details): no card,
  // no numbered boxes — the numbers are the list's own.
  return (
    <div className="ia-modal" style={{ gap: 10 }} data-testid="source-authority">
      {error && <p className="ia-alert" role="alert">{error}</p>}
      {notice && <p className="ia-status" role="status">{notice}</p>}
      {view && (
        <>
          <ol className="ia-order" aria-label="Source order">
            {order.map((c, i) => (
              <li key={c.class}>
                <span className="ia-order-label">{c.label}</span>
                {editable && (
                  <>
                    <OutlinedButton icon="arrow-up" label={`Move ${c.label} up`} disabled={busy || i === 0} onClick={() => move(i, -1)} />
                    <OutlinedButton icon="arrow-down" label={`Move ${c.label} down`} disabled={busy || i === order.length - 1} onClick={() => move(i, 1)} />
                  </>
                )}
              </li>
            ))}
          </ol>
          {editable ? (
            <div className="ia-actions">
              <button
                type="button"
                className="btn"
                disabled={busy || !changed}
                onClick={() =>
                  void run(() => api.sourceAuthoritySave(order.map((c) => c.class)), "Saved. Iris uses this order from its next answer.")
                }
              >
                Save order
              </button>
              <button
                type="button"
                className="btn"
                disabled={busy || !view.customized}
                onClick={() => void run(() => api.sourceAuthorityReset(), "Back to the platform default order.")}
              >
                Use the platform default
              </button>
            </div>
          ) : (
            <p className="ia-note">Changing the order needs the Postgres platform store.</p>
          )}
          <p className="ia-note">
            {view.customized ? `This workspace uses its own order${view.updated_by ? `, last set by ${view.updated_by}` : ""}.` : "This workspace uses the platform default order."}
          </p>
        </>
      )}
    </div>
  );
}
