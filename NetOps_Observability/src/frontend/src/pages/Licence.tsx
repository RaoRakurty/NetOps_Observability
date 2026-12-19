// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Licence.tsx — the License page: am I licensed and until when, how much room is
// left, what is included. Installing, the paperwork and the usage report are
// dialogs.
//
// One page, two payloads: the server answers either the whole license (platform)
// or one tenant's view of it, and the page follows `view.scope`, never its own
// idea of who is looking. What a tenant may not see is absent from the payload
// and is left out here, not shown as "missing".

import { useCallback, useEffect, useState } from "react";
import { api, type LicenceView } from "../services/api";
import { useAuth } from "../hooks/useAuth";
import { operatorError } from "../lib/errors";
import { OutlinedButton, PageHeader } from "../components/kit";
import { Skeleton } from "../components/ui";
import DetailsDialog from "../components/licence/DetailsDialog";
import InstallDialog from "../components/licence/InstallDialog";
import LicenceIncluded from "../components/licence/LicenceIncluded";
import LicenceLimits from "../components/licence/LicenceLimits";
import LicenceSummary from "../components/licence/LicenceSummary";
import RemoveDialog from "../components/licence/RemoveDialog";
import UsageReportDialog from "../components/licence/UsageReportDialog";
import { installedText } from "./licence.model";

type Dialog = "install" | "details" | "remove" | "usage" | null;

export default function Licence() {
  const { user } = useAuth();
  const [view, setView] = useState<LicenceView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [dialog, setDialog] = useState<Dialog>(null);
  const [done, setDone] = useState<string | null>(null);

  const read = useCallback(() => {
    setLoading(true);
    api.getLicence()
      .then((v) => { setView(v); setError(null); })
      // A failed read claims nothing: an old edition beside an error would still
      // be read as the one in force.
      .catch((e: unknown) => { setView(null); setError(operatorError(e, "Check the connection and try again.")); })
      .finally(() => setLoading(false));
  }, []);
  useEffect(() => { read(); }, [read]);

  const close = useCallback(() => setDialog(null), []);
  const changed = (next: LicenceView, said: string) => {
    setView(next);
    setError(null);
    setDialog(null);
    setDone(said);
  };

  const provider = view?.scope === "platform";
  const replacing = view?.state.source === "file" || !!view?.state.load_error;

  return (
    <div className="lic-page">
      <PageHeader
        icon="badge-check"
        title="License"
        actions={(
          <>
            <OutlinedButton icon="refresh" disabled={loading} onClick={() => { setDone(null); read(); }}>Refresh</OutlinedButton>
            {provider && (
              <button type="button" className="btn accent" onClick={() => setDialog("install")}>
                {replacing ? "Replace license" : "Install license"}
              </button>
            )}
          </>
        )}
      />
      <p className="lic-done" role="status">{done}</p>

      {error && (
        <div className="lic-failure" role="alert">
          <strong>The license could not be read.</strong>
          <span>{error}</span>
          <button type="button" className="btn" onClick={read}>Try again</button>
        </div>
      )}
      {!view && !error && (
        <div className="lic-sec" aria-busy="true" aria-label="Loading the license">
          <Skeleton w={180} h={28} />
          <Skeleton w="100%" h={84} />
          <Skeleton w="100%" h={96} />
        </div>
      )}
      {view && (
        <>
          <LicenceSummary view={view} platformAdmin={!!user?.platform_admin} />
          <div className="lic-more">
            <button type="button" className="btn" onClick={() => setDialog("details")}>License details</button>
            <button type="button" className="btn" onClick={() => setDialog("usage")}>Usage report</button>
          </div>
          <LicenceLimits view={view} onDetails={() => setDialog("details")} />
          <LicenceIncluded view={view} />

          {dialog === "install" && <InstallDialog view={view} onClose={close} onInstalled={(v) => changed(v, installedText(v))} />}
          {dialog === "details" && <DetailsDialog view={view} onClose={close} onRemove={() => setDialog("remove")} />}
          {dialog === "remove" && <RemoveDialog view={view} onClose={close} onRemoved={(v) => changed(v, "License removed. Community limits apply.")} />}
          {dialog === "usage" && <UsageReportDialog onClose={close} />}
        </>
      )}
    </div>
  );
}
