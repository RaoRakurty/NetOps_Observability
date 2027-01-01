// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import type { CaseBrief, CaseNext } from "./caseBrief";

export function NextCheck({ next }: { next: CaseNext }) {
  if (!next.check) return null;
  return (
    <>
      <span><b>{next.owner}:</b> {next.check}</span>
      {next.outcomes.length > 0 && (
        <ul className="rw-outcomes">
          {next.outcomes.map((o, i) => <li key={i}><b>{o.if}:</b> {o.then}</li>)}
        </ul>
      )}
    </>
  );
}

/** The report's first view, under the case title: its sentences, unchanged. */
export function BriefRows({ brief }: { brief: CaseBrief }) {
  return (
    <div className="rw-brief" data-testid="rca-brief">
      {brief.marker && <p className="rw-brief-marker">{brief.marker}</p>}
      <dl className="rw-brief-rows">
        {brief.finding && <><dt>Finding</dt><dd>{brief.finding}</dd></>}
        {brief.proven && <><dt>Established</dt><dd>{brief.proven}</dd></>}
        <dt>Impact</dt><dd>{brief.impact}</dd>
        <dt>Current state</dt><dd>{brief.now}</dd>
        <dt>Next action</dt><dd><NextCheck next={brief.next} /></dd>
        <dt>Ticket</dt><dd>{brief.ticket}</dd>
        {brief.caseStatus && <><dt>Case</dt><dd>{brief.caseStatus}</dd></>}
      </dl>
    </div>
  );
}

/** Shown when the report was not read: the page writes no assessment instead. */
export function BriefMissing() {
  return (
    <section className="rw-panel rw-brief-missing" data-testid="rca-brief-missing">
      <p className="rw-brief-headline">The incident report is not loaded</p>
      <p className="rw-doc-text">What is below comes from the raw evidence. Nothing here is confirmed. Reload the case to read the report.</p>
    </section>
  );
}
