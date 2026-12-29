// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useEffect, useState } from "react";
import { api, type CorrTimeline, type RcaPathAttribution } from "../../services/api";
import { nameDevicesDeep, useDeviceNames } from "../../lib/deviceNames";
import { readCaseBrief, type CaseBrief } from "./caseBrief";
import RcaPathCausality from "./RcaPathCausality";
import { readTopologyContext, type TopologyContext } from "./topologyContext";

interface CaseReport { path: RcaPathAttribution | null; context: TopologyContext | null; brief: CaseBrief | null }

/** What the report of a case says about its path and place: undefined while it loads, null when it could not be read. */
export function useCaseReport(id: string | undefined): CaseReport | null | undefined {
  const [got, setGot] = useState<{ id: string; report: CaseReport | null }>();
  const names = useDeviceNames();
  useEffect(() => {
    if (!id) return;
    let alive = true;
    api.rcaReportJson(id)
      .then((r) => { if (alive) setGot({ id, report: { path: r?.path_attribution ?? null, context: readTopologyContext(r), brief: readCaseBrief(r) } }); })
      .catch(() => { if (alive) setGot({ id, report: null }); });
    return () => { alive = false; };
  }, [id]);
  if (!got || got.id !== id) return undefined; // never the report of the case shown before
  return got.report && { ...got.report, brief: nameDevicesDeep(got.report.brief, names) };
}

/**
 * The path of one case for an overview panel: the failure and the place its own report
 * states. The panel reads the report, so it cannot name another failure than the case page.
 */
export default function CasePath({ id, timeline, ownership }: { id: string; timeline: CorrTimeline; ownership?: string }) {
  const report = useCaseReport(id);
  if (report === undefined) return <p className="empty" role="status">Reading the report…</p>;
  return (
    <>
      {report?.brief && <p style={{ overflowWrap: "anywhere" }}><b>{report.brief.headline}</b></p>}
      <RcaPathCausality data={report?.path} timeline={timeline} context={report?.context} location={report?.brief?.location} ownership={ownership} />
    </>
  );
}

/**
 * One line about a case for an overview: the headline of its report. Without a report it names
 * the matched pattern, and a device only when the case has one; the first of several would be a guess.
 */
export function useCaseLine(id: string | undefined, pattern: string, devices: string[]): string {
  const report = useCaseReport(id);
  if (report === undefined) return "Reading the report…";
  return report?.brief?.headline ?? (devices.length === 1 ? `${pattern} on ${devices[0]}` : pattern);
}
