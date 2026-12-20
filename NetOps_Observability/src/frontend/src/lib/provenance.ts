// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// MTTR provenance classes (owner governance policy 5, 2026-12-20). Mirror of
// src/backend/timeintel/provenance.go; both are checked against
// src/backend/timeintel/testdata/provenance-classes.json.

export type ProvenanceClass =
  | "telemetry_verified"
  | "externally_measured"
  | "operator_confirmed"
  | "administrative"
  | "inferred"
  | "estimated"
  | "unknown";

export type MttrFamily = "telemetry" | "external" | "operator" | "";

export interface ProvenanceInfo {
  cls: ProvenanceClass;
  /** The MTTR this time may feed; "" = excluded from every MTTR. */
  family: MttrFamily;
  /** What an operator reads. */
  label: string;
}

/** Most trusted first, the same order as the backend. */
export const PROVENANCE_CLASSES: readonly ProvenanceInfo[] = [
  { cls: "telemetry_verified", family: "telemetry", label: "Measured by Correlix" },
  { cls: "externally_measured", family: "external", label: "Measured by another system" },
  { cls: "operator_confirmed", family: "operator", label: "Confirmed by an operator" },
  { cls: "administrative", family: "", label: "Administrative time, not a measurement" },
  { cls: "inferred", family: "", label: "Inferred, not measured" },
  { cls: "estimated", family: "", label: "Estimated" },
  { cls: "unknown", family: "", label: "Source unknown" },
];

/** The entry for a class; anything unrecognised reads as unknown. */
export function provenanceOf(cls: string | null | undefined): ProvenanceInfo {
  return PROVENANCE_CLASSES.find((p) => p.cls === cls) ?? PROVENANCE_CLASSES[PROVENANCE_CLASSES.length - 1];
}

/** Whether a time of this class is a measurement that may feed an MTTR. */
export function isMeasured(cls: string | null | undefined): boolean {
  return provenanceOf(cls).family !== "";
}
