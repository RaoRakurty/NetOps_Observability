# MTTR provenance classes

**Owner policy:** governance policy 5, 2026-12-20.
**Status:** the classes and the one mapping are built (P5-1:
`src/backend/timeintel/provenance.go`, mirror
`src/frontend/src/lib/provenance.ts`). Nothing reads them yet. P5-2 to P5-5
stamp them per incident, carry them into rollups and show coverage.

## The seven classes

Each lifecycle time gets one class, which says how much it can be trusted as a
measurement.

| Class | Meaning | Feeds |
|---|---|---|
| `telemetry_verified` | Correlix measured it. Onset and recovery count only from qualifying evidence of the right scope. | Telemetry MTTR |
| `externally_measured` | Another system measured it and says how (a monitor, a paging system's acknowledgement time). | External MTTR |
| `operator_confirmed` | A named operator recorded it, or ServiceNow's `u_correlix_recovered_at`. | Operator MTTR |
| `administrative` | A process step: ticket resolved, case closed, post-mortem done. | Nothing |
| `inferred` | Derived from indirect evidence: the last anomaly, the end of a quiet window. | Nothing |
| `estimated` | Generated or approximated. | Nothing |
| `unknown` | Nobody can say how it was obtained. | Nothing |

The three MTTR families never mix. An MTTR built from operator times is
reported as the operator MTTR, never as the telemetry MTTR.

## The mapping

`ClassOf(event, source, ref)` is the only place a time gets its class. It errs
low: when the evidence for a higher class is missing, the time gets the lower
one.

- **Never a restoration.** A ticket resolution or case closure is
  `administrative`; a last anomaly or quiet-window end is `inferred`. This holds
  whoever entered the time, operators included. The `resolved`, `closed` and
  `postmortem_completed` events are always `administrative`.
- **Correlix's own processing times** are `telemetry_verified`: first signal,
  detection, correlation, RCA candidate, root domain, owner, evidence ready.
- **Onset** is `telemetry_verified` only when it is the first qualifying
  anomaly; **recovery** only when `rca.ReconcileRecovery` found qualifying
  evidence. Otherwise both are `inferred`.
- **Operator entry** is `operator_confirmed` only with a named actor; without
  one it is `unknown`.
- **ITSM**:
  - ServiceNow's restoration field on a recovery → `operator_confirmed`;
  - a monitor's measurement, or a ticket's creation or acknowledgement time →
    `externally_measured`;
  - anything else → `administrative`.
- **Imported** times keep their original class only when both that class and a
  reference to their origin come with them. Otherwise they are `unknown`.
- **Synthetic** times are `estimated`.

## Tests

- `timeintel/provenance_test.go`: positive, negative, contradictory and
  missing-evidence cases; 17 mutants, all killed.
- `src/frontend/src/lib/provenance.test.ts` and the Go test both check against
  `timeintel/testdata/provenance-classes.json`, so the two lists cannot drift
  apart.

## Limits

- The classes are not stored yet; the existing `timestamp_source` stays as it
  is.
- The fleet MTTR card still reads the old figures until P5-2 and P5-3 land.
