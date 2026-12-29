# RCA case brief: one writer for every surface

Status: phases 0-2 built on a local branch, phase 3 wording in progress (2026-12-24).
Owner approval: 2026-12-24, phases 0-3. Phase 4 is assessment only.

## What it is

`internal/casebrief` turns a case's evidence into the few sentences every surface
prints: headline, now, impact, next check, ticket, evidence, boundary, missing,
test, executive. It is pure: no I/O, no clock, no model. `rca.BuildCaseBrief` is the
only adapter from stored rows to its input.

| Surface | Reads it through |
|---|---|
| PDF / HTML | `Report.Brief` |
| RCA page | `report.brief` (`caseBrief.ts` validates it) |
| Tickets, chat, pager | `ownerCaseBrief` -> `ticketing.BriefText` |
| Iris | `aiCaseReport` -> `ai.CaseReport` |

## Rules

1. The engine's ranking, the claim model and the ticket policy decide; the brief
   only words them. Cause text comes from `Claims.CauseLine()` alone.
2. Every line carries the facts or the claim it rests on.
3. Vocabulary is one row per evidence kind. No sentence belongs to a signature. An
   unknown kind is described by its own name, source and time.
4. Names are printed as recorded.
5. No report means no certainty: the page never shows a confirmed state without the
   server's claims, and Iris says nothing in the report's place.
6. Text leaving the platform is masked with the owner tenant's configured credentials.

## Measured path (`measured_path.go`)

A trace belongs to a case only with the same tenant, the same observer, the same
target address and a live data class. "During" is first failure to last failure plus
two minutes; anything else is context. A denial needs source, target, port, protocol,
action and time (30 s) to match on one device. The last hop that replied is never
blamed.

Known limits: no ingest path writes a deny record with source and port, so
`block_verified` is reached only in tests. A named target does not match, because
traces store addresses. The path tables fill only with `FEATURE_PATH_GRAPH`. Reply
counts, the TCP port and the end time of a trace are not stored.

## Ticket update key

`Brief.Key` (lead kind, objects, status, evidence classes, owner, next check) replaces
the text in the payload hash, so a repeated reading does not update a ticket. The new
text does not update an open ticket after an upgrade: the sweep stores the new hash and sends nothing
(`onlyRewritten`, `internal/ticketing/worker.go`). A new version of the case, a different verdict or a
recovery still updates it.
