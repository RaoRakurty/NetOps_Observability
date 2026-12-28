<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Tables for network relationships, revision 3: please review

A design only. Nothing in Correlix creates, writes or reads these tables.
Files: `architecture-tables.sql` (the draft), `architecture-tables-test.sql` (the checks), `architecture-tables-test.out`
(the result: 64 checks, all passed, in a throwaway PostgreSQL 16, by a database user without special rights).

| Table | Holds | Can a row change? |
|---|---|---|
| `dependency_source_approvals` | A person allows one source to add named kinds of relationship, until a date | Only once: it can be revoked |
| `dependency_relations` | What a relationship says. A correction is a new version | No |
| `dependency_decisions` | Accepted, renewed, rejected, revoked: who, when, valid from and to | No |
| `dependency_sightings` | What a source saw, or that it said "gone", and for how long that counts | No |
| `dependency_case_refs` | Which version and decision a stored case used | No |

## What revision 3 corrects (28 December)

Both faults were shown first: revision 2 stored an acceptance without an end, and read two contradicting statements of one moment as "current".

| Point | Now | Tested |
|---|---|---|
| An acceptance without an end | Accepted and renewed need `valid_from`, `valid_to`, and `valid_to` after `valid_from`, each required by name. In revision 2 a missing `valid_to` made the comparison NULL, and a CHECK accepts NULL | Refused for a person, for a source and for a renewal; also a missing beginning, and an end equal to the beginning |
| Sources that contradict each other | The newest statement of **each** source is read, and equal times are read together. "Seen" and "gone" together give **conflicting**, never "current". Only "current" may support a conclusion | Two sources at one moment, in both orders and with the sources exchanged; one source that says both; an older and a newer statement |
| Two statements of one source for one moment | Both are stored. Refusing the second would let the order of arrival decide | Yes. An exact repeat is refused |
| A later "gone" | It stands against an older sighting, also when it has aged. Once a source sees the link again and the "gone" no longer counts, it is current | Yes |
| The same link stored twice, or from its other end | Statements are compared by what the row **says** (`meaning`), so a "gone" on the second row counts too | Yes |
| Which version is in force | The highest one that was accepted and has begun. In revision 2 a **rejected** correction ended the relationship it wanted to correct, a planned change counted before its day, and an early renewal left a gap | Yes, all three |
| The order of decisions | Numbered without gaps, in the order of their time | A skipped number and an earlier date are refused |
| What a case read | The reference of a case keeps the freshness it read, because later statements can change the answer for the same moment | Stored; the reports do not read it yet |

"Conflicting" shows the statement of every source (`statements`), so a person can decide. The design does not decide which source is right.

## Your six points
| Point | Answer in the design | Tested |
|---|---|---|
| A. Tenants | See below | Yes |
| B. History | A fault of 10 December reads the relationship as it was on 10 December, also after a correction or a revocation. A kept case finds the exact version it used | Yes |
| C. Endpoints | An endpoint has a type and an inventory id. A bare address is refused, a subnet needs its VRF or VPN, and two kinds that cannot be related are refused | Yes. Whether the id exists in the inventory: no, code must check it |
| D. Approval is not freshness | Each relationship in force is "current", "conflicting", "withdrawn" (the source said so) or "unknown" (the last sighting is too old, or there is none). An accepted tunnel that nobody has seen for a day is "unknown" | Yes |
| E. Source approval | Tenant, source, permitted kinds, expiry, person and policy version. A relationship accepted this way keeps its real source and names the approval. It cannot outlive the approval | Yes |
| F. Retention | 180 days for a person's acceptance and 90 days after the end, as the reviewer keeps them (28 December). What a kept case used stays until that case is removed | The rule, yes. No job runs it |

A relationship that is accepted and current never shows that it caused an incident. It only says what depends on what.

## A. Tenant isolation: correction
My earlier text said "a tenant sees and writes only its own rows". That was too broad. The repository's convention is:

- The application sets `app.tenant_id` in each transaction from the signed-in person's token (`DB.WithTenant`). The
  request itself cannot set it.
- The value `*` shows all tenants. The application sets it for platform-owner work. **Every existing tenant table accepts it.**
- My first draft also used the old name `app.current_tenant`, which the application no longer sets. Corrected.

The new tables do **not** accept `*`: such a session sees nothing and writes nothing. If a platform owner must look
into another tenant, the code opens that one tenant by name, after its own permission check and with an audit entry.

What this does not protect against: the database trusts the application to set the right tenant. An application error
there, or a database administrator, is outside what row rules can stop. The same holds for the write-once rule: it stops
mistakes in the application, not an administrator, and code that turns on the retention setting can delete.

## Still open
1. The key of a case reference points to no case table, because cases live in another database. Removing a case must
   also release its references.
2. The reviewer's answers of 28 December are in the design: 180 and 90 days; one authorized tenant administrator approves a source, with an
   audit entry. The table stores who and when. The permission check and the audit entry are application code and do not exist yet.
3. Which source may report a sighting is not checked by the tables. The code that stores it must check that.
4. Building it: a separate decision (11 in [README.md](README.md)).
