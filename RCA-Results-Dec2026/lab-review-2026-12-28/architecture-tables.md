<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Tables for network relationships, revision 2: please review

A design only. Nothing in Correlix creates, writes or reads these tables.
Files: `architecture-tables.sql` (the draft), `architecture-tables-test.sql` (the checks), `architecture-tables-test.out`
(the result: 35 checks, all passed, in a throwaway PostgreSQL 16, by a database user without special rights).

| Table | Holds | Can a row change? |
|---|---|---|
| `dependency_source_approvals` | A person allows one source to add named kinds of relationship, until a date | Only once: it can be revoked |
| `dependency_relations` | What a relationship says. A correction is a new version | No |
| `dependency_decisions` | Accepted, renewed, rejected, revoked: who, when, valid from and to | No |
| `dependency_sightings` | What a source saw, or that it said "gone", and for how long that counts | No |
| `dependency_case_refs` | Which version and decision a stored case used | No |

## Your six points
| Point | Answer in the design | Tested |
|---|---|---|
| A. Tenants | See below | Yes |
| B. History | A fault of 10 December reads the relationship as it was on 10 December, also after a correction or a revocation. A kept case finds the exact version it used | Yes |
| C. Endpoints | An endpoint has a type and an inventory id. A bare address is refused, a subnet needs its VRF or VPN, and two kinds that cannot be related are refused | Yes. Whether the id exists in the inventory: no, code must check it |
| D. Approval is not freshness | Each relationship in force is "current", "withdrawn" (the source said so) or "unknown" (the last sighting is too old, or there is none). An accepted tunnel that nobody has seen for a day is "unknown" | Yes |
| E. Source approval | Tenant, source, permitted kinds, expiry, person and policy version. A relationship accepted this way keeps its real source and names the approval. It cannot outlive the approval | Yes |
| F. Retention | 180 days for a person's acceptance and 90 days after the end are proposals. What a kept case used stays until that case is removed | The rule, yes. No job runs it |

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
2. The 180 and 90 days: decision 11 in [README.md](README.md).
3. Who may approve a source: a tenant administrator, or two people? Recommended: one administrator, with an audit entry.
