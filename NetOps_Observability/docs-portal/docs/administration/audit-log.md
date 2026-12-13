---
title: Read the audit log
sidebar_label: Audit log
description: Find who changed what, who downloaded what, who was refused, and prove that a permission change took effect.
page_type: task
sidebar_position: 7
---

# Read the audit log {#the-audit-log}

The audit log is the scoped, append-only trail of every change, every document handed out and every denial. It answers four questions: who changed this, who took a copy of it, who tried and was refused, and did the change I made actually take effect.

## Before you begin

- **Permission:** `administration:admin`. The trail is per-tenant data. A tenant administrator sees only their own tenant's events, an organization administrator sees every tenant in the organizations they administer, and the platform administrator sees everything.
- The `auditor` role is built for this page: `read` on every module including `administration`, and write on nothing.
- Console path: **Administration → Audit & security → Audit Log**.

## Steps

### Read the trail in the console

1. Open **Administration → Audit & security → Audit Log**. The page opens on the last seven days of changes, sign-ins and downloads.
2. Read the columns:

   | Column | What it holds |
   | --- | --- |
   | **Time** | When the request completed. |
   | **User** | The person's name, with the username or email address they sign in with below it. **Correlix** is background work, with the person who asked for it when there is one. An account that no longer exists reads **Deleted account** with its permanent ID. A refused sign-in shows the account it was for and **not signed in**. |
   | **Role** | The person's role when they did it, including a temporary elevated one. |
   | **Signed in with** | **Password**, **Single sign-on (SSO)**, **LDAP directory**, **TACACS+** or **API key**. |
   | **Tenant** | The name of the tenant the person was working in. **Provider** is the platform itself. |
   | **Event** | What happened, and below it why it was refused, the interface, or the old and new value. |
   | **Resource** | The device, user, file or setting it was done to, when the record says. |
   | **Result** | **Allowed**, **Refused**, **Not found**, **Failed**, or **Ended** for a session that ran out. |

3. Narrow the list with **Show**, **User**, **Result** and the period. These filters search the whole trail, not only the rows on screen. **Find in the events shown** searches the rows already loaded.
4. Select a row for its details: the source address, the browser or tool, the session, each changed field before and after, and the full record. **Only this user** narrows the list to that person.
5. Select **Load older** for more rows. The first page refreshes every 20 seconds.

Records written before 13 December 2026 did not store the role or the sign-in method. The page shows what the account has now, and the details say so.

### Download the trail

1. Set the filters.
2. Select **CSV** for a spreadsheet or **JSON** for another tool.

The file holds the newest 10,000 events that match, or 5,000 for an organization administrator. The page says when there are more; choose a shorter period to get the rest. Text that a spreadsheet would run as a formula gets a leading apostrophe. Taking a copy is itself recorded, as **Audit log downloaded**.

### Query the trail from the API

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/api/audit?limit=3&envelope=1"
```

```json
{
  "audit": [
    {
      "id": "da6d889eb2908612",
      "time": "2026-09-03T04:29:40.775401288Z",
      "actor": "",
      "method": "POST",
      "path": "/api/internal/vmalert/api/v2/alerts",
      "status": 200,
      "decision": "allow",
      "remote": "172.18.0.19"
    }
  ],
  "complete": false,
  "limit": 3,
  "offset": 0,
  "returned": 3,
  "total": 5000
}
```

These parameters are accepted, and any other query parameter is refused with `400` naming it.

| Parameter | Meaning |
| --- | --- |
| `limit` | Page size. Defaults to 200, capped at 1000. |
| `offset` | Rows to skip. |
| `before` | An RFC 3339 timestamp, exclusive upper bound. Pass the time of the last row you saw to walk older pages. |
| `since` | An RFC 3339 timestamp, inclusive lower bound. |
| `kind` | One or more of `change`, `signin`, `access`, `read` and `system`, separated by commas. |
| `account` | A permanent account ID. Returns what that account did, and the sign-in attempts made for it. |
| `result` | `accepted` or `refused`. |
| `routine` | `hide` leaves out accepted records that only repeat another one. The default is `show`. |
| `system` | `hide` leaves out accepted calls between Correlix's own services. The default is `show`. |
| `binding_id` | One elevated access grant. |
| `format` | `csv` or `json` returns the result as a file. |

Each event also carries `role`, `sign_in`, `client`, `tenant_name`, `resource` and `kind`.

Without `envelope=1` the body is a bare array and the same numbers arrive as headers: `X-Total-Count`, `X-Page-Limit`, `X-Page-Offset`, `X-Page-Max-Limit` and `X-Page-Complete`. A malformed `limit`, `before` or `since` is refused by name rather than silently replaced with a default, because a mistyped window that quietly returns the newest page is read as the window.

## What is recorded

Capture happens at one chokepoint in the request path, after authentication, so a new endpoint is audited without anyone remembering to instrument it.

- **Every mutating request.** Anything that is not `GET`, `HEAD` or `OPTIONS`.
- **Every denial**, including denied `GET` requests, because probing is what a denial trail is for.
- **What a change replaced.** For users, roles, sign-in and password rules, device logins and the tenant settings, **Details** shows the old and the new value of each field, for example `role: read-only → operator`. A password, key or token reads **changed, value (hidden)**; its value is never recorded. Other changes are recorded without their values.
- **Every document handed out.** A file download, an RCA report opened as a document, a scheduled report, and a report opened from an emailed link are recorded with method `DOWNLOAD`. An emailed link names no person, because whoever holds it can open it.
- **Sign-ins, sign-outs and refused sign-ins.** A refused sign-in records the account it was for and the reason. A name that matches no account is recorded only as "no such account": the text itself is never stored, because people type passwords into the name box. Refused single sign-on is recorded as `LOGIN /login.sso`.
- **Grafana, NetBox and the raw log console being opened**, with method `CONSOLE`, at most once a minute per person. What is done inside them is not in this log. NetBox runs under one shared administrator account, so its own change log cannot name the person either.
- **Calls between Correlix's own services.** The alert service reports to the API every few seconds, and each call is recorded. The page leaves the accepted ones out, because they are nearly every row, along with session renewals and the keystrokes of an open device terminal. Set **Show** to **Everything** to see them. A refused one is never treated as routine. The API returns everything unless you ask it not to.
- **Not page views.** A `GET` that only fills a page is not recorded. The volume would bury the events that matter.
- **Not reads of the trail itself**, so the log does not record its own paging. Downloading it is recorded.

`decision` is derived from the status: `401`, `403` and `404` are `deny`, any other status at or above 400 is `error`, and everything else is `allow`.

A path that carries a capability token is masked before it is stored. A denied request on such a route still carries the token in its path, and a forged or expired token is exactly what an attacker probes with.

### Sensitive reads are tagged

Some reads are recorded even though they succeed, because the read itself is the sensitive act. Those events carry `detail.sensitive: true` and are written by the module rather than by the middleware:

- Protocol diagnostics collection and export.
- Packet capture start, fetch, download and delete, and a capture that failed. The start says which saved device login was used: the tenant's, the platform default or the support login. The login itself is never recorded.
- Configuration backup fetch and diff, which also set `redacted: true`.

The unseal path adds its own record with a fuller detail block. See [Review sensitive-data access](/administration/sensitive-data-access).

## Honest states

The audit trail is the one surface where silence is itself a claim. A page reading "no events" would be read as "no privileged actions occurred", so the code refuses to let a failure look like that.

- **An unreadable trail answers `503`, not an empty list.** The message is `audit trail is temporarily unreadable; this is NOT an empty trail — retry`. The status is `503` rather than `500` on purpose: the trail exists, it could not be read right now, and the caller should retry instead of recording a clean bill of health.
- **The total is `-1` when the count failed.** On the Postgres backend, a count that errors returns `-1` for unknown, never `0`. A `-1` in `total` or in `X-Total-Count` means the number is unknown, not that the trail is empty.
- **An organization-scoped read fails loudly rather than short.** The trail for an organization administrator is merged from each administered tenant. If one tenant's read fails, the whole request fails rather than contributing zero rows, because a partial audit answer is a wrong audit answer.
- **Past the merge ceiling you are told to page differently.** Beyond an offset plus limit of 5000, an organization-scoped read is refused with `400` telling you to walk with `before=`. A short page there would be indistinguishable from the end of the trail.
- **Past the end of the trail is an empty page**, never a clamped last page that re-serves rows you already walked.

On the default `STORE_BACKEND=postgres` backend each event is its own row under row-level security, and the trail is bounded only by retention. On the `file` compatibility backend the trail is a bounded ring of the newest 5000 events, and older events fall off it.

## Result

A change you just made appears within one refresh, with your name in **User** and what you did in **Event**. A request you expected to be refused appears with the result **Refused**, which is how you confirm a permission change took effect without asking the person to try again.

## Related

- [Add users and grant access](/administration/identity-access) for the `auditor` role.
- [Review sensitive-data access](/administration/sensitive-data-access) for the reveal trail specifically.
- [Honest states](/reference/honest-states) for the same distinction on other surfaces.
- [Troubleshooting](/reference/troubleshooting) for the symptom index.
