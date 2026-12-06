---
title: Review configuration drift
description: Read the fleet sync list, tell the four sync states apart, check a device now, and see what drifted.
page_type: task
sidebar_position: 13
---

# Review configuration drift

Config Drift is one row per device: its **sync** state — is the running
configuration the golden baseline? — when that was last checked and how, when
the device was last backed up, and the golden baseline it is measured against.

Sync is independent of backup. Correlix logs in on its own schedule, reads the
running configuration and compares it with golden. **A sync check stores
nothing**: no version, no history. A backup capture feeds the same verdict, so
the two never disagree; whichever ran last decides, by the same rules.

A device that reports a configuration change — an SNMP config-change
notification or a configuration syslog line — is checked early: about 45
seconds after the change, instead of at its next scheduled slot. A burst of
change messages from one device costs one check. A change from a device that is
not in your inventory, or whose name matches more than one device, does not
trigger a check; it is counted instead.

## Before you begin

- `FEATURE_CONFIG_BACKUP` must be `true` on the backend. Golden baselines are
  stored versions, so sync runs only where backup runs. With it off
  `/api/config/drift` answers `404`.
- **Configuration sync** on the Features page (`FEATURE_CONFIG_SYNC`) is on
  unless a platform administrator turns it off. It applies within 15 seconds,
  without a restart.
- A role with `infrastructure:read` to read, `infrastructure:write` for
  **Sync now**.

## Steps

1. Go to **Infrastructure → Config Drift**.
2. Select a state chip to narrow the list: **All**, **In sync**, **Drifted**,
   **No baseline** or **Unknown**.
3. Read **Checked** for when the verdict was made, and **Detail** for why a
   device is unknown.
4. Select **Sync now** on a row to check that device immediately.
5. Select **View drift** on a drifted row to see golden against the running
   configuration, with secrets masked.
6. Select a device name to open its **Configuration** panel.

## The four states

| State | What it means |
|---|---|
| `in_sync` | A full comparison found the running configuration equal to golden. Nothing else writes it |
| `drifted` | The running configuration differs from golden. `drift_since` says since when |
| `no_baseline` | No golden baseline is set, so nothing was compared. Decided without logging in, and sync never stores a version to make one |
| `unknown` | The comparison could not be made: the device could not be read, its CLI refused the command, or the golden could not be opened. `last_error` says which |

A device **restored to its golden** reads `in_sync`, however different it is
from the backup before it. "Differs from the previous backup" is the version
timeline's word (`changed`, on the device's Configuration tab), never a sync
state.

`unknown` is never rendered green. It is an absence of assessment, not a clean
result.

## How often devices are checked

Every device is checked once per interval: 5, 15, 30 (the default) or 60
minutes. A platform administrator sets it from the **Configuration sync** row on
**Platform → Features**. Each device has a fixed slot inside the interval, so
the fleet is spread across it rather than checked all at once.

The checks are bounded: at most 16 run at a time, and at most 600 devices are
read per minute across the whole installation. A device that could not be read
is retried less often each time (up to every 4 hours) until it answers.
Anything due that does not fit is counted and offered again on the next pass.

A check and a backup never log in to the same device at the same time.

## Result

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:8000/api/devices/spine1/config/status
```

```json
{
  "device_id": "spine1",
  "state": "drifted",
  "golden_sha": "22fe79d239bf21dd23ddb665b1d80a833f943df913a13c2c488908b1ba0d68bb",
  "last_capture_at": "2026-12-02T02:00:11Z",
  "last_checked_at": "2026-12-02T10:31:04Z",
  "last_verified_at": "2026-12-02T09:01:02Z",
  "checked_by": "scheduled",
  "check_method": "check",
  "drift_since": "2026-12-02T09:31:03Z",
  "diff_available": true,
  "capturing": false,
  "checking": false
}
```

`check_method` is `check` for a scheduled or manual sync check and `backup`
when a backup capture made the verdict. `checked_by` is `scheduled`,
`manual:<user>`, or the backup's own trigger.

## What drifted

`GET /api/devices/{id}/config/sync/diff` returns golden (`from`) against the
observed running configuration (`to`) of a drifted device as a unified diff,
rendered through the redaction rules. It answers `404` when the device is not
drifted. Reading it is audited as a sensitive read.

Correlix keeps **one** sealed copy of a drifted device's running configuration
for this view, overwritten in place, deleted when the device is back in sync,
loses its baseline, or is removed. It is not a version: it is never listed and
cannot be restored.

## Audit and metrics

A manual **Sync now**, every change of verdict, and every diff read are
audited. A scheduled check that changes nothing is a metric only:
`netops_config_sync_checks_total{method,outcome}`,
`netops_config_sync_oldest_verdict_age_seconds`,
`netops_config_sync_skipped_total{reason}` and
`netops_config_sync_queue_depth`.
Early checks from reported changes are counted in
`netops_config_sync_hints_total{source,outcome}`: `source` is `trap` or
`syslog`; `outcome` is `accepted`, `coalesced` (folded into a check already
pending), `ignored` (sync off, or a platform device), `dropped` (the pending
bound), `stale` (older than 30 minutes, e.g. re-read after a restart),
`unknown_device`, `ambiguous_device`, or `self_echo` — a change reported
during, or up to 150 s after, Correlix's own session on that device (a sync
check or backup reading the configuration makes some devices emit a
config-change trap and a login event). A self-echo never schedules another
pull, so Correlix's reads cannot trigger each other; a real change inside that
window is still found by the device's regular slot.

## Query parameters

`GET /api/config/drift` accepts exactly four parameters and rejects anything
else with a `400`:

| Parameter | Values |
|---|---|
| `state` | `in_sync`, `drifted`, `no_baseline` or `unknown` |
| `limit` | A positive integer; 100 by default, capped at 500 |
| `cursor` | The `next_cursor` from the previous page |
| `as_tenant` | Narrows into one tenant; it can only narrow |

`device_name` is empty for a cross-tenant caller. Fleet enumeration is not
built into this route.

## What a drift finding carries

A device **entering** `drifted` (or drifting again to a different
configuration) emits one security finding, control id `CFG-DRIFT-001`, category
`drift`, onto the security evidence topic — from a sync check or a backup
alike. A device that stays drifted the same way emits nothing more. A backup
whose configuration changed since the previous one also emits a `changed`
finding, so the findings history records every configuration change. `in_sync`
emits nothing. Drift findings are security findings only: root-cause analysis
never uses them. It learns about configuration changes from the devices' own
log messages and traps.

The finding carries **a diff summary only**. Its title reads
`Device configuration drift (+728/-0 lines)`, its observed and intended fields
describe the change in the same terms, and its evidence reference points at the
stored version (`config-version`) or the kept observed copy (`config-observed`)
by locator and digest. The configuration text never leaves the sealed store.

That is enforced rather than intended. A test serialises the whole wire event
and fails if the JSON contains any configuration line from its fixture,
including the canary hostname, interface, address and enable secret it plants
for the purpose.

| State | Finding status | Severity |
|---|---|---|
| `changed` | `Warning` | medium |
| `drifted` | `Fail` | high |

The remediation the finding carries is to review the configuration diff and
either restore the baseline or promote the current version to golden.

## Related

- [Back up a device configuration](/security/config-backup)
- [Investigate a security finding](/security/investigate-a-finding)
- [Check compliance against a framework](/security/compliance)
- [Optional modules](/deploy/optional-modules)
- [Feature flags reference](/reference/feature-flags)
