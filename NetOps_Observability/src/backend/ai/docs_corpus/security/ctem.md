---
title: Continuous threat and exposure management
description: How Correlix assesses the network estate, how assessment coverage is measured, and what "not checked" means.
page_type: concept
sidebar_position: 2
---

# Continuous threat and exposure management

Continuous threat and exposure management (CTEM) is a loop over the estate:
scope the assets, find what is wrong with them, decide what matters, fix it.
Correlix covers the first two for network infrastructure: it assesses each
device's hardening and exposure and reports what it found and what it could not
check. Server, endpoint and cloud-workload detection routes out to a partner
SIEM, and Correlix does not claim to cover it.

Security is self-contained. Its verdicts stay on the Security pages; they are
not fed into root-cause analysis. A failed control on a device is not evidence
that it caused a network fault, and an RCA never shows it as one.

## How it works

A scan produces **findings**. Each finding is one verdict about one control on
one asset, filed with a severity, a status, an evidence class and the standards
it maps to. Two evidence classes exist:

| Evidence class | What produces it |
|---|---|
| `posture` | Hardening rules read against a device's captured running configuration |
| `exposure` | Seam-aware probes for reachable management services, and vendor advisory matches |

A third class, `signal` (threat detections), was removed on 2026-12-02; it
appears only on findings stored before then.

`GET /api/security/posture` reports assessment coverage and the last scan:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:8000/api/security/posture
```

```json
{
  "coverage": {
    "assessed_assets": 3,
    "total_assets": 3,
    "unassessed": 0
  },
  "last_scan": {
    "scan_id": "scan-t_d3d501aa08e2395893b378a453b8af67-20260903T034325.938Z",
    "time": "2026-09-03T03:43:25Z"
  },
  "notes": {
    "coverage": "assessed_assets counts DISTINCT devices with at least one finding in the window; unassessed is the remainder of the tenant's device registry and is NOT a pass — nobody looked at those assets.",
    "scope": "cross-tenant (platform) view: coverage spans every tenant's findings."
  }
}
```

## Coverage is not a pass

`coverage.assessed_assets` counts distinct devices with at least one finding in
the window. `coverage.unassessed` is the remainder of the tenant's device
registry. Those assets are not clean; nobody looked at them.

When a device carries findings but has aged out of inventory, `total_assets`
grows to hold it rather than the assessed count being clipped. Reporting more
assessed assets than exist would be nonsense.

## Hardening over a missing configuration

Hardening rules read a device's captured running configuration. When no
configuration is on file, whether because `FEATURE_CONFIG_BACKUP` is off or
because that device has never been captured, every rule reports
`running-config unavailable — control not assessed (fail-closed)` with the
status `Unknown`. It is never a `Pass`.

The same rule holds one level up. A device whose platform label matches no
vendor profile yields exactly one finding, `platform-unresolved`, saying that
no hardening control was evaluated for it. A device whose platform is known but
has no hardening rules in this deployment yields exactly one finding,
`no-rules-for-platform`, shown as **Not checked: no rules for this platform**.
Neither is ever counted as passing.

## Seam groups

A seam is one ownership handoff. A **seam group** is the set of seams that carry
the same traffic redundantly, such as two ISP circuits at one site or an
active and standby pair. That group is the unit an operator reasons about
during an outage, because a fault on one member is not the same event as a
fault on the group.

Correlix proposes a grouping from evidence and records how confident it is. It
never presents a proposal as settled. The **Seam groups** panel on Security
Overview lists each group with its type, redundancy model, member count, state,
what proposed it, and its confidence. A group with no recorded confidence reads
`not stated` rather than 0 %.

The state machine belongs to the server. The panel offers the whole vocabulary
and shows the server's own refusal when a step is not legal, rather than
guessing the transitions:

| State | What it means |
|---|---|
| `suggested` | Proposed from evidence. Not confirmed by a person |
| `confirmed` | A person agreed the grouping is real |
| `active` | In use for fault and impact reasoning |
| `rejected` | A person said the grouping is wrong |
| `retired` | It was real and no longer applies |

Confirming a proposed grouping needs `infrastructure:write`. Without it the
panel renders read-only and offers no state control at all. Confirming a
grouping is what lets the engine report that a redundant pair is degraded,
instead of filing two unrelated seam faults.

## Related

- [Run a security scan](/security/run-a-scan)
- [Review exposures](/security/exposures)
- [Security section overview](/security/overview)
