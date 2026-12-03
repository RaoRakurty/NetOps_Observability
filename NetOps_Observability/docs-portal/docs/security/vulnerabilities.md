---
title: Advisories & Exposures
description: How Correlix pulls vendors' public security advisories, matches them to each device's software version, and what every match state means.
page_type: task
sidebar_position: 10
---

# Advisories & Exposures

**Security → Advisories & Exposures** (formerly *Vulnerabilities*) lists every
vendor security advisory that applies to the software your devices run. The old
`#/security/vuln` link opens it.

Correlix downloads the advisories itself from each vendor's **public** security
feed — no account, no credentials — and matches them **locally** against each
device's software version. Every match is listed, of every severity.

## Where the advisories come from

| Source | What it is | Covers |
|---|---|---|
| Cisco | the public CSAF directory, plus Cisco's publication list for its Security Impact Rating | IOS, IOS XE, IOS XR, NX-OS, ASA, SD-WAN |
| Fortinet | the FortiGuard advisory RSS feed and the CSAF document each item links | FortiOS |
| Palo Alto Networks | the public CSAF directory | PAN-OS |
| Arista | the CSAF RSS feed | EOS |
| HPE Aruba Networking | the public CSAF directory | AOS-CX and others |
| CVE records | new and updated records of the CVE program, for the vendors in the device profiles (Juniper, Nokia and others) | recent changes only, from the first sync |
| CISA KEV | the Known Exploited Vulnerabilities catalog | marks any matched CVE that is being exploited |

- Each source is read **every 4 hours** (the CVE change feed every 10 minutes).
  Every read asks "has this changed?" first, so an unchanged feed costs one small
  request.
- On first start the current year and the two before it are fetched first; older
  advisories follow in the background.
- Only a fixed list of vendor addresses is ever contacted. A link inside a feed
  that points anywhere else is refused.
- Documents with a published SHA-512 file are checked against it; signatures are
  recorded as *not verified*.
- Correlix never applies a fix.

Turn the download off with **Vendor advisory sync** on **Platform → Configuration
→ Features**. A platform administrator sees each source's state, last success,
document count and errors at `GET /api/platform/advisory-sources`, and can start
a sync with `POST` to the same address (at most once a minute).

A vendor whose site refuses Correlix, or that cannot be reached, is shown as
**unreachable**. Nothing already downloaded is removed and no match is cleared
because a vendor was unreachable.

Vendors with no public machine-readable feed (for example Versa, whose
advisories need a login) are covered only through CVE records, where they exist.

## Read the page

1. The strip at the top counts **Devices**, **Assessed**, **Affected devices**,
   **Advisories**, **Critical**, **Known exploited** and **Version unknown**.
2. The chip beside it says whether the advisory data is current: **Synced** with
   the time, **Some feeds unreachable**, **Feeds unreachable**, **Not synced
   yet** or **Sync off**.
3. **By advisory** lists each advisory with its severity, CVSS, the **Critical**
   and **KEV** flags and how many of your devices it affects. Select a row to see
   the devices, the CVEs, a link to the vendor's advisory and the vendor's
   workaround and fix text, marked *From the vendor's advisory*.
4. **By device** lists each device with its software, its assessment and why a
   device could not be assessed. Select a row to see every advisory matched to it.

**Critical** means the vendor rates the advisory Critical, its CVSS score is 9.0
or higher, or one of its CVEs is in the CISA KEV catalog.

## Match states

| State on the page | Meaning |
|---|---|
| **Affected** | The device's version is listed as affected. Whether the vulnerable feature is configured is not checked yet. |
| **Unassessed** | The device was affected but its version is now unknown, or the advisory names the product **without** listing versions. Compare the version with the fixed releases in the advisory. |
| **Resolved** | The device was affected; its current version no longer is. |

A device whose version is unknown is **never** shown as not affected. A row is
written only when its facts change, and is re-checked whenever the advisories or
the device's version change.

## Empty page

The page always says why it is empty: the feeds have not synced yet, they are
unreachable, sync is off, no device version is known yet, or nothing matches.

## The legacy offline feed

An operator-prepared CSV feed (`data/vuln/advisories.csv`, built with
`scripts/vuln-feed-prepare.py` from NVD files) still works and is matched as well,
for air-gapped sites. `GET /api/vulns` still reads only that feed.

## Where the OS version comes from — the source ladder

Matching a device against the advisories needs its **software version**. Correlix
learns that from the first of three sources that answers, and records **which
one did** on the device row (`os_version_source`, shown beside `os_version`):

| Order | Source | What it reads | Needs |
|---|---|---|---|
| 1 | `snmp` | the device's `sysDescr` | SNMP reachability + community |
| 2 | `gnmi` | the platform's software-version leaf (SR Linux `/platform/control[slot=A]/software-version`, OpenConfig `/system/state/software-version`) | a gNMI Get client |
| 3 | `ssh` | the platform's own `show version`, through the read-only config-capture SSH account | `CONFIG_BACKUP_SSH_USER` + password or key |

`manual` is the fourth value and is not a probe: it is a version an operator, an
inventory file (`os_version:`) or an importer wrote.

Rules the ladder holds to, and they are worth knowing before you read a row:

- **It only reads.** No configuration is written, nothing is prompted for, and
  the only command it can run over SSH is the `show version` its vendor profile
  declares — there is no free-form command path.
- **A device with no reachable source is left honestly unassessed.** An empty
  answer is never turned into a version, and it can never blank a version that
  was already learned.
- **A value you wrote is never overwritten by a probe.** A row carrying a
  `manual` version is not even dialled.
- **Only the source that owns a row refreshes it.** A version first learned over
  SSH keeps being refreshed over SSH; a later SNMP reading does not replace it.
  If you want a different source to take over, clear `os_version` on the device
  and the ladder starts again from the top.
- **Each device is probed at most once per 30 minutes** while it has no version,
  and once per 6 hours once it has one.

The per-platform paths, commands and version patterns are profile **data**
(`os_version_probe` in `internal/vendorprofile/profiles/<vendor>.json`), not
code — adding a platform is authoring one block. Today the ladder is authored
for Nokia SR Linux, Cisco IOS-XE, Cisco NX-OS, Arista EOS, Juniper Junos and
Cisco SD-WAN vEdge (Viptela OS); any other platform has only the SNMP rung.

A vEdge answers no SNMP version (its `sysDescr` is `Viptela SNMP agent`) and
prints nothing to a non-interactive SSH command, so its `show version` runs
through the same interactive session the configuration backup uses for it, with
the read-only `| nomore` suffix. It needs the backup login set for the device.

`netops_device_osversion_probe_total{method,outcome}` counts every probe.
`outcome="unavailable"` means the rung could not run at all (no client wired, no
credential, no authored platform) — which is the difference between "these
devices have no version source" and "we never connected one". **The gNMI rung
ships unwired**: Correlix speaks gNMI through the `gnmic` sidecar, which
subscribes and remote-writes samples, and is not a Get client — so that rung
reports `unavailable` until a Get client is connected.

## Coverage gaps

The **By device** view names the reason for each device that could not be
assessed:

| Reason | What it means | What to fix |
|---|---|---|
| `device vendor unknown` | The device was never identified, so no vendor pattern and no profile apply | Reachability, or the SNMP credentials assigned to the device |
| `device software version unknown` | The vendor is known, but **every** rung of the source ladder above came back without a version | Check `netops_device_osversion_probe_total` for that method's outcome: `unavailable` means the transport is not wired or the platform has no authored probe; `error` means it was tried and failed; `no_version` means the device answered with something unparseable. As a last resort, set the version by hand — `os_version:` in the static inventory, or the device API — and it will be honoured as `manual`. |
| `advisory corpus does not cover this platform` | No downloaded advisory names this platform | Nothing to fix on the device: the vendor publishes no advisory feed Correlix reads for it |

Devices listed there are invisible to advisory matching. Absence of findings on an
unassessed device means unknown, not safe.

## Provisioned and clear against unavailable

The distinction runs through the whole advisory path, and the two cases are
never rendered alike:

- A feed that is **provisioned and matches nothing** is a genuine assessment.
  No finding is emitted for the device, and the page states the assessment
  coverage: `No advisories match the assessed fleet (N of M devices had a
  parseable OS version)`.
- A feed that is **unavailable** is unassessed, never a false clear. The
  security lane emits an explicit finding with the control
  `advisory-unassessed`, the title `Vendor advisory exposure not assessed`,
  status `Unknown`, and a detail naming the reason. It is silence that would be
  dishonest, because a console renders silence as clear.

The same holds for the vendor providers in the detection catalog. `vendor-psirt`
matches against the local corpus the advisory sync fills, so it needs no
credentials; it returns "not provisioned" while the corpus is empty, and "not
covered" for a platform no advisory names or whose advisories list no versions.
`offline-feed` is its fallback and returns "not provisioned" when the CSV is
absent. A device
without a parsed software version is never matched. Each of these cases
produces an unassessed verdict rather than a pass.

:::tip Behind a proxy or TLS inspection?
If the advisory sources show **unreachable**, or their error says *certificate signed by unknown authority*, Correlix probably cannot reach vendor advisory sites through your network. Set your
HTTPS proxy, or trust your TLS-inspection gateway's CA, in **Platform →
Configuration → Outbound network** — see
[Outbound network, proxies & TLS inspection](/administration/outbound-network).
:::

## Related

- [Investigate a security finding](/security/investigate-a-finding)
- [Enable a detection rule](/security/detection-rules)
- [Check compliance against a framework](/security/compliance)
- [Security section overview](/security/overview)
