---
title: Advisories & Exposures
description: How Correlix pulls vendors' public security advisories, matches them to each device's software version, checks whether the vulnerable feature is configured, and what every match state means.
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
| Cisco | the public CSAF directory, plus Cisco's publication list for its Security Impact Rating | IOS, IOS XE, IOS XR, NX-OS, ASA, SD-WAN edges and the SD-WAN Manager, Controller and Validator |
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

## SD-WAN controllers

With a Catalyst SD-WAN Manager integration, the Manager (vManage), Controller
(vSmart) and Validator (vBond) are matched too, each as its own product, using
the version vManage reports for it. They are listed under **By device** with
their names from vManage. They are not added to the device inventory and do not
count toward the device licence.

Cisco's advisories sometimes say in their text that the Controller or Validator
is affected but leave it out of the machine-readable product list (no Cisco
advisory lists the Validator). The three components share one release train, so
when an advisory's opening sentence names a component the list leaves out,
Correlix matches that component against the releases the list gives for another
component in the same advisory. This happens only for an advisory with a single
CVE.

## Read the page

1. The strip at the top counts **Devices**, **Assessed**, **Affected devices**,
   **Exposed devices**, **Advisories**, **Critical**, **Known exploited** and
   **Version unknown**.
2. The chip beside it says whether the advisory data is current: **Synced** with
   the time, **Some feeds unreachable**, **Feeds unreachable**, **Not synced
   yet** or **Sync off**.
3. **By advisory** lists each advisory with its severity, CVSS, the **Critical**
   and **KEV** flags, how many of your devices it affects and how many of those
   are **exposed**, **not configured** or **not checked**. Select a row to see
   each device with its exposure, the evidence line and where it was read from,
   the CVEs, a link to the vendor's advisory and the vendor's workaround and fix
   text, marked *From the vendor's advisory*.
4. **By device** lists each device with its software, its assessment and why a
   device could not be assessed. Select a row to see every advisory matched to it.
5. **Exposure** filters either view to one state: **Exposed**, **Feature not
   configured** or **Not checked**.

**Critical** means the vendor rates the advisory Critical, its CVSS score is 9.0
or higher, or one of its CVEs is in the CISA KEV catalog.

## Match states

| State on the page | What the row says | Meaning |
|---|---|---|
| **Exposed** | *Exposed — feature configured: `ip http secure-server`* | The version is affected **and** a check read the device and found the vulnerable feature on (or the vendor states it applies regardless of configuration). |
| **Feature not configured** | *Version affected, feature not configured* | The version is affected, and a check read the device and found the feature off. |
| **Not checked** | *Version affected, configuration not checked* | The version is affected; no curated check exists for this advisory yet, or there was nothing to read (no configuration backup). The reason is shown. |
| **Unassessed** | | The device was affected but its version is now unknown, or the advisory names the product **without** listing versions. Compare the version with the fixed releases in the advisory. |
| **Resolved** | | The device was affected; its current version no longer is. |

A device whose version is unknown is **never** shown as not affected, and a
device with no configuration backup is **never** shown as *Feature not
configured*. A row is written only when its facts change, and is re-checked
whenever the advisories, the device's version or its configuration change.

## How Correlix checks exposure

A matched version is only half the question: most advisories apply only when a
feature is turned on — the web UI, SNMP, an SD-WAN tunnel. For the advisories
Correlix carries a **curated check** for, it answers the other half.

1. **The configuration backup first.** Correlix reads the device's latest
   backed-up running configuration (**Configuration backup** must be on) and
   evaluates the check against it — for example "`ip http server` or
   `ip http secure-server` is configured, and its session modules are not
   `none`". The configuration is read inside Correlix and never leaves it; the
   page shows only the deciding lines, with passwords, keys and community
   strings masked, and the backup version they came from.
2. **A read-only show command, only when the backup cannot settle it.** Some
   conditions are not in the configuration at all (SNMPv3 users), or there is
   no backup yet. Then Correlix may run the read-only command the curated check
   names — for example `show ip http server status`, `show snmp user` or
   `show running-config | include ip http` — with the configuration backup's
   read-only login. Any read-only command is allowed, but only if it passes
   fixed rules, checked when Correlix starts and again just before each run:
   it must start with `show` (or `display` on Huawei and HPE Comware); no
   command chaining, redirection, quotes or control characters; at most one
   filter, and only a read-only one — `include`, `exclude`, `section`,
   `begin`, `count`, `match`, `except`, `no-more` — with plain words. Filters
   that write files or send output elsewhere (`redirect`, `tee`, `append`,
   `save`, `file`, …) are refused. A short deny list refuses read-only
   commands that are heavy on a device: `show tech-support` (any form) and
   `display diagnostic-information`. Commands come only from the curated
   checks shipped with Correlix and reviewed like code — the text of a
   vendor's advisory never chooses a command. Each command is limited in time
   and output size, rate-limited, run at most once per device per sync cycle
   and recorded in the audit log (the command, device, outcome — never the
   output). Turn these commands off with **Advisory show-command checks** on
   **Platform → Configuration → Features**.
3. **Never a change.** Correlix sends no configuration command to a device.
   Where a vendor warns that a show command can itself trigger the issue
   (the LLDP advisory and `show lldp`), the check reads the configuration only.

When a check cannot run *now* — the backup store is unreachable, or the device
refuses the login — the previous *Exposed* or *Feature not configured* answer
stays, marked **Re-check failed — showing the last result**. A failure never
turns *Exposed* into anything better.

Curated checks exist today for 43 Cisco IOS XE advisories, including every
advisory that is critical or known-exploited for IOS XE 17.3 (the Catalyst
SD-WAN edge release in many networks). Each records the vendor text it rests
on and a confidence (*high* or *medium*, shown on the row).

## Alerts for critical advisories

Every matched advisory is shown on this page. A **critical** advisory that
matches the **software version** of one of your devices also alerts your
administrators at once, on every channel your workspace set up: Slack, Teams,
PagerDuty, and your email and SMS
[alert contacts](/incident-response/notifications#alert-contacts-email-and-sms).
A version match is enough. When Correlix can also check whether the vulnerable
feature is configured, the result is added to the same alert as evidence.

| What Correlix knows | What happens |
|---|---|
| Critical, version affected, feature not checked | Critical alert on every channel: "version affected; vulnerable feature not checked". |
| Critical, version affected, feature configured | Critical alert on every channel: "vulnerable feature confirmed configured". |
| Critical, version affected, feature proven **not** configured | Shown here and in the daily digest, never pushed. If the feature is configured later, it becomes a critical alert. |
| Not critical | Never pushed. A new advisory appears once in the daily digest. |
| The device is upgraded to a fixed version | The alert is resolved, and a **Resolved** message follows the one that was sent. |
| The device's version becomes unknown | Nothing changes: an unknown version is not a fix. |

One message covers one advisory and lists every affected device with its
evidence. It is sent again only when:

- a new device is affected (the same PagerDuty incident is updated);
- a vendor revision raises the advisory to critical;
- a device's vulnerable feature, proven absent before, becomes configured.

A feature check that later confirms an alert you already received does not page
you again. See [Security notifications](/security/notifications) for the
policy, the hourly limit and how to acknowledge an alert.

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
