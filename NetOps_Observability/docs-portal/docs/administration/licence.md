---
title: Apply a licence
sidebar_label: Licence
description: Install a signed licence file, read the ceilings and usage it carries, and verify the file offline before you install it.
page_type: task
sidebar_position: 13
---

# Apply a licence

A Correlix licence is one signed JSON file. Correlix verifies it offline, against a public key built into the product, so installing a licence needs no connection to Correlix and no activation server. A deployment with no licence file runs at the Community ceilings, which is a supported state rather than a fault.

**Administration → Workspace → License** answers three questions: which licence is in force and until when, how much room is left, and what the licence includes. A platform administrator can also install, replace or remove the licence there.

## Before you begin

- **Permission:** any administrator to read, platform administrator to install or remove. `GET /api/system/licence` calls `requireAdmin` and answers each caller in its own scope. A platform administrator receives the full licence. A tenant or organization administrator receives a projection of it: the tier, the entitled features, the same ceilings measured against that tenant's own usage, the expiry and grace state, and who manages the licence. The projection carries no customer name, no licence id, no support terms and no signing keys. `PUT` and `DELETE` call `requirePlatformAdmin`, so a tenant administrator reads the page and does not see the install controls. There is one licence file per installation and it covers every tenant on it.
- Have the licence file Correlix issued you. It is a `.json` file of about one kilobyte.
- To place the file by hand instead of uploading it, have shell access to the deployment host and write access to the api data volume.
- To verify the file before installing it, have the `correlix-licence` command. The installer bundle carries it.

## Steps

### Get a licence

Contact Correlix with the deployment's device count and the capabilities you need. Correlix signs a file that names your organization, the tier, an expiry date, the ceilings and the commercial capabilities it grants, and returns the file to you. Nothing about the request happens inside the product, and the product never reports usage to Correlix on its own.

A licence file carries exactly five things: the entitled features, the ceilings, the customer, the expiry with its grace period, and the support entitlement. It carries no price, no currency and no tier cost. What a tier costs is a commercial term that lives in the order form, and the product never reads it. See [Pricing](/reference/pricing) for the figures.

**The Iris AI add-on (`iris_model`).** Model-backed Iris — answers written by
your AI provider, model chat and AI investigations — is the Iris AI add-on.
Enterprise includes it; a Team or Community licence carries it only as a
purchased add-on line. Without it Iris still answers from Correlix's own data in
every edition. With it, a platform administrator still turns model-backed Iris
on under **Platform → Configuration → Features** (see
[Set up Iris](/iris-ai/setup)). See [Licensing](/reference/licensing#what-is-commercial)
for the full entitlement list.

A trial is the same mechanism: a Team or Enterprise file with a short expiry date — 30 days from issue, 7 days of grace, marked as an evaluation licence so the page can say so. No card, and it works offline like any other licence.

### Install the licence on the License page {#install-on-the-page}

1. Open **Administration → Workspace → License**.
2. Select **Install license**. If a licence is already installed, the button reads **Replace license**.
3. Choose the file, or paste its text. Nothing is installed yet. The dialog shows the edition, the customer and the expiry date the text names, marked **Not verified yet**.
4. Read any warning: the licence has already expired, it expires before your current one, or it was issued to a different customer. A warning does not stop you.
5. Select **Install license**.

Keep a copy of the old file before you replace it. Correlix does not keep one.

Correlix verifies the signature on this server before it writes anything, so no internet connection is needed and a refused file cannot displace the licence in force. A refusal reads **License refused. Nothing changed.** with the server's own reason. An expired licence with a valid signature is accepted, and the page then says that Community limits apply.

Both outcomes are recorded in the audit log: an accepted install records the licence id, the customer, the tier, the expiry and the signing key id, and a refusal records the reason.

### Place the licence file by hand

The licence lives at one path, and writing the file there has the same effect as uploading it.

```bash
install -m 0600 acme-networks.json data/api/licence.json
```

Inside the api container that path is `/data/api/licence.json`. The install dialog shows the path in force, and `LICENCE_FILE` overrides it.

Correlix re-reads the file within five seconds of a change, so a licence placed by hand takes effect without a restart. The boot log records the licence in force on every start.

### Read the limits

**Limits** shows each limit the product enforces, with the number in use. The other limits in the file are counted on one line and listed under **License details**.

| Ceiling | Community limit | Enforced |
| --- | --- | --- |
| `devices` | 25 **monitored** devices | Yes: past it, devices stay in the inventory but are not collected from |
| `watched_prefixes` | 5 | Yes: adding a prefix to the BGP watchlist |
| `tenants` | 1 | No |
| `orgs` | 1 | No |
| `retention_days` | 7 | No |
| `skills` | 0 | No |
| `provider_tokens_per_day` | 0 | No |

What a row says:

| Text | Meaning |
| --- | --- |
| `118 of 250` | In use, and the limit. The bar changes colour at 80 %, 90 % and 100 % |
| `84% used` | At or above 80 % |
| **Limit reached · new devices will not be monitored** | A hard limit: Community, or after the grace period |
| **12 devices not monitored** | Past a hard limit. **View devices** lists them |
| **Limit reached · new devices are still monitored** | A soft limit: Team and Enterprise |
| **12 over since … · all still monitored** | Past a soft limit. The devices can be listed on the row |
| `118 in use · no limit` | The licence sets no limit, so there is no bar |
| **Not measured: …** | Correlix did not count it, and says why. This is not a zero |

A limit that is not enforced is in the file so an issued licence stays complete. Nothing is blocked by it.

### Read what your licence includes

**What your license includes** lists the paid capabilities.

| Text | Meaning |
| --- | --- |
| **Included** | The licence grants it |
| **With Team**, **With Enterprise** | The lowest edition that has it |
| **Add-on, or with Enterprise** | Can be bought on its own |
| **View only** | The licence is past its grace period. What you already have stays readable |
| **Not available yet** | This release does not have it, whatever the licence lists. Today: SCIM provisioning and findings export to SIEM |

### What the device ceiling counts

The Community tier supports up to **25 monitored devices**. A monitored device is **every device in the inventory that has a management address** — however it got there: added by hand, declared in the devices file, supplied by the source of truth, reported by a wireless integration, or found by a subnet scan. There is no per-device monitoring switch (owner decision, 3 October 2026).

Consequences, each deliberate:

- **Discovery uses the licence.** Every device a subnet scan finds counts. Keep discovery scopes to the management subnets of devices you want collected from; a wide sweep can fill the limit with hosts you did not mean to monitor.
- **Multiple telemetry methods on the same device count once.** SNMP polling, a gNMI subscription and a configuration capture on one box are one monitored device, not three.
- **Temporary unreachability does not free a place.** The count tracks the inventory, not what is answering today; freeing a licence during an outage would hand capacity over exactly when the network is broken.
- **Wireless controllers and access points count one each.** One controller with fifty access points polled by an enabled integration is fifty-one monitored devices. An estate whose integration is switched off does not count, and a controller that SNMP discovery and the integration both see is one device, not two.

### Over the limit: the first devices found are collected

When there are more devices than a **hard** limit allows (Community, or any licence past its grace period), Correlix collects from the **first N devices by the time it first saw them**. The rest stay in the inventory, marked **Over licence limit** with the reason, and are not polled. Nothing is refused and nothing is dropped:

- the Devices page shows a banner — *12 devices are not monitored: license limit of 25 reached* — counting only the devices the reader's tenant owns;
- the License page reads 37 of 25 and **12 devices not monitored**, with a link to them;
- `GET /api/devices/{id}/monitoring` says, per device, whether it is monitored, over the limit or without an address, and whether a collector for its telemetry is actually running.

Deleting a monitored device, or installing a larger licence, starts collection on the next devices in line automatically. The first-seen order is stored, so a restart does not reshuffle it. A device that leaves the inventory and comes back joins the back of the line.

A refusal at a ceiling (watched prefixes, tenants, licensed features — never a device) returns HTTP `402` and names the ceiling, the current value, the limit and the tier that raises it, so the console shows an upgrade card instead of an error. A `403` still means the caller lacks permission. The two answers stay distinct.

### Verify a licence offline {#verify-offline}

`correlix-licence verify` runs the same verification code the product runs, so a file that verifies on your host installs on your host.

```bash
correlix-licence verify acme-networks.json
```

```
VERIFIED  acme-networks.json
  acme-networks-20260904, tier=team, customer="Acme Networks", expires=2026-12-31T00:00:00Z, ceilings=250 devices/100 watched prefixes, features=security_findings
  ceilings:
    devices                  250
    watched_prefixes         100
    tenants                  5  (carried, not enforced)
    orgs                     1  (carried, not enforced)
    retention_days           30  (carried, not enforced)
    skills                   10  (carried, not enforced)
    provider_tokens_per_day  0  (carried, not enforced)
  features:
    security_findings        security findings
```

To verify without trusting the copy of the command you were given, pass the published public key. **License details → Verify offline** shows the same key inside a ready command, with **Copy command** and **Download public key**:

```bash
correlix-licence verify --pubkey <published public key> acme-networks.json
```

Flags come before the file name. The command stops reading flags at the first
argument that is not a flag, so `verify acme-networks.json --pubkey …` is
refused with `verify: exactly one licence file is required`.

The exit status is `0` only when the file authenticated. Four refusals are possible, and each one names a different problem:

| Refusal | What it means |
| --- | --- |
| `unknown signing key` | The file is signed by a key this build does not carry. The signature was not checked at all. Ask Correlix to reissue under the current key. |
| `signature does not verify` | The key is trusted and the content does not match the signature. The file was edited after it was issued. Reformatting cannot cause this, because the signature covers a canonical form: only a change to the content does. |
| `malformed document` | The bytes are not a well-formed licence: not JSON, a truncated download, or a field the schema does not have. |
| `value outside the closed vocabulary` | The file names a tier or a capability that does not exist. Correlix refuses it rather than granting an approximation. |

To read a file that will not verify, use `correlix-licence show`. It prints the contents and states on the first line that it authenticated nothing.

### Remove a licence

1. Open **License details** and select **Remove license…**.
2. Type the licence id shown in the dialog.
3. Select **Remove license**.

Community limits apply right away. Devices past the Community limit stop being monitored; they stay in the inventory, marked over the licence limit. No data is deleted.

## What you see

The top of the page shows the edition, one state, who the licence was issued to, the expiry date with the days left, and the support level and contact. A sentence appears only when something needs attention.

| State | When |
| --- | --- |
| **Free edition** | No licence is installed. Community limits apply |
| **Active** | The licence is in force |
| **Expiring soon** | 30 days or fewer left, or 7 for a trial |
| **Grace period** | Expired, and everything keeps working until the date shown |
| **Expired** | Past the grace period. Community limits apply and your data is kept |
| **License refused** | The installed file cannot be used. The reason is shown unedited |

A tenant administrator sees the same page read-only: the edition, the state, the expiry date, the limits with that tenant's own use beside them, and what is included. The customer name, support terms, licence id and keys are not sent to a tenant.

Two gauges carry the same state into monitoring. `netops_licence_days_to_expiry` counts whole days and reports the sentinel `36500` when no licence is installed, so a deployment with nothing to expire cannot trip an expiry alert. `netops_licence_state{tier,degraded,in_grace}` reports `1` on the combination in force and `0` on the others, on every scrape.

Three alert rules watch those gauges: `LicenceExpiringSoon` at 14 days, `LicenceInGrace`, and `LicenceExpired`. All three are warnings. None of them pages, because a lapsed licence lowers commercial ceilings and does not interrupt service.

Four more series carry usage: `netops_licence_ceiling{ceiling,unit}` (the limit; `-1` means unlimited), `netops_licence_usage{ceiling,unit}` (present only for a ceiling this deployment actually measures), `netops_licence_ceiling_soft{ceiling}` (`1` where going over is recorded rather than refused) and `netops_licence_overage_devices`. Three more warning rules divide them — `LicenceCeilingApproaching` at 80 %, `LicenceCeilingReached` at 90 %, and `LicenceOverage` past 100 % — and every one of them joins on the soft flag, so a Community deployment fires none of them however full its fleet is.

## Usage

**Usage report** shows what the installation used over a period, for a renewal. It is read only when you open it.

Usage is recorded as its own data, kept apart from the licence on purpose: the licence says what you are allowed to do, and usage says what you used. Nothing in the product gates on a usage number — no device, query or permission depends on it — so a metering problem can lose you precision in a report and can never refuse anything.

**Monitored devices are counted from the inventory**, never from recent traffic: a device collected from counts whether or not it answered in the last hour. A device that stopped responding during an incident still counts.

Samples are taken hourly and rolled up by UTC day, so today's row grows through the day and the last hour may not be in it yet. The page says when the numbers were last recorded rather than implying they are live. Thirteen months of daily rows are kept.

There are two kinds of meter. The dialog shows the first kind; the signed file carries both:

- **Entitlement meters** are the numbers a renewal or a true-up conversation uses: unique and peak monitored devices, watched prefixes, tenant and organisation counts, and the retention windows you have configured.
- **Diagnostic meters** are recorded because they are useful, not because anything is charged for them — metric samples and series, log and flow records accepted after your processors ran, experience checks, AI tokens, and the ratio of what left the pipeline to what entered it. **Telemetry you run yourself is not metered for money.** Correlix does not pay for your disks, network or compute.

A meter this installation has no counter for reads **Not measured: \<reason\>**, never a zero. A zero means we counted and found none; a blank means nobody counted, and the two are different facts.

A platform administrator also sees a **by tenant** breakdown, with the installation's own line named as such. That line counts every monitored device on the installation, including any that belong to no tenant, so the tenant lines below it can add up to less. A tenant administrator sees their own tenant only: no other tenant's numbers, no installation totals, no customer name and no licence id.

### Download a signed usage report

Pick a period and select **Download signed report**. The file is JSON and carries:

- the **daily rows**, not just the totals, so the arithmetic can be redone by hand;
- the **meter definitions**, so the document explains its own columns years later;
- an **ed25519 signature** over its canonical bytes, made by a key this installation generated the first time a report was produced and has never sent anywhere.

That key is **not** the key Correlix signs licences with, and that key does not exist on your host. The two answer different questions: whether Correlix issued a licence, and whether this installation produced a report.

Check a report offline, with nothing but the file:

```bash
correlix-licence usage-verify correlix-usage-2026-08-01_2026-08-31.json
```

It runs two independent checks. The signature says the file is exactly what the installation produced and has not been edited. Then it **re-derives the period totals from the daily rows in the file** and compares them: a report whose summary does not follow from its own detail is refused, naming the meter that disagrees. Add `--pubkey <base64>` to confirm *which* installation produced it against a key you hold separately.

Nothing in any of this is sent to Correlix. There is no phone-home, opt-in or otherwise. If we need your numbers, you send us the file.

Four series carry the recorder's own health: `netops_metering_snapshot_timestamp_seconds` (`0` means none yet, which is a value rather than a gap), `netops_metering_daily_rows`, `netops_metering_snapshot_failures_total` and `netops_metering_pruned_rows_total`. Three warning rules watch them — `MeteringSnapshotStale` at 3 hours, `MeteringNeverRecorded`, and `MeteringSnapshotsFailing` — and none of them pages, because a stopped recorder costs a report some precision and nothing else.

## What happens at expiry

**License details → After expiry** states this in the product.

| State | When | What changes |
| --- | --- | --- |
| Valid | Before the expiry date | Nothing |
| In grace | After expiry, inside the grace period the licence file names | **Nothing at all.** The licensed tier, ceilings and capabilities are still in force. The page shows how many days are left and the `LicenceInGrace` alert warns |
| Past grace | After the grace period ends | Creating and configuring paid capability is refused. Everything already here stays visible and exportable, and nothing is deleted. Devices past the Community limit stop being monitored. The licensed tier is remembered, so the page reports that a Team licence expired rather than pretending the deployment was always Community |

Licences are issued with **30 days of grace**; an evaluation licence is issued with **7**. The number is written into the file itself rather than assumed by the product, so a licence you were issued before this policy existed keeps exactly the terms it was issued with — a file that carries no `grace_days` value has no grace and moves straight from valid to past grace on its expiry date.

### After grace: what stops, and what does not

**Refused** — anything that creates or configures paid capability:

- creating a second tenant or a second organisation (the first of each is normal single-tenant operation and is never licensed);
- configuring a licensed capability: writing a SAML connection, saving or testing an LDAP configuration, installing a dialect, creating a SIEM export.

Each of those answers `402` with a machine-readable body that now includes `licence_state: "post_grace"`, so the screen can tell you the remedy is a **renewal** rather than an upgrade.

**Unchanged** — anything that reads or exports what you already have:

- security findings, their facets and their trend, including exporting them;
- the LDAP configuration as it stands;
- the tenant and organisation lists;
- every device in the inventory. None is removed.

**Changes for devices** — past grace the Community limit of 25 is the one in force, so if more devices are in the inventory, the first 25 found are collected from and the rest are marked over the licence limit until a renewal is installed.

On a paid tier, when you are over a (soft) allowance the page lists the devices beyond it, the most recently found first, so you can see the size and shape of the overage. Every one of them is still being collected from.

## Evaluation licences

A trial is an ordinary signed licence with a short life: 30 days from issue, Team or Enterprise, 7 days of grace, no card and no phone-home. The page shows the edition as **Team trial** or **Enterprise trial**, with the days left. A trial grants exactly what its tier, ceilings and capabilities say — nothing about it is a reduced version of the product — and Community keeps working alongside it.

## Going over the monitored-device allowance

On **Team and Enterprise** the monitored-device allowance does not block. Devices past it are still collected from, the excess is recorded, and the Licence and Devices pages show it. Correlix will not stop you adding a device during an incident because of a number on an order form. The overage is settled as a **true-up** with your account team; the product records when it started and how large it is, and deliberately states no deadline of its own — that is a commercial term, not a product one.

On **Community** the allowance is a hard limit: the first 25 devices found are collected from, and the 26th and later stay in the inventory marked over the licence limit. 25 monitored devices is the published free ceiling. Every device discovery finds counts, so keep discovery scopes narrow.

The same is true after grace: the Community allowance is the one in force, so the first 25 devices found are collected from and the rest wait until a renewal is installed.

### What never changes

Four things are the same in every state above, and none of them is a licensed capability:

- **Tenant isolation and data separation.** Every scoping rule, every FORCE-RLS policy and every per-store filter is unaffected.
- **Permissions.** Every authorization check answers exactly as before.
- **Sign-in.** Local accounts and OIDC single sign-on are core and always available.
- **Your data.** Nothing is deleted, nothing is hidden, and no device leaves the inventory.

This is structural rather than a policy choice. The isolation and authentication paths do not consult the entitlement service at all, and tests in the source tree fail the build if any of them ever does — including one that asserts every authorization decision is identical with no licence, a live licence, one in grace and one past grace.

## Related

- [Licensing](/reference/licensing) for which parts of Correlix are Apache-2.0 and which are commercial add-ons.
- [Pricing](/reference/pricing) for what each tier costs, and why no price appears in a licence file.
- [Administration overview](/administration/overview) for the difference between per-tenant data and platform-global configuration.
- [Read the audit log](/administration/audit-log) to see an installed or refused licence recorded.
- [Honest states](/reference/honest-states) for how Correlix distinguishes not measured from measured as zero.
- [Alert rules](/reference/alert-rules) for the licence alert group.
