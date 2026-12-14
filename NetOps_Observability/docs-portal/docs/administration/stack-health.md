---
title: Check the health of the Correlix stack
sidebar_label: Stack Health
description: Check whether the services behind Correlix are up, whether traffic between them is encrypted, when each certificate expires, and whether collection is reaching your devices.
page_type: task
sidebar_position: 20
---

# Check the health of the Correlix stack

**Platform → Tools → Stack Health** monitors Correlix's own infrastructure: the
backends behind the console, and the collection layer that feeds them. Open it
when pages load slowly or show no data and you need to know whether the cause
is the platform or the network.

## Before you begin

- A platform administrator account. Stack Health is platform-global. Any other
  account sees **Infrastructure-stack monitoring is available to platform
  administrators only.**

## Steps

1. Go to **Platform → Tools → Stack Health**.
2. Read the summary: **Stack status**, and the number of components **Up**,
   **Degraded** and **Down**.
3. Read the board. Components are grouped by category: **Search**,
   **Metrics**, **OLAP / Flows**, **Analytics**, **Event bus**, **State** and
   **Visualization**. Each row shows the component, its state
   (**Operational**, **Degraded** or **Down**), a detail line and the probe
   latency in milliseconds.
4. Read **Encryption and certificates**. Problems are listed first.
5. Scroll to **Collection** to check the devices side.
6. Scroll to **Storage** for the bytes each store holds on disk, read back from
   the store itself (moved here from Data Protection).

The page refreshes every 15 seconds.

## Encryption and certificates

Every five minutes Correlix connects to each of its own services and reads the
certificate that service presents. It reads what is served, not what is on disk.

| State | What it means | What to do |
|---|---|---|
| **Valid** | The service presented a certificate with time left. | Nothing. |
| **Expires soon** | The dashboard certificate has under 21 days left, or an internal one under 24 hours. | Replace the dashboard certificate. Internal ones renew by themselves, so contact support if this state stays for an hour. |
| **Expired** | The validity has passed. | Replace it now. Browsers refuse an expired certificate. |
| **No certificate** | The service answered, but presented none. | Contact support. |
| **No answer** | The service could not be reached. Nothing is known about its certificate. | Check the same service in the board above. |
| **Not checked yet** | The first check after a restart has not finished. | Wait a minute. |

**Valid** means the certificate has time left. This check does not test who
issued it. Connections between services do test that on their own.

**Off** means traffic between Correlix services is not encrypted. To turn it
on, see [Enable TLS](/deploy/enable-tls).

**Needs attention** appears when a security check did not pass when Correlix
started. Each line says what is wrong and how to fix it.

**Dashboard (HTTPS)** is the certificate browsers see. Nothing renews it
automatically. The one the installer creates lasts 365 days. To replace it, see
step 5 in [Enable TLS](/deploy/enable-tls). Correlix raises a warning alert 21
days before it expires and a critical alert 3 days before.

## What you see

**Collection** carries four counts and two lists:

| Item | What it tells you |
|---|---|
| **Monitored devices** | The targets the SNMP metrics collector is configured to poll. |
| **Reachable (SNMP)** | The SNMP targets that are reachable. |
| **Flows (1h)** | Flow records received in the last hour. |
| **Traps (1h)** | SNMP traps received in the last hour. |
| **Collectors** | One row per collector with its configured targets, reachable targets and poll time. **No collector reported.** means none reported. |
| **Flow sources** | The flow types that arrived in the last hour, with their counts. **No flows in the last hour.** means none did. |

**Reachable (SNMP)** at `0` while **Monitored devices** is above `0` means the
collector is healthy and the devices are not answering. It is not a pipeline
failure. Start at the device end: a rotated SNMP community or SNMPv3 user, an
access list or firewall between Correlix and the devices, or the devices being
down. **Monitored devices** at `0` means nothing is configured for collection.

**Storage** shows the measured total and any store that could not be weighed.
While one store is not weighed, the total reads **measured total (lower
bound)**. **Bytes by store** lists each store with the query its number came
from; a store nobody could weigh says why, and is never shown as `0 B`.

## Related

- [Verify the deployment](/deploy/verify-deployment)
- [Watch Correlix with the self-monitoring dashboards](/administration/self-monitoring)
- [Review collector status](/administration/sensors)
