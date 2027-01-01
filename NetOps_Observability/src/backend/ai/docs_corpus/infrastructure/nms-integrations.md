---
title: Connect a vendor controller
description: Connect a third-party NMS or controller and ingest the state, SLA metrics and alarms it already computed as management-plane evidence.
page_type: task
sidebar_position: 9
---

# Connect a vendor controller

**Infrastructure → NMS Integrations** connects a third-party controller and ingests what that platform has already computed about its own domain: health state, SLA metrics and alarms. This is controller-intelligence ingestion, not log collection. A controller is treated as a domain expert whose view is harvested, normalized and reconciled against the telemetry Correlix collects directly.

Every connector is read-only. None of them writes to a controller or changes its configuration.

## Before you begin

- `FEATURE_NMS_INTEGRATIONS=true` on the API service, then a restart. The flag defaults to off, and until it is set the page shows setup instructions and no connector runs.
- A controller account with read-only privileges. The connector never needs more.
- `infrastructure:write` in your tenant. An integration belongs to the tenant that created it, and no other tenant can see or reach it.

## Steps

### Step 1 - Pick the vendor

Open **Infrastructure → NMS Integrations** and select the vendor tile. Eleven connectors ship:

| Connector | Authentication it supports |
|---|---|
| Cisco Meraki Dashboard | API key or OAuth. OAuth is preferred. |
| Cisco Catalyst Center | Basic, exchanged for a token. |
| Cisco Catalyst 9800 WLC | Basic over RESTCONF. IOS-XE offers no OAuth. |
| Cisco Catalyst SD-WAN Manager | Basic, token or session. Token is preferred. |
| Cisco Nexus Dashboard and NDFC | Basic, token or API key. |
| Cisco Prime Infrastructure | Basic only. |
| Versa Director | Basic, or OAuth with a client and a user. OAuth is preferred. |
| Versa Concerto | Basic or OAuth. OAuth is preferred. |
| Palo Alto Prisma SD-WAN | OAuth with the client of a service account. The vendor offers nothing else. |
| Ubiquiti UniFi Network | Username and password, exchanged for a session. Needs `FEATURE_UNIFI` on the Features page. |
| Generic REST and webhook | Basic, API key, token or OAuth. |

### Step 2 - Walk the wizard

1. **Connection**: the controller base URL, the poll interval in seconds, and which streams to poll. The interval is floored at 30 seconds and each connector carries its own vendor default.
2. **Credentials**: the fields that vendor's auth flow requires.
3. **Review & connect**: a live authentication test and a first poll.

For UniFi, use a local controller account with a read-only (View Only) role. A UI.com cloud account with two-factor sign-in cannot log in through the API. **Site ID** is the short id in the controller URL (`/manage/site/<id>`), and a blank site means `default`. Correlix detects whether the controller is a UniFi OS console or a self-hosted Network application. The connector emits device-level health only: state, clients, uptime, satisfaction, CPU and memory as `device_unifi_*` series.

For Versa Director, use a read-only account of your tenant, for example with the `TenantOperator` role. With an OAuth client, enter the client and that user, and put port `9183` in the URL. Without a client, leave both client fields blank and use port `9182`. Correlix reads two things: the alarms and the list of appliances.

For Prisma SD-WAN, enter `https://api.sase.paloaltonetworks.com` as the base URL. Create a service account in Strata Cloud Manager with the **View Only Administrator** role, and enter its client ID and client secret and the number of your tenant service group (TSG). Palo Alto does not state that this role may run the two queries Correlix needs. If **Test** succeeds and the poll reports status 403, that role is the first thing to check. The API service must also reach `https://auth.apps.paloaltonetworks.com`, where it signs in. Correlix reads three things: the links between sites, the devices, and the events.

For a controller with a self-signed certificate, enable **Accept self-signed certificate** on that integration. It is a per-integration opt-in and strict TLS verification is the default.

Credentials are encrypted at rest with a per-tenant key and are write-only. After saving, the console and the API report only which fields are set, never their values.

### Step 3 - Operate the integration

Each integration row shows a health dot, the last successful poll, event volume and error rate. From the row:

- **Poll now** runs an immediate cycle, which works while paused and is useful during setup.
- **Test** re-runs the live authentication check.
- **Pause** and **resume** stop polling without losing configuration or history.
- **States** and **Runs** show the states the controller currently asserts and the recent poll history.

Polling is deliberate about load. Each integration polls on its own interval, requests are rate-limited and retried with backoff that honours a vendor `429` and `Retry-After`, and pollers checkpoint so a restart never re-ingests history. Duplicate events are removed before they reach the correlation engine.

### Step 4 - Read what a connector declares it can observe

A connector declares each capability it supports along with a fidelity, and fidelity is earned upward rather than assumed:

| Fidelity | What it means |
|---|---|
| `none` | The vendor cannot report it. An honest hole, not a gap in Correlix. |
| `doc_claimed` | Authored from the vendor's own documentation and unproven against a live system. |
| `lab_validated` | A captured fixture replays through the transformer to the right canonical output. |
| `live_validated` | Confirmed flowing end to end from a real system. |

A capability at `none` renders as an explicit "not observable here". It never renders as a healthy tile, because an unsupported capability is not a passing one.

## Result

The integration row shows a recent successful poll, and its observations appear on correlation objects as management-plane evidence. Each connector normalizes vendor data into three classes:

| Class | What it is | Where it lands |
|---|---|---|
| Metrics | SLA and performance series the controller computed, such as per-tunnel latency, jitter, loss and quality score | The time-series store, as `controller_metric_*` series |
| State | Health the controller asserts, such as tunnel up or down, device reachable, BFD session state | A state table with first-seen, last-seen and flap tracking |
| Events | Alarms and discrete changes, such as BFD down, control-connection loss, policy change | The correlation engine, as management-plane evidence |

### Fault, activity or unclassified

A controller event is typed from the vendor's own stable identifier: the alarm rule or event name on Catalyst SD-WAN Manager, the alert type on Meraki, the event type on NDFC and Prime, the alarm type on Versa Director, the event code on Prisma SD-WAN. Correlix never guesses a type from the event's wording. An identifier Correlix has no row for arrives as a generic **controller alarm**: it is kept as evidence, bound to its device, but it never counts as a specific fault such as a link down, a lost control connection or a tunnel failure.

Some typed events report routine activity, not a fault. They arrive at the lowest severity and never count as a fault on their own:

| Activity | Source event (Catalyst SD-WAN Manager unless stated) |
|---|---|
| Login and logout | `system-login-change`, `system-logout-change`. Correlix's own configuration backups log in too. |
| IPsec rekey | `tunnel-ipsec-rekey`. A rekey that fails and drops the tunnel shows as the BFD or tunnel transition instead. |
| TLOC address or port change | `control-connection-tloc-ip-change`. The edge's NAT address or port moved; the control connection is not lost. |
| BFD session administratively down | `bfd-state-change` with `admin-down`, the polled BFD session table, the standard BFD trap with diagnostic 7 and the NX-OS log line with reason *Administratively Down*. An operator disabled the session (RFC 5880), or a tunnel built on demand ended because it carried no traffic. |
| Other typed activity | `omp-policy`, `omp-number-of-vsmarts-change`, `fib-update`, `data-block-create`, `data-block-delete`, and an OMP session still being set up (`init`, `handshake`). |
| Audit-log entry that is not a change | Any Catalyst SD-WAN Manager audit-log entry whose module is not `template`, for example a root CA action. Only a template attached to a device counts as a configuration change. |

Security records never take part in root-cause analysis. A failed login (`system-aaa-login-fail`, or a failed login in the audit log) and the security-service alarms (UTD, IPS, file reputation, zone-firewall session limits, and the AAA admin password change) are kept and listed in the event feed with the controller's own severity, but they never open, join or support a root cause.

An OMP peer report names its peer only by address, so Correlix reads the peer's role from what the integration already reported about it: the device inventory, or the peer's own events. A report about an edge is bound to the edge that lost the vSmart, not to the vSmart that reported it. A report about another vSmart stays on the vSmart that reported it. Only `down` is a loss: `up` is its recovery.

A Catalyst SD-WAN Manager alarm takes its direction from its rule, or from its own new-state value for a rule that reports both directions (interface, vBond and OMP state changes). The controller clears an alarm by raising another one, such as the matching *Up* rule, so a fault alarm stays a fault even when it had already cleared by the time Correlix read it, and its recovery is the alarm that cleared it. A generic controller alarm that had already ended arrives at the lowest severity.

Correlix reads the controller's alarms; it cannot make the controller raise them. If the alarm stream stays empty for days while the event stream keeps reporting BFD or control-connection changes, check the controller's own alarm service.

A device's configuration-change notification (CISCO-CONFIG-MAN-MIB) that only copied the configuration out — to a terminal, a local file or a backup server — is a configuration **read**. It is counted and is not evidence; only a copy into the running or startup configuration is a change.

Catalyst Center, Meraki, NDFC, Prime, Versa and Prisma SD-WAN have no recorded payloads yet, so only the identifiers their documented samples carry have rows today. Their other alarms arrive as generic controller alarms until a row is added.

Versa Director names a recovery like the alarm it ends: `sdwan-datapath-down` with a text that says "is up". Correlix reads the text, then the *cleared* mark. These alarm types are read as faults: `sdwan-datapath-down` (a path between two sites, with both circuits), `sdwan-branch-disconnect`, `interface-down` and `bgp-nbr-state-change`. A path that misses its target is not a lost path and stays a generic alarm. An alarm about the tunnel of a person who signs in from outside is dropped, because it contains that person's name. An alarm that is no longer in the list is not taken as a recovery.

For Prisma SD-WAN, a lost link is read from the state of the links and not from an event. Each poll gives every link with both sites, the WAN network at each end, whether it is up, and whether somebody switched it off. The time of a loss is therefore the time of the poll that saw it. A link that was already down when Correlix first saw it opens no case, because nobody knows since when. A link that was switched off is activity, not a fault. `DEVICEHW_INTERFACE_DOWN` is read as a port that went down. Every other event code arrives as a generic controller alarm.

### How controller evidence is weighed

A controller is one witness, not the truth. Its observations carry the `management_plane` modality, and the independence gate applies:

- **Controller-only evidence is held at suspected.** Where the modality coverage is management-plane and nothing else, the verdict wording says so: `controller-only evidence; held at suspected until direct telemetry corroborates`.
- **Agreement raises confidence.** Where any direct modality also witnesses the fault, the wording reads `corroborated by direct telemetry (independent evidence streams agree)`.
- **Disagreement is shown, not averaged.** Where the controller says healthy while probes say down, the contradiction appears in the RCA evidence. The controller's optimism never masks a fault, and its alarm alone never declares one.

Because controller observations are cited evidence on the correlation object, [Iris](/iris-ai/overview) can answer what the controller reported for a case, whether the case is corroborated or controller-only, and which evidence streams disagree. Iris narrates the persisted evidence set; it never re-scores it.

:::tip Behind a proxy or TLS inspection?
If a cloud-hosted controller fails with *certificate signed by unknown authority* or times out, Correlix probably cannot reach a cloud-hosted controller through your network. Set your
HTTPS proxy, or trust your TLS-inspection gateway's CA, in **Platform →
Configuration → Outbound network** — see
[Outbound network, proxies & TLS inspection](/administration/outbound-network).
:::

## Related

- [Monitor wireless](/infrastructure/wireless) for the inventory the Catalyst 9800 connector fills.
- [Ask Iris](/iris-ai/ask-iris) for questioning the evidence a controller contributed.
- [Feature flags](/reference/feature-flags) for `FEATURE_NMS_INTEGRATIONS`.
