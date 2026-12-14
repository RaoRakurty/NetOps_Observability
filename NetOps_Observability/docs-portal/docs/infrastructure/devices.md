---
title: Work with the device inventory
description: Read three-state device health, filter the fleet, open the per-device workspace, connect over SSH, and assign a device to a site.
page_type: task
sidebar_position: 2
---

# Work with the device inventory

**Infrastructure → Devices** is the fleet of record: every discovered and declared device with live reachability health, type and discovery source. The page is headed **Devices**, with the number of devices beside the title, and refreshes itself every 30 seconds.

## Before you begin

- `infrastructure:read` in your tenant. Every list is filtered to your tenant before it is returned.
- `infrastructure:write` to add or delete a device, or to change site placement.
- At least one device onboarded. On a fresh install the grid reads `No devices yet — discovery hasn't returned anything.` See [SNMP discovery](/onboard-devices/snmp-discovery).

## Steps

### Step 1 - Read the page top to bottom

1. Read the KPI strip: **Inventory** (devices tracked), **Up**, **Degraded**, **Down**.
2. Read the four **Fleet composition** bars: **By type**, **By manufacturer**, **By discovery source**, and **Site placement**. Hover a segment for its exact count.
3. Read the grid. Health is three-state, computed from the last successful poll plus the device's active alerts.

Each row's **Health** column shows one chip with an icon and a word:

| Chip | What it means |
|---|---|
| ✓ **Up** (green) | Heartbeat fresher than 5 minutes and no active warning or critical alert. |
| ⓘ **Degraded** (amber) | Heartbeat 5 to 15 minutes stale, or reachable while carrying an active warning or critical alert. |
| ⊘ **Down** (red) | No heartbeat for more than 15 minutes. |
| ○ **Not polled** (grey) | No collector has polled the device recently. Never shown as down. |

A device past the licence limit also shows an amber **Over limit** chip. Hover the health chip to see whether the device is monitored and by which telemetry.

A reachable device that is alerting reads as *Degraded*, never as healthy. When the alert read itself fails, the **Degraded** tile says `stale heartbeat only` instead of `stale or alerting`, so a partial answer is never presented as a whole one.

### Step 2 - Filter and sort

1. Pick from the dropdowns above the grid: **Health** (all, up, degraded, down, not polled), **Site** and **Vendor**. Each option carries its live count, and only sites and vendors your fleet has are offered.
2. Type in the **Search devices…** box. The search matches the device name, id and address, and every column's text.
3. Select a sortable column header to sort, and select it again to reverse.

The columns are **Device** (the hostname, with its management address under it), **Site**, **Vendor · model**, **Health**, **Version**, **Serial**, **Sync**, **Config backup**, **SSH** and **Source**, and an **Open** action on each row. **Type** is inferred from SNMP. **Source** is how the device entered the inventory: SNMP discovery, static configuration, a manual entry, or a connector. Controllers and access points discovered by a wireless connector appear here too, with type `wlc` or `ap` and source `wireless`.

When a device is reported by more than one source (a controller, discovery, NetBox or a manual entry) and they report different values, **Vendor · model**, **Version** and **Serial** show the value your workspace's source order picks — the same value Iris uses. A small grey **i** beside the value means the sources disagree; hover it to read which source was used and what each of the others reported. To change which source wins, see [When sources disagree](/administration/network-context#when-sources-disagree).

### Step 3 - Add a device by hand {#add-a-device-manually}

Discovery is the normal way in. To declare one directly:

1. Select **Add device**.
2. On the identity step, enter a **Device ID** and an **Address**. Both are required.
3. On the classification step, optionally set a display name and a vendor. Both can be changed later.
4. Select **Add device**. The row appears with source **Manual**.

To remove a device, use the row's **Delete** action and confirm.

### Step 4 - Open the device workspace {#open-the-device-workspace}

Select any row, or its **Open** action. The workspace opens with an identity header and three tabs:

- **Overview**: a KPI strip (reachability, interfaces up, interfaces down, BGP peers established, traffic in, traffic out) over live CPU, memory and traffic charts.
- **Interfaces**: the Interface Performance board pre-scoped to this device.
- **Routing & neighbors**: topology neighbors from discovered adjacencies, BGP peers with session state, and OSPF neighbors with adjacency state.

Select the close control or the dimmed backdrop to return to the grid.

### Step 5 - Connect over SSH

The device-login gateway is opt-in (`FEATURE_DEVICE_SSH`) and dormant by default. Where an administrator has enabled it, each row carries a **Connect** action:

1. Select **Connect** on the device's row.
2. Enter your own device credentials: a username plus either a password or a private key with an optional passphrase. Change the port if the device does not listen on 22.
3. Start the session. The credentials authenticate you to the device and are never stored by Correlix.
4. On the first connection the device's host-key fingerprint is recorded. Later sessions verify against it and warn when it changes.

A workspace administrator can let people type their device login [once per session](/security/packet-capture#ask-once-per-session) instead. The sign-in card then says **Signs in as** *you*. Select **Use another login** to change it.

The console docks at the bottom of the page, so the device list stays usable:
**Connect** on another device opens it in a new tab.

- **Tabs and split panes.** **+** opens another session to the same device;
  the split buttons put two sessions side by side or one above the other.
  **Minimise** folds the console to its tab bar; **Fullscreen** fills the screen.
- **Status bar.** Connection state, host name and address, `SSH-2` with the
  device's SSH server, the host-key fingerprint, session time, how the session
  reaches Correlix (**WebSocket** or **Secure stream**, see below), terminal
  size, and the renderer (WebGL, or DOM where the browser has no WebGL).
- **Find**, **Snippets** and **Settings.** Find searches the scrollback.
  Snippets type a saved command at the prompt; you press Enter. Settings set the
  theme (Catppuccin Mocha, Tokyo Night, GitHub Dark, Nord or Light), font, size,
  line height, cursor, scrollback, copy on select and paste confirmation. These
  are kept in this browser; credentials never are.
- **Paste confirmation.** A paste with more than one line, or ending in Enter,
  shows the lines first, because each line runs on the device when it arrives.
- **Reconnect.** When a session drops, **Reconnect** opens it again with the
  credentials held in memory for that tab. Closing the tab forgets them.

#### Networks that block WebSockets

The console normally reaches Correlix over a WebSocket. Some proxies, VPNs and
TLS-inspecting gateways pass ordinary HTTPS but drop the WebSocket upgrade. The
console detects this: when the WebSocket fails before it opens, or has not
opened within 4 seconds, it reconnects over plain HTTPS straight away (a
streamed response for the device's output, ordinary requests for your
keystrokes). You do not retype your credentials, and the status bar shows
**Secure stream** instead of **WebSocket**. For the rest of the browser session
new terminals go straight to the secure stream.

Both paths use the same sign-in, the same host-key check, the same session
limits and the same audit record; only the transport differs. A secure-stream
session that loses its connection briefly resumes where it left off, without
losing output. If both the WebSocket and the secure stream fail, the console
says which part failed; ask your network team to allow WebSocket upgrades, or
at least streamed HTTPS responses, to the Correlix host.

| Keys | Action |
|---|---|
| Ctrl+Shift+T / Ctrl+Shift+W | New tab / close tab |
| Ctrl+Tab / Ctrl+Shift+Tab | Next / previous tab |
| Ctrl+Shift+D | Split |
| Ctrl+Shift+F | Find |
| Ctrl+Shift+C | Copy the selection |
| Ctrl+= / Ctrl+- | Larger / smaller text |
| Ctrl+Shift+Enter | Fullscreen |

Every other key, including Tab for completion and Ctrl+C, goes to the device.

#### Replace a device's saved SSH key {#replace-a-saved-ssh-key}

Correlix saves a device's SSH key the first time it connects and refuses the
device if a different key answers later, because that can mean somebody is
impersonating it. After you replace a device, or change its SSH key on purpose:

1. Open the device and stay on **Overview**. **Saved SSH key** shows the key's
   fingerprint.
2. Select **Remove saved key…**, then **Remove key**.

Correlix saves the next key that answers at that address, so do this only when
you know why the key changed. Removing a key needs write access to
infrastructure, and the audit log records who did it and which key it was. Each
workspace has its own saved keys, even where two use the same addresses.

#### Confirm device fingerprints {#confirm-device-fingerprints}

A saved key proves that a device did not change. It does not prove that the first
key came from the right device. A workspace administrator can settle that by
comparing each fingerprint with the device's own:

1. From a machine whose path to the devices you trust, list their fingerprints:

   ```bash
   ssh-keyscan 10.0.0.1 10.0.0.2 2>/dev/null | ssh-keygen -lf -
   ```

   You can also read a fingerprint on the device's own console.
2. Open **Administration → Discovery → Device Logins** and find **Device
   fingerprints**.
3. Open **Compare with a list** and paste the output. Correlix selects the devices
   that match and names those that differ. Find out why before you confirm one
   that differs.
4. Select **Confirm selected**.

| Status | Meaning |
|---|---|
| **Not seen yet** | Correlix has not connected to the device over SSH. |
| **Not confirmed** | A key is saved, and nobody has compared it yet. |
| **Changed** | Another key was confirmed for this address. Compare the new one. |
| **Confirmed** | An administrator compared this exact key. Point at the status to see who and when. |

No connection is blocked while a fingerprint is not confirmed. But a login that
[Correlix keeps for your session](/security/packet-capture#ask-once-per-session)
goes to confirmed devices only, so a device that is not confirmed always asks.
Removing a saved key
removes its confirmation, and the audit log records each one. Confirming needs
`administration:admin` in that workspace.

### Step 6 - Assign a device to a site {#assign-a-device-to-a-site}

Site placement is declared intent. It drives the map and the per-site health rollup.

1. Declare the site first under **Infrastructure → Sites**. See [Declare sites](/infrastructure/geomap#declare-sites).
2. Back on the grid, open the picker in the **Site** column and choose a site, or `— Unassigned —` to clear it. The change saves immediately.

The picker is editable only while the internal source of truth supplies sites and at least one site exists. Where an external system is the placement authority, the column is read-only and placement is managed there. See [Automation and source of truth](/automation/overview).

## Result

The KPI strip totals match the fleet you expect, every device you operate carries a status dot that matches reality, and the **Site placement** bar shows no unplaced devices you care about. The same rows are served by `/api/devices`:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:8000/api/devices
```

```json
[
  {
    "id": "spine1",
    "name": "spine1",
    "address": "172.40.40.11",
    "vendor": "nokia",
    "os": "SR Linux",
    "type": "switch",
    "tenant_id": "t_d3d501aa08e2395893b378a453b8af67",
    "source": "manual",
    "last_seen": "2026-09-03T02:58:15.80813818Z"
  },
  {
    "id": "spine2",
    "name": "spine2",
    "address": "172.40.40.12",
    "vendor": "nokia",
    "os": "SR Linux",
    "type": "switch",
    "tenant_id": "t_d3d501aa08e2395893b378a453b8af67",
    "source": "manual",
    "last_seen": "2026-09-03T02:58:15.839914873Z"
  }
]
```

Every response carries the true fleet total, so a page is never mistaken for the whole fleet. Add `?envelope=1` to read that total in the JSON body instead of the headers.

## Related

- [Inspect interfaces and optics](/infrastructure/interfaces-and-optics) for the per-interface view of the same fleet.
- [Place devices on the map](/infrastructure/geomap) for declaring the sites this page assigns.
- [Verify monitoring](/onboard-devices/verify-monitoring) when every device reads Down, which is usually a collection fault rather than a network one.
