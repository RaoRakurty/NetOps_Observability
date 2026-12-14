---
title: Capture packets on a device
description: Run a bounded on-device packet capture on one interface, write a filter the allowlist grammar accepts, and download the sealed result.
page_type: task
sidebar_position: 14
---

# Capture packets on a device

A capture collects packets on one interface of one device for a bounded time,
fetches the file, seals it under your tenant key, and makes it available to
download. It is an explicit, audited operator action. There is no scheduler and
no sweep.

## Before you begin

- **The Packet capture switch must be on.** A platform administrator turns it
  on in **Platform › Features** (it is `FEATURE_PACKET_CAPTURE` underneath, off
  by default). With it off no capture route is registered: every path answers
  `404`, the feature is not enumerable, and the console shows a calm
  "Packet capture is off" card instead of the form.

  ```bash
  curl -s -H "Authorization: Bearer $TOKEN" \
    http://localhost:8000/api/devices/spine1/pcap
  ```

  ```text
  404 page not found
  ```

- **A login on the device, with the right to capture.** By default it is your
  own: Correlix asks for it each time you start a capture and signs in to the device as you, so the
  device and its TACACS+ or RADIUS server record your name. The login is used for
  that one capture and is never stored or logged. The
  [audit log](/administration/audit-log) records your Correlix user and the device
  username. Your administrator can
  [save an account for captures](#save-an-account-for-captures) instead.

  A login that may only run `show` commands is **not enough** on most platforms:

  | Platform | What the capture needs |
  |---|---|
  | Cisco IOS-XE | Privileged EXEC. The login must land there by itself: Correlix does not send `enable` |
  | Juniper Junos | The `trace` and `maintenance` permissions, for `monitor traffic` and `file delete` |
  | Arista EOS | A role that may run `bash`. The built-in `network-operator` role may not |
  | Fortinet FortiOS | An admin profile that may run `diagnose` commands (`system-diagnostics`, called `cli-diagnose` from 7.4.2) |
  | Cisco NX-OS, Cisco vEdge | Cisco's capture pages do not name a role. Expect `network-admin` on NX-OS and `netadmin` on vEdge |

  Correlix normally signs in once per capture. If the device closes the
  connection before the capture is finished, Correlix signs in again, and a
  one-time password no longer works: the capture then fails and says why. A login
  the device rejects is tried once only, so a typing mistake does not lock your
  account.
- `SEAL_PROVIDER` must be configured. Correlix refuses to start the module
  rather than store packet captures in cleartext.
- A role with `infrastructure:write` to start, download or delete a capture.
  `infrastructure:read` is enough to list captures and read their status.
- **A device on a platform that can capture.** Capture commands differ from
  platform to platform, and only these have a capture command set today:

  | Platform | How the device captures |
  |---|---|
  | Arista EOS | `tcpdump` from the EOS bash shell. Interfaces: Ethernet, Management, Vlan and Port-Channel. The capture sees only packets to and from the switch's CPU |
  | Cisco IOS-XE | Embedded Packet Capture (`monitor capture`). Correlix reads the packets from the capture buffer, so nothing is written to flash and no SCP server is needed on the device. The buffer text carries no packet times: every packet in the file has the time the capture started |
  | Cisco NX-OS | `ethanalyzer`, with its own time limit. Interfaces: `mgmt0` and routed Ethernet ports in the default VRF. The capture sees only packets to and from the supervisor |
  | Cisco SD-WAN vEdge (Viptela OS) | `tcpdump` in the VPN the interface is in, stopped with Ctrl-C when the time is up. **The result is a text file**: vEdge prints packet headers only and cannot export packets. Correlix reads the VPN from the device's configuration and does not keep that configuration |
  | Fortinet FortiOS | `diagnose sniffer packet`, stopped with Ctrl-C when the time is up. FortiOS prints every packet in full, and Correlix makes a `.pcap` file from it. Nothing is written on the device |
  | Juniper Junos | `monitor traffic … write-file`, the first 1514 bytes of each packet, stopped with Ctrl-C when the time is up |

  Every other platform — IOS-XR, classic ASA, Nokia, SONiC, Palo Alto, Huawei
  and the rest — has no capture
  command set yet. Correlix never guesses one: the **Capture packets** action
  is disabled on those devices and the Capture tab says
  "Packet capture is not available for *platform* yet", naming the platforms
  that can capture. A device that reports only its vendor (for example "cisco")
  is treated as that vendor's capture platform; a device whose platform text
  names a different platform of the vendor (an IOS-XR router, an ASA)
  is refused rather than sent another platform's commands.


## Save an account for captures

Where people have no personal login on the devices, a workspace administrator can
save one account that captures use.

1. Create an account on your devices with the rights in the table above.
2. Open **Administration → Discovery → Device Logins** and find **Device sign-in**.
3. Select **Use a saved account for packet capture**.
4. Keep **A separate account** and save its username with a password or an SSH key.
   Use **The device login above** only if your backup account may capture too.

What changes:

- Everyone with `infrastructure:write` in this workspace can capture without a
  device login. The device's log names the saved account. The Correlix audit log
  still names the person, and records `login_source` as `saved` or `typed`.
- Anyone can still select **Use my own login** for a capture. Correlix never swaps
  a login you typed for the saved one, not even when the device rejects it.
- The account belongs to this workspace only. The platform default device login is
  never used for captures.
- **Connect** never uses a saved account: it asks for your own login.

Until an account is saved, captures keep asking. To go back, select **Ask each
time**.

## Ask once per session

A workspace administrator can also let people type their own device login once
until they sign out. Open **Administration → Discovery → Device Logins**, find
**Device sign-in** and select **Ask once per session**. Correlix must be reached
over HTTPS.

- **Connect** and packet capture then share that login on every device of the
  workspace. Each device's log still names the person.
- Diagnostics, TAC collection and **Verify now** use it too, but only when the
  workspace has no saved [device login](/investigate/collect-from-a-device).
- Correlix keeps a login only after a device has accepted it. It is held in the
  server's memory for that one browser session, and is never written to disk, a log
  or a backup.
- It is dropped when you sign out, when the session ends or reaches a time limit,
  after 12 hours, when Correlix restarts, and when the administrator changes this
  choice.
- A device that rejects it asks you again. If two devices in a row reject it,
  Correlix drops it, so an expired password does not lock your account.
- Select **Use another login** on the sign-in card or the capture form to drop it
  yourself.

One-time passwords work for one sign-in only. If your devices ask for one, keep
**Ask each time**.

## Use the Correlix sign-in on devices {#use-the-correlix-sign-in}

If people sign in to Correlix with the same directory your devices use, they need
not type a device login at all. A workspace administrator switches this on for
their own workspace. It is off by default.

**Before you start**

- People sign in to Correlix with
  [Active Directory, LDAP or TACACS+](/administration/authentication), over HTTPS.
- Your devices accept the same username and password, through TACACS+, RADIUS or
  LDAP.
- An administrator has [confirmed each device's
  fingerprint](../infrastructure/devices.md#confirm-device-fingerprints). Correlix
  never sends somebody's password to a device that is not confirmed.

**Switch it on**

1. Open **Administration → Discovery → Device Logins** and find **Device sign-in**.
2. Select **Use the Correlix sign-in**.
3. Ask people to sign out and in again: Correlix keeps the password only from the
   next sign-in.

**What happens then**

- **Connect** and packet capture sign in as the person. Each device's log names
  them, and the audit log records `login_source` as `correlix`.
- Diagnostics, TAC collection and **Verify now** use it too, but only when the
  workspace has no saved device login.
- The password is held in the server's memory for that one browser session, and is
  never written to disk, a log or a backup. It is dropped when the person signs
  out, when the session ends, after 12 hours, when Correlix restarts, and when the
  administrator changes this choice.
- No job keeps a copy. A capture, a collection or a verification that is still
  running asks for the password again each time it signs in, so it cannot sign in
  any more after the person signs out. A connection that is already open finishes
  its work.
- It is used only on devices of the workspace the person's own account belongs to.
  Somebody who can open several workspaces is asked on the devices of the others.
- A device gets it once for each connection. If the device rejects it, or ends the
  connection on it, the person is asked.
- Until a device has accepted it within the last minute, devices are tried one at a
  time, also across several browsers. If two in a row reject it, it is dropped until
  the next sign-in, and after four in all. So a password that was changed in the
  directory does not lock the account.
- Keep no local account on a device with somebody's directory name and password.
  That device still accepts the old password after a change, and Correlix then takes
  it as proof that the password is right.

:::warning Who you trust with this
An administrator of the workspace decides which devices are confirmed. An
administrator who adds a machine of their own as a device and confirms it can
receive the password of anybody who connects to it. Switch this on only where you
would trust every workspace administrator with that. The audit log records each
confirmation as `ssh_host_key_confirmed` and each change of this setting.
:::

**Who is still asked**

| Case | Why |
|---|---|
| Sign-in with single sign-on (SAML or OpenID Connect) | Correlix never sees the password. |
| A local Correlix account | Devices do not know that password. |
| A device whose fingerprint is not confirmed, or has changed | It may not be the right device. |
| Devices that ask for a one-time code | The code is different each time. |
| An API key | It is not a person. |

## Steps

Start from the device's interface, so the capture lands on the right port.

1. Go to **Infrastructure → Devices** and select the device.
2. Select the **Interfaces** tab. The **Interfaces** card lists every interface
   by the name the device itself uses (for example `GigabitEthernet2` on Cisco,
   `ge-0/0/0` on Junos, `Ethernet1` on Arista), with its description and
   admin/oper state.
3. On the interface's row, select **Capture packets**. The **Capture** tab
   opens with that interface already chosen ("Chosen from the Interfaces tab").

   You can also open the **Capture** tab directly and pick the interface there.

The **New capture** card then walks through five numbered steps:

1. **Interface** — the interface to capture on. When no interface list is
   available, type the name exactly as the device reports it.
2. **Filter (optional)** — only packets matching a filter, for example
   `host 10.0.0.1 and port 179`. On a platform that cannot filter, this step is
   disabled and says so: the capture records everything on the interface.
3. **Limits** — **Duration** (1 to 60 seconds) and **Max packets**
   (1 to 10,000). Whichever is reached first stops the capture.
4. **Your device login** — your username on the device, with your password or a
   private key. It is asked every time. If the form signs in with a saved account
   instead, select **Use my own login** to use yours.
5. **Start** — a one-line summary of what will be captured, then
   **Start capture**.

While the capture runs, a **Capture running** card shows the interface, the
seconds elapsed, the packets so far and a progress bar, and the form is paused
(one capture per device at a time). The page checks the capture every
2 seconds and stops checking as soon as it finishes.

When the row in **Capture history** reaches **Done**, it shows the capture file,
for example **GigabitEthernet2.pcap**. Select it to download it to your computer.
The downloaded file is named after the device, the interface and the start time in
UTC. Open it in Wireshark. For a vEdge the file is a `.txt`: open it in any text
editor.

To go straight to Wireshark every time:

1. On Windows, keep the Wireshark installer's option to associate capture file
   extensions with Wireshark. On other systems, set Wireshark as the default
   program for `.pcap` files.
2. In Chrome or Edge, open the menu of a downloaded capture and select
   **Always open files of this type**.

A web page cannot start a program by itself, so without step 2 you open the
downloaded file with a click.

:::tip
On vEdge and FortiOS, a capture on the interface Correlix uses to reach the
device also records Correlix's own SSH session. Use a filter such as
`not port 22` to leave it out.
:::

## Result

The capture appears in the **Capture history** table — time, interface,
filter, packets and size, duration, status, the `.pcap` (or
`.txt`) file to download, and **Delete** — and moves through its states. The console polls until it reaches
a terminal state.

| Status | What it means |
|---|---|
| **Running** | The capture is still collecting on the device |
| **Done** | The capture finished and the file is available to download |
| **Failed** | The capture did not complete, and the reason is on the row |
| **Expired** | Retention closed and the file was deleted. The counts are what the capture recorded; the packets are gone |

The list answer carries the device's capability, so the console offers a
capture only where one can run:

```json
{"items": […], "capability": {"supported": true, "filter_supported": true,
 "platform": "Cisco IOS-XE", "format": "pcap",
 "supported_platforms": ["Arista EOS", "Cisco IOS-XE", "Cisco NX-OS",
  "Cisco SD-WAN vEdge (Viptela OS)", "Fortinet FortiOS", "Juniper Junos"]}}
```

`format` is `pcap`, or `text` on a platform whose captures are text files. Each
capture in the list carries it too.

The API answers `202 Accepted` on start:

```json
{"capture_id": "…", "status": "running", "expires_at": "…"}
```

The download is served as `application/vnd.tcpdump.pcap`, or as `text/plain`
for a text capture, with a filename built only from server-minted ids.

When the device rejects the capture command, the reason on a **Failed** row
quotes the device's own answer, for example `% Invalid input detected`.

An empty history ("No capture has run on this device.") says nothing was
captured, not that nothing was there. On Arista EOS and Cisco NX-OS the same is
true of a capture with 0 packets: traffic the hardware forwards does not reach
the CPU, so it is not in the capture.

## The guardrails

The bounds are not configurable. An operator knob that could raise the maximum
capture duration to an hour would be the same unbounded capture the design
forbids, wearing a configuration file.

| Bound | Value |
|---|---|
| Duration | 60 seconds maximum, 30 seconds when the request omits it |
| Packets | 10,000 maximum, 2000 when the request omits it |
| File size | 25 MiB |
| Concurrency | One capture per device at a time |
| Filter length | 256 characters |
| Interface name | 64 characters, starting with a letter |

A breach of any bound is a `400` naming the bound, not a silent clamp. An
operator who asked for a ten-minute capture must be told they cannot have one,
because a silently shortened capture is a capture that missed the event it was
meant to catch.

- Duration too long: `duration_s must be 60 seconds or less (a packet capture
  is a bounded, privileged action on a production device — there is no
  unbounded capture)`.
- Too many packets: `max_packets must be 10000 or less`.
- An interface the platform cannot capture on, for example a Vlan on NX-OS:
  `this platform cannot capture on that interface: Vlan10`.
- A second capture on the same device: `409` with `a packet capture is already
  running for this device`.
- A file that would exceed 25 MiB: the capture is marked failed with
  `packet capture exceeded the maximum capture size`. It is never truncated
  into a short file that would look valid.

Teardown is unconditional. The cleanup command runs on every exit path,
including a failed fetch and a failed seal, with its own fresh timeout, so a
capture point is not left configured on a production interface. A profile that
declares a capture start with no cleanup fails the build, unless the command
prints the packets and leaves nothing on the device (vEdge and FortiOS).

## The filter grammar

The filter you type never reaches the device. It is parsed against a closed
allowlist grammar, and the command is rebuilt from the validated tokens.

Accepted tokens:

| Token | Value it takes |
|---|---|
| `host` | An IP address |
| `net` | A network prefix, or a bare address |
| `port` | An integer from 0 to 65535 |
| `portrange` | `lo-hi`, both valid ports, `lo` not greater than `hi` |
| `vlan` | An integer from 0 to 4094 |
| Protocols | `ip`, `ip6`, `arp`, `rarp`, `tcp`, `udp`, `icmp`, `icmp6`, `sctp`, `broadcast`, `multicast` |
| Qualifiers | `src`, `dst`, `ether` |
| Logic | `and`, `or`, `not`, and parentheses |

Only letters, digits, `.`, `:`, `/`, `-`, parentheses and spaces are permitted.
Quotes, backticks, semicolons, pipes, ampersands, redirects, backslashes and
newlines are not in the character set at all. An unknown token is refused,
never passed through in case the device understands it.

The check runs on the character set first, then on the structure, then on each
value through the standard-library address and port parsers. The accepted
filter is re-rendered canonically as lowercase, single-spaced tokens.

A filter on a platform whose profile cannot apply one is **refused**, not run
unfiltered. Silently widening a capture you deliberately narrowed would collect
traffic you did not ask for.

## What happens to the file

- **Sealed at rest.** The blob is encrypted under a per-tenant key with the
  tenant, device and capture id bound into it, so a blob copied between tenants
  or devices fails to open rather than being served to the wrong operator. The
  blob store refuses to write anything that does not carry the seal marker.
- **Metadata only in the database.** A dumped database yields an inventory of
  captures, never a packet.
- **Retention is per device and count-based.** `PCAP_KEEP` defaults to 20,
  bounded between 1 and 200. A running capture is never pruned.
- **Download is `infrastructure:write`, deliberately not read.** Revealing
  payload is not a read-level act.

Three actions are audited with a `sensitive` tag: starting a capture
(`pcap_capture_started`), the moment packet payload leaves the device
(`pcap_capture_fetched`), and the download (`pcap_capture_downloaded`). The
download is written to the audit trail before a byte reaches the response.
Deleting a capture is audited too.

## What it does not do

- It does not reconfigure the device beyond the capture point, and it never
  leaves the capture point behind.
- It captures on **one interface**, one capture per device at a time.
- It never runs a shell command built from operator text.
- It never guesses a capture command for an unknown platform. That answers
  `no packet-capture command set is bound for this device's platform`.
- It has no scheduler, no worker and no background sweep.

## Related

- [Back up a device configuration](/security/config-backup)
- [Investigate a security finding](/security/investigate-a-finding)
- [Optional modules](/deploy/optional-modules)
- [Feature flags reference](/reference/feature-flags)
