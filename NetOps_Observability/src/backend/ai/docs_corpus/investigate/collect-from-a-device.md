---
title: Collect diagnostics from a device
description: Turn on the read-only capture transport, provision a least-privilege account, and understand the honest 503 when it is off.
page_type: task
sidebar_position: 7
---

# Collect diagnostics from a device

Protocol diagnostics can run an issue's read-only command bundle against one of
your own devices over SSH. The transport is dormant by default. This page turns
it on, and describes the paste path that works when it is off.

## Before you begin

- A platform administrator to turn the feature on, on the Features page.
- A least-privilege, read-only account on the devices. The feature runs `show`
  commands only, enforced by a read-only guard and a closed per-vendor command
  table, so the identity it authenticates with should not be able to do anything
  else on the device either.
- `infrastructure:write` for the operator who presses **Collect**. The catalog,
  the analysis and the export need only `infrastructure:read`.
- The device must be in the caller's own inventory. A device from another
  tenant and a device that does not exist return the identical 404, so no id is
  ever revealed.

## Steps

### Step 1 - Decide whether you need it

With the transport off, the panel still does everything except talk to the
device: pick the issue, paste output from your own terminal session, analyze it,
and export the redacted bundle. Turn the transport on when operators should not
have to leave the console to capture.

### Step 2 - Turn it on

On **Platform → Configuration → Features**, switch on **Run diagnostic commands**.

### Step 3 - Set the device login

Open **Administration → Discovery → Device Logins** and enter a read-only
account with a password or a private key. It is the same login configuration
backup uses: the device's own workspace login first, then the
platform default. The secret is sealed at rest, resolved per session, and never
reaches a log, a response or an audit record.

With a saved login, nobody is asked for anything. With none, Correlix asks the
person who starts the work for their own login on the device. This applies to
diagnostics, to collecting for TAC and to **Verify now** on a case.

- The login is used for that one action and is never stored. If your workspace
  chose [Ask once per session](/security/packet-capture#ask-once-per-session), it
  is kept in memory until you sign out, for devices whose fingerprint is confirmed.
- The device's log names the person. The audit log records `login_source` as
  `typed` or `session`.
- **Go on without it** escalates a case without signing in to the device, for
  example when the device is down. You can still paste outputs. **Verify without
  it** runs only the checks that need no login.
- A verification that covers several devices tries the login on one device first
  and stops at the first rejection, so a mistyped password does not lock your
  account.
- Each command signs in again, so a one-time password does not work here. Save a
  device login instead.

Scheduled and automatic work never asks. Without a saved login it is skipped. An
Iris answer does not ask either: it says that no device login is set.

### Step 4 - Capture

1. Open **Investigate → Troubleshooting → Protocol diagnostics**.
2. Select the issue, select the device, and select **Collect**.

The first capture from a device pins that device's SSH host key. The store is
the same one the operator terminal, configuration capture and packet capture
use, so a device whose key changed is refused identically everywhere. If the
device was replaced, [remove its saved key](../infrastructure/devices.md#replace-a-saved-ssh-key). A
deployment with no host-key store refuses to wire the transport at all rather
than connecting without a host-key policy.

If the device rejects the login, Correlix stops after that one try and says so on
every command. Each command signs in again, and repeating a wrong password could
lock the account. A support bundle for TAC stops the same way.

## Result

The panel reports the number of commands captured, the host they came from, and
the dialect they rendered in. The output shown on screen is already redacted: the redaction pass runs
at capture, before the collection is serialised, so neighbour passwords,
authentication keys and SNMP communities are masked in the browser and in
anything you copy out of it. The raw capture never leaves the server process.

Each capture is written to the immutable audit trail as
`protocol_diagnostics.collect`, tagged sensitive, with the device, the issue and
the command count. It is the same treatment a stored-configuration read gets.

### When the transport is off

`POST /api/troubleshoot/protocol-diagnostics/collect` answers **503** with
`protocol-diagnostics collector is not configured on this deployment`, and the
panel says:

```text
Collection is not wired on this deployment yet — paste the command output below and analyze that instead.
```

That is a product state, not an error, and no capture is ever fabricated to fill
the screen.

### Other honest refusals

| What you see | What it means |
|---|---|
| `That device is not visible to you — pick one from your own inventory.` | 404. The device belongs to another tenant or does not exist. Correlix never says which. |
| `You do not have permission to do that — collecting from a device needs infrastructure write access.` | 403 on the write gate. The paste path still works. |
| The server's own reason | 400. The request was refused, for example an unknown issue id. |

## Related

- [Diagnose a BGP, OSPF or IS-IS issue](/investigate/protocol-diagnostics)
- [Export a redacted bundle for vendor support](/investigate/send-to-tac)
- [Feature flags](/reference/feature-flags)
- [Security overview](/security/overview)
