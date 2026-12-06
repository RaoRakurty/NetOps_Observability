---
title: Set up gNMI streaming telemetry
sidebar_label: Set up gNMI streaming telemetry
description: Label a device for gNMI streaming, supply its platform password, and confirm the stream is live.
page_type: task
sidebar_position: 7
---

# Set up gNMI streaming telemetry

gNMI streaming replaces polling for the metric families gNMI owns. The device
pushes state as it changes instead of waiting to be asked, so a BGP session that
tears down and re-establishes inside one polling interval is still recorded.

The subscription is run by the `gnmic` sidecar, not by the Go backend. gNMI is
a gRPC protocol and a gRPC client is outside the dependency budget, so the
backend's `gnmi` collector reports liveness rather than holding the stream.

Streaming does not replace SNMP. Interfaces, CPU and temperature stay
SNMP-owned on every device, including streaming ones.

## What gNMI owns and what it does not

The canonical output pipeline ends in an ownership gate that deletes three
families before they reach the metric store. A metric family is served by
exactly one transport per device.

| Family | Owner | Why |
|---|---|---|
| `device_if_*` | SNMP | gNMI interface coverage is a strict subset of SNMP here. No VLANs, loopbacks or sub-interfaces, and speed and admin-state parity is not proven |
| `device_cpu_percent` | SNMP | The SNMP floor already reads it from HOST-RESOURCES-MIB |
| `device_temp_celsius` | SNMP | The SNMP floor already reads it from ENTITY-SENSOR-MIB |
| `device_bgp_peer_state`, `device_bgp_peer_admin_status`, `device_bgp_fsm_transitions`, `device_bgp_pfx_in` | gNMI on a device labelled `gnmi: "true"`, SNMP everywhere else | BGP4-MIB is IPv4-only and thin on some platforms |
| `device_isis_adj_state`, `device_isis_adj_hold_seconds`, `device_isis_lsp_count`, `device_isis_spf_runs_total`, `device_isis_area` | gNMI | No SNMP source is configured for IS-IS |
| `device_mem_percent` on Nokia SR Linux | gNMI | The platform has no SNMP source for it |

To move a family to gNMI you have to prove parity against the raw lane, remove
it from the ownership gate, and withdraw it from the SNMP profile for the
affected devices in the same change.

## Before you begin

- The device already in the inventory with its vendor, and for a vendor with
  several platforms (Nokia SR OS and SR Linux) its OS. See
  [Add a device by hand](/onboard-devices/add-devices-manually).
- A read-only gNMI account on the device.
- Reachability from Correlix to the device's gNMI port. The platform default is
  used unless you set another: Nokia SR Linux 57400, Arista EOS 6030.
- Access to the deployment environment, to set the device password. On a
  managed deployment, ask the platform owner.

You do not edit the `gnmic` configuration. Correlix builds its target list from
the inventory: every monitored device labelled `gnmi: "true"` whose platform
ships a subscription set becomes a target, named by its device id. The list is
rewritten within a minute of an inventory change and `gnmic` picks it up on its
next 30-second read.

## Steps

### Step 1 — Enable gNMI on the device

Nokia SR Linux serves gNMI over TLS as part of its management stack. Arista EOS
serves it when `management api gnmi` is configured, with or without TLS. Note
the port, whether the device uses TLS, and the account you provisioned.

### Step 2 — Supply the password

Device passwords come from the `gnmic` container's environment, one variable
per platform. Set the one for your platform in `deployment/docker/.env` (on
Kubernetes, the same key in the chart's Secret):

| Platform | Variable | Subscription sets |
|---|---|---|
| Nokia SR Linux | `GNMI_SRLINUX_PASSWORD` | `srl-interfaces`, `srl-cpu`, `srl-bgp`, `srl-isis`, `srl-isis-db`, `srl-isis-timers` |
| Arista EOS | `GNMI_EOS_PASSWORD` | `oc-interfaces`, `oc-cpu`, `oc-bgp` |

The target list carries only a reference to the variable, never the password.
The account name is `admin` on every target. Other platforms have no shipped
subscription set; a device of one is reported, not guessed at (see the result
below).

### Step 3 — Label the device

Set `gnmi: "true"` on the device record. Optional labels:

| Label | Values | Default |
|---|---|---|
| `gnmi_port` | 1–65535 | the platform default above |
| `gnmi_tls` | `verify`, `skip-verify`, `insecure` | `verify` (TLS, certificate checked) |

`skip-verify` (TLS without checking the certificate) and `insecure`
(plaintext) are honoured only when the platform owner sets
`GNMI_ALLOW_INSECURE=true`, which a production security profile refuses.

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"id":"core-1","address":"192.0.2.11","vendor":"nokia","os":"SR Linux","labels":{"gnmi":"true"}}' \
  http://localhost:8000/api/devices
```

The label also makes the SNMP collector withhold the gNMI-owned families on the
device. Without it, both transports report BGP for it.

### Step 4 — Turn on gNMI collection

Turn on **gNMI streaming telemetry** on the Features page (Platform →
Configuration → Features). While it is off the target list is empty and `gnmic`
dials nothing.

The shipped subscription sets are these. Adding another platform means adding
its paths and its `gnmi_telemetry` binding in the vendor profile; no other
platform's paths ship.

| Set | Paths | Mode |
|---|---|---|
| `oc-interfaces` | OpenConfig interface counters, oper-status, admin-status | sample, 30s |
| `oc-cpu` | OpenConfig per-core CPU utilisation | sample, 30s |
| `oc-bgp` | OpenConfig session-state, established-transitions, per-AFI prefixes received, neighbor `enabled` (admin status) | on-change, 30s heartbeat |
| `srl-interfaces` | SR Linux native interface statistics, oper-state, admin-state | sample, 30s |
| `srl-cpu` | SR Linux control CPU, memory and temperature | sample, 30s |
| `srl-bgp` | SR Linux native BGP session-state, established-transitions, neighbor `admin-state` | on-change, 30s heartbeat |
| `srl-isis` | SR Linux IS-IS adjacency state | on-change, 30s heartbeat |
| `srl-isis-db` | SR Linux IS-IS LSP count, SPF runs, area id | sample, 60s |
| `srl-isis-timers` | SR Linux IS-IS adjacency remaining hold time | sample, 30s |

`srl-isis-timers` streams the **remaining** hold time, a countdown reset by every
hello, not the configured hold interval. A sampled series therefore looks like a
sawtooth. What it is evidence for is the floor: a value trending toward zero, or
a series going stale, means hellos stopped arriving.

## Result

The `gnmi` collector checks every target in the list against the metric store
each minute. Its row in **Platform → Collectors** reports `targets` (the list)
and `reachable` (the ones that streamed in the last five minutes), and names
the silent devices. Each target is also the metric
`collector_target_up{collector="gnmi",device="<device id>"}`, and a target
silent for 15 minutes raises the warning `GNMITargetNotStreaming`.

A labelled device that is not a target is counted by reason in
`netops_gnmi_targets_skipped`, and a fixable reason (no subscription set for
its platform, a missing OS on a multi-platform vendor, a refused `gnmi_tls`, a
malformed address or port) raises `GNMIDeviceNotATarget`.

Two metric lanes carry the stream:

- The raw lane writes every subscribed path verbatim under the `gnmi_`
  prefix, tagged with a `source` label equal to the target name, which is the
  device id. Query it in
  **Explore → Metrics** to confirm a specific device is streaming. It is a
  comparison and debugging surface, and no console panel reads it.
- The canonical lane renames mapped paths to the same `device_*` names SNMP
  emits, converts status enumerations to IF-MIB numerics, applies the ownership
  gate, then deletes anything still path-shaped. An unmapped path cannot reach
  the canonical namespace.

## The correlation lane is separate and not attested

`ENABLE_GNMI_CORRELATION` is a different switch. It selects a second full
`gnmic` configuration that also produces to the event bus, so gNMI metrics can
reach correlation. It defaults to `false` in every shipped profile.

That lane has been built and tested but never live-attested. It has no
mutual-TLS identity and no produce grant on the bus topic, partition-key parity
with the other metric producer is unverified, and it is supported only at a
single bus partition and not under the TLS Compose profile. Turning it on is a
change that needs those gaps closed first.

## Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| `GNMITargetNotStreaming` for a device | The port is blocked, the password is wrong, or the device's certificate cannot be verified | Test reachability to the gNMI port; check the platform's password variable; read the `gnmic` log for the device id; set `gnmi_tls` to match the device |
| `GNMIDeviceNotATarget` | A labelled device was left out of the list | Read `netops_gnmi_targets_skipped` by reason; set the device's vendor and OS, fix the label, or set `GNMI_ALLOW_INSECURE` if the device really serves plaintext |
| Both transports report BGP for one device | The `gnmi: "true"` label is missing | Set the label so the SNMP collector yields those families |
| Interface panels still update once a minute | Interfaces are SNMP-owned by design | Expected. The ownership gate deletes `device_if_*` from the gNMI canonical lane |
| A new subscription produces no canonical series | Its path has no rename rule, so the fail-closed step dropped it | Add the mapping, or read the path on the raw `gnmi_` lane |

## Related

- [Supported devices](/onboard-devices/supported-devices)
- [Send metrics](/send-data/metrics)
- [Verify a device is being monitored](/onboard-devices/verify-monitoring)
- [Feature flags](/reference/feature-flags)
