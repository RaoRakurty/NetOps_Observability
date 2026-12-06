<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# gNMI collection (tracker 526)

The gnmic target list is built from the inventory. The api writes
`gnmic_targets.json` into the enrichment directory every export tick (60 s):
one target per monitored, directly collected device labelled `gnmi: "true"`
whose vendor profile platform declares `gnmi_telemetry`, named by its device
id (`internal/gnmitargets`). gnmic's file loader re-reads it every 30 s.
Passwords are `$GNMI_<PLATFORM>_PASSWORD` references gnmic expands from its own
environment. With `ENABLE_GNMI_COLLECTION` off the list is empty.

Signals:

- `collector_target_up{collector="gnmi",device=<id>}` — 1 if the target
  produced a `gnmi_*` sample in the last 5 minutes (written by the api's gNMI
  collector; not written when VictoriaMetrics cannot be read).
- `netops_gnmi_targets`, `netops_gnmi_targets_skipped{reason}`,
  `netops_gnmi_targets_published_timestamp_seconds`,
  `netops_gnmi_targets_write_errors_total` — the api's `/metrics`.
- **Platform → Collectors**, row `gnmi`: `targets`, `reachable` and the silent
  device ids in `last_error`.

## GNMITargetNotStreaming

A device in the list has sent nothing for 15 minutes.

1. `docker compose logs --since 30m gnmic | grep '<device id>'` — the dial or
   subscribe error is there (connection refused / timeout, authentication
   failed, x509 verification failed, unknown path).
2. Reachability: `nc -vz <address> <port>` from the host. The port is the
   device's `gnmi_port` label, else the platform default (SR Linux 57400,
   EOS 6030).
3. Authentication: the platform's variable (`GNMI_SRLINUX_PASSWORD`,
   `GNMI_EOS_PASSWORD`) in `deployment/docker/.env`, then
   `docker compose up -d --force-recreate gnmic`. The account is `admin`.
4. TLS: a device with a self-signed certificate fails verification. Install a
   certificate gnmic trusts, or — non-production only — set `gnmi_tls:
   skip-verify` on the device and `GNMI_ALLOW_INSECURE=true` on the api.
5. Confirm the file: `jq 'keys' data/api/enrichment/gnmic_targets.json`.

## GNMIDeviceNotATarget

A labelled device was left out of the list. Read the reason:

```promql
netops_gnmi_targets_skipped > 0
```

| reason | fix |
|---|---|
| `no_platform_binding` | Set the device's vendor and OS (a Nokia device needs `os: "SR Linux"`), or the platform has no shipped subscription set: remove the label so SNMP collects its families again |
| `insecure_not_allowed` | The `gnmi_tls` label asks for `skip-verify` / `insecure`; set `GNMI_ALLOW_INSECURE=true` (refused on a production security profile) or give the device a verifiable certificate |
| `bad_address`, `bad_identity`, `bad_port`, `bad_tls_label` | Correct the device's address, id, `gnmi_port` (1–65535) or `gnmi_tls` (`verify`, `skip-verify`, `insecure`) |
| `duplicate_id` | Two inventory rows share an id; neither is dialled until one is renamed |
| `over_target_cap` | More than 10,000 labelled devices |

`not_monitored` (licence ceiling), `not_collected` (controller-relayed) and
`collection_disabled` (the Features switch) are deliberate and do not alert.
