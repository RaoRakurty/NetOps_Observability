# Device SSH Console — Transport Runbook

The browser terminal behind **Devices → Connect** (`FEATURE_DEVICE_SSH`). This
covers how it reaches Correlix, how to tell which path a session took, and what
to do when it cannot connect. (The read-only *service* credential used by config
backup and diagnostics is a different thing: `device-ssh-credentials.md`.)

## Two transports, one gateway

| | WebSocket (primary) | Secure stream (fallback) |
|---|---|---|
| Opens with | `GET /api/devices/{id}/ssh?ticket=…` (Upgrade) | `POST /api/devices/{id}/ssh/sessions` |
| Device output | binary WebSocket frames | `GET …/ssh/sessions/stream` — `text/event-stream`, resumable with `?since=` |
| Keystrokes / resize | WebSocket frames | `POST …/ssh/sessions/input` · `POST …/ssh/sessions/resize` |
| Close | socket close | `DELETE …/ssh/sessions` |
| Status bar | **WebSocket** | **Secure stream** |

Both go through ONE core (`src/backend/internal/devicessh`): the same one-time
ticket (`POST …/ssh-ticket`, ~30 s, single use), the same operator/admin +
tenant authorization and step-up gate, the same TOFU host-key pins, the same
idle / max-duration bounds, the same per-user and global session caps, and the
same `SSH_OPEN` / `SSH_DENY` / `SSH_CLOSE` audit rows (with `transport`,
`bytes_in`, `bytes_out`, `reason`). The secure-stream session id travels only in
the `X-SSH-Session` header — it is never in a URL or a log line (logs carry
`session_fp`, a 12-hex fingerprint).

The browser tries the WebSocket first and falls back by itself when the socket
fails before it opens or has not opened in 4 s — with a fresh ticket and the
credentials still in memory, so the operator retypes nothing. It then remembers
(sessionStorage) that WebSockets are blocked and later terminals go straight to
the stream.

Why it exists: lab, 2026-12-03 — from the operator VPN pool `172.30.96.x` every
`ssh-ticket` POST returned 200 but no WebSocket ever reached nginx, while Iris's
streamed answers worked. A path that drops Upgrades but passes HTTPS is common
behind corporate proxies, VPN concentrators and TLS-inspection gateways.

## "Host key mismatch" after a device was replaced

Every SSH feature checks one pin store: `/data/ssh_known_hosts.json` (or its
Postgres row). A pin is keyed `tenant/<owning tenant>|<address>`; a bare address
is a pin from before 2026-12-13 and still binds every tenant that has no entry of
its own. An empty value means that tenant removed the old pin.

Confirm with the device owner that the key changed on purpose, then remove the
pin in the product: device → Overview → **Saved SSH key**. That is audited
(`ssh_host_key_forgotten`). Do not edit the file: the api holds the pins in
memory and writes its own copy back.

## Is it working? (metrics)

| Series | Meaning |
|---|---|
| `netops_device_ssh_sessions{transport}` | open sessions per transport (gauge) |
| `netops_device_ssh_fallbacks_total{reason}` | secure-stream sessions opened because the WebSocket `ws_error` / `ws_timeout`, or the browser `remembered` it was blocked |
| `netops_device_ssh_stream_reconnects_total` | output streams re-attached to a live session (a proxy cut the stream; the browser resumed) |
| `netops_device_ssh_closed_total{reason}` | ends by reason: `shell_exit`, `client_closed`, `idle_timeout`, `max_duration`, `feature_disabled`, `slow_client`, `stream_detached`, `output_error`, `input_error`, `shutdown` |
| `netops_device_ssh_refused_total{cap}` | starts refused by the per-user (`DEVICE_SSH_MAX_SESSIONS_PER_USER`, default 8) or global (`DEVICE_SSH_MAX_SESSIONS`, default 64) cap |

A rising `fallbacks_total{reason="ws_error"}` means some operators sit behind a
path that drops WebSockets — worth telling the network team, but not an outage.
A rising `closed_total{reason="slow_client"}` or `stream_reconnects_total`
means something between the browser and nginx is buffering or cutting streamed
responses.

## Verify the fallback from the lab with WebSockets blocked

1. Sign in from a network that drops Upgrades (the `172.30.96.x` pool), or force
   it in Chrome DevTools: **Network request blocking** → add pattern
   `*/api/devices/*/ssh?ticket=*`.
2. **Devices → Connect** on a reachable device, sign in.
3. Expect the status bar to read **Connected · … · Secure stream**; type
   `show version`, resize the dock, close the tab.
4. In DevTools → Network: one `POST …/ssh/sessions` (201), one long-lived
   `GET …/ssh/sessions/stream` (type `fetch`, still pending), and
   `POST …/input` per keystroke batch. No request URL contains the session id.
5. `curl -s -H "Authorization: Bearer $TOKEN" https://<host>/metrics | grep netops_device_ssh_`
   (platform-owner token) shows `fallbacks_total{reason="ws_error"} ≥ 1`; the
   audit log shows `SSH_OPEN`/`SSH_CLOSE` with `transport: http-stream`.

## When neither works

The console says both failed and which part ("the WebSocket was refused before
it opened, and the secure-stream (HTTPS) fallback failed too (…)").

- **`POST …/ssh/sessions` never answers / network error** — the HTTPS path to
  the api is broken too; not a console problem (check nginx, the api, the VPN).
- **The stream connects but output arrives in bursts or only at the end** — a
  proxy is buffering streamed responses. nginx already disables buffering for
  `location ~ ^/api/devices/[^/]+/ssh/sessions/stream$` (both
  `deployment/docker/nginx/default.conf` and `default-mtls.conf`, plus the Helm
  copy) and passes `X-Accel-Buffering: no` to the TLS front; anything in front
  of Correlix must do the same for `text/event-stream`.
- **Sessions end with `stream_detached`** — the browser could not re-attach its
  stream for 2 minutes (`DEVICE_SSH_HTTP_DETACH_SEC`, 15–900).

## Deploying a change to this path

The api (backend), the frontend bundle, and the nginx config (reload after the
config is in place: `docker compose exec nginx nginx -s reload`, or recreate the
container when the file is a bind mount whose inode changed — see `deploy.md`).
