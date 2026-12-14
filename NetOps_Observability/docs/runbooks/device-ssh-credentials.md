# Device SSH Credentials — Operator Runbook

The read-only account Correlix uses to **log into network devices**: where it
lives, how to set it, and how to prove it still works.

This is the credential behind **configuration backup / drift**, the
**protocol-diagnostics collector**, and the **TAC escalation** collector. It is
supplied by the operator; Correlix never generates, discovers or guesses it, and
no Correlix document, script, fixture or commit ever contains its value.

## TL;DR

```bash
cd /path/to/NetOps_Observability

# Is it configured, and does it still authenticate to this device?
scripts/check-device-ssh.sh --device leaf1 --address 172.40.40.21
```

`configured: yes` + `verdict: AUTH OK` is the whole answer. Anything else prints
an error **class** (`auth-failed`, `unreachable`, `host-key`, …) and exits
non-zero. The credential is never printed.

---

## 1. Which credential does what

**One device login, set in the product** (owner rule 2026-12-07: a customer
never puts a login in `.env`). Every feature that reads a device over SSH uses it,
except the two that act for one person: the **Connect** terminal and, unless the
workspace saved an account for it, **packet capture** ask the user for their own device login each time (owner, 2026-12-13:
production devices authenticate people through TACACS+). That login is held in
memory for the session or the capture and is never stored.

| Identity | Who uses it | Where it is configured | Scope |
|---|---|---|---|
| **Device login** | configuration backup + sync, protocol-diagnostics collect, TAC collect, the Iris state battery, active verification, advisory show checks, the OS-version probe | **UI**: Administration → Discovery → Device Logins (`GET/PUT/DELETE /api/config/backup-login`) | per tenant, plus a platform default set by the platform owner; sealed under the scope's DEK |
| **Account for packet captures** (optional) | packet capture, and only when the workspace chose **Use a saved account** under Device sign-in and the user typed no login | **UI**: the same page, Device sign-in (`/api/config/device-signin`, `/api/config/capture-login`) | one workspace; no platform default, no break-glass; sealed under the tenant DEK. Only `administration:admin` sets it |
| **A person's own login, once per session** (optional) | **Connect** and packet capture, when the workspace chose **Ask once per session** | typed by the person on the first sign-in | api memory only (`internal/devicelogin/holder.go`), per browser session, person and workspace. Never stored: an api restart makes everyone type it again |
| **A person's Correlix sign-in** (optional, off by default) | the same, when the workspace chose **Use the Correlix sign-in** | the LDAP or TACACS+ password they signed in to Correlix with; only for devices of their own account's workspace whose fingerprint an administrator confirmed (`/api/config/device-keys`) | as above, kept apart from a typed login; jobs ask for it at each sign-in and never hold a copy, so a TAC collection stops when its owner signs out ("the login may no longer be used"). After an api restart people are asked until they sign in to Correlix again |
| Older verification sign-in | active verification, for a tenant that saved one before 2026-12-13 and has not removed it; it wins over the device login | no longer settable; removed under Settings → Active verification (`PUT /api/settings/verification` with `clear_ssh`) | per tenant, sealed under the tenant DEK |
| `CONFIG_BACKUP_SSH_*`, `PROTOCOL_DIAG_SSH_*` | **support (TAC) break-glass only** — used only when no device login resolves | `deployment/docker/.env` | platform-global |

**Resolution, for a device:** the device's OWNING tenant's device login (from
the inventory row, never the request); else the platform default (the platform
owner's "All tenants" or Provider view of the same card); else the feature's
break-glass variables; else it is refused with *"No device login is set. Set a
read-only SSH login under Administration → Discovery → Device Logins."* —
"Back up now" answers that at the click (HTTP 409, code
`backup_login_missing`). The password / key is write-only, sealed under the
scope's vault DEK, and never returned. Changing a tenant's login needs
infrastructure write; the platform default is platform-owner only. The store is
built whatever features are on. Source of truth: `internal/configstore/login.go`,
`deviceLogin()` / `configGateway()` in `src/backend/main.go`,
`protocolDiagCredential()` in `src/backend/protocol_diag_gateway.go`.

*(For completeness: the SNMP credential/profile UI under Administration → SNMP
Credentials manages SNMP v2c/v3 material only. It has no SSH fields.)*

---

## 2. Support break-glass (the environment path — TAC / troubleshooting only)

Customers set the device login in the product (above). The environment values
below exist only so Correlix support can get a device login working during a
troubleshooting session when the product path cannot be used; the product login
always wins over them.

`deployment/docker/.env` is generated at install and **gitignored**. Edit it in
place on the host; never commit it, never paste its values into a ticket, a chat
message or a document.

### 2.1 Configuration backup / drift (and the default for collectors)

```
FEATURE_CONFIG_BACKUP=true
CONFIG_BACKUP_SSH_USER=<least-privilege read-only account>
CONFIG_BACKUP_SSH_PASSWORD=<the account's password>   # or CONFIG_BACKUP_SSH_KEY
CONFIG_BACKUP_SSH_PORT=22                             # optional, default 22
```

Set **`CONFIG_BACKUP_SSH_USER` and exactly one of** `CONFIG_BACKUP_SSH_PASSWORD`
or `CONFIG_BACKUP_SSH_KEY`. With the user set and neither secret set, the api
refuses with *"no config-capture credential configured"* — it never guesses.
Source of truth: `configGateway()` in `src/backend/main.go`; the variable names
are constants in `src/backend/internal/configstore/`.

### 2.2 Protocol diagnostics / TAC collect

**No login saved (owner, 2026-12-14).** With a saved login these never ask. With
none, the api answers 409 `DEVICE_LOGIN_REQUIRED` to the person who started the
collection, the TAC escalation or **Verify now**, and the page asks for their own
login. It serves that one job (or the session, in **Ask once per session**) and is
not counted in `netops_device_sign_ins_total`. Automatic verification and Iris
never ask.

```
FEATURE_PROTOCOL_DIAG_COLLECT=true
PROTOCOL_DIAG_SSH_USER=<least-privilege read-only account>
PROTOCOL_DIAG_SSH_PASSWORD=…      # or PROTOCOL_DIAG_SSH_KEY
PROTOCOL_DIAG_SSH_PORT=22         # optional, default 22
```

**Precedence, exactly as `protocolDiagCredential()` implements it**
(`src/backend/protocol_diag_gateway.go`):

1. the **device login** saved in the product for the device's workspace, else the
   platform default;
2. support break-glass: the dedicated identity (`PROTOCOL_DIAG_SSH_USER` **+**
   `_PASSWORD` or `_KEY`);
3. support break-glass: only when **none** of those three is set, the
   `CONFIG_BACKUP_SSH_*` account;
4. a **partially** set dedicated identity — a user with no secret, or a secret
   with no user — is a hard error. Falling back there would silently
   authenticate as a *different* account than the operator named.

`PROTOCOL_DIAG_SSH_KEY_FILE` exists for the env-gated lab-proof harness
(`src/backend/internal/tac/labproof_test.go`) only; it is not a server variable.

### 2.3 The account itself

* **Read-only.** Three independent guards stand between a plan file and a device,
  but the account is the one that matters if all three are ever wrong.
* **Privilege matters on some platforms.** Arista EOS answers
  `show running-config` and `show environment all` only at privilege 15; below
  that they exit non-zero, and capture/collect record the failure against those
  commands and continue. Raise the privilege deliberately or accept the gap —
  do not work around it by handing the platform an enable-capable account.
  The one feature that needs more on most platforms is packet capture (IOS-XE
  needs privileged EXEC, EOS needs `bash`). Storing such a login is the
  customer's decision: it serves every feature. The table per platform is in
  `docs-portal/docs/security/packet-capture.md`, "Before you begin".
* **Sealing.** These values may be stored as vault ciphertext (`v1:…`) rather
  than plaintext; the api opens them under the platform DEK. Plaintext is
  accepted (encrypt-on-next-write compatibility) unless `VAULT_STRICT=true`.

### 2.4 Applying a change

```bash
cd deployment/docker && docker compose up -d --force-recreate api
```

The api reads these at start. Editing `.env` alone changes nothing.

---

## 3. Validating it

### 3.1 From the host — `scripts/check-device-ssh.sh`

Does not need the stack to be up. It resolves the identity with the **same**
precedence the server uses, reports `configured: yes|no` and the *shape* of what
is set, then runs **one** read-only `show version` against one named device under
a hard timeout.

```bash
scripts/check-device-ssh.sh --device leaf1 --address 172.40.40.21
scripts/check-device-ssh.sh --device leaf1 --identity config-backup --show-error
scripts/check-device-ssh.sh --help
```

| Exit | Meaning |
|---|---|
| 0 | configured, and the account authenticated |
| 1 | configured, but the test failed — the class is on the verdict line |
| 2 | usage error, or a required tool is missing |
| 3 | not configured (no user, or no password and no key) |
| 4 | configured but the secret is **sealed** (`v1:`) — only the api can open it; use §3.2 |

| Class | What it means | What to do |
|---|---|---|
| `auth-failed` | the device rejected the account | rotate the value in `.env` to the device's current read-only account, then recreate the api |
| `unreachable` / `timeout` / `dns` | the device did not answer | reachability, not the credential — check routing and the device's mgmt interface |
| `host-key` | the device's key differs from the one this tool recorded | treat as possible MITM until the device is confirmed rebuilt |
| `crypto-mismatch` | no common host key / kex / cipher | an ssh client-policy issue, not the credential |
| `command-refused` | the session opened and the device exited non-zero | the account authenticated; check its privilege level |
| `sealed-secret` | the value is `v1:` ciphertext | validate through the api (§3.2) |

What it will never do: print, log or echo the credential; print the device's
pre-auth banner or the command output (byte counts only); write to the
platform's own pinned host-key store; touch a device's configuration. It keeps
its **own** trust-on-first-use file (`~/.correlix/device-ssh-known-hosts`) for
exactly that reason — a probe must not be able to pin a fingerprint the api will
later trust.

A **password** identity needs `sshpass` on the host; a **key** identity does not.
The tool says so by name rather than failing obscurely.

### 3.2 Through the api — the in-product confirmation

`POST /api/devices/{id}/config/backup` then `GET /api/devices/{id}/config/status`.
This is the only way to validate a **sealed** value, and the only way to prove
the credential works *from inside the container*, which is what actually matters:

```bash
# 1. trigger a capture (202 + job id; the capture runs detached)
curl -s -X POST "$API/api/devices/leaf1/config/backup" -H "Authorization: Bearer $TOKEN"

# 2. read the outcome
curl -s "$API/api/devices/leaf1/config/status" -H "Authorization: Bearer $TOKEN"
```

`config/status` returns `last_capture_at`, `last_sha`, `golden_sha` and — when
the last attempt failed — `last_error`. `golden_sha` is filled by the first
successful capture of a device with no golden (the automatic baseline; an
operator's "Set golden" replaces it). **A 202 from step 1 is not evidence of
anything**: the capture is detached, so a dead credential shows up only as a
`last_error` here (and a scrubbed api log line), never as an HTTP error.

---

## 4. Rotating it

1. Rotate the account **on the devices** first (or have the network owner do it).
2. Edit `deployment/docker/.env` on the host — the variable from §2, nothing else.
3. `cd deployment/docker && docker compose up -d --force-recreate api`
4. Prove it: `scripts/check-device-ssh.sh --device <device>` on a device of each
   vendor in the fabric, then §3.2 for one device.

Never put the value in a commit, a fixture, a runbook, a scenario write-up, a
tracker row, or a chat message. `deployment/docker/.env` is gitignored; keep it
that way.

---

## 5. Known lab state (2026-09-05)

Validated with `scripts/check-device-ssh.sh` against the clos lab, using the
`CONFIG_BACKUP_SSH_*` identity from `deployment/docker/.env`
(`PROTOCOL_DIAG_SSH_*` is unset, so the documented fallback applies):

| Device | Platform | Result |
|---|---|---|
| spine1 `172.40.40.11` | Nokia SR Linux | **AUTH OK** |
| spine2 `172.40.40.12` | Nokia SR Linux | **AUTH OK** |
| leaf1 `172.40.40.21` | Arista cEOS | `auth-failed` |
| leaf2 `172.40.40.22` | Arista cEOS | `auth-failed` |
| leaf3 `172.40.40.23` | Arista cEOS | `auth-failed` |
| leaf4 `172.40.40.24` | Arista cEOS | `auth-failed` |
| wan-r2 `172.40.40.32` | Arista cEOS | `auth-failed` |

So configuration capture and TAC/diagnostics collection work on the SR Linux
spines and are dead on every Arista device. Correcting the record: the spines do
**not** refuse this credential — only the cEOS devices do.

Closing this needs a working read-only account on the cEOS devices, set by the
owner in `deployment/docker/.env` per §2.1. Nothing in the platform can be
changed to fix it.

---

## 6. Saved logins cannot be read

Alert **DeviceLoginsUnreadable**, or `deploy-qualify.sh` **Q13** failing. Nothing
that signs in to a device with a saved login works: backup and sync, diagnostics,
verification, the software-version check. Telemetry keeps arriving.

**Do not enter the logins again first.** They are still stored, and saving over
them hides the cause.

1. Which one is it? On the api's `/metrics`:
   - `netops_device_login_store_up 0`: the store was not built or cannot be read.
   - `netops_device_logins_unreadable` above 0: that many of
     `netops_device_logins_saved` cannot be decrypted.
2. Read the api log for `"component":"device.login"` and `could not be unsealed`.
   - `custody is not configured`: the api runs without its key. Check that
     `SEAL_PROVIDER` is set for the api and `secrets-seal` is healthy. If both
     are fine it is a product fault (2026-12-13: the store was built before the
     key was set). Roll the api back and report it.
   - `decrypt (wrong tenant/field or tampered)`: the stored value does not match
     its key, for example after a partial restore. Restore the state store and
     the sealed material from the same backup (`backup-restore.md`).
   - `could not be read` or `could not be parsed`: the state store. Check
     Postgres first.
3. Proof that it is fixed: `scripts/deploy-qualify.sh` prints **PASS** for Q13.

## 7. Devices refuse the saved login

Alert **DevicesRefuseSavedLogin**: more than half of the devices Correlix signed
in to over the last day refused it at the last try.

1. Read `netops_device_sign_in_devices` on the api's `/metrics`, by `result`:
   - `refused`: the device rejected the username, password or key. Usually the
     password was changed on the network side (or on its TACACS+/RADIUS server).
   - `host_key`: the device presented another SSH key than the one Correlix
     saved at the first contact. After a replacement or a re-key, remove the
     saved key on the device's **Overview** tab. If nobody changed the devices,
     stop: something may be sitting between Correlix and them. **Device
     fingerprints** on Device Logins compares the saved keys with a list you
     took yourself.
   - `unreachable`: no connection. It does not raise this alert, and it says
     nothing about the login.
2. **Infrastructure → Config Drift** names the devices.
3. For `refused`, save the new login under **Administration → Discovery →
   Device Logins**.
4. The alert clears when the devices have been asked again. Sync asks by itself;
   **Back up now** on one device proves the login at once.

The counts start empty when the api restarts and fill as devices are asked.
`netops_device_sign_ins_total` counts every sign-in, by the same results. The
**Connect** terminal and packet capture are in neither: their login is typed by
the user.

---

A refused login is offered once per collection and is never correlation evidence:
diagnostics and TAC collection stop, and active verification reports its SSH
checks as skipped. `the device asked for more than a username and password` means
the device asked a second question (a one-time code, or a new password because
the old one expired); Correlix does not answer those.

## Related

* `docs/runbooks/tac-escalation.md` — the TAC collector that shares this identity
* `docs/runbooks/secret-rotation.md` — rotating the rest of `.env`
* `docs-portal/docs/security/config-backup.md` — the configuration-backup module
* `docs-portal/docs/investigate/collect-from-a-device.md` — the collect path
