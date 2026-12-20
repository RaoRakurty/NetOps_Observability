---
title: Create a pipeline processor
sidebar_label: Processors
description: Build a rule that masks, drops, hashes or tags a field before it is stored, and preview it against a real event first.
page_type: task
sidebar_position: 10
---

# Create a pipeline processor

A processor shapes telemetry on its way in. It runs at the edge, before the event reaches storage, so a value a processor removes never reaches the log, trap, flow or finding you search later. Use one to keep a secret out of an index, to cut a noisy field, or to detect sensitive data without changing anything while you decide what to do about it.

## Before you begin

- **Permission:** `sensitive_data:write`, shown as **Sensitive data: write** on the role grid. Administering anything else does not give it, and read-level roles do not see rules, because a rule can contain the text it hides. Org Admin and Super Admin hold it. Processors are per-tenant data. The list, the preview and every write are filtered to your tenant, another tenant's processor id answers `404`, and the owning tenant is stamped from your token rather than from the request body.
- **Rules saved in the Provider view** belong to the platform and apply to the platform's own devices only, never to a tenant's events. Before 2026-12-19 such a rule was saved but hid nothing, because the platform's devices and the Provider view spelled the platform differently; it now applies to both spellings.
- **Flag:** `FEATURE_PROCESSORS`, default `true`. It is reported by `GET /api/features`. The routes are served whether or not it is set, because the rules persist regardless; the flag does not disable the API.
- Console path: **Administration → Data handling → Processors**. The panel is titled **Pipeline processors**.
- Have a real event to preview against. A preview with an invented event proves nothing.

## What a processor is made of

| Field | What it holds |
| --- | --- |
| `lane` | Which stream the rule runs on: `applogs`, `syslog`, `snmptrap`, `cloudlogs`, `security` or `flows`. `applogs` is Correlix's own application log, so only a platform administrator is offered it. |
| `type` | The action to take. |
| `field` | The dotted path the action targets, or `*` for every string in the event, at any depth and inside lists. |
| `pattern`, `pattern_kind` | The pattern for pattern actions. `pattern_kind` is `builtin`, `literal` or `regex`. |
| `replacement` | The token written in place of a match. Defaults to `***`. |
| `keys` | The key names a key-scoped redaction targets. |
| `match` | An optional condition, as `{field, op, value}`. |
| `order` | Where the rule sits in the chain. A new rule runs last. |
| `enabled` | Defaults to `true` when omitted. |
| `version` | Increments on every saved edit. |

Ten actions are registered. The catalog at `GET /api/pipeline/processors/catalog` is the engine describing itself, so the wizard always offers exactly what the engine implements.

| Action | Label in the console | What it does |
| --- | --- | --- |
| `redact_field` | Redact field | Replaces the field's value with the replacement token. |
| `redact_pattern` | Redact pattern | Replaces every match of the pattern inside the field. |
| `redact_keys` | Redact by field name | Replaces values by key name rather than by content. |
| `mask` | Mask | Masks the value, keeping the trailing characters you ask for: four unless you say otherwise, none when you enter `0`. |
| `drop_field` | Remove field | Removes the field entirely. |
| `set_field` | Set field | Writes a fixed value. |
| `hash` | Hash | Replaces the value with a stable digest. |
| `tag` | Tag (detect only) | Records that the pattern matched and leaves the value alone. |
| `drop_event` | Drop event | Discards the whole event. |
| `seal` | Seal (reversible) | Encrypts the value under the tenant's key. See [Review sensitive-data access](/administration/sensitive-data-access). |

Five matchers are registered: `equals`, `contains`, `prefix`, `regex` and `attribute`.

**A drop must be guarded.** A `drop_event` rule without a `match` condition is refused, because an unguarded drop would discard the whole lane.

**Custom patterns are accepted and validated.** A pattern is at most 256 characters, printable, and holds at most 9 capture groups. Both engines evaluate in linear time, so a hand-written pattern cannot stall the pipeline. Correlix rewrites each pattern into one form both engines read the same way: `\w`, `\d`, `\s` and `\b` mean ASCII letters, digits, spaces and word edges. Look-ahead, `\B` and very large repetitions are refused when you save.

A tenant holds at most 200 processors. Replacement tokens are at most 64 characters, printable, and on one line.

## Steps

### Write and preview a rule

1. Open **Administration → Data handling → Processors**.
2. Create a processor and pick the **lane**, the **action** and the **field**.
3. For a pattern action, choose a managed detector or write your own pattern.
4. For a `drop_event`, add the **match** condition it requires.
5. Preview it against a real event before saving. The preview posts to `POST /api/pipeline/processors/preview` with the lane, the event and the unsaved draft, and returns:

   | Field | Meaning |
   | --- | --- |
   | `original` | The event as you supplied it. |
   | `event` | The event after the whole chain ran. |
   | `applied` | Which rules actually changed something. |
   | `dropped` | Whether the event was discarded. |

   The draft is included in the chain, so you see what the rule you are writing does rather than only what the saved rules do. The sample is stamped with your tenant the way the router's enrichment stamps a real event, so the tenant guard behaves as it will in production.
6. Save. The rule takes effect at the edge within about a minute, with no restart.

Every matcher and every action defines its validation and both of its evaluators in one place, the processor registry. The compiler that generates the edge configuration and the simulator behind the preview both dispatch through the same registry entries, so what the preview showed and what the pipeline does cannot drift apart.

That is tested, not assumed: more than 100 events carrying personal, financial, health and secret data run through the preview and through the same ingest engine the product ships, and both must give the same answer.

A rule on `message` also covers the copies of the message in the same record: the frame as it was received, the title and the summary.

A rule that cannot run shows **Not running** in the list instead of **Enabled**, with the reason.

### Roll a rule back

Every save appends an immutable version, and the history holds the newest 50 per processor.

1. Open the processor's version history, or `GET /api/pipeline/processors/{id}/versions`.
2. Roll back with `POST /api/pipeline/processors/{id}/versions/{n}`.

A rollback does not rewind the chain. It writes the old configuration forward as a new version, because an audit trail you can rewrite is not an audit trail.

The generation step is fail-safe in two places. If the edge configuration cannot be generated, the API returns before writing anything and the last known-good configuration stays live. If a generated configuration fails to load, the edge keeps its previous topology rather than dropping the lane.

### Hide a kind of data everywhere

1. Select **Add detectors**.
2. Tick where to look, for example **Device logs** and **SNMP traps**.
3. Tick a whole category, such as **Personal** or **Health**, or single detectors.
4. Select **Add**. Each detector becomes a processor you own. One that is already there is skipped.

## The sensitive-data scanner

See [Sensitive data test results](/administration/sensitive-data-test-results) for what each detector hides, on real events.

### On by default: passwords, keys and tokens

Every workspace starts with the ten **secret** and **auth** detectors below switched on, as ordinary rules you can see, switch off or delete: `password_field`, `secret_in_text`, `device_secret`, `snmp_community`, `private_key`, `aws_access_key`, `service_token`, `jwt`, `bearer_token` and `basic_auth_url`. They run on syslog, SNMP traps, cloud logs and security events; the platform's own workspace also runs them on Correlix's application log. Flow records carry no free text and get none.

- **Who gets them:** new installs, every tenant created later, and existing installs on their first start after the December 2026 update. Each workspace is given them once, so a rule you delete or switch off is never put back. The audit log records it as `SEED` by `system:defaults`, with how many rules were added.
- **Personal, health and card detectors stay off** until you add them: what a network team may read is your call.
- **Cost:** about 22 µs per event on the ingest router, measured on the shipped engine with every rule matching. At 1,000 events a second that is about 2 % of one core.
- **What you will see:** a secret in a log line is stored as its replacement token, for example `password=[REDACTED]`. On Correlix's own application log, Kafka's start-up settings show `ssl.keystore.password = [REDACTED]` where Kafka printed `null` or `[hidden]`.
- A workspace that already holds 200 rules gets the ones that fit; the audit row names those left out.

27 curated detectors ship with the product. They are read-only: you adopt one into a processor you own, and you cannot edit the shipped pattern. Each carries its own version, which bumps when its pattern changes. A processor that uses a shipped detector always runs its current version.

| Id | Category | Detects |
| --- | --- | --- |
| `aws_access_key` | secret | AWS access key ids (AKIA/ASIA/AIDA/AROA prefixes). |
| `basic_auth_url` | auth | user:password embedded in a URL (`https://user:pass@host`, `postgres://user:pass@db`). |
| `bearer_token` | auth | Authorization headers: bearer, basic and token credentials. |
| `credit_card` | financial | Payment card numbers from the major networks, grouped or not, checked with the Luhn digit. |
| `date_of_birth` | pii | A date after a label such as DOB or date of birth. |
| `device_secret` | secret | Passwords and keys in device configuration lines (enable secret, username password, TACACS and RADIUS keys, OSPF and BGP keys, SNMPv3 users). |
| `diagnosis_code` | health | ICD-10 codes after a label such as ICD-10, diagnosis or Dx. |
| `drivers_license` | pii | A license number after a label such as driver license. |
| `email` | pii | Email addresses. |
| `iban` | financial | International bank account numbers, grouped or not, checked with mod-97. |
| `ipv4` | pii | IPv4 addresses, with or without a trailing port. SNMP object names and version numbers are left alone. |
| `ipv6` | pii | Full and compressed IPv6 addresses. |
| `jwt` | secret | JSON Web Tokens. |
| `mac` | pii | MAC addresses, with colons, hyphens or Cisco dots. |
| `medical_record` | health | Patient, record, provider and plan numbers after a label such as MRN, patient ID, NPI or member ID. |
| `medicare_id` | health | US Medicare beneficiary identifiers (11 characters, with or without hyphens). |
| `passport` | pii | A passport number after the word passport. |
| `password_field` | secret | Fields named like a secret (password, api_key, token, authorization), whatever they hold. |
| `patient_name` | health | A capitalized name after patient: or patient name. |
| `personal_fields` | pii | Fields named like personal, health or bank data (first_name, ssn, date_of_birth, account_number, mrn), whatever they hold. |
| `phone_e164` | pii | Phone numbers with a country code, or North American numbers written with separators. |
| `private_key` | secret | PEM private keys, header and key material (RSA, EC, OPENSSH, PGP, PKCS#8). |
| `secret_in_text` | secret | Secrets written in a message, such as password=hunter2 or api_key: abc123. |
| `service_token` | secret | Tokens that name their issuer: GitHub, GitLab, Slack, Google, Stripe. |
| `snmp_community` | secret | SNMP community strings in trap payloads and device configuration lines. |
| `us_bank_account` | financial | Account and routing numbers after a label such as account number, acct or routing number. |
| `us_ssn` | pii | US Social Security and taxpayer numbers: NNN-NN-NNNN anywhere, or nine digits after a label such as SSN. |

Three of the actions matter most when rolling detection out.

- **`tag` detects and changes nothing else.** It leaves the matched value exactly as it was and appends the replacement token to a `cx_sensitive` array on the event. Start here: you learn where sensitive data actually is, on real traffic, with no risk of destroying a field an operator needs.
- **`hash` replaces the value with a stable digest.** It is the first 16 hexadecimal characters of a SHA-256 of the value. The same input always yields the same token, so events from one subject still join together after hashing. The digest is unsalted and truncated, so treat it as unreadable-but-joinable rather than as irreversible: a low-entropy value such as an email address or a phone number can be recovered by anyone who can guess candidates and hash them.
- **`redact_keys` works by key name.** This is what `password_field` compiles to.

### Why `password_field` is key-scoped

A real application log carries the secret as the value of a named field, as in `"password": "hunter2"`. The value on its own matches no secret pattern, so a content detector sees nothing. `password_field` therefore matches on the key name instead, case-insensitively, at any depth and in any spelling (`api_key`, `apiKey` and `API-KEY` are one name). `personal_fields` does the same for names such as `first_name`, `home_address`, `ssn`, `date_of_birth`, `account_number` and `mrn`. Its free-text companion is `secret_in_text`, which catches the assignment shape in a message body.

### The `*` field

Setting `field` to `*` sweeps every string in the event, recursively. It is accepted only for `redact_pattern` and `tag`, and a `seal` refuses it outright.

The sweep preserves the pipeline's own fields, which are never rewritten and can never be targeted by any processor: `tenant_id`, `tenant_seg`, `tenant_attribution`, `tenant_registry`, `log_index_base`, `ts`, `ts_source`, `ts_invalid`, `timestamp`, `topic` and every `cx_` field. Rewriting one of those could re-route another tenant's documents or corrupt the time axis. The protection applies to those names at the top level of the event.

It also leaves the fields that say which device an event came from, such as `host`, `hostname`, `device_id` and `source_ip`. An IP address detector that rewrote them would cut the event loose from its device. To hide one of them, name it in a rule of its own.

### Flow records

Ports, counters and interface numbers are stored as numbers, so a rule cannot put text in them. Use **Remove field** for those. Addresses can be redacted, masked or hashed.

## Where the rules also apply

Some text reaches you without passing the ingest router. Your workspace's **pattern rules** (shipped detectors, your own expressions and exact text) are applied to it as well, with the same replacement:

- **The change ledger:** who made a change, its summary and its before and after values, on the Changes page, through the API and in Iris's answers about changes.
- **Iris's model calls:** everything Iris sends to a language model: your question, the evidence and the tool results. A platform administrator's calls apply every workspace's rules.

Only your workspace's own rules apply to your data. Another workspace's rule never hides or reveals anything in yours. If the rules cannot be read, the change ledger answers "try again" and Iris sends nothing to the model. Field rules (`password_field`, drop and mask on a named field) apply only in the pipeline: a sentence has no fields.

## What processors do not cover

- **The correlation engine** reads events before processors run, so it can see a value a rule hides. It does not keep the message: a signal it stores holds what it picked out of the line (device, interface, peer, state), never the line's text. Signals stored before the December 2026 release still hold up to 256 characters of the line until they age out (30 days; 90 in the replay archive), but the API drops that text before it answers, so no screen, export or ticket shows it.
- **Records Correlix could not read** are kept as received in the dead-letter index, which only platform administrators can open.
- **Data already stored** is not changed. A rule acts on what arrives after you save it.

## Result

`GET /api/pipeline/processors` returns your tenant's rules and a count:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:8000/api/pipeline/processors
```

```json
{"count":0,"rules":[]}
```

A count of `0` with an empty `rules` array is a genuine empty list: this tenant has no processors. If the list cannot be loaded at all, the console says "Pipeline processors could not be loaded" and the meta line reads unavailable, rather than reporting zero processors. Those are different facts and the page never collapses them.

After a save, the next event on that lane arrives shaped. A `tag` rule adds `cx_sensitive` to the stored document without altering the value, which is how you confirm the detector fires before you switch it to `hash` or a redaction.

## Related

- [Review sensitive-data access](/administration/sensitive-data-access) for the reversible `seal` action and its reveal trail.
- [Check telemetry parser coverage](/administration/telemetry-coverage) for what the parser does with the events after shaping.
- [Explore logs](/explore/logs) to confirm the shaped document.
- [Feature flags](/reference/feature-flags) for `FEATURE_PROCESSORS` and its default.
