# Pipeline Processors & the Sensitive Data Scanner

**Status: shipped.** Tenant-scoped, ordered, versioned log processing that runs
against incoming telemetry **before it is stored**, plus a free Sensitive Data
Scanner built on the same engine.

- UI: **Administration ▸ Data handling ▸ Processors**
- API: `/api/pipeline/processors` (`administration:admin`, tenant-scoped)
- Code: `src/backend/processors/` (domain) · `src/backend/pipeline_processors.go`
  (HTTP + config writer) · `src/frontend/src/tabs/ProcessorsAdmin.tsx` (UI)
- Migrations: 0032 (table) · 0033 (framework) · 0034 (type CHECK removal) ·
  0089 (lane CHECK removal)

---

## 1. What it does, in one paragraph

By default the platform stores every event exactly as it arrives — processors
are **optional**. When a tenant declares one, it runs at ingest against that
tenant's events only, in a declared order, and can redact, mask, hash, tag,
remove a field, or drop the event. Changes take effect on the live pipeline in
about a minute with no restart, and a bad configuration can never take the lane
down: the runtime keeps the previous topology if a generated config fails to
load.

## 2. Architecture — "Go owns the model, Vector executes"

```
Go Pipeline Engine  (source of truth)
  ├─ Processor model        rule.go
  ├─ Matcher registry       registry.go   ─┐ one definition per plugin:
  ├─ Action registry        registry.go   ─┤ validate + compile + evaluate
  ├─ Managed-rule catalog   managed.go     │
  ├─ Simulator (dry run)    simulate.go   ─┘ (compiler and preview read the
  └─ Compiler → VRL         generate.go      SAME definition twice)
                    │
                    ▼   data/api/processors/router/processors.yaml
        vector-router  --config … --watch-config
                    │   per lane: <lane>_rules_apply → <lane>_rules (drop filter)
                    ▼
             OpenSearch · ClickHouse
```

Why the engine compiles to Vector instead of processing in Go: the backend has
**no Kafka client by design** (CLAUDE.md §6), so an inline Go stage would mean a
new service and a new dependency. Compiling to the executor already in the path
costs neither, and inherits hot reload plus fail-safe rollback.

**The anti-drift invariant.** Every matcher and action defines its validation,
its VRL compilation *and* its Go evaluation in one registry entry. The compiler
and the dry-run simulator both dispatch through it, so "what the preview showed"
and "what the pipeline does" are one definition read twice. `TestFieldAllCompilesAsASweep`
and `TestEveryRegisteredPluginCompilesAndEvaluates` pin that.

## 3. Processor model

| Field | Meaning |
|---|---|
| `name` | operator-facing label ("Redact customer emails") |
| `lane` | `applogs` (platform owner only) · `syslog` · `snmptrap` · `cloudlogs` · `security` · `flows` |
| `type` | the action (§4) |
| `field` | target dot-path (`message`, `user.email`), or `*` = every string |
| `keys` | field NAMES to redact (key-scoped actions) |
| `pattern` / `pattern_kind` | `builtin` (managed rule id) · `literal` · `regex` |
| `replacement` | token written by redact/mask/tag (default `***`) |
| `keep_last` | mask tail length (absent = 4, 0 = show nothing) |
| `match` | optional guard (§5) |
| `order` | execution priority, ascending |
| `enabled` · `version` · `source` | lifecycle; `source` = `custom` \| `managed` |

**Execution order** is total: `order` → `created_at` → `id`. The same rule set
always compiles byte-identically, which is what lets the writer skip a rewrite
when nothing changed (so `--watch-config` never sees a phantom reload).

## 4. Actions

| Action | Effect | Example |
|---|---|---|
| `redact_pattern` | replace pattern matches inside a field (or every field) | `jsmith@corp.com` → `[EMAIL]` |
| `redact_field` | replace the whole value | `hostname` → `[HOST]` |
| `redact_keys` | replace values of fields **named** like a secret | `"password":"hunter2"` → `"password":"[REDACTED]"` |
| `mask` | keep the last N characters | `4111111111111111` → `************1111` |
| `hash` | stable 16-char SHA-256 digest — unreadable but still **joinable** | `alice` → `2bd806c97f0e00af` |
| `tag` | **detect only**: stamp `cx_sensitive[]`, change nothing | adds `["PCI"]` |
| `drop_field` | delete the field | `password` gone |
| `drop_event` | drop the whole event (guard required) | `level=debug` discarded |
| `seal` | **reversible**: encrypt at ingest, recoverable through an audited reveal | `4111111111111111` → `<enc:v1:…>` |

Two notes that matter operationally:

- **`hash` preserves correlation.** Redaction destroys the ability to ask "all
  events from this user"; hashing keeps it while storing nothing readable.
- **`seal` is the only action you can undo.** Every other action destroys; seal
  encrypts, so an authorized operator can recover the original later for a
  chargeback dispute or a subject-access request. It needs key custody and is
  off by default — see **`sealed-fields.md`** for the key model, the reveal API,
  RBAC and the audit contract.
- **`tag` is how you roll out safely.** Run detectors in tag mode first, look at
  where `cx_sensitive` appears, *then* decide what to redact. Nothing is
  destroyed while you learn.

**`drop_event` requires a match condition** — an unguarded drop would discard an
entire lane. Dropped events are counted, never routed to the dead-letter index:
a deliberate drop is not a pipeline failure.

## 5. Matchers

| Matcher | Meaning | Example |
|---|---|---|
| `equals` | exact value | `severity == "critical"` |
| `attribute` | exact value, operator vocabulary | `service == "authentication"` |
| `contains` | substring | `message contains "LOGGINGHOST"` |
| `prefix` | starts-with | `hostname` starts with `homedepot` |
| `regex` | RE2 pattern | `parser_id` matches `^ios_style\.v[0-9]+$` |

Matchers read **JSON paths**, so `fields.vlan` and `request.headers.authorization`
work. Omitting the match applies the processor to every event in the lane.

## 6. Sensitive Data Scanner — the managed rules

27 curated detectors ship free. They are **read-only and versioned**; a tenant
clones one to get an editable processor of their own. Cloning produces an
ordinary processor that runs through the same engine — there is no second
execution path.

| Rule | Category | Catches | Scope |
|---|---|---|---|
| `aws_access_key` | secret | AWS access key ids (AKIA/ASIA/AIDA/AROA prefixes). | content |
| `basic_auth_url` | auth | user:password embedded in a URL (https://user:pass@host, postgres://user:pass@db). | content |
| `bearer_token` | auth | Authorization headers: bearer, basic and token credentials. | content |
| `credit_card` | financial | Payment card numbers from the major networks, grouped or not, checked with the Luhn digit. | content |
| `date_of_birth` | pii | A date after a label such as DOB or date of birth. | content |
| `device_secret` | secret | Passwords and keys in device configuration lines (enable secret, username password, TACACS and RADIUS keys, OSPF and BGP keys, SNMPv3 users). | content |
| `diagnosis_code` | health | ICD-10 codes after a label such as ICD-10, diagnosis or Dx. | content |
| `drivers_license` | pii | A license number after a label such as driver license. | content |
| `email` | pii | Email addresses. | content |
| `iban` | financial | International bank account numbers, grouped or not, checked with mod-97. | content |
| `ipv4` | pii | IPv4 addresses, with or without a trailing port. SNMP object names and version numbers are left alone. | content |
| `ipv6` | pii | Full and compressed IPv6 addresses. | content |
| `jwt` | secret | JSON Web Tokens. | content |
| `mac` | pii | MAC addresses, with colons, hyphens or Cisco dots. | content |
| `medical_record` | health | Patient, record, provider and plan numbers after a label such as MRN, patient ID, NPI or member ID. | content |
| `medicare_id` | health | US Medicare beneficiary identifiers (11 characters, with or without hyphens). | content |
| `passport` | pii | A passport number after the word passport. | content |
| `password_field` | secret | Fields named like a secret (password, api_key, token, authorization), whatever they hold. | **key** |
| `patient_name` | health | A capitalized name after patient: or patient name. | content |
| `personal_fields` | pii | Fields named like personal, health or bank data (ssn, date_of_birth, account_number, mrn), whatever they hold. | **key** |
| `phone_e164` | pii | Phone numbers with a country code, or North American numbers written with separators. | content |
| `private_key` | secret | PEM private keys, header and key material (RSA, EC, OPENSSH, PGP, PKCS#8). | content |
| `secret_in_text` | secret | Secrets written in a message, such as password=hunter2 or api_key: abc123. | content |
| `service_token` | secret | Tokens that name their issuer: GitHub, GitLab, Slack, Google, Stripe. | content |
| `snmp_community` | secret | SNMP community strings in trap payloads and device configuration lines. | content |
| `us_bank_account` | financial | Account and routing numbers after a label such as account number, acct or routing number. | content |
| `us_ssn` | pii | US Social Security and taxpayer numbers: NNN-NN-NNNN anywhere, or nine digits after a label such as SSN. | content |

### Content scope vs key scope — the distinction that makes them work

A **content** detector matches the *value*. A **key** detector matches the
*field name*. This is not a nicety: in a real application log the secret is
`"password": "hunter2"`, and the value `hunter2` on its own matches no pattern
in existence. Only key-scoped redaction catches it. (This was found by running
the detectors against live documents — the earlier value-only `password_field`
silently did nothing, which is exactly what "the managed rules don't match
anything" looked like from the UI.)

### `*` — scan every field

Content detectors default to `field: *`, a recursive sweep of every string in
the event. Also not a nicety: in this platform's own traps the MAC lives in
nested `fields.mac` and the address in `host` — **never** in `message`. A
detector pointed only at `message` finds nothing.

The sweep **preserves pipeline-owned fields** (`tenant_id`, `tenant_seg`,
`tenant_attribution`, `tenant_registry`, `log_index_base`, `ts`, `ts_source`,
`ts_invalid`, `timestamp`, `topic`, every `cx_*`) and the **device identity
fields** (`identityFields` in `rule.go`: `host`, `hostname`, `device_id`,
`source_ip`, …). An IP detector that rewrote `source_ip` would cut the event loose
from its device and from every correlation with it. A rule that names such a field
explicitly still applies.

### How a detector decides (`detect.go`)

A detector is one or more **variants**: a pattern, plus an optional **check** a
candidate must pass (Luhn, mod-97, SSN area, IPv4 range, not-a-BGP-community).
Two named groups carry meaning: `(?P<p>…)` is context that is kept ("SSN: "),
`(?P<v>…)` is the value the check reads. Each check exists twice, in Go and in VRL,
and the corpus (§11) runs both.

### What a sweep costs

A whole-event walk is the expensive part (about 80 µs). Each shipped detector
therefore carries a **hint**: a cheap pattern matched first against the event's JSON
text, built once per event and shared by the lane's rules. Only a record that could
match is walked. `TestHintsNeverHideAMatch` proves the hint passes whenever the
detector would find something, JSON escaping included. Measured on the 4-core lab
host with `timberio/vector:0.40.0-alpine`: all 23 rules of case E6 over ordinary
syslog cost about 0.1 ms per event, and a rule adds about 25 ms to a config load (it
was 160 ms; the old per-field save and restore made VRL re-type the event each time).
An operator's own `*` pattern has no hint and always walks: name a field for it.

## 7. Worked examples

**A. Redact emails everywhere in syslog**

```json
{ "name": "Redact emails", "lane": "syslog", "type": "redact_pattern",
  "field": "*", "pattern_kind": "builtin", "pattern": "email",
  "replacement": "[EMAIL]", "order": 10 }
```
```
before  message: "%SYS-6-…: admin jsmith@homedepot.com from 10.70.245.12"
after   message: "%SYS-6-…: admin [EMAIL] from 10.70.245.12"
```

**B. Redact secret-named fields (key scope)**

```json
{ "name": "Secret fields", "lane": "applogs", "type": "redact_keys",
  "keys": ["password","api_key","authorization","token"],
  "replacement": "[REDACTED]", "order": 20 }
```
```
before  {"password": "hunter2", "headers": {"authorization": "Bearer x"}}
after   {"password": "[REDACTED]", "headers": {"authorization": "[REDACTED]"}}
```
Reaches any depth and any list, in any spelling (`api_key` = `apiKey` = `API-KEY`).
VRL cannot walk keys recursively, so the names are matched in the event's JSON text,
where every level looks the same. A secret whose value is an object nested more than
three levels deep is the one shape it leaves alone.

**C. Mask a card, keep the last four**

```json
{ "lane": "applogs", "type": "mask", "field": "card", "keep_last": 4, "order": 30 }
```
```
before  card: "4111111111111111"      after  card: "************1111"
```

**D. Hash a username so it stays joinable**

```json
{ "lane": "applogs", "type": "hash", "field": "user", "order": 40 }
```
```
before  user: "alice"      after  user: "2bd806c97f0e00af"   (stable across events)
```

**E. Tag first, redact later (safe rollout)**

```json
{ "lane": "applogs", "type": "tag", "field": "*",
  "pattern_kind": "builtin", "pattern": "credit_card", "replacement": "PCI", "order": 5 }
```
```
before  message: "card=4111 1111 1111 1111"
after   message: "card=4111 1111 1111 1111"   ← unchanged, by design
        cx_sensitive: ["PCI"]
```

**F. Drop debug noise from one service**

```json
{ "lane": "applogs", "type": "drop_event", "order": 90,
  "match": { "field": "level", "op": "equals", "value": "debug" } }
```

**G. Conditional redaction (matcher + action)**

```json
{ "lane": "syslog", "type": "redact_field", "field": "user", "replacement": "[USER]",
  "match": { "field": "parser_id", "op": "regex", "value": "^ios_style\\.v[0-9]+$" } }
```

## 8. Dry run

`POST /api/pipeline/processors/preview` (the wizard's step 4) runs the tenant's
**saved** chain, in order, through the same engine — never a parallel preview
implementation. It reports the original event, the shaped event, which
processors fired (by display name and managed-rule name), and whether the event
would be **dropped**. Nothing is stored and the pipeline is untouched.

## 9. Ordering, versioning, metrics

- **Order** — ascending `order`, ties by age then id. Deterministic.
- **Versions** — every save appends an immutable snapshot (`processor_versions`).
  Rollback writes the old config **forward** as a new version: an audit trail you
  can rewind is not an audit trail. Retention is bounded (50/processor).
- **Metrics** — each processor that fires appends its id to `cx_applied`, and a
  `log_to_metric` transform turns that into a per-processor counter on the
  router's existing Prometheus exporter. No per-event execution-log row, which
  at ingest volume would cost more than the processing itself.

## 10. Security posture

- **Tenant isolation** — every action compiles with a tenant guard from the
  server-stamped owner; storage is FORCE-RLS; cross-tenant ids return 404.
  A processor can never touch another tenant's events.
- **No free-form VRL.** Rules are structured. User input reaches the generated
  config only as an escaped string literal or a validated RE2 pattern.
- **Custom regex is allowed** because both engines are RE2-family — linear time,
  no backtracking. They do not accept the same spellings, though, and one refused
  pattern makes Vector refuse the whole file, which holds **every** tenant's rules.
  So the edge never sees the operator's spelling: `edgepattern.go` parses it and
  writes it back from the syntax tree, pins `\b` to ASCII, refuses `\B`, and bounds
  the compiled size. Length (256) and capture groups (9) are capped as before.
- **A refused reload is an alert** (`DataRulesNotApplied`), and a stored rule that
  no longer compiles is skipped alone and listed as **Not running**.
- **Flow records have typed columns.** Text in a number makes ClickHouse refuse the
  whole insert batch, so a rule that would do it is refused (`validateFlowTarget`).
- **Protected fields** cannot be targeted, and sweeps restore them.
- **Findings never carry the raw secret** (the detector interface returns a
  redacted sample).

## 11. Verification

**The corpus** (`processors/testdata/sensitive_corpus.json`) is the acceptance bar:
one case per promise, each with the event that arrives, the rules a customer saved,
and what may be stored. It covers personal, financial, health and secret data,
look-alikes that must stay readable, every lane, every action, and the patterns the
two engines used to read differently. It is read twice:

- `edgecorpus_test.go` checks the **preview**, and renders every case's rules into
  `sensitive_corpus.vector.yaml` (`UPDATE_EDGE_CORPUS=1 go test ./processors` after
  a change);
- `tests/test_sensitive_data_edge.py` runs that file in the **Vector image the
  product ships** and checks what comes out of the stage the storage sinks read.

Add the case first when a value is missed: a detector change without one is not done.

`processors/reallogs_test.go` holds **actual documents** captured from the running
stack, seeded with sensitive values.

The generated config is additionally **boot-validated against the real Vector
binary** (`scripts/preflight-configs.sh`, and by hand for every action). That
check has caught four production bugs unit tests could not:

1. VRL 0.40 has no `repeat()` — the first mask implementation would have failed
   to load the entire lane's config.
2. RE2 has no lookaround — a negative-lookahead SSN pattern panicked at init.
3. Vector interpolates `$` in config files — a regex end-anchor or a `$1`
   capture reference would have taken every tenant's processors down.
4. A whole-event sweep compiled to the single-field form (`.*`), which is
   invalid VRL, while the simulator previewed it correctly — the exact
   compile/simulate drift the registry exists to prevent.

## 12. Known limitations (deliberate)

- **Correlation signals are not shaped.** Processors run in the router, the
  terminal writer for stored data. The correlation engine consumes the Kafka
  topics *upstream*, so a signal derived from raw telemetry can keep up to 240
  characters of the message (tracker 549).
- **Dead letters are not shaped.** A record the parsers could not read is indexed
  as received, in the operator-only `netops-deadletter-*` (tracker 549).
- **A hash is not secrecy for a short value.** It is unsalted so that it joins
  across time; anyone who can enumerate the candidates (a phone number, an SSN) can
  reverse it. The console says so next to the action.
- **Metrics-only and probe lanes** never traverse a storage hook, so they are
  out of scope by construction.

## 13. Extending the engine

Adding a matcher or action is **one `Register` call** in `registry.go` — the
validator, the compiler, the simulator, the API catalog and the UI wizard all
pick it up automatically (the wizard renders from `/catalog`, the engine's
self-description). Future SDS detectors that cannot run at the edge (ML,
cross-field correlation) implement `SensitiveDataDetector` and return `""` from
`CompileVRL`; the engine then knows to evaluate them service-side without any
caller learning the difference.
