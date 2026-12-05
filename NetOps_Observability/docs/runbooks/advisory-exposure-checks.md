# Advisory exposure checks (PSIRT A4)

What it is: for a vendor advisory whose affected versions include a device's
version, a curated check (`src/backend/internal/advisory/predicates/*.json`)
decides **Exposed** / **Feature not configured** / **Not checked** from the
device's latest configuration backup, falling back to a read-only show
command the check names. Since 2026-12-03 (owner: "allow all show commands")
that is **any read-only show command, rule-validated + denylist** — the check
carries the command text (`"show": "show running-config | include ip http"`)
or the id of a named shortcut (`advisory_checks.show_commands` in
`src/backend/internal/vendorprofile/profiles/<vendor>.json`, `"command":
"cisco.snmp-user"`). A shortcut is optional, no longer a closed list.

### The rules (`vendorprofile.ValidateAdvisoryShowCommand`)

One validator, applied when the predicate set loads (a bad command refuses the
whole set at startup) and again immediately before every run:

- verb exactly `show` (Cisco, Arista, Juniper, Nokia, SONiC) or `display`
  (Huawei, HPE Comware), plus at least one word; ≤ 256 bytes;
- no chaining, redirection or control byte (`;` `&` backtick `$` backslash
  `>` `<` newline tab …), no quotes, single spaces only, every word before the
  pipe plain (`A-Z a-z 0-9 . _ : / , -`);
- at most ONE pipe, only a read-only filter: `include`, `exclude`, `section`,
  `begin`, `match`, `except` (need a plain-words literal), `count` (literal
  optional), `no-more` (no argument). Everything else is refused — notably
  `redirect`, `tee`, `append`, `save`, `file`, `format`, `json`, `display`,
  `compare` (several write files or change where output goes on the device);
- **denylist** (heavy on the control plane, never run by a check): the
  tech-support bundle in any spelling or abbreviation (`show tec…`,
  `show techsupport`) and `display diagnostic-information` (and `display
  diagn…`). Junos `request support information` is not a show verb and is
  refused anyway.

**Provenance is unchanged:** commands come only from curated predicate data and
vendor-profile shortcuts checked into the repository and reviewed like code.
Nothing reads vendor advisory text at run time; the CSAF proposer below is
test-only and writes proposals to a scratch directory.

**`show lldp` caution (predicate-level, not a global deny).** The vendor warns
that `show lldp` can itself trigger the LLDP DoS advisory
(`cisco-sa-lldp-dos-sBnuHSjT`), so that predicate reads the configuration
only. The validator does not deny `show lldp` (it is harmless on an unaffected
device); a curator must never add a show check that the advisory itself warns
about.

## Every affected row says "Not checked"

1. Is **Configuration backup** on and does the device have a successful backup?
   No backup → the config check cannot run; that is *Not checked*, by design.
2. Is there a curated predicate for the advisory? Most advisories have none yet
   (reason: "no feature check is curated for this advisory yet").
3. Server log `advisory.exposure`: "curated advisory predicates could not be
   loaded" means the embedded set failed validation (a build defect — CI's
   `internal/advisory/predicates` tests should have caught it).

## Rows show "Re-check failed — showing the last result"

The last check could not run: the config store was unreachable, or the device
refused the backup login / host key. The previous verdict is kept on purpose.
Check the device's backup status on its Config tab; a failed show command backs
off for 15 minutes per device before it is tried again.

## What ran on my devices?

Every show command is audited: actor `system:advisory-exposure`, action
`advisory.show_command`, with `command` (the text sent, without an interactive
family's pager suffix), `command_sha256` (stable hash of that text, to group
rows), `command_id` (the shortcut id, empty for a command given as text),
`device`, `outcome` (`ok` / `error` / `unsupported` / `over_cap` / `refused`)
and `duration_ms`. The output is never logged or audited. Only commands the
validator accepts can run; turn them all off with **Advisory show-command
checks** (`FEATURE_ADVISORY_SHOW_CHECKS`) on the Features page — config-backup
checks continue.

Bounds, identical for text and shortcuts: 45 s per command, output cap (a
shortcut's `max_output_bytes`, else 64 KiB; ceiling 1 MiB — over the cap is
*not assessed*, never a truncated read), 12 commands/min platform-wide, 6 per
device per cache cycle, 15-min back-off per device after a failure, 6 h cache
keyed by tenant + device + command text (+ its output cap). A text command
runs only on a device whose configuration grammar is one of the check's
`dialects` (refused before any login otherwise). No `display`-verb family is a
config-capture family yet, so a `display` command validates but has no device
to run on today.

## Adding a curated check

1. Get the vendor's raw CSAF documents and run the proposer (test-only, writes
   proposals to a scratch directory, never into the repo):
   `CSAF_PROPOSE_DIR=<raw csaf dir> CSAF_PROPOSE_OUT=<scratch> go test ./internal/advisory/predicates/ -run TestProposePredicatesFromCSAF -count=1 -v`
2. Read the advisory's *Vulnerable Products* note, correct the draft (top-level
   vs nested lines, AND/OR, "not exploitable when…" exceptions), set
   `confidence`, keep the provenance excerpt, and commit it as
   `<predicate id>.json`. Bump `predicate_version` on any later change.
3. If it needs a show command, put the text in the check's `show` field (the
   loader validates it; `go test ./internal/advisory/predicates/` proves the
   set loads). A vendor-profile shortcut is optional — add one (and its row in
   `TestShippedAdvisoryShowCommandsArePinned`) only when several predicates
   share the command and it needs its own `max_output_bytes`. Never a command
   the vendor warns can trigger the issue.
