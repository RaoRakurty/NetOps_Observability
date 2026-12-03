# Advisory exposure checks (PSIRT A4)

What it is: for a vendor advisory whose affected versions include a device's
version, a curated check (`src/backend/internal/advisory/predicates/*.json`)
decides **Exposed** / **Feature not configured** / **Not checked** from the
device's latest configuration backup, falling back to an allowlisted read-only
show command (`advisory_checks.show_commands` in
`src/backend/internal/vendorprofile/profiles/<vendor>.json`).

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
`advisory.show_command`, with `command_id`, `device`, `outcome`
(`ok` / `error` / `unsupported` / `over_cap` / `refused`) and `duration_ms`.
The output is never logged or audited. Only the ids in the vendor profile's
allowlist can run; turn them all off with **Advisory show-command checks**
(`FEATURE_ADVISORY_SHOW_CHECKS`) on the Features page — config-backup checks
continue.

## Adding a curated check

1. Get the vendor's raw CSAF documents and run the proposer (test-only, writes
   proposals to a scratch directory, never into the repo):
   `CSAF_PROPOSE_DIR=<raw csaf dir> CSAF_PROPOSE_OUT=<scratch> go test ./internal/advisory/predicates/ -run TestProposePredicatesFromCSAF -count=1 -v`
2. Read the advisory's *Vulnerable Products* note, correct the draft (top-level
   vs nested lines, AND/OR, "not exploitable when…" exceptions), set
   `confidence`, keep the provenance excerpt, and commit it as
   `<predicate id>.json`. Bump `predicate_version` on any later change.
3. If it needs a new show command, add it to the vendor profile allowlist AND
   to `TestShippedAdvisoryShowCommandsArePinned` — never a command the vendor
   warns can trigger the issue.
