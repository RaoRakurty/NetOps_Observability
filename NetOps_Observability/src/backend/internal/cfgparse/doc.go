// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package cfgparse turns a captured device running-configuration into a
// line-numbered tree that a declarative rule (internal/cfgpredicate) can read.
//
// It is the SHARED reader behind two consumers that must agree on what a
// configuration says: configuration-compliance auditing ("every VTY line
// accepts SSH only") and vendor-PSIRT feature-presence checks ("this advisory
// applies only if the HTTP server is enabled"). Both used to be — or would have
// become — a regexp over raw lines; this package gives them one grammar-aware
// view so a block, a banner, a deactivated Junos statement or a JSON leaf means
// the same thing to both.
//
// # Grammars
//
// Three forms cover seven dialects:
//
//	FormIndented  Cisco IOS / IOS-XE / NX-OS (DialectIOS), Arista EOS
//	              (DialectEOS), Cisco SD-WAN vEdge / Viptela ConfD
//	              (DialectViptela), Nokia SR OS classic CLI (DialectSROS).
//	              Nesting is indentation; `!` / `#` comment lines, `exit`,
//	              `exit-address-family` and other `exit-*` markers are dropped;
//	              a top-level IOS `end` stops the parse. Banner bodies
//	              (`banner motd ^C … ^C` with any delimiter, EOS `banner …`/`EOF`)
//	              and IOS `macro name … @` bodies become KindText nodes so
//	              free text can never be read as configuration.
//	FormSet       Junos `show configuration | display set` (DialectJunosSet)
//	              and Nokia SR Linux `info from running flat` (DialectSRLinux),
//	              the latter in all three path spellings it writes
//	              (`set / a b`, `set /a b`, `set /a/b`). Each statement becomes a
//	              Path of tokens. Junos `deactivate <path>` marks every statement
//	              under that path Inactive.
//	FormJSON      SONiC config_db.json (DialectSONiC): every scalar leaf
//	              becomes TABLE / key / field with its Value.
//
// # Fail closed
//
// Parse never guesses. The caller names the dialect it believes the capture is
// (the hint); Recognize confirms the text is that grammar before a single node
// is built, and refuses — with an operator-facing reason — an empty capture, a
// capture in a different rendering (Junos brace form, SR OS MD-CLI, an
// OpenConfig JSON), or another platform's configuration under a mislabelled
// device. A rule evaluated over a config nothing could read would otherwise
// report PASS for every "insecure line absent" check (the tracker-296 lesson
// internal/hardening's DialectPack.Recognize already encodes).
//
// The hint is a Dialect, not a platform label. Which grammar a platform's
// capture command produces is vendor vocabulary, and vendor vocabulary lives in
// internal/vendorprofile; this package deliberately does not carry a second
// vendor→grammar table.
//
// # Bounded
//
// The input is attacker-influenced (a device's configuration is written by
// whoever controls the device). Limits caps input bytes, line length, nesting
// depth and node count; exceeding any of them is an error, never a truncated
// tree that could under-report.
//
// The package is pure: stdlib plus internal/srlpath, no I/O, no global mutable
// state, safe for concurrent use.
package cfgparse
