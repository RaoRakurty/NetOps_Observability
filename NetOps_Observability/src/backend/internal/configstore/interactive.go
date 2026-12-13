// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

// Interactive capture — for a CLI that answers no non-interactive SSH exec.
//
// Cisco SD-WAN vEdge (Viptela OS, ConfD CLI) accepts the exec channel and
// prints NOTHING (live, lab vEdge-51, 2026-12-01), so the one-shot capture the
// other platforms use stores an empty configuration. For a capture family its
// vendor profile marks `interactive` (internal/vendorprofile), the gateway opens
// a PTY shell instead and does exactly four things:
//
//  1. waits for the device prompt (a line ending in # or >);
//  2. sends the ONE checked-in capture command, with the profile's closed
//     pager-off suffix (`| nomore`) — the same command the profile pins, nothing
//     an operator or the device can extend;
//  3. reads until that prompt comes back;
//  4. sends `exit`.
//
// The configuration is the text between the command's echo and the returning
// prompt, with terminal escape sequences and carriage returns removed. Bounded
// like an exec capture. The mechanism is internal/devicessh (Conn.RunPrompt).

import (
	"context"
	"errors"

	"netops/backend/internal/devicessh"
)

// InteractiveGateway runs ONE command through an interactive PTY shell. The
// SSH gateway implements it; a gateway that does not cannot capture an
// interactive-only platform, and the manager says so instead of storing "".
type InteractiveGateway interface {
	RunInteractive(ctx context.Context, dev Device, command string, maxBytes int64) (string, error)
}

// ErrNoPrompt: the CLI never showed a prompt (or never returned to it) inside
// the capture budget. Nothing is stored.
var ErrNoPrompt = devicessh.ErrNoPrompt

// ErrInteractiveUnsupported: the platform must be captured interactively and the
// configured gateway cannot.
var ErrInteractiveUnsupported = errors.New("configstore: this platform needs an interactive capture the gateway cannot run")
