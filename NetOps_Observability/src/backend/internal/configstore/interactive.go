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
// like an exec capture: maxBytes (ErrTooLarge) and the context deadline, which
// runOnce already pushes onto the socket.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// InteractiveGateway runs ONE command through an interactive PTY shell. The
// SSH gateway implements it; a gateway that does not cannot capture an
// interactive-only platform, and the manager says so instead of storing "".
type InteractiveGateway interface {
	RunInteractive(ctx context.Context, dev Device, command string, maxBytes int64) (string, error)
}

// ErrNoPrompt: the CLI never showed a prompt (or never returned to it) inside
// the capture budget. Nothing is stored.
var ErrNoPrompt = errors.New("configstore: the device CLI did not show its prompt")

// ErrInteractiveUnsupported: the platform must be captured interactively and the
// configured gateway cannot.
var ErrInteractiveUnsupported = errors.New("configstore: this platform needs an interactive capture the gateway cannot run")

var (
	ansiRe   = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-Za-z]|\x1b[=>]`)
	promptRe = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,64}[#>]$`)
)

// cleanTerminal removes escape sequences, backspaces and carriage returns.
func cleanTerminal(b []byte) string {
	s := ansiRe.ReplaceAllString(string(b), "")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.ReplaceAll(s, "\b", "")
}

// lastLine is the final non-empty line, trimmed.
func lastLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}

// lockedCap is capWriter guarded for the concurrent write (the SSH library's
// read loop) and read (the prompt watcher).
type lockedCap struct {
	mu sync.Mutex
	c  capWriter
}

func (l *lockedCap) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.c.Write(p)
}

func (l *lockedCap) snapshot() ([]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.c.buf...), l.c.overflow
}

// shellPoll is how often the watcher re-reads the buffer. Short: a prompt is a
// few bytes and the budget is the context's.
const shellPoll = 40 * time.Millisecond

// waitFor polls until cond holds on the cleaned output after `from`, the shell
// ends, the buffer overflows, or ctx expires.
func waitFor(ctx context.Context, out *lockedCap, from int, ended <-chan struct{}, cond func(string) bool) (string, error) {
	t := time.NewTicker(shellPoll)
	defer t.Stop()
	for {
		buf, overflow := out.snapshot()
		if overflow {
			return "", ErrTooLarge
		}
		if from > len(buf) {
			from = len(buf)
		}
		if s := cleanTerminal(buf[from:]); cond(s) {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("%w: %w", ErrNoPrompt, ctx.Err())
		case <-ended:
			buf, _ = out.snapshot()
			if s := cleanTerminal(buf[from:]); cond(s) {
				return s, nil
			}
			return "", fmt.Errorf("%w: the shell closed first", ErrNoPrompt)
		case <-t.C:
		}
	}
}

// extractInteractive returns the text between the command's echo and the
// returning prompt. A missing echo or prompt is an error, never a partial save.
func extractInteractive(s, command, prompt string) (string, error) {
	lines := strings.Split(s, "\n")
	start := -1
	for i, l := range lines {
		if strings.HasSuffix(strings.TrimSpace(l), command) {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return "", fmt.Errorf("%w: the command echo was not seen", ErrNoPrompt)
	}
	end := -1
	for i := len(lines) - 1; i >= start; i-- {
		if strings.TrimSpace(lines[i]) == prompt {
			end = i
			break
		}
	}
	if end < 0 {
		return "", fmt.Errorf("%w: the prompt did not return", ErrNoPrompt)
	}
	return strings.Join(lines[start:end], "\n"), nil
}

// runShell drives one interactive capture on an open session.
func runShell(ctx context.Context, session *ssh.Session, command string, maxBytes int64) (string, error) {
	// Width wide enough that long config lines are not wrapped; height 0 (the
	// pager still runs on some CLIs at height 0, which is what the profile's
	// pager-off suffix is for).
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	if err := session.RequestPty("vt100", 0, 512, modes); err != nil {
		return "", fmt.Errorf("ssh pty: %w", err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("ssh stdin: %w", err)
	}
	out := &lockedCap{c: capWriter{max: maxBytes}}
	session.Stdout = out
	session.Stderr = io.Discard
	if err := session.Shell(); err != nil {
		return "", fmt.Errorf("ssh shell: %w", err)
	}
	ended := make(chan struct{})
	go func() { _ = session.Wait(); close(ended) }() // best-effort: Wait's error is the shell's exit, already reflected by `ended`

	first, err := waitFor(ctx, out, 0, ended, func(s string) bool { return promptRe.MatchString(lastLine(s)) })
	if err != nil {
		return "", err
	}
	prompt := lastLine(first)
	buf, _ := out.snapshot()
	from := len(buf)
	if _, err := io.WriteString(stdin, command+"\n"); err != nil {
		return "", fmt.Errorf("ssh send: %w", err)
	}
	got, err := waitFor(ctx, out, from, ended, func(s string) bool {
		// Done when the command has echoed and the prompt is back on its own line.
		return strings.Contains(s, command) && lastLine(s) == prompt
	})
	_, _ = io.WriteString(stdin, "exit\n") // best-effort: the session is closed by the caller either way
	if err != nil {
		return "", err
	}
	return extractInteractive(got, command, prompt)
}
