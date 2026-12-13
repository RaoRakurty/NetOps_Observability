// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// prompt.go — one command at a prompt, for a CLI that answers no exec.
//
// Cisco SD-WAN vEdge (Viptela OS, ConfD CLI) accepts the exec channel and prints
// NOTHING (live, lab vEdge-51, 2026-12-01). So: open a PTY shell, wait for the
// prompt (a line ending in # or >), type the one command, read until that prompt
// comes back, send `exit`. Terminal escape sequences and carriage returns are
// removed. Bounded by maxBytes and the context.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrNoPrompt: the CLI never showed a prompt, or never returned to it.
var ErrNoPrompt = errors.New("the device CLI did not show its prompt")

var (
	ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-Za-z]|\x1b[=>]`)
	// "vEdge-51#", "router>", and FortiOS "FGT #", "FGT (root) #", "FGT $".
	promptRe = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,64}(?: \([A-Za-z0-9._-]{1,32}\))? ?[#>$]$`)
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

// shellPoll is how often the watcher re-reads the buffer. Short: a prompt is a
// few bytes and the budget is the context's.
const shellPoll = 40 * time.Millisecond

// promptTail is enough of the output to hold its last line. A packet capture can
// print megabytes, and cleaning all of it on every poll would cost more than the
// capture.
const promptTail = 4 << 10

// waitPrompt polls until the output ends in a prompt and cond holds on the
// cleaned output after `from`, the shell ends, the buffer overflows, or ctx
// expires.
func waitPrompt(ctx context.Context, out *CapBuffer, from int, ended <-chan struct{}, cond func(string) bool) (string, error) {
	t := time.NewTicker(shellPoll)
	defer t.Stop()
	for {
		tail, overflow := out.tail(promptTail)
		if overflow {
			return "", ErrTooLarge
		}
		if promptRe.MatchString(lastLine(cleanTerminal(tail))) {
			buf, _ := out.snapshot()
			if s := cleanTerminal(buf[min(from, len(buf)):]); cond(s) {
				return s, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("%w: %w", ErrNoPrompt, ctx.Err())
		case <-ended:
			buf, _ := out.snapshot()
			if s := cleanTerminal(buf[min(from, len(buf)):]); cond(s) {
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

// RunPrompt types ONE command at the device's prompt and returns the text between
// the command's echo and the returning prompt.
func (c *Conn) RunPrompt(ctx context.Context, command string, maxBytes int64) (string, error) {
	return c.RunPromptFor(ctx, command, 0, maxBytes)
}

// RunPromptFor is RunPrompt for a command that does not end by itself: after
// limit it types Ctrl-C and waits for the prompt. 0 means no limit but ctx's.
func (c *Conn) RunPromptFor(ctx context.Context, command string, limit time.Duration, maxBytes int64) (string, error) {
	session, err := c.openSession(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }() // best-effort: the shell has been told to exit
	defer c.endWith(ctx, session)()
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
	out := &CapBuffer{Max: maxBytes}
	session.Stdout = out
	session.Stderr = io.Discard
	if err := session.Shell(); err != nil {
		return "", fmt.Errorf("ssh shell: %w", err)
	}
	ended := make(chan struct{})
	go func() { _ = session.Wait(); close(ended) }() // best-effort: Wait's error is the shell's exit, already reflected by `ended`

	first, err := waitPrompt(ctx, out, 0, ended, func(s string) bool { return promptRe.MatchString(lastLine(s)) })
	if err != nil {
		return "", err
	}
	prompt := lastLine(first)
	buf, _ := out.snapshot()
	from := len(buf)
	if _, err := io.WriteString(stdin, command+"\n"); err != nil {
		return "", fmt.Errorf("ssh send: %w", err)
	}
	if limit > 0 {
		interrupt := time.AfterFunc(limit, func() {
			_, _ = io.WriteString(stdin, "\x03") // best-effort: a command that ignores it ends with ctx
		})
		defer interrupt.Stop()
	}
	got, err := waitPrompt(ctx, out, from, ended, func(s string) bool {
		// Done when the command has echoed and the prompt is back on its own line.
		return strings.Contains(s, command) && lastLine(s) == prompt
	})
	_, _ = io.WriteString(stdin, "exit\n") // best-effort: the session is closed by the caller either way
	if err != nil {
		return "", err
	}
	return extractInteractive(got, command, prompt)
}
