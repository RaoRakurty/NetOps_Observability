// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// verify_ssh.go — production executors for the Active Verification engine
// (verify_engine.go). The SSH runner uses the shared device connection
// (internal/devicessh) and the owning tenant's saved host keys, like every other
// feature that reads a device.
//
// READ-ONLY defense in depth: every command is re-validated against the closed
// allowlist table HERE, immediately before execution — a non-allowlisted
// command cannot run even if a caller composed one.

import (
	"context"
	"errors"
	"net"
	"netops/backend/internal/verify"
	"sort"
	"sync"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/devicessh"
	"netops/backend/models"
)

// newVerifyDialers wires the engine's executor seams to the real network.
func (s *server) newVerifyDialers() verify.Dialers {
	return verify.Dialers{
		TCPReach: func(ctx context.Context, addr string) error {
			d := net.Dialer{}
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			return conn.Close()
		},
		SNMPReach:  collectors.ProbeSNMP,
		SNMPUptime: collectors.SysUpTimeSeconds,
		SSHRun:     s.verifySSHRun,
	}
}

// verifySSHOutputCap bounds how much device output one command may return.
const verifySSHOutputCap = 256 << 10 // 256 KiB

// verifySSHRun opens ONE SSH connection to the device and executes the given
// allowlisted commands, each in its own exec session under its own timeout.
// Session content beyond the bounded command output is never logged.
func (s *server) verifySSHRun(ctx context.Context, dev models.Device, cred verify.SSHCred, cmds map[string]string) map[string]verify.SSHOut {
	out := map[string]verify.SSHOut{}
	ids := make([]string, 0, len(cmds))
	for id, cmd := range cmds {
		if !verify.CommandAllowed(cmd) {
			// Impossible via the engine (commands come from the table), kept as
			// a hard runtime guarantee regardless of caller.
			out[id] = verify.SSHOut{Err: errors.New("command not in read-only allowlist — refused")}
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return out
	}

	addr := dev.Address
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	port := cred.Port
	if port <= 0 || port > 65535 {
		port = 22
	}
	var conn *devicessh.Conn
	connect := func() (err error) {
		conn, err = devicessh.Connect(ctx, devicessh.ConnParams{
			Address: addr,
			Creds: &devicessh.Credentials{Username: cred.User, Password: cred.Password,
				PrivateKey: cred.PrivateKey, Passphrase: cred.Passphrase, Port: port, OnlyKey: cred.OnlyKey},
			HostKeys:    s.sshHosts.policy(deviceTenant(dev)),
			DialTimeout: sshDialTimeout(),
		})
		return err
	}
	var err error
	if cred.SignIn != nil {
		err = cred.SignIn(ctx, dev.ID, connect)
	} else {
		err = connect()
		s.signIns.Record(deviceTenant(dev), dev.ID, err)
	}
	if err != nil {
		for _, id := range ids {
			out[id] = verify.SSHOut{Err: err, Unreachable: devicessh.SignInResult(err) == devicessh.SignInUnreachable}
		}
		return out
	}
	defer conn.Close()

	perCmd := verify.CheckTimeout()
	for _, id := range ids {
		if ctx.Err() != nil {
			// remaining commands stay absent — the engine reports them skipped
			return out
		}
		out[id] = runOneSSHCommand(ctx, conn, cmds[id], perCmd)
	}
	return out
}

// runOneSSHCommand executes a single allowlisted command in a fresh exec
// session with a hard timeout and a bounded output buffer.
func runOneSSHCommand(ctx context.Context, conn *devicessh.Conn, cmd string, timeout time.Duration) verify.SSHOut {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	buf := &boundedBuf{cap: verifySSHOutputCap}
	// The error stream is part of what the device said about the command.
	if err := conn.Exec(ctx, cmd, buf, devicessh.ExecOptions{Stderr: buf}); err != nil {
		// A nonzero/aborted exec status after a COMPLETE listing is still
		// evidence — several network OSes do that — and the parser decides
		// (unparseable ⇒ skipped, never guessed). But output we could not read
		// to the end is NOT evidence: running out of time or a buffer overflow
		// yields a healthy-looking PREFIX that the parser cannot distinguish
		// from a full listing, and that prefix would refute a real fault
		// appearing further down. Mark it so the engine refuses to score it.
		if text, overflowed := buf.read(); text != "" {
			return verify.SSHOut{Output: text, Truncated: ctx.Err() != nil || overflowed}
		}
		return verify.SSHOut{Err: err}
	}
	text, overflowed := buf.read()
	return verify.SSHOut{Output: text, Truncated: overflowed}
}

// boundedBuf keeps at most cap bytes and silently drops the rest (bounded IO —
// a chatty device cannot balloon memory). Safe for the two writers of one
// command: its output and its error stream.
type boundedBuf struct {
	cap        int
	mu         sync.Mutex
	b          []byte
	overflowed bool // set once the cap dropped bytes — the reader saw a PREFIX
}

func (w *boundedBuf) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	room := w.cap - len(w.b)
	if room <= 0 {
		w.overflowed = true
		return len(p), nil
	}
	if len(p) > room {
		w.b = append(w.b, p[:room]...)
		w.overflowed = true
	} else {
		w.b = append(w.b, p...)
	}
	// Report a full write: dropping excess is intentional (an unbounded device
	// must not OOM us). The DROP is now recorded, because a silently truncated
	// listing is parsed as a complete one and becomes false refuting evidence.
	return len(p), nil
}

func (w *boundedBuf) read() (text string, overflowed bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.b), w.overflowed
}
