// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// scp.go — fetch one file with SCP source mode (`scp -f <path>`).
//
// SFTP is not used: it would need a second module, and the network operating
// systems that write a capture to flash answer scp.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// FetchSCP reads one file of at most maxBytes. A larger file is ErrTooLarge,
// decided on its declared size: a truncated file looks like a valid short one.
func (c *Conn) FetchSCP(ctx context.Context, remotePath string, maxBytes int64) ([]byte, error) {
	if err := SafeRemotePath(remotePath); err != nil {
		return nil, err
	}
	session, err := c.client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("ssh session: %w", err)
	}
	defer func() { _ = session.Close() }() // best-effort: already closed after a normal exit
	defer context.AfterFunc(ctx, func() { _ = session.Close() })()

	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("ssh stdin: %w", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("ssh stdout: %w", err)
	}
	session.Stderr = io.Discard
	if err := session.Start("scp -f " + remotePath); err != nil {
		return nil, fmt.Errorf("scp start: %w", err)
	}
	data, rerr := readSCP(bufio.NewReader(stdout), stdin, maxBytes)
	_ = stdin.Close() // best-effort: the transfer is over either way
	if rerr != nil {
		return nil, rerr // the deferred close ends whatever the device still sends
	}
	if err := session.Wait(); err != nil {
		return nil, fmt.Errorf("scp: %w", err)
	}
	return data, nil
}

// SafeRemotePath refuses any path that is not a plain absolute-or-vendor-prefixed
// file name. It is the last line before a string reaches `scp -f`.
func SafeRemotePath(p string) error {
	if p == "" {
		return errors.New("no remote file path")
	}
	if len(p) > 256 {
		return errors.New("remote file path is too long")
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '/' || c == '.' || c == '-' || c == '_' || c == ':':
		default:
			return fmt.Errorf("remote file path contains a forbidden character %q", string(rune(c)))
		}
	}
	if strings.Contains(p, "..") {
		return errors.New("remote file path may not traverse")
	}
	return nil
}

// readSCP runs the SCP source-mode protocol: ack, read the `C<mode> <size>
// <name>` header, ack, read exactly size bytes, read the trailing status, ack.
// It is bounded at every step — a header line, a size and a body all have caps,
// so a hostile or broken peer cannot make this allocate without limit (§9).
func readSCP(r *bufio.Reader, w io.Writer, maxBytes int64) ([]byte, error) {
	ack := func() error {
		_, err := w.Write([]byte{0})
		return err
	}
	if err := ack(); err != nil {
		return nil, fmt.Errorf("scp: %w", err)
	}
	// The header line is tiny; bound the read so a peer that never sends a
	// newline cannot stream forever.
	header, err := readLineBounded(r, 512)
	if err != nil {
		return nil, fmt.Errorf("scp header: %w", err)
	}
	if len(header) == 0 {
		return nil, errors.New("scp: empty response")
	}
	switch header[0] {
	case 'C':
		// C0644 <size> <name>
	case 1, 2:
		return nil, fmt.Errorf("scp: remote error: %s", sanitizeSCPError(header[1:]))
	default:
		return nil, fmt.Errorf("scp: unexpected response %q", sanitizeSCPError(header))
	}
	fields := strings.SplitN(strings.TrimSpace(header[1:]), " ", 3)
	if len(fields) < 3 {
		return nil, errors.New("scp: malformed file header")
	}
	size, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || size < 0 {
		return nil, errors.New("scp: malformed file size")
	}
	if size > maxBytes {
		// REFUSE rather than truncate: a truncated pcap looks like a valid short
		// capture, which is worse than no capture at all.
		return nil, ErrTooLarge
	}
	if err := ack(); err != nil {
		return nil, fmt.Errorf("scp: %w", err)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("scp body: %w", err)
	}
	// Trailing per-file status byte.
	if status, err := r.ReadByte(); err != nil {
		return nil, fmt.Errorf("scp trailer: %w", err)
	} else if status != 0 {
		// We are ALREADY failing here and are only trying to attach the peer's
		// reason. If that read also fails we report the transfer failure with an
		// empty reason rather than replacing a real error with an I/O error
		// about reading the explanation.
		msg, _ := readLineBounded(r, 512) // best-effort: an unreadable reason yields an empty one, never a swapped error
		return nil, fmt.Errorf("scp: transfer failed: %s", sanitizeSCPError(msg))
	}
	if err := ack(); err != nil {
		return nil, fmt.Errorf("scp: %w", err)
	}
	return buf, nil
}

// readLineBounded reads up to max bytes or a newline, whichever comes first.
func readLineBounded(r *bufio.Reader, max int) (string, error) {
	var b strings.Builder
	for i := 0; i < max; i++ {
		c, err := r.ReadByte()
		if err != nil {
			if b.Len() > 0 && errors.Is(err, io.EOF) {
				return b.String(), nil
			}
			return b.String(), err
		}
		if c == '\n' {
			return b.String(), nil
		}
		b.WriteByte(c)
	}
	return b.String(), errors.New("line exceeded its bound")
}

// sanitizeSCPError strips control bytes from remote error text before it can
// reach a log or an error string (§8 log hygiene: remote output is untrusted).
func sanitizeSCPError(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 200 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
