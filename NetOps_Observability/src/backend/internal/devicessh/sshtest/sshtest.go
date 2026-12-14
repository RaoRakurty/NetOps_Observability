// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package sshtest is a fake SSH device for tests of the browser SSH console:
// it accepts one password (or keyboard-interactive with it), grants a PTY,
// records window changes and every input byte, echoes input back, and closes
// the shell on "exit\r". A "flood\r" line makes it write FloodBytes of output
// as fast as the channel allows (slow-client tests). Test-only by intent: it
// listens on 127.0.0.1 and is never wired into a binary.
package sshtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Server is one fake device.
type Server struct {
	// Host and Port are where it listens (Host is always 127.0.0.1).
	Host string
	Port int
	// Password is the only accepted secret.
	Password string
	// Banner is written when the shell starts.
	Banner string
	// FloodBytes is how much "flood\r" writes.
	FloodBytes int
	// HangUp ends the connection on a wrong password instead of refusing it, as
	// some devices do. Set it before the first connection.
	HangUp bool
	// Checking is how long it takes to check a password. Set it likewise.
	Checking time.Duration
	// Exec answers a non-interactive command; nil refuses the exec request. Set
	// it before the first connection.
	Exec func(command string, ch ssh.Channel) (exit uint32)

	ln     net.Listener
	signer ssh.Signer

	mu         sync.Mutex
	input      bytes.Buffer
	cols, rows uint32
	resizes    int
	sessions   int
	offered    int
}

// Start listens on a random loopback port. Close it when done.
func Start(password string) (*Server, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close() // best-effort
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = ln.Close() // best-effort
		return nil, err
	}
	s := &Server{Host: "127.0.0.1", Port: port, Password: password, Banner: "fake-device# ", FloodBytes: 1 << 20, ln: ln, signer: signer}
	go s.accept()
	return s, nil
}

// Close stops listening.
func (s *Server) Close() error { return s.ln.Close() }

// HostKey is the server's public host key.
func (s *Server) HostKey() ssh.PublicKey { return s.signer.PublicKey() }

// Input returns every byte the shell has received so far.
func (s *Server) Input() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.input.String()
}

// Window returns the current PTY size and how many window changes arrived.
func (s *Server) Window() (cols, rows uint32, resizes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cols, s.rows, s.resizes
}

// Sessions is how many shells were started.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

// Offered is how many passwords the device was given, right or wrong.
func (s *Server) Offered() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offered
}

func (s *Server) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	check := func(pw string) (*ssh.Permissions, error) {
		s.mu.Lock()
		s.offered++
		s.mu.Unlock()
		time.Sleep(s.Checking)
		if pw == s.Password {
			return &ssh.Permissions{}, nil
		}
		if s.HangUp {
			_ = conn.Close() // best-effort: closing is the answer
		}
		return nil, errors.New("denied")
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) { return check(string(pw)) },
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ch ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			ans, err := ch("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(ans) != 1 {
				return nil, errors.New("denied")
			}
			return check(ans[0])
		},
	}
	cfg.AddHostKey(s.signer)
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go s.channel(ch, creqs)
	}
}

func (s *Server) channel(ch ssh.Channel, reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			// string TERM, uint32 cols, uint32 rows, …
			var p struct {
				Term       string
				Cols, Rows uint32
				W, H       uint32
				Modes      string
			}
			if ssh.Unmarshal(req.Payload, &p) == nil {
				s.mu.Lock()
				s.cols, s.rows = p.Cols, p.Rows
				s.mu.Unlock()
			}
			_ = req.Reply(true, nil) // best-effort: a fake device; a failed reply surfaces as the client's error
		case "window-change":
			var p struct{ Cols, Rows, W, H uint32 }
			if ssh.Unmarshal(req.Payload, &p) == nil {
				s.mu.Lock()
				s.cols, s.rows = p.Cols, p.Rows
				s.resizes++
				s.mu.Unlock()
			}
		case "exec":
			var p struct{ Command string }
			if s.Exec == nil || ssh.Unmarshal(req.Payload, &p) != nil {
				_ = req.Reply(false, nil) // best-effort: a fake device refusing the request
				continue
			}
			_ = req.Reply(true, nil) // best-effort: a failed reply surfaces as the client's error
			go func() {
				status := s.Exec(p.Command, ch)
				_, _ = ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, status)) // best-effort: the channel is closing
				_ = ch.Close()                                                                          // best-effort: the client may have closed first
			}()
		case "shell":
			_ = req.Reply(true, nil) // best-effort: a fake device; a failed reply surfaces as the client's error
			s.mu.Lock()
			s.sessions++
			s.mu.Unlock()
			go s.shell(ch)
		default:
			if req.WantReply {
				_ = req.Reply(false, nil) // best-effort: refusing an unknown request; nothing to do on failure
			}
		}
	}
}

func (s *Server) shell(ch ssh.Channel) {
	defer ch.Close()
	if _, err := ch.Write([]byte(s.Banner)); err != nil {
		return
	}
	var line []byte
	running := false // a command that only Ctrl-C ends
	buf := make([]byte, 4096)
	for {
		n, err := ch.Read(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.input.Write(buf[:n])
		s.mu.Unlock()
		if _, err := ch.Write(buf[:n]); err != nil { // echo
			return
		}
		for _, c := range buf[:n] {
			if c == '\x03' && running {
				running = false
				line = line[:0]
				if _, err := io.WriteString(ch, "^C\r\n12 packets received by filter\r\n"+s.Banner); err != nil {
					return
				}
				continue
			}
			if c != '\r' && c != '\n' {
				line = append(line, c)
				continue
			}
			switch string(line) {
			case "exit":
				_, _ = ch.SendRequest("exit-status", false, make([]byte, 4)) // best-effort: the shell is ending either way
				return
			case "run-until-interrupt":
				running = true
			case "flood":
				chunk := bytes.Repeat([]byte("x"), 32<<10)
				for left := s.FloodBytes; left > 0; left -= len(chunk) {
					if left < len(chunk) {
						chunk = chunk[:left]
					}
					if _, err := ch.Write(chunk); err != nil {
						return
					}
				}
			}
			line = line[:0]
		}
	}
}
