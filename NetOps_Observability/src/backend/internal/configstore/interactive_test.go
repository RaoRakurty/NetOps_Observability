// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// confdServer imitates the Viptela vEdge CLI as observed on the lab
// (2026-12-01): an exec prints NOTHING; a PTY shell prints a banner, an escape
// sequence and the prompt, echoes what it is sent, answers
// `show running-config | nomore` with the config and the prompt again, pages
// without the suffix, and closes on `exit`.
type confdServer struct {
	ln     net.Listener
	signer ssh.Signer
	config string
	mu     sync.Mutex
	sent   []string
	noShow bool // never print a prompt (a broken/hung CLI)
}

func newConfdServer(t *testing.T, config string) *confdServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &confdServer{ln: ln, signer: signer, config: config}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *confdServer) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sent...)
}

func (s *confdServer) handle(conn net.Conn) {
	defer conn.Close()
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return &ssh.Permissions{}, nil }}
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
		go func() {
			for req := range creqs {
				switch req.Type {
				case "pty-req":
					_ = req.Reply(true, nil)
				case "exec":
					_ = req.Reply(true, nil)
					_, _ = ch.SendRequest("exit-status", false, make([]byte, 4))
					_ = ch.Close() // prints nothing — the vEdge behaviour
				case "shell":
					_ = req.Reply(true, nil)
					go s.shell(ch)
				default:
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}
		}()
	}
}

func (s *confdServer) shell(ch ssh.Channel) {
	defer ch.Close()
	if s.noShow {
		_, _ = ch.Write([]byte("viptela 20.6.1\r\n"))
		time.Sleep(5 * time.Second)
		return
	}
	prompt := "vEdge-51# "
	_, _ = ch.Write([]byte("viptela 20.6.1 \r\nWelcome to Viptela CLI\r\n\x1b[?7h" + prompt))
	r := bufio.NewReader(ch)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		s.mu.Lock()
		s.sent = append(s.sent, line)
		s.mu.Unlock()
		_, _ = ch.Write([]byte(line + "\r\n")) // echo
		switch line {
		case "exit":
			return
		case "show running-config | nomore":
			_, _ = ch.Write([]byte(strings.ReplaceAll(s.config, "\n", "\r\n") + "\r\n" + prompt))
		case "show running-config":
			_, _ = ch.Write([]byte("system\r\n host-name vEdge-51\r\n--More--"))
		default:
			_, _ = ch.Write([]byte(prompt))
		}
	}
}

func confdGateway() *SSHGateway {
	return &SSHGateway{
		Credentials: func(context.Context, Device) (Credential, error) {
			return Credential{Username: "admin", Password: "x"}, nil
		},
		HostKeyCheck: func(string, string) (bool, bool) { return true, true },
		DialTimeout:  5 * time.Second,
	}
}

func confdDevice(s *confdServer) Device {
	a := s.ln.Addr().(*net.TCPAddr)
	return Device{ID: "vedge-51", Address: a.IP.String(), Port: a.Port, Vendor: "cisco", OS: "Viptela SNMP agent", TenantID: "acme"}
}

const vedgeConfig = "system\n host-name vEdge-51\n system-ip 1.1.1.51\n!\nvpn 0\n interface ge0/0\n  no shutdown\n !\n!"

func TestInteractiveCaptureReadsTheConfigBetweenEchoAndPrompt(t *testing.T) {
	srv := newConfdServer(t, vedgeConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := confdGateway().RunInteractive(ctx, confdDevice(srv), "show running-config | nomore", MaxCaptureBytes)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if out != vedgeConfig {
		t.Fatalf("config text:\n got %q\nwant %q", out, vedgeConfig)
	}
	// The device receives the capture command and nothing else but `exit`
	// (which may land after the session is torn down).
	got := srv.lines()
	if len(got) == 0 || got[0] != "show running-config | nomore" || len(got) > 2 || (len(got) == 2 && got[1] != "exit") {
		t.Fatalf("the device must receive only the capture command (then exit); got %q", got)
	}
}

func TestExecOnAnInteractiveOnlyCLIReturnsNothing(t *testing.T) {
	// Why the interactive path exists: the same device answers an exec with "".
	srv := newConfdServer(t, vedgeConfig)
	out, err := confdGateway().Run(context.Background(), confdDevice(srv), "show running-config", MaxCaptureBytes)
	if err != nil || out != "" {
		t.Fatalf("exec on the ConfD CLI: out=%q err=%v (want empty, no error)", out, err)
	}
}

func TestInteractiveCaptureWithoutAPromptFailsInsideTheBudget(t *testing.T) {
	srv := newConfdServer(t, vedgeConfig)
	srv.noShow = true
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := confdGateway().RunInteractive(ctx, confdDevice(srv), "show running-config | nomore", MaxCaptureBytes)
	if !errors.Is(err, ErrNoPrompt) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want ErrNoPrompt, got %v", err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("the capture must stop at the context deadline, took %v", time.Since(start))
	}
}

func TestInteractiveCaptureIsBounded(t *testing.T) {
	srv := newConfdServer(t, strings.Repeat("x", 8192))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := confdGateway().RunInteractive(ctx, confdDevice(srv), "show running-config | nomore", 1024)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestExtractInteractiveRefusesPartialOutput(t *testing.T) {
	if _, err := extractInteractive("show running-config | nomore\nsystem\n", "show running-config | nomore", "vEdge-51#"); !errors.Is(err, ErrNoPrompt) {
		t.Fatalf("no returning prompt must be an error, got %v", err)
	}
	if _, err := extractInteractive("system\nvEdge-51#", "show running-config | nomore", "vEdge-51#"); !errors.Is(err, ErrNoPrompt) {
		t.Fatalf("no echo must be an error, got %v", err)
	}
	if got := cleanTerminal([]byte("a\x1b[?7hb\r\nc\x1b[0m")); got != "ab\nc" {
		t.Fatalf("cleanTerminal = %q", got)
	}
}

func TestViptelaDeviceIsCapturedInteractively(t *testing.T) {
	v := VendorFromPlatform(Device{Vendor: "cisco", OS: "Viptela SNMP agent"}.Platform())
	if v != "viptela" {
		t.Fatalf("the lab vEdge platform resolves to %q, want viptela", v)
	}
	inter, sfx := CaptureInteractive(v)
	if !inter || sfx != "| nomore" {
		t.Fatalf("viptela interactive=%v suffix=%q", inter, sfx)
	}
	if inter, _ := CaptureInteractive(VendorFromPlatform("cisco Cisco IOS Software [Amsterdam], Virtual XE Software")); inter {
		t.Fatal("IOS-XE answers an exec; it must not be captured interactively")
	}
}
