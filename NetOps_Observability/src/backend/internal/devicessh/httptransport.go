// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// httptransport.go — the HTTPS streaming transport: the automatic fallback for
// networks that pass ordinary HTTPS but drop WebSocket upgrades.
//
//	POST   /api/devices/{id}/ssh/sessions          open (ticket + credentials) → session id
//	GET    /api/devices/{id}/ssh/sessions/stream   output: text/event-stream, resumable (?since=)
//	POST   /api/devices/{id}/ssh/sessions/input    keystrokes: {seq, data(base64)}
//	POST   /api/devices/{id}/ssh/sessions/resize   {cols, rows}
//	DELETE /api/devices/{id}/ssh/sessions          close
//
// The session id travels ONLY in the X-SSH-Session request header, never in a
// URL, so neither the nginx access log nor the api request log can record it.
// It is 128 bits from crypto/rand, held here only as a SHA-256 hash, and it is
// not a credential on its own: every request also carries the caller's normal
// API authentication, and the session answers only to the exact (tenant, user,
// device) that opened it — anyone else gets ErrNotFound, indistinguishable from
// a session that never existed.
//
// The root package does the HTTP-level authorization (device_ssh.go) and maps
// the errors here to status codes; this file owns the session registry, the
// output stream, input ordering and the bounds.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// HTTPConfig bounds the HTTP transport. Zero values take the defaults below.
type HTTPConfig struct {
	BufferBytes   int           // retained output per session (resume window + backpressure): 256 KiB
	ChunkBytes    int           // device bytes per output event: 16 KiB
	Heartbeat     time.Duration // stream keep-alive event interval: 15 s
	DetachGrace   time.Duration // no stream attached for this long → ReasonDetached: 2 min
	Stall         time.Duration // device output blocked on a full buffer this long → ReasonSlowClient: 30 s
	WriteTimeout  time.Duration // one stream write may block this long: 30 s
	Linger        time.Duration // an ended session stays readable (final output + reason): 30 s
	MaxInputBytes int           // decoded input bytes per request: 32 KiB
	InputQueue    int           // queued input batches per session: 16 (≤ 512 KiB; the browser sends one at a time)
	MaxSessions   int           // registry hard cap, ended-but-lingering included: 256
}

func (c HTTPConfig) withDefaults() HTTPConfig {
	if c.BufferBytes <= 0 {
		c.BufferBytes = 256 << 10
	}
	if c.ChunkBytes <= 0 {
		c.ChunkBytes = 16 << 10
	}
	if c.Heartbeat <= 0 {
		c.Heartbeat = 15 * time.Second
	}
	if c.DetachGrace <= 0 {
		c.DetachGrace = 2 * time.Minute
	}
	if c.Stall <= 0 {
		c.Stall = 30 * time.Second
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 30 * time.Second
	}
	if c.Linger <= 0 {
		c.Linger = 30 * time.Second
	}
	if c.MaxInputBytes <= 0 {
		c.MaxInputBytes = 32 << 10
	}
	if c.InputQueue <= 0 {
		c.InputQueue = 16
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 256
	}
	return c
}

// HTTP transport errors; device_ssh.go maps each to a status code.
var (
	ErrNotFound      = errors.New("terminal session not found")                         // 404
	ErrSessionClosed = errors.New("the terminal session has ended")                     // 410
	ErrInputTooLarge = errors.New("too much input in one request")                      // 413
	ErrSequence      = errors.New("input out of order — resend from the next sequence") // 409
	ErrBusy          = errors.New("the device is not keeping up with input — retry")    // 503
	ErrBadOffset     = errBadOffset                                                     // 400
)

// HeaderSession is the request header that carries the session id.
const HeaderSession = "X-SSH-Session"

// SessionFingerprint is the short, non-reversible tag of a session id that may
// appear in a log line. Never log the id itself.
func SessionFingerprint(sid string) string { return sessionKey(sid)[:12] }

func sessionKey(sid string) string {
	sum := sha256.Sum256([]byte(sid))
	return hex.EncodeToString(sum[:])
}

type httpRegistry struct {
	g   *Gateway
	cfg HTTPConfig

	mu       sync.Mutex
	sessions map[string]*httpSession // keyed by sessionKey(sid) — never the raw id
}

func newHTTPRegistry(g *Gateway, cfg HTTPConfig) *httpRegistry {
	return &httpRegistry{g: g, cfg: cfg, sessions: map[string]*httpSession{}}
}

type httpSession struct {
	key, fp  string
	owner    Owner
	ticketFP string
	live     *Live
	out      *outBuffer
	inQ      chan []byte

	inMu    sync.Mutex
	lastSeq uint64

	mu         sync.Mutex
	gen        uint64
	cancel     chan struct{} // closed to supersede the attached stream
	attached   bool
	attaches   int
	detachedAt time.Time
	endReason  string
	ended      bool
}

// Created is what a successful open returns to the browser.
type Created struct {
	SessionID        string `json:"session_id"`
	ServerVersion    string `json:"server_version"`
	HostFingerprint  string `json:"host_fingerprint"`
	HostFirstSeen    bool   `json:"host_first_seen"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`
	MaxInputBytes    int    `json:"max_input_bytes"`
}

// CreateParams is one HTTP session open.
type CreateParams struct {
	Owner Owner
	Cross bool
	// DeviceTenant owns the device; see OpenParams.
	DeviceTenant string
	Address      string
	// Creds is consumed (wiped) whatever the outcome.
	Creds *Credentials
	// Fallback is the browser's reason for using HTTP (NormalizeFallback'd).
	Fallback string
	// TicketFP is the fingerprint of the one-time ticket this open consumed —
	// kept with the session so its log lines correlate with the issuance.
	TicketFP string
	// LoginSource is recorded with the session; see Info.
	LoginSource string
}

// HTTPSessions reports registered HTTP sessions, lingering ones included.
func (g *Gateway) HTTPSessions() int {
	g.http.mu.Lock()
	defer g.http.mu.Unlock()
	return len(g.http.sessions)
}

// CreateHTTP opens a device session for the HTTP transport. The SSH handshake
// runs inside this call, so a refusal (bad password, changed host key,
// unreachable device) comes back as this call's error and the credentials are
// gone before it returns.
func (g *Gateway) CreateHTTP(ctx context.Context, p CreateParams) (Created, error) {
	defer p.Creds.Wipe()
	reg := g.http
	reg.mu.Lock()
	full := len(reg.sessions) >= reg.cfg.MaxSessions
	reg.mu.Unlock()
	if full {
		g.Metrics.refusal(ErrGlobalLimit)
		return Created{}, ErrGlobalLimit
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return Created{}, fmt.Errorf("session id: %w", err) // never fall back to a weaker source
	}
	sid := base64.RawURLEncoding.EncodeToString(raw)
	key := sessionKey(sid)
	out := newOutBuffer(reg.cfg.BufferBytes, reg.cfg.Stall)
	live, err := g.Open(ctx, OpenParams{
		Owner: p.Owner, Cross: p.Cross, DeviceTenant: p.DeviceTenant, Address: p.Address, Transport: TransportHTTPStream,
		Creds: p.Creds, Output: out, SessionFP: key[:12], LoginSource: p.LoginSource,
	})
	if err != nil {
		return Created{}, err
	}
	h := &httpSession{
		key: key, fp: key[:12], owner: p.Owner, ticketFP: p.TicketFP, live: live, out: out,
		inQ: make(chan []byte, reg.cfg.InputQueue), detachedAt: time.Now(),
	}
	reg.mu.Lock()
	reg.sessions[key] = h
	reg.mu.Unlock()
	g.Metrics.fallback(NormalizeFallback(p.Fallback))

	go h.pumpInput()
	go func() {
		reason := live.Serve(func() string { return h.guard(reg.cfg.DetachGrace) })
		h.mu.Lock()
		h.endReason, h.ended = reason, true
		h.mu.Unlock()
		out.close() // streams drain what is left, then report the reason
		time.AfterFunc(reg.cfg.Linger, func() {
			reg.mu.Lock()
			delete(reg.sessions, key)
			reg.mu.Unlock()
		})
	}()

	fp, first := live.HostKey()
	return Created{
		SessionID: sid, ServerVersion: live.ServerVersion(), HostFingerprint: fp, HostFirstSeen: first,
		HeartbeatSeconds: int(reg.cfg.Heartbeat / time.Second), MaxInputBytes: reg.cfg.MaxInputBytes,
	}, nil
}

// lookup returns the session only for its exact owner.
func (reg *httpRegistry) lookup(owner Owner, sid string) (*httpSession, error) {
	if sid == "" || len(sid) > 64 {
		return nil, ErrNotFound
	}
	reg.mu.Lock()
	h, ok := reg.sessions[sessionKey(sid)]
	reg.mu.Unlock()
	if !ok || h.owner != owner {
		return nil, ErrNotFound
	}
	return h, nil
}

func (h *httpSession) guard(grace time.Duration) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.attached && time.Since(h.detachedAt) >= grace {
		return ReasonDetached
	}
	return ""
}

func (h *httpSession) pumpInput() {
	for {
		select {
		case p := <-h.inQ:
			if _, err := h.live.Write(p); err != nil {
				h.live.Close(ReasonInputError)
				return
			}
		case <-h.live.Closing():
			return
		}
	}
}

func (h *httpSession) isEnded() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ended
}

// Input queues one ordered batch of keystrokes. seq starts at 1 and increments
// by one per batch. A repeat of an already-accepted seq is a no-op success (a
// retry whose first response was lost), so retries are idempotent; a gap is
// ErrSequence; a full queue is ErrBusy and does NOT consume the seq.
func (g *Gateway) Input(owner Owner, sid string, seq uint64, data []byte) error {
	h, err := g.http.lookup(owner, sid)
	if err != nil {
		return err
	}
	if h.isEnded() {
		return ErrSessionClosed
	}
	if len(data) > g.http.cfg.MaxInputBytes {
		return ErrInputTooLarge
	}
	h.inMu.Lock()
	defer h.inMu.Unlock()
	switch {
	case seq == 0:
		return ErrSequence
	case seq <= h.lastSeq:
		return nil
	case seq != h.lastSeq+1:
		return ErrSequence
	}
	if len(data) == 0 {
		h.lastSeq = seq
		return nil
	}
	select {
	case h.inQ <- data:
		h.lastSeq = seq
		return nil
	default:
		return ErrBusy
	}
}

// Resize changes the session's PTY window.
func (g *Gateway) Resize(owner Owner, sid string, cols, rows int) error {
	h, err := g.http.lookup(owner, sid)
	if err != nil {
		return err
	}
	if h.isEnded() {
		return ErrSessionClosed
	}
	if err := h.live.Resize(cols, rows); err != nil {
		return ErrSessionClosed
	}
	return nil
}

// CloseHTTP ends the session (idempotent while the session is still known).
func (g *Gateway) CloseHTTP(owner Owner, sid string) error {
	h, err := g.http.lookup(owner, sid)
	if err != nil {
		return err
	}
	h.live.Close(ReasonClientClosed)
	return nil
}

// Stream is one attached output stream.
type Stream struct {
	h      *httpSession
	reg    *httpRegistry
	gen    uint64
	cancel chan struct{}
	cursor uint64
}

// AttachHTTPStream attaches an output stream at offset since (0 = from the
// start). Only one stream is attached at a time: a new one supersedes the old
// (whose connection may be half-dead without the server knowing yet).
func (g *Gateway) AttachHTTPStream(owner Owner, sid string, since uint64) (*Stream, error) {
	h, err := g.http.lookup(owner, sid)
	if err != nil {
		return nil, err
	}
	if _, head, _ := h.out.offsets(); since > head {
		return nil, ErrBadOffset
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.attached && h.cancel != nil {
		close(h.cancel)
	}
	if h.attaches > 0 {
		g.Metrics.reconnects.Add(1)
	}
	h.gen++
	h.attaches++
	h.attached = true
	c := make(chan struct{})
	h.cancel = c
	return &Stream{h: h, reg: g.http, gen: h.gen, cancel: c, cursor: since}, nil
}

func (st *Stream) detach() {
	h := st.h
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.gen == st.gen {
		h.attached = false
		h.cancel = nil
		h.detachedAt = time.Now()
	}
}

type outputEvent struct {
	Seq  uint64 `json:"seq"`
	Data string `json:"data"`
}

// Serve writes the stream until the session ends, the client goes away, a
// newer stream supersedes this one, or a write cannot complete in time.
func (st *Stream) Serve(w http.ResponseWriter, r *http.Request) {
	defer st.detach()
	cfg := st.reg.cfg
	rc := http.NewResponseController(w)
	// The api's http.Server ReadTimeout would otherwise expire mid-stream and
	// cancel the request context. Bound the read side by the session lifetime
	// instead (every IO keeps a deadline, §9).
	if b := st.reg.g.Bounds(); b.Max > 0 {
		if err := rc.SetReadDeadline(time.Now().Add(b.Max + time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return
		}
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Accel-Buffering", "no")
	hdr.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	send := func(event string, v any) bool {
		b, err := json.Marshal(v)
		if err != nil {
			return false
		}
		if err := rc.SetWriteDeadline(time.Now().Add(cfg.WriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return false
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		return true
	}

	fp, first := st.h.live.HostKey()
	if !send("hostkey", map[string]any{"fingerprint": fp, "first_seen": first}) ||
		!send("connected", map[string]any{"server_version": st.h.live.ServerVersion()}) {
		return
	}
	hb := time.NewTicker(cfg.Heartbeat)
	defer hb.Stop()
	for {
		seq, data, lost, closed, wait, err := st.h.out.read(st.cursor, cfg.ChunkBytes)
		if err != nil {
			return
		}
		if lost > 0 {
			if !send("gap", map[string]any{"lost": lost, "seq": seq}) {
				return
			}
			st.cursor = seq
		}
		if len(data) > 0 {
			if !send("output", outputEvent{Seq: seq, Data: base64.StdEncoding.EncodeToString(data)}) {
				return
			}
			st.cursor = seq + uint64(len(data))
			st.h.out.markSent(st.cursor)
			continue
		}
		if closed {
			st.h.mu.Lock()
			reason := st.h.endReason
			st.h.mu.Unlock()
			send("closed", map[string]any{"reason": reason, "message": ReasonMessage(reason)})
			return
		}
		select {
		case <-wait:
		case <-hb.C:
			if !send("ping", map[string]any{"seq": st.cursor}) {
				return
			}
		case <-st.cancel:
			send("superseded", map[string]any{})
			return
		case <-r.Context().Done():
			return
		}
	}
}
