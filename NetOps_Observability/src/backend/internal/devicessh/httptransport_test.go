// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// httptransport_test.go — the output log and the HTTP streaming transport,
// against the fake SSH device and a real net/http server.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netops/backend/internal/devicessh/sshtest"
)

// ---- outBuffer ------------------------------------------------------------------

func TestOutBufferReadResumeAndGap(t *testing.T) {
	b := newOutBuffer(8, time.Second)
	if _, err := b.Write([]byte("abcdef")); err != nil {
		t.Fatal(err)
	}
	seq, data, lost, closed, _, err := b.read(0, 4)
	if err != nil || seq != 0 || string(data) != "abcd" || lost != 0 || closed {
		t.Fatalf("first read: %d %q %d %v %v", seq, data, lost, closed, err)
	}
	b.markSent(4)
	// Resume from 2 (a stream that dropped after "ab"): nothing is lost.
	if seq, data, _, _, _, _ = b.read(2, 16); seq != 2 || string(data) != "cdef" {
		t.Fatalf("resume: %d %q", seq, data)
	}
	b.markSent(6)
	// Wrap the ring: delivered bytes are evicted to make room.
	if _, err := b.Write([]byte("ghijkl")); err != nil {
		t.Fatal(err)
	}
	base, head, _ := b.offsets()
	if base != 4 || head != 12 {
		t.Fatalf("window [%d,%d), want [4,12)", base, head)
	}
	// A resume from before the window is told what it lost.
	seq, data, lost, _, _, _ = b.read(1, 16)
	if lost != 3 || seq != 4 || string(data) != "efghijkl" {
		t.Fatalf("gap read: seq=%d data=%q lost=%d", seq, data, lost)
	}
	// An offset ahead of the output is refused.
	if _, _, _, _, _, err := b.read(13, 1); !errors.Is(err, ErrBadOffset) {
		t.Fatalf("future offset: %v", err)
	}
	// Caught up: an empty read hands back a wait channel; close wakes it.
	_, data, _, closed, wait, _ := b.read(12, 16)
	if len(data) != 0 || closed || wait == nil {
		t.Fatal("caught-up read should wait")
	}
	b.close()
	select {
	case <-wait:
	case <-time.After(time.Second):
		t.Fatal("close did not wake the waiter")
	}
	if _, _, _, closed, _, _ = b.read(12, 16); !closed {
		t.Fatal("drained + closed should report closed")
	}
}

func TestOutBufferBackpressureThenSlowClient(t *testing.T) {
	b := newOutBuffer(4, 150*time.Millisecond)
	// Undelivered bytes are never evicted: the writer blocks once 4 are pending.
	done := make(chan error, 1)
	go func() {
		_, err := b.Write([]byte("abcdef"))
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, head, _ := b.offsets(); head != 4 {
		t.Fatalf("head %d while blocked, want 4", head)
	}
	// Delivering frees room: the writer completes.
	b.markSent(4)
	if err := <-done; err != nil {
		t.Fatalf("writer after room was freed: %v", err)
	}
	// Nobody reads: the stall bound turns blocking into ErrSlowClient.
	if _, err := b.Write([]byte("0123456789")); !errors.Is(err, ErrSlowClient) {
		t.Fatalf("stalled writer: %v", err)
	}
	// close releases a blocked writer as client-gone.
	go func() {
		_, err := b.Write([]byte("zz"))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	b.close()
	if err := <-done; !errors.Is(err, ErrClientGone) {
		t.Fatalf("writer released by close: %v", err)
	}
}

// ---- the HTTP transport ----------------------------------------------------------

// sseEvent is one parsed server-sent event.
type sseEvent struct {
	Event string
	Data  map[string]any
}

type sseClient struct {
	resp *http.Response
	ch   chan sseEvent
}

func openStream(t *testing.T, url, sid string, since uint64) *sseClient {
	t.Helper()
	req, err := http.NewRequest("GET", url+"/stream?since="+strconv.FormatUint(since, 10), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(HeaderSession, sid)
	req.Header.Set("X-Test-User", "op")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		t.Fatalf("stream status %d", resp.StatusCode)
	}
	for k, want := range map[string]string{"Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Accel-Buffering": "no"} {
		if got := resp.Header.Get(k); got != want {
			t.Fatalf("stream header %s = %q, want %q", k, got, want)
		}
	}
	c := &sseClient{resp: resp, ch: make(chan sseEvent, 1024)}
	go func() {
		defer close(c.ch)
		r := bufio.NewReader(resp.Body)
		var ev sseEvent
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(line, "event: "):
				ev.Event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				_ = json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev.Data)
			case line == "":
				c.ch <- ev
				ev = sseEvent{}
			}
		}
	}()
	t.Cleanup(func() { resp.Body.Close() })
	return c
}

// until reads events until pred matches (returning that event) or times out.
// Output events are accumulated into out.
func (c *sseClient) until(t *testing.T, out *strings.Builder, pred func(sseEvent) bool) sseEvent {
	t.Helper()
	// A predicate about accumulated output may already hold.
	if pred(sseEvent{}) {
		return sseEvent{}
	}
	timeout := time.After(15 * time.Second)
	for {
		select {
		case ev, ok := <-c.ch:
			if !ok {
				t.Fatal("stream ended before the expected event")
			}
			if ev.Event == "output" && out != nil {
				b, _ := base64.StdEncoding.DecodeString(ev.Data["data"].(string))
				out.Write(b)
			}
			if pred(ev) {
				return ev
			}
		case <-timeout:
			t.Fatal("timed out waiting for a stream event")
		}
	}
}

// httpHarness mounts the core's HTTP surface the way device_ssh.go does (minus
// the authorization, which the root package tests), with the caller named by
// the X-Test-User header.
func httpHarness(t *testing.T, g *Gateway, readTimeout time.Duration) *httptest.Server {
	t.Helper()
	owner := func(r *http.Request) Owner {
		return Owner{Tenant: "acme", User: r.Header.Get("X-Test-User"), DeviceID: "dev-1"}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/s/stream", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
		st, err := g.AttachHTTPStream(owner(r), r.Header.Get(HeaderSession), since)
		if err != nil {
			http.Error(w, err.Error(), 404)
			return
		}
		st.Serve(w, r)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ReadTimeout = readTimeout
	srv.Config.WriteTimeout = readTimeout // the api sets both; the stream must outlive each
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func openHTTP(t *testing.T, g *Gateway, user string) (Created, Owner) {
	t.Helper()
	c, o, _ := openHTTPDev(t, g, user)
	return c, o
}

func openHTTPDev(t *testing.T, g *Gateway, user string) (Created, Owner, *sshtest.Server) {
	t.Helper()
	dev := startDevice(t)
	o := Owner{Tenant: "acme", User: user, DeviceID: "dev-1"}
	c, err := g.CreateHTTP(context.Background(), CreateParams{Owner: o, Address: dev.Host, Creds: creds(dev, "good-pass"), Fallback: FallbackWSError})
	if err != nil {
		t.Fatal(err)
	}
	return c, o, dev
}

func TestHTTPTransportEndToEnd(t *testing.T) {
	hooks := &recHooks{}
	g := testGateway(hooks, nil)
	// A 1 s server Read/WriteTimeout: the stream must outlive both (the read one
	// would cancel the request context mid-stream if the handler did not lift
	// the read deadline; the write one is extended on every write).
	srv := httpHarness(t, g, time.Second)
	c, o := openHTTP(t, g, "op")
	if len(c.SessionID) != 22 || c.HostFingerprint == "" || !c.HostFirstSeen || c.HeartbeatSeconds != 15 {
		t.Fatalf("created %+v", c)
	}
	if g.Metrics.Fallbacks(FallbackWSError) != 1 || g.Metrics.Sessions(TransportHTTPStream) != 1 {
		t.Fatal("fallback / open session not counted")
	}
	st := openStream(t, srv.URL+"/s", c.SessionID, 0)
	var out strings.Builder
	hk := st.until(t, nil, func(e sseEvent) bool { return e.Event == "hostkey" })
	if hk.Data["fingerprint"] != c.HostFingerprint {
		t.Fatalf("hostkey event %+v", hk.Data)
	}
	st.until(t, nil, func(e sseEvent) bool { return e.Event == "connected" })
	st.until(t, &out, func(sseEvent) bool { return strings.Contains(out.String(), "fake-device# ") })

	time.Sleep(1500 * time.Millisecond) // past the server ReadTimeout
	for i, chunk := range []string{"sh", "ow ", "ver\r"} {
		if err := g.Input(o, c.SessionID, uint64(i+1), []byte(chunk)); err != nil {
			t.Fatalf("input %d: %v", i+1, err)
		}
	}
	st.until(t, &out, func(sseEvent) bool { return strings.Contains(out.String(), "show ver\r") })

	if err := g.Resize(o, c.SessionID, 150, 45); err != nil {
		t.Fatal(err)
	}
	if err := g.CloseHTTP(o, c.SessionID); err != nil {
		t.Fatal(err)
	}
	cl := st.until(t, &out, func(e sseEvent) bool { return e.Event == "closed" })
	if cl.Data["reason"] != ReasonClientClosed {
		t.Fatalf("closed event %+v", cl.Data)
	}
	waitFor(t, "audit close", func() bool {
		ev := hooks.all()
		return len(ev) == 2 && ev[1].kind == "close" && ev[1].info.Transport == TransportHTTPStream && ev[1].bytesIn == int64(len("show ver\r"))
	})
	if g.Metrics.Sessions(TransportHTTPStream) != 0 || g.Limiter.InUse() != 0 {
		t.Fatal("closed session still counted")
	}
	// Ended: input is refused as gone, not silently dropped.
	if err := g.Input(o, c.SessionID, 4, []byte("x")); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("input after close: %v", err)
	}
}

func TestHTTPTransportSessionIsBoundToItsOwner(t *testing.T) {
	g := testGateway(&recHooks{}, nil)
	c, o := openHTTP(t, g, "op")
	others := []Owner{
		{Tenant: "acme", User: "someone-else", DeviceID: "dev-1"},
		{Tenant: "beta", User: "op", DeviceID: "dev-1"},
		{Tenant: "acme", User: "op", DeviceID: "dev-2"},
	}
	for _, x := range others {
		if _, err := g.AttachHTTPStream(x, c.SessionID, 0); !errors.Is(err, ErrNotFound) {
			t.Errorf("%+v attach: %v", x, err)
		}
		if err := g.Input(x, c.SessionID, 1, []byte("x")); !errors.Is(err, ErrNotFound) {
			t.Errorf("%+v input: %v", x, err)
		}
		if err := g.Resize(x, c.SessionID, 80, 24); !errors.Is(err, ErrNotFound) {
			t.Errorf("%+v resize: %v", x, err)
		}
		if err := g.CloseHTTP(x, c.SessionID); !errors.Is(err, ErrNotFound) {
			t.Errorf("%+v close: %v", x, err)
		}
	}
	for _, bad := range []string{"", "nope", strings.Repeat("a", 200)} {
		if err := g.Input(o, bad, 1, nil); !errors.Is(err, ErrNotFound) {
			t.Errorf("sid %q: %v", bad, err)
		}
	}
	_ = g.CloseHTTP(o, c.SessionID)
}

func TestHTTPTransportInputOrdering(t *testing.T) {
	g := testGateway(&recHooks{}, nil)
	c, o := openHTTP(t, g, "op")
	defer func() { _ = g.CloseHTTP(o, c.SessionID) }()
	if err := g.Input(o, c.SessionID, 0, []byte("x")); !errors.Is(err, ErrSequence) {
		t.Fatalf("seq 0: %v", err)
	}
	if err := g.Input(o, c.SessionID, 2, []byte("x")); !errors.Is(err, ErrSequence) {
		t.Fatalf("gap: %v", err)
	}
	if err := g.Input(o, c.SessionID, 1, []byte("a")); err != nil {
		t.Fatal(err)
	}
	// A retry of an accepted batch is an idempotent success, not a duplicate.
	if err := g.Input(o, c.SessionID, 1, []byte("a")); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if err := g.Input(o, c.SessionID, 2, []byte(strings.Repeat("x", 32<<10+1))); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("oversize: %v", err)
	}
}

func TestHTTPTransportInputQueueIsBounded(t *testing.T) {
	g := testGateway(&recHooks{}, nil)
	g.http.cfg.InputQueue = 1
	c, o, dev := openHTTPDev(t, g, "op")
	defer func() { _ = g.CloseHTTP(o, c.SessionID) }()
	h, _ := g.http.lookup(o, c.SessionID)
	// Stall the device-side writer (it serializes on the session's input lock),
	// so the pump holds batch 1 and the one-slot queue fills with batch 2.
	h.live.Session.inMu.Lock()
	if err := g.Input(o, c.SessionID, 1, []byte("a")); err != nil {
		h.live.Session.inMu.Unlock()
		t.Fatal(err)
	}
	waitFor(t, "the pump to take batch 1", func() bool { return len(h.inQ) == 0 })
	if err := g.Input(o, c.SessionID, 2, []byte("b")); err != nil {
		h.live.Session.inMu.Unlock()
		t.Fatal(err)
	}
	err := g.Input(o, c.SessionID, 3, []byte("c"))
	h.inMu.Lock()
	last := h.lastSeq
	h.inMu.Unlock()
	h.live.Session.inMu.Unlock()
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("full queue: %v", err)
	}
	if last != 2 {
		t.Fatalf("a refused batch consumed its sequence number: last=%d", last)
	}
	// Once the device catches up the same batch is accepted, in order.
	waitFor(t, "batch 3 to be accepted", func() bool { return g.Input(o, c.SessionID, 3, []byte("c")) == nil })
	waitFor(t, "ordered delivery", func() bool { return strings.Contains(dev.Input(), "abc") })
}

func TestHTTPTransportStreamResumeAndSupersede(t *testing.T) {
	g := testGateway(&recHooks{}, nil)
	srv := httpHarness(t, g, 0)
	c, o := openHTTP(t, g, "op")
	defer func() { _ = g.CloseHTTP(o, c.SessionID) }()
	first := openStream(t, srv.URL+"/s", c.SessionID, 0)
	var out1 strings.Builder
	first.until(t, &out1, func(sseEvent) bool { return strings.Contains(out1.String(), "fake-device# ") })
	if err := g.Input(o, c.SessionID, 1, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	first.until(t, &out1, func(sseEvent) bool { return strings.Contains(out1.String(), "abc") })

	// A second stream resuming from offset 3 supersedes the first and replays
	// everything after it — including bytes the first stream already saw.
	second := openStream(t, srv.URL+"/s", c.SessionID, 3)
	first.until(t, nil, func(e sseEvent) bool { return e.Event == "superseded" })
	var out2 strings.Builder
	ev := second.until(t, &out2, func(e sseEvent) bool { return e.Event == "output" })
	if ev.Data["seq"].(float64) != 3 {
		t.Fatalf("resumed at %v, want 3", ev.Data["seq"])
	}
	second.until(t, &out2, func(sseEvent) bool { return strings.Contains(out2.String(), "abc") })
	if strings.Contains(out2.String(), "fak") {
		t.Fatalf("resume replayed bytes before since: %q", out2.String())
	}
	if g.Metrics.Reconnects() != 1 {
		t.Fatalf("reconnects %d, want 1", g.Metrics.Reconnects())
	}
	// A future offset is refused before any stream starts.
	if _, err := g.AttachHTTPStream(o, c.SessionID, 1<<40); !errors.Is(err, ErrBadOffset) {
		t.Fatalf("future since: %v", err)
	}
}

func TestHTTPTransportHeartbeat(t *testing.T) {
	g := testGateway(&recHooks{}, nil)
	g.http.cfg.Heartbeat = 100 * time.Millisecond
	srv := httpHarness(t, g, 0)
	c, o := openHTTP(t, g, "op")
	defer func() { _ = g.CloseHTTP(o, c.SessionID) }()
	st := openStream(t, srv.URL+"/s", c.SessionID, 0)
	st.until(t, nil, func(e sseEvent) bool { return e.Event == "ping" })
}

func TestHTTPTransportDetachedSessionCloses(t *testing.T) {
	hooks := &recHooks{}
	g := testGateway(hooks, nil)
	g.http.cfg.DetachGrace = 200 * time.Millisecond
	_, _ = openHTTP(t, g, "op")
	waitFor(t, "the detached session to close", func() bool { return g.Metrics.Closed(ReasonDetached) == 1 })
	if g.Limiter.InUse() != 0 {
		t.Fatal("slot not released")
	}
}

func TestHTTPTransportSlowReaderIsClosedNotBuffered(t *testing.T) {
	g := testGateway(&recHooks{}, nil)
	g.http.cfg.BufferBytes = 64 << 10
	g.http.cfg.Stall = 300 * time.Millisecond
	g.http.cfg.DetachGrace = time.Minute
	srv := httpHarness(t, g, 0)
	c, o, dev := openHTTPDev(t, g, "op")
	dev.FloodBytes = 256 << 20 // well past any loopback socket buffering
	// Attach a stream and then never read it: the transport cannot deliver, the
	// device's flood fills the 64 KiB buffer, and the session closes as
	// slow_client instead of buffering without bound.
	req, _ := http.NewRequest("GET", srv.URL+"/s/stream", nil)
	req.Header.Set(HeaderSession, c.SessionID)
	req.Header.Set("X-Test-User", "op")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := g.Input(o, c.SessionID, 1, []byte("flood\r")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "slow_client close", func() bool { return g.Metrics.Closed(ReasonSlowClient) == 1 })
	h, err := g.http.lookup(o, c.SessionID)
	if err == nil {
		if base, head, _ := h.out.offsets(); head-base > 64<<10 {
			t.Fatalf("buffer grew past its cap: %d", head-base)
		}
	}
}

func TestHTTPTransportFeatureSwitchClosesSessions(t *testing.T) {
	var on atomic.Bool
	on.Store(true)
	g := testGateway(&recHooks{}, &on)
	srv := httpHarness(t, g, 0)
	c, _ := openHTTP(t, g, "op")
	st := openStream(t, srv.URL+"/s", c.SessionID, 0)
	st.until(t, nil, func(e sseEvent) bool { return e.Event == "connected" })
	on.Store(false)
	ev := st.until(t, nil, func(e sseEvent) bool { return e.Event == "closed" })
	if ev.Data["reason"] != ReasonFeatureOff || !strings.Contains(ev.Data["message"].(string), "turned off") {
		t.Fatalf("closed %+v", ev.Data)
	}
}

func TestHTTPTransportEndedSessionIsForgottenAfterLinger(t *testing.T) {
	g := testGateway(&recHooks{}, nil)
	g.http.cfg.Linger = 100 * time.Millisecond
	c, o := openHTTP(t, g, "op")
	_ = g.CloseHTTP(o, c.SessionID)
	waitFor(t, "the session to be forgotten", func() bool { return g.HTTPSessions() == 0 })
	if err := g.CloseHTTP(o, c.SessionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after linger: %v", err)
	}
}
