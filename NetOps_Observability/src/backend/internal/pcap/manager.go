// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/vendorprofile"
)

// manager.go — the capture runtime and the GUARDRAILS.
//
// Every bound the design calls non-negotiable is enforced HERE, before the
// gateway is touched, and again on the way back:
//
//	duration  <= MaxDurationSeconds   (60 s)
//	packets   <= MaxPackets           (10 000)
//	bytes     <= MaxBytes             (25 MiB, enforced by the fetch itself)
//	captures  == at most ONE per device at a time (409)
//
// A breach is a 400 naming the bound, not a silent clamp: an operator who asked
// for a 10-minute capture must be told they cannot have one, because a silently
// shortened capture is a capture that missed the event they were chasing.
//
// Cleanup is unconditional. Whatever happens — success, fetch failure, panic in
// a caller's audit sink — the stop and cleanup commands run, so a capture point
// is never left configured on a production interface (the design's top risk).

// Gate is the permission a route needs. This package states WHAT; the integrator
// maps it to the RBAC model.
type Gate int

const (
	// GateRead is per-tenant operator READ access (list/status).
	GateRead Gate = iota
	// GateWrite is the privileged action: start, download (a reveal of payload)
	// and delete.
	GateWrite
)

// Principal is the caller's already-authorized scope.
//
// It carries the OPERATOR-VISIBILITY restriction as well as the tenant, because
// a packet capture is real frames off a customer's production interface and the
// platform owner's cross-tenant reach is not automatically a right to read them.
// The composition root resolves the restriction (it owns the tenant store); this
// package only obeys it, the same way it only obeys the tenant it is handed.
type Principal struct {
	Tenant  string
	Cross   bool
	Subject string
	// Session is the caller's browser session; empty for an API key.
	Session string

	// Deny short-circuits the whole subtree to NOTHING. It is set when the
	// caller is the platform operator scoped INTO a tenant whose
	// operator-visibility restriction is in force. A denied principal sees no
	// device here, so it lists no capture, reads no status and streams no
	// packet — the same answer logs, flows, metrics, igpmon and the BMP feed
	// give.
	Deny bool

	// ExcludeTenants are tenant ids whose devices must be filtered OUT of a
	// cross-tenant (Global) view. It is normally empty; it is non-empty only for
	// the platform operator while some tenant is restricted.
	ExcludeTenants []string
}

// Admits reports whether this principal may see captures owned by `owner`. It is
// the ONE rule the HTTP surface asks, and it is default-closed: the compliance
// restriction first, then the tenant boundary.
//
// The restriction is checked on the scoped path too, not only the cross one: the
// caller that resolves it never populates ExcludeTenants for a scoped read, so
// asking both costs nothing and cannot be forgotten.
func (p Principal) Admits(owner string) bool {
	if p.Deny {
		return false
	}
	if p.excluded(owner) {
		return false
	}
	return visible(p.Tenant, p.Cross, owner)
}

// excluded reports whether `owner` is hidden from this principal by the
// operator-visibility restriction. Case-insensitive, because a tenant id is an
// opaque handle and the two sides of this comparison are minted by different
// stores.
func (p Principal) excluded(owner string) bool {
	if len(p.ExcludeTenants) == 0 {
		return false
	}
	want := NormTenant(owner)
	for _, id := range p.ExcludeTenants {
		if NormTenant(id) == want {
			return true
		}
	}
	return false
}

// Gateway runs commands on a device and fetches a file back. Injecting it is
// what lets the whole capture path be tested with no network, and what keeps
// this package from holding ambient authority to reach devices (§5).
type Gateway interface {
	// Exec runs ONE command from the closed table and returns its stdout,
	// bounded by maxBytes.
	// A command that ran to its end but reported a failure is ErrCommandStatus,
	// WITH the output.
	Exec(ctx context.Context, dev Device, command string, maxBytes int64) (string, error)
	// ExecFor runs a command that does not end by itself, and stops it with
	// Ctrl-C after limit. 0 is no limit: the command ends by itself, but the CLI
	// answers only at a prompt.
	ExecFor(ctx context.Context, dev Device, command string, limit time.Duration, maxBytes int64) (string, error)
	// Fetch retrieves a file from the device, bounded by maxBytes. A file larger
	// than the bound is ErrTooLarge — never a truncated pcap, which would look
	// like a valid short capture.
	Fetch(ctx context.Context, dev Device, remotePath string, maxBytes int64) ([]byte, error)
}

// SavedLogin is asked only when the user typed no login. A typed one is never
// replaced, not even when the device refuses it: the device's own log would then
// name somebody else.
type SavedLogin interface {
	// Name is the username a capture by p on dev would use, and whose login that
	// is (LoginSaved or LoginSession). ok=false means ask.
	Name(p Principal, dev Device) (username, source string, ok bool)
	// Open returns the login. ok=false means ask.
	Open(p Principal, dev Device) (login Credential, source string, ok bool, err error)
	// Keeps reports whether a login p types for dev is kept for the session.
	Keeps(p Principal, dev Device) bool
	// SignedIn reports the device's answer to a login, err nil when it was
	// accepted. It is called once for each connection that was tried.
	SignedIn(p Principal, dev Device, login Credential, source string, err error)
}

// Connector opens the one connection a whole capture runs on, with the login
// the user typed for it.
type Connector interface {
	// answered, when not nil, is told how the device answered the login.
	Hold(login Credential, answered func(err error)) HeldGateway
}

// HeldGateway is a Gateway for one capture on one device, used by one goroutine.
type HeldGateway interface {
	Gateway
	// Close ends the connection. Safe to call more than once.
	Close()
}

// StartRequest is the operator's ask, BEFORE validation.
type StartRequest struct {
	Interface   string
	DurationSec int
	MaxPackets  int
	Filter      string
	// Login is used for this capture only, and never recorded.
	Login Credential
	// LoginSource is whose login that is: LoginTyped, LoginSaved or LoginSession.
	LoginSource string
}

// Deps are the module's injected collaborators (§5). Every field is REQUIRED
// unless its comment says otherwise; New refuses an incomplete Deps rather than
// returning a manager that silently captures nothing.
type Deps struct {
	// Now is the clock (tests pin it). Required.
	Now func() time.Time
	// LookupDevice resolves one device id. It returns the device and its owning
	// tenant; ok=false means "no such device", which the handler renders as 404
	// for a foreign id too. Required.
	LookupDevice func(deviceID string) (Device, bool)
	// SavedLogin is the account a workspace chose for its captures. Optional: nil
	// means every capture asks for the user's own login.
	SavedLogin SavedLogin
	// Gateway runs the capture commands. Required.
	Gateway Connector
	// Commands is the per-vendor command table. Required.
	Commands CommandTable
	// Sealer is the platform sealing mechanism. Required.
	Sealer Sealer
	// Blobs is the sealed blob store. Required.
	Blobs BlobStore
	// Store is the capture metadata register. Required.
	Store Store
	// Metrics is the Prometheus surface. Optional (nil = no counters).
	Metrics *Metrics
	// Authz resolves the caller for the HTTP surface. Required.
	Authz func(w http.ResponseWriter, r *http.Request, gate Gate) (Principal, bool)
	// Audit records an API action. This module always passes "sensitive" on a
	// start, a fetch and a download: a PCAP reveal is never anonymous. Optional
	// but expected.
	Audit func(r *http.Request, tenant, action string, detail map[string]any)
	// AuditRuntime records an act with NO request behind it — the moment the
	// capture bytes actually leave the device and land sealed in the store. It
	// is a SEPARATE sink because there is no principal to borrow: the actor is
	// the capture's own recorded operator plus the worker identity, and pinning
	// "payload moved off this device at this instant" is exactly the audit
	// question a capture has to be able to answer. Optional.
	AuditRuntime func(tenant, deviceID, action string, detail map[string]any)
	// WriteJSON / WriteError are the platform's response writers. Required.
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	// LogWarn / LogError are the structured loggers (§10). Required.
	LogWarn  func(msg string, fields map[string]any)
	LogError func(msg string, fields map[string]any)
	// Scrub sanitizes an untrusted string before it reaches a log, an audit
	// detail or a stored error (§8 log hygiene). Required.
	Scrub func(string) string
	// Keep is per-device retention; clamped to [MinKeep, MaxKeep].
	Keep int
	// Run executes the capture body. Optional: nil runs it in a goroutine, which
	// is what production wants; tests inject a synchronous runner so a capture
	// completes before the assertion.
	Run func(fn func())
}

func (d Deps) validate() error {
	missing := make([]string, 0, 8)
	check := func(name string, ok bool) {
		if !ok {
			missing = append(missing, name)
		}
	}
	check("Now", d.Now != nil)
	check("LookupDevice", d.LookupDevice != nil)
	check("Gateway", d.Gateway != nil)
	check("Commands", d.Commands != nil)
	check("Sealer", d.Sealer != nil)
	check("Blobs", d.Blobs != nil)
	check("Store", d.Store != nil)
	check("Authz", d.Authz != nil)
	check("WriteJSON", d.WriteJSON != nil)
	check("WriteError", d.WriteError != nil)
	check("LogWarn", d.LogWarn != nil)
	check("LogError", d.LogError != nil)
	check("Scrub", d.Scrub != nil)
	if len(missing) > 0 {
		return fmt.Errorf("pcap: Deps missing required fields: %s", strings.Join(missing, ", "))
	}
	return nil
}

// Manager is the module runtime.
type Manager struct {
	deps Deps
	keep int

	// inflight is the per-DEVICE claim set the 409 reads. One capture per device
	// at a time: two capture points racing on one interface is precisely the
	// device impact the design's top risk describes, and the store's ActiveFor
	// is the durable half of the same gate.
	flightMu sync.Mutex
	inflight map[string]string // device id → capture id
}

// New builds a Manager over the injected Deps, failing CLOSED on an incomplete
// Deps and on a dormant sealing provider (§8: this module refuses to run at all
// rather than write packet payload to disk in cleartext).
func New(d Deps) (*Manager, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	if !d.Sealer.Active() {
		return nil, errors.New("pcap: the platform sealing provider is dormant (SEAL_PROVIDER unset) — " +
			"refusing to store packet captures in cleartext; enable sealing or leave FEATURE_PACKET_CAPTURE off")
	}
	return &Manager{deps: d, keep: ClampKeep(d.Keep), inflight: map[string]string{}}, nil
}

// Metrics exposes the counter set for the /metrics writer.
func (m *Manager) Metrics() *Metrics {
	if m == nil {
		return nil
	}
	return m.deps.Metrics
}

// ── guardrails ──────────────────────────────────────────────────────────────

// Bounds is the validated, clamped-and-checked capture request. Producing one is
// the ONLY way to reach the device: every field has been proved, so nothing
// downstream re-derives a bound from caller input.
type Bounds struct {
	Interface   string
	Filter      string
	DurationSec int
	MaxPackets  int
	MaxBytes    int64
}

// CheckBounds validates a start request. It returns a 400-worthy error naming
// the bound that was breached — never a silent clamp (see the file header).
func CheckBounds(req StartRequest) (Bounds, error) {
	iface, err := ValidateInterface(req.Interface)
	if err != nil {
		return Bounds{}, err
	}
	dur := req.DurationSec
	if dur == 0 {
		dur = DefaultDurationSeconds
	}
	if dur < 1 {
		return Bounds{}, errors.New("duration_s must be at least 1 second")
	}
	if dur > MaxDurationSeconds {
		return Bounds{}, fmt.Errorf("duration_s must be %d seconds or less (a packet capture is a bounded, "+
			"privileged action on a production device — there is no unbounded capture)", MaxDurationSeconds)
	}
	pkts := req.MaxPackets
	if pkts == 0 {
		pkts = DefaultPackets
	}
	if pkts < 1 {
		return Bounds{}, errors.New("max_packets must be at least 1")
	}
	if pkts > MaxPackets {
		return Bounds{}, fmt.Errorf("max_packets must be %d or less", MaxPackets)
	}
	filter, err := ValidateFilter(req.Filter)
	if err != nil {
		return Bounds{}, err
	}
	return Bounds{
		Interface: iface, Filter: filter,
		DurationSec: dur, MaxPackets: pkts, MaxBytes: MaxBytes,
	}, nil
}

// ── the capture lifecycle ───────────────────────────────────────────────────

// mintID returns a 32-hex capture id. It is the ONLY source of capture ids: a
// caller-supplied id would become a filesystem path and a device file name.
func mintID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("pcap: capture id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Start validates, claims the device, records the RUNNING row and launches the
// capture body. It returns the accepted row (202) or an error the handler maps.
func (m *Manager) Start(ctx context.Context, p Principal, dev Device, req StartRequest, actor string) (Capture, error) {
	if m == nil {
		return Capture{}, ErrDisabled
	}
	bounds, err := CheckBounds(req)
	if err != nil {
		m.deps.Metrics.RecordRun(OutcomeRefused)
		return Capture{}, err
	}
	if dev.Address == "" {
		m.deps.Metrics.RecordRun(OutcomeRefused)
		return Capture{}, ErrNoAddress
	}
	// Refuse an unknown platform, and a filter the platform cannot express,
	// BEFORE anything touches the device — the operator gets the honest reason.
	key, supportsFilter, ok := m.deps.Commands.Supports(dev.Platform())
	if !ok {
		m.deps.Metrics.RecordRun(OutcomeRefused)
		return Capture{}, ErrNoPlatform
	}
	if bounds.Filter != "" && !supportsFilter {
		m.deps.Metrics.RecordRun(OutcomeRefused)
		return Capture{}, ErrFilterUnsupported
	}

	if err := req.Login.check(); err != nil {
		m.deps.Metrics.RecordRun(OutcomeRefused)
		return Capture{}, err
	}

	owner := NormTenant(dev.TenantID)
	// Durable half of the one-at-a-time gate. It is DEFAULT-CLOSED: a store read
	// that fails does not get to quietly disable the gate (§3 zero trust, §10 no
	// silent failures). A capture is a privileged, payload-revealing action on a
	// production device, and the failure mode of an unanswered ActiveFor is a
	// SECOND capture point on an interface that already has one — the design's
	// top operational risk. The write that follows would have failed anyway, so
	// refusing here costs nothing and refuses honestly.
	running, found, aerr := m.deps.Store.ActiveFor(ctx, p.Tenant, p.Cross, dev.ID)
	if aerr != nil {
		m.deps.LogError("packet capture in-flight check failed", map[string]any{
			"device": dev.ID, "error": m.deps.Scrub(aerr.Error())})
		m.deps.Metrics.RecordRun(OutcomeFailed)
		return Capture{}, fmt.Errorf("%w: %w", ErrStore, aerr)
	}
	if found && running.ExpiresAt.After(m.deps.Now()) {
		m.deps.Metrics.RecordRun(OutcomeInFlight)
		return Capture{}, ErrInFlight
	}
	id, err := mintID()
	if err != nil {
		return Capture{}, err
	}
	if _, err := m.deps.Commands.For(dev.Platform(), commandRequest(id, bounds)); errors.Is(err, ErrInterfaceUnsupported) {
		m.deps.Metrics.RecordRun(OutcomeRefused)
		return Capture{}, err
	}
	// In-process half. It is claimed AFTER the durable check and released by the
	// capture body on every exit path.
	if !m.claim(dev.ID, id) {
		m.deps.Metrics.RecordRun(OutcomeInFlight)
		return Capture{}, ErrInFlight
	}

	now := m.deps.Now()
	rec := Capture{
		TenantID: owner, DeviceID: dev.ID, ID: id,
		Interface: bounds.Interface, Filter: bounds.Filter,
		DurationSec: bounds.DurationSec, MaxPackets: bounds.MaxPackets,
		StartedAt: now,
		ExpiresAt: now.Add(time.Duration(bounds.DurationSec)*time.Second + StopGrace),
		Status:    StatusRunning, Actor: actor, Platform: key,
	}
	if err := m.deps.Store.Put(ctx, p.Tenant, p.Cross, rec); err != nil {
		m.release(dev.ID)
		m.deps.LogError("packet capture row could not be recorded", map[string]any{
			"device": dev.ID, "capture": rec.ID, "error": m.deps.Scrub(err.Error())})
		m.deps.Metrics.RecordRun(OutcomeFailed)
		// An infrastructure failure, not a guardrail breach: the sentinel is what
		// keeps the driver's own message off the wire (see ErrStore).
		return Capture{}, fmt.Errorf("%w: %w", ErrStore, err)
	}
	m.deps.Metrics.SetActive(1)

	scope := Principal{Tenant: owner, Cross: false, Subject: p.Subject}
	var answered func(error)
	if saved := m.deps.SavedLogin; saved != nil {
		answered = func(err error) { saved.SignedIn(p, dev, req.Login, req.LoginSource, err) }
	}
	body := func() { m.run(scope, dev, rec, bounds, req.Login, answered) }
	if m.deps.Run != nil {
		m.deps.Run(body)
	} else {
		go body()
	}
	return rec, nil
}

func commandRequest(id string, b Bounds) CommandRequest {
	return CommandRequest{
		Interface: b.Interface, File: captureFileName(id),
		DurationSec: b.DurationSec, MaxPackets: b.MaxPackets,
		MaxBytes: b.MaxBytes, Filter: b.Filter, Name: captureName(id),
	}
}

func (m *Manager) claim(deviceID, captureID string) bool {
	m.flightMu.Lock()
	defer m.flightMu.Unlock()
	if _, busy := m.inflight[deviceID]; busy {
		return false
	}
	m.inflight[deviceID] = captureID
	return true
}

func (m *Manager) release(deviceID string) {
	m.flightMu.Lock()
	defer m.flightMu.Unlock()
	delete(m.inflight, deviceID)
}

// run is the capture body: start → wait the bound → stop → fetch → seal → store,
// with cleanup on EVERY exit path. It never returns an error to a caller (there
// is none by then); every failure is stored on the row and counted.
func (m *Manager) run(scope Principal, dev Device, rec Capture, bounds Bounds, login Credential, answered func(error)) {
	defer m.release(dev.ID)
	defer m.deps.Metrics.SetActive(-1)

	// The whole body is bounded: the requested duration, the stop grace and a
	// fetch window. A device that never answers cannot hold this goroutine (§9).
	window := time.Duration(bounds.DurationSec) * time.Second
	req := commandRequest(rec.ID, bounds)
	set, err := m.deps.Commands.For(dev.Platform(), req)
	total := window + StopGrace + 2*StopGrace
	if set.RemotePath == "" { // the packets come as text
		total += DumpTime
	}
	ctx, cancel := context.WithTimeout(context.Background(), total)
	defer cancel()
	if err != nil {
		m.fail(ctx, scope, rec, err)
		return
	}
	gw := m.deps.Gateway.Hold(login, answered)
	defer gw.Close()
	if set.VPNCmd != "" {
		if req.VPN, err = readVPN(ctx, gw, dev, set.VPNCmd, req.Interface); err == nil {
			set, err = m.deps.Commands.For(dev.Platform(), req)
		}
		if err != nil {
			m.fail(ctx, scope, rec, err)
			return
		}
	}
	rec.RemotePath = set.RemotePath

	// Cleanup is unconditional and is the last thing the device is told — a
	// capture point left configured on a production interface is the design's top
	// operational risk.
	defer m.cleanup(gw, dev, set)

	out, err := start(ctx, gw, dev, set, window)
	if err != nil {
		m.fail(ctx, scope, rec, fmt.Errorf("capture start failed: %w", err))
		return
	}
	for _, cmd := range set.Stop {
		if _, err := gw.Exec(ctx, dev, cmd, MaxControlOutputBytes); err != nil {
			// A stop that failed is worth a WARN but not a failed capture: the
			// device may have already stopped on its own bound, and the cleanup
			// deferred above still runs.
			m.deps.LogWarn("packet capture stop command failed", map[string]any{
				"device": dev.ID, "capture": rec.ID, "error": m.deps.Scrub(err.Error())})
		}
	}

	raw, packets, err := collect(ctx, gw, dev, set, out, rec.StartedAt, bounds.MaxBytes)
	if err != nil {
		if said := lastLine(out); said != "" && set.Output == "" {
			// Without this the operator sees "no such file" and not the reason.
			err = fmt.Errorf("%w; the capture command answered: %s", err, said)
		}
		m.fail(ctx, scope, rec, fmt.Errorf("capture fetch failed: %w", err))
		return
	}
	if int64(len(raw)) > bounds.MaxBytes {
		// Belt-and-braces: a gateway that ignored its bound must not be able to
		// put an oversized blob in the store.
		m.fail(ctx, scope, rec, ErrTooLarge)
		return
	}
	sealed, err := m.deps.Sealer.Seal(NormTenant(rec.TenantID), BlobField(dev.ID, rec.ID), string(raw))
	if err != nil {
		m.fail(ctx, scope, rec, fmt.Errorf("capture could not be sealed: %w", err))
		return
	}
	ref, err := m.deps.Blobs.Put(NormTenant(rec.TenantID), dev.ID, rec.ID, sealed)
	if err != nil {
		m.fail(ctx, scope, rec, fmt.Errorf("capture could not be stored: %w", err))
		return
	}

	ended := m.deps.Now()
	rec.EndedAt = &ended
	rec.Status = StatusStored
	rec.Bytes = int64(len(raw))
	rec.Packets = packets
	rec.BlobRef = ref
	// TERMINAL WRITE: its own context, never the capture's. See terminalCtx.
	// The sealed blob is already on disk here, and the failure branch below
	// deletes it, so inheriting the device bound did not merely lose metadata —
	// a capture that timed out one second before its bytes landed was thrown
	// away.
	writeCtx, writeCancel := terminalCtx(ctx)
	defer writeCancel()
	if err := m.deps.Store.Put(writeCtx, scope.Tenant, scope.Cross, rec); err != nil {
		m.deps.LogError("packet capture stored but its row could not be written", map[string]any{
			"device": dev.ID, "capture": rec.ID, "error": m.deps.Scrub(err.Error())})
		// The blob would otherwise be unreferenced; remove it rather than leak
		// sealed payload nothing can ever reach or delete.
		if derr := m.deps.Blobs.Delete(ref); derr != nil {
			m.deps.LogError("orphaned capture blob could not be removed", map[string]any{
				"device": dev.ID, "capture": rec.ID, "error": m.deps.Scrub(derr.Error())})
		}
		m.deps.Metrics.RecordRun(OutcomeFailed)
		return
	}
	m.deps.Metrics.RecordRun(OutcomeStored)
	m.deps.Metrics.RecordSealed(int64(len(sealed)))
	// The FETCH audit: this is the instant packet payload left the device. It is
	// recorded separately from the start, because a capture that started and a
	// capture that produced bytes are different facts.
	if m.deps.AuditRuntime != nil {
		m.deps.AuditRuntime(NormTenant(rec.TenantID), dev.ID, "pcap_capture_fetched", map[string]any{
			"capture": rec.ID, "interface": rec.Interface, "filter": rec.Filter,
			"bytes": rec.Bytes, "packets": rec.Packets, "actor": rec.Actor,
			"sensitive": true,
		})
	}
	m.prune(writeCtx, scope, dev.ID)
}

// readVPN asks the device which VPN an interface is in. The answer is part of
// its configuration: it is searched and dropped, never stored or logged.
func readVPN(ctx context.Context, gw Gateway, dev Device, cmd, iface string) (string, error) {
	out, err := gw.ExecFor(ctx, dev, cmd, 0, MaxControlOutputBytes)
	if err != nil {
		return "", fmt.Errorf("the VPN of interface %s could not be read: %w", iface, err)
	}
	if line := refusal(out); line != "" {
		return "", fmt.Errorf("the device refused %q: %s", cmd, line)
	}
	return findVPN(out, iface)
}

// start runs the start commands and returns when the capture window is over.
// out is what the capture command printed.
func start(ctx context.Context, gw Gateway, dev Device, set CommandSet, window time.Duration) (out string, err error) {
	for i, cmd := range set.Start {
		mode, most, prints := vendorprofile.PcapStartReturns, MaxControlOutputBytes, false
		if i == len(set.Start)-1 {
			mode = set.StartMode
			if prints = set.Output != ""; prints {
				most = MaxDumpBytes
			}
		}
		if mode == vendorprofile.PcapStartUntilInterrupt {
			out, err = gw.ExecFor(ctx, dev, cmd, window, most)
		} else {
			out, err = gw.Exec(ctx, dev, cmd, most)
		}
		// A CLI refuses a command by printing a line; most then report success.
		// In printed packets such a line can be traffic, so collect looks there,
		// and only when there is no capture.
		if line := refusal(out); line != "" && !prints {
			return "", fmt.Errorf("the device refused %q: %s", cmd, line)
		}
		if mode == vendorprofile.PcapStartUntilDone && errors.Is(err, ErrCommandStatus) {
			// A capture ended by its time limit reports a failure too (`timeout`
			// exits 124). Whether there is a capture is for the fetch to say.
			err = nil
		}
		if err != nil {
			if said := lastLine(out); said != "" {
				err = fmt.Errorf("%w; the device answered: %s", err, said)
			}
			return "", err
		}
	}
	if set.StartMode == vendorprofile.PcapStartReturns {
		select {
		case <-ctx.Done():
		case <-time.After(window):
		}
	}
	return out, nil
}

// collect brings the packets back: a libpcap file, or text where the platform
// gives no packet bytes. out is what the capture command printed.
func collect(ctx context.Context, gw Gateway, dev Device, set CommandSet, out string, at time.Time, maxBytes int64) (raw []byte, packets int, err error) {
	switch {
	case set.Output == vendorprofile.PcapOutputText:
		raw, packets, err = textCapture(out, maxBytes)
	case set.Output == vendorprofile.PcapOutputHex:
		raw, err = hexDumpToPCAP(out, at, maxBytes)
	case set.Dump == "":
		raw, err = gw.Fetch(ctx, dev, set.RemotePath, maxBytes)
	default:
		if out, err = gw.Exec(ctx, dev, set.Dump, MaxDumpBytes); err != nil {
			return nil, 0, err
		}
		if line := refusal(out); line != "" {
			return nil, 0, fmt.Errorf("the device refused %q: %s", set.Dump, line)
		}
		raw, err = hexDumpToPCAP(out, at, maxBytes)
	}
	if err != nil {
		if line := refusal(out); line != "" && set.Output != "" {
			err = fmt.Errorf("the device refused the capture command: %s", line)
		}
		return nil, 0, err
	}
	if set.Output != vendorprofile.PcapOutputText {
		packets = countPackets(raw)
	}
	return raw, packets, nil
}

// terminalCtx is the context a capture's LAST metadata write runs under.
//
// It deliberately does NOT inherit the cancellation of the context that bounds
// the device work. That context firing is the commonest reason to be writing a
// terminal row at all, and reusing it meant the write failed with it: on the
// Postgres backend a timed-out capture never recorded its failure and the row
// stayed `running` for ever, on a device that could then start no other capture.
// The file backend hid it, because it ignores the context entirely.
//
// It is NOT context.Background(): §9 says all IO has a timeout, and an
// unbounded store write would pin the capture goroutine on a dead database.
// Values (tenant, trace) ride along; only the deadline and the cancellation are
// replaced. This is the same shape cleanup() has always used.
func terminalCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), TerminalWriteTimeout)
}

// ActionFailed is the audit action of a capture that started and then failed.
const ActionFailed = "pcap_capture_failed"

// fail stamps the failure on the row. A failed capture is STORED, not discarded:
// "we tried and could not" is what the operator needs to see (§10).
func (m *Manager) fail(ctx context.Context, scope Principal, rec Capture, cause error) {
	ended := m.deps.Now()
	rec.EndedAt = &ended
	rec.Status = StatusFailed
	rec.Error = m.deps.Scrub(cause.Error())
	// TERMINAL WRITE: its own context, never the capture's. See terminalCtx.
	writeCtx, writeCancel := terminalCtx(ctx)
	defer writeCancel()
	if err := m.deps.Store.Put(writeCtx, scope.Tenant, scope.Cross, rec); err != nil {
		m.deps.LogError("failed packet capture could not be recorded", map[string]any{
			"device": rec.DeviceID, "capture": rec.ID, "error": m.deps.Scrub(err.Error())})
	}
	m.deps.LogWarn("packet capture failed", map[string]any{
		"device": rec.DeviceID, "capture": rec.ID, "error": rec.Error})
	if m.deps.AuditRuntime != nil {
		m.deps.AuditRuntime(NormTenant(rec.TenantID), rec.DeviceID, ActionFailed, map[string]any{
			"capture": rec.ID, "interface": rec.Interface, "actor": rec.Actor, "reason": rec.Error,
		})
	}
	m.deps.Metrics.RecordRun(OutcomeFailed)
	// Prune here too. Retention otherwise only runs on the success path, so a
	// device that never answers would grow its register by a row per attempt
	// with nothing ever trimming it (§9 bounded).
	m.prune(writeCtx, scope, rec.DeviceID)
}

// cleanup tears the capture point down and removes the on-device file. It runs
// with its OWN short context so a cancelled capture still cleans up.
func (m *Manager) cleanup(gw Gateway, dev Device, set CommandSet) {
	if len(set.Cleanup) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), StopGrace)
	defer cancel()
	for _, cmd := range set.Cleanup {
		if _, err := gw.Exec(ctx, dev, cmd, MaxControlOutputBytes); err != nil {
			// LOUD: a cleanup that did not run may have left a capture point on a
			// production interface. It is never swallowed.
			m.deps.LogError("packet capture cleanup command failed — a capture point may remain on the device",
				map[string]any{"device": dev.ID, "command": cmd, "error": m.deps.Scrub(err.Error())})
		}
	}
}

// prune enforces per-device retention and deletes the blobs it orphaned.
func (m *Manager) prune(ctx context.Context, scope Principal, deviceID string) {
	removed, err := m.deps.Store.Prune(ctx, scope.Tenant, scope.Cross, deviceID, m.keep)
	if err != nil {
		m.deps.LogWarn("packet capture retention failed", map[string]any{
			"device": deviceID, "error": m.deps.Scrub(err.Error())})
		return
	}
	for _, c := range removed {
		if c.BlobRef == "" {
			continue
		}
		// A capture that did not store owns no blob. A blob reference arriving
		// on such a row is therefore not this row's blob, and deleting it would
		// take a STORED capture's sealed copy. Refuse and say so rather than
		// trusting the row (§3, §10).
		if c.Status != StatusStored {
			m.deps.LogWarn("retention refused to delete a blob referenced by a capture that never stored",
				map[string]any{"device": deviceID, "capture": c.ID, "status": c.Status})
			continue
		}
		if derr := m.deps.Blobs.Delete(c.BlobRef); derr != nil {
			m.deps.LogWarn("pruned capture blob could not be removed", map[string]any{
				"device": deviceID, "capture": c.ID, "error": m.deps.Scrub(derr.Error())})
		}
	}
	m.deps.Metrics.RecordPruned(len(removed))
}

// Open unseals one stored capture. The AAD binding means a blob copied between
// tenants or devices fails HERE rather than being served to the wrong operator.
func (m *Manager) Open(c Capture) ([]byte, error) {
	if m == nil {
		return nil, ErrDisabled
	}
	if c.Status != StatusStored || c.BlobRef == "" {
		return nil, ErrNotReady
	}
	sealed, err := m.deps.Blobs.Get(c.BlobRef)
	if err != nil {
		return nil, err
	}
	plain, err := m.deps.Sealer.Open(NormTenant(c.TenantID), BlobField(c.DeviceID, c.ID), sealed)
	if err != nil {
		return nil, err
	}
	return []byte(plain), nil
}

// Delete removes one capture row and its sealed blob.
func (m *Manager) Delete(ctx context.Context, p Principal, deviceID, captureID string) error {
	if m == nil {
		return ErrDisabled
	}
	c, err := m.deps.Store.Delete(ctx, p.Tenant, p.Cross, deviceID, captureID)
	if err != nil {
		return err
	}
	if c.BlobRef == "" {
		return nil
	}
	if derr := m.deps.Blobs.Delete(c.BlobRef); derr != nil {
		// The row is gone; a blob that outlived it is a leak of sealed payload
		// nothing can reach. Loud, not silent.
		m.deps.LogError("capture row deleted but its sealed blob remains", map[string]any{
			"device": deviceID, "capture": captureID, "error": m.deps.Scrub(derr.Error())})
		return derr
	}
	return nil
}

// pcapMagic are the four leading bytes of a classic libpcap file, either
// endianness, plus the pcapng Section Header Block. Used ONLY to count frames
// for the listing; a file that is not a pcap yields 0 rather than an error,
// because the bytes are still the operator's capture.
var pcapMagic = [][]byte{
	{0xd4, 0xc3, 0xb2, 0xa1}, // libpcap, little-endian
	{0xa1, 0xb2, 0xc3, 0xd4}, // libpcap, big-endian
	{0x4d, 0x3c, 0xb2, 0xa1}, // libpcap ns, little-endian
	{0xa1, 0xb2, 0x3c, 0x4d}, // libpcap ns, big-endian
}

// countPackets counts records in a classic libpcap stream. It is deliberately
// tolerant: an unrecognized or truncated file reports the records it could read,
// never an error — the packet count is a convenience on the listing, not a
// correctness property, and inventing one would be worse than reporting 0.
func countPackets(b []byte) int {
	if len(b) < 24 {
		return 0
	}
	var le bool
	var known bool
	for i, m := range pcapMagic {
		if b[0] == m[0] && b[1] == m[1] && b[2] == m[2] && b[3] == m[3] {
			le = i == 0 || i == 2
			known = true
			break
		}
	}
	if !known {
		return 0
	}
	n := 0
	off := 24
	for off+16 <= len(b) {
		var caplen uint32
		if le {
			caplen = uint32(b[off+8]) | uint32(b[off+9])<<8 | uint32(b[off+10])<<16 | uint32(b[off+11])<<24
		} else {
			caplen = uint32(b[off+11]) | uint32(b[off+10])<<8 | uint32(b[off+9])<<16 | uint32(b[off+8])<<24
		}
		if caplen > uint32(MaxBytes) {
			return n // a nonsense length: stop rather than walk off the buffer
		}
		next := off + 16 + int(caplen)
		if next > len(b) || next <= off {
			return n
		}
		off = next
		n++
		if n > MaxPackets*2 {
			return n // bounded (§9): never loop on a crafted file
		}
	}
	return n
}
