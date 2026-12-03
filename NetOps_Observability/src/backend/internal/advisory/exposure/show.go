// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package exposure

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/vendorprofile"
)

// show.go — the READ-ONLY show-command runner.
//
// It runs ONLY a command from the vendor-profile allowlist, chosen by id from
// curated predicate data; it never composes, extends or accepts a command
// string from anywhere else. Every run is:
//
//   - re-validated against the allowlist contract at run time (a second gate
//     behind the registry's load-time check);
//   - refused for a device whose capture family the command does not name;
//   - BOUNDED: a per-command timeout, an output cap (over the cap is "not
//     assessed", never a truncated read that could miss the deciding line), a
//     per-device count per cache cycle, a platform-wide rate per minute and a
//     back-off after a failure;
//   - CACHED per device per cache cycle (one advisory sync cycle by default),
//     so N advisories that need the same command cost one login;
//   - AUDITED: command id, device, tenant, outcome and duration — never the
//     output.
//
// Device writes are prohibited (owner): the allowlist accepts show/display
// verbs only, and this file adds nothing to a command but an interactive
// family's closed pager-off suffix.

// EnvShowChecks is the live Features switch for show-command checks. ON unless
// set to "false"; the composition root also requires config backup (whose
// read-only login the commands use) to be on.
const EnvShowChecks = "FEATURE_ADVISORY_SHOW_CHECKS"

// ShowGateway is the SSH seam (production: the config-backup login's gateway,
// the same host-key custody and least-privilege account as config capture).
type ShowGateway interface {
	// Family resolves the device's config-capture family from its OWN
	// inventory row in tenant (an unknown device or a foreign tenant is an
	// error, never a guess).
	Family(ctx context.Context, tenant, deviceID string) (string, error)
	// Run executes ONE command and returns its output (at most maxBytes).
	Run(ctx context.Context, tenant, deviceID, command string, interactive bool, maxBytes int64) (string, error)
}

// ShowAuditEvent is one audited run. It never carries output.
type ShowAuditEvent struct {
	Tenant    string
	DeviceID  string
	CommandID string
	// Outcome is ok | error | unsupported | over_cap | refused.
	Outcome  string
	Duration time.Duration
}

// Show-runner errors.
var (
	// ErrShowDisabled: the show-command switch is off.
	ErrShowDisabled = errors.New("exposure: show-command checks are switched off")
	// ErrShowDeferred: not attempted now (rate, per-device count, back-off).
	ErrShowDeferred = errors.New("exposure: show command deferred")
	// ErrShowRefused: the command may not run on this device (not allowlisted,
	// wrong family, contract violation). Definitive.
	ErrShowRefused = errors.New("exposure: show command refused")
	// ErrShowUnsupported: the device answered that it does not know the
	// command. Definitive.
	ErrShowUnsupported = errors.New("exposure: the device does not support the command")
	// ErrShowOverCap: the output exceeded the cap. Definitive for this cycle.
	ErrShowOverCap = errors.New("exposure: show command output exceeded its cap")
)

// ShowOptions bound the runner. Zero fields take defaults.
type ShowOptions struct {
	// Timeout bounds one command (dial + run). Default 45s.
	Timeout time.Duration
	// CacheTTL is the cache cycle. Default 6h (one advisory sync cycle).
	CacheTTL time.Duration
	// FailureBackoff: after a transport failure the device is not retried for
	// this long. Default 15m.
	FailureBackoff time.Duration
	// MaxPerMinute is the platform-wide command rate. Default 12.
	MaxPerMinute int
	// MaxPerDevicePerCycle caps commands per device per cache cycle. Default 6.
	MaxPerDevicePerCycle int
	// DefaultOutputBytes is the cap when the allowlist row gives none. Default 64 KiB.
	DefaultOutputBytes int64
}

func (o ShowOptions) normalized() ShowOptions {
	if o.Timeout <= 0 || o.Timeout > 2*time.Minute {
		o.Timeout = 45 * time.Second
	}
	if o.CacheTTL <= 0 {
		o.CacheTTL = 6 * time.Hour
	}
	if o.FailureBackoff <= 0 {
		o.FailureBackoff = 15 * time.Minute
	}
	if o.MaxPerMinute <= 0 {
		o.MaxPerMinute = 12
	}
	if o.MaxPerDevicePerCycle <= 0 {
		o.MaxPerDevicePerCycle = 6
	}
	if o.DefaultOutputBytes <= 0 || o.DefaultOutputBytes > vendorprofile.MaxAdvisoryOutputBytes {
		o.DefaultOutputBytes = 64 << 10
	}
	return o
}

// CommandSource is the allowlist (vendorprofile.Registry in production).
type CommandSource interface {
	AdvisoryShowCommand(id string) (vendorprofile.AdvisoryShowCommand, bool)
	ConfigCaptureInteractive(family string) (bool, string)
}

// ShowDeps are the runner's collaborators.
type ShowDeps struct {
	Gateway  ShowGateway
	Commands CommandSource
	// Enabled is the live feature switch (read on every run).
	Enabled func() bool
	Audit   func(ShowAuditEvent)
	Now     func() time.Time
	Options ShowOptions
}

type devKey struct{ tenant, device string }

type cacheKey struct {
	devKey
	command string
}

type cacheEntry struct {
	text  string
	err   error // a definitive error (unsupported / over cap) is cached too
	at    time.Time
	cycle int64
}

// ShowRunner runs allowlisted commands.
type ShowRunner struct {
	deps ShowDeps
	opts ShowOptions

	mu        sync.Mutex
	cache     map[cacheKey]cacheEntry
	perDevice map[devKey]devCount
	failUntil map[devKey]time.Time
	recent    []time.Time // run start times within the last minute
}

type devCount struct {
	cycle int64
	n     int
}

// NewShowRunner builds the runner. Gateway and Commands are required.
func NewShowRunner(deps ShowDeps) (*ShowRunner, error) {
	if deps.Gateway == nil || deps.Commands == nil {
		return nil, errors.New("exposure: show runner needs a gateway and the command allowlist")
	}
	if deps.Enabled == nil {
		deps.Enabled = func() bool { return false }
	}
	if deps.Audit == nil {
		deps.Audit = func(ShowAuditEvent) {}
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	return &ShowRunner{deps: deps, opts: deps.Options.normalized(), cache: map[cacheKey]cacheEntry{},
		perDevice: map[devKey]devCount{}, failUntil: map[devKey]time.Time{}}, nil
}

// Enabled reports the live switch.
func (r *ShowRunner) Enabled() bool { return r != nil && r.deps.Enabled() }

// Cycle is the current cache cycle number (the checker folds it into a
// device's stamp so a device that used a show command is re-checked once per
// cycle).
func (r *ShowRunner) Cycle() int64 {
	return r.deps.Now().UnixNano() / int64(r.opts.CacheTTL)
}

// Invalidate drops a device's cached outputs (a new configuration version).
func (r *ShowRunner) Invalidate(tenant, deviceID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := devKey{tenant, deviceID}
	for ck := range r.cache {
		if ck.devKey == k {
			delete(r.cache, ck)
		}
	}
}

// ShowResult is one command's output, as the checker needs it.
type ShowResult struct {
	Command string
	Family  string
	Text    string
}

// Run returns the output of the allowlisted command id on the device.
func (r *ShowRunner) Run(ctx context.Context, tenant, deviceID, commandID string) (ShowResult, error) {
	if !r.Enabled() {
		return ShowResult{}, ErrShowDisabled
	}
	cmd, ok := r.deps.Commands.AdvisoryShowCommand(commandID)
	if !ok {
		r.deps.Audit(ShowAuditEvent{Tenant: tenant, DeviceID: deviceID, CommandID: commandID, Outcome: "refused"})
		return ShowResult{}, fmt.Errorf("%w: %q is not allowlisted", ErrShowRefused, commandID)
	}
	if err := vendorprofile.ValidateAdvisoryShowCommand(cmd.Command); err != nil {
		r.deps.Audit(ShowAuditEvent{Tenant: tenant, DeviceID: deviceID, CommandID: commandID, Outcome: "refused"})
		return ShowResult{}, fmt.Errorf("%w: %v", ErrShowRefused, err)
	}
	family, err := r.deps.Gateway.Family(ctx, tenant, deviceID)
	if err != nil {
		return ShowResult{}, fmt.Errorf("%w: %v", ErrShowRefused, err)
	}
	allowed := false
	for _, f := range cmd.Families {
		if f == family {
			allowed = true
			break
		}
	}
	if !allowed {
		return ShowResult{}, fmt.Errorf("%w: %q is not allowlisted for this device's platform", ErrShowRefused, commandID)
	}
	now := r.deps.Now()
	cycle := now.UnixNano() / int64(r.opts.CacheTTL)
	ck := cacheKey{devKey{tenant, deviceID}, commandID}

	r.mu.Lock()
	if e, ok := r.cache[ck]; ok && e.cycle == cycle {
		r.mu.Unlock()
		if e.err != nil {
			return ShowResult{}, e.err
		}
		return ShowResult{Command: cmd.Command, Family: family, Text: e.text}, nil
	}
	if until, ok := r.failUntil[ck.devKey]; ok && now.Before(until) {
		r.mu.Unlock()
		return ShowResult{}, ErrShowDeferred
	}
	dc := r.perDevice[ck.devKey]
	if dc.cycle != cycle {
		dc = devCount{cycle: cycle}
	}
	if dc.n >= r.opts.MaxPerDevicePerCycle {
		r.mu.Unlock()
		return ShowResult{}, ErrShowDeferred
	}
	cutoff := now.Add(-time.Minute)
	kept := r.recent[:0]
	for _, t := range r.recent {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	r.recent = kept
	if len(r.recent) >= r.opts.MaxPerMinute {
		r.mu.Unlock()
		return ShowResult{}, ErrShowDeferred
	}
	r.recent = append(r.recent, now)
	dc.n++
	r.perDevice[ck.devKey] = dc
	r.mu.Unlock()

	interactive, suffix := r.deps.Commands.ConfigCaptureInteractive(family)
	text := cmd.Command
	if interactive && suffix != "" {
		text += " " + suffix
	}
	limit := r.opts.DefaultOutputBytes
	if cmd.MaxOutputBytes > 0 {
		limit = min(cmd.MaxOutputBytes, vendorprofile.MaxAdvisoryOutputBytes)
	}
	rctx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()
	start := r.deps.Now()
	out, err := r.deps.Gateway.Run(rctx, tenant, deviceID, text, interactive, limit+1)
	dur := r.deps.Now().Sub(start)
	audit := ShowAuditEvent{Tenant: tenant, DeviceID: deviceID, CommandID: commandID, Duration: dur}
	if err != nil && errors.Is(err, ErrShowRefused) {
		// No backup login / no address: a configuration fact, not a transport
		// failure — reported definitively, never retried in a loop.
		audit.Outcome = "refused"
		r.deps.Audit(audit)
		return ShowResult{}, fmt.Errorf("%w: the device cannot be logged in to for read-only checks", ErrShowRefused)
	}
	if err != nil {
		audit.Outcome = "error"
		r.deps.Audit(audit)
		r.mu.Lock()
		r.failUntil[ck.devKey] = r.deps.Now().Add(r.opts.FailureBackoff)
		r.mu.Unlock()
		// The gateway's error can carry device text (a banner, an auth
		// prompt); it is reduced to its class, never forwarded.
		return ShowResult{}, errors.New("exposure: the show command could not be run on the device")
	}
	var res error
	switch {
	case int64(len(out)) > limit:
		audit.Outcome, res = "over_cap", ErrShowOverCap
	case unsupportedOutput(out):
		audit.Outcome, res = "unsupported", ErrShowUnsupported
	default:
		audit.Outcome = "ok"
	}
	r.deps.Audit(audit)
	r.mu.Lock()
	delete(r.failUntil, ck.devKey)
	if res != nil {
		r.cache[ck] = cacheEntry{err: res, at: now, cycle: cycle}
	} else {
		r.cache[ck] = cacheEntry{text: out, at: now, cycle: cycle}
	}
	r.mu.Unlock()
	if res != nil {
		return ShowResult{}, res
	}
	return ShowResult{Command: cmd.Command, Family: family, Text: out}, nil
}

// unsupportedOutput recognizes a CLI's "unknown command" answer.
func unsupportedOutput(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(l, "% invalid input") || strings.HasPrefix(l, "% incomplete command") ||
			strings.HasPrefix(l, "% unknown command") || strings.HasPrefix(l, "% ambiguous command") ||
			strings.HasPrefix(l, "syntax error") || strings.HasPrefix(l, "error: unknown command") {
			return true
		}
	}
	return false
}
