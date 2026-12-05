// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package exposure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/cfgparse"
	"netops/backend/internal/vendorprofile"
)

// show.go — the READ-ONLY show-command runner.
//
// It runs ANY read-only show command that passes the rule-based validator
// (vendorprofile.ValidateAdvisoryShowCommand: show/display verb, plain words,
// at most one read-only output filter, no chaining/redirect/control byte, and a
// denylist of heavy commands) — owner decision 2026-12-03, replacing the
// closed allowlist. The command comes from curated predicate data checked
// into the repository: its text (RunCommand) or a vendor-profile named
// shortcut id (Run). Vendor advisory text never reaches this file, and the
// runner never composes or extends a command beyond the pager suffix below.
// Every run is:
//
//   - re-validated by that same validator immediately before it is sent (a
//     second gate behind the load-time check);
//   - refused for a device whose capture family the command does not cover
//     (a shortcut's named families; for text, the check's grammars);
//   - BOUNDED: a per-command timeout, an output cap (over the cap is "not
//     assessed", never a truncated read that could miss the deciding line), a
//     per-device count per cache cycle, a platform-wide rate per minute and a
//     back-off after a failure;
//   - CACHED per device per cache cycle (one advisory sync cycle by default),
//     so N advisories that need the same command cost one login;
//   - AUDITED: the command text and its stable hash, the shortcut id when
//     there is one, device, tenant, outcome and duration — never the output.
//
// Device writes are prohibited (owner): the validator accepts show/display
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
	Tenant   string
	DeviceID string
	// CommandID is the vendor-profile shortcut id ("" for a command given as
	// text).
	CommandID string
	// Command is the command text as authored (without an interactive
	// family's pager suffix); CommandHash is its stable SHA-256 (hex), so audit
	// rows group by command whatever the text's length.
	Command     string
	CommandHash string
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
	// ErrShowRefused: the command may not run on this device (unknown
	// shortcut id, wrong family, refused by the validator). Definitive.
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
	// DefaultOutputBytes is the cap for a command given as text, or a shortcut
	// row that gives none. Default 64 KiB.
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

// CommandSource is the vendor-profile registry (vendorprofile.Registry in
// production): the named shortcuts, each family's pager behaviour and parse
// grammar.
type CommandSource interface {
	AdvisoryShowCommand(id string) (vendorprofile.AdvisoryShowCommand, bool)
	ConfigCaptureInteractive(family string) (bool, string)
	ConfigParseDialect(family string) (string, bool)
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

// cacheKey is tenant + device + command TEXT (a shortcut and the same text
// share one entry), plus the output cap, so a definitive over-cap answer under
// a small cap is never served to a run allowed a larger one.
type cacheKey struct {
	devKey
	command string
	limit   int64
}

type cacheEntry struct {
	text  string
	err   error // a definitive error (unsupported / over cap) is cached too
	at    time.Time
	cycle int64
}

// ShowRunner runs validated read-only commands.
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
		return nil, errors.New("exposure: show runner needs a gateway and the vendor-profile registry")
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

// CommandHash is the stable audit hash of a command's text (SHA-256, hex).
func CommandHash(command string) string {
	sum := sha256.Sum256([]byte(command))
	return hex.EncodeToString(sum[:])
}

// runSpec is one resolved command: its text, where it may run and its cap.
type runSpec struct {
	id      string // shortcut id; "" for a command given as text
	command string
	allowed func(family string) bool
	limit   int64
}

// Run returns the output of a vendor-profile named shortcut on the device.
func (r *ShowRunner) Run(ctx context.Context, tenant, deviceID, commandID string) (ShowResult, error) {
	if !r.Enabled() {
		return ShowResult{}, ErrShowDisabled
	}
	cmd, ok := r.deps.Commands.AdvisoryShowCommand(commandID)
	if !ok {
		r.deps.Audit(ShowAuditEvent{Tenant: tenant, DeviceID: deviceID, CommandID: commandID, Outcome: "refused"})
		return ShowResult{}, fmt.Errorf("%w: %q is not a show-command shortcut", ErrShowRefused, commandID)
	}
	limit := r.opts.DefaultOutputBytes
	if cmd.MaxOutputBytes > 0 {
		limit = min(cmd.MaxOutputBytes, vendorprofile.MaxAdvisoryOutputBytes)
	}
	return r.run(ctx, tenant, deviceID, runSpec{id: commandID, command: cmd.Command, limit: limit,
		allowed: func(family string) bool {
			for _, f := range cmd.Families {
				if f == family {
					return true
				}
			}
			return false
		}})
}

// RunCommand returns the output of a read-only command given as TEXT (a
// curated predicate's "show"), on a device whose configuration grammar is one
// of dialects (the check's own; empty refuses — default-closed). The command
// is held to vendorprofile.ValidateAdvisoryShowCommand here, before anything
// else, and gets exactly the bounds a shortcut gets: timeout, the default
// output cap, the platform-wide rate, the per-device count, the failure
// back-off and the per-cycle cache (keyed by device and command text).
func (r *ShowRunner) RunCommand(ctx context.Context, tenant, deviceID, command string, dialects []cfgparse.Dialect) (ShowResult, error) {
	if !r.Enabled() {
		return ShowResult{}, ErrShowDisabled
	}
	return r.run(ctx, tenant, deviceID, runSpec{command: command, limit: r.opts.DefaultOutputBytes,
		allowed: func(family string) bool {
			ds, ok := r.deps.Commands.ConfigParseDialect(family)
			if !ok {
				return false
			}
			dl, err := cfgparse.ParseDialect(ds)
			if err != nil {
				return false
			}
			for _, d := range dialects {
				if d == dl {
					return true
				}
			}
			return false
		}})
}

// run is the one execution path behind Run and RunCommand.
func (r *ShowRunner) run(ctx context.Context, tenant, deviceID string, spec runSpec) (ShowResult, error) {
	hash := CommandHash(spec.command)
	if err := vendorprofile.ValidateAdvisoryShowCommand(spec.command); err != nil {
		r.deps.Audit(ShowAuditEvent{Tenant: tenant, DeviceID: deviceID, CommandID: spec.id, Command: spec.command,
			CommandHash: hash, Outcome: "refused"})
		return ShowResult{}, fmt.Errorf("%w: %w", ErrShowRefused, err)
	}
	family, err := r.deps.Gateway.Family(ctx, tenant, deviceID)
	if err != nil {
		return ShowResult{}, fmt.Errorf("%w: %w", ErrShowRefused, err)
	}
	if !spec.allowed(family) {
		return ShowResult{}, fmt.Errorf("%w: the command is not for this device's platform", ErrShowRefused)
	}
	now := r.deps.Now()
	cycle := now.UnixNano() / int64(r.opts.CacheTTL)
	ck := cacheKey{devKey{tenant, deviceID}, spec.command, spec.limit}

	r.mu.Lock()
	if e, ok := r.cache[ck]; ok && e.cycle == cycle {
		r.mu.Unlock()
		if e.err != nil {
			return ShowResult{}, e.err
		}
		return ShowResult{Command: spec.command, Family: family, Text: e.text}, nil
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
	text := spec.command
	if interactive && suffix != "" {
		text += " " + suffix
	}
	limit := spec.limit
	rctx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()
	start := r.deps.Now()
	out, err := r.deps.Gateway.Run(rctx, tenant, deviceID, text, interactive, limit+1)
	dur := r.deps.Now().Sub(start)
	audit := ShowAuditEvent{Tenant: tenant, DeviceID: deviceID, CommandID: spec.id, Command: spec.command,
		CommandHash: hash, Duration: dur}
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
	return ShowResult{Command: spec.command, Family: family, Text: out}, nil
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
