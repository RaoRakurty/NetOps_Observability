// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package exposure answers the FEATURE-PRESENCE question for vendor
// advisories (PSIRT plan A4): the device runs an affected version — is the
// vulnerable feature actually configured on it?
//
// Framing: this is the advisory register's second half. The match register
// (internal/advisory/advmatch) knows the version facts; this package adds the
// configuration facts, so the register can say "exposed", "feature not
// configured" or — honestly — "not checked". The verdict is a security
// finding only and never evidence for the correlation engine: security is
// self-contained (owner decision 2026-12-03, INVARIANTS §48).
//
// HOW. For each version-matched advisory with a curated predicate
// (internal/advisory/predicates), the checks run in order and the first
// definitive answer decides:
//
//  1. config — the shared rule engine (internal/cfgpredicate over
//     internal/cfgparse) evaluates the predicate against the device's LATEST
//     BACKED-UP running configuration, read through the tenant-scoped sealed
//     config store. The configuration is parsed in memory and never leaves the
//     process; only REDACTED evidence lines (the config redactor, then the
//     engine's key-material masks, then truncation) are returned.
//  2. show_command — any read-only show command, rule-validated + denylist
//     (vendorprofile.ValidateAdvisoryShowCommand), given as text in the
//     curated predicate or by a vendor-profile shortcut id, run over the
//     backup login's SSH gateway (show.go). Commands come only from curated
//     data in the repository, never from vendor advisory text at run time.
//  3. vendor_statement — the vendor states the issue applies whatever the
//     configuration.
//
// HONESTY (owner, 2026-12-03). No predicate, no backup, a backup that cannot be
// parsed → "not assessed" (the row stays affected_exposure_not_checked), NEVER
// "not configured". A config store error or a failed show command is
// TRANSIENT: the register keeps the previous verdict and marks it stale.
package exposure

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/advisory/advmatch"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/advisory/predicates"
	"netops/backend/internal/cfgparse"
	"netops/backend/internal/cfgpredicate"
)

// Config is one backed-up running configuration, as read for ONE tenant.
type Config struct {
	Text       string
	SHA        string
	CapturedAt time.Time
	// Family is the config-capture family the version was captured as
	// ("cisco", "viptela"); it names the grammar and the redaction rules.
	Family string
}

// ConfigReader reads a device's latest successful backup, scoped to ONE
// tenant (cross=false). ok=false: no backup exists. An error is a store or
// unseal failure — transient, never "no backup".
type ConfigReader interface {
	Latest(ctx context.Context, tenant, deviceID string) (Config, bool, error)
}

// DialectSource names a capture family's parse grammar
// (vendorprofile.Registry.ConfigParseDialect in production).
type DialectSource interface {
	ConfigParseDialect(family string) (string, bool)
}

// Redactor masks secrets on one configuration line of a capture family
// (configstore.RedactLine in production). It must be idempotent and never
// widen the line.
type Redactor func(family, line string) string

// Deps are the checker's collaborators. Predicates, Dialects and Redact are
// required; Configs and Shows are optional (a nil one means that method never
// answers, which is "not assessed", never "not configured").
type Deps struct {
	Predicates *predicates.Set
	Configs    ConfigReader
	Dialects   DialectSource
	Redact     Redactor
	Shows      *ShowRunner
	Now        func() time.Time
	Logf       func(msg string, fields map[string]any)
}

// Checker implements advmatch.ExposureChecker.
type Checker struct {
	deps Deps
	eval *cfgpredicate.Evaluator

	mu       sync.Mutex
	gen      map[devKey]uint64
	usesShow map[devKey]bool
}

var _ advmatch.ExposureChecker = (*Checker)(nil)

// New builds the checker.
func New(deps Deps) (*Checker, error) {
	if deps.Predicates == nil || deps.Dialects == nil || deps.Redact == nil {
		return nil, errors.New("exposure: predicates, dialects and a redactor are required")
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Logf == nil {
		deps.Logf = func(string, map[string]any) {}
	}
	c := &Checker{deps: deps, gen: map[devKey]uint64{}, usesShow: map[devKey]bool{}}
	redact := func(d cfgparse.Dialect, line string) string {
		// The engine passes the tree's dialect; the redaction rules key on the
		// capture family, which the checker binds per evaluation (see
		// evalCtx.redactor). This fallback masks with the common rules only.
		return deps.Redact("", line)
	}
	ev, err := cfgpredicate.NewEvaluator(redact, cfgpredicate.Options{MaxEvidence: advmatch.MaxExposureEvidence})
	if err != nil {
		return nil, err
	}
	c.eval = ev
	return c, nil
}

// Stamp implements advmatch.ExposureChecker.
func (c *Checker) Stamp() string {
	show := "show-off"
	if c.deps.Shows.Enabled() {
		show = "show-on"
	}
	return c.deps.Predicates.Stamp() + ":" + show
}

// DeviceStamp implements advmatch.ExposureChecker: the device's config
// generation (bumped by ConfigChanged) and, for a device whose checks used a
// show command, the show cache cycle.
func (c *Checker) DeviceStamp(d advmatch.Device) string {
	k := devKey{advmatch.NormTenant(d.TenantID), d.ID}
	c.mu.Lock()
	g, uses := c.gen[k], c.usesShow[k]
	c.mu.Unlock()
	s := strconv.FormatUint(g, 10)
	if uses && c.deps.Shows != nil {
		s += ":" + strconv.FormatInt(c.deps.Shows.Cycle(), 10)
	}
	return s
}

// ConfigChanged is the configuration-backup fan-out hook: a NEW configuration
// version was stored for the device, so its checks are stale.
func (c *Checker) ConfigChanged(tenant, deviceID string) {
	k := devKey{advmatch.NormTenant(tenant), deviceID}
	c.mu.Lock()
	c.gen[k]++
	c.mu.Unlock()
	if c.deps.Shows != nil {
		c.deps.Shows.Invalidate(k.tenant, deviceID)
	}
}

// Fixed reasons (never configuration or device text).
const (
	reasonVendorStatement = "the vendor states this advisory applies regardless of the device configuration"
	reasonNoBackup        = "no configuration backup is available for this device, so the feature check could not run"
	reasonUnparseable     = "the backed-up configuration could not be read with the expected grammar, so the feature check could not run"
	reasonNoGrammar       = "the device's configuration grammar is not established, so the feature check could not run"
	reasonDialect         = "the curated check does not cover this device's configuration grammar"
	reasonUndetermined    = "the configuration does not settle this advisory's conditions"
	reasonConfigRead      = "the configuration backup could not be read just now"
	reasonShowOff         = "the configuration does not settle this advisory's conditions and show-command checks are switched off"
	reasonShowFailed      = "the read-only show command could not be run on the device just now"
	reasonShowDeferred    = "the read-only show command is queued (rate-limited)"
	reasonShowUnsupported = "the device does not support the read-only show command this check uses"
	reasonShowOverCap     = "the read-only show command's output was larger than its cap"
	reasonShowRefused     = "the read-only show command is not allowed on this device's platform"
	reasonBudget          = "the feature check ran out of its work budget"
)

// deviceState is one Check call's lazily loaded inputs.
type deviceState struct {
	d       advmatch.Device
	tenant  string
	loaded  bool
	cfg     Config
	tree    *cfgparse.Tree
	dialect cfgparse.Dialect
	note    string // why the config cannot be read (definitive)
	cfgErr  bool   // transient read failure
	// showFailed: a show command failed transiently in THIS check call; the
	// device's other show checks in the same call are transient too (the
	// runner's back-off would otherwise report them merely "deferred").
	showFailed bool
}

// Check implements advmatch.ExposureChecker.
func (c *Checker) Check(ctx context.Context, d advmatch.Device, cands []advmatch.Candidate) map[string]advmatch.ExposureResult {
	out := map[string]advmatch.ExposureResult{}
	st := &deviceState{d: d, tenant: advmatch.NormTenant(d.TenantID)}
	for _, cand := range cands {
		p, ok := c.deps.Predicates.Lookup(cand.AdvisoryID)
		if !ok || !platformCovered(p, cand.Platform) {
			continue
		}
		out[cand.Source+"\x00"+cand.AdvisoryID] = c.checkOne(ctx, st, p)
	}
	return out
}

func platformCovered(p *predicates.Predicate, platform string) bool {
	k := corpus.ProductKey(platform)
	if k == "" {
		return false
	}
	for _, x := range p.Platforms {
		if corpus.ProductKey(x) == k {
			return true
		}
	}
	return false
}

func (c *Checker) loadConfig(ctx context.Context, st *deviceState) {
	if st.loaded {
		return
	}
	st.loaded = true
	if c.deps.Configs == nil {
		st.note = reasonNoBackup
		return
	}
	cfg, ok, err := c.deps.Configs.Latest(ctx, st.tenant, st.d.ID)
	if err != nil {
		st.cfgErr = true
		c.deps.Logf("advisory exposure: configuration read failed; previous verdicts kept",
			map[string]any{"device": st.d.ID, "error": err.Error()})
		return
	}
	if !ok || strings.TrimSpace(cfg.Text) == "" {
		st.note = reasonNoBackup
		return
	}
	st.cfg = cfg
	ds, ok := c.deps.Dialects.ConfigParseDialect(cfg.Family)
	if !ok {
		st.note = reasonNoGrammar
		return
	}
	dl, err := cfgparse.ParseDialect(ds)
	if err != nil {
		st.note = reasonNoGrammar
		return
	}
	tree, err := cfgparse.Parse(dl, cfg.Text, cfgparse.Limits{})
	if err != nil {
		// The parse error carries the grammar's reason, never config text,
		// but it is still not logged with the device's lines.
		st.note = reasonUnparseable
		return
	}
	st.tree, st.dialect = tree, dl
}

// verdict of one check.
type verdict struct {
	outcome  string // advmatch.Exposure* or "" (undetermined)
	reason   string
	exposure advmatch.Exposure
}

func (c *Checker) checkOne(ctx context.Context, st *deviceState, p *predicates.Predicate) advmatch.ExposureResult {
	base := advmatch.Exposure{PredicateID: p.ID, PredicateVersion: p.Version, Confidence: p.Confidence}
	transient, deferred := false, false
	note := ""
	setNote := func(n string) {
		if note == "" {
			note = n
		}
	}
	for _, chk := range p.Checks {
		var v verdict
		switch chk.Method {
		case predicates.MethodVendorStatement:
			e := base
			e.Method = advmatch.MethodVendorStatement
			v = verdict{outcome: advmatch.ExposureExposed, reason: reasonVendorStatement, exposure: e}
		case predicates.MethodConfig:
			c.loadConfig(ctx, st)
			switch {
			case st.cfgErr:
				transient = true
				continue
			case st.tree == nil:
				setNote(st.note)
				continue
			case !chk.Covers(st.dialect):
				setNote(reasonDialect)
				continue
			}
			e := base
			e.Method = advmatch.MethodConfig
			e.ConfigSHA = st.cfg.SHA
			if !st.cfg.CapturedAt.IsZero() {
				t := st.cfg.CapturedAt.UTC()
				e.ConfigCapturedAt = &t
			}
			v = c.evalRules(chk, st.tree, st.cfg.Family, e)
		case predicates.MethodShowCommand:
			v = c.runShow(ctx, st, chk, base, &transient, &deferred, setNote)
		}
		if v.outcome == advmatch.ExposureExposed || v.outcome == advmatch.ExposureNotConfigured {
			return advmatch.ExposureResult{Outcome: v.outcome, Reason: v.reason, Exposure: v.exposure}
		}
		if v.reason != "" && v.reason != reasonUndetermined {
			setNote(v.reason)
		}
	}
	switch {
	case transient:
		reason := reasonConfigRead
		if st.loaded && !st.cfgErr {
			reason = reasonShowFailed
		}
		return advmatch.ExposureResult{Outcome: advmatch.ExposureTransient, Reason: reason, Exposure: base}
	case deferred:
		return advmatch.ExposureResult{Outcome: advmatch.ExposureDeferred, Reason: reasonShowDeferred, Exposure: base}
	}
	if note == "" {
		note = reasonUndetermined
	}
	return advmatch.ExposureResult{Outcome: advmatch.ExposureNotAssessed, Reason: note, Exposure: base}
}

// evalRules applies one check's two rules to a tree.
func (c *Checker) evalRules(chk predicates.Check, tree *cfgparse.Tree, family string, e advmatch.Exposure) verdict {
	ev := c.evaluatorFor(family)
	if chk.Exposed != nil {
		r := ev.Evaluate(chk.Exposed, tree)
		switch r.Verdict {
		case cfgpredicate.VerdictPass:
			e.Evidence = evidence(r)
			return verdict{outcome: advmatch.ExposureExposed, reason: advmatch.ReasonExposedDefault, exposure: e}
		case cfgpredicate.VerdictNotAssessed:
			return verdict{reason: reasonBudget}
		case cfgpredicate.VerdictFail, cfgpredicate.VerdictNotApplicable:
			if chk.NotConfigured == nil {
				e.Evidence = evidence(r)
				return verdict{outcome: advmatch.ExposureNotConfigured, reason: advmatch.ReasonNotConfigDefault, exposure: e}
			}
		}
	}
	if chk.NotConfigured != nil {
		r := ev.Evaluate(chk.NotConfigured, tree)
		switch r.Verdict {
		case cfgpredicate.VerdictPass:
			e.Evidence = evidence(r)
			return verdict{outcome: advmatch.ExposureNotConfigured, reason: advmatch.ReasonNotConfigDefault, exposure: e}
		case cfgpredicate.VerdictNotAssessed:
			return verdict{reason: reasonBudget}
		}
	}
	return verdict{reason: reasonUndetermined}
}

// evaluatorFor binds the family's redaction rules into an evaluator.
func (c *Checker) evaluatorFor(family string) *cfgpredicate.Evaluator {
	ev, err := cfgpredicate.NewEvaluator(func(_ cfgparse.Dialect, line string) string {
		return c.deps.Redact(family, line)
	}, cfgpredicate.Options{MaxEvidence: advmatch.MaxExposureEvidence})
	if err != nil {
		return c.eval
	}
	return ev
}

func evidence(r cfgpredicate.Result) []advmatch.EvidenceLine {
	if len(r.Evidence) == 0 {
		return nil
	}
	out := make([]advmatch.EvidenceLine, 0, len(r.Evidence))
	for _, e := range r.Evidence {
		out = append(out, advmatch.EvidenceLine{Line: e.Line, Text: e.Text})
	}
	return out
}

func (c *Checker) runShow(ctx context.Context, st *deviceState, chk predicates.Check, base advmatch.Exposure,
	transient, deferred *bool, setNote func(string)) verdict {
	if c.deps.Shows == nil || !c.deps.Shows.Enabled() {
		return verdict{reason: reasonShowOff}
	}
	if st.showFailed {
		*transient = true
		return verdict{}
	}
	c.mu.Lock()
	c.usesShow[devKey{st.tenant, st.d.ID}] = true
	c.mu.Unlock()
	var res ShowResult
	var err error
	if chk.Command != "" {
		// Command text from the curated predicate: the runner re-validates it
		// and refuses a device outside the check's grammars before any login.
		res, err = c.deps.Shows.RunCommand(ctx, st.tenant, st.d.ID, chk.Command, chk.Dialects)
	} else {
		res, err = c.deps.Shows.Run(ctx, st.tenant, st.d.ID, chk.CommandID)
	}
	switch {
	case err == nil:
	case errors.Is(err, ErrShowDisabled):
		return verdict{reason: reasonShowOff}
	case errors.Is(err, ErrShowDeferred):
		*deferred = true
		return verdict{}
	case errors.Is(err, ErrShowUnsupported):
		return verdict{reason: reasonShowUnsupported}
	case errors.Is(err, ErrShowOverCap):
		return verdict{reason: reasonShowOverCap}
	case errors.Is(err, ErrShowRefused):
		return verdict{reason: reasonShowRefused}
	default:
		*transient = true
		st.showFailed = true
		return verdict{}
	}
	ds, ok := c.deps.Dialects.ConfigParseDialect(res.Family)
	if !ok {
		return verdict{reason: reasonNoGrammar}
	}
	dl, err := cfgparse.ParseDialect(ds)
	if err != nil || cfgparse.FormOf(dl) != cfgparse.FormIndented {
		return verdict{reason: reasonNoGrammar}
	}
	if !chk.Covers(dl) {
		return verdict{reason: reasonDialect}
	}
	tree := outputTree(dl, res.Text)
	e := base
	e.Method = advmatch.MethodShowCommand
	e.CommandID = chk.CommandID
	e.Command = res.Command
	return c.evalRules(chk, tree, res.Family, e)
}

// maxOutputLines bounds the synthetic tree built from a show command's output.
const maxOutputLines = 20000

// outputTree turns a show command's output into a FLAT statement tree, one
// top-level node per non-empty line, so the shared rule engine (and its
// redaction pipeline) reads it exactly as it reads a configuration.
func outputTree(d cfgparse.Dialect, text string) *cfgparse.Tree {
	t := &cfgparse.Tree{Dialect: d, Form: cfgparse.FormOf(d)}
	for i, line := range strings.Split(text, "\n") {
		if i >= maxOutputLines {
			break
		}
		raw := strings.TrimRight(line, " \t\r")
		txt := strings.TrimSpace(raw)
		if txt == "" {
			continue
		}
		t.Nodes = append(t.Nodes, &cfgparse.Node{Kind: cfgparse.KindStatement, Line: 0, Text: txt, Raw: raw})
	}
	t.Count = len(t.Nodes)
	return t
}
