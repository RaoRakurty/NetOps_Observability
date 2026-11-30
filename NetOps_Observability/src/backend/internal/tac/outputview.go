// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package tac

// outputview.go — reading ONE collected command's output, as collected and as
// the tenant's output views shape it (Iris AI design §5.3, internal/outputshape).
//
//	GET /api/incidents/{id}/tac/output?index=N
//
// WHY THIS EXISTS. The state endpoint returns a capture WITHOUT its outputs (a
// poll every two seconds must not ship a device's operational state each time),
// and the bundle is the evidence TAC receives. Neither let an operator READ one
// command's output on screen — and the panel's per-command disclosure, which
// asked for `output` on a summary that never carries it, told every operator
// that each successful command had "returned nothing". This route is the read.
//
// TWO FORMS, ONE RESPONSE. `raw` is the output exactly as collected (already
// redacted by the platform at capture). `view` is the same text with this
// tenant's output views applied: picked-out fields, an extra hiding overlay, the
// team's own column names. The raw form is always there; the shaped form is a
// VIEW computed now, from the raw form, and never stored. The capture — and every
// bundle built from it — keeps the collected bytes: shaping cannot become the
// record of truth because it never writes anything.
//
// §3a. {id} resolves through Resolve exactly as every escalation route does: the
// caller's own incident, 404 otherwise. The views applied are the INCIDENT'S
// tenant's (the tenant stamped on the escalation), never a tenant from the
// request. §8: a read of device output is audited with the sensitive tag.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"netops/backend/internal/outputshape"
)

// MaxOutputViewBytes bounds how much of one command's output the read returns.
// A first-ask support collection can be tens of megabytes; the screen gets the
// head and says so, and the whole thing is in the bundle.
const MaxOutputViewBytes = 256 << 10

// ErrNoCapture is a read with nothing collected for this escalation.
var ErrNoCapture = errors.New("tac: nothing has been collected for this escalation yet")

// ErrNoSuchCommand is an index outside the capture.
var ErrNoSuchCommand = errors.New("tac: the capture has no command at that position")

// CommandOutput is one command's collected output, read for display.
type CommandOutput struct {
	Index    int      `json:"index"`
	Intent   string   `json:"intent,omitempty"`
	Title    string   `json:"title,omitempty"`
	Command  string   `json:"command"`
	Dialect  string   `json:"dialect"`
	Verified Verified `json:"verified,omitempty"`
	// Bytes is the collected size; Text is at most MaxOutputViewBytes of it.
	Bytes     int    `json:"bytes"`
	Text      string `json:"-"`
	Truncated bool   `json:"truncated"`
	Err       string `json:"error,omitempty"`
}

// CommandOutput reads one command of the escalation's capture under a READ
// LEASE — the same lease a bundle build takes — so a streamed output cannot be
// removed while it is being read, and a capture whose outputs are already gone
// refuses rather than showing a stub.
func (s *Service) CommandOutput(tenant, incident string, index int) (CommandOutput, error) {
	s.mu.Lock()
	st := s.states[tenant][incident]
	if st == nil || st.Capture == nil {
		s.mu.Unlock()
		return CommandOutput{}, ErrNoCapture
	}
	capt := st.Capture
	if !capt.Retain() {
		s.mu.Unlock()
		return CommandOutput{}, errors.New(
			"tac: this collection's outputs have already been released; collect again to read them")
	}
	s.mu.Unlock()
	defer func() {
		if rerr := capt.Release(); rerr != nil {
			s.warn("a TAC capture's streamed outputs could not be removed", map[string]any{
				"incident_id": incident, "error": rerr.Error(),
			})
		}
	}()
	if index < 0 || index >= len(capt.Commands) {
		return CommandOutput{}, ErrNoSuchCommand
	}
	cc := capt.Commands[index]
	out := CommandOutput{
		Index: index, Intent: cc.Intent, Title: cc.Title, Command: cc.Command,
		Dialect: capt.Dialect, Verified: cc.Verified, Bytes: cc.Bytes, Err: cc.Err,
	}
	switch {
	case cc.SpillPath != "":
		text, truncated, err := readHead(cc.SpillPath, MaxOutputViewBytes)
		if err != nil {
			return CommandOutput{}, fmt.Errorf("tac: the streamed output could not be read: %w", err)
		}
		out.Text, out.Truncated = text, truncated
	case len(cc.Output) > MaxOutputViewBytes:
		out.Text, out.Truncated = strings.ToValidUTF8(cc.Output[:MaxOutputViewBytes], ""), true
	default:
		out.Text = cc.Output
	}
	return out, nil
}

// readHead reads at most n bytes of a spill file. The path is the capture's own
// (never a request value), and the read is bounded.
func readHead(path string, n int) (string, bool, error) {
	f, err := os.Open(path) // #nosec G304 -- the capture's own spill file, never a request value
	if err != nil {
		return "", false, err
	}
	b, rerr := io.ReadAll(io.LimitReader(f, int64(n)+1))
	cerr := f.Close()
	if rerr != nil {
		return "", false, rerr
	}
	if cerr != nil {
		return "", false, cerr
	}
	if len(b) > n {
		return strings.ToValidUTF8(string(b[:n]), ""), true, nil
	}
	return string(b), false, nil
}

// OutputShaper applies one tenant's output views to one command's output. It is
// outputshape.Resolver in production; nil means shaping is not wired and the
// read returns the collected output alone.
type OutputShaper interface {
	Shape(ctx context.Context, tenant, dialect, command, output string) (outputshape.Result, error)
}

// HandleOutput serves GET /api/incidents/{id}/tac/output?index=N.
func (a *EscalateAPI) HandleOutput(w http.ResponseWriter, r *http.Request) {
	if a == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		a.deps.WriteError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	for k := range r.URL.Query() {
		if k != "index" && k != "as_tenant" {
			a.deps.WriteError(w, http.StatusBadRequest, fmt.Errorf("unknown query parameter %q (accepted: index)", clip(k, 32)))
			return
		}
	}
	index, err := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("index")))
	if err != nil || index < 0 || index >= maxCommandsPerCollection {
		a.deps.WriteError(w, http.StatusBadRequest, fmt.Errorf("index must be a command position from 0 to %d", maxCommandsPerCollection-1))
		return
	}
	subj, ok := a.deps.Resolve(w, r, false)
	if !ok {
		return
	}
	out, err := a.deps.Service.CommandOutput(subj.Tenant, subj.IncidentID, index)
	switch {
	case errors.Is(err, ErrNoCapture), errors.Is(err, ErrNoSuchCommand):
		http.NotFound(w, r)
		return
	case err != nil:
		a.deps.WriteError(w, http.StatusConflict, err)
		return
	}
	body := map[string]any{
		"output": out,
		"raw":    out.Text,
		"note":   "Raw is the output exactly as collected. Your view is computed from it when you look, and never stored; the TAC bundle carries the raw output.",
	}
	shaped := false
	if a.deps.Shaper == nil {
		body["view_note"] = "Output views are not available on this deployment."
	} else {
		res, serr := a.deps.Shaper.Shape(r.Context(), subj.Tenant, out.Dialect, out.Command, out.Text)
		switch {
		case serr != nil:
			// FAIL CLOSED: no partial overlay. The raw form is still the
			// operator's to read — it is what they could already download.
			body["view_withheld"] = outputshape.WithheldReason(serr)
		case len(res.Applied) == 0:
			body["view_note"] = "No output view applies to this command."
		default:
			body["view"] = res
			shaped = true
		}
	}
	a.deps.Audit(r, subj.Tenant, "tac.output.read", map[string]any{
		"incident_id": subj.IncidentID, "index": index, "command": out.Command,
		"bytes": out.Bytes, "shaped": shaped,
	})
	a.deps.WriteJSON(w, http.StatusOK, body)
}
