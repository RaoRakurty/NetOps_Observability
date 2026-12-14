// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// signins.go — do the devices still accept Correlix? A password changed on the
// network side stops backup, capture, diagnostics and verification at once, and
// nothing said so until somebody needed one of them (tracker 547).
//
// What counts is each device's LAST answer, not the number of failures: one
// device that is tried every five minutes must not look like a hundred.

// The outcomes of a sign-in.
const (
	SignInOK          = "ok"
	SignInRefused     = "refused"     // the device rejected the login
	SignInHostKey     = "host_key"    // the device's key is not the one it had
	SignInUnreachable = "unreachable" // no connection: nothing is known of the login
	SignInOther       = "other"
)

var signInResults = []string{SignInOK, SignInRefused, SignInHostKey, SignInUnreachable, SignInOther}

// signInKeep is how long an answer counts. The daily backup asks every device
// once, so a device still in use is always younger than this.
const signInKeep = 26 * time.Hour

// SignInResult classifies the error Connect returned.
func SignInResult(err error) string {
	switch {
	case err == nil:
		return SignInOK
	case errors.Is(err, ErrHostKeyMismatch):
		return SignInHostKey
	case errors.Is(err, errDial):
		return SignInUnreachable
	// x/crypto/ssh has no type for these, only the text.
	case errors.Is(err, ErrUnexpectedPrompt),
		strings.Contains(err.Error(), "unable to authenticate"),
		strings.Contains(strings.ToLower(err.Error()), "too many authentication failures"):
		return SignInRefused
	}
	return SignInOther
}

// ErrNotAccepted marks a sign-in that failed after the device was given the
// password, whatever the device said. Some end the connection without a word on a
// wrong password, and that counts against the account all the same.
var ErrNotAccepted = errors.New("the device did not accept the login")

// LoginRefused reports that the device was given the login and did not accept it:
// trying again can lock the account. It is wider than SignInResult, which names
// only what the device said.
func LoginRefused(err error) bool {
	return err != nil && (SignInResult(err) == SignInRefused || errors.Is(err, ErrNotAccepted))
}

// marked keeps the text of an error and adds a mark to it.
type marked struct{ error, mark error }

func (e marked) Error() string   { return e.error.Error() }
func (e marked) Unwrap() []error { return []error{e.error, e.mark} }

// judged marks a failed sign-in whose password the device was given. A person who
// gave up learned nothing about their login.
func judged(ctx context.Context, given *atomic.Bool, err error) error {
	if err == nil || !given.Load() || errors.Is(ctx.Err(), context.Canceled) {
		return err
	}
	return marked{err, ErrNotAccepted}
}

type signInKey struct{ tenant, device string }

type signIn struct {
	result string
	at     time.Time
}

// SignIns remembers how the last sign-in on each device ended. The zero value
// is not usable; a nil *SignIns records nothing.
type SignIns struct {
	now    func() time.Time
	mu     sync.Mutex
	last   map[signInKey]signIn
	totals map[string]uint64
}

// NewSignIns builds an empty record. now is the clock; nil uses the real one.
func NewSignIns(now func() time.Time) *SignIns {
	if now == nil {
		now = time.Now
	}
	return &SignIns{now: now, last: map[signInKey]signIn{}, totals: map[string]uint64{}}
}

// Record notes the outcome of one sign-in with a saved login. A caller that gave
// up learned nothing about the device, so that is not recorded.
func (s *SignIns) Record(tenant, device string, err error) {
	if s == nil || errors.Is(err, context.Canceled) {
		return
	}
	result := SignInResult(err)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totals[result]++
	s.last[signInKey{tenant, device}] = signIn{result, s.now()}
}

// WriteMetrics emits the counts in Prometheus text format. They carry no tenant
// and no device (§3a): the Config Drift page says which device it is.
func (s *SignIns) WriteMetrics(w io.Writer) {
	if s == nil {
		return
	}
	devices, totals := map[string]int{}, map[string]uint64{}
	s.mu.Lock()
	for k, v := range s.last {
		if s.now().Sub(v.at) > signInKeep {
			delete(s.last, k) // removed from the inventory, or no longer asked
			continue
		}
		devices[v.result]++
	}
	for r, n := range s.totals {
		totals[r] = n
	}
	s.mu.Unlock()
	fmt.Fprint(w, "# HELP netops_device_sign_ins_total Sign-ins to devices with a saved login, by result.\n")
	fmt.Fprint(w, "# TYPE netops_device_sign_ins_total counter\n")
	for _, r := range signInResults {
		fmt.Fprintf(w, "netops_device_sign_ins_total{result=%q} %d\n", r, totals[r])
	}
	fmt.Fprint(w, "# HELP netops_device_sign_in_devices Devices by the result of their last sign-in with a saved login, over the last 26 hours.\n")
	fmt.Fprint(w, "# TYPE netops_device_sign_in_devices gauge\n")
	for _, r := range signInResults {
		fmt.Fprintf(w, "netops_device_sign_in_devices{result=%q} %d\n", r, devices[r])
	}
}
