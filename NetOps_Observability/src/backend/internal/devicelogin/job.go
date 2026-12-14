// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicelogin

import (
	"context"
	"errors"
	"strings"
	"sync"
)

// Request is how a person starting a job says how to sign in, when no login is
// saved for the device (owner, 2026-12-14). Both empty: the server asks.
type Request struct {
	Login struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		Key        string `json:"key"`
		Passphrase string `json:"passphrase"`
	} `json:"login"`
	// WithoutLogin goes on without signing in: what needs a login is then
	// reported as not done. A device that is down can still be escalated.
	WithoutLogin bool `json:"without_login"`
}

// ErrIncomplete: a typed login with a part missing.
var ErrIncomplete = errors.New("enter a username, and a password or a private key")

// Typed is the login the person typed; ok is false when they typed none.
func (r Request) Typed() (l Login, ok bool, err error) {
	if r.Login.Username == "" && r.Login.Password == "" && r.Login.Key == "" && r.Login.Passphrase == "" {
		return Login{}, false, nil
	}
	l = Login{Username: strings.TrimSpace(r.Login.Username), Password: r.Login.Password,
		PrivateKey: r.Login.Key, Passphrase: r.Login.Passphrase}
	if !l.complete() {
		return Login{}, false, ErrIncomplete
	}
	return l, true, nil
}

// ErrStopped: another device of the same job rejected this login.
var ErrStopped = errors.New("another device rejected this login, so it was not tried here")

// Lease is a person's login for ONE job. It belongs to the job, so it works after
// the request that started it has ended, and goes when the job does.
type Lease struct {
	Login  Login
	Source string
	// Answered gets each device's answer (nil: signed in). Optional.
	Answered func(device string, err error)
	// For returns the login for one device of the job, and false where it may not
	// be used: the device rejected it before, or is not a confirmed one. Optional.
	For func(device string) (Login, bool)
	// Refused tells a rejected login from any other failure.
	Refused func(error) bool

	once sync.Once
	turn chan struct{} // held while the login is still unproven
	mu   sync.Mutex
	good bool
	bad  bool
}

// LoginFor returns the login to try on a device; false means none.
func (l *Lease) LoginFor(device string) (Login, bool) {
	if l.For == nil {
		return l.Login, true
	}
	return l.For(device)
}

// Answer passes one device's answer on.
func (l *Lease) Answer(device string, err error) {
	if l.Answered != nil {
		l.Answered(device, err)
	}
}

func (l *Lease) state() (good, bad bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.good, l.bad
}

// Try signs in to one of several devices. Until one has accepted the login they
// are tried one at a time, and the first rejection ends it for all of them: one
// mistyped password must not count as a failure on every device and lock the
// person's account.
func (l *Lease) Try(ctx context.Context, device string, signIn func() error) error {
	l.once.Do(func() { l.turn = make(chan struct{}, 1) })
	if good, _ := l.state(); !good {
		select {
		case l.turn <- struct{}{}:
			defer func() { <-l.turn }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if _, bad := l.state(); bad {
		return ErrStopped
	}
	err := signIn()
	l.mu.Lock()
	switch {
	case err == nil:
		l.good = true
	case l.Refused == nil || l.Refused(err):
		l.bad = true
	}
	l.mu.Unlock()
	l.Answer(device, err)
	return err
}
