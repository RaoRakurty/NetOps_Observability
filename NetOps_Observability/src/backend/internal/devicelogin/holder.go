// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicelogin

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// Held logins live in this process's memory only: never in a store, a log or a
// response. Bounds on how long and how many.
const (
	maxHold  = 12 * time.Hour
	maxHeld  = 2000
	refusals = 2 // devices in a row that rejected it before it is dropped
	// maxRefusals is how many may reject it in all. A device can accept an old
	// password by itself, from a local account, and that resets the row.
	maxRefusals = 4
	// proven is how long after a device accepted a Correlix sign-in several
	// devices may be given it at the same time.
	proven = time.Minute
)

// Login is a person's own login on their devices.
type Login struct {
	Username   string
	Password   string
	PrivateKey string
	Passphrase string
	// Ask stands in for the password of a Correlix sign-in: that one is never
	// copied into a job (Holder.Release).
	Ask func(ctx context.Context, fingerprint string) (password string, answered func(error), err error)
}

// String keeps the login out of anything that prints a value holding one.
func (Login) String() string { return "[device login]" }

// GoString is String for %#v.
func (Login) GoString() string { return "[device login]" }

// Wipe drops every reference this value has to the login.
func (l *Login) Wipe() { *l = Login{} }

func (l Login) complete() bool {
	return strings.TrimSpace(l.Username) != "" && (l.Password != "" || l.PrivateKey != "")
}

// Who names whose login it is and where it may be used: one browser session of
// one person, on the devices of one workspace. All three are always required, so
// a login typed for one workspace never reaches another workspace's device.
type Who struct {
	Session string
	User    string
	Tenant  string // the workspace that OWNS the device
	Kind    Kind
}

// Kind keeps a person's Correlix password apart from a device login they typed:
// each is used only while the workspace's choice is the one it was held under.
type Kind string

// The kinds.
const (
	KindTyped    Kind = ""
	KindCorrelix Kind = "correlix" // the password of their Correlix sign-in
)

func (w Who) key() (Who, bool) {
	w.Tenant = workspaceKey(w.Tenant)
	return w, w.Session != "" && w.User != "" && w.Tenant != ""
}

type held struct {
	username string
	secret   [3][]byte // password, private key, passphrase; zeroed on drop
	since    time.Time
	refused  map[string]bool // devices that rejected it
	took     map[string]bool // devices that accepted it
	inARow   int
	total    int
	accepted time.Time // the last time a device took it, if none refused it since
}

// wipe zeroes the bytes this package owns. Copies the caller or the runtime made
// are outside its reach.
func (h *held) wipe() {
	for i := range h.secret {
		clear(h.secret[i])
		h.secret[i] = nil
	}
}

// Holder keeps a login a person typed for the rest of their Correlix session.
type Holder struct {
	mu    sync.Mutex
	now   func() time.Time
	alive func(Who) bool
	m     map[Who]*held
	turns map[string]*turn // person → the sign-in under way with an unproven password
}

// turn lets one sign-in at a time try a person's password. users counts who holds
// or waits for it, so the last one out removes it.
type turn struct {
	free  chan struct{}
	users int
}

// NewHolder builds an empty holder. alive answers whether that session may still
// use a held login: signed in, within its time limits, the account and the
// workspace's choice unchanged. It is asked on every use, without the lock held.
func NewHolder(now func() time.Time, alive func(Who) bool) (*Holder, error) {
	if now == nil || alive == nil {
		return nil, errors.New("devicelogin: the holder needs a clock and a liveness check")
	}
	return &Holder{now: now, alive: alive, m: map[Who]*held{}, turns: map[string]*turn{}}, nil
}

// Hold keeps a login a device has just ACCEPTED. It reports whether it is held.
// A full holder refuses: the person is asked again next time.
func (h *Holder) Hold(who Who, l Login) bool {
	who, ok := who.key()
	if !ok || !l.complete() || !h.alive(who) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if old := h.m[who]; old != nil {
		old.wipe()
	} else if len(h.m) >= maxHeld {
		return false
	}
	h.m[who] = &held{
		username: strings.TrimSpace(l.Username),
		secret:   [3][]byte{[]byte(l.Password), []byte(l.PrivateKey), []byte(l.Passphrase)},
		since:    h.now(), refused: map[string]bool{}, took: map[string]bool{},
	}
	return true
}

// with runs use on the entry for device, dropping the entry first when it may no
// longer be used. The caller must not hold the lock.
func (h *Holder) with(who Who, device string, use func(*held)) bool {
	who, ok := who.key()
	if !ok {
		return false
	}
	live := h.alive(who)
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.m[who]
	if e == nil {
		return false
	}
	if !live || h.now().Sub(e.since) > maxHold {
		h.dropLocked(who)
		return false
	}
	if e.refused[device] {
		return false // asked for on this device; still good elsewhere
	}
	use(e)
	return true
}

// Username is the held login's name for this device, for the screen to show.
func (h *Holder) Username(who Who, device string) (name string, ok bool) {
	ok = h.with(who, device, func(e *held) { name = e.username })
	return name, ok
}

// Use returns the held login for this device.
func (h *Holder) Use(who Who, device string) (l Login, ok bool) {
	ok = h.with(who, device, func(e *held) {
		l = Login{Username: e.username, Password: string(e.secret[0]), PrivateKey: string(e.secret[1]), Passphrase: string(e.secret[2])}
	})
	return l, ok
}

// ErrGone: the held password may no longer be used on this device.
var ErrGone = errors.New("your Correlix sign-in can no longer be used on this device; sign in to Correlix again, or enter your login for the device")

// Release hands a held password to ONE sign-in that is about to offer it, after
// asking again whether it may still be used. Until a device has accepted it a
// short while ago, a person's sign-ins go one at a time, over all their sessions:
// a password changed in the directory would otherwise be refused by every device
// they open at once, and lock their account. Call done when the sign-in is over,
// after Accepted or Refused.
func (h *Holder) Release(ctx context.Context, who Who, device string) (password string, done func(), err error) {
	var turn func()
	for {
		fresh := false
		// Read again after the wait: the sign-in before this one may have ended the
		// password's use, or proved it, and then nobody else has to wait.
		if !h.with(who, device, func(e *held) {
			password = string(e.secret[0])
			fresh = h.now().Sub(e.accepted) < proven
		}) {
			if turn != nil {
				turn()
			}
			return "", nil, ErrGone
		}
		switch {
		case fresh && turn != nil:
			turn()
			return password, func() {}, nil
		case fresh:
			return password, func() {}, nil
		case turn != nil:
			return password, turn, nil
		}
		if turn, err = h.takeTurn(ctx, who.User); err != nil {
			return "", nil, err
		}
	}
}

func (h *Holder) takeTurn(ctx context.Context, user string) (done func(), err error) {
	h.mu.Lock()
	t := h.turns[user]
	if t == nil {
		t = &turn{free: make(chan struct{}, 1)}
		h.turns[user] = t
	}
	t.users++
	h.mu.Unlock()
	leave := func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if t.users--; t.users == 0 {
			delete(h.turns, user)
		}
	}
	select {
	case t.free <- struct{}{}:
		return sync.OnceFunc(func() { <-t.free; leave() }), nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}

// sameLocked is every entry that holds the same password as who's. The devices
// and the directory see one account, however many browsers it is signed in from.
func (h *Holder) sameLocked(who Who) []Who {
	e := h.m[who]
	if e == nil {
		return nil
	}
	if who.Kind != KindCorrelix {
		return []Who{who}
	}
	var out []Who
	for w, o := range h.m {
		if w.User == who.User && w.Kind == who.Kind && bytes.Equal(o.secret[0], e.secret[0]) {
			out = append(out, w)
		}
	}
	return out
}

// Accepted records that a device took the held login.
func (h *Holder) Accepted(who Who, device string) {
	who, _ = who.key()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, w := range h.sameLocked(who) {
		e := h.m[w]
		e.inARow, e.accepted, e.took[device] = 0, h.now(), true
	}
}

// Refused records that a device did not accept the held login. That device asks
// from now on; a second time in a row drops the login everywhere, so a changed
// password cannot lock the person's account across the network.
//
// said is false when the device only ended the connection. One that took the login
// before may then be tried again: a capture has to clean up after itself.
func (h *Holder) Refused(who Who, device string, said bool) {
	who, _ = who.key()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, w := range h.sameLocked(who) {
		e := h.m[w]
		if e.refused[device] {
			continue
		}
		e.refused[device], e.accepted = said || !e.took[device], time.Time{}
		if !said {
			delete(e.took, device) // one more try, not one after every drop
		}
		e.total++
		if e.inARow++; e.inARow >= refusals || e.total >= maxRefusals {
			h.dropLocked(w)
		}
	}
}

func (h *Holder) dropLocked(who Who) {
	if e := h.m[who]; e != nil {
		e.wipe()
		delete(h.m, who)
	}
}

// Forget drops what one person's session holds for one workspace.
func (h *Holder) Forget(who Who) {
	who, _ = who.key()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dropLocked(who)
}

// EndSession drops everything a Correlix session holds.
func (h *Holder) EndSession(session string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for who := range h.m {
		if who.Session == session {
			h.dropLocked(who)
		}
	}
}

// Sweep drops every login that may no longer be used, so a closed browser does
// not leave one in memory. It returns how many are still held.
func (h *Holder) Sweep() int {
	h.mu.Lock()
	all := make([]Who, 0, len(h.m))
	for who := range h.m {
		all = append(all, who)
	}
	h.mu.Unlock()
	for _, who := range all {
		h.with(who, "", func(*held) {})
	}
	return h.Len()
}

// Len is how many logins are held, without checking them.
func (h *Holder) Len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.m)
}
