// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicelogin

import (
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
)

// Login is a person's own login on their devices.
type Login struct {
	Username   string
	Password   string
	PrivateKey string
	Passphrase string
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
}

func (w Who) key() (Who, bool) {
	w.Tenant = workspaceKey(w.Tenant)
	return w, w.Session != "" && w.User != "" && w.Tenant != ""
}

type held struct {
	username string
	secret   [3][]byte // password, private key, passphrase; zeroed on drop
	since    time.Time
	refused  map[string]bool // devices that rejected it
	inARow   int
	total    int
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
	// confirmed reports whether an administrator confirmed that device's key.
	confirmed func(tenant, device string) bool
	m         map[Who]*held
}

// NewHolder builds an empty holder. alive answers whether that session may still
// use a held login: signed in, within its time limits, the account and the
// workspace's choice unchanged. confirmed answers whether an administrator
// confirmed that the device is the right one: anybody's machine can say yes to a
// password, and a login typed for one device must not go there by itself. Both are
// asked on every use, without the lock held.
func NewHolder(now func() time.Time, alive func(Who) bool, confirmed func(tenant, device string) bool) (*Holder, error) {
	if now == nil || alive == nil || confirmed == nil {
		return nil, errors.New("devicelogin: the holder needs a clock, a liveness check and a device check")
	}
	return &Holder{now: now, alive: alive, confirmed: confirmed, m: map[Who]*held{}}, nil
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
		since:    h.now(), refused: map[string]bool{},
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
	confirmed := live && h.confirmed(who.Tenant, device)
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
	if !confirmed || e.refused[device] {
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

// Accepted records that a device took the held login.
func (h *Holder) Accepted(who Who) {
	who, _ = who.key()
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := h.m[who]; e != nil {
		e.inARow = 0
	}
}

// Refused records that a device rejected the held login. That device asks from
// now on; a second device in a row drops the login everywhere, so a changed
// password cannot lock the person's account across the network.
func (h *Holder) Refused(who Who, device string) {
	who, _ = who.key()
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.m[who]
	if e == nil || e.refused[device] {
		return
	}
	e.refused[device] = true
	e.total++
	if e.inARow++; e.inARow >= refusals || e.total >= maxRefusals {
		h.dropLocked(who)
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
