// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicelogin

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type world struct {
	at   time.Time
	dead map[string]bool
	mu   sync.Mutex
	// strange: devices no administrator confirmed.
	strange map[string]bool
}

func (w *world) now() time.Time { return w.at }
func (w *world) alive(who Who) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.dead[who.Session]
}

func newHolder(t *testing.T) (*Holder, *world) {
	t.Helper()
	w := &world{at: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC), dead: map[string]bool{}}
	h, err := NewHolder(w.now, w.alive, func(tenant, device string) bool { return tenant != "" && !w.strange[device] })
	if err != nil {
		t.Fatal(err)
	}
	return h, w
}

var (
	anna   = Who{Session: "s1", User: "anna", Tenant: "t_a"}
	secret = Login{Username: " anna ", Password: "typed-secret", Passphrase: "pp"}
)

func TestALoginIsHeldForOneSessionOnePersonAndOneWorkspace(t *testing.T) {
	h, _ := newHolder(t)
	if !h.Hold(anna, secret) {
		t.Fatal("the login was not held")
	}
	got, ok := h.Use(Who{Session: "s1", User: "anna", Tenant: " T_A "}, "sw1")
	if !ok || got.Username != "anna" || got.Password != "typed-secret" || got.Passphrase != "pp" {
		t.Fatalf("held login = %v %v", got.Username, ok)
	}
	for name, who := range map[string]Who{
		"another session":   {Session: "s2", User: "anna", Tenant: "t_a"},
		"another person":    {Session: "s1", User: "bob", Tenant: "t_a"},
		"another workspace": {Session: "s1", User: "anna", Tenant: "t_b"},
		"no session":        {User: "anna", Tenant: "t_a"},
		"no workspace":      {Session: "s1", User: "anna"},
	} {
		if _, ok := h.Use(who, "sw1"); ok {
			t.Errorf("%s reached the login", name)
		}
	}
}

func TestNothingIncompleteOrUnownedIsHeld(t *testing.T) {
	h, w := newHolder(t)
	w.dead["gone"] = true
	for name, c := range map[string]struct {
		who Who
		l   Login
	}{
		"no username":         {anna, Login{Password: "x"}},
		"no secret":           {anna, Login{Username: "anna"}},
		"no session (a key)":  {Who{User: "apikey:1", Tenant: "t_a"}, secret},
		"no device workspace": {Who{Session: "s1", User: "anna"}, secret},
		"a session that died": {Who{Session: "gone", User: "anna", Tenant: "t_a"}, secret},
	} {
		if h.Hold(c.who, c.l) {
			t.Errorf("%s: held", name)
		}
	}
	if n := h.Sweep(); n != 0 {
		t.Fatalf("%d logins held", n)
	}
}

// The bytes are zeroed, not only unlinked.
func TestALoginIsDroppedAndZeroed(t *testing.T) {
	for name, end := range map[string]func(*Holder, *world){
		"sign-out":           func(h *Holder, _ *world) { h.EndSession("s1") },
		"forgotten":          func(h *Holder, _ *world) { h.Forget(anna) },
		"the session ended":  func(h *Holder, w *world) { w.dead["s1"] = true; h.Use(anna, "sw1") },
		"the sweep":          func(h *Holder, w *world) { w.dead["s1"] = true; h.Sweep() },
		"twelve hours":       func(h *Holder, w *world) { w.at = w.at.Add(maxHold + time.Second); h.Username(anna, "sw1") },
		"two devices refuse": func(h *Holder, _ *world) { h.Refused(anna, "sw1"); h.Refused(anna, "sw2") },
		"a newer login":      func(h *Holder, _ *world) { h.Hold(anna, Login{Username: "anna", Password: "new"}) },
	} {
		t.Run(name, func(t *testing.T) {
			h, w := newHolder(t)
			h.Hold(anna, secret)
			password := h.m[anna].secret[0]
			end(h, w)
			if strings.Trim(string(password), "\x00") != "" {
				t.Error("the password is still in memory")
			}
			if l, ok := h.Use(anna, "sw3"); ok && l.Password != "new" {
				t.Error("the login can still be used")
			}
		})
	}
}

func TestARefusalStopsThatDeviceOnly(t *testing.T) {
	h, _ := newHolder(t)
	h.Hold(anna, secret)
	h.Refused(anna, "sw1")
	h.Refused(anna, "sw1") // the same device again is not a second device
	if _, ok := h.Use(anna, "sw1"); ok {
		t.Error("the login was offered again to the device that rejected it")
	}
	if _, ok := h.Use(anna, "sw2"); !ok {
		t.Fatal("one device's refusal dropped the login everywhere")
	}
	h.Accepted(anna)
	h.Refused(anna, "sw3")
	if _, ok := h.Use(anna, "sw2"); !ok {
		t.Error("two refusals with an accepted login between them dropped it")
	}
}

func TestTheHolderIsBoundedAndNeverPrints(t *testing.T) {
	h, _ := newHolder(t)
	for i := range maxHeld {
		h.Hold(Who{Session: fmt.Sprint(i), User: "u", Tenant: "t"}, secret)
	}
	if h.Hold(anna, secret) {
		t.Error("held past the limit")
	}
	if !h.Hold(Who{Session: "0", User: "u", Tenant: "t"}, secret) {
		t.Error("a full holder refused to replace a login it already holds")
	}
	if s := fmt.Sprintf("%v %+v %#v", secret, secret, secret); strings.Contains(s, "typed-secret") || strings.Contains(s, "anna") {
		t.Errorf("printed: %s", s)
	}
}

func TestTheHolderIsSafeUnderConcurrentUse(t *testing.T) {
	h, _ := newHolder(t)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			who := Who{Session: fmt.Sprint(i % 4), User: "u", Tenant: "t"}
			for range 200 {
				h.Hold(who, secret)
				if l, ok := h.Use(who, "sw"); ok && l.Password != "typed-secret" {
					t.Error("a half-wiped login was handed out")
				}
				h.Refused(who, fmt.Sprint(i))
				h.Accepted(who)
				h.EndSession(who.Session)
				h.Sweep()
			}
		}()
	}
	wg.Wait()
}

// One device accepts the old password by itself, from a local account. That must
// not buy the others an endless supply of wrong tries.
func TestADeviceThatAcceptsTheOldPasswordDoesNotHideTheOthers(t *testing.T) {
	h, err := NewHolder(time.Now, func(Who) bool { return true }, func(string, string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	who := Who{Session: "s", User: "u", Tenant: "t"}
	h.Hold(who, secret)
	given := 0
	for i := range 10 {
		device := fmt.Sprint("sw", i)
		if _, ok := h.Use(who, device); ok {
			given++
			h.Refused(who, device)
		}
		h.Accepted(who)
	}
	if given != maxRefusals || h.Len() != 0 {
		t.Errorf("%d devices got it and %d are held, want %d and 0", given, h.Len(), maxRefusals)
	}
}

// A login is typed for a device the person chose. Another one gets it by itself
// only when an administrator confirmed that it is the right device.
func TestAKeptLoginGoesToConfirmedDevicesOnly(t *testing.T) {
	h, w := newHolder(t)
	w.strange = map[string]bool{"new": true}
	h.Hold(anna, secret)
	if _, ok := h.Use(anna, "new"); ok {
		t.Error("an unconfirmed device was given the login")
	}
	if name, ok := h.Username(anna, "new"); ok {
		t.Errorf("the screen offers %q on an unconfirmed device", name)
	}
	if _, ok := h.Use(anna, "sw1"); !ok {
		t.Error("the unconfirmed device cost the login everywhere")
	}
	w.strange = nil // confirmed meanwhile
	if _, ok := h.Use(anna, "new"); !ok {
		t.Error("a device confirmed since is still refused")
	}
	if _, err := NewHolder(w.now, w.alive, nil); err == nil {
		t.Error("a holder without the device check was built")
	}
}
