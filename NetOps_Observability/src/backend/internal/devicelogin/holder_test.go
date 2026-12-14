// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicelogin

import (
	"context"
	"errors"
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
	h, err := NewHolder(w.now, w.alive)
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
		"two devices refuse": func(h *Holder, _ *world) { h.Refused(anna, "sw1", true); h.Refused(anna, "sw2", true) },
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
	h.Refused(anna, "sw1", true)
	h.Refused(anna, "sw1", true) // the same device again is not a second device
	if _, ok := h.Use(anna, "sw1"); ok {
		t.Error("the login was offered again to the device that rejected it")
	}
	if _, ok := h.Use(anna, "sw2"); !ok {
		t.Fatal("one device's refusal dropped the login everywhere")
	}
	h.Accepted(anna, "sw0")
	h.Refused(anna, "sw3", true)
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
				h.Refused(who, fmt.Sprint(i), i%2 == 0)
				h.Accepted(who, "sw0")
				h.EndSession(who.Session)
				h.Sweep()
			}
		}()
	}
	wg.Wait()
}

// A Correlix password and a login typed for devices are never each other.
func TestTheKindsAreKeptApart(t *testing.T) {
	h, _ := newHolder(t)
	correlix := anna
	correlix.Kind = KindCorrelix
	if !h.Hold(correlix, Login{Username: "anna", Password: "directory"}) {
		t.Fatal("not held")
	}
	if _, ok := h.Use(anna, "sw1"); ok {
		t.Error("the Correlix password was used as a typed login")
	}
	h.Hold(anna, secret)
	if l, _ := h.Use(correlix, "sw1"); l.Password != "directory" {
		t.Error("a typed login replaced the Correlix password")
	}
	h.EndSession("s1")
	if n := h.Len(); n != 0 {
		t.Errorf("%d held after the session ended", n)
	}
}

var correlixAnna = Who{Session: "s1", User: "anna", Tenant: "t_a", Kind: KindCorrelix}

// A password changed in the directory is refused by every device. However many
// are opened at once, from however many browsers, only two may get to say so.
func TestAnUnprovenPasswordIsTriedOneDeviceAtATime(t *testing.T) {
	h, _ := newHolder(t)
	second := correlixAnna
	second.Session = "s2"
	for _, who := range []Who{correlixAnna, second} {
		if !h.Hold(who, secret) {
			t.Fatal("not held")
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	given, now, most := 0, 0, 0
	for i := range 16 {
		wg.Go(func() {
			who, device := correlixAnna, fmt.Sprintf("sw%d", i)
			if i%2 == 1 {
				who = second
			}
			_, done, err := h.Release(t.Context(), who, device)
			if err != nil {
				return
			}
			mu.Lock()
			given, now = given+1, now+1
			most = max(most, now)
			mu.Unlock()
			time.Sleep(2 * time.Millisecond)
			mu.Lock()
			now--
			mu.Unlock()
			h.Refused(who, device, true)
			done()
		})
	}
	wg.Wait()
	if given != refusals || most != 1 || h.Len() != 0 {
		t.Errorf("%d devices got it, %d at once, %d still held; want %d, 1, 0", given, most, h.Len(), refusals)
	}
	if len(h.turns) != 0 {
		t.Errorf("%d turns left behind", len(h.turns))
	}
}

func TestAProvenPasswordDoesNotWait(t *testing.T) {
	h, w := newHolder(t)
	h.Hold(correlixAnna, secret)
	_, first, err := h.Release(t.Context(), correlixAnna, "sw1")
	if err != nil {
		t.Fatal(err)
	}
	busy := func(device string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		_, done, err := h.Release(ctx, correlixAnna, device)
		if err == nil {
			done()
		}
		return err
	}
	if err := busy("sw2"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a second device while the first is unproven = %v", err)
	}
	h.Accepted(correlixAnna, "sw0")
	if err := busy("sw2"); err != nil {
		t.Errorf("a proven password waits: %v", err)
	}
	// One refusal, or a minute, and it is unproven again.
	h.Refused(correlixAnna, "sw3", true)
	if err := busy("sw2"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("after a refusal = %v", err)
	}
	h.Accepted(correlixAnna, "sw0")
	w.at = w.at.Add(proven)
	if err := busy("sw2"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a minute later = %v", err)
	}
	first()
	first() // calling it again must not free somebody else's turn
	if err := busy("sw2"); err != nil {
		t.Errorf("after the first is done = %v", err)
	}
}

// A newer password, from a sign-in after the change, is not the one refused.
func TestARefusalDropsOnlyThatPassword(t *testing.T) {
	h, _ := newHolder(t)
	newer := correlixAnna
	newer.Session = "s2"
	h.Hold(correlixAnna, secret)
	h.Hold(newer, Login{Username: "anna", Password: "changed"})
	h.Refused(correlixAnna, "sw1", true)
	h.Refused(correlixAnna, "sw2", true)
	if _, _, err := h.Release(t.Context(), correlixAnna, "sw3"); !errors.Is(err, ErrGone) {
		t.Errorf("the old password = %v", err)
	}
	if pw, done, err := h.Release(t.Context(), newer, "sw1"); err != nil || pw != "changed" {
		t.Errorf("the new password = %v", err)
	} else {
		done()
	}
}

// A device that took the password and later only dropped a connection is tried
// again, but still counts toward the two in a row.
func TestADroppedConnectionOnAKnownDevice(t *testing.T) {
	h, _ := newHolder(t)
	h.Hold(correlixAnna, secret)
	h.Accepted(correlixAnna, "sw1")
	h.Refused(correlixAnna, "sw1", false)
	if _, ok := h.Username(correlixAnna, "sw1"); !ok {
		t.Error("the device that knows the password is not tried again")
	}
	h.Refused(correlixAnna, "sw1", false)
	if h.Len() != 0 {
		t.Error("two in a row must drop it")
	}
	h.Hold(correlixAnna, secret)
	h.Accepted(correlixAnna, "sw1")
	h.Refused(correlixAnna, "sw1", true)
	h.Refused(correlixAnna, "sw2", false)
	if h.Len() != 0 {
		t.Error("a refusal and a drop in a row must drop it")
	}
}

// Those waiting go ahead together once a device has accepted the password.
func TestAnAcceptanceLetsTheOthersGo(t *testing.T) {
	h, _ := newHolder(t)
	h.Hold(correlixAnna, secret)
	_, first, err := h.Release(t.Context(), correlixAnna, "sw1")
	if err != nil {
		t.Fatal(err)
	}
	var out, all sync.WaitGroup
	out.Add(2)
	for _, device := range []string{"sw2", "sw3"} {
		all.Go(func() {
			_, done, err := h.Release(t.Context(), correlixAnna, device)
			out.Done()
			if err != nil {
				t.Error(err)
				return
			}
			out.Wait() // both have it at the same time, or this never ends
			done()
		})
	}
	h.Accepted(correlixAnna, "sw1")
	first()
	all.Wait()
}

// One device accepts the old password by itself, from a local account. That must
// not buy another that only hangs up an endless supply of wrong tries.
func TestADeviceThatAcceptsTheOldPasswordDoesNotHideTheOthers(t *testing.T) {
	h, w := newHolder(t)
	h.Hold(correlixAnna, secret)
	h.Accepted(correlixAnna, "sw1")
	given := 0
	for range 10 {
		w.at = w.at.Add(proven)
		if _, done, err := h.Release(t.Context(), correlixAnna, "sw1"); err == nil {
			given++
			h.Refused(correlixAnna, "sw1", false)
			done()
		}
		h.Accepted(correlixAnna, "local")
	}
	if given != 2 {
		t.Errorf("sw1 got it %d times, want 2", given)
	}
	// And over many devices, the directory sees a bounded number of failures.
	h.Hold(correlixAnna, secret)
	given = 0
	for i := range 10 {
		w.at = w.at.Add(proven)
		device := fmt.Sprintf("other%d", i)
		if _, done, err := h.Release(t.Context(), correlixAnna, device); err == nil {
			given++
			h.Refused(correlixAnna, device, true)
			done()
		}
		h.Accepted(correlixAnna, "local")
	}
	if given != maxRefusals || h.Len() != 0 {
		t.Errorf("%d devices got it and %d are held, want %d and 0", given, h.Len(), maxRefusals)
	}
}
