// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicelogin

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

var errRefused, errDown = errors.New("refused"), errors.New("no answer")

func testLease() *Lease {
	return &Lease{Refused: func(err error) bool { return errors.Is(err, errRefused) }}
}

func tryAll(l *Lease, n int, answer func(i int) error) (tried int32, errs []error) {
	errs = make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = l.Try(context.Background(), strconv.Itoa(i), func() error {
				atomic.AddInt32(&tried, 1)
				return answer(i)
			})
		}()
	}
	wg.Wait()
	return tried, errs
}

func TestAMistypedPasswordReachesOneDevice(t *testing.T) {
	tried, errs := tryAll(testLease(), 8, func(int) error { return errRefused })
	if tried != 1 {
		t.Errorf("the wrong password was sent to %d devices, want 1", tried)
	}
	stopped := 0
	for _, err := range errs {
		if errors.Is(err, ErrStopped) {
			stopped++
		}
	}
	if stopped != 7 {
		t.Errorf("%d devices were spared, want 7", stopped)
	}
}

// A device that is down says nothing about the login, so the next one is tried.
func TestAnUnreachableDeviceDoesNotEndTheJob(t *testing.T) {
	tried, _ := tryAll(testLease(), 5, func(i int) error {
		if i%2 == 0 {
			return errDown
		}
		return nil
	})
	if tried != 5 {
		t.Errorf("%d devices tried, want 5", tried)
	}
}

func TestTryStopsWaitingWithItsContext(t *testing.T) {
	l := testLease()
	inside, done := make(chan struct{}), make(chan struct{})
	go func() {
		_ = l.Try(context.Background(), "slow", func() error { close(inside); <-done; return nil })
	}()
	<-inside
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Try(ctx, "next", func() error { t.Error("signed in after its time was up"); return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	close(done)
}

func TestRequestTyped(t *testing.T) {
	var r Request
	if _, ok, err := r.Typed(); ok || err != nil {
		t.Errorf("nothing typed = %v, %v", ok, err)
	}
	r.Login.Username = " noc "
	if _, _, err := r.Typed(); !errors.Is(err, ErrIncomplete) {
		t.Errorf("no password = %v", err)
	}
	r.Login.Password = " p "
	if l, ok, err := r.Typed(); !ok || err != nil || l.Username != "noc" || l.Password != " p " {
		t.Errorf("typed = %v, %v (a password is never trimmed)", ok, err)
	}
}
