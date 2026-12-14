// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/ssh"
)

// offer.go — how ONE connection gives its login to the device, and what the way
// the connection then ended says about that login.

// AskFunc releases a password at the moment a device asks for it, instead of the
// caller carrying one. It gets the fingerprint of the key the device proved, and
// decides then whether that device may still have the password. answered, when
// not nil, is told once how the sign-in ended (nil: accepted). ctx ends with the
// handshake, so a release may wait but not hold the connection.
type AskFunc = func(ctx context.Context, fingerprint string) (password string, answered func(error), err error)

var (
	// ErrNotAccepted marks a sign-in that failed after the device was given the
	// password, whatever the device said. Some end the connection without a word
	// on a wrong password, and that counts against the account all the same.
	ErrNotAccepted = errors.New("the device did not accept the login")
	// ErrNotReleased marks a sign-in whose password may not, or no longer, be
	// given to this device. The device did not get it.
	ErrNotReleased = errors.New("the password was not sent")
)

// LoginRefused reports that the device was given the login and did not accept it:
// trying again can lock the account. It is wider than SignInResult, which names
// only what the device said.
func LoginRefused(err error) bool {
	return err != nil && (SignInResult(err) == SignInRefused || errors.Is(err, ErrNotAccepted))
}

// LoginUnusable is LoginRefused, or a login that may no longer be used here: a
// job on this one device has nothing left to try.
func LoginUnusable(err error) bool { return LoginRefused(err) || errors.Is(err, ErrNotReleased) }

// marked keeps the text of an error and adds a mark to it.
type marked struct{ error, mark error }

func (e marked) Error() string   { return e.error.Error() }
func (e marked) Unwrap() []error { return []error{e.error, e.mark} }

type offer struct {
	ctx context.Context
	ask AskFunc
	// onRelease runs when a released password is about to be given: the wait for
	// it must not count against the time the device has to check it.
	onRelease func()

	mu       sync.Mutex // the key is checked on the ssh library's own goroutine
	key      string     // the fingerprint the device proved
	given    bool
	withheld error
	answered func(error)
}

func (o *offer) keyShown(fingerprint string) {
	o.mu.Lock()
	o.key = fingerprint
	o.mu.Unlock()
}

func (o *offer) gave() {
	o.mu.Lock()
	o.given = true
	o.mu.Unlock()
}

// methods builds the SSH auth methods from the credentials.
//
// BOTH password and keyboard-interactive are offered with the same secret. The
// ssh client only attempts a configured method if its name is in the server's
// advertised list, and many network devices (Arista EOS, Cisco, Juniper, …)
// accept ONLY keyboard-interactive — offering password alone leaves "none" the
// only attempted method ("no supported methods remain").
func (o *offer) methods(c *Credentials) ([]ssh.AuthMethod, error) {
	var auth []ssh.AuthMethod
	if c.PrivateKey != "" {
		signer, err := ParsePrivateKey(c.PrivateKey, c.Passphrase)
		if err != nil {
			return nil, err
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	switch {
	case o.ask != nil:
		auth = append(auth, ssh.PasswordCallback(o.release), ssh.KeyboardInteractive(o.releaseToPrompt))
	case c.Password != "":
		pw := c.Password
		answer := answerPrompts(pw, maxPromptAnswers)
		auth = append(auth, ssh.PasswordCallback(func() (string, error) {
			o.gave()
			return pw, nil
		}), ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			answers, err := answer(name, instruction, questions, echos)
			if err == nil && len(answers) > 0 {
				o.gave()
			}
			return answers, err
		}))
	}
	return auth, nil
}

// release gives the password a single time, whichever way the device asks first:
// a second offer would count as a second failed sign-in.
func (o *offer) release() (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.given {
		return "", ErrUnexpectedPrompt
	}
	if o.withheld != nil {
		return "", o.withheld
	}
	pw, answered, err := o.ask(o.ctx, o.key)
	if err != nil {
		o.withheld = err
		return "", err
	}
	o.given, o.answered = true, answered
	if o.onRelease != nil {
		o.onRelease()
	}
	return pw, nil
}

func (o *offer) releaseToPrompt(name, instruction string, questions []string, echos []bool) ([]string, error) {
	// The prompt is judged before the password is asked for.
	answers, err := answerPrompts("", 1)(name, instruction, questions, echos)
	if err != nil || len(answers) == 0 {
		return answers, err
	}
	pw, err := o.release()
	if err != nil {
		return nil, err
	}
	return []string{pw}, nil
}

// ended says what the end of the sign-in means for the login, and passes it on.
// Call it exactly once, whether or not the sign-in worked.
func (o *offer) ended(err error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case err == nil:
	case o.withheld != nil:
		err = fmt.Errorf("the password was not sent: %w", o.withheld)
		if o.ctx.Err() == nil { // else it only took too long
			err = marked{err, ErrNotReleased}
		}
	// A person who gave up learned nothing about a login they typed. A directory
	// password counts all the same: the device is still checking it.
	case o.given && (o.ask != nil || !errors.Is(o.ctx.Err(), context.Canceled)):
		err = marked{err, ErrNotAccepted}
	}
	if o.answered != nil {
		o.answered(err)
	}
	return err
}
