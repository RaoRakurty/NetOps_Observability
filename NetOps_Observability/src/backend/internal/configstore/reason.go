// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"

	"netops/backend/internal/devicessh"
)

// reason.go — what an operator READS when a capture fails.
//
// Before this file a failed capture stored its raw Go error run through the log
// scrubber, which caps a value at 64 bytes. The one failure every new install
// hits first therefore reached the screen as
//
//	capture credentials unavailable: no config-capture credential co…
//
// with the actionable half cut off, and the device list rendered it as "Not
// captured" besides (owner report 2026-11-30: "Backup now doesn't work. Sync
// says not captured"). A failure the operator can act on is now classified
// into a sentence that says what is wrong and where to fix it; only an
// unclassified error keeps the scrubbed raw text.
//
// The classification reads TYPED errors (sentinels, net.OpError, syscall
// numbers). The single exception is the SSH authentication refusal:
// golang.org/x/crypto/ssh reports it only as text ("unable to authenticate"),
// with no exported type to match.

// The capture failure sentinels the classification keys on.
var (
	// ErrNoCredential: no complete backup login resolves for the device.
	ErrNoCredential = errors.New("no device login is set")
	// ErrHostKeyMismatch: the device presented a key that differs from the pin.
	ErrHostKeyMismatch = devicessh.ErrHostKeyMismatch
	// ErrCLIRefused: the CLI answered the read command with a refusal.
	ErrCLIRefused = errors.New("device refused the capture command")
	// ErrEmptyConfig: the command succeeded but returned nothing to store.
	ErrEmptyConfig = errors.New("device returned an empty configuration")
)

// CodeBackupLoginMissing is the machine-readable code "Back up now" answers
// with when the device has no backup login, so the UI can link to the place
// that sets one rather than parse a sentence.
const CodeBackupLoginMissing = "backup_login_missing"

// LoginPlaceHint names where an operator sets the device login. One spelling,
// used by every sentence below and asserted by the UI test that renders it.
const LoginPlaceHint = "Administration → Discovery → Device Logins"

// NoDeviceLoginMessage is what every device-reading feature (backup, sync,
// diagnostics, TAC collect, packet capture) says when no login resolves. It
// names the product page, never an environment variable: a customer never puts
// a login in .env (owner rule 2026-12-07).
const NoDeviceLoginMessage = "No device login is set. Set a read-only SSH login under " + LoginPlaceHint + "."

// Operator-facing failure sentences. Constant text, authored here: no device or
// request byte ever reaches one, so they need no scrubbing.
const (
	reasonNoLogin = NoDeviceLoginMessage + " Then back up again."
	reasonAuth    = "The device rejected the backup login (wrong username, password or key). " +
		"Check the login under " + LoginPlaceHint + "."
	reasonHostKey = "The device's SSH host key has changed since Correlix first connected, so the backup " +
		"was refused (possible man-in-the-middle). If the device was replaced or re-keyed, " +
		"remove its saved SSH key on the device's Overview tab."
	reasonPinsUnreadable = "Correlix could not read its saved device keys, so it cannot verify any device " +
		"and the backup was refused. Check the Correlix data volume."
	reasonNoVendor = "Correlix has no read-only backup command for this device's platform " +
		"(its vendor/OS was not recognised)."
	reasonNoAddress = "The device has no management address to connect to."
	reasonTooLarge  = "The configuration was larger than the 4 MiB capture limit."
	reasonRefused   = "The device refused the read command. The backup login needs permission to read " +
		"the running configuration (for example Cisco privilege 15)."
	reasonEmpty       = "The device returned an empty configuration."
	reasonUnreachable = "The device did not answer over SSH in time (the connection or the read timed out)."
	reasonConnRefused = "The device refused the SSH connection (is SSH enabled on it?)."
	reasonNoRoute     = "Correlix has no network path to the device's SSH address (network or host unreachable). " +
		"Check that the management address is reachable from Correlix."
	reasonBadKey = "The saved SSH key for the backup login could not be read. Save it again under " +
		LoginPlaceHint + "."
)

// FailureReason maps a capture error to the sentence an operator reads. known
// is false for an error it does not recognise; the caller then stores the
// scrubbed raw text instead.
func FailureReason(err error) (reason string, known bool) {
	if err == nil {
		return "", false
	}
	switch {
	case errors.Is(err, ErrNoCredential):
		return reasonNoLogin, true
	case errors.Is(err, ErrHostKeyMismatch):
		return reasonHostKey, true
	case errors.Is(err, devicessh.ErrHostKeyUnverified):
		return reasonPinsUnreadable, true
	case errors.Is(err, ErrNoVendor):
		return reasonNoVendor, true
	case errors.Is(err, ErrNoAddress):
		return reasonNoAddress, true
	case errors.Is(err, ErrTooLarge):
		return reasonTooLarge, true
	case errors.Is(err, ErrCLIRefused):
		return reasonRefused, true
	case errors.Is(err, ErrEmptyConfig):
		return reasonEmpty, true
	case errors.Is(err, devicessh.ErrInvalidKey):
		return reasonBadKey, true
	case errors.Is(err, syscall.ECONNREFUSED):
		return reasonConnRefused, true
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return reasonNoRoute, true
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return reasonUnreachable, true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return reasonUnreachable, true
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		return reasonAuth, true
	}
	return "", false
}

// CredentialChecker is the OPTIONAL capability of a Gateway to say, without
// dialling, whether a capture could start at all. The production SSHGateway
// has it; a test gateway need not.
type CredentialChecker interface {
	CheckCredentials(ctx context.Context, dev Device) error
}

// Preflight reports why a capture of dev cannot start, before anything is
// dialled: no backup command for its platform, no address, or no backup login.
// nil means "worth trying". It runs the same checks the capture itself makes,
// in the same order, so it cannot refuse a device the capture would accept.
func (m *Manager) Preflight(ctx context.Context, dev Device) error {
	if _, bound := CaptureCommand(VendorFromPlatform(dev.Platform())); !bound {
		return ErrNoVendor
	}
	if cc, ok := m.deps.Gateway.(CredentialChecker); ok {
		return cc.CheckCredentials(ctx, dev)
	}
	return nil
}
