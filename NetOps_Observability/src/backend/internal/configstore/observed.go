// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"netops/backend/internal/platformdb"
)

// observed.go — the ONE sealed "observed" configuration a sync check keeps per
// device, so an operator can see WHAT drifted (owner requirement 2026-12-02:
// "Sync is just verifying of any config changes to golden config").
//
// It is deliberately NOT a version:
//
//   - one file per device, overwritten in place — never a history, never listed,
//     never restorable, never content-addressed into the version register;
//   - written ONLY when a sync verdict is `drifted` (the golden text is already
//     a stored version, so an in-sync device needs nothing here), and deleted
//     when the device returns to in_sync, loses its baseline, or is removed;
//   - Postgres holds only its sha and when it was observed (config_drift_state
//     .observed_sha / observed_at, migration 0083), never a byte of it.
//
// The blob.go invariant holds here unchanged: NO CONFIGURATION TEXT IS EVER
// WRITTEN TO DISK IN PLAINTEXT. Put seals with the owning tenant's DEK (the same
// Sealer the version blobs use) under the AAD field ObservedField(device), and
// refuses any value that does not carry the sealer's marker. A file copied into
// another device's or another tenant's slot fails to open — no confused deputy.

// ObservedField renders the sealing AAD field id for a device's observed
// configuration. The tenant is bound by the Sealer itself (per-tenant DEK, AAD =
// tenant|field), so this names the device only.
func ObservedField(deviceID string) string { return "configstore.observed:" + deviceID }

// observedDir is the subdirectory of the config directory that holds observed
// blobs. Seg never produces a leading dot, so no tenant's directory can ever be
// named this — the two trees cannot collide.
const observedDir = ".observed"

// ObservedStore keeps the sealed observed configuration of drifted devices.
type ObservedStore struct {
	root   string
	sealer Sealer
}

// NewObservedStore creates (0700) the observed directory under configDir and
// returns the store. It refuses a dormant sealer for the same reason New does:
// a dormant vault passes plaintext through unchanged.
func NewObservedStore(configDir string, sealer Sealer) (*ObservedStore, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, errors.New("configstore: observed store needs the config directory")
	}
	if sealer == nil || !sealer.Active() {
		return nil, errors.New("configstore: observed store needs an active sealing provider")
	}
	if sealer.Marker() == "" {
		return nil, errors.New("configstore: sealer marker is required")
	}
	root := filepath.Join(configDir, observedDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("configstore: observed directory: %w", err)
	}
	// #nosec G302 -- a DIRECTORY: 0700 is owner-only and the tightest mode that
	// still permits traversal (blob.go's precedent).
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, fmt.Errorf("configstore: observed directory mode: %w", err)
	}
	return &ObservedStore{root: root, sealer: sealer}, nil
}

// Root is the observed directory (tests assert on its mode and contents).
func (o *ObservedStore) Root() string { return o.root }

// pathFor is the device's one observed file. The directory is Seg(tenant) for
// an operator reading the volume; the FILE NAME is the sha256 of (tenant,
// device), because Seg folds and truncates — "a.b" and "a-b", or two ids that
// share a 64-character prefix, would otherwise share one file and overwrite
// each other's observed configuration. No stored or requested value can escape
// the root.
func (o *ObservedStore) pathFor(tenant, deviceID string) (string, error) {
	if strings.TrimSpace(deviceID) == "" {
		return "", errors.New("configstore: observed configuration needs a device id")
	}
	name := SHA256Hex(NormTenant(tenant)+"\x00"+deviceID) + ".sealed"
	p := filepath.Join(o.root, Seg(tenant), name)
	rootClean := filepath.Clean(o.root)
	if !strings.HasPrefix(filepath.Clean(p), rootClean+string(os.PathSeparator)) {
		return "", errors.New("configstore: observed path escapes its directory")
	}
	return p, nil
}

// Put seals plaintext for the owning tenant and writes it 0600, replacing the
// device's previous observed configuration atomically.
func (o *ObservedStore) Put(tenant, deviceID, plaintext string) error {
	tenant = NormTenant(tenant)
	p, err := o.pathFor(tenant, deviceID)
	if err != nil {
		return err
	}
	sealed, err := o.sealer.Seal(tenant, ObservedField(deviceID), plaintext)
	if err != nil {
		return fmt.Errorf("configstore: seal observed configuration: %w", err)
	}
	if !strings.HasPrefix(sealed, o.sealer.Marker()) {
		// The structural guarantee: an unsealed value never reaches the disk.
		return errors.New("configstore: refusing to store an unsealed observed configuration")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return platformdb.WriteFileAtomic(p, []byte(sealed), 0o600)
}

// Get opens the device's observed configuration under the OWNING tenant. A
// missing file is ErrNotFound. A file sealed for another tenant or device fails
// to open (the AAD binds both).
func (o *ObservedStore) Get(tenant, deviceID string) (string, error) {
	tenant = NormTenant(tenant)
	p, err := o.pathFor(tenant, deviceID)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p) // #nosec G304 -- p is built from Seg-sanitized parts and containment-checked by pathFor
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrNotFound
		}
		return "", err
	}
	return o.sealer.Open(tenant, ObservedField(deviceID), string(b))
}

// Delete removes the device's observed configuration; an absent file is
// success (the delete is idempotent).
func (o *ObservedStore) Delete(tenant, deviceID string) error {
	p, err := o.pathFor(NormTenant(tenant), deviceID)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
