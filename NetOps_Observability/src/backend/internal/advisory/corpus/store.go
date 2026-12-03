// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"netops/backend/internal/advisory/jsonguard"
)

// Store persists normalized advisories, one record per (source, id). The
// corpus is platform-global reference data (public vendor advisories, the same
// for every tenant) — it holds no tenant data, so it is not tenant-keyed; the
// per-tenant scoping happens where findings are emitted (advisory.EmitOptions).
type Store interface {
	// Put writes a (validated) record, replacing any record with the same id.
	Put(ctx context.Context, a Advisory) error
	// Get reads one record; ok is false when it does not exist.
	Get(ctx context.Context, source, id string) (Advisory, bool, error)
	// List reads every record of a source, sorted by file name (lower-cased id).
	List(ctx context.Context, source string) ([]Advisory, error)
	// Delete removes one record (absent is not an error).
	Delete(ctx context.Context, source, id string) error
	// Stamp is an opaque token that changes whenever the source's records do,
	// so a reader can cache an index and rebuild only on change.
	Stamp(ctx context.Context, source string) (string, error)
}

// Store errors.
var (
	ErrInvalidID = errors.New("corpus: invalid advisory id")
	ErrFull      = errors.New("corpus: source is at its record limit")
	ErrCorrupt   = errors.New("corpus: stored record failed validation")
)

// FileStoreOptions bounds a FileStore. Zero values take the defaults.
type FileStoreOptions struct {
	MaxRecordsPerSource int   // default 200 000 (Cisco has ~2.9k CSAF docs; NVD-scale CVE sets fit)
	MaxRecordBytes      int64 // default 8 MiB per record
}

// FileStore keeps one JSON file per advisory under <dir>/<source>/<id>.json.
// Writes are atomic (temp file + fsync + rename + directory fsync) and the
// encoding is deterministic, so the same advisory always produces the same
// bytes. Every read is re-validated: a stored record is untrusted input too.
type FileStore struct {
	dir  string
	opts FileStoreOptions
	// gen counts this instance's writes, so Stamp changes on every in-process
	// write even inside one filesystem timestamp tick.
	gen atomic.Uint64
}

// NewFileStore opens (creating, mode 0700) a corpus directory.
func NewFileStore(dir string, opts FileStoreOptions) (*FileStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("corpus: empty store directory")
	}
	if opts.MaxRecordsPerSource <= 0 {
		opts.MaxRecordsPerSource = 200_000
	}
	if opts.MaxRecordBytes <= 0 {
		opts.MaxRecordBytes = 8 << 20
	}
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("corpus: create store directory: %w", err)
	}
	return &FileStore{dir: dir, opts: opts}, nil
}

// FileName returns the on-disk name for an advisory id: the id lower-cased
// (vendor ids are case-insensitive — Cisco's CSAF file names are the
// lower-cased tracking id), spaces folded to "-" (Arista's ids are phrases:
// "Arista Networks Security Advisory 225"), restricted to [a-z0-9._-], at most
// 128 bytes, no leading dot or dash. Any other character is refused rather
// than folded, so an id can never traverse paths and two distinct ids cannot
// silently share a file through an over-eager fold.
func FileName(id string) (string, error) {
	n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(id)), " ", "-")
	if n == "" || len(n) > 128 || n[0] == '.' || n[0] == '-' {
		return "", fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return "", fmt.Errorf("%w: %q", ErrInvalidID, id)
		}
	}
	return n + ".json", nil
}

func validateID(id string) error {
	_, err := FileName(id)
	return err
}

// Validate checks a record before it is written or after it is read.
func Validate(a *Advisory) error {
	if !knownSource(a.Source) {
		return fmt.Errorf("%w: %q", ErrUnknownSource, a.Source)
	}
	if err := validateID(a.ID); err != nil {
		return err
	}
	if len(a.Remediations) > maxRemediations {
		return fmt.Errorf("%w: %d remediations", ErrCorrupt, len(a.Remediations))
	}
	if len(a.Title) > maxTitleBytes+4 || len(a.Summary) > maxSummaryBytes+4 || len(a.URL) > maxURLBytes {
		return fmt.Errorf("%w: text over bound", ErrCorrupt)
	}
	for _, v := range a.Vulnerabilities {
		if v.CVSS < 0 || v.CVSS > 10 {
			return fmt.Errorf("%w: CVSS %v out of range", ErrCorrupt, v.CVSS)
		}
		for _, p := range v.Platforms {
			if p.Key == "" || len(p.Versions) > maxVersionsPerPlat || len(p.Ranges) > maxRangesPerPlat ||
				len(p.Hardware) > maxHardware || len(p.NotAffected) > maxRangesPerPlat ||
				len(p.NotAffectedVersions) > maxVersionsPerPlat || len(p.Fixed) > maxRangesPerPlat ||
				len(p.Unparsed) > maxRangesPerPlat {
				return fmt.Errorf("%w: platform %q over bound", ErrCorrupt, p.Key)
			}
		}
	}
	return nil
}

// Encode is the deterministic on-disk encoding of a record (canonicalized
// first, so equal advisories encode to equal bytes).
func Encode(a Advisory) ([]byte, error) {
	finalize(&a)
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("corpus: encode %s/%s: %w", a.Source, a.ID, err)
	}
	return append(b, '\n'), nil
}

func (s *FileStore) sourceDir(source string) (string, error) {
	if !knownSource(source) {
		return "", fmt.Errorf("%w: %q", ErrUnknownSource, source)
	}
	return filepath.Join(s.dir, source), nil
}

func (s *FileStore) path(source, id string) (string, string, error) {
	dir, err := s.sourceDir(source)
	if err != nil {
		return "", "", err
	}
	name, err := FileName(id)
	if err != nil {
		return "", "", err
	}
	return dir, filepath.Join(dir, name), nil
}

// Put implements Store.
func (s *FileStore) Put(ctx context.Context, a Advisory) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := Validate(&a); err != nil {
		return err
	}
	dir, path, err := s.path(a.Source, a.ID)
	if err != nil {
		return err
	}
	data, err := Encode(a)
	if err != nil {
		return err
	}
	if int64(len(data)) > s.opts.MaxRecordBytes {
		return fmt.Errorf("%w: record %d bytes > %d", ErrCorrupt, len(data), s.opts.MaxRecordBytes)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("corpus: create source directory: %w", err)
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		n, err := s.count(dir)
		if err != nil {
			return err
		}
		if n >= s.opts.MaxRecordsPerSource {
			return fmt.Errorf("%w: %d records in %s", ErrFull, n, a.Source)
		}
	}
	s.gen.Add(1)
	return atomicWrite(dir, path, data)
}

// atomicWrite writes data to a temp file in dir, fsyncs it, renames it over
// path and fsyncs the directory — a reader sees the old record or the new one,
// never a torn write.
func atomicWrite(dir, path string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("corpus: temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func(cause error) error {
		if rmErr := os.Remove(tmpName); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			return errors.Join(cause, fmt.Errorf("corpus: remove temp file: %w", rmErr))
		}
		return cause
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(errors.Join(fmt.Errorf("corpus: write: %w", err), tmp.Close()))
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(errors.Join(fmt.Errorf("corpus: fsync: %w", err), tmp.Close()))
	}
	if err := tmp.Close(); err != nil {
		return cleanup(fmt.Errorf("corpus: close: %w", err))
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return cleanup(fmt.Errorf("corpus: chmod: %w", err))
	}
	if err := os.Rename(tmpName, path); err != nil {
		return cleanup(fmt.Errorf("corpus: rename: %w", err))
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- dir is the store's own validated source directory
	if err != nil {
		return fmt.Errorf("corpus: open directory for fsync: %w", err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return fmt.Errorf("corpus: fsync directory: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("corpus: close directory: %w", closeErr)
	}
	return nil
}

// Get implements Store.
func (s *FileStore) Get(ctx context.Context, source, id string) (Advisory, bool, error) {
	if err := ctx.Err(); err != nil {
		return Advisory{}, false, err
	}
	_, path, err := s.path(source, id)
	if err != nil {
		return Advisory{}, false, err
	}
	a, err := s.read(source, path)
	if errors.Is(err, fs.ErrNotExist) {
		return Advisory{}, false, nil
	}
	if err != nil {
		return Advisory{}, false, err
	}
	return a, true, nil
}

// read loads and re-validates one record: bounded, shape-checked, and its
// source / id must agree with where it was found.
func (s *FileStore) read(source, path string) (Advisory, error) {
	f, err := os.Open(path) // #nosec G304 -- path is built from a validated source + FileName
	if err != nil {
		return Advisory{}, err
	}
	data, readErr := jsonguard.ReadBounded(f, s.opts.MaxRecordBytes)
	closeErr := f.Close()
	if readErr != nil {
		return Advisory{}, fmt.Errorf("%w: %s: %w", ErrCorrupt, filepath.Base(path), readErr)
	}
	if closeErr != nil {
		return Advisory{}, fmt.Errorf("corpus: close %s: %w", filepath.Base(path), closeErr)
	}
	var a Advisory
	if err := jsonguard.Decode(data, s.opts.MaxRecordBytes, 16, &a); err != nil {
		return Advisory{}, fmt.Errorf("%w: %s: %w", ErrCorrupt, filepath.Base(path), err)
	}
	if err := Validate(&a); err != nil {
		return Advisory{}, fmt.Errorf("%w: %s: %w", ErrCorrupt, filepath.Base(path), err)
	}
	name, err := FileName(a.ID)
	if err != nil || a.Source != source || name != filepath.Base(path) {
		return Advisory{}, fmt.Errorf("%w: %s holds %s/%s", ErrCorrupt, filepath.Base(path), a.Source, a.ID)
	}
	return a, nil
}

// List implements Store. One corrupt record fails the whole listing: a
// silently partial corpus would answer "not affected" for advisories it
// dropped (fail closed — the caller reports UNASSESSED).
func (s *FileStore) List(ctx context.Context, source string) ([]Advisory, error) {
	dir, err := s.sourceDir(source)
	if err != nil {
		return nil, err
	}
	names, err := s.names(dir)
	if err != nil {
		return nil, err
	}
	if len(names) > s.opts.MaxRecordsPerSource {
		return nil, fmt.Errorf("%w: %d records in %s", ErrFull, len(names), source)
	}
	out := make([]Advisory, 0, len(names))
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		a, err := s.read(source, filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// names returns the record file names of a source directory, sorted.
func (s *FileStore) names(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("corpus: read %s: %w", filepath.Base(dir), err)
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if e.Type().IsRegular() && strings.HasSuffix(n, ".json") && !strings.HasPrefix(n, ".") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Count reports how many records a source holds (no record is read).
func (s *FileStore) Count(ctx context.Context, source string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	dir, err := s.sourceDir(source)
	if err != nil {
		return 0, err
	}
	return s.count(dir)
}

// Dir is the store's root directory.
func (s *FileStore) Dir() string { return s.dir }

func (s *FileStore) count(dir string) (int, error) {
	n, err := s.names(dir)
	return len(n), err
}

// Delete implements Store.
func (s *FileStore) Delete(ctx context.Context, source, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, path, err := s.path(source, id)
	if err != nil {
		return err
	}
	s.gen.Add(1)
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("corpus: delete: %w", err)
	}
	return syncDir(dir)
}

// Stamp implements Store: this instance's write generation, plus the source
// directory's modification time and record count (so a write by another
// process — the future sync — is seen too).
func (s *FileStore) Stamp(ctx context.Context, source string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir, err := s.sourceDir(source)
	if err != nil {
		return "", err
	}
	gen := strconv.FormatUint(s.gen.Load(), 10)
	st, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return gen + ":absent", nil
	}
	if err != nil {
		return "", fmt.Errorf("corpus: stat %s: %w", source, err)
	}
	n, err := s.count(dir)
	if err != nil {
		return "", err
	}
	return gen + ":" + strconv.FormatInt(st.ModTime().UnixNano(), 10) + ":" + strconv.Itoa(n), nil
}

// Upsert writes next unless the store already holds a newer revision
// (ErrStale), carrying forward any enrichment next lacks (see Merge).
func Upsert(ctx context.Context, s Store, next Advisory) error {
	prev, ok, err := s.Get(ctx, next.Source, next.ID)
	if err != nil {
		return err
	}
	if ok {
		if !newerOrEqual(next.Updated, prev.Updated) {
			return fmt.Errorf("%w: %s/%s %s < %s", ErrStale, next.Source, next.ID, next.Updated, prev.Updated)
		}
		next = Merge(prev, next)
	}
	return s.Put(ctx, next)
}
