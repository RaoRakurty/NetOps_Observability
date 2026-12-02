// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"netops/backend/internal/advisory"
)

func newStore(t *testing.T, opts FileStoreOptions) (*FileStore, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "corpus")
	s, err := NewFileStore(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestFileStoreRoundTripDeterministic(t *testing.T) {
	ctx := context.Background()
	s, dir := newStore(t, FileStoreOptions{})
	a := csafAdvisory(t, "cisco-csaf-asaftd-tunnel-dos-trimmed.json", advisory.SourceCiscoCSAF)
	ApplyKEV(&a, kevCatalog(t))
	if err := s.Put(ctx, a); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Get(ctx, advisory.SourceCiscoCSAF, "CISCO-SA-ASAFTD-TUNNEL-DOS-S6MGKB75")
	if err != nil || !ok {
		t.Fatalf("get: ok=%v err=%v", ok, err)
	}
	if !reflect.DeepEqual(got, a) {
		t.Fatal("round trip changed the record")
	}
	// Deterministic bytes: what is on disk is exactly Encode(a), and encoding
	// the re-read record again gives the same bytes.
	onDisk, err := os.ReadFile(filepath.Join(dir, advisory.SourceCiscoCSAF, "cisco-sa-asaftd-tunnel-dos-s6mgkb75.json"))
	if err != nil {
		t.Fatal(err)
	}
	e1, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := Encode(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, e1) || !bytes.Equal(e1, e2) {
		t.Fatal("encoding is not deterministic")
	}
	// Building the same document twice yields byte-identical records.
	b := csafAdvisory(t, "cisco-csaf-asaftd-tunnel-dos-trimmed.json", advisory.SourceCiscoCSAF)
	ApplyKEV(&b, kevCatalog(t))
	if e3, _ := Encode(b); !bytes.Equal(e1, e3) {
		t.Fatal("rebuild is not deterministic")
	}
	st, err := os.Stat(filepath.Join(dir, advisory.SourceCiscoCSAF, "cisco-sa-asaftd-tunnel-dos-s6mgkb75.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("record mode = %v (%v)", st.Mode().Perm(), err)
	}
	ents, err := os.ReadDir(filepath.Join(dir, advisory.SourceCiscoCSAF))
	if err != nil || len(ents) != 1 {
		t.Fatalf("temp files left behind: %v", ents)
	}
}

func TestFileStoreListSortedAndDelete(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{})
	for _, f := range []string{"cisco-csaf-nxos-mppe-trimmed.json", "cisco-sa-iosxe-tls-dos-tvgldezl.json", "cisco-csaf-asaftd-tunnel-dos-trimmed.json"} {
		if err := s.Put(ctx, csafAdvisory(t, f, advisory.SourceCiscoCSAF)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put(ctx, junosAdvisory(t)); err != nil {
		t.Fatal(err)
	}
	list, err := s.List(ctx, advisory.SourceCiscoCSAF)
	if err != nil || len(list) != 3 {
		t.Fatalf("list = %d %v", len(list), err)
	}
	if list[0].ID != "cisco-sa-asaftd-tunnel-dos-s6mgkb75" || list[2].ID != "cisco-sa-nxos-mppe-dhKZAFgb" {
		t.Fatalf("order = %s, %s, %s", list[0].ID, list[1].ID, list[2].ID)
	}
	if j, err := s.List(ctx, advisory.SourceCVERecord); err != nil || len(j) != 1 {
		t.Fatalf("cve-record list = %d %v", len(j), err)
	}
	if empty, err := s.List(ctx, advisory.SourceHPENetworkingCSAF); err != nil || len(empty) != 0 {
		t.Fatalf("absent source = %v %v", empty, err)
	}
	if err := s.Delete(ctx, advisory.SourceCiscoCSAF, list[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, advisory.SourceCiscoCSAF, list[0].ID); err != nil {
		t.Fatalf("deleting an absent record: %v", err)
	}
	if _, ok, _ := s.Get(ctx, advisory.SourceCiscoCSAF, list[0].ID); ok {
		t.Fatal("deleted record still readable")
	}
}

func TestFileStoreRefusesHostileKeys(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{})
	a := junosAdvisory(t)
	for _, id := range []string{"../escape", "a/b", ".hidden", "-x", "", "x\x00y", string(make([]byte, 200))} {
		b := a
		b.ID = id
		if err := s.Put(ctx, b); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Put id %q err = %v", id, err)
		}
		if _, _, err := s.Get(ctx, advisory.SourceCVERecord, id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Get id %q err = %v", id, err)
		}
	}
	b := a
	b.Source = "../../etc"
	if err := s.Put(ctx, b); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("source err = %v", err)
	}
	if _, err := s.List(ctx, "offline-feed"); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("list unknown source err = %v", err)
	}
	b = a
	b.Vulnerabilities = append([]Vulnerability(nil), a.Vulnerabilities...)
	b.Vulnerabilities[0].CVSS = 11
	if err := s.Put(ctx, b); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("out-of-range CVSS err = %v", err)
	}
	if _, err := NewFileStore("  ", FileStoreOptions{}); err == nil {
		t.Fatal("empty dir accepted")
	}
}

func TestFileStoreFailsClosedOnTamperedRecords(t *testing.T) {
	ctx := context.Background()
	s, dir := newStore(t, FileStoreOptions{})
	a := junosAdvisory(t)
	if err := s.Put(ctx, a); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, advisory.SourceCVERecord)
	// A record whose content names a different id than its file name.
	other := a
	other.ID = "CVE-2099-0001"
	data, err := Encode(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "cve-2024-0002.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx, advisory.SourceCVERecord); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("mismatched id err = %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "cve-2024-0002.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx, advisory.SourceCVERecord); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("garbage record err = %v", err)
	}
	if err := os.Remove(filepath.Join(src, "cve-2024-0002.json")); err != nil {
		t.Fatal(err)
	}
	small, _ := newStore(t, FileStoreOptions{MaxRecordBytes: 256})
	if err := small.Put(ctx, a); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("oversized record err = %v", err)
	}
}

func TestFileStoreBoundedRecordCount(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{MaxRecordsPerSource: 1})
	a := junosAdvisory(t)
	if err := s.Put(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, a); err != nil { // replacing is always allowed
		t.Fatalf("replace at the limit: %v", err)
	}
	b := a
	b.ID = "CVE-2024-0001"
	if err := s.Put(ctx, b); !errors.Is(err, ErrFull) {
		t.Fatalf("over limit err = %v", err)
	}
}

func TestStampChangesOnWrite(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{})
	s0, err := s.Stamp(ctx, advisory.SourceCVERecord)
	if err != nil {
		t.Fatal(err)
	}
	a := junosAdvisory(t)
	if err := s.Put(ctx, a); err != nil {
		t.Fatal(err)
	}
	s1, _ := s.Stamp(ctx, advisory.SourceCVERecord)
	if err := s.Put(ctx, a); err != nil {
		t.Fatal(err)
	}
	s2, _ := s.Stamp(ctx, advisory.SourceCVERecord)
	if s0 == s1 || s1 == s2 {
		t.Fatalf("stamps did not move: %q %q %q", s0, s1, s2)
	}
}

func TestUpsertRefusesStaleAndMergesEnrichment(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{})
	prev := csafAdvisory(t, "cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json", advisory.SourceCiscoCSAF)
	ApplyCiscoListing(&prev, listingIndex(t))
	if err := Upsert(ctx, s, prev); err != nil {
		t.Fatal(err)
	}
	// Same revision, listing fetch failed this time: stays critical.
	next := csafAdvisory(t, "cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json", advisory.SourceCiscoCSAF)
	if err := Upsert(ctx, s, next); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.Get(ctx, advisory.SourceCiscoCSAF, prev.ID)
	if err != nil || got.VendorRating != "critical" || !got.Critical {
		t.Fatalf("enrichment lost on upsert: %+v %v", got.VendorRating, err)
	}
	old := next
	old.Updated = "2020-01-01T00:00:00+00:00"
	if err := Upsert(ctx, s, old); !errors.Is(err, ErrStale) {
		t.Fatalf("stale upsert err = %v", err)
	}
}

func TestContextCancelledStore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, _ := newStore(t, FileStoreOptions{})
	if err := s.Put(ctx, junosAdvisory(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("put err = %v", err)
	}
	if _, err := s.Stamp(ctx, advisory.SourceCVERecord); !errors.Is(err, context.Canceled) {
		t.Fatalf("stamp err = %v", err)
	}
}
