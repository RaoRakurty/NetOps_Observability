// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// tableDB behaves like the audit_events table behind a database that answers late or
// not at all. next holds the outcome of the coming attempts; when it is empty, every
// attempt works.
type tableDB struct {
	mu   sync.Mutex
	next []outcome
	rows []string
}

type outcome int

const (
	works      outcome = iota
	timesOut           // nothing was stored
	storedLate         // stored, but the answer came too late: the COMMIT case
	refuses            // the database refuses this very entry
)

var errTimeout = errors.New("timeout: context deadline exceeded")

type tableTx struct {
	pgx.Tx
	db    *tableDB
	store bool
}

func (x tableTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if !strings.Contains(sql, "ON CONFLICT (id) DO NOTHING") {
		return pgconn.CommandTag{}, errors.New("a repeated write needs ON CONFLICT DO NOTHING")
	}
	id, _ := args[0].(string)
	if !x.store {
		return pgconn.CommandTag{}, errTimeout
	}
	if slices.Contains(x.db.rows, id) {
		return pgconn.NewCommandTag("INSERT 0 0"), nil
	}
	x.db.rows = append(x.db.rows, id)
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func (d *tableDB) WithTenant(_ context.Context, _ string, _ bool, fn func(pgx.Tx) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	o := works
	if len(d.next) > 0 {
		o, d.next = d.next[0], d.next[1:]
	}
	if o == refuses {
		return &pgconn.PgError{Code: "22P05", Message: "unsupported Unicode escape sequence"}
	}
	if err := fn(tableTx{db: d, store: o != timesOut}); err != nil {
		return err
	}
	if o == storedLate {
		return errTimeout
	}
	return nil
}

func (d *tableDB) stored() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.rows)
}

type logged struct {
	mu    sync.Mutex
	lines []string
	last  map[string]any
}

func (l *logged) errf(_, msg string, f map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines, l.last = append(l.lines, msg), f
}

func retryStore(db DB) (*PGStore, *logged) {
	l := &logged{}
	s := NewPGStore(db, l.errf)
	s.pause = func(time.Duration) {} // no waiting in a test
	return s, l
}

func drain(t *testing.T, s *PGStore) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if n := s.Drain(ctx); n != 0 {
		t.Fatalf("%d entries left", n)
	}
}

func entry(id string) Event {
	return Event{ID: id, Actor: "a", Method: "POST", Path: "/api/x", Status: 200}
}

func TestAnEntryTheDatabaseWasTooSlowForIsWrittenLater(t *testing.T) {
	db := &tableDB{next: []outcome{timesOut, timesOut, timesOut}}
	s, _ := retryStore(db)
	s.Record(entry("one"))
	s.Record(entry("two"))
	drain(t, s)
	got := db.stored()
	slices.Sort(got)
	if !slices.Equal(got, []string{"one", "two"}) {
		t.Fatalf("rows %v", got)
	}
	if st := s.WriteStats(); st.Lost != 0 || st.Written == 0 || st.AlreadyThere != 0 {
		t.Fatalf("%+v", st)
	}
}

// The lab, 29 December: reported as failed, and in the table.
func TestAnEntryStoredByATimedOutCommitIsNotStoredTwice(t *testing.T) {
	db := &tableDB{next: []outcome{storedLate}}
	s, _ := retryStore(db)
	s.Record(entry("one"))
	drain(t, s)
	if got := db.stored(); !slices.Equal(got, []string{"one"}) {
		t.Fatalf("rows %v", got)
	}
	if st := s.WriteStats(); st != (WriteStats{AlreadyThere: 1}) {
		t.Fatalf("%+v", st)
	}
}

func TestAnEntryTheDatabaseRefusesIsLostAloneAndByName(t *testing.T) {
	db := &tableDB{next: []outcome{timesOut, refuses}}
	s, l := retryStore(db)
	s.Record(entry("bad"))
	drain(t, s)
	s.Record(entry("good"))
	if got := db.stored(); !slices.Equal(got, []string{"good"}) {
		t.Fatalf("rows %v", got)
	}
	if st := s.WriteStats(); st != (WriteStats{Lost: 1}) {
		t.Fatalf("%+v", st)
	}
	if l.lines[len(l.lines)-1] != "AUDIT ENTRY LOST" || l.last["id"] != "bad" || l.last["path"] != "/api/x" {
		t.Fatalf("the loss is not named: %v %v", l.lines, l.last)
	}
}

// Another entry with the same id is not "already written".
func TestASecondEntryWithAUsedIDIsReported(t *testing.T) {
	db := &tableDB{}
	s, l := retryStore(db)
	s.Record(entry("one"))
	s.Record(entry("one"))
	if st := s.WriteStats(); st.Lost != 1 || !slices.Contains(l.lines, "AUDIT ENTRY LOST") {
		t.Fatalf("%+v %v", st, l.lines)
	}
	if err := s.RecordStrict(entry("one")); !errors.Is(err, errSameID) {
		t.Fatalf("strict: %v", err)
	}
}

func TestTheQueueIsBoundedAndShutdownCountsWhatIsLeft(t *testing.T) {
	s, l := retryStore(failDB{err: errTimeout})
	s.queueCap = 2
	s.pause = func(time.Duration) { time.Sleep(time.Millisecond) }
	for _, id := range []string{"one", "two", "three"} {
		s.Record(entry(id))
	}
	if st := s.WriteStats(); st.Pending != 2 || st.Lost != 1 {
		t.Fatalf("%+v", st)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if n := s.Drain(ctx); n != 2 {
		t.Fatalf("left %d", n)
	}
	s.Record(entry("four")) // after the end nothing is queued, and it is still counted
	if st := s.WriteStats(); st.Pending != 0 || st.Lost != 4 {
		t.Fatalf("%+v", st)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lost := 0
	for _, m := range l.lines {
		if m == "AUDIT ENTRY LOST" {
			lost++
		}
	}
	if lost != 4 {
		t.Fatalf("%d losses in the log", lost)
	}
}

// The caller was told that the action must not complete: no entry may appear later.
func TestAStrictEntryIsNeverWrittenLater(t *testing.T) {
	db := &tableDB{next: []outcome{timesOut}}
	s, _ := retryStore(db)
	if err := s.RecordStrict(entry("one")); err == nil {
		t.Fatal("no error")
	}
	if st := s.WriteStats(); st != (WriteStats{}) || len(db.stored()) != 0 {
		t.Fatalf("%+v %v", st, db.stored())
	}
}
