// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"context"
	"sync"
)

// note.go — how a handler tells the audit middleware what a request meant.
//
// The middleware sees a method, a path and a status. Two things it cannot see
// are needed for a trail that names people and acts: that a GET handed out a
// document rather than page data, and which account a refused sign-in was for.
// The middleware puts an empty NoteSlot in the request context; a handler that
// knows more fills it; the middleware reads it after the handler returns.
// A handler that says nothing still gets the plain request record.

// Methods of records that are not one HTTP verb.
const (
	// MethodDownload is a successful GET that handed the caller a document.
	MethodDownload = "DOWNLOAD"
	// MethodLogin is a sign-in that was refused.
	MethodLogin = "LOGIN"
)

// Note is what a handler adds to the request's audit record.
type Note struct {
	// Tenant owns the record when the request itself carries no principal (a
	// refused sign-in, a signed link). Ignored for an authenticated caller,
	// whose tenant always comes from the token.
	Tenant string
	// Document marks a successful GET that served a document inline, where there
	// is no attachment header for the middleware to see.
	Document bool
	// Detail is stored as the record's detail. Never a secret, never text typed
	// by an unauthenticated caller.
	Detail map[string]any
}

// NoteSlot is the per-request holder. Safe for concurrent use.
type NoteSlot struct {
	mu       sync.Mutex
	note     Note
	recorded bool
}

type noteKey struct{}

// WithNoteSlot returns a context carrying a fresh, empty slot, and the slot.
func WithNoteSlot(ctx context.Context) (context.Context, *NoteSlot) {
	s := &NoteSlot{}
	return context.WithValue(ctx, noteKey{}, s), s
}

// SetNote fills the request's slot. A no-op outside the audit middleware.
func SetNote(ctx context.Context, n Note) {
	if s, ok := ctx.Value(noteKey{}).(*NoteSlot); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.note = n
	}
}

// MarkRecorded says the handler wrote its own, fuller record of this download,
// so the middleware does not add a plainer second one. It silences nothing
// else: a change or a refusal is always recorded by the middleware, except a
// reveal of sealed data, whose own record carries the value and the reason.
func MarkRecorded(ctx context.Context) {
	if s, ok := ctx.Value(noteKey{}).(*NoteSlot); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.recorded = true
	}
}

// Read returns the note and whether the handler recorded the download itself.
func (s *NoteSlot) Read() (Note, bool) {
	if s == nil {
		return Note{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.note, s.recorded
}

// NoteFrom returns what has been noted on this request so far.
func NoteFrom(ctx context.Context) Note {
	s, _ := ctx.Value(noteKey{}).(*NoteSlot)
	n, _ := s.Read()
	return n
}
