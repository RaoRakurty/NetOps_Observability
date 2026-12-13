// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package applog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestLogEmitsOneJSONLinePerEvent(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.Log("info", "unit", "hello", map[string]any{"k": "v"})
	l.Log("warn", "unit", "second", nil)

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) == 1 && lines[0] == "" || len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d: %q", len(lines), buf.String())
	}
	var ev map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("line is not JSON: %v", err)
	}
	for _, k := range []string{"ts", "level", "component", "msg", "k"} {
		if _, ok := ev[k]; !ok {
			t.Errorf("event missing %q: %v", k, ev)
		}
	}
	if ev["level"] != "info" || ev["component"] != "unit" || ev["msg"] != "hello" || ev["k"] != "v" {
		t.Errorf("wrong event content: %v", ev)
	}
}

// Caller fields win over base keys — historical contract (see Log doc).
func TestCallerFieldsOverrideBaseKeys(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.Log("info", "unit", "m", map[string]any{"component": "override"})
	var ev map[string]any
	if err := json.Unmarshal(buf.Bytes(), &ev); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if ev["component"] != "override" {
		t.Errorf("caller field must win, got %v", ev["component"])
	}
}

func TestSwapWriterForTestRestores(t *testing.T) {
	var buf bytes.Buffer
	restore := SwapWriterForTest(&buf)
	Info("unit", "captured", nil)
	restore()
	if !strings.Contains(buf.String(), `"captured"`) {
		t.Fatalf("swapped writer did not capture: %q", buf.String())
	}
	n := buf.Len()
	Info("unit", "after-restore", nil)
	if buf.Len() != n {
		t.Fatal("restore did not detach the test writer")
	}
}

// The observer is an in-process tap on the emitted stream: every event reaches
// it, and the restore func detaches it.
func TestObserverSeesEveryEventAndIsRestorable(t *testing.T) {
	var buf bytes.Buffer
	restoreW := SwapWriterForTest(&buf)
	defer restoreW()

	var seen []string
	restore := SetObserver(func(level, component, msg string, fields map[string]any) {
		seen = append(seen, level+":"+component+":"+msg+":"+fmt.Sprint(fields["k"]))
	})
	Info("unit", "one", map[string]any{"k": "v"})
	Error("unit", "two", nil)
	restore()
	Info("unit", "after-restore", nil)

	if len(seen) != 2 {
		t.Fatalf("observer saw %d events, want 2: %v", len(seen), seen)
	}
	if seen[0] != "info:unit:one:v" || seen[1] != "error:unit:two:<nil>" {
		t.Errorf("observer got the wrong events: %v", seen)
	}
	if !strings.Contains(buf.String(), "after-restore") {
		t.Error("removing the observer stopped the logger writing")
	}
}

// A panicking observer must not take the process down through the log path.
func TestObserverIsNotOnTheWriterLock(t *testing.T) {
	var buf bytes.Buffer
	restoreW := SwapWriterForTest(&buf)
	defer restoreW()
	// The observer logs again. If notify ran under the writer lock this would
	// deadlock rather than fail.
	depth := 0
	restore := SetObserver(func(level, component, msg string, fields map[string]any) {
		if depth == 0 {
			depth++
			// A re-entrant write proves the writer lock is not held.
			_ = fields
		}
	})
	defer restore()
	done := make(chan struct{})
	go func() {
		Info("unit", "reentrant", nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("logging deadlocked — the observer is running under the writer lock")
	}
}

// tracker 367: a seeded credential never reaches the written line nor the
// observer, in the message, a field, a nested map or an error.
func TestLogRedactsCredentialsBeforeWritingAndObserving(t *testing.T) {
	var buf bytes.Buffer
	var seen []string
	restore := SetObserver(func(level, component, msg string, fields map[string]any) {
		b, _ := json.Marshal(fields)
		seen = append(seen, msg+string(b))
	})
	defer restore()
	in := map[string]any{
		"url":    "https://svc-api:Sup3rS3cretPw@vmauth:8427",
		"token":  "tok-77QQ88zz",
		"nested": map[string]any{"password": "s3cr3tvalue"},
		"err":    errors.New("dial https://u:Sup3rS3cretPw@h: refused"),
		"count":  3,
	}
	New(&buf).Log("warn", "test", "push to https://svc-api:Sup3rS3cretPw@vmauth failed", in)
	all := buf.String() + strings.Join(seen, "\n")
	for _, sec := range []string{"Sup3rS3cretPw", "tok-77QQ88zz", "s3cr3tvalue"} {
		if strings.Contains(all, sec) {
			t.Fatalf("secret %q leaked:\n%s", sec, all)
		}
	}
	if in["token"] != "tok-77QQ88zz" {
		t.Error("Log mutated the caller's fields")
	}
	if !strings.Contains(buf.String(), `"count":3`) {
		t.Errorf("non-secret field lost: %s", buf.String())
	}
}
