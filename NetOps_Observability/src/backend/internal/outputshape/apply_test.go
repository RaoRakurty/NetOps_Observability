// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const showInterfaces = `Ethernet1 is up, line protocol is up (connected)
  Hardware is Ethernet, address is 001c.7300.0001
  Description: to core-02 SN4KX99ZQ1
Ethernet2 is administratively down, line protocol is down (disabled)
  Hardware is Ethernet, address is 001c.7300.0002
Management1 is up, line protocol is up (connected)
  Internet address is 10.20.30.40/24`

func view(id, dialect, cmd string) View {
	return View{ID: id, Name: "v-" + id, Dialect: dialect, Command: cmd, Version: 1}
}

func withExtract(v View, pattern string, fields ...Field) View {
	v.Extract = &Extract{Pattern: pattern, Fields: fields}
	return v
}

func withRedact(v View, patterns ...string) View {
	for _, p := range patterns {
		v.Redact = append(v.Redact, Redaction{Pattern: p})
	}
	return v
}

const portPattern = `^(?P<port>\S+) is (?P<state>[a-z ]+), line protocol is (?P<proto>\w+)`

func TestShapeExtractsTheOperationalStateColumn(t *testing.T) {
	v := withExtract(view("ov-1", "", "show interfaces"), portPattern,
		Field{Group: "port", Label: "Port"}, Field{Group: "state", Label: "Oper state"})
	res, err := Engine{}.Shape([]View{v}, "arista-eos", "show interfaces", showInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Columns, "|") != "Port|Oper state" {
		t.Fatalf("columns = %v", res.Columns)
	}
	want := [][]string{{"Ethernet1", "up"}, {"Ethernet2", "administratively down"}, {"Management1", "up"}}
	if len(res.Rows) != len(want) {
		t.Fatalf("rows = %v", res.Rows)
	}
	for i := range want {
		if strings.Join(res.Rows[i], "|") != strings.Join(want[i], "|") {
			t.Fatalf("row %d = %v, want %v", i, res.Rows[i], want[i])
		}
	}
	if len(res.Applied) != 1 || !res.Applied[0].Fields || res.Applied[0].Hides {
		t.Fatalf("applied = %+v", res.Applied)
	}
	if res.Text != showInterfaces {
		t.Fatal("a view with no hide pattern changed the text")
	}
}

func TestShapeHidesOnTopAndNeverChangesTheInput(t *testing.T) {
	raw := showInterfaces
	v := withRedact(view("ov-1", "", "show interfaces"), `SN[0-9A-Z]{8}`, `\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	res, err := Engine{}.Shape([]View{v}, "arista-eos", "show interfaces Ethernet1", raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, "SN4KX99ZQ1") || strings.Contains(res.Text, "10.20.30.40") {
		t.Fatalf("a hidden value survived:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "Description: to core-02 "+Mask) || res.Hidden != 2 {
		t.Fatalf("masking wrong (hidden=%d):\n%s", res.Hidden, res.Text)
	}
	if raw != showInterfaces {
		t.Fatal("Shape modified its input")
	}
}

// A value a hide pattern covers can never come back as a table cell.
func TestExtractionReadsTheHiddenText(t *testing.T) {
	v := withExtract(view("ov-1", "", "show interfaces"), `Description: (?P<desc>.+)$`)
	v = withRedact(v, `SN[0-9A-Z]{8}`)
	res, err := Engine{}.Shape([]View{v}, "", "show interfaces", showInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 || res.Rows[0][0] != "to core-02 "+Mask {
		t.Fatalf("rows = %v", res.Rows)
	}
}

func TestOverlappingHidesMergeIntoOneMask(t *testing.T) {
	v := withRedact(view("ov-1", "", ""), `abc`, `bcd`, `HIDDEN`)
	c, err := compileView(v)
	if err != nil {
		t.Fatal(err)
	}
	// abc and bcd overlap → ONE mask; HIDDEN never matches inside the mask
	// because every pattern runs on the original line.
	got, n, _ := maskLine("xxabcdyy", c.redact, nil)
	if got != "xx"+Mask+"yy" || n != 1 {
		t.Fatalf("got %q (%d masks)", got, n)
	}
	// Touching spans merge too.
	got, n, _ = maskLine("abcbcd", c.redact, nil)
	if got != Mask || n != 1 {
		t.Fatalf("touching: got %q (%d masks)", got, n)
	}
}

func TestHidesStackAcrossViewsAndExtractionIsChosen(t *testing.T) {
	everywhere := withRedact(view("ov-a", "", ""), `SN[0-9A-Z]{8}`)
	generic := withExtract(view("ov-b", "", "show interfaces"), portPattern, Field{Group: "port"})
	specific := withExtract(view("ov-c", "", "show interfaces ethernet1"), portPattern, Field{Group: "state"})
	platform := withExtract(view("ov-d", "arista-eos", "show interfaces"), portPattern, Field{Group: "proto"})
	otherOS := withRedact(view("ov-e", "cisco-iosxe", ""), `Ethernet`)

	views := []View{otherOS, platform, specific, generic, everywhere}
	res, err := Engine{}.Shape(views, "arista-eos", "show interfaces Ethernet1", showInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Columns) != 1 || res.Columns[0] != "state" {
		t.Fatalf("the longest selector should win: columns %v", res.Columns)
	}
	if strings.Contains(res.Text, "SN4KX99ZQ1") {
		t.Fatal("the every-command overlay did not apply")
	}
	if strings.Contains(res.Text, Mask+"1 is up") {
		t.Fatal("another platform's view applied")
	}
	// Equal selectors: the platform-specific view wins over every-platform.
	res, err = Engine{}.Shape(views, "arista-eos", "show interfaces", showInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Columns) != 1 || res.Columns[0] != "proto" {
		t.Fatalf("the platform view should win a tie: columns %v", res.Columns)
	}
	// On another platform the generic one applies.
	res, err = Engine{}.Shape(views, "juniper-junos", "show interfaces", showInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Columns) != 1 || res.Columns[0] != "port" {
		t.Fatalf("generic view on another platform: columns %v", res.Columns)
	}
}

func TestSelectorMatchesWholeWords(t *testing.T) {
	v := withRedact(view("ov-1", "", "show interfaces"), `Ethernet`)
	for cmd, want := range map[string]bool{
		"show interfaces": true, "SHOW   Interfaces Et1": true, "show interfaces-status": false, "show int": false,
	} {
		res, err := Engine{}.Shape([]View{v}, "", cmd, "Ethernet1")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(res.Applied) > 0; got != want {
			t.Errorf("%q: applied=%v, want %v", cmd, got, want)
		}
	}
}

func TestNoApplicableViewReturnsTheOutputUnchanged(t *testing.T) {
	res, err := Engine{}.Shape([]View{withRedact(view("ov-1", "", "show version"), `x+`)}, "", "show interfaces", showInterfaces)
	if err != nil || len(res.Applied) != 0 || res.Text != showInterfaces {
		t.Fatalf("got %+v, %v", res, err)
	}
}

func TestEmptyCaptureIsAnHonestEmptyResult(t *testing.T) {
	v := withExtract(view("ov-1", "", "show interfaces"), portPattern)
	for _, out := range []string{"", "   \n\n"} {
		res, err := Engine{}.Shape([]View{v}, "", "show interfaces", out)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Rows) != 0 || len(res.Notes) == 0 || res.Notes[0] != "the command returned no output" {
			t.Fatalf("empty capture: %+v", res)
		}
	}
}

func TestOversizeInputIsCutAndSaysSo(t *testing.T) {
	line := "Ethernet1 is up, line protocol is up\n"
	big := strings.Repeat(line, MaxInputBytes/len(line)+50)
	v := withExtract(view("ov-1", "", "show interfaces"), portPattern)
	res, err := Engine{Budget: 5 * time.Second}.Shape([]View{v}, "", "show interfaces", big)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Rows) != MaxRows {
		t.Fatalf("truncated=%v rows=%d", res.Truncated, len(res.Rows))
	}
	if len(res.Text) > MaxInputBytes {
		t.Fatalf("text %d bytes exceeds the input cap", len(res.Text))
	}
	joined := strings.Join(res.Notes, " ")
	if !strings.Contains(joined, "first 512 KB") || !strings.Contains(joined, "first 500 rows") {
		t.Fatalf("notes = %v", res.Notes)
	}
}

// Masking can lengthen the text; the result is capped and the cap reported.
func TestShapedTextIsCapped(t *testing.T) {
	// Every 2-byte "a " becomes "[HIDDEN] " (masks never merge across the
	// space), so ~4.5x growth over MaxInputBytes overflows MaxOutputBytes.
	line := strings.Repeat("a ", 1000) + "\n"
	big := strings.Repeat(line, MaxInputBytes/len(line))
	v := withRedact(view("ov-1", "", ""), `a`)
	res, err := Engine{Budget: 10 * time.Second}.Shape([]View{v}, "", "show x", big)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Text) > MaxOutputBytes || !res.Truncated {
		t.Fatalf("text %d bytes (cap %d), truncated=%v", len(res.Text), MaxOutputBytes, res.Truncated)
	}
	if strings.Contains(res.Text, "a ") {
		t.Fatal("an unmasked value is in the capped text")
	}
}

// FAIL CLOSED: a view that runs out of time returns nothing, not a partial
// overlay.
func TestBudgetExhaustionWithholds(t *testing.T) {
	clock := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	tick := func() time.Time { clock = clock.Add(time.Millisecond); return clock }
	v := withRedact(view("ov-1", "", ""), `SN[0-9A-Z]{8}`)
	out := strings.Repeat("SN4KX99ZQ1 here\n", 1000)
	res, err := Engine{Now: tick, Budget: 50 * time.Millisecond}.Shape([]View{v}, "", "show inventory", out)
	if !errors.Is(err, ErrWithheld) {
		t.Fatalf("err = %v, want ErrWithheld", err)
	}
	if res.Text != "" || len(res.Rows) != 0 || len(res.Applied) != 0 {
		t.Fatalf("a withheld result carried content: %+v", res)
	}
}

// RE2 has no catastrophic backtracking: the classic ReDoS shapes are ACCEPTED
// by the validator (they are harmless in RE2) and finish in linear time over
// adversarial input. The generous budget keeps this a correctness test, not a
// timing test (tracker 497: no wall-clock assertions that load can break) — an
// exponential engine would not finish 480 KB of this at all.
func TestReDoSShapedPatternsFinishInLinearTime(t *testing.T) {
	adversarial := strings.Repeat(strings.Repeat("a", 4000)+"!\n", 120) // ~480 KB
	for _, p := range []string{`(a+)+b`, `(a|aa)+b`, `(a|a?)+b`, `(.*a){12}b`, `([a-z]+)*!b`} {
		v := withRedact(view("ov-1", "", ""), p)
		if _, res := NewValidator(nil).Validate(View{Name: "x", Redact: v.Redact}); !res.OK {
			t.Fatalf("%q was refused by the validator: %+v", p, res.Problems)
		}
		res, err := Engine{Budget: time.Minute}.Shape([]View{v}, "", "show x", adversarial)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		if res.Hidden != 0 {
			t.Fatalf("%q hid something in input it cannot match", p)
		}
	}
}

// With the DEFAULT budget the same adversarial work is BOUNDED: it either
// finishes or is withheld whole, and it returns within the budget plus at most
// one pattern over one line. The slack is wide on purpose (CI under -race).
func TestDefaultBudgetBoundsTheWork(t *testing.T) {
	adversarial := strings.Repeat(strings.Repeat("a", 4000)+"!\n", 120)
	var redact []Redaction
	for i := 0; i < MaxRedactions; i++ {
		redact = append(redact, Redaction{Pattern: `(.*a){12}b`})
	}
	v := View{ID: "ov-1", Name: "worst", Redact: redact}
	start := time.Now()
	res, err := Engine{}.Shape([]View{v}, "", "show x", adversarial)
	el := time.Since(start)
	if err != nil && !errors.Is(err, ErrWithheld) {
		t.Fatal(err)
	}
	if err != nil && (res.Text != "" || len(res.Applied) != 0) {
		t.Fatal("a withheld result carried content")
	}
	if el > DefaultBudget+3*time.Second {
		t.Fatalf("took %s with a %s budget", el, DefaultBudget)
	}
}

func TestALineTooLongToHideSafelyIsWithheld(t *testing.T) {
	long := strings.Repeat("x", MaxLineBytes+1)
	hide := withRedact(view("ov-1", "", ""), `SN[0-9A-Z]{8}`)
	if _, err := (Engine{}).Shape([]View{hide}, "", "show x", "ok\n"+long); !errors.Is(err, ErrWithheld) {
		t.Fatalf("err = %v, want ErrWithheld", err)
	}
	// With no hide pattern the line is shown as is and only skipped for fields.
	ext := withExtract(view("ov-2", "", "show x"), `^(?P<w>ok)$`)
	res, err := Engine{}.Shape([]View{ext}, "", "show x", "ok\n"+long)
	if err != nil || len(res.Rows) != 1 || !strings.Contains(res.Text, long) {
		t.Fatalf("got rows=%d err=%v", len(res.Rows), err)
	}
}

func TestAStoredViewThatNoLongerCompilesWithholds(t *testing.T) {
	broken := withRedact(view("ov-1", "", ""), `a{500}`) // over today's MaxRepeat
	if _, err := (Engine{}).Shape([]View{broken}, "", "show x", "text"); !errors.Is(err, ErrWithheld) {
		t.Fatalf("err = %v, want ErrWithheld", err)
	}
}

func TestResultLines(t *testing.T) {
	r := Result{Columns: []string{"Port", "State"}, Rows: [][]string{{"Et1", "up"}, {"Et2", ""}, {"Et3", "down"}}}
	got := r.Lines(2)
	if len(got) != 2 || got[0] != "Port: Et1 · State: up" || got[1] != "Port: Et2" {
		t.Fatalf("lines = %q", got)
	}
	r = Result{Text: "\n a \n\n b \n c"}
	if got := r.Lines(2); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("text lines = %q", got)
	}
	// A table that matched nothing falls back to the (hidden) text.
	r = Result{Columns: []string{"Port"}, Rows: [][]string{}, Text: "no ports here"}
	if got := r.Lines(3); len(got) != 1 || got[0] != "no ports here" {
		t.Fatalf("empty table lines = %q", got)
	}
	if r.Lines(0) != nil {
		t.Fatal("Lines(0) returned lines")
	}
}

type failingLister struct{}

func (failingLister) List(context.Context, string) ([]View, error) { return nil, errors.New("db down") }

func TestResolverFailsClosedOnAStoreError(t *testing.T) {
	_, err := Resolver{Store: failingLister{}}.Shape(context.Background(), "t-a", "", "show x", "SN4KX99ZQ1")
	if !errors.Is(err, ErrWithheld) {
		t.Fatalf("err = %v, want ErrWithheld", err)
	}
}

func TestResolverReadsOnlyTheNamedTenant(t *testing.T) {
	st := NewFileStore("")
	ctx := context.Background()
	v := withRedact(View{Name: "hide", TenantID: "t-a"}, `SN[0-9A-Z]{8}`)
	if _, err := st.Create(ctx, v); err != nil {
		t.Fatal(err)
	}
	r := Resolver{Store: st}
	a, err := r.Shape(ctx, "t-a", "", "show x", "SN4KX99ZQ1")
	if err != nil || a.Text != Mask {
		t.Fatalf("own tenant: %+v %v", a, err)
	}
	b, err := r.Shape(ctx, "t-b", "", "show x", "SN4KX99ZQ1")
	if err != nil || b.Text != "SN4KX99ZQ1" || len(b.Applied) != 0 {
		t.Fatalf("another tenant's view applied: %+v %v", b, err)
	}
	for _, scope := range []string{"", "*"} {
		c, err := r.Shape(ctx, scope, "", "show x", "SN4KX99ZQ1")
		if err != nil || len(c.Applied) != 0 {
			t.Fatalf("scope %q applied views: %+v %v", scope, c, err)
		}
	}
}

// Realistic patterns an administrator writes are inside every ceiling.
func TestRealisticPatternsPass(t *testing.T) {
	for _, p := range []string{
		portPattern,
		`^(?P<port>\S+)\s+(?P<status>connected|notconnect|disabled|err-disabled)\s+(?P<vlan>\S+)\s+(?P<duplex>\S+)\s+(?P<speed>\S+)`,
		`\b(?:\d{1,3}\.){3}\d{1,3}\b`,
		`\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b`,
		`(?i)serial\s*(?:number|num|no)?\s*[:=]\s*\S+`,
		`^\s*(?P<neighbor>\d+\.\d+\.\d+\.\d+)\s+\d+\s+(?P<asn>\d+)(?:\s+\d+){4}\s+(?P<updown>\S+)\s+(?P<state>\S+)`,
	} {
		if _, err := compilePattern(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
}
