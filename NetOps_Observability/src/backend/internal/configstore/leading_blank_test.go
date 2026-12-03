// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

// leading_blank_test.go — an untouched device must never read "drifted".
//
// Live, lab cEDGE-40 (IOS-XE 17.3), 2026-12-02: two captures six hours apart of
// a configuration nobody changed differed by ONE blank line. IOS prints a
// variable number of empty lines before "Building configuration...", the
// normalizer dropped trailing blanks but not leading ones, so the sha changed,
// a duplicate version was stored and the device flipped to "drifted, +1".

import (
	"context"
	"strings"
	"testing"
	"time"
)

// iosCapture is the exact framing IOS-XE sends on an exec `show running-config`
// (CRLF, N leading blank lines, then the banner lines normalize drops).
func iosCapture(leadingBlank int, host string) string {
	return strings.Repeat("\r\n", leadingBlank) +
		"Building configuration...\r\n\r\n" +
		"Current configuration : 17337 bytes\r\n" +
		"!\r\n! Last configuration change at 21:51:01 CDT Sat Nov 28 2026 by NETCONF\r\n!\r\n" +
		"version 17.3\r\nhostname " + host + "\r\n!\r\nend\r\n\r\n"
}

func TestNormalizeIgnoresTheNumberOfLeadingBlankLines(t *testing.T) {
	three := Normalize(VendorCisco, iosCapture(3, "cEDGE-40"))
	four := Normalize(VendorCisco, iosCapture(4, "cEDGE-40"))
	none := Normalize(VendorCisco, iosCapture(0, "cEDGE-40"))
	if three != four || three != none {
		t.Fatalf("leading blank lines changed the normalized text:\n%q\n%q\n%q", three, four, none)
	}
	if strings.HasPrefix(three, "\n") || !strings.HasPrefix(three, "!\n") {
		t.Fatalf("normalized text must start at the first real line: %q", three)
	}
	if Normalize(VendorCisco, three) != three {
		t.Fatal("Normalize must stay idempotent")
	}
	// A blank line INSIDE the configuration is still configuration.
	inner := Normalize(VendorCisco, "banner motd ^C\nline one\n\nline two\n^C\n")
	if !strings.Contains(inner, "line one\n\nline two") {
		t.Fatalf("an interior blank line was dropped: %q", inner)
	}
}

// oldForm is what the previous normalizer stored for the same capture: every
// leading blank line kept.
func oldForm(leadingBlank int, host string) string {
	return strings.Repeat("\n", leadingBlank+1) + "!\n!\nversion 17.3\nhostname " + host + "\n!\nend\n"
}

func TestEquivalentAndDiffSeeThroughTheOldNormalForm(t *testing.T) {
	stored := oldForm(3, "cEDGE-40")
	fresh := Normalize(VendorCisco, iosCapture(4, "cEDGE-40"))
	if stored == fresh {
		t.Fatal("test premise: the stored and fresh forms must differ byte-wise")
	}
	if !Equivalent(stored, fresh) || !Equivalent(oldForm(3, "x"), oldForm(4, "x")) {
		t.Fatal("the same configuration in two normal forms must be equivalent")
	}
	if Equivalent(stored, Normalize(VendorCisco, iosCapture(4, "cEDGE-41"))) {
		t.Fatal("a real change must never be equivalent")
	}
	if res := Diff(VendorCisco, oldForm(3, "cEDGE-40"), oldForm(4, "cEDGE-40")); res.Added+res.Removed != 0 || res.Unified != "" {
		t.Fatalf("two stored forms of one config must diff empty: %+v", res)
	}
	res := Diff(VendorCisco, stored, Normalize(VendorCisco, iosCapture(4, "cEDGE-41")))
	if res.Added != 1 || res.Removed != 1 {
		t.Fatalf("the real change must still count exactly: %+v", res)
	}
	if canonical("") != "" || canonical("\n\n") != "" || canonical("a\n") != "a\n" {
		t.Fatal("canonical edge cases")
	}
}

// plantOldVersion stores a version exactly as the previous normalizer would
// have (sealed text with leading blank lines) and marks it golden.
func plantOldVersion(t *testing.T, f *fixture, dev Device, text string) Version {
	t.Helper()
	ctx := context.Background()
	sha := SHA256Hex(text)
	sealed, err := f.sealer.Seal(dev.TenantID, BlobField(dev.ID, sha), text)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := f.blobs.Put(dev.TenantID, dev.ID, sha, sealed)
	if err != nil {
		t.Fatal(err)
	}
	v := Version{TenantID: dev.TenantID, DeviceID: dev.ID, SHA: sha, CapturedAt: f.now,
		SizeBytes: int64(len(text)), BlobRef: ref, Vendor: string(VendorCisco), Status: StatusOK,
		Drift: DriftChanged, Trigger: TriggerScheduled}
	if err := f.store.Put(ctx, dev.TenantID, false, v); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetGolden(ctx, dev.TenantID, false, dev.ID, sha); err != nil {
		t.Fatal(err)
	}
	return v
}

// The upgrade path: a device whose previous version and golden were stored by
// the old normalizer. Its next capture of the SAME configuration must be
// "unchanged" — no duplicate version, no change announced to the ledger — and
// the drift consumer must see current == previous.
func TestCaptureEquivalentToAnOldFormVersionIsUnchanged(t *testing.T) {
	ctx := context.Background()
	hook := &hookRecorder{}
	f := newFixture(t, func(d *Deps) { d.OnNewVersion = hook.observe })
	dev := f.addDevice("cedge-40", "acme", "Cisco IOS-XE")
	old := plantOldVersion(t, f, dev, oldForm(3, "cEDGE-40"))

	f.now = f.now.Add(6 * time.Hour)
	f.gw.set("cedge-40", iosCapture(4, "cEDGE-40"))
	v, err := f.mgr.Capture(ctx, dev, "acme", ManualTrigger("u_ops"))
	if err != nil {
		t.Fatal(err)
	}
	if v.SHA != old.SHA {
		t.Fatalf("an equivalent capture minted a new version %s (want the stored %s)", v.SHA, old.SHA)
	}
	rows, err := f.store.List(ctx, "acme", false, "cedge-40")
	if err != nil || len(rows) != 1 {
		t.Fatalf("versions = %d (%v), want 1 — no duplicate", len(rows), err)
	}
	if !rows[0].CapturedAt.Equal(f.now) {
		t.Fatalf("the unchanged capture must re-stamp last-verified: %v", rows[0].CapturedAt)
	}
	if n := len(hook.seen()); n != 0 {
		t.Fatalf("an unchanged configuration was announced as a change %d time(s)", n)
	}
	ev := f.lastEvent(t)
	if !ev.HasPrevious || ev.PreviousSHA != ev.SHA || !ev.HasGolden || ev.GoldenSHA != old.SHA {
		t.Fatalf("drift consumer event = prev %v/%s golden %v/%s sha %s", ev.HasPrevious, ev.PreviousSHA, ev.HasGolden, ev.GoldenSHA, ev.SHA)
	}

	// A REAL change after that is still a new version.
	f.now = f.now.Add(time.Hour)
	f.gw.set("cedge-40", iosCapture(3, "cEDGE-40-renamed"))
	v2, err := f.mgr.Capture(ctx, dev, "acme", TriggerScheduled)
	if err != nil {
		t.Fatal(err)
	}
	if v2.SHA == old.SHA || len(hook.seen()) != 1 {
		t.Fatalf("a real change was swallowed: sha %s, hook events %d", v2.SHA, len(hook.seen()))
	}
}

// An IOS refusal is printed BELOW a caret pointer line. The refusal guard must
// read past the pointer, or the two-line error becomes a stored "config" and
// every device answering it reads drifted (live, lab cEdges, 2026-12-02).
func TestCaretPointerAboveARefusalIsStillARefusal(t *testing.T) {
	raw := "show running-config | nomore\r\n                               ^\r\n% Invalid input detected at '^' marker.\r\n\r\n"
	// What the interactive extractor hands over: the reply without the echo.
	reply := strings.SplitN(raw, "\r\n", 2)[1]
	line, refused := looksLikeCLIRefusal(Normalize(VendorCisco, reply))
	if !refused || !strings.HasPrefix(line, "% Invalid input") {
		t.Fatalf("caret + %% line must be a refusal, got refused=%v line=%q", refused, line)
	}
	// A real configuration that happens to contain a caret inside a banner is
	// not affected: only a LEADING caret-only line is skipped.
	cfg := Normalize(VendorCisco, "!\nversion 17.3\nbanner motd ^C\nhello\n^C\n")
	if _, refused := looksLikeCLIRefusal(cfg); refused {
		t.Fatal("a configuration with a caret banner delimiter is not a refusal")
	}
}
