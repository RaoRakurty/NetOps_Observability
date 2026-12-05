// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// security_lane_removability_test.go — the REMOVABLE-MODULE guard for the
// Project 3 security PRODUCER (P3-EMIT).
//
// The security producer is a removable module: the platform must build, and
// every other test must pass, with it deleted. That promise decays the moment
// some unrelated file reaches for internal/hardening "just for one type", so it
// is enforced here mechanically rather than by convention.
//
// This file deliberately imports NOTHING security-specific — it reads source
// text — so it survives the very deletion it describes and keeps guarding the
// rule afterwards.
//
// THE REMOVAL RECIPE (kept in sync with internal/seclane's package doc):
//
//	rm -r internal/seclane internal/secbus internal/hardening \
//	      internal/advisory internal/configdrift enterprise/dialects
//	rm secapi/rules.go secapi/rules_test.go
//	(enterprise/dialects is the COMMERCIAL half of the same producer — the
//	 hardening dialects beyond the core one. It imports internal/hardening, so it
//	 goes with it; the reverse never holds, because core may not import it. It is
//	 also removable ON ITS OWN, which is the licensing boundary: deleting only
//	 enterprise/ leaves the lane assessing the core dialect. Both deletions are
//	 driven by the SAME main.go marker blocks.)
//	rm security_lane_isolation_test.go seclane_restriction_test.go \
//	   security_lane_removability_test.go advisory_matches_isolation_test.go \
//	   security_overview_isolation_test.go
//	(internal/secoverview imports no producer package — it reads the advisory
//	 routes over the mux, which then 404, and its sections read "not enabled";
//	 only its isolation test seeds advisory/hardening data, so it goes too)
//	(the vendor advisory sync + match register — internal/advisory/advsync and
//	 advmatch, wired in main.go's SECURITY-LANE blocks — go with
//	 internal/advisory; its migration 0084 table is then simply unused)
//	rm licence_dialect_gate_test.go  (the licence gate on the dialect registry;
//	   its subject — main.go's licenceDialectAllowed — carries SECURITY-LANE
//	   markers of its own and goes with the same deletion, after which
//	   seclane.Deps.DialectAllowed stays unset and every dialect is allowed)
//	delete every main.go line between a SECURITY-LANE-BEGIN marker and its
//	matching SECURITY-LANE-END
//	then, for internal/configdrift (which is NOT inside those markers because it
//	is wired to FEATURE_CONFIG_BACKUP, not FEATURE_SECURITY_LANE): drop main.go's
//	configdrift import, the s.configDrift field, the drift construction inside
//	buildConfigBackup (leave OnCapture/OnFailure unset and call
//	configstore.NewAPI(mgr, nil) — all three seams are already nil-safe), the
//	/api/config/drift route, configDriftStore/configDriftAuthz and
//	configHardeningSource; and delete the drift cases from
//	config_backup_isolation_test.go. Config BACKUP (capture, versioning, diff,
//	retention) keeps working — only the security/RCA consumption goes.
//
// internal/secfindings deliberately STAYS: it is the finding MODEL the secapi
// READ API (which is not part of the producer) serves, not producer code.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// securityProducerPkgs are the import paths that exist only to PRODUCE security
// evidence. Nothing outside the allowlist below may reference them.
var securityProducerPkgs = []string{
	"netops/backend/internal/secbus",
	"netops/backend/internal/hardening",
	"netops/backend/internal/advisory",
	"netops/backend/internal/seclane",
	// The commercial dialect packs. Listed here so the removability rule binds
	// to them too: nothing outside the allowlist may reach for a dialect pack
	// any more than for the engine it plugs into.
	"netops/backend/enterprise/dialects",
}

// securityImportAllowlist is every file (by module-relative path) permitted to
// import a producer package. Adding an entry here is a deliberate act that
// EXTENDS the removal recipe above — do both in the same commit.
var securityImportAllowlist = map[string]bool{
	"main.go":                            true, // the wiring, inside SECURITY-LANE markers only
	"secapi/rules.go":                    true, // the catalog the read API serves
	"secapi/rules_test.go":               true,
	"security_lane_isolation_test.go":    true,
	"seclane_restriction_test.go":        true, // the §3a operator-visibility test
	"security_lane_removability_test.go": true,
	// The §3a test of the advisory match register (internal/advisory/advmatch);
	// removed with the producer (recipe above).
	"advisory_matches_isolation_test.go": true,
	// The §3a test of the Security Overview (internal/secoverview) seeds real
	// advisory matches and checks the mirrored hardening/advmatch vocabulary;
	// removed with the producer (recipe above). The overview package itself
	// imports no producer package.
	"security_overview_isolation_test.go": true,
	// The licence gate on the hardening DIALECT registry. Deliberately its own
	// file so it is `rm`-able with the producer (recipe above); the code it
	// tests, main.go's licenceDialectAllowed, carries SECURITY-LANE markers.
	"licence_dialect_gate_test.go":          true,
	"internal/protocoldiag/protocoldiag.go": false, // (documented non-importer; comments only)

	// internal/configdrift is a security-lane PRODUCER: the drift verdict is
	// emitted as a secfindings.Finding through internal/secbus, and the sealed
	// config it reads is what internal/hardening's ConfigSource serves. It is
	// therefore part of the removable security module set (see the recipe above
	// and internal/seclane's package doc), not an outside importer reaching in.
	"internal/configdrift/configsource.go":      true, // hardening.ConfigSource adapter
	"internal/configdrift/configsource_test.go": true,
	"internal/configdrift/evaluator.go":         true, // secbus.Producer emission
	"internal/configdrift/evaluator_test.go":    true,
}

// securityAllowedDirs are the producer packages themselves — they may import
// each other freely.
var securityAllowedDirs = []string{
	"internal/secbus/", "internal/hardening/",
	"internal/advisory/", "internal/seclane/", "enterprise/dialects/",
}

func TestSecurityProducerIsImportedOnlyFromTheAllowlistedFiles(t *testing.T) {
	files := secLaneGoFiles(t, ".")
	if len(files) < 400 {
		t.Fatalf("only %d source files scanned — the guard is not seeing the module", len(files))
	}
	offenders := map[string][]string{}
	for _, rel := range files {
		if securityImportAllowlist[rel] {
			continue
		}
		inProducer := false
		for _, dir := range securityAllowedDirs {
			if strings.HasPrefix(rel, dir) {
				inProducer = true
				break
			}
		}
		if inProducer {
			continue
		}
		src, err := os.ReadFile(rel) // #nosec G304 -- test walks the module's own tree
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		body := string(src)
		for _, pkg := range securityProducerPkgs {
			if strings.Contains(body, `"`+pkg+`"`) {
				offenders[rel] = append(offenders[rel], pkg)
			}
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("the security PRODUCER is no longer removable — these files import it:\n%v\n"+
			"Either route the dependency through internal/seclane's injected Deps, or add the "+
			"file to securityImportAllowlist AND extend the removal recipe in this file's header "+
			"and in internal/seclane's package doc, in the same commit.", offenders)
	}
}

// TestThreatLaneStaysRemoved pins the 2026-12-02 removal (owner decision,
// INVARIANTS §42): the threat-detection lane's flow rules fired on Correlix's
// own polling traffic and made 494 of the lab's 496 confirmed objects. Its
// package must not come back under the old name, and nothing may import it.
func TestThreatLaneStaysRemoved(t *testing.T) {
	if _, err := os.Stat("internal/threatlane"); err == nil {
		t.Fatal("internal/threatlane exists again — the threat-detection lane was removed (INVARIANTS §42); " +
			"a new detection lane needs its own owner decision and design")
	}
	for _, rel := range secLaneGoFiles(t, ".") {
		src, err := os.ReadFile(rel) // #nosec G304 -- test walks the module's own tree
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if strings.Contains(string(src), `"netops/backend/internal/`+`threatlane"`) {
			t.Errorf("%s imports the removed threat lane", rel)
		}
	}
}

// TestExposureStoriesStayRemoved: security is self-contained (owner decision
// 2026-12-03, INVARIANTS §48). No security verdict is correlation evidence, so
// there is no "exposure story" — a correlation object grounded on a security
// finding — and no route may serve one.
func TestExposureStoriesStayRemoved(t *testing.T) {
	for _, rel := range secLaneGoFiles(t, ".") {
		if strings.HasSuffix(rel, "_test.go") {
			continue
		}
		src, err := os.ReadFile(rel) // #nosec G304 -- test walks the module's own tree
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		for _, banned := range []string{`"/api/security/exposure-` + `stories`, `HandleExposure` + `Stories`, `SecuritySignal` + `Kinds`} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s names %s — the exposure-story surface was removed", rel, banned)
			}
		}
	}
}

func TestMainReferencesTheSecurityLaneOnlyInsideRemovalMarkers(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	lines := strings.Split(string(src), "\n")

	depth, blocks := 0, 0
	var outside []string
	for i, ln := range lines {
		switch {
		case strings.Contains(ln, "SECURITY-LANE-BEGIN"):
			if depth != 0 {
				t.Fatalf("main.go:%d nested SECURITY-LANE-BEGIN — markers must not nest", i+1)
			}
			depth++
			blocks++
			continue
		case strings.Contains(ln, "SECURITY-LANE-END"):
			if depth != 1 {
				t.Fatalf("main.go:%d SECURITY-LANE-END without a matching BEGIN", i+1)
			}
			depth--
			continue
		}
		if depth > 0 {
			continue
		}
		if strings.Contains(ln, "seclane.") || strings.Contains(ln, "securityLane") ||
			strings.Contains(ln, "internal/seclane") {
			// A prose mention in a comment is fine; a reference in CODE is not,
			// because the removal recipe deletes only the marked blocks.
			if trimmed := strings.TrimSpace(ln); strings.HasPrefix(trimmed, "//") {
				continue
			}
			outside = append(outside, lines[i])
		}
	}
	if depth != 0 {
		t.Fatal("main.go has an unclosed SECURITY-LANE-BEGIN block")
	}
	if blocks < 5 {
		t.Fatalf("main.go carries only %d SECURITY-LANE blocks; the wiring needs the import, "+
			"the server field, the worker start, the routes and the metrics write", blocks)
	}
	if len(outside) > 0 {
		t.Fatalf("main.go references the security lane OUTSIDE a SECURITY-LANE marker block, so "+
			"deleting the marked blocks would leave main.go uncompilable:\n%s",
			strings.Join(outside, "\n"))
	}
}

// secLaneGoFiles lists module-relative .go paths, skipping vendor/ and testdata/.
func secLaneGoFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "testdata", ".git", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return out
}
