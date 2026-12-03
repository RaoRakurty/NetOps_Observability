// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package predicates

// propose_test.go — the BUILD-TIME predicate PROPOSER. It is test-only code on
// purpose: it never ships in the binary and nothing at run time reads vendor
// advisory text to decide what to check or what to run.
//
// It reads raw vendor CSAF documents (the "Vulnerable Products" note) and
// PROPOSES draft predicates for a human curator:
//
//   - a literal `show running-config | include X` / `| section X` in the note
//     becomes a draft config check (present X ⇒ exposed, absent ⇒ not
//     configured), each IOS include alternative (`a|b`) a separate pattern;
//   - "regardless of (device) configuration" becomes a draft vendor_statement
//     check (always exposed);
//   - anything else proposes nothing.
//
// A proposal is a DRAFT: every one is compiled with the real loader (so a
// proposal that would not load is reported, not written) and written to a
// scratch directory with its excerpt and confidence "proposed". A curator
// reads the advisory, corrects the draft (top-level vs nested, AND/OR between
// conditions, "not exploitable when…" exceptions), sets a real confidence and
// commits it under this directory. Run it with:
//
//	CSAF_PROPOSE_DIR=/path/to/raw/csaf CSAF_PROPOSE_OUT=/tmp/proposals \
//	  go test ./internal/advisory/predicates/ -run TestProposePredicatesFromCSAF -count=1 -v

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

type csafNote struct {
	Category string `json:"category"`
	Title    string `json:"title"`
	Text     string `json:"text"`
}

type csafDoc struct {
	Document struct {
		Notes    []csafNote `json:"notes"`
		Tracking struct {
			ID      string `json:"id"`
			Version string `json:"version"`
		} `json:"tracking"`
	} `json:"document"`
	Vulnerabilities []struct {
		CVE string `json:"cve"`
	} `json:"vulnerabilities"`
}

type proposal struct {
	AdvisoryID string         `json:"advisory_id"`
	Revision   string         `json:"revision"`
	CVEs       []string       `json:"cves"`
	Kind       string         `json:"kind"` // vendor_statement | config_literal
	Commands   []string       `json:"commands"`
	Excerpt    string         `json:"excerpt"`
	Confidence string         `json:"confidence"` // always "proposed"
	Draft      map[string]any `json:"draft"`
}

var (
	reRegardless = regexp.MustCompile(`(?i)regardless of (the )?(device )?configuration`)
	// A literal running-config filter command as the vendor prints it.
	reRunFilter = regexp.MustCompile(`(?i)\bshow (?:running-config(?:uration)?|run) \| (include|section) ([A-Za-z0-9 _./:|-]+?)(?: (?:command|CLI|privileged|EXEC)\b|\.|,|\n|$)`)
)

func vulnerableProductsNote(d csafDoc) string {
	var b strings.Builder
	for _, n := range d.Document.Notes {
		if strings.Contains(strings.ToLower(n.Title), "vulnerable products") {
			b.WriteString(n.Text)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func firstSentence(s string, needle string) string {
	i := strings.Index(strings.ToLower(s), strings.ToLower(needle))
	if i < 0 {
		return ""
	}
	start := strings.LastIndexAny(s[:i], ".\n") + 1
	end := strings.IndexAny(s[i:], ".\n")
	if end < 0 {
		end = len(s) - i
	}
	return strings.TrimSpace(s[start : i+end])
}

// proposeFromCSAF returns the proposals for one raw CSAF document.
func proposeFromCSAF(raw []byte) ([]proposal, error) {
	var d csafDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	vp := vulnerableProductsNote(d)
	if strings.TrimSpace(vp) == "" || d.Document.Tracking.ID == "" {
		return nil, nil
	}
	var cves []string
	for _, v := range d.Vulnerabilities {
		if v.CVE != "" {
			cves = append(cves, v.CVE)
		}
	}
	sort.Strings(cves)
	base := proposal{AdvisoryID: d.Document.Tracking.ID, Revision: d.Document.Tracking.Version, CVEs: cves, Confidence: "proposed"}
	id := strings.ToLower(d.Document.Tracking.ID)
	draft := func(checks []any) map[string]any {
		return map[string]any{
			"schema_version": SchemaVersion, "id": id, "advisory_ids": []string{d.Document.Tracking.ID},
			"cves": cves, "predicate_version": 1, "platforms": []string{"iosxe"}, "confidence": ConfidenceMedium,
			"summary": "DRAFT — review against the advisory before committing.",
			"provenance": map[string]any{"source": "cisco-csaf", "document": d.Document.Tracking.ID, "revision": d.Document.Tracking.Version,
				"note": "Vulnerable Products", "excerpt": base.Excerpt},
			"checks": checks,
		}
	}
	var out []proposal
	if m := reRegardless.FindString(vp); m != "" {
		p := base
		p.Kind = MethodVendorStatement
		p.Excerpt = firstSentence(vp, m)
		p.Draft = draft([]any{map[string]any{"method": MethodVendorStatement}})
		p.Draft["provenance"].(map[string]any)["excerpt"] = p.Excerpt
		out = append(out, p)
	}
	var present, absent []any
	seen := map[string]bool{}
	var cmds []string
	for _, m := range reRunFilter.FindAllStringSubmatch(vp, -1) {
		cmd := strings.TrimSpace(m[0])
		lit := strings.TrimSpace(m[2])
		if lit == "" || seen[lit] {
			continue
		}
		seen[lit] = true
		cmds = append(cmds, strings.TrimRight(cmd, ".,"))
		for _, alt := range strings.Split(lit, "|") {
			alt = strings.TrimSpace(alt)
			if alt == "" {
				continue
			}
			pat := "^" + regexp.QuoteMeta(alt)
			if strings.EqualFold(m[1], "include") {
				// IOS include is unanchored; a draft anchors on the statement
				// start, and the curator decides top-level vs nested.
				pat = regexp.QuoteMeta(alt)
			}
			present = append(present, map[string]any{"present": map[string]any{"pattern": pat}})
			absent = append(absent, map[string]any{"absent": map[string]any{"pattern": pat}})
		}
	}
	if len(present) > 0 && len(present) <= MaxPatternsForDraft {
		p := base
		p.Kind = "config_literal"
		p.Commands = cmds
		p.Excerpt = firstSentence(vp, cmds[0][:min(len(cmds[0]), 24)])
		if p.Excerpt == "" {
			p.Excerpt = strings.TrimSpace(vp[:min(len(vp), 400)])
		}
		p.Draft = draft([]any{map[string]any{"method": MethodConfig, "dialects": []string{"cisco-ios"},
			"exposed_when": map[string]any{"any": present}, "not_configured_when": map[string]any{"all": absent}}})
		p.Draft["provenance"].(map[string]any)["excerpt"] = p.Excerpt
		out = append(out, p)
	}
	return out, nil
}

// MaxPatternsForDraft bounds one draft (a note quoting a dozen commands is not
// a single-feature condition and needs a human from scratch).
const MaxPatternsForDraft = 12

// draftLoads compiles a proposal's draft with the REAL loader.
func draftLoads(t *testing.T, p proposal) error {
	t.Helper()
	b, err := json.Marshal(p.Draft)
	if err != nil {
		return err
	}
	_, err = compile(p.Draft["id"].(string)+".json", b, LoadOptions{CommandExists: func(string) bool { return false }})
	return err
}

func TestProposerFindsLiteralIncludeCommands(t *testing.T) {
	raw := `{"document":{"tracking":{"id":"cisco-sa-acme-webui-AbC","version":"1.0"},"notes":[
	 {"category":"general","title":"Vulnerable Products","text":"This vulnerability affects Cisco IOS XE Software if the web UI feature is enabled.\nTo determine whether the HTTP Server feature is enabled, use the show running-config | include ip http server|secure|active command in the CLI."}]},
	 "vulnerabilities":[{"cve":"CVE-2026-1111"}]}`
	ps, err := proposeFromCSAF([]byte(raw))
	if err != nil || len(ps) != 1 {
		t.Fatalf("proposals = %+v (err %v)", ps, err)
	}
	p := ps[0]
	if p.Kind != "config_literal" || p.Confidence != "proposed" || len(p.Commands) != 1 {
		t.Fatalf("unexpected proposal %+v", p)
	}
	b, _ := json.Marshal(p.Draft)
	for _, want := range []string{`ip http server`, `secure`, `active`, `"not_configured_when"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("draft lacks %s: %s", want, b)
		}
	}
	if err := draftLoads(t, p); err != nil {
		t.Fatalf("draft does not load: %v", err)
	}
}

func TestProposerFindsRegardlessOfConfiguration(t *testing.T) {
	raw := `{"document":{"tracking":{"id":"cisco-sa-acme-hardening-XyZ","version":"1.0"},"notes":[
	 {"title":"Vulnerable Products","text":"These vulnerabilities affect Cisco IOS XE Software when it is running in autonomous or controller mode, regardless of device configuration."}]}}`
	ps, err := proposeFromCSAF([]byte(raw))
	if err != nil || len(ps) != 1 || ps[0].Kind != MethodVendorStatement {
		t.Fatalf("proposals = %+v (err %v)", ps, err)
	}
	if !strings.Contains(ps[0].Excerpt, "regardless of device configuration") {
		t.Fatalf("excerpt %q", ps[0].Excerpt)
	}
	if err := draftLoads(t, ps[0]); err != nil {
		t.Fatalf("draft does not load: %v", err)
	}
}

func TestProposerProposesNothingWithoutAVendorCheck(t *testing.T) {
	for _, raw := range []string{
		`{"document":{"tracking":{"id":"cisco-sa-x","version":"1"},"notes":[{"title":"Summary","text":"show running-config | include x command"}]}}`,
		`{"document":{"tracking":{"id":"cisco-sa-y","version":"1"},"notes":[{"title":"Vulnerable Products","text":"This affects the following hardware."}]}}`,
	} {
		ps, err := proposeFromCSAF([]byte(raw))
		if err != nil || len(ps) != 0 {
			t.Errorf("proposed %+v from %s (err %v)", ps, raw, err)
		}
	}
	if _, err := proposeFromCSAF([]byte(`{not json`)); err == nil {
		t.Error("malformed CSAF accepted")
	}
}

// TestProposePredicatesFromCSAF is the curator's tool (skipped unless
// CSAF_PROPOSE_DIR is set). It writes one proposals.json; it never writes into
// this package.
func TestProposePredicatesFromCSAF(t *testing.T) {
	dir := os.Getenv("CSAF_PROPOSE_DIR")
	if dir == "" {
		t.Skip("CSAF_PROPOSE_DIR not set — curator tool, not a gate")
	}
	outDir := os.Getenv("CSAF_PROPOSE_OUT")
	if outDir == "" {
		outDir = t.TempDir()
	}
	here, _ := filepath.Abs(".")
	if abs, _ := filepath.Abs(outDir); strings.HasPrefix(abs, here) {
		t.Fatal("CSAF_PROPOSE_OUT must not be inside the package: proposals are reviewed, never auto-applied")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var all []proposal
	bad := 0
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- curator-supplied directory, test-only tool
		if err != nil {
			t.Fatal(err)
		}
		ps, err := proposeFromCSAF(raw)
		if err != nil {
			t.Logf("%s: %v", filepath.Base(f), err)
			continue
		}
		for _, p := range ps {
			if err := draftLoads(t, p); err != nil {
				bad++
				t.Logf("%s: draft does not load: %v", p.AdvisoryID, err)
				continue
			}
			all = append(all, p)
		}
	}
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(outDir, "proposals.json")
	if err := os.WriteFile(out, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d documents → %d proposals (%d drafts refused) → %s", len(files), len(all), bad, out)
}
