// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_claims_phrase_guard_test.go — governance policy 4 (owner 2026-12-20):
// canonical cause wording comes from the claim model and nowhere else (RCA
// claims C4-4b-2).
//
// Two regressions this guard exists to stop:
//
//  1. A second source of the cause phrases. Before the claim model, the
//     "Confirmed cause" / "Likely cause" words were derived from the engine's
//     verdict TIER in several places (noclabel.PhraseFor, the Iris doctrine,
//     ChatOps), so a confirmed FAULT was narrated as a confirmed CAUSE. The
//     only string literal that may hold those words is rca_claims.go's
//     headlineFor.
//  2. A percentage beside a case. Owner D4 (2026-11-11): the engine's ranking
//     number is a heuristic rank, not a probability, so no surface formats a
//     case's Confidence as a percentage (`x.Confidence * 100`).
//
// The scan covers every non-test, non-vendor Go file of the backend module.
// Comments are not literals, so documentation may still name the phrases.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// claimPhraseOwner is the one file allowed to spell the cause phrases.
const claimPhraseOwner = "internal/rca/rca_claims.go"

var claimCausePhrases = []string{"Confirmed cause", "Likely cause"}

func TestClaimCausePhrasesHaveOneSource(t *testing.T) {
	root := backendModuleRoot(t)
	var offenders []string
	scanBackendGo(t, root, func(rel string, f *ast.File, fset *token.FileSet) {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind != token.STRING || rel == claimPhraseOwner {
					return true
				}
				for _, p := range claimCausePhrases {
					if strings.Contains(x.Value, p) {
						offenders = append(offenders, fset.Position(x.Pos()).String()+": "+p)
					}
				}
			case *ast.BinaryExpr:
				if x.Op == token.MUL && isConfidenceTimes100(x) {
					offenders = append(offenders, fset.Position(x.Pos()).String()+": Confidence as a percentage")
				}
			}
			return true
		})
	})
	if len(offenders) > 0 {
		t.Fatalf("cause wording must come from the claim model (%s) and no case confidence is a percentage:\n  %s",
			claimPhraseOwner, strings.Join(offenders, "\n  "))
	}
}

// The guard must actually see what it forbids: it finds the owner's own
// phrases and a planted percentage, so an empty scan can never pass silently.
func TestClaimPhraseGuardSeesWhatItForbids(t *testing.T) {
	root := backendModuleRoot(t)
	seen := 0
	scanBackendGo(t, root, func(rel string, f *ast.File, _ *token.FileSet) {
		if rel != claimPhraseOwner {
			return
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if x, ok := n.(*ast.BasicLit); ok && x.Kind == token.STRING {
				for _, p := range claimCausePhrases {
					if strings.Contains(x.Value, p) {
						seen++
					}
				}
			}
			return true
		})
	})
	if seen < len(claimCausePhrases) {
		t.Fatalf("the guard did not find the claim model's own phrases (%d) — is it scanning the module?", seen)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "planted.go", "package p\nvar s = fmt.Sprintf(\"%.0f%%\", pr.Confidence*100)\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if x, ok := n.(*ast.BinaryExpr); ok && x.Op == token.MUL && isConfidenceTimes100(x) {
			found = true
		}
		return true
	})
	if !found {
		t.Fatal("the guard does not recognise a planted Confidence*100")
	}
}

func isConfidenceTimes100(x *ast.BinaryExpr) bool {
	sel, ok := x.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Confidence" {
		return false
	}
	lit, ok := x.Y.(*ast.BasicLit)
	return ok && (lit.Value == "100" || lit.Value == "100.0")
}

// backendModuleRoot is src/backend (this package is internal/rca).
func backendModuleRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("backend module root not found at %s: %v", root, err)
	}
	return root
}

func scanBackendGo(t *testing.T, root string, visit func(rel string, f *ast.File, fset *token.FileSet)) {
	t.Helper()
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "vendor" || name == "testdata" || name == "node_modules" || strings.HasPrefix(name, ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		visit(filepath.ToSlash(rel), f, fset)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("scanned only %d Go files under %s — the guard is not looking at the module", files, root)
	}
}
