// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Every device SSH connection goes through this package, so there is one
// host-key check, one way to sign in and one set of bounds. Five copies existed
// before 2026-12-13 and had drifted apart. A feature that needs something new
// gets it here; it does not get an SSH client of its own.
func TestOnlyThisPackageImportsTheSSHLibrary(t *testing.T) {
	const lib = "golang.org/x/crypto/ssh"
	here := filepath.Join("internal", "devicessh") + string(filepath.Separator)
	root := filepath.Join("..", "..")
	seen, users := 0, 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		seen++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			name := strings.Trim(imp.Path.Value, `"`)
			if name != lib && !strings.HasPrefix(name, lib+"/") {
				continue
			}
			users++
			if !strings.HasPrefix(rel, here) {
				t.Errorf("%s imports %s; use internal/devicessh", rel, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 500 || users == 0 {
		t.Fatalf("the walk saw %d files and %d users of the library; it is not looking at the backend", seen, users)
	}
}
