// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"regexp"
	"strings"
	"testing"
)

// emptyRow is a label printed with no value beside it.
var emptyRow = regexp.MustCompile(`<span class="k">([^<]+)</span><span class="v"[^>]*>\s*</span>`)

// A printed label always has a value: a row with nothing to say is left out.
func TestDocumentPrintsNoEmptyRow(t *testing.T) {
	for name, html := range sampleDocuments(t) {
		for _, m := range emptyRow.FindAllStringSubmatch(html, -1) {
			t.Errorf("%s: the row %q has no value", name, m[1])
		}
	}
}

// The headline counts the sources that can confirm a fault, and says so: one
// check source is a source, but it confirms nothing on its own.
func TestDocumentNamesConfirmingSources(t *testing.T) {
	for name, html := range sampleDocuments(t) {
		if !strings.Contains(html, `<span class="stat">confirming source`) {
			t.Errorf("%s: the evidence headline does not name confirming sources", name)
		}
	}
}

// sampleDocuments renders the path samples as the PDF prints them.
func sampleDocuments(t *testing.T) map[string]string {
	t.Helper()
	docs := map[string]string{}
	for name, rep := range pathSampleReports(t) {
		html, err := RenderReportHTML(rep)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		docs[name] = string(html)
	}
	return docs
}
