// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

import "strings"

// CaseReport is the case in the RCA report's own words (the shared writer,
// internal/casebrief). Iris repeats these sentences; it does not write its own
// version of what happened, what is affected or what to check first. nil = the
// report's words were not read, and Iris then says nothing in their place.
type CaseReport struct {
	Headline string   `json:"headline"`
	Finding  string   `json:"finding"`
	Now      string   `json:"now"`
	Impact   string   `json:"impact"`
	Team     string   `json:"team"`
	Check    string   `json:"check"`
	Outcomes []string `json:"outcomes,omitempty"`
}

// Lead is the opening of an answer about the case.
func (r *CaseReport) Lead() string {
	if r == nil || r.Headline == "" {
		return ""
	}
	return strings.Join(strings.Fields(r.Headline+". "+r.Finding+" "+r.Now+" Impact: "+r.Impact), " ")
}

// FirstCheck is the report's one first step, with the team that does it.
func (r *CaseReport) FirstCheck() string {
	if r == nil || r.Check == "" {
		return ""
	}
	s := r.Team + ": " + strings.TrimSuffix(r.Check, ".") + "."
	for _, o := range r.Outcomes {
		s += " " + strings.TrimSuffix(o, ".") + "."
	}
	return s
}
