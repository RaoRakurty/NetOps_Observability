// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"netops/backend/internal/casebrief"
)

// assessment.go: the Incident Assessment, a document of its own for a case with an observed or
// suspected fault. It is not the RCA document: that one stays reserved for promoted outages
// (EvaluatePromotion, unchanged). Exporting an assessment promotes nothing, confirms nothing
// and opens no ticket. It has its own rows in the revision register.

// AssessmentStatus says whether the case has an assessment to export, and which.
type AssessmentStatus struct {
	Available bool   `json:"available"`
	Title     string `json:"title,omitempty"`
	Reason    string `json:"reason"`
	// Episodes counts the separate occurrences of the same fault, on the same device and
	// object and in the same network context, in the 7 days up to the end of the case. Known is
	// false when the history was not read: no number is stated then.
	Known    bool   `json:"episodes_known"`
	Episodes int    `json:"episodes"`
	Repeated bool   `json:"repeated"`
	Notice   string `json:"-"` // printed on the exported document
}

// Document and format names of an assessment in the revision register.
const (
	AssessmentDocument = "assessment"
	RepeatedFaultTitle = "Repeated fault — cause undetermined"
	assessmentType     = "Incident Assessment"
	// episodeGap separates two occurrences. It is the monitoring time of the default policy: a
	// fault that returns sooner reopens the same case.
	episodeGap  = 30 * time.Minute
	episodeRows = 5000
)

// faultKey is one fault for the repeat count: what failed, where, towards whom.
type faultKey struct {
	kind     string
	entities []string // every spelling the case holds for the object
	peer     string
	context  string // the VRF or VPN the record names, "" when it names none
	end      time.Time
}

func faultRowKey(row map[string]any) (peer, context string) {
	first := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.ToLower(strings.TrimSpace(attrStr(row["attrs"], k))); v != "" {
				return v
			}
		}
		return ""
	}
	peer = first("peer", "peer_id", "peer_address", "neighbor")
	if ip := net.ParseIP(peer); ip != nil {
		peer = ip.String()
	}
	return peer, first("vrf", "vrf_name", "vpn_id", "routing_instance")
}

// leadFaultKey is the key of the failure the brief leads with. ok is false when no failure
// leads: a login or a CPU reading does not repeat as a fault.
func leadFaultKey(b casebrief.Brief, signals []map[string]any, end time.Time) (faultKey, bool) {
	if len(b.Facts) == 0 || b.Primary == nil || casebrief.ContextKind(b.Facts[0].Kind) && b.Facts[0].Kind != restartKind {
		return faultKey{}, false
	}
	k := faultKey{kind: b.Facts[0].Kind, end: end}
	for _, sig := range signals {
		id := asString(sig["signal_id"])
		if id == "" || asString(sig["kind"]) != k.kind || !slices.Contains(b.Facts[0].EvidenceIDs, id) {
			continue
		}
		if e := asString(sig["entity_id"]); e != "" && !slices.Contains(k.entities, e) {
			k.entities = append(k.entities, e)
		}
		if p, c := faultRowKey(sig); k.peer == "" && k.context == "" {
			k.peer, k.context = p, c
		}
	}
	slices.Sort(k.entities)
	return k, len(k.entities) > 0 && !end.IsZero()
}

// RepeatedFaultQuery reads the records of the same fault in the 7 days up to the end of the
// case: the tenant's own only, under the caller's scope. ok is false when there is nothing to
// count.
func (r *Report) RepeatedFaultQuery(tenant string) (sql string, ok bool) {
	k := r.leadFault
	if k.kind == "" || len(k.entities) == 0 {
		return "", false
	}
	ids := make([]string, 0, len(k.entities))
	for _, e := range k.entities {
		ids = append(ids, chQuote(e))
	}
	at := func(t time.Time) string {
		return "toDateTime64(" + chQuote(t.UTC().Format("2006-01-02 15:04:05.000")) + ", 3, 'UTC')"
	}
	return `
SELECT attrs, formatDateTime(s.ts, '%Y-%m-%d %H:%i:%S', 'UTC') AS seen_at
  FROM netops.corr_signals AS s
 WHERE tenant_id = ` + chQuote(tenant) + `
   AND kind = ` + chQuote(k.kind) + `
   AND entity_id IN (` + strings.Join(ids, ", ") + `)
   AND s.ts > ` + at(k.end.Add(-RepeatOffenderWindow)) + ` AND s.ts <= ` + at(k.end) + `
 ORDER BY s.ts ASC, signal_id ASC
 LIMIT ` + fmt.Sprint(episodeRows) + `
 FORMAT JSON`, true
}

// CountEpisodes counts the separate occurrences in the rows of RepeatedFaultQuery. Records
// closer together than episodeGap are one occurrence, however many there are: three log lines,
// three revisions of one case, or a check that repeats a standing fault count once.
func (r *Report) CountEpisodes(rows []map[string]any) int {
	var times []time.Time
	for _, row := range rows {
		if peer, context := faultRowKey(row); peer != r.leadFault.peer || context != r.leadFault.context {
			continue
		}
		if at, ok := parseChTS(asString(row["seen_at"])); ok {
			times = append(times, at)
		}
	}
	slices.SortFunc(times, time.Time.Compare)
	n := 0
	var last time.Time
	for _, at := range times {
		if n == 0 || at.Sub(last) > episodeGap {
			n++
		}
		last = at
	}
	return n
}

// SetEpisodes records the count of the repeated-fault history.
func (r *Report) SetEpisodes(n int) { r.Assessment.Known, r.Assessment.Episodes = true, max(n, 0) }

// EvaluateAssessment decides whether the case has an assessment. It reads the finished report
// and changes nothing else in it.
func EvaluateAssessment(rep *Report) AssessmentStatus {
	st := AssessmentStatus{Known: rep.Assessment.Known, Episodes: rep.Assessment.Episodes}
	switch {
	case rep.Validation:
		st.Reason = "This is a validation exercise. It has no incident assessment."
		return st
	case rep.Merge != nil:
		st.Reason = "The case was merged. Export the case that continues it."
		return st
	case rep.leadFault.kind == "":
		st.Reason = "The case holds readings or user activity only. No fault was observed."
		return st
	}
	st.Available, st.Title = true, "Fault observed — cause undetermined"
	if rep.Claims.Fault.State == FaultConfirmed {
		st.Title = "Fault confirmed — cause undetermined"
	}
	if rep.States.RootCauseState == "confirmed" {
		st.Title = "Fault and cause confirmed"
	}
	st.Reason = "An assessment of the observed fault can be exported. It is not an RCA document."
	if st.Known && st.Episodes >= RepeatOffenderMin {
		st.Repeated = true
		st.Reason = fmt.Sprintf("The same fault occurred %d separate times in 7 days. An assessment can be exported. It is not an RCA document.", st.Episodes)
		if rep.States.RootCauseState != "confirmed" {
			st.Title = RepeatedFaultTitle
		}
	}
	return st
}

// AsAssessment returns the report as the assessment document prints it.
func AsAssessment(rep Report) Report {
	rep.ReportType = assessmentType
	if !rep.Quality.Passed {
		rep.ReportType = "Draft Incident Assessment — Consistency Review"
	}
	rep.Assessment.Notice = rep.Assessment.Title + ". This document describes what was observed and what is not known. It is not a Root Cause Analysis, and exporting it promoted no case and opened no ticket."
	if rep.Assessment.Repeated {
		rep.Assessment.Notice += fmt.Sprintf(" The same fault occurred %d separate times in the 7 days up to the end of this case.", rep.Assessment.Episodes)
	}
	return rep
}
