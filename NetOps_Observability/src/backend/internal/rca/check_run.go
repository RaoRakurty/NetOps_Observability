// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// What a monitoring check says about its own recovery (engine 3.18.0,
// src/correlation/check_recovery.py): the run of healthy results a recovery rests on, how
// often the check failed, and whether it still reports.

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"netops/backend/internal/casebrief"
)

const (
	// checkRecovered: the check passed for enough measurement intervals in a row.
	checkRecovered = "probe_loss_clear"
	// checkMonitoringStatus: whether a failing check still reports. It is about the
	// check, never a fault and never a recovery.
	checkMonitoringStatus = "probe_monitoring_status"
)

// checkRun is the identity of the check a monitoring result came from.
type checkRun struct {
	observer, kind, target string
	// context separates checks of one address: the place, the declared target and
	// schedule, the resolver, the network it runs in, and what it is run for.
	context map[string]string
	host    string
	// symptom: a finding about the application, read from a FAILED run of the check.
	symptom bool
}

var checkContext = []string{"site_id", "target_id", "schedule_id", "dns_server", "seam_id", "signal_purpose", "network_context"}

func checkRunOf(sig map[string]any) checkRun {
	if asString(sig["modality_class"]) != "active_probe" {
		return checkRun{}
	}
	var attrs map[string]any
	if json.Unmarshal([]byte(asString(sig["attrs"])), &attrs) != nil {
		attrs = nil // unreadable attributes name no check
	}
	attr := func(k string) string { return asString(attrs[k]) }
	c := checkRun{observer: strings.TrimSpace(asString(sig["observer_id"])), host: attr("host"),
		kind: strings.ToLower(orDefault(attr("probe_kind"), attr("check_type"))), target: attr("target"), context: map[string]string{}}
	if from, _, ok := strings.Cut(asString(sig["entity_id"]), "->"); ok && c.observer == "" {
		c.observer = strings.TrimSpace(from) // the later read returns no observer; the path names it
	}
	for _, k := range checkContext {
		c.context[k] = attr(k)
	}
	if c.context["network_context"] == "" {
		c.context["network_context"] = attr("vrf")
	}
	switch k := asString(sig["kind"]); k {
	case "synthetic_http_latency_high", "synthetic_cert_expiring":
	default:
		c.symptom = strings.HasPrefix(k, "synthetic_") && !strings.HasSuffix(k, "_clear")
	}
	return c
}

// compatible: nothing both results state tells them apart.
func (c checkRun) compatible(o checkRun) bool {
	for _, k := range checkContext {
		if a, b := c.context[k], o.context[k]; a != "" && b != "" && a != b {
			return false
		}
	}
	return true
}

// ctxKey is the context as one string: equal strings are the same check of one service.
func (c checkRun) ctxKey() string {
	if c.observer == "" && c.kind == "" && c.target == "" {
		return ""
	}
	var sb strings.Builder
	for _, k := range checkContext {
		sb.WriteString(c.context[k] + "\x00")
	}
	return sb.String()
}

// omits: the failure states something the recovery leaves out, so the recovery may
// belong to another check of the same address.
func (c checkRun) omits(failure checkRun) bool {
	return slices.ContainsFunc(checkContext, func(k string) bool { return failure.context[k] != "" && c.context[k] == "" })
}

// speaksFor tells which failing checks of one service this recovery answers: the ones with
// its own identity. When none has it, one check that it does not contradict; when that
// leaves several, it is ambiguous and answers none.
func (c checkRun) speaksFor(failing []checkRun) []bool {
	out, own := make([]bool, len(failing)), c.ctxKey()
	exact := slices.ContainsFunc(failing, func(f checkRun) bool { return f.ctxKey() == own })
	distinct := map[string]bool{}
	for i, f := range failing {
		out[i] = f.ctxKey() == own || !exact && c.compatible(f) && !c.omits(f)
		if out[i] {
			distinct[f.ctxKey()] = true
		}
	}
	if len(distinct) > 1 {
		return make([]bool, len(failing))
	}
	return out
}

func (c checkRun) same(o checkRun) bool {
	return c.observer != "" && c.target != "" && c.observer == o.observer && c.kind == o.kind && c.target == o.target && c.compatible(o)
}

// path is the entity on which the recovery of an application finding is stored.
func (c checkRun) path() string {
	if !c.symptom || c.observer == "" || c.host == "" {
		return ""
	}
	return c.observer + "->" + c.host
}

// briefCheck is what the case knows about the check behind one fault, nil when it is nothing
// beyond its failures.
func briefCheck(f *rcaFault, later []map[string]any) *casebrief.CheckState {
	if f.check == "" {
		return nil
	}
	var st casebrief.CheckState
	if rec := f.recovery; rec != nil && f.recovered() {
		num := func(k string) int { n, _ := strconv.Atoi(attrStr(rec["attrs"], k)); return n } //nolint:errcheck // absent or not a number = not stated
		at := func(k string) time.Time { t, _ := parseChTS(attrStr(rec["attrs"], k)); return t }
		st.Passes, st.PassedSince = num("healthy_intervals"), at("healthy_since")
		st.NoResultFrom, st.NoResultTo = at("no_result_from"), at("no_result_to")
		if attrStr(rec["attrs"], "flapping") == "yes" {
			st.Failures, st.Window = num("failures"), time.Duration(num("failures_window_s"))*time.Second
		}
	} else if !f.recoveredAt.IsZero() && f.recoveredAt.Before(f.last) {
		st.FailedAgainAfter = f.recoveredAt
	}
	if !f.recovered() {
		for _, sig := range later { // in order of time: the last word counts
			if asString(sig["kind"]) != checkMonitoringStatus || !f.probe.observes(sig) {
				continue
			}
			st.SilentSince = time.Time{}
			if t, ok := parseChTS(attrStr(sig["attrs"], "last_result")); ok && attrStr(sig["attrs"], "state") == "unavailable" {
				st.SilentSince = t
			}
		}
	}
	if st == (casebrief.CheckState{}) {
		return nil
	}
	return &st
}

func (c checkRun) observes(status map[string]any) bool { return c.same(checkRunOf(status)) }
