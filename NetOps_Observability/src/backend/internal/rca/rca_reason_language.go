// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_reason_language.go — operator-language rewriting of engine verdict
// vocabulary, and the §11 non-production signal classifier. Shared by the
// report/wording family here and by the path-view integrator in package main.

import (
	"encoding/json"
	"fmt"
	"netops/backend/internal/casebrief"
	"netops/backend/internal/noclabel"
	"regexp"
	"strings"
)

// IsValidationSignal: the signal declares a non-production purpose (§11 of the
// truthfulness spec) — validation | lab | fault_injection | debug | demo |
// staging, or a non-prod environment. Read from attrs; absent = production.
func IsValidationSignal(sig map[string]any) bool {
	a, _ := sig["attrs"].(string)
	if a == "" {
		return false
	}
	var at struct {
		Purpose string `json:"signal_purpose"`
		Env     string `json:"environment"`
	}
	if json.Unmarshal([]byte(a), &at) != nil {
		return false
	}
	switch strings.ToLower(at.Purpose) {
	case "validation", "lab", "fault_injection", "debug", "demo", "staging":
		return true
	}
	switch strings.ToLower(at.Env) {
	case "", "prod", "production":
		return false
	}
	return true
}

// reasonTokenLabel maps raw engine vocabulary that appears inside verdict-reason
// strings to operator language (no schema tokens in customer-facing text).
var reasonTokenLabel = map[string]string{
	"active_probe":        "active path measurement",
	"control_plane":       "routing",
	"device_telemetry":    "device telemetry",
	"passive_flow":        "traffic flow",
	"internal_self_probe": "internal self-probe",
	"customer_path":       "customer-path probe",
	"synthetic_lab_probe": "lab probe",
	// The two verdict planes (owner review 2026-11-11): a raw `security` or
	// `management_plane` token never reaches an operator.
	"security":            "a security rule",
	"management_plane":    "the controller's own statement",
	"active_verification": "a read-only device check",
}

// reasonTokenRe matches one raw token as a WHOLE word (underscores are word
// characters, so "security_exposure" is not rewritten as "security").
var reasonTokenRe = func() map[string]*regexp.Regexp {
	out := make(map[string]*regexp.Regexp, len(reasonTokenLabel))
	for t := range reasonTokenLabel {
		out[t] = regexp.MustCompile(`\b` + regexp.QuoteMeta(t) + `\b`)
	}
	return out
}()

// FriendlyReasons rewrites engine reason strings into operator language. The
// known verdict-gate shapes are rewritten WHOLE (owner directive 2026-07-18: a
// NOC admin needs the operational consequence — "only probes saw this, needs a
// second independent source" — not "single modality class; need ≥2 — every
// modality has a blind spot"). Anything unrecognized falls back to raw-token
// replacement and ≥-notation cleanup. Honesty is unchanged — the verbatim
// engine reasons stay in the hypotheses JSON for the debug/audit surfaces.
func FriendlyReasons(reasons []string) []string {
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		// The pair the gate found before a later rule refused it. It is no reason
		// against the case, and beside one it reads as a contradiction.
		if strings.HasPrefix(r, "independent confirming pair:") {
			continue
		}
		out = appendUnique(out, friendlyReason(r))
	}
	return out
}

var (
	reSoloModality    = regexp.MustCompile(`(?i)single modality class \((\w+)\)`)
	reNoIndepPair     = regexp.MustCompile(`(?i)no independent cross-modality pair(?: \(fate-shared: ([^)]+)\))?`)
	reLowAuthority    = regexp.MustCompile(`(?i)required modality (\w+) present but only low-authority`)
	reModalityMissing = regexp.MustCompile(`(?i)required modality missing[^:]*:\s*(\w+)`)
	reSupportPlane    = regexp.MustCompile(`(?i)support plane \(([^)]+)\) supports but never anchors.*?\(have (\d+): ([^)]*)\)`)
	reGteNotation     = regexp.MustCompile(`≥\s*(\d+)`)
	reCheckDoubt      = regexp.MustCompile(`(?:the path of this check varies|checks from \S+ also failed|the check failed long before|no trace shows the path of this check|the traffic of this check had left|the last trace before the check failed)[^;—]*`)
	reSoloObserver    = regexp.MustCompile(`(?i)^single observer \(([^)]+)\)`)
)

// Engine reasons of 3.15.0 (scoring.INDICATIVE_CAP, SAME_OBJECT_CAP, UNRELATED_REQUIREMENT)
// of 3.20.0 (OTHER_PORT_CAP) and of 3.22.0 (the last four; ONE_ORIGIN is in verdicts.py).
const (
	indicativeCap        = "confirmed capped to suspected: a count does not identify the instance: "
	sameObjectCap        = "confirmed capped to suspected: nothing shows the affected traffic used this object"
	otherPortCap         = "confirmed capped to suspected: the second measurement is of another port"
	unrelatedRequirement = "a required event is in this case, but no observed relationship joins it to the others"
	oneOrigin            = "every measurement comes from one device, whichever way it was collected: "
	backgroundCap        = "background readings do not confirm this fault: "
	farPortCap           = "confirmed capped to suspected: nothing shows that the other port is the far end of this link"
	otherSessionCap      = "confirmed capped to suspected: the two reports are about different BGP sessions"
)

// friendlyReason rewrites one engine reason into operator language.
func friendlyReason(r string) string {
	tok := func(t string) string {
		if l, ok := reasonTokenLabel[t]; ok {
			return l
		}
		return strings.ReplaceAll(t, "_", " ")
	}
	// Engine 3.16.0 says why a measured link does not count: the path varies or had
	// changed, or the checking point itself is in doubt. The reader needs that reason,
	// alone or inside the rule that quotes it.
	if why := strings.TrimSpace(reCheckDoubt.FindString(r)); why != "" {
		return strings.ToUpper(why[:1]) + why[1:] + ". The two observations do not confirm one fault."
	}
	if strings.HasPrefix(r, "no authoritative edge:") {
		return "Nothing observed joins the events of this case. They share a name, or a route that the traffic could have taken."
	}
	if strings.HasPrefix(r, unrelatedPair) {
		return "The two sources recorded separate events. No device, path or dependency that was observed connects them, so they do not confirm one fault."
	}
	if kinds, ok := strings.CutPrefix(r, indicativeCap); ok {
		return fmt.Sprintf("%s is a count. It shows that this happened to some traffic, not to the traffic that failed the check.",
			tok(strings.TrimSpace(kinds)))
	}
	if strings.HasPrefix(r, sameObjectCap) {
		return "The measured path crosses this device, but nothing shows that the affected traffic used this port. Packets dropped on the same port would."
	}
	if strings.HasPrefix(r, otherPortCap) {
		return "The second reading is from another port, so it does not confirm the fault on this port. A reading from the other end of the same link would."
	}
	if device, ok := strings.CutPrefix(r, oneOrigin); ok {
		return fmt.Sprintf("Every reading comes from %s itself, whether logged or polled. A check from elsewhere, or the device at the other end, would confirm it.",
			casebrief.SourceName(strings.TrimSpace(device)))
	}
	if kinds, ok := strings.CutPrefix(r, backgroundCap); ok {
		labels := strings.Split(kinds, ", ")
		for i, k := range labels {
			labels[i] = strings.ToLower(noclabel.Kind(strings.TrimSpace(k)))
		}
		return fmt.Sprintf("The other readings (%s) show how busy something was. They do not show this fault, so they do not confirm it.",
			strings.Join(labels, ", "))
	}
	if strings.HasPrefix(r, farPortCap) {
		return "The second reading is from a port of another device. Nothing recorded shows that it is the other end of this link, so it does not confirm the fault."
	}
	if strings.HasPrefix(r, otherSessionCap) {
		return "The two devices reported different BGP sessions, so they do not confirm one fault."
	}
	if strings.Contains(r, unrelatedRequirement) {
		return "Another event this cause needs is in the case, but nothing observed connects it to the rest."
	}
	if m := reSoloModality.FindStringSubmatch(r); m != nil {
		return fmt.Sprintf("Only %s saw this — a second independent source is needed to confirm.", tok(m[1]))
	}
	if m := reNoIndepPair.FindStringSubmatch(r); m != nil {
		if m[1] != "" {
			return fmt.Sprintf("The sources that saw this share a failure point (%s), so they cannot confirm each other independently.",
				strings.ReplaceAll(m[1], "_", " "))
		}
		return "The sources that saw this share a failure point, so they cannot confirm each other independently."
	}
	if m := reLowAuthority.FindStringSubmatch(r); m != nil {
		return fmt.Sprintf("Only low-trust %s saw this — not enough on their own to confirm.", tok(m[1]))
	}
	// A support plane (the controller's statement, a security rule) agreed with
	// one measurement: it backs the case up but is never the second witness
	// (ticket P-5B357F printed this engine sentence verbatim).
	if m := reSupportPlane.FindStringSubmatch(r); m != nil {
		planes := make([]string, 0, 2)
		for _, t := range strings.Split(m[1], ",") {
			planes = append(planes, tok(strings.TrimSpace(t)))
		}
		have := make([]string, 0, 2)
		for _, t := range strings.Split(m[3], ",") {
			if t = strings.TrimSpace(t); t != "" && t != "none" {
				have = append(have, tok(t))
			}
		}
		count := "there are none yet"
		switch {
		case len(have) == 1:
			count = fmt.Sprintf("there is one (%s)", have[0])
		case len(have) > 1:
			count = fmt.Sprintf("there are %d (%s)", len(have), strings.Join(have, ", "))
		}
		verb := "backs"
		if len(planes) > 1 {
			verb = "back"
		}
		return fmt.Sprintf("%s %s this up but cannot confirm it. Confirming needs two independent measurements; %s.",
			rcaCapitalize(strings.Join(planes, " and ")), verb, count)
	}
	if m := reModalityMissing.FindStringSubmatch(r); m != nil {
		if m[1] == "control_plane" {
			return "No router reported the routing/link change itself in this window."
		}
		return fmt.Sprintf("No %s from a trusted source in this window.", tok(m[1]))
	}
	if strings.Contains(strings.ToLower(r), "cannot confirm without an independent trusted modality") {
		return "A second independent source is needed to confirm."
	}
	if m := reSoloObserver.FindStringSubmatch(r); m != nil {
		return fmt.Sprintf("Only one source (%s) recorded the fault — a second, independent source is needed to confirm.", casebrief.SourceName(m[1]))
	}
	for t, label := range reasonTokenLabel {
		r = reasonTokenRe[t].ReplaceAllLiteralString(r, label)
	}
	r = reGteNotation.ReplaceAllString(r, "$1 or more")
	return strings.ReplaceAll(strings.ReplaceAll(r, "modality", "source"), "Modality", "Source")
}
