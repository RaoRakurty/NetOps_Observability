// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secoverview

// build.go — the pure aggregation: decoded sources in, the overview out. No I/O,
// no clock (now is passed in), so every rule here is a unit test.

import (
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var sevRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

// Ranking tiers of the fix list (owner design 2026-12-03: critical and exposed
// first, then known-exploited, then high). A critical advisory whose exposure
// is not checked yet is still critical (owner rule: critical advisory +
// version match = critical), so it ranks after the exposed ones and the
// known-exploited ones but before plain high.
const (
	tierCriticalExposed = iota
	tierKEV
	tierCriticalUnchecked
	tierHigh
	tierDrift
)

// AdvisoryRef names an advisory whose fix text must be fetched.
type AdvisoryRef struct{ Source, ID string }

// Build aggregates the sources. It returns the advisories in the fix list
// whose remediation text the caller should fetch (ApplyRemediations fills it).
func Build(in Inputs, now time.Time) (Overview, []AdvisoryRef) {
	ov := Overview{GeneratedAt: now.UTC(), Fixes: FixList{Items: []Fix{}, Missing: []string{}},
		Coverage: []CoverageRow{}}
	advGroups := groupAdvisories(in.Adv)
	ov.Advisories = advisoryPanel(in, advGroups)
	ov.Configuration.Drift = driftSummary(in)
	ov.Configuration.Hardening = hardeningSummary(in)
	ov.Notifications = NotificationsPanel{Availability: Availability{State: orState(in.EpisodesState)}, Items: []NotificationRow{}}
	if ov.Notifications.OK() {
		for _, e := range in.Episodes {
			if e.State == "open" && e.Severity == "critical" && e.AckedAt.IsZero() {
				ov.Notifications.OpenCriticalUnacked++
			}
		}
	}
	ov.Attention = attention(in, advGroups, ov)
	var refs []AdvisoryRef
	ov.Fixes, refs = fixes(in, advGroups, ov.Configuration.Drift)
	ov.Coverage = coverage(in)
	return ov, refs
}

func orState(s string) string {
	if s == "" {
		return SourceUnavailable
	}
	return s
}

func intp(n int) *int { return &n }

// ── advisories ───────────────────────────────────────────────────────────────

type advGroup struct {
	AdvisoryRow
	devices   map[string]bool // affected devices
	exposed   map[string]bool
	unchecked map[string]bool
}

// groupAdvisories folds the device view into one entry per advisory, counting
// only AFFECTED rows (a not-affected or unassessed row is not a finding).
func groupAdvisories(src *AdvSource) []*advGroup {
	if src == nil {
		return nil
	}
	idx := map[string]*advGroup{}
	var out []*advGroup
	for _, d := range src.Devices {
		for _, m := range d.Matches {
			if !strings.HasPrefix(m.State, "affected_") {
				continue
			}
			k := m.Source + "\x00" + m.AdvisoryID
			g := idx[k]
			if g == nil {
				g = &advGroup{AdvisoryRow: AdvisoryRow{Source: m.Source, AdvisoryID: m.AdvisoryID, Title: m.Title,
					Severity: strings.ToLower(m.Severity), CVSS: m.CVSS, KEV: m.KEV, Critical: m.Critical},
					devices: map[string]bool{}, exposed: map[string]bool{}, unchecked: map[string]bool{}}
				idx[k] = g
				out = append(out, g)
			}
			g.devices[d.DeviceID] = true
			switch m.State {
			case StateExposed:
				g.exposed[d.DeviceID] = true
			case StateNotChecked:
				g.unchecked[d.DeviceID] = true
			}
		}
	}
	for _, g := range out {
		g.Devices, g.Exposed = len(g.devices), len(g.exposed)
	}
	return out
}

func lessAdvisory(a, b *advGroup) bool {
	if a.Critical != b.Critical {
		return a.Critical
	}
	if a.KEV != b.KEV {
		return a.KEV
	}
	if sevRank[a.Severity] != sevRank[b.Severity] {
		return sevRank[a.Severity] > sevRank[b.Severity]
	}
	if a.CVSS != b.CVSS {
		return a.CVSS > b.CVSS
	}
	if a.Devices != b.Devices {
		return a.Devices > b.Devices
	}
	return a.Source+a.AdvisoryID < b.Source+b.AdvisoryID
}

func advisoryPanel(in Inputs, groups []*advGroup) AdvisoryPanel {
	p := AdvisoryPanel{Availability: Availability{State: orState(in.AdvState)}, Top: []AdvisoryRow{},
		Feed: Feed{Unreachable: []string{}}}
	if !p.OK() || in.Adv == nil {
		if p.State == SourceOK {
			p.State = SourceUnavailable
		}
		return p
	}
	s := in.Adv.Summary
	p.Critical, p.KEV, p.AffectedDevices, p.ExposedDevices, p.Devices = s.CriticalAdvisories, s.KEVAdvisories,
		s.AffectedDevices, s.ExposedDevices, s.Devices
	p.Exposure = Exposure{Exposed: s.ByExposure[StateExposed], NotConfigured: s.ByExposure[StateNotConfigured],
		NotChecked: s.ByExposure[StateNotChecked]}
	p.Partial = in.Adv.Page.Total > len(in.Adv.Devices)
	sorted := append([]*advGroup(nil), groups...)
	sort.SliceStable(sorted, func(i, j int) bool { return lessAdvisory(sorted[i], sorted[j]) })
	for _, g := range sorted {
		if len(p.Top) == MaxTopAdvisories {
			break
		}
		p.Top = append(p.Top, g.AdvisoryRow)
	}
	sync := in.Adv.Sync
	p.Feed.State, p.Feed.LastSuccess, p.Feed.Sources = sync.State, sync.LastSuccess, len(sync.Sources)
	for _, src := range sync.Sources {
		if unreachableStates[src.State] {
			p.Feed.Unreachable = append(p.Feed.Unreachable, src.ID)
		}
	}
	return p
}

// ── configuration ────────────────────────────────────────────────────────────

func driftSummary(in Inputs) DriftSummary {
	d := DriftSummary{Availability: Availability{State: orState(in.DriftState)}, UnknownReasons: []ReasonCount{}}
	if !d.OK() {
		return d
	}
	reasons := map[string]int{}
	for i, page := range in.Drift {
		for _, it := range page.Items {
			switch it.State {
			case "drifted":
				d.Drifted++
				if it.DriftSince != nil && (d.OldestDrift == nil || it.DriftSince.Before(*d.OldestDrift)) {
					t := it.DriftSince.UTC()
					d.OldestDrift = &t
				}
			case "in_sync":
				d.InSync++
			case "no_baseline":
				d.NoBaseline++
			default:
				d.Unknown++
				reasons[reasonKey(it.LastError)]++
			}
			if it.LastChecked != nil && (d.LastChecked == nil || it.LastChecked.After(*d.LastChecked)) {
				t := it.LastChecked.UTC()
				d.LastChecked = &t
			}
		}
		if i == len(in.Drift)-1 && page.NextCursor != nil {
			d.Partial = true
		}
	}
	d.UnknownReasons = topReasons(reasons)
	return d
}

// reasonKey folds a free-text reason to its stable head: "The running
// configuration could not be read: <device error>" groups on the sentence
// before the colon, so one device's error text does not split the count.
func reasonKey(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "No reason recorded"
	}
	if i := strings.Index(s, ": "); i > 0 {
		s = s[:i]
	}
	return clip(strings.TrimSuffix(s, "."), 120)
}

func topReasons(m map[string]int) []ReasonCount {
	out := make([]ReasonCount, 0, len(m))
	for r, n := range m {
		out = append(out, ReasonCount{Reason: r, Devices: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Devices != out[j].Devices {
			return out[i].Devices > out[j].Devices
		}
		return out[i].Reason < out[j].Reason
	})
	if len(out) > MaxReasons {
		out = out[:MaxReasons]
	}
	return out
}

// ruleKey is a failing finding's control identity: the rule, else the control.
func ruleKey(f Finding) string {
	if f.RawRuleID != "" {
		return f.RawRuleID
	}
	return f.Control
}

func deviceKey(f Finding) string {
	if f.Resource.UID != "" {
		return f.Resource.UID
	}
	return f.Resource.Name
}

func hardeningSummary(in Inputs) HardeningSummary {
	h := HardeningSummary{Availability: Availability{State: orState(in.FailingState)}}
	if in.PostureState == SourceOK && in.Posture != nil {
		h.Assessed, h.Total = intp(in.Posture.Coverage.Assessed), intp(in.Posture.Coverage.Total)
		if t, err := time.Parse(time.RFC3339, in.Posture.LastScan.Time); err == nil && !t.IsZero() {
			u := t.UTC()
			h.LastAssessed = &u
		}
	}
	if !h.OK() {
		return h
	}
	h.Partial = in.FailingPartial
	controls, devices := map[string]bool{}, map[string]bool{}
	critC, critD := map[string]bool{}, map[string]bool{}
	for _, f := range in.Failing {
		if f.StatusID != 3 {
			continue
		}
		controls[ruleKey(f)] = true
		devices[deviceKey(f)] = true
		if strings.EqualFold(f.Severity, "critical") {
			critC[ruleKey(f)] = true
			critD[deviceKey(f)] = true
		}
	}
	h.FailingControls, h.DevicesAffected, h.CriticalControls, h.CriticalDevices = len(controls), len(devices), len(critC), len(critD)
	return h
}

// ── attention ────────────────────────────────────────────────────────────────

func okItem(key string, count, devices int, withDevices bool) AttentionItem {
	it := AttentionItem{Key: key, State: ItemOK, Count: intp(count)}
	if withDevices {
		it.Devices = intp(devices)
	}
	return it
}

func unavailableItem(key, source string) AttentionItem {
	return AttentionItem{Key: key, State: ItemUnavailable, Source: orState(source)}
}

func attention(in Inputs, groups []*advGroup, ov Overview) []AttentionItem {
	out := make([]AttentionItem, 0, 7)

	// Critical advisories on the tenant's devices: critical + version match, in
	// the exposed or not-yet-checked state (a proved-absent feature is not open).
	if ov.Advisories.OK() {
		advs, devs := 0, map[string]bool{}
		for _, g := range groups {
			if !g.Critical || len(g.exposed)+len(g.unchecked) == 0 {
				continue
			}
			advs++
			for id := range g.exposed {
				devs[id] = true
			}
			for id := range g.unchecked {
				devs[id] = true
			}
		}
		out = append(out, okItem(KeyCriticalAdvisories, advs, len(devs), true))
	} else {
		out = append(out, unavailableItem(KeyCriticalAdvisories, ov.Advisories.State))
	}

	if ov.Notifications.OK() {
		out = append(out, okItem(KeyCriticalNotifications, ov.Notifications.OpenCriticalUnacked, 0, false))
	} else {
		out = append(out, unavailableItem(KeyCriticalNotifications, ov.Notifications.State))
	}

	if h := ov.Configuration.Hardening; h.OK() {
		out = append(out, okItem(KeyCriticalControls, h.CriticalControls, h.CriticalDevices, true))
	} else {
		out = append(out, unavailableItem(KeyCriticalControls, h.State))
	}

	if d := ov.Configuration.Drift; d.OK() {
		out = append(out, okItem(KeyDrifted, d.Drifted, 0, false))
	} else {
		out = append(out, unavailableItem(KeyDrifted, d.State))
	}

	// No producer yet: shown as coming, never as a zero.
	out = append(out,
		AttentionItem{Key: KeyConfigRegressions, State: ItemComing, ComingWith: "change re-audit"},
		AttentionItem{Key: KeyCertExpiry, State: ItemComing, ComingWith: "certificate monitoring"},
		AttentionItem{Key: KeyTelemetryStopped, State: ItemComing, ComingWith: "telemetry-stopped detection"},
	)
	return out
}

// ── fixes ────────────────────────────────────────────────────────────────────

type fixCand struct {
	Fix
	tier int
}

func fixes(in Inputs, groups []*advGroup, drift DriftSummary) (FixList, []AdvisoryRef) {
	list := FixList{Items: []Fix{}, Missing: []string{}}
	var cands []fixCand

	if in.AdvState == SourceOK && in.Adv != nil {
		for _, g := range groups {
			open := len(g.exposed) + len(g.unchecked)
			if open == 0 {
				continue // only "feature not configured": nothing to fix now
			}
			tier := -1
			switch {
			case g.Critical && len(g.exposed) > 0:
				tier = tierCriticalExposed
			case g.KEV:
				tier = tierKEV
			case g.Critical:
				tier = tierCriticalUnchecked
			case g.Severity == "high":
				tier = tierHigh
			}
			if tier < 0 {
				continue
			}
			sev := g.Severity
			if g.Critical {
				sev = "critical"
			}
			cands = append(cands, fixCand{tier: tier, Fix: Fix{Kind: FixAdvisory, Title: g.Title, Severity: sev,
				KEV: g.KEV, Exposed: len(g.exposed) > 0, Devices: open, CVSS: g.CVSS, FixKind: FixTextVendor,
				Source: g.Source, ID: g.AdvisoryID}})
		}
	} else {
		list.Missing = append(list.Missing, FixAdvisory)
	}

	if in.FailingState == SourceOK {
		type ctl struct {
			title, sev, rem string
			devs            map[string]bool
		}
		byRule := map[string]*ctl{}
		var order []string
		for _, f := range in.Failing {
			sev := strings.ToLower(f.Severity)
			if f.StatusID != 3 || (sev != "critical" && sev != "high") {
				continue
			}
			k := ruleKey(f)
			c := byRule[k]
			if c == nil {
				c = &ctl{title: firstNonEmpty(f.ControlTitle, f.Control, f.RawRuleID), sev: sev, devs: map[string]bool{}}
				byRule[k] = c
				order = append(order, k)
			}
			if sevRank[sev] > sevRank[c.sev] {
				c.sev = sev
			}
			if c.rem == "" {
				c.rem = firstLine(f.Remediation)
			}
			c.devs[deviceKey(f)] = true
		}
		for _, k := range order {
			c := byRule[k]
			tier := tierHigh
			if c.sev == "critical" {
				tier = tierCriticalExposed // a failing control is confirmed on the device
			}
			fk := FixTextConfigure
			if c.rem == "" {
				fk = FixTextReview
			}
			cands = append(cands, fixCand{tier: tier, Fix: Fix{Kind: FixHardening, Title: c.title, Severity: c.sev,
				Exposed: true, Devices: len(c.devs), FixKind: fk, FixText: clip(c.rem, MaxFixText)}})
		}
	} else {
		list.Missing = append(list.Missing, FixHardening)
	}

	if drift.OK() {
		if drift.Drifted > 0 {
			cands = append(cands, fixCand{tier: tierDrift, Fix: Fix{Kind: FixDrift, Title: "Configuration drifted from golden",
				Severity: "warning", Exposed: true, Devices: drift.Drifted, FixKind: FixTextReview}})
		}
	} else {
		list.Missing = append(list.Missing, FixDrift)
	}

	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.tier != b.tier {
			return a.tier < b.tier
		}
		if a.Exposed != b.Exposed {
			return a.Exposed
		}
		if a.Devices != b.Devices {
			return a.Devices > b.Devices
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		return a.Title < b.Title
	})
	var refs []AdvisoryRef
	for _, c := range cands {
		if len(list.Items) == MaxFixes {
			break
		}
		c.Rank = c.tier
		list.Items = append(list.Items, c.Fix)
		if c.Kind == FixAdvisory {
			refs = append(refs, AdvisoryRef{Source: c.Source, ID: c.ID})
		}
	}
	return list, refs
}

// ApplyRemediations fills each advisory fix's line from the vendor's text:
// the fixed release first, else a workaround or mitigation, else "see the
// vendor advisory". Vendor text is DATA — clipped, never interpreted.
func ApplyRemediations(fl *FixList, details map[AdvisoryRef]AdvDetail) {
	for i := range fl.Items {
		f := &fl.Items[i]
		if f.Kind != FixAdvisory {
			continue
		}
		d, ok := details[AdvisoryRef{Source: f.Source, ID: f.ID}]
		if !ok {
			continue
		}
		var fix, work string
		for _, r := range d.Remediations {
			t := firstLine(r.Text)
			if t == "" {
				continue
			}
			switch strings.ToLower(r.Category) {
			case "vendor_fix":
				if fix == "" {
					fix = t
				}
			case "workaround", "mitigation":
				if work == "" {
					work = t
				}
			}
		}
		switch {
		case fix != "":
			f.FixKind, f.FixText = FixTextUpgrade, clip(fix, MaxFixText)
		case work != "":
			f.FixKind, f.FixText = FixTextWorkaround, clip(work, MaxFixText)
		default:
			f.FixKind, f.FixText = FixTextVendor, ""
		}
	}
}

// ── coverage ─────────────────────────────────────────────────────────────────

func coverage(in Inputs) []CoverageRow {
	out := []CoverageRow{}
	advOK := in.AdvState == SourceOK && in.Adv != nil
	inventory := -1
	if advOK {
		inventory = in.Adv.Summary.Devices
	}

	// Backup login: one login per workspace, so "none" leaves every device
	// without a way to read its configuration.
	switch {
	case in.LoginState == SourceOK && in.Login != nil:
		if in.Login.Effective == "none" {
			row := CoverageRow{Key: CovNoBackupLogin}
			if inventory >= 0 {
				row.Devices = intp(inventory)
			}
			out = append(out, row)
		}
	case in.LoginState == SourceOff && in.DriftState == SourceOff:
		// Config backup is off entirely — reported once, below.
	default:
		out = append(out, CoverageRow{Key: CovBackupLoginUnknown, Source: orState(in.LoginState)})
	}

	// Configuration backup: devices in the inventory without a captured copy.
	switch {
	case in.DriftState == SourceOff:
		row := CoverageRow{Key: CovBackupOff}
		if inventory >= 0 {
			row.Devices = intp(inventory)
		}
		out = append(out, row)
	case in.DriftState == SourceOK && advOK && !driftPartial(in.Drift) && len(in.Adv.Devices) >= in.Adv.Page.Total:
		captured := map[string]bool{}
		for _, p := range in.Drift {
			for _, it := range p.Items {
				if it.LastCapture != nil {
					captured[it.DeviceID] = true
				}
			}
		}
		n := 0
		for _, d := range in.Adv.Devices {
			if !captured[d.DeviceID] {
				n++
			}
		}
		if n > 0 {
			out = append(out, CoverageRow{Key: CovNoConfigBackup, Devices: intp(n)})
		}
	default:
		src := in.DriftState
		if src == SourceOK {
			src = in.AdvState
		}
		if src == SourceOK { // both read, but one was partial
			src = SourceUnavailable
		}
		out = append(out, CoverageRow{Key: CovConfigBackupUnknown, Source: orState(src)})
	}

	// Advisory assessment: OS version unknown, and the other reasons a device
	// could not be assessed.
	if advOK {
		if n := in.Adv.Summary.VersionUnknown; n > 0 {
			out = append(out, CoverageRow{Key: CovVersionUnknown, Devices: intp(n)})
		}
		other := map[string]int{}
		for _, d := range in.Adv.Devices {
			if (d.Assessment == AssessUnassessed || d.Assessment == AssessNotEvaluated) && d.Reason != ReasonNoVersion {
				other[reasonKey(d.Reason)]++
			}
		}
		for _, r := range topReasons(other) {
			out = append(out, CoverageRow{Key: CovAdvisoryUnassessed, Devices: intp(r.Devices), Detail: r.Reason})
		}
		var names []string
		for _, s := range in.Adv.Sync.Sources {
			if unreachableStates[s.State] {
				names = append(names, s.ID)
			}
		}
		if len(names) > 0 {
			out = append(out, CoverageRow{Key: CovSourcesUnreachable, Sources: intp(len(names)), Detail: strings.Join(names, ", ")})
		}
	} else {
		out = append(out, CoverageRow{Key: CovAdvisoryUnknown, Source: orState(in.AdvState)})
	}

	// Hardening: devices whose platform no rule covers, is not recognised, or
	// is outside the licence — "not checked", never a pass.
	if in.NonVerdictsState == SourceOK {
		devs := map[string]map[string]bool{RuleNoRulesForPlatform: {}, RulePlatformUnresolved: {}, RuleDialectNotLicensed: {}}
		platforms := map[string]map[string]bool{RuleNoRulesForPlatform: {}}
		for _, f := range in.NonVerdicts {
			if m, ok := devs[f.RawRuleID]; ok {
				m[deviceKey(f)] = true
				if p := strings.TrimSpace(f.Resource.Platform); p != "" && platforms[f.RawRuleID] != nil {
					platforms[f.RawRuleID][clip(p, 60)] = true
				}
			}
		}
		for _, k := range []struct{ rule, key string }{
			{RuleNoRulesForPlatform, CovNoHardeningRules},
			{RulePlatformUnresolved, CovPlatformUnresolved},
			{RuleDialectNotLicensed, CovDialectNotLicensed},
		} {
			if n := len(devs[k.rule]); n > 0 {
				out = append(out, CoverageRow{Key: k.key, Devices: intp(n), Detail: joinSorted(platforms[k.rule], 3)})
			}
		}
	} else {
		out = append(out, CoverageRow{Key: CovHardeningUnknown, Source: orState(in.NonVerdictsState)})
	}
	return out
}

func driftPartial(pages []DriftPage) bool {
	return len(pages) > 0 && pages[len(pages)-1].NextCursor != nil
}

// ── text helpers ─────────────────────────────────────────────────────────────

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// firstLine is the first non-blank line of a (possibly multi-line) text.
func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			return t
		}
	}
	return ""
}

// clip bounds s to n runes, marking a cut with an ellipsis.
func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:n-1])) + "…"
}

func joinSorted(m map[string]bool, max int) string {
	if len(m) == 0 {
		return ""
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > max {
		out = append(out[:max], "…")
	}
	return strings.Join(out, ", ")
}
