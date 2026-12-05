// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secoverview

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func tp(t time.Time) *time.Time { return &t }
func sp(s string) *string       { return &s }

func match(src, id, state, sev string, cvss float64, kev, crit bool) AdvMatch {
	return AdvMatch{Source: src, AdvisoryID: id, State: state, Severity: sev, CVSS: cvss, KEV: kev, Critical: crit, Title: id + " title"}
}

// advFixture: 3 devices; a critical advisory exposed on two, a critical one
// only not-checked, a KEV high one, a high one feature-not-configured only.
func advFixture() *AdvSource {
	a := &AdvSource{}
	a.Summary.Devices, a.Summary.CriticalAdvisories, a.Summary.KEVAdvisories = 4, 2, 1
	a.Summary.AffectedDevices, a.Summary.ExposedDevices, a.Summary.VersionUnknown, a.Summary.Unassessed = 3, 2, 1, 1
	a.Summary.ByExposure = map[string]int{StateExposed: 2, StateNotConfigured: 1, StateNotChecked: 4}
	a.Sync.State, a.Sync.LastSuccess = "partial", tp(t0.Add(-time.Hour))
	a.Sync.Sources = append(a.Sync.Sources,
		struct {
			ID      string   `json:"id"`
			Vendors []string `json:"vendors"`
			State   string   `json:"state"`
		}{ID: "cisco-csaf", State: "ok"},
		struct {
			ID      string   `json:"id"`
			Vendors []string `json:"vendors"`
			State   string   `json:"state"`
		}{ID: "fortinet", State: "unreachable"})
	a.Devices = []AdvDevice{
		{DeviceID: "d1", DeviceName: "edge-1", Assessment: "affected", Matches: []AdvMatch{
			match("cisco", "SA-CRIT-EXP", StateExposed, "critical", 9.8, false, true),
			match("cisco", "SA-CRIT-UNCHK", StateNotChecked, "critical", 9.1, false, true),
			match("cisco", "SA-KEV", StateNotChecked, "high", 8.1, true, false),
			match("cisco", "SA-HIGH-NC", StateNotConfigured, "high", 7.5, false, false),
		}},
		{DeviceID: "d2", DeviceName: "edge-2", Assessment: "affected", Matches: []AdvMatch{
			match("cisco", "SA-CRIT-EXP", StateExposed, "critical", 9.8, false, true),
			match("cisco", "SA-MED", StateNotChecked, "medium", 5.0, false, false),
		}},
		{DeviceID: "d3", DeviceName: "edge-3", Assessment: "affected", Matches: []AdvMatch{
			match("cisco", "SA-HIGH", StateNotChecked, "high", 7.0, false, false),
			match("cisco", "SA-GONE", "not_affected", "critical", 9.9, true, true),
		}},
		{DeviceID: "d4", DeviceName: "viptela", Assessment: AssessUnassessed, Reason: ReasonNoVersion},
	}
	a.Page.Total = 4
	return a
}

func driftFixture() []DriftPage {
	p := DriftPage{Total: 4}
	add := func(id, state, lastErr string, since, checked, captured *time.Time) {
		p.Items = append(p.Items, struct {
			DeviceID    string     `json:"device_id"`
			State       string     `json:"state"`
			LastCapture *time.Time `json:"last_capture_at"`
			LastChecked *time.Time `json:"last_checked_at"`
			LastError   string     `json:"last_error"`
			DriftSince  *time.Time `json:"drift_since"`
		}{DeviceID: id, State: state, LastError: lastErr, DriftSince: since, LastChecked: checked, LastCapture: captured})
	}
	add("d1", "drifted", "", tp(t0.Add(-48*time.Hour)), tp(t0.Add(-time.Minute)), tp(t0.Add(-72*time.Hour)))
	add("d2", "drifted", "", tp(t0.Add(-2*time.Hour)), tp(t0.Add(-2*time.Minute)), tp(t0.Add(-72*time.Hour)))
	add("d3", "unknown", "The running configuration could not be read: ssh: handshake failed", nil, tp(t0.Add(-3*time.Minute)), nil)
	add("d4", "unknown", "The running configuration could not be read: dial tcp: timeout", nil, nil, nil)
	return []DriftPage{p}
}

func failing(rule, title, sev, dev, rem string) Finding {
	f := Finding{RawRuleID: rule, ControlTitle: title, Severity: sev, StatusID: 3, Remediation: rem}
	f.Resource.UID = dev
	return f
}

func fullInputs() Inputs {
	nv := Finding{RawRuleID: RuleNoRulesForPlatform, StatusID: 4}
	nv.Resource.UID, nv.Resource.Platform = "d4", "Viptela vEdge"
	return Inputs{
		Adv: advFixture(), AdvState: SourceOK,
		Drift: driftFixture(), DriftState: SourceOK,
		Login: &LoginView{Effective: "tenant"}, LoginState: SourceOK,
		Failing: []Finding{
			failing("telnet", "Telnet disabled on VTY lines", "critical", "d1", "line vty 0 4\n transport input ssh"),
			failing("telnet", "Telnet disabled on VTY lines", "critical", "d2", "line vty 0 4\n transport input ssh"),
			failing("http", "HTTP server disabled", "high", "d1", "no ip http server\nip http secure-server"),
			failing("banner", "Login banner", "low", "d3", "banner login ^C"),
		},
		FailingState:     SourceOK,
		NonVerdicts:      []Finding{nv},
		NonVerdictsState: SourceOK,
		PostureState:     SourceOK, Posture: &PostureView{},
		Episodes: []Episode{
			{ID: "e1", Severity: "critical", State: "open", OpenedAt: t0.Add(-time.Hour)},
			{ID: "e2", Severity: "critical", State: "open", OpenedAt: t0.Add(-2 * time.Hour), AckedAt: t0, AckedBy: "u1"},
			{ID: "e3", Severity: "critical", State: "resolved", OpenedAt: t0.Add(-3 * time.Hour)},
			{ID: "e4", Severity: "warning", State: "open", OpenedAt: t0.Add(-4 * time.Hour)},
		},
		EpisodesState: SourceOK,
	}
}

func item(t *testing.T, ov Overview, key string) AttentionItem {
	t.Helper()
	for _, it := range ov.Attention {
		if it.Key == key {
			return it
		}
	}
	t.Fatalf("attention item %s missing: %+v", key, ov.Attention)
	return AttentionItem{}
}

func TestAttentionCountsOnlyOpenCriticalItems(t *testing.T) {
	ov, _ := Build(fullInputs(), t0)
	adv := item(t, ov, KeyCriticalAdvisories)
	// SA-CRIT-EXP (exposed on d1,d2) + SA-CRIT-UNCHK (not checked on d1); the
	// not-affected SA-GONE is not open.
	if adv.State != ItemOK || *adv.Count != 2 || *adv.Devices != 2 {
		t.Fatalf("critical advisories = %+v", adv)
	}
	if n := item(t, ov, KeyCriticalNotifications); *n.Count != 1 {
		t.Fatalf("open critical unacknowledged = %d, want 1 (acked, resolved and warning excluded)", *n.Count)
	}
	if c := item(t, ov, KeyCriticalControls); *c.Count != 1 || *c.Devices != 2 {
		t.Fatalf("critical controls = %+v", c)
	}
	if d := item(t, ov, KeyDrifted); *d.Count != 2 {
		t.Fatalf("drifted = %+v", d)
	}
}

func TestAttentionNeverShowsAZeroForAMissingProducer(t *testing.T) {
	ov, _ := Build(Inputs{}, t0) // nothing could be read
	for _, it := range ov.Attention {
		if it.Count != nil || it.Devices != nil {
			t.Fatalf("%s carries a number with no source: %+v", it.Key, it)
		}
		if it.State == ItemOK {
			t.Fatalf("%s is ok with no source", it.Key)
		}
	}
	coming := 0
	for _, it := range ov.Attention {
		if it.State == ItemComing {
			coming++
			if it.ComingWith == "" {
				t.Fatalf("%s is coming without naming the feature", it.Key)
			}
		}
	}
	if coming != 3 {
		t.Fatalf("coming items = %d, want 3 (config regressions, certificates, telemetry stopped)", coming)
	}
	// Even with every source readable, a coming item never gets a count.
	ov, _ = Build(fullInputs(), t0)
	for _, k := range []string{KeyConfigRegressions, KeyCertExpiry, KeyTelemetryStopped} {
		if it := item(t, ov, k); it.State != ItemComing || it.Count != nil {
			t.Fatalf("%s = %+v", k, it)
		}
	}
}

func TestUnavailableSourceNamesItsState(t *testing.T) {
	in := fullInputs()
	in.Adv, in.AdvState = nil, SourceDenied
	in.DriftState, in.Drift = SourceOff, nil
	in.FailingState, in.Failing = SourceUnlicensed, nil
	in.EpisodesState, in.Episodes = SourceUnavailable, nil
	ov, _ := Build(in, t0)
	want := map[string]string{KeyCriticalAdvisories: SourceDenied, KeyDrifted: SourceOff,
		KeyCriticalControls: SourceUnlicensed, KeyCriticalNotifications: SourceUnavailable}
	for k, src := range want {
		if it := item(t, ov, k); it.State != ItemUnavailable || it.Source != src || it.Count != nil {
			t.Fatalf("%s = %+v, want unavailable/%s", k, it, src)
		}
	}
	if ov.Advisories.OK() || len(ov.Advisories.Top) != 0 || ov.Advisories.Critical != 0 {
		t.Fatalf("advisory panel must be empty and unavailable: %+v", ov.Advisories)
	}
	if got := strings.Join(ov.Fixes.Missing, ","); got != "advisory,hardening,drift" {
		t.Fatalf("missing fix sources = %q", got)
	}
}

func TestAdvisoryPanelTopAndFeed(t *testing.T) {
	ov, _ := Build(fullInputs(), t0)
	p := ov.Advisories
	if p.Critical != 2 || p.KEV != 1 || p.AffectedDevices != 3 || p.ExposedDevices != 2 {
		t.Fatalf("headline = %+v", p)
	}
	if p.Exposure != (Exposure{Exposed: 2, NotConfigured: 1, NotChecked: 4}) {
		t.Fatalf("exposure split = %+v", p.Exposure)
	}
	var ids []string
	for _, r := range p.Top {
		ids = append(ids, r.AdvisoryID)
	}
	// critical first (by CVSS), then KEV, then by severity; capped at five.
	if got := strings.Join(ids, ","); got != "SA-CRIT-EXP,SA-CRIT-UNCHK,SA-KEV,SA-HIGH-NC,SA-HIGH" {
		t.Fatalf("top = %s", got)
	}
	if p.Top[0].Devices != 2 || p.Top[0].Exposed != 2 {
		t.Fatalf("top[0] devices = %+v", p.Top[0])
	}
	if p.Feed.State != "partial" || p.Feed.Sources != 2 || strings.Join(p.Feed.Unreachable, ",") != "fortinet" {
		t.Fatalf("feed = %+v", p.Feed)
	}
	if p.Partial {
		t.Fatal("a complete device page must not be partial")
	}
	in := fullInputs()
	in.Adv.Page.Total = 5000
	if ov, _ := Build(in, t0); !ov.Advisories.Partial {
		t.Fatal("a device page shorter than the total must be declared partial")
	}
}

func TestDriftSummaryFoldsReasonsAndKeepsTheOldestDrift(t *testing.T) {
	ov, _ := Build(fullInputs(), t0)
	d := ov.Configuration.Drift
	if d.Drifted != 2 || d.Unknown != 2 || d.InSync != 0 {
		t.Fatalf("drift = %+v", d)
	}
	if d.OldestDrift == nil || !d.OldestDrift.Equal(t0.Add(-48*time.Hour)) {
		t.Fatalf("oldest drift = %v", d.OldestDrift)
	}
	if d.LastChecked == nil || !d.LastChecked.Equal(t0.Add(-time.Minute)) {
		t.Fatalf("last checked = %v", d.LastChecked)
	}
	if len(d.UnknownReasons) != 1 || d.UnknownReasons[0].Devices != 2 ||
		d.UnknownReasons[0].Reason != "The running configuration could not be read" {
		t.Fatalf("one device's error text must not split the reason: %+v", d.UnknownReasons)
	}
	in := fullInputs()
	in.Drift[0].NextCursor = sp("more")
	if ov, _ := Build(in, t0); !ov.Configuration.Drift.Partial {
		t.Fatal("a drift walk that stopped with a cursor must be partial")
	}
}

func TestHardeningSummaryCountsControlsAndDevices(t *testing.T) {
	in := fullInputs()
	in.Posture.Coverage.Assessed, in.Posture.Coverage.Total = 3, 4
	in.Posture.LastScan.Time = t0.Add(-time.Hour).Format(time.RFC3339)
	ov, _ := Build(in, t0)
	h := ov.Configuration.Hardening
	if h.FailingControls != 3 || h.DevicesAffected != 3 || h.CriticalControls != 1 || h.CriticalDevices != 2 {
		t.Fatalf("hardening = %+v", h)
	}
	if h.Assessed == nil || *h.Assessed != 3 || *h.Total != 4 || h.LastAssessed == nil {
		t.Fatalf("posture coverage = %+v", h)
	}
	in.PostureState, in.Posture = SourceUnavailable, nil
	if ov, _ := Build(in, t0); ov.Configuration.Hardening.Assessed != nil {
		t.Fatal("an unread posture must leave assessed absent, not zero")
	}
}

func TestFixesAreRankedCriticalExposedThenKEVThenHigh(t *testing.T) {
	ov, refs := Build(fullInputs(), t0)
	var got []string
	for _, f := range ov.Fixes.Items {
		got = append(got, f.Kind+":"+f.Title)
	}
	want := []string{
		"advisory:SA-CRIT-EXP title",             // critical, exposed, 2 devices, CVSS 9.8
		"hardening:Telnet disabled on VTY lines", // critical, exposed (a failing control is confirmed), 2 devices
		"advisory:SA-KEV title",                  // known exploited
		"advisory:SA-CRIT-UNCHK title",           // critical, exposure not checked
		"hardening:HTTP server disabled",         // high
		"advisory:SA-HIGH title",                 // high
		"drift:Configuration drifted from golden",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("fix order:\n got %v\nwant %v", got, want)
	}
	for _, f := range ov.Fixes.Items {
		if f.Title == "SA-HIGH-NC title" || f.Title == "SA-MED title" || f.Title == "Login banner" {
			t.Fatalf("%s must not be a top fix (feature not configured / medium / low)", f.Title)
		}
	}
	if len(refs) != 4 {
		t.Fatalf("remediation refs = %v, want one per advisory fix", refs)
	}
	if ov.Fixes.Items[1].FixKind != FixTextConfigure || ov.Fixes.Items[1].FixText != "line vty 0 4" {
		t.Fatalf("hardening fix line = %+v", ov.Fixes.Items[1])
	}
	if ov.Fixes.Items[0].Rank != 0 || ov.Fixes.Items[len(ov.Fixes.Items)-1].Kind != FixDrift {
		t.Fatalf("rank/drift placement: %+v", ov.Fixes.Items)
	}
	if len(ov.Fixes.Missing) != 0 {
		t.Fatalf("nothing is missing: %v", ov.Fixes.Missing)
	}
}

func TestFixListIsCappedAtTen(t *testing.T) {
	in := fullInputs()
	for i := 0; i < 20; i++ {
		in.Failing = append(in.Failing, failing("r"+string(rune('a'+i)), "Rule "+string(rune('A'+i)), "high", "d1", "x"))
	}
	ov, _ := Build(in, t0)
	if len(ov.Fixes.Items) != MaxFixes {
		t.Fatalf("fixes = %d, want %d", len(ov.Fixes.Items), MaxFixes)
	}
}

func TestApplyRemediationsPrefersTheFixedRelease(t *testing.T) {
	fl := FixList{Items: []Fix{
		{Kind: FixAdvisory, Source: "s", ID: "a"},
		{Kind: FixAdvisory, Source: "s", ID: "b"},
		{Kind: FixAdvisory, Source: "s", ID: "c"},
		{Kind: FixAdvisory, Source: "s", ID: "missing", FixKind: FixTextVendor},
		{Kind: FixHardening, FixKind: FixTextConfigure, FixText: "keep"},
	}}
	mk := func(rs ...[2]string) AdvDetail {
		var d AdvDetail
		for _, r := range rs {
			d.Remediations = append(d.Remediations, struct {
				Category string `json:"category"`
				Text     string `json:"text"`
				URL      string `json:"url"`
			}{Category: r[0], Text: r[1]})
		}
		return d
	}
	long := strings.Repeat("x", 400)
	ApplyRemediations(&fl, map[AdvisoryRef]AdvDetail{
		{Source: "s", ID: "a"}: mk([2]string{"workaround", "disable the feature"}, [2]string{"vendor_fix", "\nUpgrade to 17.9.5\nmore"}),
		{Source: "s", ID: "b"}: mk([2]string{"mitigation", long}),
		{Source: "s", ID: "c"}: mk([2]string{"none_available", "no fix"}),
	})
	if fl.Items[0].FixKind != FixTextUpgrade || fl.Items[0].FixText != "Upgrade to 17.9.5" {
		t.Fatalf("a = %+v", fl.Items[0])
	}
	if fl.Items[1].FixKind != FixTextWorkaround || len([]rune(fl.Items[1].FixText)) != MaxFixText || !strings.HasSuffix(fl.Items[1].FixText, "…") {
		t.Fatalf("b must be clipped: %+v", fl.Items[1])
	}
	if fl.Items[2].FixKind != FixTextVendor || fl.Items[2].FixText != "" {
		t.Fatalf("c = %+v", fl.Items[2])
	}
	if fl.Items[3].FixKind != FixTextVendor || fl.Items[4].FixText != "keep" {
		t.Fatalf("untouched rows changed: %+v", fl.Items)
	}
}

func cov(ov Overview) map[string]CoverageRow {
	m := map[string]CoverageRow{}
	for _, c := range ov.Coverage {
		m[c.Key] = c
	}
	return m
}

func TestCoverageStatesWhatCouldNotBeChecked(t *testing.T) {
	in := fullInputs()
	in.Login.Effective = "none"
	in.Adv.Devices[3].Assessment, in.Adv.Devices[3].Reason = AssessUnassessed, ReasonNoVersion
	in.Adv.Devices = append(in.Adv.Devices, AdvDevice{DeviceID: "d5", Assessment: AssessUnassessed, Reason: "device platform unknown"})
	in.Adv.Page.Total = 5
	m := cov(mustBuild(in))
	if r := m[CovNoBackupLogin]; r.Devices == nil || *r.Devices != 4 {
		t.Fatalf("no backup login = %+v", r)
	}
	// d3, d4 and d5 have no captured configuration.
	if r := m[CovNoConfigBackup]; r.Devices == nil || *r.Devices != 3 {
		t.Fatalf("no config backup = %+v", r)
	}
	if r := m[CovVersionUnknown]; r.Devices == nil || *r.Devices != 1 {
		t.Fatalf("version unknown = %+v", r)
	}
	if r := m[CovAdvisoryUnassessed]; r.Devices == nil || *r.Devices != 1 || r.Detail != "device platform unknown" {
		t.Fatalf("other unassessed = %+v", r)
	}
	if r := m[CovSourcesUnreachable]; r.Sources == nil || *r.Sources != 1 || r.Detail != "fortinet" {
		t.Fatalf("sources unreachable = %+v", r)
	}
	if r := m[CovNoHardeningRules]; r.Devices == nil || *r.Devices != 1 || r.Detail != "Viptela vEdge" {
		t.Fatalf("no hardening rules = %+v", r)
	}
	for _, k := range []string{CovBackupLoginUnknown, CovConfigBackupUnknown, CovAdvisoryUnknown, CovHardeningUnknown, CovBackupOff} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s must not appear when its source was read", k)
		}
	}
}

func mustBuild(in Inputs) Overview {
	ov, _ := Build(in, t0)
	return ov
}

func TestCoverageUnknownRowsCarryNoCount(t *testing.T) {
	in := Inputs{LoginState: SourceDenied, DriftState: SourceUnavailable, AdvState: SourceUnavailable, NonVerdictsState: SourceUnlicensed}
	m := cov(mustBuild(in))
	for _, k := range []string{CovBackupLoginUnknown, CovConfigBackupUnknown, CovAdvisoryUnknown, CovHardeningUnknown} {
		r, ok := m[k]
		if !ok || r.Devices != nil || r.Sources != nil || r.Source == "" {
			t.Fatalf("%s = %+v (present=%v)", k, r, ok)
		}
	}
	// Config backup switched off: one row, every device, no login row.
	in = fullInputs()
	in.DriftState, in.Drift, in.LoginState, in.Login = SourceOff, nil, SourceOff, nil
	m = cov(mustBuild(in))
	if r := m[CovBackupOff]; r.Devices == nil || *r.Devices != 4 {
		t.Fatalf("backup off = %+v", r)
	}
	if _, ok := m[CovBackupLoginUnknown]; ok {
		t.Fatal("backup off must not also report the login as unknown")
	}
	// A partial drift walk cannot say how many devices lack a backup.
	in = fullInputs()
	in.Drift[0].NextCursor = sp("more")
	m = cov(mustBuild(in))
	if _, ok := m[CovNoConfigBackup]; ok {
		t.Fatal("a partial drift walk must not count devices without a backup")
	}
	if r := m[CovConfigBackupUnknown]; r.Source != SourceUnavailable {
		t.Fatalf("partial walk = %+v", r)
	}
}

func TestReasonKeyAndClip(t *testing.T) {
	if got := reasonKey(""); got != "No reason recorded" {
		t.Fatal(got)
	}
	if got := reasonKey("Waiting for the next configuration check."); got != "Waiting for the next configuration check" {
		t.Fatal(got)
	}
	if got := clip("ab", 5); got != "ab" {
		t.Fatal(got)
	}
	if got := clip("abcdef", 4); got != "abc…" {
		t.Fatal(got)
	}
}
