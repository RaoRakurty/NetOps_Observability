// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/corpus"
)

// http.go — the read API behind "Advisories & Exposures":
//
//	GET /api/advisories?view=advisory|device&state=open|all&limit=&offset=
//	GET /api/advisories/detail?source=&id=
//	GET /api/advisories/device?id=
//
// §3a: per-tenant DATA, so requirePerm + the tenant filter (injected as Authz,
// which resolves the Principal from the token — never from the request), and
// the store applies Principal.Admits to every row. A device the caller cannot
// see is 404, exactly like a device that does not exist; as_tenant is applied
// upstream by the auth middleware and can only narrow.
//
// Vendor text (titles, summaries, workarounds) is DATA from the vendor's
// advisory (§15): it is returned as plain strings for the page to render as
// escaped text with attribution, never as HTML, and never sent to a model.

// SyncSummary is the tenant-safe view of the advisory sync (public-feed
// health only: no error text, no URLs beyond the vendor's).
type SyncSummary struct {
	Enabled     bool         `json:"enabled"`
	State       string       `json:"state"` // never_synced | ok | partial | unreachable | disabled
	LastSuccess *time.Time   `json:"last_success"`
	Sources     []SourceLine `json:"sources"`
	// LegacyFeed reports whether the operator CSV feed is loaded.
	LegacyFeed bool `json:"legacy_feed"`
}

// SourceLine is one source on the page's coverage line.
type SourceLine struct {
	ID          string     `json:"id"`
	Vendors     []string   `json:"vendors"`
	State       string     `json:"state"`
	LastSuccess *time.Time `json:"last_success"`
	Docs        int        `json:"docs"`
}

// AdvisoryLookup reads one normalized advisory from the corpus.
type AdvisoryLookup interface {
	Get(ctx context.Context, source, id string) (corpus.Advisory, bool, error)
}

// APIDeps are the read API's collaborators. Every field is required unless
// noted.
type APIDeps struct {
	Authz func(w http.ResponseWriter, r *http.Request) (Principal, bool)
	// Devices returns the inventory devices the principal may see.
	Devices    func(r *http.Request, p Principal) []Device
	Store      Store
	Corpus     AdvisoryLookup
	Verdicts   func(tenant, deviceID string) []DeviceVerdict
	Sync       func(ctx context.Context) SyncSummary
	WriteJSON  func(w http.ResponseWriter, status int, v any)
	WriteError func(w http.ResponseWriter, status int, err error)
	LogError   func(msg string, fields map[string]any)
}

// API serves the read endpoints.
type API struct{ deps APIDeps }

// NewAPI builds the read API.
func NewAPI(deps APIDeps) *API { return &API{deps: deps} }

var sevRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

const (
	defaultLimit = 200
	maxLimit     = 1000
)

func (a *API) begin(w http.ResponseWriter, r *http.Request, allowed ...string) (Principal, bool) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		a.deps.WriteError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return Principal{}, false
	}
	p, ok := a.deps.Authz(w, r)
	if !ok {
		return Principal{}, false
	}
	ok2 := map[string]bool{"as_tenant": true}
	for _, k := range allowed {
		ok2[k] = true
	}
	for k := range r.URL.Query() {
		if !ok2[k] {
			a.deps.WriteError(w, http.StatusBadRequest, errors.New("unknown query parameter: "+k))
			return Principal{}, false
		}
	}
	return p, true
}

func (a *API) rows(w http.ResponseWriter, r *http.Request, p Principal, f Filter) ([]Match, bool) {
	rows, err := a.deps.Store.List(r.Context(), p, f)
	if err != nil {
		a.deps.LogError("advisory match read failed", map[string]any{"error": err.Error()})
		a.deps.WriteError(w, http.StatusInternalServerError, errors.New("advisory matches are unavailable"))
		return nil, false
	}
	return rows, true
}

// ── list ─────────────────────────────────────────────────────────────────────

// DeviceRef is a device on an advisory.
type DeviceRef struct {
	DeviceID       string    `json:"device_id"`
	DeviceName     string    `json:"device_name"`
	State          string    `json:"state"`
	Reason         string    `json:"reason,omitempty"`
	MatchedVersion string    `json:"matched_version,omitempty"`
	FirstSeen      time.Time `json:"first_seen"`
	// Exposure / ExposureStale: how the exposure verdict was reached (method,
	// predicate, the config version or allowlisted command read, REDACTED
	// evidence lines) and whether the last re-check failed.
	Exposure      *Exposure `json:"exposure,omitempty"`
	ExposureStale bool      `json:"exposure_stale,omitempty"`
}

// AdvisoryItem is one advisory with the caller's matched devices.
type AdvisoryItem struct {
	Source     string   `json:"source"`
	AdvisoryID string   `json:"advisory_id"`
	Title      string   `json:"title"`
	URL        string   `json:"url,omitempty"`
	Severity   string   `json:"severity"`
	CVSS       float64  `json:"cvss"`
	KEV        bool     `json:"kev"`
	Critical   bool     `json:"critical"`
	CVEs       []string `json:"cves"`
	Affected   int      `json:"affected"`
	// The affected devices split by exposure state.
	Exposed       int         `json:"exposed"`
	NotConfigured int         `json:"not_configured"`
	NotChecked    int         `json:"not_checked"`
	Devices       []DeviceRef `json:"devices"`
}

// DeviceItem is one device with its matches and assessment.
type DeviceItem struct {
	DeviceID   string          `json:"device_id"`
	DeviceName string          `json:"device_name"`
	Vendor     string          `json:"vendor,omitempty"`
	Product    string          `json:"product,omitempty"`
	Version    string          `json:"version,omitempty"`
	Assessment string          `json:"assessment"` // affected | not_affected | unassessed | not_evaluated
	Reason     string          `json:"reason,omitempty"`
	Critical   int             `json:"critical"`
	Matches    []Match         `json:"matches"`
	Verdicts   []DeviceVerdict `json:"verdicts,omitempty"`
}

// Summary is the page's headline numbers.
type Summary struct {
	Devices            int            `json:"devices"`
	Assessed           int            `json:"assessed"`
	Unassessed         int            `json:"unassessed"`
	VersionUnknown     int            `json:"version_unknown"`
	AffectedDevices    int            `json:"affected_devices"`
	Advisories         int            `json:"advisories"`
	CriticalAdvisories int            `json:"critical_advisories"`
	KEVAdvisories      int            `json:"kev_advisories"`
	BySeverity         map[string]int `json:"by_severity"`
	// ByExposure counts affected (device, advisory) rows by state:
	// affected_exposed / affected_feature_not_configured /
	// affected_exposure_not_checked.
	ByExposure map[string]int `json:"by_exposure"`
	// ExposedDevices is the number of devices with at least one
	// affected_exposed row.
	ExposedDevices int `json:"exposed_devices"`
}

// HandleList serves GET /api/advisories.
func (a *API) HandleList(w http.ResponseWriter, r *http.Request) {
	p, ok := a.begin(w, r, "view", "state", "limit", "offset")
	if !ok {
		return
	}
	q := r.URL.Query()
	view := q.Get("view")
	if view == "" {
		view = "advisory"
	}
	if view != "advisory" && view != "device" {
		a.deps.WriteError(w, http.StatusBadRequest, errors.New("view must be advisory or device"))
		return
	}
	stateSel := q.Get("state")
	if stateSel == "" {
		stateSel = "open"
	}
	if stateSel != "open" && stateSel != "all" {
		a.deps.WriteError(w, http.StatusBadRequest, errors.New("state must be open or all"))
		return
	}
	limit, offset, err := pageParams(q.Get("limit"), q.Get("offset"))
	if err != nil {
		a.deps.WriteError(w, http.StatusBadRequest, err)
		return
	}
	devs := a.deps.Devices(r, p)
	visible := make(map[string]Device, len(devs))
	for _, d := range devs {
		visible[d.ID] = d
	}
	all, ok := a.rows(w, r, p, Filter{})
	if !ok {
		return
	}
	// Only rows of devices the caller can see now (a removed device's history
	// stays in the register but is not shown).
	rows := all[:0]
	for _, m := range all {
		if _, ok := visible[m.DeviceID]; !ok {
			continue
		}
		if stateSel == "open" && m.State == StateNotAffected {
			continue
		}
		rows = append(rows, m)
	}
	advs := groupAdvisories(rows, visible)
	devItems := a.deviceItems(devs, rows)
	sum := summarize(devItems, advs)
	out := map[string]any{"summary": sum, "sync": a.deps.Sync(r.Context()), "view": view}
	switch view {
	case "advisory":
		total := len(advs)
		out["advisories"] = window(advs, offset, limit)
		out["page"] = pageInfo(limit, offset, total)
	default:
		total := len(devItems)
		out["devices"] = window(devItems, offset, limit)
		out["page"] = pageInfo(limit, offset, total)
	}
	a.deps.WriteJSON(w, http.StatusOK, out)
}

func pageParams(l, o string) (int, int, error) {
	limit, offset := defaultLimit, 0
	if l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n <= 0 {
			return 0, 0, errors.New("limit must be a positive integer")
		}
		limit = min(n, maxLimit)
	}
	if o != "" {
		n, err := strconv.Atoi(o)
		if err != nil || n < 0 {
			return 0, 0, errors.New("offset must be a non-negative integer")
		}
		offset = n
	}
	return limit, offset, nil
}

func window[T any](in []T, offset, limit int) []T {
	if offset >= len(in) {
		return []T{}
	}
	end := min(len(in), offset+limit)
	return in[offset:end]
}

func pageInfo(limit, offset, total int) map[string]any {
	return map[string]any{"limit": limit, "offset": offset, "total": total, "complete": offset == 0 && total <= limit}
}

func groupAdvisories(rows []Match, visible map[string]Device) []AdvisoryItem {
	by := map[string]*AdvisoryItem{}
	for _, m := range rows {
		k := m.Source + "\x00" + m.AdvisoryID
		it, ok := by[k]
		if !ok {
			it = &AdvisoryItem{Source: m.Source, AdvisoryID: m.AdvisoryID, Title: m.Title, URL: m.URL,
				Severity: m.Severity, CVSS: m.CVSS, KEV: m.KEV, Critical: m.Critical, CVEs: []string{}, Devices: []DeviceRef{}}
			by[k] = it
		}
		if m.CVSS > it.CVSS {
			it.CVSS = m.CVSS
		}
		it.KEV = it.KEV || m.KEV
		it.Critical = it.Critical || m.Critical
		if sevRank[m.Severity] > sevRank[it.Severity] {
			it.Severity = m.Severity
		}
		it.CVEs = append(it.CVEs, m.CVEs...)
		if Affected(m.State) {
			it.Affected++
		}
		switch m.State {
		case StateAffectedExposed:
			it.Exposed++
		case StateAffectedFeatureNotConfigured:
			it.NotConfigured++
		case StateAffectedExposureNotChecked:
			it.NotChecked++
		}
		ref := DeviceRef{DeviceID: m.DeviceID, DeviceName: visible[m.DeviceID].Name,
			State: m.State, Reason: m.Reason, MatchedVersion: m.MatchedVersion, FirstSeen: m.FirstSeen,
			ExposureStale: m.ExposureStale}
		if !m.Exposure.IsZero() {
			e := m.Exposure
			ref.Exposure = &e
		}
		it.Devices = append(it.Devices, ref)
	}
	out := make([]AdvisoryItem, 0, len(by))
	for _, it := range by {
		it.CVEs = dedupCVEs(it.CVEs)
		sort.Slice(it.Devices, func(i, j int) bool {
			if it.Devices[i].DeviceName != it.Devices[j].DeviceName {
				return it.Devices[i].DeviceName < it.Devices[j].DeviceName
			}
			return it.Devices[i].DeviceID < it.Devices[j].DeviceID
		})
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool { return lessAdvisory(out[i], out[j]) })
	return out
}

// lessAdvisory: critical first, then KEV, severity, CVSS, newest id.
func lessAdvisory(a, b AdvisoryItem) bool {
	if a.Critical != b.Critical {
		return a.Critical
	}
	if (a.Exposed > 0) != (b.Exposed > 0) {
		return a.Exposed > 0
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
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	return a.AdvisoryID > b.AdvisoryID
}

func (a *API) deviceItems(devs []Device, rows []Match) []DeviceItem {
	byDev := map[string][]Match{}
	for _, m := range rows {
		byDev[m.DeviceID] = append(byDev[m.DeviceID], m)
	}
	out := make([]DeviceItem, 0, len(devs))
	for _, d := range devs {
		it := DeviceItem{DeviceID: d.ID, DeviceName: d.Name, Vendor: d.Vendor, Product: d.Product, Version: d.Version,
			Matches: byDev[d.ID]}
		if it.Matches == nil {
			it.Matches = []Match{}
		}
		if a.deps.Verdicts != nil {
			it.Verdicts = a.deps.Verdicts(d.TenantID, d.ID)
		}
		it.Assessment, it.Reason = assessment(d, it.Matches, it.Verdicts)
		for _, m := range it.Matches {
			if m.Critical && Affected(m.State) {
				it.Critical++
			}
		}
		sort.Slice(it.Matches, func(i, j int) bool {
			x, y := it.Matches[i], it.Matches[j]
			return lessAdvisory(AdvisoryItem{Source: x.Source, AdvisoryID: x.AdvisoryID, Severity: x.Severity, CVSS: x.CVSS, KEV: x.KEV, Critical: x.Critical},
				AdvisoryItem{Source: y.Source, AdvisoryID: y.AdvisoryID, Severity: y.Severity, CVSS: y.CVSS, KEV: y.KEV, Critical: y.Critical})
		})
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Critical != y.Critical {
			return x.Critical > y.Critical
		}
		if (x.Assessment == "affected") != (y.Assessment == "affected") {
			return x.Assessment == "affected"
		}
		if x.DeviceName != y.DeviceName {
			return x.DeviceName < y.DeviceName
		}
		return x.DeviceID < y.DeviceID
	})
	return out
}

// Device-level reasons the page shows.
const (
	ReasonVendorUnknown  = "device vendor unknown"
	ReasonVersionUnknown = corpus.ReasonNoVersion
	ReasonNotEvaluated   = "not evaluated yet"
)

// assessment derives the device-level answer. Honesty order: no vendor → no
// version → stored affected rows → the assessors' latest verdict.
func assessment(d Device, rows []Match, vs []DeviceVerdict) (string, string) {
	if strings.TrimSpace(d.Vendor) == "" {
		return VerdictUnassessed, ReasonVendorUnknown
	}
	if strings.TrimSpace(d.Version) == "" || strings.TrimSpace(d.Product) == "" {
		return VerdictUnassessed, ReasonVersionUnknown
	}
	for _, m := range rows {
		if Affected(m.State) {
			return VerdictAffected, ""
		}
	}
	if len(vs) == 0 {
		return "not_evaluated", ReasonNotEvaluated
	}
	notAffected, reason := false, ""
	for _, v := range vs {
		switch v.State {
		case VerdictNotAffected:
			notAffected = true
		case VerdictUnassessed, "error":
			if reason == "" || v.Assessor == advisory.SourceVendorPSIRT {
				reason = v.Reason
			}
		}
	}
	if notAffected {
		return VerdictNotAffected, ""
	}
	return VerdictUnassessed, reason
}

func summarize(devs []DeviceItem, advs []AdvisoryItem) Summary {
	s := Summary{Devices: len(devs), Advisories: len(advs), BySeverity: map[string]int{},
		ByExposure: map[string]int{StateAffectedExposed: 0, StateAffectedFeatureNotConfigured: 0, StateAffectedExposureNotChecked: 0}}
	for _, d := range devs {
		exposed := false
		for _, m := range d.Matches {
			if Affected(m.State) {
				s.ByExposure[m.State]++
			}
			if m.State == StateAffectedExposed {
				exposed = true
			}
		}
		if exposed {
			s.ExposedDevices++
		}
		switch d.Assessment {
		case VerdictAffected:
			s.Assessed++
			s.AffectedDevices++
		case VerdictNotAffected:
			s.Assessed++
		default:
			s.Unassessed++
			if d.Reason == ReasonVersionUnknown {
				s.VersionUnknown++
			}
		}
	}
	for _, a := range advs {
		if a.Affected == 0 {
			continue
		}
		if a.Critical {
			s.CriticalAdvisories++
		}
		if a.KEV {
			s.KEVAdvisories++
		}
		s.BySeverity[a.Severity]++
	}
	return s
}

// ── detail ───────────────────────────────────────────────────────────────────

// Remediation is one fix / workaround, attributed to the vendor.
type Remediation struct {
	Category string `json:"category"`
	Text     string `json:"text,omitempty"`
	URL      string `json:"url,omitempty"`
}

// HandleDetail serves GET /api/advisories/detail?source=&id=.
func (a *API) HandleDetail(w http.ResponseWriter, r *http.Request) {
	p, ok := a.begin(w, r, "source", "id")
	if !ok {
		return
	}
	source, id := strings.TrimSpace(r.URL.Query().Get("source")), strings.TrimSpace(r.URL.Query().Get("id"))
	if source == "" || id == "" || len(source) > 64 || len(id) > maxIDBytes {
		a.deps.WriteError(w, http.StatusBadRequest, errors.New("source and id are required"))
		return
	}
	devs := a.deps.Devices(r, p)
	visible := make(map[string]Device, len(devs))
	for _, d := range devs {
		visible[d.ID] = d
	}
	rows, ok := a.rows(w, r, p, Filter{Source: source, AdvisoryID: id})
	if !ok {
		return
	}
	mine := rows[:0]
	for _, m := range rows {
		if _, ok := visible[m.DeviceID]; ok {
			mine = append(mine, m)
		}
	}
	items := groupAdvisories(mine, visible)
	out := map[string]any{"source": source, "advisory_id": id, "devices": []DeviceRef{}, "from_vendor": true}
	if len(items) > 0 {
		out["devices"] = items[0].Devices
		out["title"], out["url"], out["severity"] = items[0].Title, items[0].URL, items[0].Severity
		out["cvss"], out["kev"], out["critical"], out["cves"] = items[0].CVSS, items[0].KEV, items[0].Critical, items[0].CVEs
	}
	found := len(items) > 0
	if source != advisory.SourceOfflineFeed && a.deps.Corpus != nil {
		adv, ok, err := a.deps.Corpus.Get(r.Context(), source, id)
		if err != nil && !errors.Is(err, corpus.ErrUnknownSource) && !errors.Is(err, corpus.ErrInvalidID) {
			a.deps.LogError("advisory corpus read failed", map[string]any{"error": err.Error()})
		}
		if ok {
			found = true
			rems := make([]Remediation, 0, len(adv.Remediations))
			for _, rm := range adv.Remediations {
				rems = append(rems, Remediation{Category: rm.Category, Text: string(rm.Text), URL: rm.URL})
			}
			out["title"], out["summary"], out["url"] = string(adv.Title), string(adv.Summary), adv.URL
			out["publisher"], out["published"], out["updated"] = adv.Publisher, adv.Published, adv.Updated
			out["severity"], out["severity_basis"], out["vendor_rating"] = adv.Severity, adv.SeverityBasis, adv.VendorRating
			out["cvss"], out["kev"], out["critical"], out["critical_reasons"] = adv.MaxCVSS, adv.KEV, adv.Critical, adv.CriticalReasons
			out["cves"], out["remediations"], out["workarounds"] = adv.CVEs, rems, adv.Workarounds
			out["integrity"] = adv.Integrity
		}
	}
	if !found {
		a.deps.WriteError(w, http.StatusNotFound, errors.New("advisory not found"))
		return
	}
	a.deps.WriteJSON(w, http.StatusOK, out)
}

// ── one device ───────────────────────────────────────────────────────────────

// HandleDevice serves GET /api/advisories/device?id=. A device outside the
// caller's scope is 404 — indistinguishable from one that does not exist.
func (a *API) HandleDevice(w http.ResponseWriter, r *http.Request) {
	p, ok := a.begin(w, r, "id", "state")
	if !ok {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" || len(id) > maxIDBytes {
		a.deps.WriteError(w, http.StatusBadRequest, errors.New("id is required"))
		return
	}
	var dev *Device
	for _, d := range a.deps.Devices(r, p) {
		if d.ID == id {
			d := d
			dev = &d
			break
		}
	}
	if dev == nil {
		a.deps.WriteError(w, http.StatusNotFound, errors.New("device not found"))
		return
	}
	rows, ok := a.rows(w, r, p, Filter{DeviceID: id})
	if !ok {
		return
	}
	mine := rows[:0]
	for _, m := range rows {
		// The device id is unique within a tenant, not across tenants: keep
		// only the rows of the visible device's own tenant.
		if NormTenant(m.TenantID) != NormTenant(dev.TenantID) {
			continue
		}
		if r.URL.Query().Get("state") != "all" && m.State == StateNotAffected {
			continue
		}
		mine = append(mine, m)
	}
	items := a.deviceItems([]Device{*dev}, mine)
	a.deps.WriteJSON(w, http.StatusOK, items[0])
}
