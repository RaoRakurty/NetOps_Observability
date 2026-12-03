// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// http.go — Platform → Configuration → Outbound network.
//
//	GET/PUT  /api/platform/outbound-network        the record (+ what is in force)
//	POST     /api/platform/outbound-network/cas    add inspection CA(s) (PEM)
//	DELETE   /api/platform/outbound-network/cas    remove one, by fingerprint
//	POST     /api/platform/outbound-network/test   Test connection
//	POST     /api/platform/outbound-network/trust  Trust this CA (by fingerprint)
//
// Platform-global (CLAUDE.md §3a rule 3): the integrator's Authz is
// requirePlatformAdmin — a tenant/org admin holds administration:admin and
// must never reach it. The proxy password is WRITE-ONLY. Every change is
// audited BEFORE it is made (no audit row, no change); a test is audited too,
// since it makes an outbound connection on the administrator's behalf.

// Route paths.
const (
	Path      = "/api/platform/outbound-network"
	CAPath    = "/api/platform/outbound-network/cas"
	TestPath  = "/api/platform/outbound-network/test"
	TrustPath = "/api/platform/outbound-network/trust"
)

const maxBody = 16 << 10

// Caller is the authorized principal.
type Caller struct {
	Subject string
	APIKey  bool // refused for changes and tests
}

// AuditEntry is one record the handler asks the integrator to write.
type AuditEntry struct {
	Subject string
	Method  string
	Path    string
	Status  int
	Outcome string // allow | error
	Detail  map[string]any
}

// Deps are the API's collaborators. All are required except Extra.
type Deps struct {
	Authz       func(w http.ResponseWriter, r *http.Request) (Caller, bool)
	AuditStrict func(e AuditEntry) error
	Audit       func(e AuditEntry)
	WriteJSON   func(w http.ResponseWriter, status int, v any)
	WriteErr    func(w http.ResponseWriter, status int, err error)
	Log         LogFunc
	Now         func() time.Time
	// Extra adds run-time destinations (the advisory sources the vendor
	// profiles name) to the test list and allowlist.
	Extra func() []Destination
	// Prober runs the tests (production: over the Manager, with the SSRF dial
	// guard). Tests inject one with a fake dialer.
	Prober *Prober
}

// API serves the page.
type API struct {
	store *Store
	m     *Manager
	d     Deps
}

// NewAPI wires the handlers.
func NewAPI(store *Store, m *Manager, d Deps) *API {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Prober == nil {
		d.Prober = &Prober{M: m}
	}
	if d.Prober.Catalog == nil {
		d.Prober.Catalog = func() []Destination { return Catalog(extra(d)) }
	}
	return &API{store: store, m: m, d: d}
}

func extra(d Deps) []Destination {
	if d.Extra == nil {
		return nil
	}
	return d.Extra()
}

// ── wire shapes ─────────────────────────────────────────────────────────────

// CAView is one trusted CA as the page shows it (no PEM: the certificate is
// public, but the page needs only its identity).
type CAView struct {
	CertInfo
	Label   string    `json:"label,omitempty"`
	AddedBy string    `json:"added_by,omitempty"`
	AddedAt time.Time `json:"added_at,omitempty"`
	Via     string    `json:"via,omitempty"`
	// State: ok | expiring (within 30 days) | expired
	State string `json:"state"`
}

// View is the GET shape.
type View struct {
	Mode             ProxyMode     `json:"mode"`
	ProxyURL         string        `json:"proxy_url"`
	ProxyUsername    string        `json:"proxy_username"`
	ProxyPasswordSet bool          `json:"proxy_password_set"`
	NoProxy          []string      `json:"no_proxy"`
	CAs              []CAView      `json:"cas"`
	InForce          Status        `json:"in_force"`
	StoreStatus      string        `json:"store_status"` // ok | stale | unreadable
	Destinations     []Destination `json:"destinations"`
	UpdatedBy        string        `json:"updated_by,omitempty"`
	UpdatedAt        time.Time     `json:"updated_at,omitempty"`
	MaxCAs           int           `json:"max_cas"`
	MaxPEMBytes      int           `json:"max_pem_bytes"`
	DocPath          string        `json:"doc_path"`
}

// Update is the PUT shape. An empty password keeps the stored one.
type Update struct {
	Mode               ProxyMode `json:"mode"`
	ProxyURL           string    `json:"proxy_url"`
	ProxyUsername      string    `json:"proxy_username"`
	ProxyPassword      string    `json:"proxy_password"`
	ClearProxyPassword bool      `json:"clear_proxy_password"`
	NoProxy            []string  `json:"no_proxy"`
	ReplaceUnreadable  bool      `json:"replace_unreadable"`
}

// CAAdd is the POST /cas shape.
type CAAdd struct {
	PEM   string `json:"pem"`
	Label string `json:"label"`
}

// CARemove is the DELETE /cas shape.
type CARemove struct {
	Fingerprint string `json:"fingerprint"`
}

// TestRequest picks a catalogue destination or a free-form https URL.
type TestRequest struct {
	DestinationID string `json:"destination_id"`
	URL           string `json:"url"`
}

// TrustRequest confirms a presented CA by fingerprint.
type TrustRequest struct {
	DestinationID string `json:"destination_id"`
	URL           string `json:"url"`
	Fingerprint   string `json:"fingerprint"`
	Label         string `json:"label"`
}

func (a *API) view() View {
	c := a.store.Current()
	ok, everRead := a.store.Health()
	status := "ok"
	switch {
	case !ok && everRead:
		status = "stale"
	case !ok:
		status = "unreadable"
	}
	now := a.d.Now()
	cas := []CAView{}
	for _, ca := range c.CAs {
		cert, err := parseStoredCA(ca.PEM)
		if err != nil {
			continue
		}
		v := CAView{CertInfo: Describe(cert), Label: ca.Label, AddedBy: ca.AddedBy, AddedAt: ca.AddedAt, Via: ca.Via, State: "ok"}
		switch {
		case now.After(cert.NotAfter):
			v.State = "expired"
		case now.Add(30 * 24 * time.Hour).After(cert.NotAfter):
			v.State = "expiring"
		}
		cas = append(cas, v)
	}
	noProxy := c.NoProxy
	if noProxy == nil {
		noProxy = []string{}
	}
	return View{
		Mode: c.Mode, ProxyURL: c.ProxyURL, ProxyUsername: c.ProxyUsername, ProxyPasswordSet: c.ProxyPassword != "",
		NoProxy: noProxy, CAs: cas, InForce: a.m.Status(), StoreStatus: status,
		Destinations: Catalog(extra(a.d)), UpdatedBy: c.UpdatedBy, UpdatedAt: c.UpdatedAt,
		MaxCAs: MaxCAs, MaxPEMBytes: MaxPEMBytes, DocPath: DocPath,
	}
}

func merge(cur Config, in Update, by string, at time.Time) Config {
	next := cur
	next.Mode = in.Mode
	next.ProxyURL = in.ProxyURL
	next.ProxyUsername = in.ProxyUsername
	next.NoProxy = append([]string(nil), in.NoProxy...)
	switch {
	case in.ClearProxyPassword:
		next.ProxyPassword = ""
	case in.ProxyPassword != "":
		next.ProxyPassword = in.ProxyPassword
	}
	if strings.TrimSpace(in.ProxyUsername) == "" {
		next.ProxyPassword = "" // a password without a user is meaningless
	}
	next.UpdatedBy, next.UpdatedAt = by, at.UTC()
	return next
}

func changeSummary(before, after Config) map[string]any {
	return map[string]any{
		"action":            "outbound_network_set",
		"mode":              string(after.Mode),
		"proxy_url":         after.ProxyURL, // no credentials: the URL never carries them
		"proxy_user_set":    after.ProxyUsername != "",
		"proxy_pass_change": before.ProxyPassword != after.ProxyPassword,
		"no_proxy_entries":  len(after.NoProxy),
		"trusted_cas":       len(after.CAs),
	}
}

// ── handlers ────────────────────────────────────────────────────────────────

func (a *API) ready(w http.ResponseWriter) bool {
	if a.store == nil || a.m == nil {
		a.d.WriteErr(w, http.StatusServiceUnavailable, errors.New("outbound network settings are not available on this server"))
		return false
	}
	return true
}

// HandleSettings serves GET and PUT on Path.
func (a *API) HandleSettings(w http.ResponseWriter, r *http.Request) {
	caller, ok := a.d.Authz(w, r)
	if !ok || !a.ready(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.d.WriteJSON(w, http.StatusOK, a.view())
	case http.MethodPut:
		a.put(w, r, caller)
	default:
		w.Header().Set("Allow", "GET, PUT")
		a.d.WriteErr(w, http.StatusMethodNotAllowed, errors.New("GET or PUT"))
	}
}

func (a *API) refuseKey(w http.ResponseWriter, caller Caller) bool {
	if caller.APIKey {
		a.d.WriteErr(w, http.StatusForbidden, errors.New("outbound network settings can only be changed or tested from a signed-in session"))
		return true
	}
	return false
}

func decode(w http.ResponseWriter, r *http.Request, max int64, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, max))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func (a *API) put(w http.ResponseWriter, r *http.Request, caller Caller) {
	if a.refuseKey(w, caller) {
		return
	}
	var in Update
	if err := decode(w, r, maxBody, &in); err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, errors.New("the settings could not be read; reload the page and try again"))
		return
	}
	now := a.d.Now()
	before := a.store.Current()
	proposed := merge(before, in, caller.Subject, now).normalize()
	if err := proposed.Validate(); err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, err)
		return
	}
	entry := AuditEntry{Subject: caller.Subject, Method: r.Method, Path: r.URL.Path, Status: http.StatusOK,
		Outcome: "allow", Detail: changeSummary(before, proposed)}
	a.commit(w, entry, in.ReplaceUnreadable, func(cur Config) (Config, error) {
		return merge(cur, in, caller.Subject, now), nil
	})
}

// commit audits first, then saves; answers with the new view.
func (a *API) commit(w http.ResponseWriter, entry AuditEntry, replace bool, mutate func(Config) (Config, error)) {
	if err := a.d.AuditStrict(entry); err != nil {
		a.d.WriteErr(w, http.StatusInternalServerError, errors.New("the change was not made: the audit trail could not record it"))
		return
	}
	after, err := a.store.Update(replace, mutate)
	if err != nil {
		status := http.StatusInternalServerError
		msg := errors.New("the outbound network settings could not be saved; nothing was changed")
		switch {
		case errors.Is(err, ErrStoreUnreadable):
			status, msg = http.StatusConflict, ErrStoreUnreadable
		case isValidation(err):
			status, msg = http.StatusBadRequest, err
		}
		fail := entry
		fail.Status, fail.Outcome = status, "error"
		fail.Detail = map[string]any{"action": entry.Detail["action"], "error": bounded(err.Error())}
		a.d.Audit(fail)
		a.log("error", "outbound network settings were NOT saved", map[string]any{"error": bounded(err.Error()), "by": entry.Subject})
		a.d.WriteErr(w, status, msg)
		return
	}
	a.log("info", "outbound network settings changed", map[string]any{"action": entry.Detail["action"], "by": entry.Subject,
		"mode": string(after.Mode), "trusted_cas": len(after.CAs)})
	a.d.WriteJSON(w, http.StatusOK, a.view())
}

// errValidation marks this package's validation sentences.
func isValidation(err error) bool {
	for _, v := range []error{ErrMode, ErrProxyURL, ErrProxyUserinfo, ErrProxyMissing, ErrProxyCreds, ErrProxyPassNoUser,
		ErrNoProxyEntry, ErrNoProxyCount, ErrTooManyCAs, ErrPEMEmpty, ErrPEMTooLarge, ErrPEMPrivateKey, ErrPEMNotCert,
		ErrPEMGarbage, ErrCertParse, ErrCertNotCA, ErrCertExpired, ErrCertNotYet, errAlreadyTrusted, errUnknownCA} {
		if errors.Is(err, v) {
			return true
		}
	}
	return false
}

var (
	errAlreadyTrusted = errors.New("That CA certificate is already trusted.")
	errUnknownCA      = errors.New("No trusted CA has that fingerprint.")
)

// HandleCAs serves POST (add) and DELETE (remove) on CAPath.
func (a *API) HandleCAs(w http.ResponseWriter, r *http.Request) {
	caller, ok := a.d.Authz(w, r)
	if !ok || !a.ready(w) {
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		a.d.WriteErr(w, http.StatusMethodNotAllowed, errors.New("POST or DELETE"))
		return
	}
	if a.refuseKey(w, caller) {
		return
	}
	if r.Method == http.MethodDelete {
		a.removeCA(w, r, caller)
		return
	}
	var in CAAdd
	if err := decode(w, r, MaxPEMBytes+4<<10, &in); err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, errors.New("the upload could not be read (is it larger than 64 KiB?)"))
		return
	}
	now := a.d.Now()
	certs, err := ParseCAPEM([]byte(in.PEM), now)
	if err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, err)
		return
	}
	label := strings.TrimSpace(in.Label)
	if len(label) > MaxLabelLen || hasControl(label) {
		a.d.WriteErr(w, http.StatusBadRequest, errors.New("the label is too long or contains control characters"))
		return
	}
	fps := make([]string, 0, len(certs))
	subjects := make([]string, 0, len(certs))
	for _, c := range certs {
		fps = append(fps, Fingerprint(c.Raw))
		subjects = append(subjects, c.Subject.String())
	}
	// Refuse before auditing: a duplicate or a full list is not a change.
	if _, err := addCAs(a.store.Current(), certs, label, "upload", caller.Subject, now); err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, err)
		return
	}
	entry := AuditEntry{Subject: caller.Subject, Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Outcome: "allow",
		Detail: map[string]any{"action": "outbound_network_ca_add", "fingerprints": fps, "subjects": subjects, "via": "upload"}}
	a.commit(w, entry, false, func(cur Config) (Config, error) {
		return addCAs(cur, certs, label, "upload", caller.Subject, now)
	})
}

func addCAs(cur Config, certs []*x509.Certificate, label, via, by string, at time.Time) (Config, error) {
	next := cur
	next.CAs = append([]TrustedCA(nil), cur.CAs...)
	have := map[string]bool{}
	for _, ca := range next.CAs {
		if c, err := parseStoredCA(ca.PEM); err == nil {
			have[Fingerprint(c.Raw)] = true
		}
	}
	added := 0
	for _, c := range certs {
		fp := Fingerprint(c.Raw)
		if have[fp] {
			continue
		}
		have[fp] = true
		next.CAs = append(next.CAs, TrustedCA{PEM: EncodePEM(c), Label: label, AddedBy: by, AddedAt: at.UTC(), Via: via})
		added++
	}
	if added == 0 {
		return cur, errAlreadyTrusted
	}
	if len(next.CAs) > MaxCAs {
		return cur, ErrTooManyCAs
	}
	next.UpdatedBy, next.UpdatedAt = by, at.UTC()
	return next, nil
}

func (a *API) removeCA(w http.ResponseWriter, r *http.Request, caller Caller) {
	var in CARemove
	if err := decode(w, r, 1<<10, &in); err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, errors.New(`send {"fingerprint": "AA:BB:…"}`))
		return
	}
	fp := NormalizeFingerprint(in.Fingerprint)
	if fp == "" {
		a.d.WriteErr(w, http.StatusBadRequest, errUnknownCA)
		return
	}
	now := a.d.Now()
	entry := AuditEntry{Subject: caller.Subject, Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Outcome: "allow",
		Detail: map[string]any{"action": "outbound_network_ca_remove", "fingerprint": fp}}
	found := false
	for _, ca := range a.store.Current().CAs {
		if c, err := parseStoredCA(ca.PEM); err == nil && Fingerprint(c.Raw) == fp {
			found = true
			entry.Detail["subject"] = c.Subject.String()
		}
	}
	if !found {
		a.d.WriteErr(w, http.StatusNotFound, errUnknownCA)
		return
	}
	a.commit(w, entry, false, func(cur Config) (Config, error) {
		next := cur
		next.CAs = nil
		for _, ca := range cur.CAs {
			if c, err := parseStoredCA(ca.PEM); err == nil && Fingerprint(c.Raw) == fp {
				continue
			}
			next.CAs = append(next.CAs, ca)
		}
		if len(next.CAs) == len(cur.CAs) {
			return cur, errUnknownCA
		}
		next.UpdatedBy, next.UpdatedAt = caller.Subject, now.UTC()
		return next, nil
	})
}

// target resolves a test/trust request to an allowlisted https URL.
func (a *API) target(id, raw string) (*url.URL, error) {
	cat := Catalog(extra(a.d))
	if id != "" {
		for _, d := range cat {
			if d.ID == id {
				u, err := url.Parse(d.URL)
				if err != nil {
					return nil, errors.New("that destination is misconfigured")
				}
				return &url.URL{Scheme: "https", Host: u.Host}, nil
			}
		}
		return nil, errors.New("unknown destination")
	}
	u, ok := CheckTestURL(raw, cat)
	if !ok {
		return nil, errors.New(notAllowlistedMsg)
	}
	return u, nil
}

// HandleTest serves POST TestPath.
func (a *API) HandleTest(w http.ResponseWriter, r *http.Request) {
	caller, ok := a.d.Authz(w, r)
	if !ok || !a.ready(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		a.d.WriteErr(w, http.StatusMethodNotAllowed, errors.New("POST only"))
		return
	}
	if a.refuseKey(w, caller) {
		return
	}
	var in TestRequest
	if err := decode(w, r, 4<<10, &in); err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, errors.New(`send {"destination_id": "…"} or {"url": "https://…"}`))
		return
	}
	u, err := a.target(in.DestinationID, in.URL)
	if err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, err)
		return
	}
	res := a.d.Prober.Probe(r.Context(), u)
	a.d.Audit(AuditEntry{Subject: caller.Subject, Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Outcome: "allow",
		Detail: map[string]any{"action": "outbound_network_test", "host": res.Host, "result": string(res.Kind),
			"inspection_detected": res.InspectionDetected, "via_proxy": res.ViaProxy != ""}})
	a.log("info", "outbound network test", map[string]any{"host": res.Host, "result": string(res.Kind), "stage": res.Stage, "by": caller.Subject})
	// 200 with the verdict in the body: "untrusted" is an answer to show, not
	// a failure of this request.
	a.d.WriteJSON(w, http.StatusOK, res)
}

// HandleTrust serves POST TrustPath: re-test the destination, take the CA
// whose fingerprint the administrator confirmed from the LIVE presented
// chain, and add it. Audited first.
func (a *API) HandleTrust(w http.ResponseWriter, r *http.Request) {
	caller, ok := a.d.Authz(w, r)
	if !ok || !a.ready(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		a.d.WriteErr(w, http.StatusMethodNotAllowed, errors.New("POST only"))
		return
	}
	if a.refuseKey(w, caller) {
		return
	}
	var in TrustRequest
	if err := decode(w, r, 4<<10, &in); err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, errors.New(`send {"destination_id" or "url", "fingerprint"}`))
		return
	}
	u, err := a.target(in.DestinationID, in.URL)
	if err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, err)
		return
	}
	label := strings.TrimSpace(in.Label)
	if len(label) > MaxLabelLen || hasControl(label) {
		a.d.WriteErr(w, http.StatusBadRequest, errors.New("the label is too long or contains control characters"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	cert, _, err := a.d.Prober.PresentedCA(ctx, u, in.Fingerprint)
	if err != nil {
		a.d.WriteErr(w, http.StatusConflict, err)
		return
	}
	if label == "" {
		label = "Trusted from a test of " + u.Hostname()
	}
	now := a.d.Now()
	if _, err := addCAs(a.store.Current(), []*x509.Certificate{cert}, label, "trust", caller.Subject, now); err != nil {
		a.d.WriteErr(w, http.StatusBadRequest, err)
		return
	}
	entry := AuditEntry{Subject: caller.Subject, Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Outcome: "allow",
		Detail: map[string]any{"action": "outbound_network_ca_add", "via": "trust", "host": u.Hostname(),
			"fingerprints": []string{Fingerprint(cert.Raw)}, "subjects": []string{cert.Subject.String()}}}
	a.commit(w, entry, false, func(cur Config) (Config, error) {
		return addCAs(cur, []*x509.Certificate{cert}, label, "trust", caller.Subject, now)
	})
}

func (a *API) log(level, msg string, f map[string]any) {
	if a.d.Log != nil {
		a.d.Log(level, msg, f)
	}
}
