// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"netops/backend/internal/applog"
)

// prisma_sdwan.go — Prisma SD-WAN (Palo Alto Networks, once CloudGenix): the links between the
// sites, the devices and the events that its cloud controller keeps.
//
// doc_claimed. The sources are public; no tenant of ours has answered yet:
//   - paths and fields: the OpenAPI description of Prisma SD-WAN on pan.dev;
//   - the sign-in: pan.dev, "Access Tokens" and "Make Your First API Call";
//   - the shape of an event: answers of version 3.6 that an engineer recorded and published
//     (github.com/ktanushree/Notebooks). Version 4.0 adds a field to them;
//   - the words of a link's status ("up", "down", "init"): published clients only
//     (github.com/ebob9/slackbot-cloudgenix, github.com/karl-sc/cg-site-health-check).
//
// A lost link is read from the state of the links and not from its event: the state names both sites
// and both WAN networks, tells a link that was switched off from one that failed, and always shows the
// return. An event has numbers only, and its recovery can be missing.

const (
	prismaTokenURL    = "https://auth.apps.paloaltonetworks.com/oauth2/access_token" //nolint:gosec // G101: the vendor's public sign-in address, not a credential
	prismaProfilePath = "/sdwan/v2.1/api/profile"
	prismaLinksPath   = "/sdwan/v3.6/api/topology"
	prismaSitesPath   = "/sdwan/v4.13/api/sites"
	prismaDevicesPath = "/sdwan/v3.2/api/elements"
	prismaEventsPath  = "/sdwan/v4.0/api/events/query"

	prismaPageSize = 100 // the most that one answer holds
	prismaMaxPages = 50
	// One recorded event was stored 149 s after it happened: the window is one of storing times and
	// starts a little earlier than the last one ended. What is read twice has the same number.
	prismaOverlap = 5 * time.Minute
)

// ── sign-in ──────────────────────────────────────────────────────────────────

// PrismaAuth exchanges the client of a service account for a token of 15 minutes. The first call
// with a new token must be the one for the profile: the vendor refuses every other call before it.
type PrismaAuth struct {
	TokenURL string // for tests; the vendor's address when empty
}

var prismaTSG = regexp.MustCompile(`^\d{4,20}$`)

func (a PrismaAuth) Authenticate(ctx context.Context, base string, creds Credentials, do Doer) (Session, error) {
	tsg := strings.TrimSpace(creds.Extra["tsg_id"])
	if creds.ClientID == "" || creds.ClientSecret == "" || !prismaTSG.MatchString(tsg) {
		return Session{}, errors.New("prisma sd-wan: the client ID, the client secret and the number of the tenant service group are required")
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"tsg_id:" + tsg}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, firstNonEmpty(a.TokenURL, prismaTokenURL), strings.NewReader(form.Encode()))
	if err != nil {
		return Session{}, err
	}
	req.Header.Set("Authorization", "Basic "+basicCred(creds.ClientID, creds.ClientSecret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := do.Do(req)
	if err != nil {
		return Session{}, err
	}
	defer drainClose(resp)
	if resp.StatusCode != http.StatusOK {
		return Session{}, &HTTPStatusError{Op: "prisma sd-wan token", Code: resp.StatusCode}
	}
	var reply struct {
		Token string `json:"access_token"`
		Life  vmNum  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&reply); err != nil {
		return Session{}, fmt.Errorf("prisma sd-wan: unreadable token reply: %w", err)
	}
	if reply.Token == "" {
		return Session{}, errors.New("prisma sd-wan: the reply has no token")
	}
	ttl := time.Duration(reply.Life) * time.Second
	if ttl <= 0 || ttl > 15*time.Minute {
		ttl = 15 * time.Minute // the published life of a token
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+reply.Token)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	sess := Session{Header: h, ExpiresAt: nowUTC().Add(ttl)}
	if _, err := fetch(ctx, PollInput{Base: base, Stream: "profile", Session: sess, Do: do}, prismaProfilePath); err != nil {
		return Session{}, fmt.Errorf("prisma sd-wan profile: %w", err)
	}
	return sess, nil
}

// ── the queries ──────────────────────────────────────────────────────────────

type prismaPoll struct{}

func prismaPoller() Poller { return prismaPoll{} }

func (prismaPoll) Poll(ctx context.Context, in PollInput) ([][]byte, Checkpoint, error) {
	started := nowUTC()
	var body []byte
	var err error
	switch in.Stream {
	case "links":
		var links []byte
		if links, err = send(ctx, in, http.MethodPost, prismaLinksPath, map[string]any{"type": "anynet"}); err == nil {
			body, err = prismaNames(ctx, in, "topology", json.RawMessage(links))
		}
	case "inventory":
		body, err = prismaNames(ctx, in, "", nil)
	case "events":
		body, err = prismaEvents(ctx, in, started)
	default:
		err = fmt.Errorf("stream %q not supported", in.Stream)
	}
	if err != nil {
		return nil, in.Checkpoint, err
	}
	next := Checkpoint{LastEventTime: started, LastSeq: in.Checkpoint.LastSeq + 1}
	if body == nil {
		return nil, next, nil
	}
	return [][]byte{body}, next, nil
}

// prismaNames reads the sites and the devices, and joins them with the answer that needs their names.
func prismaNames(ctx context.Context, in PollInput, what string, answer any) ([]byte, error) {
	sites, err := fetch(ctx, in, prismaSitesPath)
	if err != nil {
		return nil, err
	}
	devices, err := fetch(ctx, in, prismaDevicesPath)
	if err != nil {
		return nil, err
	}
	all := map[string]any{"sites": json.RawMessage(sites), "elements": json.RawMessage(devices)}
	if what != "" {
		all[what] = answer
	}
	return json.Marshal(all)
}

// prismaEvents reads the events that were stored since the last cycle. No event, no second question.
func prismaEvents(ctx context.Context, in PollInput, now time.Time) ([]byte, error) {
	since := in.Checkpoint.LastEventTime
	if since.IsZero() {
		back := in.Backfill
		if back <= 0 {
			back = DefaultBackfill
		}
		since = now.Add(-back)
	}
	ask := map[string]any{
		"start_time": since.Add(-prismaOverlap).Format(time.RFC3339), "end_time": now.Format(time.RFC3339), "time_type": "created",
		"query": map[string]any{}, "limit": map[string]any{"count": prismaPageSize, "sort_on": "time", "sort_order": "ascending"},
	}
	var events []json.RawMessage
	for page := 1; ; page++ {
		body, err := send(ctx, in, http.MethodPost, prismaEventsPath, ask)
		if err != nil {
			return nil, err
		}
		var reply struct {
			Items *[]json.RawMessage `json:"items"`
			Next  *string            `json:"_offset"`
		}
		if err := json.Unmarshal(body, &reply); err != nil {
			return nil, fmt.Errorf("prisma sd-wan: unreadable list of events: %w", err)
		}
		if reply.Items == nil {
			return nil, errPrismaReply
		}
		events = append(events, *reply.Items...)
		if reply.Next == nil || *reply.Next == "" || len(*reply.Items) == 0 {
			break
		}
		if page == prismaMaxPages {
			applog.Warn("nms", "prisma sd-wan: more events than one cycle reads; the newest were left out", map[string]any{"read": len(events)})
			break
		}
		ask["_offset"] = *reply.Next
	}
	if len(events) == 0 {
		return nil, nil
	}
	return prismaNames(ctx, in, "events", events)
}

// ── what the answers say ─────────────────────────────────────────────────────

var errPrismaReply = errors.New("prisma sd-wan: the reply does not have the published form")

// PrismaSDWANTransformer normalizes the answers of the Prisma SD-WAN controller.
type PrismaSDWANTransformer struct{}

func (PrismaSDWANTransformer) Transform(tenant, integrationID string, raw []byte) (Batch, error) {
	var resp struct {
		Topology *struct {
			Links *[]prismaLink `json:"links"`
		} `json:"topology"`
		Sites    *prismaList   `json:"sites"`
		Elements *prismaList   `json:"elements"`
		Events   []prismaEvent `json:"events"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Batch{}, err
	}
	switch {
	case resp.Sites == nil || resp.Elements == nil || resp.Sites.Items == nil || resp.Elements.Items == nil:
		return Batch{}, errPrismaReply // never an empty answer: a changed format must be seen
	case resp.Topology != nil && resp.Topology.Links == nil:
		return Batch{}, errPrismaReply
	case resp.Topology != nil:
		return prismaLinks(tenant, integrationID, *resp.Topology.Links, prismaOnlyDevice(*resp.Elements.Items, resp.Sites.names())), nil
	case resp.Events != nil:
		return prismaEventBatch(tenant, integrationID, resp.Events, resp.Sites.names(), resp.Elements.names()), nil
	}
	return prismaDevices(tenant, integrationID, *resp.Elements.Items, resp.Sites.names()), nil
}

// prismaItem is a site or a device. A site has the first two fields only.
type prismaItem struct {
	ID        vmStr  `json:"id"`
	Name      string `json:"name"`
	SiteID    vmStr  `json:"site_id"`
	Serial    string `json:"serial_number"`
	Model     string `json:"model_name"`
	Software  string `json:"software_version"`
	Connected *bool  `json:"connected"`
}

type prismaList struct {
	Items *[]prismaItem `json:"items"`
}

func (l prismaList) names() map[string]string {
	out := make(map[string]string, len(*l.Items))
	for _, x := range *l.Items {
		out[string(x.ID)] = strings.TrimSpace(x.Name)
	}
	return out
}

// prismaLink is one link between two sites (question `type: anynet`): it joins a circuit of one with a circuit
// of the other. VPNLinks are the tunnels in it, one for each pair of devices.
type prismaLink struct {
	ID       vmStr   `json:"path_id"`
	Status   string  `json:"status"`
	AdminUp  *bool   `json:"admin_up"`
	NearSite string  `json:"source_site_name"`
	NearWAN  string  `json:"source_wan_network"`
	FarSite  string  `json:"target_site_name"`
	FarWAN   string  `json:"target_wan_network"`
	VPNLinks []vmStr `json:"vpnlinks"`
}

// prismaName: a name that can be a part of an identity. "/", "|" and "@" separate the parts of one.
var prismaName = regexp.MustCompile("^[^/|@\"\\x00-\\x1f]{1,64}$")

// identity is `end/network|end/network@tunnel`, as the traps of the devices spell it
// (telemetry-catalog/events.yaml, trap.prisma.link.state), so a customer who has both gets a link once.
// "" when a part is missing: half an identity would join links that are not one.
func (l prismaLink) identity(near, far string) string {
	ends := [2]string{}
	for i, part := range [2][2]string{{near, l.NearWAN}, {far, l.FarWAN}} {
		site, wan := part[0], strings.TrimSpace(part[1])
		if !prismaName.MatchString(site) || !prismaName.MatchString(wan) {
			return ""
		}
		ends[i] = site + "/" + wan
	}
	id := string(l.ID)
	for i, tunnel := range l.VPNLinks {
		if i == 0 || string(tunnel) < id {
			id = string(tunnel)
		}
	}
	return min(ends[0], ends[1]) + "|" + max(ends[0], ends[1]) + "@" + id
}

// prismaLinkState: an unknown word is no state, and neither is "init" (being set up).
func prismaLinkState(l prismaLink) string {
	if l.AdminUp != nil && !*l.AdminUp {
		return bfdStateAdminDown
	}
	switch s := strings.ToLower(strings.TrimSpace(l.Status)); s {
	case "up", "down":
		return s
	}
	return ""
}

// prismaOnlyDevice: the name of a site → the name of its device, where it has one device. The traps of
// the devices and the inventory use that name. A site with two devices keeps its own name: a link of the
// site does not say which of them it is about.
func prismaOnlyDevice(devices []prismaItem, sites map[string]string) map[string]string {
	seen, out := map[string]int{}, map[string]string{}
	for _, d := range devices {
		if site := sites[string(d.SiteID)]; site != "" && strings.TrimSpace(d.Name) != "" {
			seen[site]++
			out[site] = strings.TrimSpace(d.Name)
		}
	}
	for site, n := range seen {
		if n > 1 {
			delete(out, site)
		}
	}
	return out
}

func prismaLinks(tenant, integrationID string, links []prismaLink, device map[string]string) Batch {
	var b Batch
	now := nowUTC()
	works := map[string]bool{} // the sites that have a link that is up
	for _, l := range links {
		if prismaLinkState(l) == "up" {
			works[l.NearSite], works[l.FarSite] = true, true
		}
	}
	for _, l := range links {
		state := prismaLinkState(l)
		if prismaID(l.ID) == "" || l.NearSite == "" || l.FarSite == "" || state == "" {
			continue // the way out of one site, or a link that says nothing yet
		}
		near, far := strings.TrimSpace(l.NearSite), strings.TrimSpace(l.FarSite)
		near, far = firstNonEmpty(device[near], near), firstNonEmpty(device[far], far)
		b.States = append(b.States, ControllerState{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "prisma_sdwan",
			EntityKey: string(l.ID), StateKind: stateKindWANLink, CurrentState: state,
			DeviceID: near, PeerID: far, TunnelID: l.identity(near, far), Time: now,
			Data: map[string]any{dataNearWorks: works[l.NearSite], dataFarWorks: works[l.FarSite]},
		})
	}
	return b
}

func prismaDevices(tenant, integrationID string, rows []prismaItem, sites map[string]string) Batch {
	now := nowUTC()
	b := Batch{Devices: make([]ControllerDevice, 0, len(rows))} // non-nil: this IS an inventory snapshot
	for _, e := range rows {
		if strings.TrimSpace(e.Name) == "" {
			continue
		}
		site, reach := sites[string(e.SiteID)], ""
		if e.Connected != nil {
			reach = "unreachable"
			if *e.Connected {
				reach = "reachable"
			}
		}
		b.Devices = append(b.Devices, ControllerDevice{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "prisma_sdwan",
			KeyKind: KeyName, Key: e.Name, Name: e.Name, Serial: e.Serial,
			Vendor: "paloalto", Model: e.Model, OS: "Prisma SD-WAN ION", OSVersion: e.Software,
			SiteName: site, Role: RoleEdge, Managed: true, Reachable: reach,
			Aliases: map[string]string{"element_id": string(e.ID)}, LastSeen: now,
		})
		if reach == "" || site == "" {
			continue // a device without a site is not in use: that it is off is no fault
		}
		b.States = append(b.States, ControllerState{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "prisma_sdwan",
			EntityKey: e.Name, StateKind: "reachability", CurrentState: reach, DeviceID: e.Name, SiteID: site, Time: now,
			Data: map[string]any{"device_name": e.Name, "version": e.Software},
		})
	}
	return b
}

// prismaEvent is one record of the events. A recovery is a record of its own with `cleared`.
type prismaEvent struct {
	ID          string          `json:"id"`
	Correlation string          `json:"correlation_id"`
	Code        string          `json:"code"`
	Type        string          `json:"type"`
	Severity    string          `json:"severity"`
	Time        string          `json:"time"`
	Cleared     bool            `json:"cleared"`
	Suppressed  bool            `json:"suppressed"`
	SiteID      vmStr           `json:"site_id"`
	ElementID   vmStr           `json:"element_id"`
	Entity      string          `json:"entity_ref"`
	Info        json.RawMessage `json:"info"`
}

// prismaAlarmKinds is keyed on the published event codes (canonical_alarm_kinds.go). It holds the one
// code of a fault whose recorded form names what failed. No recorded form was found of
// NETWORK_DIRECTINTERNET_DOWN, NETWORK_DIRECTPRIVATE_DOWN, PEERING_BGP_DOWN, SITE_CONNECTIVITY_DOWN and
// DEVICESW_DISCONNECTED_FROM_CONTROLLER: they stay controller_alarm, as does a lost link, which the
// links tell with its names.
var prismaAlarmKinds = map[string]alarmKind{
	"devicehw_interface_down": {Kind: "link_state_change"},
}

// prismaEntity takes one part of an `entity_ref`: "tenants/T/sites/S/elements/E/interfaces/I".
func prismaEntity(ref, part string) string {
	words := strings.Split(ref, "/")
	for i := 0; i+1 < len(words); i += 2 {
		if words[i] == part {
			return words[i+1]
		}
	}
	return ""
}

func prismaEventBatch(tenant, integrationID string, rows []prismaEvent, sites, devices map[string]string) Batch {
	var b Batch
	now := nowUTC()
	for _, x := range rows {
		at, err := time.Parse(time.RFC3339Nano, x.Time)
		if x.ID == "" || x.Code == "" || err != nil {
			applog.Warn("nms", "prisma sd-wan: an event without a number, a code or a time was left out", map[string]any{"code": x.Code})
			continue
		}
		siteID, deviceID := firstNonEmpty(prismaID(x.SiteID), prismaEntity(x.Entity, "sites")), firstNonEmpty(prismaID(x.ElementID), prismaEntity(x.Entity, "elements"))
		site, device := sites[siteID], devices[deviceID]
		kind := "controller_alarm"
		if k, ok := keyedAlarmKind(prismaAlarmKinds, x.Code); ok {
			kind = k.Kind
		}
		e := ControllerEvent{
			TenantID: tenant, IntegrationID: integrationID, SourceSystem: "prisma_sdwan",
			Vendor: "paloalto", Product: "Prisma SD-WAN",
			EventID: x.ID, EventTime: at.UTC(), IngestTime: now, EventType: x.Code,
			Severity: normSeverity(x.Severity), Category: "sdwan",
			DeviceID: firstNonEmpty(device, site, deviceID, siteID), DeviceName: device, SiteID: site, SiteName: site,
			Message:          strings.ToLower(strings.ReplaceAll(x.Code, "_", " ")),
			CorrelationHints: map[string]string{"event_group": x.Correlation},
		}
		if x.Suppressed {
			e.CorrelationHints["suppressed_by_vendor"] = "true" // the vendor holds it for a consequence of another
		}
		if kind == "link_state_change" {
			var info struct {
				Name vmStr `json:"name"`
			}
			if err := json.Unmarshal(x.Info, &info); err == nil && device != "" && prismaID(info.Name) != "" {
				e.InterfaceName = string(info.Name)
			} else {
				kind = "controller_alarm" // a port without its name would become a fault of the whole device
			}
		}
		e.NormalizedEventType, e.EvidenceRole = kind, roleForEventType(kind)
		if x.Cleared {
			e.Severity = "info"
			e.CorrelationHints["transition"] = "recovery"
			if kind != "controller_alarm" {
				e.NormalizedEventType += "_clear"
			}
		}
		if b2, err := json.Marshal(x); err == nil {
			e.RawPayload = b2
		}
		e.DedupeKey = DedupeKey(e)
		b.Events = append(b.Events, e)
	}
	return b
}

// prismaID: JSON null reads as the word "null" in a vmStr.
func prismaID(s vmStr) string {
	if s == "null" {
		return ""
	}
	return string(s)
}
