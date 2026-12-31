// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func prismaBatch(t *testing.T, raw []byte) Batch {
	t.Helper()
	b, err := PrismaSDWANTransformer{}.Transform("t-p", "int-ps", raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const prismaLinkName = "branch-1-ion/Example MPLS|hub-1-ion/Example MPLS@17000000000000051"

func TestPrismaLinks(t *testing.T) {
	b := prismaBatch(t, loadFixture(t, "prisma_sdwan/links.json"))
	want := []string{
		"down " + prismaLinkName, // of its two tunnels, always the same one
		"up branch-1-ion/Example Net|hub-1-ion/Second Net@17000000000000051",
		"admin-down branch-2/Example MPLS|hub-1-ion/Example MPLS@17000000000000051", // switched off, whatever its status; two devices: the name of the site
		"down ", // a name with a separator: a state, but no identity
		// the link that is being set up and the way out of one site tell no state
	}
	if len(b.States) != len(want) || len(b.Events) != 0 {
		t.Fatalf("%d states and %d events, want %d and 0: %+v", len(b.States), len(b.Events), len(want), b.States)
	}
	for i, s := range b.States {
		if got := s.CurrentState + " " + s.TunnelID; got != want[i] || s.StateKind != stateKindWANLink || s.TenantID != "t-p" || s.PeerID != "hub-1-ion" {
			t.Errorf("link %d: %q (%s to %s), want %q", i, got, s.DeviceID, s.PeerID, want[i])
		}
	}
}

// change applies the states of a link one after the other and returns the events of the last step.
func change(t *testing.T, name string, states ...string) []ControllerEvent {
	t.Helper()
	track, at := NewStateTracker(), time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	var last []StateChange
	for i, s := range states {
		_, ch := track.Apply(ControllerState{TenantID: "t-p", IntegrationID: "int-ps", EntityKey: "16", StateKind: stateKindWANLink,
			CurrentState: s, DeviceID: "branch-1", PeerID: "hub-1", TunnelID: name, Time: at.Add(time.Duration(i) * time.Minute)})
		last = nil
		if ch != nil {
			last = []StateChange{*ch}
		}
	}
	return SDWANStateChangeEvents(Specs()["prisma_sdwan"], "t-p", "int-ps", last)
}

func TestPrismaALinkThatChanges(t *testing.T) {
	for _, c := range []struct {
		name, link, want string
		states           []string
	}{
		{"lost", prismaLinkName, "controller_tunnel_state high fault", []string{"up", "down"}},
		{"back", prismaLinkName, "controller_tunnel_state_clear info recovery", []string{"up", "down", "up"}},
		{"switched off", prismaLinkName, "bfd_admin_down info admin", []string{"up", "admin-down"}},
		{"switched on again", prismaLinkName, "controller_tunnel_state_clear info recovery", []string{"admin-down", "up"}},
		{"down when first seen: since when is not known", prismaLinkName, "", []string{"down"}},
		{"still down", prismaLinkName, "", []string{"up", "down", "down"}},
		{"lost, without its names", "", "controller_alarm high fault", []string{"up", "down"}},
		{"back, without its names", "", "controller_alarm_clear info recovery", []string{"down", "up"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			evs := change(t, c.link, c.states...)
			if c.want == "" {
				if len(evs) != 0 {
					t.Fatalf("an event: %+v", evs)
				}
				return
			}
			if len(evs) != 2 || evs[0].DeviceID != "hub-1" || evs[1].DeviceID != "branch-1" || evs[0].DedupeKey == evs[1].DedupeKey {
				t.Fatalf("not one event for each end: %+v", evs)
			}
			for _, e := range evs {
				if got := fmt.Sprint(e.NormalizedEventType, " ", e.Severity, " ", e.CorrelationHints["transition"]); got != c.want {
					t.Errorf("%q, want %q", got, c.want)
				}
				if e.TunnelID != c.link || (c.link != "") != (e.CorrelationHints["tunnel_scheme"] == stateKindWANLink) || e.Vendor != "paloalto" {
					t.Errorf("link %q, vendor %q, hints %v", e.TunnelID, e.Vendor, e.CorrelationHints)
				}
			}
		})
	}
}

// The controller speaks for both ends. Which of them is alive is what its other links show.
func TestPrismaTellsWhichEndIsAlive(t *testing.T) {
	pipe := NewPipeline(100)
	step := func(states ...string) []ControllerEvent {
		var links []string
		for i, st := range states {
			links = append(links, fmt.Sprintf(`{"path_id":"%d","status":%q,"source_site_name":"b%d","source_wan_network":"N","target_site_name":"hub","target_wan_network":"N","vpnlinks":["7%d"]}`, i+1, st, i%2+1, i))
		}
		raw := `{"sites":{"items":[]},"elements":{"items":[]},"topology":{"links":[` + strings.Join(links, ",") + `]}}`
		return SDWANStateChangeEvents(Specs()["prisma_sdwan"], "t-p", "int-ps", pipe.Route(prismaBatch(t, []byte(raw))).StateChanges)
	}
	works := func(evs []ControllerEvent) string {
		var out []string
		for _, e := range evs {
			out = append(out, e.DeviceID+"="+e.CorrelationHints[hintEndWorks])
		}
		return strings.Join(out, " ")
	}
	if first := step("up", "up", "up"); len(first) != 0 {
		t.Fatalf("a first sight is no change: %+v", first)
	}
	if got := works(step("down", "up", "up")); got != "hub=true b1=true" {
		t.Errorf("one of three links: %q", got)
	}
	if got := works(step("down", "up", "down")); got != "hub=true b1=" {
		t.Errorf("both links of b1: %q", got)
	}
	if got := works(step("down", "down", "down")); got != "hub= b2=" {
		t.Errorf("every link of the hub: %q", got)
	}
}

func TestPrismaDevices(t *testing.T) {
	b := prismaBatch(t, loadFixture(t, "prisma_sdwan/inventory.json"))
	if len(b.Devices) != 3 || b.Devices[0].SiteName != "branch-1" || b.Devices[0].Serial != "EXAMPLE-0001" || b.Devices[1].Reachable != "unreachable" {
		t.Fatalf("devices: %+v", b.Devices)
	}
	// The spare has no site: that it is off is no fault.
	if len(b.States) != 2 || b.States[0].CurrentState != "reachable" || b.States[1].DeviceID != "hub-1-ion" || b.States[1].CurrentState != "unreachable" {
		t.Errorf("states: %+v", b.States)
	}
}

func TestPrismaEvents(t *testing.T) {
	b := prismaBatch(t, loadFixture(t, "prisma_sdwan/events.json"))
	want := []string{
		"link_state_change branch-1-ion 1 high branch-1",
		"link_state_change_clear branch-1-ion 1 info branch-1",
		"controller_alarm branch-1  high branch-1",     // a lost link: the links tell it with its names
		"controller_alarm branch-1-ion  high branch-1", // a port without its name is no fault of the device
		"controller_alarm hub-1  warn hub-1",           // the site only in the reference
	}
	if len(b.Events) != len(want) {
		t.Fatalf("%d events, want %d", len(b.Events), len(want))
	}
	for i, e := range b.Events {
		if got := fmt.Sprintf("%s %s %s %s %s", e.NormalizedEventType, e.DeviceID, e.InterfaceName, e.Severity, e.SiteID); got != want[i] {
			t.Errorf("event %d: %q, want %q", i, got, want[i])
		}
	}
	if at := b.Events[0].EventTime.Format(time.RFC3339Nano); at != "2026-01-02T03:00:00.869Z" || b.Events[4].CorrelationHints["suppressed_by_vendor"] != "true" {
		t.Errorf("time %s, hints %v", at, b.Events[4].CorrelationHints)
	}
}

func TestPrismaAChangedFormIsAnError(t *testing.T) {
	for _, raw := range []string{`{}`, `{"error":"x"}`, `{"sites":{"items":[]}}`, `{"sites":{"items":[]},"elements":{}}`, `{"sites":{"items":[]},"elements":{"items":[]},"topology":{}}`, `[]`, `<html>`} {
		if b, err := (PrismaSDWANTransformer{}).Transform("t", "i", []byte(raw)); err == nil {
			t.Errorf("%s was read as %+v", raw, b)
		}
	}
	// An event that cannot be used does not take the others with it.
	raw := `{"sites":{"items":[]},"elements":{"items":[]},"events":[{"id":"1","code":"A","time":"yesterday"},{"id":"2","code":"SITE_CONNECTIVITY_DOWN","time":"2026-01-02T03:00:00Z","site_id":"77"}]}`
	b := prismaBatch(t, []byte(raw))
	if len(b.Events) != 1 || b.Events[0].DeviceID != "77" || b.Events[0].NormalizedEventType != "controller_alarm" {
		t.Errorf("events: %+v", b.Events)
	}
}

// prismaCloud answers as the published interface: no call is served before the profile was read with the
// token, and the events come in pages.
type prismaCloud struct {
	t       *testing.T
	tokens  int
	greeted map[string]bool
	asked   []map[string]any
	events  int
	calls   []string
}

func (p *prismaCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.calls = append(p.calls, r.Method+" "+r.URL.Path)
	if r.URL.Path == "/oauth2/access_token" {
		user, pass, ok := r.BasicAuth()
		if err := r.ParseForm(); err != nil || !ok || user != "client" || pass != "secret" || r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("scope") != "tsg_id:1000000001" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		p.tokens++
		_, _ = fmt.Fprintf(w, `{"access_token":"token-%d","token_type":"Bearer","expires_in":899}`, p.tokens) // discard: a test server
		return
	}
	token := r.Header.Get("Authorization")
	if r.Header.Get("x-panw-region") != "" {
		p.t.Error("the region header is an error on these calls")
	}
	if r.URL.Path == prismaProfilePath {
		p.greeted[token] = true
		_, _ = io.WriteString(w, `{}`) // discard: a test server
		return
	}
	if !p.greeted[token] {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var ask map[string]any
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&ask); err != nil {
			p.t.Errorf("%s: %v", r.URL.Path, err)
		}
		p.asked = append(p.asked, ask)
	}
	switch r.URL.Path {
	case prismaLinksPath:
		var all map[string]json.RawMessage
		if err := json.Unmarshal(loadFixture(p.t, "prisma_sdwan/links.json"), &all); err != nil {
			p.t.Error(err)
		}
		_, _ = w.Write(all["topology"]) // discard: a test server
	case prismaSitesPath:
		_, _ = io.WriteString(w, `{"items":[{"id":"1","name":"branch-1"}]}`) // discard: a test server
	case prismaDevicesPath:
		_, _ = io.WriteString(w, `{"items":[]}`) // discard: a test server
	case prismaEventsPath:
		from := 0
		if o, ok := ask["_offset"].(string); ok {
			if _, err := fmt.Sscanf(o, "2026-01-02T03:00:00Z#%d", &from); err != nil {
				p.t.Errorf("the offset was changed: %q", o)
			}
		}
		var items []string
		for i := from; i < min(from+prismaPageSize, p.events); i++ {
			items = append(items, fmt.Sprintf(`{"id":"e%d","code":"SITE_CONNECTIVITY_DEGRADED","time":"2026-01-02T03:00:00Z","site_id":"1"}`, i))
		}
		next := "null"
		if from+prismaPageSize < p.events {
			next = fmt.Sprintf(`"2026-01-02T03:00:00Z#%d"`, from+prismaPageSize)
		}
		_, _ = fmt.Fprintf(w, `{"items":[%s],"_offset":%s}`, strings.Join(items, ","), next) // discard: a test server
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func prismaRun(t *testing.T, cloud *prismaCloud, streams ...string) (RunResult, error) {
	t.Helper()
	cloud.t, cloud.greeted = t, map[string]bool{}
	srv := httptest.NewServer(cloud)
	t.Cleanup(srv.Close)
	conn := connector{spec: Specs()["prisma_sdwan"], auth: PrismaAuth{TokenURL: srv.URL + "/oauth2/access_token"}, poller: prismaPoller(), transformer: PrismaSDWANTransformer{}}
	cfg := IntegrationConfig{Tenant: "t-p", IntegrationID: "int-ps", BaseURL: srv.URL + "/", Streams: streams,
		Creds: Credentials{ClientID: "client", ClientSecret: "secret", Extra: map[string]string{"tsg_id": "1000000001"}}}
	res, _, err := RunPollSession(context.Background(), conn, cfg, srv.Client(), NewMemCheckpoints(), NewPipeline(100000), Session{})
	return res, err
}

func TestPrismaOneCycle(t *testing.T) {
	cloud := &prismaCloud{events: 250}
	res, err := prismaRun(t, cloud, Specs()["prisma_sdwan"].Streams...)
	if err != nil || len(res.Errors) != 0 {
		t.Fatalf("%v %v", err, res.Errors)
	}
	if len(res.Routed.Events) != 250 || len(res.Routed.States) != 4 || !res.Routed.DevicesComplete {
		t.Errorf("%d events, %d states, devices complete: %v", len(res.Routed.Events), len(res.Routed.States), res.Routed.DevicesComplete)
	}
	if cloud.tokens != 1 || cloud.asked[0]["type"] != "anynet" || cloud.asked[1]["time_type"] != "created" || len(cloud.asked) != 4 {
		t.Errorf("tokens %d, questions %v", cloud.tokens, cloud.asked)
	}
	for _, c := range cloud.calls { // nothing is ever changed on the controller
		if m, path, _ := strings.Cut(c, " "); m != http.MethodGet && !strings.HasSuffix(path, "/query") && path != prismaLinksPath && path != "/oauth2/access_token" {
			t.Errorf("a call that is no question: %s", c)
		}
	}
}

func TestPrismaAQuietCycleAsksForNoNames(t *testing.T) {
	cloud := &prismaCloud{}
	if res, err := prismaRun(t, cloud, "events"); err != nil || len(res.Errors) != 0 || len(cloud.calls) != 3 {
		t.Errorf("%v %v %v", err, res.Errors, cloud.calls)
	}
}

func TestPrismaMoreEventsThanOneCycleReads(t *testing.T) {
	cloud := &prismaCloud{events: prismaPageSize*prismaMaxPages + 1}
	res, err := prismaRun(t, cloud, "events")
	if err != nil || len(res.Routed.Events) != prismaPageSize*prismaMaxPages {
		t.Errorf("%v: %d events", err, len(res.Routed.Events))
	}
}

type noCalls struct{ t *testing.T }

func (n noCalls) Do(*http.Request) (*http.Response, error) {
	n.t.Error("a call was made")
	return nil, io.EOF
}

func TestPrismaSignInNeedsAllThree(t *testing.T) {
	for _, c := range []Credentials{{}, {ClientID: "c", ClientSecret: "s"}, {ClientID: "c", Extra: map[string]string{"tsg_id": "1000000001"}},
		{ClientID: "c", ClientSecret: "s", Extra: map[string]string{"tsg_id": "1 other:scope"}}} {
		if _, err := (PrismaAuth{}).Authenticate(context.Background(), "https://example.com", c, noCalls{t}); err == nil {
			t.Errorf("signed in with %d fields", len(c.Extra))
		}
	}
	if _, err := prismaRun(t, &prismaCloud{}, "links"); err != nil {
		t.Error(err)
	}
}
