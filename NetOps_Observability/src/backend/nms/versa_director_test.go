// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func versaBatch(t *testing.T, raw string) Batch {
	t.Helper()
	b, err := VersaDirectorTransformer{}.Transform("t-e", "int-vd", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func oneVersaAlarm(t *testing.T, fields string) Batch {
	t.Helper()
	return versaBatch(t, `{"List":{"value":[{"deviceName":"hub-1","org":"tenant-a","lastStatusChangeTimeStamp":1767322800000,`+fields+`}]}}`)
}

func TestVersaDirectorAlarms(t *testing.T) {
	b := versaBatch(t, string(loadFixture(t, "versa_director/alarms.json")))
	type row struct{ kind, device, about, severity string }
	want := []row{
		{"controller_tunnel_state", "branch-1", "branch-1/WAN1|hub-1/Internet", "crit"},
		{"controller_tunnel_state", "hub-1", "branch-1/WAN1|hub-1/Internet", "crit"}, // the other end, the same path
		{"controller_tunnel_state_clear", "branch-2", "branch-2/WAN1|hub-1/Internet", "info"},
		{"controller_control_connection_loss", "branch-3", "controller-1", "crit"}, // told by the controller
		{"link_state_change", "hub-1", "vni-0/0", "high"},
		{"bgp_adjacency_change_clear", "hub-1", "10.0.192.2", "info"},
		{"controller_alarm", "hub-1", "", "high"}, // poor quality is not a lost path
		// the last alarm is the tunnel of a person and makes no event
	}
	if len(b.Events) != len(want) {
		t.Fatalf("%d events, want %d", len(b.Events), len(want))
	}
	for i, e := range b.Events {
		got := row{e.NormalizedEventType, e.DeviceID, e.TunnelID + e.PeerID + e.InterfaceName, e.Severity}
		if got != want[i] {
			t.Errorf("alarm %d: %+v, want %+v", i, got, want[i])
		}
		if e.TenantID != "t-e" || e.EventTime.UnixMilli() < 1767322800000 {
			t.Errorf("alarm %d: tenant %q at %v", i, e.TenantID, e.EventTime)
		}
	}
	if len(b.States) != 3 || b.States[0].CurrentState != "down" || b.States[2].CurrentState != "up" {
		t.Errorf("states: %+v", b.States)
	}
	if all, err := json.Marshal(b); err != nil || strings.Contains(string(all), "user-a") {
		t.Errorf("the name of a person left the connector (%v)", err)
	}
}

// The name of the alarm says "down" in a recovery too, so it proves nothing.
func TestVersaDirectorTellsARecovery(t *testing.T) {
	const path = `"type":"sdwan-datapath-down","lastAlarmText":"Datapath from hub-1/C1 to branch-1/wan1 for fwdClass fc_ef is %s"`
	for name, c := range map[string]struct{ fields, kind string }{
		"the text says up": {fmt.Sprintf(path, "up "), "controller_tunnel_state_clear"},
		"the text says down, and a severity says cleared": {
			fmt.Sprintf(path, "down") + `,"lastPerceivedSeverity":"cleared"`, "controller_tunnel_state"},
		"a branch that came back":           {`"type":"sdwan-branch-connect","object":"branch-1"`, "controller_control_connection_loss_clear"},
		"a branch that is lost":             {`"type":"sdwan-branch-disconnect","object":"branch-1"`, "controller_control_connection_loss"},
		"no word, the flag as text":         {`"type":"sdwan-branch-disconnect","object":"branch-1","isCleared":"true"`, "controller_control_connection_loss_clear"},
		"no word, the flag":                 {`"type":"sdwan-branch-disconnect","object":"branch-1","isCleared":true`, "controller_control_connection_loss_clear"},
		"a listed type that names no path":  {`"type":"sdwan-datapath-down","lastAlarmText":"other words"`, "controller_alarm"},
		"a listed type that names no peer":  {`"type":"sdwan-branch-disconnect"`, "controller_alarm"},
		"a type that is not in the table":   {`"type":"nexthop-down","lastAlarmText":"Nexthop 192.0.2.1/VR is down."`, "controller_alarm"},
		"the old assumed name of the alarm": {`"type":"sdwanTunnelDown"`, "controller_alarm"},
	} {
		b := oneVersaAlarm(t, c.fields)
		if len(b.Events) != 1 || b.Events[0].NormalizedEventType != c.kind {
			t.Errorf("%s: %+v, want %s", name, b.Events, c.kind)
		}
	}
}

func TestVersaDirectorReadsAnAlarmOnce(t *testing.T) {
	raw := string(loadFixture(t, "versa_director/alarms.json"))
	seen := NewSeenSet(100)
	if first := seen.DedupeEvents(versaBatch(t, raw).Events); len(first) != 7 {
		t.Fatalf("first read: %d events", len(first))
	}
	if again := seen.DedupeEvents(versaBatch(t, raw).Events); len(again) != 0 {
		t.Errorf("the same list again made %d events", len(again))
	}
	later := strings.Replace(raw, "1767322800000", "1767326400000", 1)
	if more := seen.DedupeEvents(versaBatch(t, later).Events); len(more) != 1 {
		t.Errorf("one alarm changed and %d events came", len(more))
	}
}

// §3a: the organization that the reply names decides nothing.
func TestVersaDirectorTenantIsThatOfTheIntegration(t *testing.T) {
	b := oneVersaAlarm(t, `"org":"another-tenant","tenant_id":"another-tenant","type":"interface-down","lastAlarmText":"Interface vni-0/0 is down"`)
	if len(b.Events) != 1 || b.Events[0].TenantID != "t-e" || b.Events[0].IntegrationID != "int-vd" {
		t.Errorf("%+v", b.Events)
	}
}

func TestVersaDirectorAppliances(t *testing.T) {
	b := versaBatch(t, string(loadFixture(t, "versa_director/appliances.json")))
	if len(b.Devices) != 3 || len(b.States) != 3 || len(b.Events) != 0 {
		t.Fatalf("%d devices, %d states, %d events", len(b.Devices), len(b.States), len(b.Events))
	}
	controller, branch := b.Devices[0], b.Devices[2]
	if controller.Role != RoleController || !controller.Managed || controller.Model != "" || controller.Serial != "" {
		t.Errorf("controller: %+v", controller)
	}
	if branch.Key != "branch-3" || branch.Role != RoleEdge || branch.OSVersion != "22.1.4-GA" || branch.Serial != "SN0003" ||
		branch.MgmtAddr != "192.0.2.13" || branch.Reachable != "unreachable" {
		t.Errorf("branch: %+v", branch)
	}
	for _, d := range b.Devices {
		if _, ok := ValidateControllerDevice(d); !ok {
			t.Errorf("%s is not a device that the inventory takes", d.Key)
		}
	}
	if b.States[2].StateKind != "reachability" || b.States[2].CurrentState != "unreachable" {
		t.Errorf("state: %+v", b.States[2])
	}
	if odd := versaBatch(t, `{"versanms.ApplianceStatusResult":{"appliances":{"name":"a","ping-status":"NEW-WORD"}}}`); len(odd.Devices) != 1 || len(odd.States) != 0 {
		t.Errorf("an unknown word became a state: %+v", odd)
	}
}

func TestVersaDirectorReplies(t *testing.T) {
	for name, raw := range map[string]string{
		"no alarm":           `{"List":{"value":[]}}`,
		"no alarm, no value": `{"List":{}}`,
		"no alarm, as text":  `{"List":""}`,
		"no alarm, null":     `{"List":{"value":null}}`,
	} {
		if b := versaBatch(t, raw); len(b.Events) != 0 || b.Devices != nil {
			t.Errorf("%s: %+v", name, b)
		}
	}
	one := versaBatch(t, `{"List":{"value":{"deviceName":"hub-1","type":"interface-down","lastAlarmText":"Interface vni-0/0 is down"}}}`)
	if len(one.Events) != 1 {
		t.Errorf("one alarm that is not in a list: %+v", one)
	}
	for name, raw := range map[string]string{
		"another format": `{"alarms":[{"type":"interface-down"}]}`, "a page of the web server": `<html>`,
		"a list in place of the envelope": `{"List":[{"type":"interface-down"}]}`, "wrong rows": `{"List":{"value":[1]}}`,
	} {
		if _, err := (VersaDirectorTransformer{}).Transform("t-e", "int-vd", []byte(raw)); err == nil {
			t.Errorf("%s was read as an empty answer", name)
		}
	}
}

func TestVersaDirectorAuth(t *testing.T) {
	var got map[string]string
	reply, code := "", http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = map[string]string{}
		if r.Method != http.MethodPost || r.URL.Path != "/auth/token" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s %s %s", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.WriteHeader(code)
		if _, err := w.Write([]byte(reply)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	creds := Credentials{Username: "u", Password: "p", ClientID: "c", ClientSecret: "s"}
	login := func(c Credentials) (Session, error) {
		return VersaDirectorAuth{}.Authenticate(context.Background(), srv.URL+"/", c, srv.Client())
	}

	for name, r := range map[string]string{
		"published":   `{"tokenDetails":{"accessToken":"tok","expiresIn":"898","tokenType":"Bearer"},"userDetails":{"name":"u"}}`,
		"flat format": `{"access_token":"tok","token_type":"Bearer","expires_in":898}`,
	} {
		reply = r
		s, err := login(creds)
		if err != nil || s.Header.Get("Authorization") != "Bearer tok" {
			t.Fatalf("%s: %v %v", name, s.Header, err)
		}
		if left := time.Until(s.ExpiresAt); left < 14*time.Minute || left > 15*time.Minute {
			t.Errorf("%s: the token lives %v", name, left)
		}
	}
	want := map[string]string{"grant_type": "password", "client_id": "c", "client_secret": "s", "username": "u", "password": "p"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the request has the wrong fields")
	}

	if s, err := login(Credentials{Username: "u", Password: "p"}); err != nil || !strings.HasPrefix(s.Header.Get("Authorization"), "Basic ") {
		t.Errorf("a user without a client: %v", err)
	}
	if _, err := login(Credentials{ClientID: "c", ClientSecret: "s"}); err == nil {
		t.Error("a client without a user cannot sign in, and nothing said so")
	}
	reply = `{"tokenDetails":{}}`
	if _, err := login(creds); err == nil {
		t.Error("a reply without a token was taken")
	}
	reply, code = `{"error":"invalid_grant"}`, http.StatusUnauthorized
	if _, err := login(creds); err == nil || strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("a refused sign-in: %v", err)
	}
}

func TestVersaDirectorPollReadsEveryPage(t *testing.T) {
	var asked []string
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.String())
		if fail && len(asked) == 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body := `{"versanms.ApplianceStatusResult":{"totalCount":5200,"appliances":[]}}`
		if r.URL.Path == versaAlarmsPath {
			body = `{"List":{"value":[]}}`
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	poll := func(stream string) ([][]byte, error) {
		asked = nil
		pages, _, err := versaDirectorPoller().Poll(context.Background(), PollInput{Base: srv.URL, Stream: stream, Do: srv.Client()})
		return pages, err
	}
	if pages, err := poll("appliances"); err != nil || len(pages) != 3 || asked[2] != "/vnms/appliance/appliance?offset=5000&limit=2500" {
		t.Errorf("%d pages, %v, %v", len(pages), asked, err)
	}
	if pages, err := poll("alarms"); err != nil || len(pages) != 1 || asked[0] != "/vnms/fault/alarms" {
		t.Errorf("%d pages, %v, %v", len(pages), asked, err)
	}
	if _, err := poll("tunnels"); err == nil {
		t.Error("a stream without an address was polled")
	}
	fail = true
	if pages, err := poll("appliances"); err == nil || pages != nil {
		t.Errorf("a part of the list was handed on as the whole: %d pages, %v", len(pages), err)
	}
}
