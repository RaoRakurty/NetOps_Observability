// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Rows trimmed from a live 20.6.1 (2026-10-18), values kept.

func TestVManageQoSAggregation(t *testing.T) {
	raw := `{"data":[
	 {"entry_time":1792336200000,"count":2,"vdevice_name":"10.255.255.100","interface":"ge0/0","queue_name":"Queue0","queued_pkts":7,"drop_in_kbps":1.5,"red_drop_pkts":0,"drop_in_pps":2,"tail_drop_pkts":120,"tx_bytes_in_kbps":800},
	 {"entry_time":1792336200000,"count":2,"vdevice_name":"10.255.255.100","interface":"ge0/0","queue_name":"","tx_bytes_in_kbps":1},
	 {"entry_time":1792336200000,"count":2,"vdevice_name":"not-an-ip","interface":"ge0/0","queue_name":"Queue1","tx_bytes_in_kbps":1}]}`
	b, err := VManageAutoTransformer{}.TransformStream("t1", "i1", "qos", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	by := metricsByName(b)
	if len(b.Metrics) != 6 {
		t.Fatalf("%d metrics — want 6 from the one valid queue row", len(b.Metrics))
	}
	m := by["controller_metric_qos_tx_bps"][0]
	if m.Value != 800000 || m.Tags["queue"] != "Queue0" || m.Tags["interface"] != "ge0/0" || m.Tags["device"] != "10.255.255.100" {
		t.Fatalf("%+v", m)
	}
	if by["controller_metric_qos_drop_bps"][0].Value != 1500 || !near(by["controller_metric_qos_tail_drops_per_sec"][0].Value, 0.2) ||
		by["controller_metric_qos_queue_depth_pkts"][0].Value != 7 {
		t.Fatal("drops / depth")
	}
}

func TestVManageHardwareHealth(t *testing.T) {
	raw := `{"data":[
	 {"device-model":"vedge-cloud","system-ip":"10.255.255.51","host-name":"vEdge-51","site-id":"50","hardwareState":"normal","lastupdated":1792296433015},
	 {"system-ip":"10.255.255.52","hardwareState":"Error"},
	 {"system-ip":"10.255.255.53","hardwareState":"unknown"},
	 {"system-ip":"","hardwareState":"error"}]}`
	b, err := VManageAutoTransformer{}.TransformStream("t1", "i1", "hardware", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.States) != 2 || b.States[0].CurrentState != "normal" || b.States[1].CurrentState != "error" || b.States[0].SiteID != "50" {
		t.Fatalf("%+v", b.States)
	}
	// A transition into error is a fault event; into warning a minor one.
	rec := StateRecord{StateKind: "hardware_health", EntityKey: "10.255.255.52", DeviceID: "10.255.255.52", LastSeen: time.Unix(1, 0)}
	evs := SDWANStateChangeEvents(Specs()["vmanage"], "t1", "i1", []StateChange{{Record: rec, From: "normal", To: "error"}, {Record: rec, From: "normal", To: "warning"}})
	if len(evs) != 2 || evs[0].Severity != "high" || evs[0].EvidenceRole != RoleDiscriminating || evs[1].Severity != "warn" {
		t.Fatalf("%+v", evs)
	}
}

func TestVManageAuditLog(t *testing.T) {
	raw := `{"data":[
	 {"logid":"a1","entry_time":1792296264537,"logmodule":"template","logfeature":"template-device-config","loguser":"admin","logmessage":"Template vEdge-50-DT successfully attached to device 10.255.255.51","logdeviceid":"10.255.255.51"},
	 {"logid":"a2","entry_time":1792296259723,"logmodule":"template","logmessage":"Completed template push to device.","logdeviceid":"vedge-4c353382-ddc5"},
	 {"logid":"a3","entry_time":1792296179404,"logmodule":"template","logmessage":"Template VEdge-VPN200 edited","logdeviceid":null},
	 {"logid":"a4","entry_time":1792340077517,"logmodule":"user","loguser":"admin","logmessage":"Authentication succeeded for admin","logdeviceid":"10.255.255.1"},
	 {"logid":"a5","entry_time":1792340077518,"logmodule":"user","loguser":"bob","logmessage":"Authentication failed for bob","logdeviceid":"10.255.255.1"},
	 {"logid":"","logmodule":"vsmart-policy","logmessage":"x","logdeviceid":"10.255.255.2"}]}`
	b, err := VManageAutoTransformer{}.TransformStream("t1", "i1", "audit", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 2 {
		t.Fatalf("%d events — want the device change and the failed login: %+v", len(b.Events), b.Events)
	}
	c, f := b.Events[0], b.Events[1]
	if c.NormalizedEventType != "controller_policy_change" || c.DeviceID != "10.255.255.51" || c.EventID != "audit:a1" || c.CorrelationHints["user"] != "admin" {
		t.Fatalf("change %+v", c)
	}
	// Tracker 532 b: a failed login is a SECURITY signal (owner rule 2026-12-02 /
	// 12-05), never a controller_alarm the engine could window.
	if f.NormalizedEventType != kindSecurityLoginFailure || f.Severity != "warn" || f.DeviceID != "10.255.255.1" ||
		f.EvidenceRole != RoleSupporting || f.CorrelationHints["significance"] != "security" {
		t.Fatalf("failed login %+v", f)
	}
	if c.DedupeKey == "" || c.DedupeKey == f.DedupeKey {
		t.Fatal("dedupe keys")
	}
}

// TestVManageAuditOnlyKeyedModulesAreChanges (tracker 532 f): only a module on
// vmanageAuditChangeModules is a policy CHANGE. Every other module's entry —
// `vmanage-root-ca` (the module named in tracker 532), a certificate action, a
// module a release adds — is controller_activity: logged, never "what changed".
//
// DOC-CLAIMED, not recorded: the lab's audit log held only `user` entries when
// it was captured (testdata/vmanage_20.6/auditlog.json), and Cisco documents
// `logmodule` as a free string. `template` is the module the E5b connector was
// written against; the rows below are constructed in the recorded field set.
func TestVManageAuditOnlyKeyedModulesAreChanges(t *testing.T) {
	raw := `{"data":[
	 {"logid":"m1","entry_time":1792296264537,"logmodule":"template","logfeature":"template-device-config","loguser":"admin","logmessage":"Template vEdge-50-DT successfully attached to device 10.255.255.51","logdeviceid":"10.255.255.51"},
	 {"logid":"m2","entry_time":1792296264538,"logmodule":"vmanage-root-ca","logfeature":"vmanage-root-ca","loguser":"admin","logmessage":"x","logdeviceid":"10.255.255.1"},
	 {"logid":"m3","entry_time":1792296264539,"logmodule":"Some-Future-Module","loguser":"admin","logmessage":"x","logdeviceid":"10.255.255.51"}]}`
	b, err := VManageAutoTransformer{}.TransformStream("t1", "i1", "audit", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 3 {
		t.Fatalf("want 3 events, got %d", len(b.Events))
	}
	want := []struct{ kind, role, sig string }{
		{"controller_policy_change", string(RoleDiscriminating), ""},
		{kindControllerActivity, string(RoleSupporting), "activity"},
		{kindControllerActivity, string(RoleSupporting), "activity"},
	}
	for i, w := range want {
		e := b.Events[i]
		if e.NormalizedEventType != w.kind || string(e.EvidenceRole) != w.role || e.Severity != "info" ||
			e.CorrelationHints["significance"] != w.sig {
			t.Errorf("entry %d (%s) → %s/%s/%s sig=%q, want %s/%s/info sig=%q", i, e.CorrelationHints["audit_module"],
				e.NormalizedEventType, e.EvidenceRole, e.Severity, e.CorrelationHints["significance"], w.kind, w.role, w.sig)
		}
	}
}

// E5b: the recorded 20.6 audit log. Logins and session timeouts change
// nothing, so they never become change evidence; and the payload's own
// `tenant` ("default" — vManage's tenancy, not ours) is never read: anything
// the transform emits carries the integration's tenant (§3a).
func TestVManageAuditLogRecorded206(t *testing.T) {
	raw, err := os.ReadFile("testdata/vmanage_20.6/auditlog.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := VManageAutoTransformer{}.TransformStream("t_retail", "i1", "audit", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 0 {
		t.Fatalf("a login and a session timeout are not changes: %+v", b.Events)
	}
	// The same shape, made a change: still the integration's tenant.
	changed := strings.Replace(string(raw), `"logmodule": "user"`, `"logmodule": "template"`, 1)
	b, err = VManageAutoTransformer{}.TransformStream("t_retail", "i1", "audit", []byte(changed))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Events) != 1 {
		t.Fatalf("want the one change, got %d: %+v", len(b.Events), b.Events)
	}
	if e := b.Events[0]; e.TenantID != "t_retail" || e.NormalizedEventType != "controller_policy_change" || e.DeviceID != "10.255.255.1" {
		t.Fatalf("change %+v — tenant must be the integration's, never the payload's", e)
	}
}
