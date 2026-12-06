// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package gnmitargets

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/vendorprofile"
	"netops/backend/models"
)

func dev(id, addr, vendor, os string, labels map[string]string) models.Device {
	l := map[string]string{LabelGNMI: "true"}
	for k, v := range labels {
		l[k] = v
	}
	return models.Device{ID: id, Name: "name-of-" + id, Address: addr, Vendor: vendor, OS: os,
		Labels: l, Monitored: true, TenantID: "t1"}
}

var on = Policy{Enabled: true}

// The shipped vendor data, not a fake: the binding the product actually runs.
func registry(t *testing.T) Resolver {
	t.Helper()
	return vendorprofile.Default()
}

func TestTargetsComeFromLabelledInventoryDevicesUnderTheirID(t *testing.T) {
	devs := []models.Device{
		dev("srl-a1", "192.0.2.11", "nokia", "SR Linux", nil),
		dev("eos-b2", "192.0.2.21:161", "Arista Networks", "", nil),               // SNMP port dropped
		{ID: "plain-1", Address: "192.0.2.30", Vendor: "arista", Monitored: true}, // not labelled
	}
	r := Build(devs, registry(t), on)
	if got := r.IDs(); !reflect.DeepEqual(got, []string{"eos-b2", "srl-a1"}) {
		t.Fatalf("targets = %v, want the two labelled devices by id", got)
	}
	srl := r.Targets["srl-a1"]
	if srl.Address != "192.0.2.11:57400" || srl.Password != "$GNMI_SRLINUX_PASSWORD" {
		t.Fatalf("SR Linux target = %+v", srl)
	}
	if !reflect.DeepEqual(srl.Subscriptions, []string{"srl-interfaces", "srl-cpu", "srl-bgp", "srl-isis", "srl-isis-db", "srl-isis-timers"}) {
		t.Fatalf("SR Linux subscriptions = %v", srl.Subscriptions)
	}
	eos := r.Targets["eos-b2"]
	if eos.Address != "192.0.2.21:6030" || eos.Password != "$GNMI_EOS_PASSWORD" ||
		!reflect.DeepEqual(eos.Subscriptions, []string{"oc-interfaces", "oc-cpu", "oc-bgp"}) {
		t.Fatalf("EOS target = %+v (no OS label: arista has one gNMI-bound platform)", eos)
	}
	if srl.SkipVerify || srl.Insecure || eos.SkipVerify || eos.Insecure {
		t.Fatal("the default transport is verified TLS")
	}
}

func TestEverySkipIsCountedWithItsReason(t *testing.T) {
	notCollected := dev("ctl-1", "192.0.2.40", "arista", "", nil)
	devs := []models.Device{
		notCollected,
		func() models.Device {
			d := dev("over-cap", "192.0.2.41", "arista", "", nil)
			d.Monitored = false
			return d
		}(),
		dev("noaddr", "", "arista", "", nil),
		dev("bad id", "192.0.2.42", "arista", "", nil),
		dev("evil-addr", "${GNMIC_SECRET}.example", "arista", "", nil),
		dev("sros-1", "192.0.2.43", "nokia", "SR OS", nil), // no shipped subscription set
		dev("nokia-noos", "192.0.2.44", "nokia", "", nil),  // nokia: SR OS or SR Linux? never guessed
		dev("unknown-v", "192.0.2.45", "acme", "", nil),    // vendor nobody knows
		dev("port-x", "192.0.2.46", "arista", "", map[string]string{LabelPort: "70000"}),
		dev("tls-x", "192.0.2.47", "arista", "", map[string]string{LabelTLS: "maybe"}),
		dev("tls-sv", "192.0.2.48", "arista", "", map[string]string{LabelTLS: "skip-verify"}),
		dev("dup", "192.0.2.49", "arista", "", nil),
		dev("dup", "192.0.2.50", "arista", "", nil),
	}
	pol := Policy{Enabled: true, Collected: func(d models.Device) bool { return d.ID != "ctl-1" }}
	r := Build(devs, registry(t), pol)
	if len(r.Targets) != 0 {
		t.Fatalf("no device here may become a target, got %v", r.IDs())
	}
	want := map[string]int{
		SkipNotCollected: 1, SkipNotMonitored: 1, SkipNoAddress: 1, SkipBadIdentity: 1,
		SkipBadAddress: 1, SkipNoPlatform: 3, SkipBadPort: 1, SkipBadTLS: 1,
		SkipInsecureRefused: 1, SkipDuplicateID: 2,
	}
	if !reflect.DeepEqual(r.Skipped, want) {
		t.Fatalf("skipped = %v, want %v", r.Skipped, want)
	}
}

func TestInsecureTransportOnlyWhenThePlatformAllowsIt(t *testing.T) {
	devs := []models.Device{
		dev("a", "192.0.2.1", "arista", "", map[string]string{LabelTLS: "insecure"}),
		dev("b", "192.0.2.2", "nokia", "SR Linux", map[string]string{LabelTLS: "Skip-Verify", LabelPort: "50051"}),
	}
	r := Build(devs, registry(t), Policy{Enabled: true, AllowInsecure: true})
	if !r.Targets["a"].Insecure || r.Targets["a"].SkipVerify {
		t.Fatalf("a = %+v, want plaintext", r.Targets["a"])
	}
	if b := r.Targets["b"]; !b.SkipVerify || b.Insecure || b.Address != "192.0.2.2:50051" {
		t.Fatalf("b = %+v, want skip-verify on the labelled port", b)
	}
	if r2 := Build(devs, registry(t), on); len(r2.Targets) != 0 || r2.Skipped[SkipInsecureRefused] != 2 {
		t.Fatalf("without GNMI_ALLOW_INSECURE both are refused, got %v / %v", r2.IDs(), r2.Skipped)
	}
}

func TestCollectionOffServesAnEmptyList(t *testing.T) {
	r := Build([]models.Device{dev("a", "192.0.2.1", "arista", "", nil)}, registry(t), Policy{})
	if len(r.Targets) != 0 || r.Skipped[SkipCollectionOff] != 1 {
		t.Fatalf("collection off: %v / %v", r.IDs(), r.Skipped)
	}
}

func TestBuildIsOrderIndependent(t *testing.T) {
	a := []models.Device{
		dev("x", "192.0.2.1", "arista", "", nil),
		dev("y", "2001:db8::7", "nokia", "SR Linux", nil),
		dev("z", "router-z.example.net", "arista", "", nil),
	}
	b := []models.Device{a[2], a[0], a[1]}
	ra, rb := Build(a, registry(t), on), Build(b, registry(t), on)
	ja, _ := Render(ra.Targets)
	jb, _ := Render(rb.Targets)
	if !bytes.Equal(ja, jb) {
		t.Fatalf("render depends on input order:\n%s\n%s", ja, jb)
	}
	if ra.Targets["y"].Address != "[2001:db8::7]:57400" || ra.Targets["z"].Address != "router-z.example.net:6030" {
		t.Fatalf("addresses: %+v", ra.Targets)
	}
}

// §3a: the list is platform-global, but each device keeps its own id, so the
// series it produces are owned by that id alone — two tenants' same-NAMED
// devices are two targets, and neither tenant's name is ever a target name.
func TestTwoTenantsSameNamedDevicesStayTwoTargetsByID(t *testing.T) {
	a := dev("dev-tenant-a", "192.0.2.1", "arista", "", nil)
	b := dev("dev-tenant-b", "192.0.2.2", "arista", "", nil)
	a.Name, a.TenantID = "core-1", "tenant-a"
	b.Name, b.TenantID = "core-1", "tenant-b"
	r := Build([]models.Device{a, b}, registry(t), on)
	if got := r.IDs(); !reflect.DeepEqual(got, []string{"dev-tenant-a", "dev-tenant-b"}) {
		t.Fatalf("targets = %v", got)
	}
	out, err := Render(r.Targets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "core-1") {
		t.Fatal("a tenant-chosen device name reached the target file")
	}
}

func TestHostileInventoryStringsNeverReachTheFile(t *testing.T) {
	hostile := []string{"$HOME", "${GNMIC_X}", "a b", "a,b", "a\"b", "a\nb", "ünï.example", "-lead.example", "a..b"}
	var devs []models.Device
	for i, h := range hostile {
		devs = append(devs, dev("ok-"+string(rune('a'+i)), h, "arista", "", nil))
		if h != "a..b" { // a valid (if odd) id; as an address it is refused above
			devs = append(devs, dev(h, "192.0.2.9", "arista", "", nil))
		}
	}
	r := Build(devs, registry(t), on)
	if len(r.Targets) != 0 {
		t.Fatalf("hostile strings became targets: %v", r.IDs())
	}
	out, err := Render(r.Targets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(out), "$\"") && string(out) != "{}\n" {
		t.Fatalf("file carries a hostile byte: %s", out)
	}
}

func TestRenderRefusesAStrayDollar(t *testing.T) {
	_, err := Render(map[string]Target{"a": {Address: "$x:1", Password: "$GNMI_EOS_PASSWORD", Subscriptions: []string{"oc-bgp"}}})
	if err == nil {
		t.Fatal("a second '$' in one target must refuse the write")
	}
}

func TestWriteFileIsAtomicReadableAndOnlyOnChange(t *testing.T) {
	dir := t.TempDir()
	r := Build([]models.Device{dev("a", "192.0.2.1", "arista", "", nil)}, registry(t), on)
	changed, err := WriteFile(dir, r.Targets)
	if err != nil || !changed {
		t.Fatalf("first write: changed=%v err=%v", changed, err)
	}
	st, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v: gnmic runs as another uid and must read it", st.Mode().Perm())
	}
	if changed, err = WriteFile(dir, r.Targets); err != nil || changed {
		t.Fatalf("identical rewrite: changed=%v err=%v", changed, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("the file must be the JSON map gnmic's file loader reads: %v", err)
	}
	if back["a"]["address"] != "192.0.2.1:6030" || back["a"]["password"] != "$GNMI_EOS_PASSWORD" {
		t.Fatalf("file content = %v", back)
	}
	if _, ok := back["a"]["skip-verify"]; ok {
		t.Fatal("a verified-TLS target must not carry skip-verify at all")
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".gnmic_targets-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
	// An empty inventory is an empty list (gnmic removes every target), not a
	// missing file.
	if changed, err = WriteFile(dir, nil); err != nil || !changed {
		t.Fatalf("empty write: changed=%v err=%v", changed, err)
	}
	if b, _ = os.ReadFile(filepath.Join(dir, FileName)); string(b) != "{}\n" {
		t.Fatalf("empty list = %q", b)
	}
}

func TestPublishedExposesIDsAndEverySkipReason(t *testing.T) {
	var p Published
	if p.IDs() != nil {
		t.Fatal("nothing published: nil, so the collector checks nothing")
	}
	r := Build([]models.Device{
		dev("b", "192.0.2.2", "arista", "", nil),
		dev("a", "192.0.2.1", "arista", "", nil),
		dev("c", "", "arista", "", nil),
	}, registry(t), on)
	p.Set(r, time.Unix(1700000000, 0))
	p.Failed()
	if got := p.IDs(); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("ids = %v", got)
	}
	var buf bytes.Buffer
	if err := p.WriteProm(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"netops_gnmi_targets 2\n",
		`netops_gnmi_targets_skipped{reason="no_address"} 1` + "\n",
		`netops_gnmi_targets_skipped{reason="no_platform_binding"} 0` + "\n",
		"netops_gnmi_targets_published_timestamp_seconds 1700000000\n",
		"netops_gnmi_targets_write_errors_total 1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition lacks %q:\n%s", want, out)
		}
	}
	for _, reason := range SkipReasons {
		if !strings.Contains(out, `reason="`+reason+`"`) {
			t.Errorf("reason %q missing from the exposition", reason)
		}
	}
}
