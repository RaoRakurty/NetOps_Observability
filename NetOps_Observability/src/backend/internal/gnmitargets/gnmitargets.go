// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package gnmitargets builds the gnmic target list from the device inventory
// (tracker 526).
//
// Before it, deployment/docker/gnmic/gnmic.yaml (and its Helm copy) carried
// seven literal 172.40.40.x lab addresses: every install redialled them every
// 10 s and nothing reported that none answered. Now the api writes the list —
// one target per inventory device labelled `gnmi: "true"` — into the shared
// enrichment directory, the same plane device_tenant.csv travels, and gnmic's
// file loader re-reads it. The target NAME is the inventory device id: gnmic
// stamps it as `source`, the canonical lane renames that to `device`, and every
// tenant filter and the correlation engine's registry key on the id.
//
// What a target subscribes to, and on which port, is vendor data
// (vendorprofile GNMITelemetry): nothing here names a vendor or an address.
//
// Zero trust (§3): every inventory string that reaches the file is
// validated — gnmic expands `$NAME` references in loaded targets (expand-env),
// so an id or address carrying `$` would make gnmic disclose its own
// environment to a resolver. The only `$` in the file is the password
// reference this package constructs from a validated profile variable name, so
// a device credential never leaves gnmic's environment.
package gnmitargets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"netops/backend/internal/vendorprofile"
	"netops/backend/models"
)

// FileName is the target file gnmic's file loader reads from the enrichment
// directory (compose: data/api/enrichment, mounted read-only at
// /app/enrichment; helm: the shared volume's enrichment subPath).
const FileName = "gnmic_targets.json"

// Device labels an operator sets on an inventory row.
const (
	// LabelGNMI marks a device that has gNMI telemetry; the same label makes the
	// SNMP poller yield the gNMI-owned families on it (collectors.Target).
	LabelGNMI = "gnmi"
	// LabelPort overrides the platform's default gNMI port.
	LabelPort = "gnmi_port"
	// LabelTLS is the device's gNMI transport: "" / "verify" (TLS, certificate
	// verified — the default), "skip-verify" (TLS, certificate not verified) or
	// "insecure" (plaintext). The last two are honoured only when the platform
	// permits it (GNMI_ALLOW_INSECURE, the DEV-001 rule in internal/secprofile).
	LabelTLS = "gnmi_tls"
)

// Skip reasons — a closed set, each one counted and exported, never silent.
const (
	SkipNotCollected    = "not_collected"        // a controller-relayed device: no direct transport
	SkipNotMonitored    = "not_monitored"        // past the licence ceiling
	SkipNoAddress       = "no_address"           // nothing to dial
	SkipBadIdentity     = "bad_identity"         // the id cannot be a gnmic target name safely
	SkipBadAddress      = "bad_address"          // the address is not an IP or host name
	SkipNoPlatform      = "no_platform_binding"  // the vendor/OS has no shipped gNMI subscription set
	SkipBadPort         = "bad_port"             // gnmi_port is not a TCP port
	SkipBadTLS          = "bad_tls_label"        // gnmi_tls is not one of the three words
	SkipInsecureRefused = "insecure_not_allowed" // skip-verify / insecure without GNMI_ALLOW_INSECURE
	SkipDuplicateID     = "duplicate_id"         // two rows with one id: neither is guessed at
	SkipCollectionOff   = "collection_disabled"  // ENABLE_GNMI_COLLECTION is off
	SkipOverCap         = "over_target_cap"      // past MaxTargets
)

const (
	// MaxTargets bounds the list (§9: everything bounded).
	MaxTargets        = 10000
	maxIdentityLen    = 128
	maxHostLen        = 253
	targetFileMode    = 0o644
	targetDirMode     = 0o755
	passwordRefPrefix = "$"
	tlsVerify         = "verify"
	tlsSkipVerify     = "skip-verify"
	tlsInsecure       = "insecure"
	logPrefix         = "gnmitargets: "
)

// SkipReasons is every reason Build can count, in a fixed order (the metric
// exposes each, zero included, so a dashboard and a rule see a stable set).
var SkipReasons = []string{
	SkipNotCollected, SkipNotMonitored, SkipNoAddress, SkipBadIdentity, SkipBadAddress,
	SkipNoPlatform, SkipBadPort, SkipBadTLS, SkipInsecureRefused, SkipDuplicateID,
	SkipCollectionOff, SkipOverCap,
}

var (
	identityRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	hostRE     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?$`)
)

// Target is one gnmic target as the file loader reads it (gnmic
// pkg/api/types.TargetConfig JSON keys). Fields left empty inherit gnmic's
// global config (username, encoding, retry).
type Target struct {
	Address       string   `json:"address"`
	Password      string   `json:"password"`
	Subscriptions []string `json:"subscriptions"`
	SkipVerify    bool     `json:"skip-verify,omitempty"`
	Insecure      bool     `json:"insecure,omitempty"`
}

// Resolver is the vendor-data seam (vendorprofile.Registry satisfies it).
type Resolver interface {
	GNMITelemetryForDevice(vendor, osText string) (vendorprofile.Profile, vendorprofile.GNMITelemetry, bool)
}

// Policy is the platform's switches for this build.
type Policy struct {
	// Enabled is ENABLE_GNMI_COLLECTION. Off → an empty list: gnmic dials
	// nothing, exactly what the Features switch says.
	Enabled bool
	// AllowInsecure is GNMI_ALLOW_INSECURE: only then may a device's gnmi_tls
	// label ask for skip-verify or plaintext.
	AllowInsecure bool
	// Collected reports whether the platform reaches the device directly (not
	// only through a controller). nil = every device.
	Collected func(models.Device) bool
}

// Result is one build.
type Result struct {
	Targets map[string]Target
	// Skipped counts labelled devices that are NOT targets, by reason.
	Skipped map[string]int
}

// IDs returns the target names, sorted.
func (r Result) IDs() []string {
	out := make([]string, 0, len(r.Targets))
	for id := range r.Targets {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Build turns the inventory into the target list. Pure: same inventory, same
// policy, same registry ⇒ same result, whatever the input order.
func Build(devices []models.Device, res Resolver, pol Policy) Result {
	out := Result{Targets: map[string]Target{}, Skipped: map[string]int{}}
	labelled := make([]models.Device, 0, len(devices))
	for _, d := range devices {
		if strings.EqualFold(strings.TrimSpace(d.Labels[LabelGNMI]), "true") {
			labelled = append(labelled, d)
		}
	}
	sort.SliceStable(labelled, func(i, j int) bool { return labelled[i].ID < labelled[j].ID })
	if !pol.Enabled {
		if len(labelled) > 0 {
			out.Skipped[SkipCollectionOff] = len(labelled)
		}
		return out
	}
	ids := map[string]int{}
	for _, d := range labelled {
		ids[d.ID]++
	}
	for _, d := range labelled {
		if ids[d.ID] > 1 {
			out.Skipped[SkipDuplicateID]++
			continue
		}
		t, reason := buildOne(d, res, pol)
		if reason != "" {
			out.Skipped[reason]++
			continue
		}
		if len(out.Targets) >= MaxTargets {
			out.Skipped[SkipOverCap]++
			continue
		}
		out.Targets[d.ID] = t
	}
	return out
}

func buildOne(d models.Device, res Resolver, pol Policy) (Target, string) {
	if pol.Collected != nil && !pol.Collected(d) {
		return Target{}, SkipNotCollected
	}
	if !d.Monitored {
		return Target{}, SkipNotMonitored
	}
	if len(d.ID) > maxIdentityLen || !identityRE.MatchString(d.ID) {
		return Target{}, SkipBadIdentity
	}
	addr := strings.TrimSpace(d.Address)
	if addr == "" {
		return Target{}, SkipNoAddress
	}
	host, ok := hostOf(addr)
	if !ok {
		return Target{}, SkipBadAddress
	}
	if res == nil {
		return Target{}, SkipNoPlatform
	}
	_, g, ok := res.GNMITelemetryForDevice(d.Vendor, d.OS)
	if !ok {
		return Target{}, SkipNoPlatform
	}
	port := g.DefaultPort
	if v := strings.TrimSpace(d.Labels[LabelPort]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, SkipBadPort
		}
		port = n
	}
	t := Target{
		Address:       net.JoinHostPort(host, strconv.Itoa(port)),
		Password:      passwordRefPrefix + g.PasswordEnv,
		Subscriptions: append([]string(nil), g.Subscriptions...),
	}
	switch strings.ToLower(strings.TrimSpace(d.Labels[LabelTLS])) {
	case "", tlsVerify:
	case tlsSkipVerify:
		if !pol.AllowInsecure {
			return Target{}, SkipInsecureRefused
		}
		t.SkipVerify = true
	case tlsInsecure:
		if !pol.AllowInsecure {
			return Target{}, SkipInsecureRefused
		}
		t.Insecure = true
	default:
		return Target{}, SkipBadTLS
	}
	return t, ""
}

// hostOf returns the host part of an inventory address ("host" or
// "host:port" — the port is the SNMP one and is dropped), validated as an IP
// literal or an RFC 1123 host name. Nothing else reaches the file.
func hostOf(addr string) (string, bool) {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), true
	}
	if len(host) == 0 || len(host) > maxHostLen || !hostRE.MatchString(host) {
		return "", false
	}
	return strings.ToLower(host), true
}

// Render serialises the target map as the loader file: a JSON object (YAML
// 1.2 is a superset), keys sorted by encoding/json, so the same list is the
// same bytes and an unchanged inventory never rewrites the file.
func Render(targets map[string]Target) ([]byte, error) {
	if targets == nil {
		targets = map[string]Target{}
	}
	b, err := json.MarshalIndent(targets, "", "  ")
	if err != nil {
		return nil, err
	}
	if bytes.Count(b, []byte("$")) != len(targets) {
		// Defence in depth: the one `$` per target is the password reference.
		return nil, errors.New(logPrefix + "refusing to write a target file with an unexpected '$'")
	}
	return append(b, '\n'), nil
}

// WriteFile writes the rendered list to dir/FileName atomically (temp file +
// rename, mode 0644 — gnmic runs as another uid). It reports whether the file
// changed; identical bytes are not rewritten.
func WriteFile(dir string, targets map[string]Target) (bool, error) {
	b, err := Render(targets)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(dir, targetDirMode); err != nil {
		return false, err
	}
	final := filepath.Join(dir, FileName)
	// #nosec G304 -- dir is the operator-configured TENANT_ENRICHMENT_DIR
	if prev, err := os.ReadFile(final); err == nil && bytes.Equal(prev, b) {
		return false, nil
	}
	tmp, err := os.CreateTemp(dir, ".gnmic_targets-*.tmp")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer func() {
		// After a successful rename the temp name no longer exists; any other
		// failure here leaves nothing worth reporting beyond the write error.
		if rmErr := os.Remove(tmpName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "%sremove %s: %v\n", logPrefix, tmpName, rmErr)
		}
	}()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close() // the write error is the one reported
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(tmpName, targetFileMode); err != nil {
		return false, err
	}
	if err := os.Rename(tmpName, final); err != nil {
		return false, err
	}
	return true, nil
}
