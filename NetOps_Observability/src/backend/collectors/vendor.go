// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"errors"
	"fmt"
	"net"

	"netops/backend/internal/vendorprofile"
)

// vendor.go — authoritative vendor identification via SNMP, the way modern NMS
// tools (LibreNMS, Observium, leading NMS platforms) do it: read sysObjectID (the
// vendor's own device identity) and map its enterprise number to a vendor;
// fall back to parsing the sysDescr text. Reuses the GET/decoder in poller.go
// and tunnels.go, so it stays stdlib-only.

var sysObjectIDOID = []int{1, 3, 6, 1, 2, 1, 1, 2, 0} // SNMPv2-MIB::sysObjectID.0
var sysDescrOID = []int{1, 3, 6, 1, 2, 1, 1, 1, 0}    // SNMPv2-MIB::sysDescr.0
var sysNameOID = []int{1, 3, 6, 1, 2, 1, 1, 5, 0}     // SNMPv2-MIB::sysName.0
var sysLocationOID = []int{1, 3, 6, 1, 2, 1, 1, 6, 0} // SNMPv2-MIB::sysLocation.0

// ProbeIdentity is the subnet-discovery probe: one sysName GET decides whether
// an address is an SNMP-speaking device (a UDP timeout or SNMP error means "not
// ours" — discovery treats every host as untrusted until it answers), then
// DetectVendor fills in vendor/sysDescr. ok is false when the host didn't
// answer the initial GET; err carries the transport detail for diagnostics.
func ProbeIdentity(ctx context.Context, addr, community string) (sysName, vendor, sysDescr string, ok bool) {
	return probeIdentity(ctx, addr, v2c(community))
}

// ProbeIdentityTarget is ProbeIdentity with the target's full credential —
// v1/v2c community OR v3 USM, exactly as the pollers would speak to it
// (Target.creds). Subnet discovery uses it to try each stored SNMP profile, so
// a device found by the sweep is proven to answer the profile it is bound to.
// Only t.Address and the credential fields are read.
func ProbeIdentityTarget(ctx context.Context, t Target) (sysName, vendor, sysDescr string, ok bool) {
	return probeIdentity(ctx, t.Address, t.creds())
}

func probeIdentity(ctx context.Context, addr string, creds snmpCreds) (sysName, vendor, sysDescr string, ok bool) {
	target := withPort(addr, 161)
	v, err := snmpGet(ctx, target, creds, sysNameOID)
	if err != nil {
		return "", "", "", false
	}
	// sysName becomes a device label / inventory key — label-class bound, tighter
	// than the decoder's text-class bound (caps.go, audit PIPE-MED-11).
	sysName = sanitizeLabel(v.str())
	vendor, sysDescr = detectVendor(ctx, addr, creds)
	return sysName, vendor, sysDescr, true
}

// vendorForEnterprise maps an IANA Private Enterprise Number (the 7th arc of a
// sysObjectID under 1.3.6.1.4.1.<ENT>) to a normalized vendor name. T9: the
// table it used to hold inline is now DECLARATIVE DATA — the
// `sysobjectid_prefixes` field of the vendor profiles in
// internal/vendorprofile. Onboarding a vendor's detection is "author one
// profile", not "edit this map". "" means the enterprise is not claimed by any
// profile (an honest unknown, never a guess).
func vendorForEnterprise(ent int) string {
	v, _ := vendorprofile.Default().VendorForEnterprise(ent)
	return v
}

// DetectVendor SNMP-GETs sysObjectID (authoritative) then sysDescr (fallback)
// and returns a normalized vendor name plus the raw sysDescr string. Vendor is
// "" when it can't be determined (unreachable, or an unknown enterprise with an
// unrecognizable sysDescr).
func DetectVendor(ctx context.Context, addr, community string) (vendor, sysDescr string) {
	return detectVendor(ctx, addr, v2c(community))
}

// DetectVendorTarget is DetectVendor with the target's full credential — the
// v1/v2c community OR v3 USM the pollers speak to it with (Target.creds), so a
// device whose SNMP profile is v3, or whose community is not the deployment
// default, is read with its own credential. A target with no profile falls
// back exactly as the poller does (SNMP_COMMUNITY, then "public", v2c). Only
// t.Address and the credential fields are read.
func DetectVendorTarget(ctx context.Context, t Target) (vendor, sysDescr string) {
	return detectVendor(ctx, t.Address, t.creds())
}

func detectVendor(ctx context.Context, addr string, creds snmpCreds) (vendor, sysDescr string) {
	addr = withPort(addr, 161)
	if v, err := snmpGet(ctx, addr, creds, sysObjectIDOID); err == nil && v.tag == 0x06 {
		if ent, ok := enterpriseOf(decodeOID(v.raw)); ok {
			vendor = vendorForEnterprise(ent) // "" if no profile claims the enterprise
		}
	}
	if d, err := snmpGet(ctx, addr, creds, sysDescrOID); err == nil {
		sysDescr = d.str()
		vendor = vendorFromIdentity(vendor, sysDescr)
	}
	return vendor, sysDescr
}

// enterpriseOf returns the enterprise number from a sysObjectID under
// 1.3.6.1.4.1.<ENT>... and whether the OID had that shape.
func enterpriseOf(arcs []int) (int, bool) {
	prefix := []int{1, 3, 6, 1, 4, 1}
	if len(arcs) < len(prefix)+1 {
		return 0, false
	}
	for i := range prefix {
		if arcs[i] != prefix[i] {
			return 0, false
		}
	}
	return arcs[len(prefix)], true
}

// vendorFromDescr is the sysDescr text backstop when the enterprise number is
// unknown — sysDescr usually names the vendor/OS in plain text. T9: the ordered
// substring table it used to hold as a switch is now the `sysdescr_contains` +
// `sysdescr_rank` fields of the vendor profiles. The RANK is load-bearing and
// is carried in the data: a BIG-IP sysDescr embeds "Linux 3.10…", so f5 ranks
// above the generic linux backstop.
func vendorFromDescr(d string) string {
	v, _ := vendorprofile.Default().VendorForSysDescr(d)
	return v
}

// vendorFromIdentity combines the two reads. The enterprise number is
// authoritative, with one exception carried in the profile data: an enterprise
// that only names an off-the-shelf SNMP agent can be refined by the sysDescr of a
// network OS that declares it runs that agent. A plain host keeps its answer.
func vendorFromIdentity(enterpriseVendor, sysDescr string) string {
	if enterpriseVendor == "" {
		return vendorFromDescr(sysDescr)
	}
	if v, ok := vendorprofile.Default().VendorRefiningAgent(enterpriseVendor, sysDescr); ok {
		return v
	}
	return enterpriseVendor
}

// snmpGet issues a single SNMP GET (v2c or v3 per creds) and returns the first
// varbind's value. Errors on transport failure or an SNMP exception value.
func snmpGet(ctx context.Context, addr string, creds snmpCreds, oid []int) (berVal, error) {
	if creds.isV3() {
		return snmpGetV3(ctx, addr, creds, oid)
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return berVal{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl) // best-effort: a failed deadline set surfaces as a read/write error
	}
	const reqID = 1
	if _, err := c.Write(buildSNMPGet(creds.Community, oid, reqID)); err != nil {
		return berVal{}, err
	}
	buf := make([]byte, 4096)
	// Read past any stale retransmit until this request's own GetResponse (or the
	// deadline). A stale/wrong-PDU reply is discarded, never read as a value.
	var valTag byte
	var val []byte
	for stale := 0; ; stale++ {
		n, rerr := c.Read(buf)
		if rerr != nil {
			return berVal{}, rerr
		}
		var err error
		_, valTag, val, err = firstVarbind(buf[:n], reqID)
		if err == nil {
			break
		}
		if !errors.Is(err, errStaleResponse) || stale >= 8 {
			return berVal{}, err
		}
	}
	if valTag == tagNoSuchObject || valTag == tagNoSuchInstance || valTag == tagEndOfMibView {
		return berVal{}, fmt.Errorf("snmp: no such object")
	}
	return berVal{tag: valTag, raw: append([]byte(nil), val...)}, nil
}
