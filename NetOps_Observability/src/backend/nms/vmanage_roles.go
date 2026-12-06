// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import "sync"

// vmanage_roles.go — the SD-WAN device type of each system-ip a vManage
// integration has reported, kept ACROSS polls (tracker 532 e).
//
// vManage reports omp-peer-state-change FROM THE vSMART and names the far end
// only by address (`peer=<system-ip>`, no peer-type — recorded on the lab
// 20.6.1). The far end is usually an edge, but a vSmart also peers OMP with the
// other vSmarts of the overlay, and before this memory every such report was
// labelled "edge lost controller". The connector already learns each device's
// type: the inventory stream (/dataservice/device `device-type`) lists every
// node of the fabric, and every event row states its own reporter's
// `device_type`. This memory keeps what was learnt so the OMP flip can label the
// peer by its actual role.
//
// §3a: every key starts with the tenant AND the integration, so two tenants, or
// two vManage fabrics of one tenant reusing system-ips, never share a type.
//
// Bounded: at most vmRoleMemoryMax system-ips; past the cap a NEW address is not
// learnt (a known one still updates), so the peer of an unknown address reads
// as unknown, never as a guess. Process-local: after a restart the type is
// unknown until the next inventory poll or the peer's own event.

const vmRoleMemoryMax = 16384

// vmRoleMemory is safe for concurrent use: integrations poll in parallel.
type vmRoleMemory struct {
	mu  sync.Mutex
	max int
	m   map[string]string // tenant\x00integration\x00system-ip → device type (vmPeerType)
}

func newVMRoleMemory(maxKeys int) *vmRoleMemory {
	return &vmRoleMemory{max: maxKeys, m: map[string]string{}}
}

func vmRoleKey(tenant, integrationID, systemIP string) string {
	return tenant + "\x00" + integrationID + "\x00" + systemIP
}

// learn records a device's type. nil-safe; an empty address or a type that is
// not one short word (vmPeerType) is ignored.
func (r *vmRoleMemory) learn(tenant, integrationID, systemIP, deviceType string) {
	dt := vmPeerType(deviceType)
	if r == nil || systemIP == "" || dt == "" {
		return
	}
	k := vmRoleKey(tenant, integrationID, systemIP)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[k]; !ok && len(r.m) >= r.max {
		return
	}
	r.m[k] = dt
}

// deviceType returns the learnt type of a system-ip, "" when unknown. nil-safe.
func (r *vmRoleMemory) deviceType(tenant, integrationID, systemIP string) string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[vmRoleKey(tenant, integrationID, systemIP)]
}

// vmDeviceTypeOfRole is the vManage device type an inventory role stands for
// (the inverse of VManageFacts.MapFacts), "" for a role vManage does not use.
func vmDeviceTypeOfRole(role string) string {
	switch role {
	case RoleEdge:
		return "vedge"
	case RoleController:
		return "vsmart"
	case RoleOrchestrator:
		return "vbond"
	case RoleManager:
		return "vmanage"
	}
	return ""
}
