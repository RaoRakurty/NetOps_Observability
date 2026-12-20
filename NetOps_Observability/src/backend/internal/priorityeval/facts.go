// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"context"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/casepriority"
)

// factTTL bounds how long one tenant's fact read is reused: about one tick.
const factTTL = 55 * time.Second

// tenantCache reads one kind of fact per tenant at most once per factTTL. A
// failed read is remembered for the same time, so one tick does not retry it for
// every case, and counted; the questions it would answer stay open.
type tenantCache[T any] struct {
	now      func() time.Time
	read     func(ctx context.Context, tenant string) (T, error)
	mu       sync.Mutex
	entries  map[string]cacheEntry[T]
	failures uint64
}

type cacheEntry[T any] struct {
	at  time.Time
	val T
}

func newTenantCache[T any](now func() time.Time, read func(context.Context, string) (T, error)) *tenantCache[T] {
	return &tenantCache[T]{now: now, read: read, entries: map[string]cacheEntry[T]{}}
}

func (c *tenantCache[T]) get(ctx context.Context, tenant string) T {
	var zero T
	if c.read == nil {
		return zero
	}
	c.mu.Lock()
	e, ok := c.entries[tenant]
	c.mu.Unlock()
	if ok && c.now().Sub(e.at) < factTTL {
		return e.val
	}
	v, err := c.read(ctx, tenant)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		v = zero
		c.failures++
	}
	c.entries[tenant] = cacheEntry[T]{at: c.now(), val: v}
	return v
}

func (c *tenantCache[T]) failed() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failures
}

// caseFacts are the tenant facts one case's faults are answered from.
type caseFacts struct {
	roles    map[string]DeviceRole
	wan      []WANPort
	sessions map[string]Sessions
	canon    func(string) string
}

// WANPort is one confirmed WAN interface (wan.Classify "confirmed"; a possible
// one is not listed, so it answers nothing).
type WANPort struct {
	Device   string // the device's name
	DeviceID string // its inventory id
	// Interface is spelled as CaseReads.CanonIface spells it.
	Interface string
	Site      string // "" when not known
	HasOper   bool   // the oper state was read
	OperUp    bool
}

// wanFacts answers "is this a WAN link" and "is another path up" for a link-down
// fault on one interface. Only a confirmed WAN interface is a WAN link; anything
// else leaves both open (a link that is not listed may still be WAN). Another
// path is up when another confirmed WAN interface at the same site or on the
// same device reads up. It is down only when the site is known, has other WAN
// interfaces, and every one of them reads down — the last link at a site is the
// one case that becomes "the last WAN link is down", so it needs the whole site.
func wanFacts(kind string, sigs []map[string]any, ports []WANPort, canon func(string) string) casepriority.Answers {
	if class, ok := casepriority.ClassOf(kind); !ok || class != casepriority.LinkDown || len(ports) == 0 || len(sigs) == 0 {
		return nil
	}
	if canon == nil {
		canon = strings.ToLower
	}
	device, iface := "", ""
	for _, sig := range sigs {
		d, i, ok := interfaceOf(sig)
		if !ok || (device != "" && (!strings.EqualFold(d, device) || canon(i) != canon(iface))) {
			return nil
		}
		device, iface = d, i
	}
	same := func(p WANPort) bool {
		return strings.EqualFold(p.Device, device) || strings.EqualFold(p.DeviceID, device)
	}
	self := -1
	for k, p := range ports {
		if same(p) && canon(p.Interface) == canon(iface) {
			self = k
			break
		}
	}
	if self < 0 {
		return nil
	}
	me := ports[self]
	a := casepriority.Answers{casepriority.WANLink: true}
	others, down := 0, 0
	for k, p := range ports {
		if k == self || !(same(p) || (me.Site != "" && strings.EqualFold(p.Site, me.Site))) {
			continue
		}
		others++
		switch {
		case p.HasOper && p.OperUp:
			a[casepriority.OtherPathUp] = true
			return a
		case p.HasOper:
			down++
		}
	}
	if me.Site != "" && others > 0 && down == others {
		a[casepriority.OtherPathUp] = false
	}
	return a
}

// interfaceOf splits an interface observation's "<device>:<port>" entity.
func interfaceOf(sig map[string]any) (string, string, bool) {
	if s, _ := sig["entity_type"].(string); s != "interface" {
		return "", "", false
	}
	id, _ := sig["entity_id"].(string)
	i := strings.Index(id, ":")
	if i <= 0 || i == len(id)-1 {
		return "", "", false
	}
	return strings.TrimSpace(id[:i]), strings.TrimSpace(id[i+1:]), true
}
