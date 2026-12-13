// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netops/backend/safego"
)

// snmpmetrics.go — the multivendor stats collector. For each device it detects
// the vendor via sysObjectID (enterpriseOf), selects the matching profiles
// (generic + vendor), polls their OIDs (scalar GET / table walk), and emits
// named metrics to VictoriaMetrics tagged device + vendor. This is what makes
// "onboard a Juniper, see Juniper CPU/temp/memory" actually work — alert rules
// then reference the metric names (device_cpu_percent, …), not OIDs.

// metricsPollWorkers bounds concurrent per-device SNMP polling (§9: all queues
// bounded). Matches the discovery scanner's fan-out; enough that a fleet's dead
// devices (8s timeout each) don't serialize the healthy ones past the interval,
// without opening a socket storm.
const metricsPollWorkers = 32

// metricsDeviceBudget bounds one device's profile walks. It was 8 s, which a
// slow agent (a Viptela vEdge answers each request in hundreds of ms) used up
// part-way through its interface columns: every column after the cut-off was
// silently missing (lab 2026-10-11: three of four vEdges had no MTU, speed or
// broadcast/multicast counters). 20 s is a third of the 60 s poll interval; a
// dead device still fails at its first GET, so only slow-but-alive agents use
// the extra time.
const metricsDeviceBudget = 20 * time.Second

// sdwanSystemBudget is the SD-WAN systemStatus read's OWN deadline: it runs
// after the profile walks and must not depend on what they left over.
const sdwanSystemBudget = 4 * time.Second

type metricsCollector struct {
	interval time.Duration
	targets  TargetFunc
	profiles []SNMPProfile

	// pollFn is the per-device poll body (c.pollDevice). Injectable (§1: every
	// dependency explicit) so the H3 regression test can prove pollOnce survives
	// a panicking worker without needing a device that still panics.
	pollFn func(context.Context, Target) deviceOutcome

	// Last-known interface rows (if_rows_retention.go). ifRows, ifRowsLoaded and
	// ifRowsLastRetained belong to pollOnce, which is never concurrent with itself.
	ifRowStore         ifRowStore
	ifRows             ifRowState
	ifRowsLoaded       bool
	ifRowsLastRetained string
	// ifAliases is each device's last-read ifAlias table (if_rows_nms.go),
	// published for the interface bridge's descriptions. Owned by pollOnce.
	ifAliases ifAliasRows
	// ifTypes is each device's last-read IF-MIB ifType table and bgpSessions its
	// last-read BGP4-MIB sessions (tracker 436), published for the WAN rule.
	// Owned by pollOnce.
	ifTypes     ifAliasRows
	bgpSessions bgpSessionRows

	mu     sync.RWMutex
	status Status
}

// NewSNMPMetrics builds the profile-driven SNMP stats collector.
func NewSNMPMetrics(targets TargetFunc) Collector {
	c := &metricsCollector{
		interval: 60 * time.Second,
		targets:  targets,
		profiles: loadProfiles(),
		status:   Status{Name: "snmpmetrics", Healthy: true, Kind: "metrics"},

		ifRowStore:  valkeyIfRowStore{},
		ifRows:      newIfRowState(),
		ifAliases:   ifAliasRows{},
		ifTypes:     ifAliasRows{},
		bgpSessions: bgpSessionRows{},
	}
	c.pollFn = c.pollDevice
	return c
}

func (c *metricsCollector) Name() string { return "snmpmetrics" }

func (c *metricsCollector) Status() Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.status
}

func (c *metricsCollector) Run(ctx context.Context) error {
	t := time.NewTicker(c.interval)
	defer t.Stop()
	c.pollOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			c.pollOnce(ctx)
		}
	}
}

func (c *metricsCollector) pollOnce(ctx context.Context) {
	var targets []Target
	if c.targets != nil {
		targets = c.targets()
	}
	start := time.Now()
	now := start.UnixMilli() // cycle-level stamp for the summary/health lines only

	// Bounded fan-out: poll devices concurrently so a handful of unreachable
	// devices (8s timeout each) cannot serialize the whole fleet past its
	// interval. Each worker writes its OWN results[i] — distinct indices, so no
	// lock is needed during the parallel phase (the established echo.go pattern);
	// aggregation below is single-goroutine.
	results := make([]deviceOutcome, len(targets))
	sem := make(chan struct{}, metricsPollWorkers)
	var wg sync.WaitGroup
	for i, tg := range targets {
		wg.Add(1)
		go func(i int, tg Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// safego (H3): these workers are bare goroutines — NOT under
			// net/http's handler recover — and the poll body decodes hand-rolled
			// BER from unauthenticated UDP replies. Without recovery, one
			// poisoned reply is a panic that takes down the entire API process
			// for every tenant. A poisoned device must cost exactly its own
			// cycle: recover, report (safego logs name+stack), record an honest
			// per-device error, keep polling the fleet.
			if !safego.Run(safego.Stderr, "snmpmetrics-poll-device", func() {
				results[i] = c.pollFn(ctx, tg)
			}) {
				results[i] = deviceOutcome{
					id:      tg.ID,
					lastErr: fmt.Sprintf("snmpmetrics: panic while polling %s (recovered; stack on stderr)", tg.ID),
				}
			}
		}(i, tg)
	}
	wg.Wait()

	// Aggregate serially — no shared state, no locks.
	reachable, samples := 0, 0
	meBuilt, meSent := 0, 0
	var lastErr, enrichErr string
	locations := map[string]string{}
	softwareRevs := map[string]string{}
	chassisIDs := map[string]ChassisIdentity{}
	for _, r := range results {
		if r.lastErr != "" {
			lastErr = r.lastErr
		}
		if r.enrichErr != "" {
			enrichErr = r.enrichErr
		}
		if r.reach {
			reachable++
		}
		samples += len(r.lines)
		if len(r.lines) > 0 {
			emitMetrics(ctx, strings.Join(r.lines, "\n"))
		}
		meBuilt += len(r.events)
		meSent += forwardMetricEvents(ctx, r.events)
		if r.id != "" {
			if r.location != "" {
				locations[r.id] = r.location
			}
			if r.softwareRev != "" {
				softwareRevs[r.id] = r.softwareRev
			}
			if r.chassis != nil {
				chassisIDs[r.id] = *r.chassis
			}
		}
	}

	// The interface-address and ifIndex maps: each device's last-known rows, which
	// is what keeps a device that has stopped answering resolvable.
	ifRowsNow := c.publishIfRows(ctx, start, targets, results)

	// deviceID → ifIndex → ifAlias, the operator's interface descriptions, for
	// the interface bridge (netops.iface_names.ifalias). Same TTL discipline.
	if aliases := c.ifAliases.update(targets, results); len(aliases) > 0 || len(targets) > 0 {
		if b, err := json.Marshal(aliases); err == nil {
			redisPublish(ctx, "interface-alias", ifAliasKey, string(b), ifAliasTTLSec)
		}
	}
	// deviceID → ifIndex → IF-MIB ifType, and deviceID → BGP4-MIB sessions: the
	// WAN rule's evidence on a router no controller describes (tracker 436).
	if types := c.ifTypes.updateWith(targets, results, outcomeIfType); len(types) > 0 || len(targets) > 0 {
		if b, err := json.Marshal(types); err == nil {
			redisPublish(ctx, "interface-type", ifTypeKey, string(b), ifTypeTTLSec)
		}
	}
	if sessions := c.bgpSessions.update(targets, results); len(sessions) > 0 || len(targets) > 0 {
		publishBGPSessions(ctx, sessions)
	}

	// deviceID → sysLocation, read by the inventory to show the site the device
	// itself is configured with. Same replace+TTL discipline.
	if len(locations) > 0 {
		if b, err := json.Marshal(locations); err == nil {
			redisPublish(ctx, "device-locations", sysLocationKey, string(b), 1800)
		}
	}

	// deviceID → ENTITY-MIB software revision, the inventory's version source
	// when the device's description carries none.
	if len(softwareRevs) > 0 {
		if b, err := json.Marshal(softwareRevs); err == nil {
			redisPublish(ctx, "device-software", softwareRevKey, string(b), 1800)
		}
	}
	// deviceID → ENTITY-MIB chassis serial + model, read by the identity
	// ladder's SNMP rung (internal/osprobe) — the device's serial over the
	// credentials this poller already holds, no extra connection.
	if len(chassisIDs) > 0 {
		if b, err := json.Marshal(chassisIDs); err == nil {
			redisPublish(ctx, "device-chassis", chassisIdentityKey, string(b), 1800)
		}
	}

	healthy := cycleHealthy(len(targets), reachable)
	emitMetrics(ctx, strings.Join(append([]string{
		collectorUpLine("snmpmetrics", healthy, now),
		fmt.Sprintf(`collector_targets{collector="snmpmetrics"} %d %d`, len(targets), now),
		fmt.Sprintf(`collector_targets_reachable{collector="snmpmetrics"} %d %d`, reachable, now),
		fmt.Sprintf(`collector_samples{collector="snmpmetrics"} %d %d`, samples, now),
		// Metric-event bus lane: built = passed the RCA filter, sent = POSTed to
		// Vector ok; built-sent = failed/dropped (bus unreachable). Proves the
		// netops.metrics producer is alive and where it loses events.
		fmt.Sprintf(`collector_metric_events_built{collector="snmpmetrics"} %d %d`, meBuilt, now),
		fmt.Sprintf(`collector_metric_events_sent{collector="snmpmetrics"} %d %d`, meSent, now),
		fmt.Sprintf(`collector_metric_events_failed{collector="snmpmetrics"} %d %d`, meBuilt-meSent, now),
	}, ifRowMetricLines(ifRowsNow, now)...), "\n"))

	c.mu.Lock()
	c.status.LastTick = start.UTC()
	c.status.Targets = len(targets)
	c.status.Reachable = reachable
	c.status.LastPollMillis = time.Since(start).Milliseconds()
	// Honest health: a cycle where most devices refused the sysObjectID GET is
	// not a healthy cycle, however alive the loop is (see degradedReachFraction).
	c.status.Healthy = healthy
	if e := cycleError(len(targets), reachable, lastErr); e != "" {
		c.status.LastError = e
	} else {
		c.status.LastError = enrichErr // "" when the whole cycle was clean
	}
	c.mu.Unlock()
}

// deviceOutcome is one device's poll result. Each worker fills its OWN struct
// (no shared mutable state during the parallel phase — the echo.go pattern), and
// pollOnce aggregates serially after; correctness never depends on -race.
type deviceOutcome struct {
	id      string
	lines   []string
	events  []MetricEvent
	reach   bool
	ifaddr  map[string]string // interface IP → ifName
	ifindex map[string]string // ifIndex → ifName
	// ifaddrComplete / ifindexComplete: the walk behind the map above finished, so
	// the map is the device's whole answer and may replace its last-known rows. An
	// empty map without the flag says nothing about the device.
	ifaddrComplete  bool
	ifindexComplete bool
	// ifalias is ifIndex → ifAlias; ifaliasRead says the walk finished, so an
	// empty map means "no descriptions configured", not "not read".
	ifalias     map[string]string
	ifaliasRead bool
	// iftype is ifIndex → IF-MIB ifType (decimal); iftypeRead says the walk
	// finished. bgp is the device's BGP4-MIB sessions; bgpRead says it is the
	// device's whole answer (tracker 436).
	iftype      map[string]string
	iftypeRead  bool
	bgp         BGPSessions
	bgpRead     bool
	location    string           // SNMPv2-MIB sysLocation as the device is configured ("" = not set)
	softwareRev string           // ENTITY-MIB entPhysicalSoftwareRev of the chassis/module ("" = none)
	chassis     *ChassisIdentity // ENTITY-MIB chassis serial + model (nil = none reported)
	lastErr     string
	enrichErr   string
}

// pollDevice does ALL SNMP work for one device and stamps its samples with THIS
// device's own poll time. Serial polling stamped every sample with the cycle
// START time, so a device polled 160s into a cycle (behind 20 dead peers) had
// its readings back-dated minutes — corrupting rates and delaying alerts during
// a site outage. Per-device timestamps plus the bounded fan-out in pollOnce fix
// both the skew and the head-of-line delay.
func (c *metricsCollector) pollDevice(ctx context.Context, tg Target) deviceOutcome {
	var out deviceOutcome
	now := time.Now().UnixMilli()
	addr := withPort(tg.Address, 161)
	// Per-device credentials (v2c community or full v3 USM) resolved from the
	// device's credential profile by the target builder. Essential for a
	// multi-vendor fleet where each device has its own creds.
	creds := tg.creds()
	dctx, cancel := context.WithTimeout(ctx, metricsDeviceBudget)

	ent, entOK := 0, false
	if v, err := snmpGet(dctx, addr, creds, sysObjectIDOID); err == nil && v.tag == 0x06 {
		ent, entOK = enterpriseOf(decodeOID(v.raw))
	} else if err != nil {
		cancel()
		out.lastErr = err.Error()
		return out
	}
	out.reach = true
	vendor := vendorLabel(ent, entOK)
	// sysLocation — what the operator configured on the device itself
	// (`snmp-server location` / `snmp location` / `set snmp location` / …: the one
	// location field every vendor's agent answers). Best-effort: an unset or
	// unreadable location leaves it empty, which the inventory shows as empty.
	if v, err := snmpGet(dctx, addr, creds, sysLocationOID); err == nil {
		out.location = sanitizeLabel(v.str())
	}

	var lines []string
	// Canonical metric events for the correlation bus (RCA families only;
	// buildMetricEvent applies the allowlist filter). Forwarded per device.
	var events []MetricEvent
	// ifIndex→ifName map, walked lazily once per device the first time an
	// interface metric is emitted. Without it interface counters are labelled
	// by bare ifIndex — which a NOC operator can't map to a physical port
	// (Gi0/1 / ge-0/0/1 / Ethernet1 / ethernet-1/1) and which renumbers on a
	// reboot or line-card change. The name is the operator-facing identity.
	var ifNames map[string]string
	ifNamesOK := false // the name table was read to its end
	// ifIndex→ifAlias (operator circuit ID, ifXTable). Walked lazily with the
	// names; empty when the operator configured no interface description.
	var ifAliases map[string]string
	ifAliasesOK := false
	// ifIndex→ifType (IANAifType), walked with the names: the medium of each
	// port, which the WAN rule reads on a router no controller describes.
	var ifTypes map[string]string
	ifTypesOK := false
	// BGP4-MIB facts the BGP panels already read, kept for the WAN rule.
	var bgp bgpSessionReading
	// OSPF-MIB neighbour indexes + interface states the profile already walks,
	// kept for the adjacency-required classification (significance PR 5b.1).
	var ospf ospfAdjacencyReading
	// Where the first device_ospf_nbr_state bus event sits: the role events are
	// spliced in ahead of it, so the engine reads a poll's role before its state.
	ospfStateEventAt := -1
	// Memory pools reported as used/free bytes (Cisco CISCO-MEMORY-POOL and
	// every other vendor in that shape) carry no percentage, and every
	// consumer — the device popup, the health score, topology and the memory
	// alerts — reads device_mem_percent. It is derived below per pool.
	memUsed, memFree := map[string]int64{}, map[string]int64{}
	memPctNative := false
	cpuNative := false
	// The same (metric, OID) selected through two profiles is polled once: the
	// generic and vendor profiles are additive, and an operator overlay written
	// against the pre-D3 file (which copied generic rows into vendor profiles,
	// and spelled Palo Alto "palo_alto") would otherwise emit one series twice.
	polled := map[string]bool{}
	for _, prof := range selectProfiles(c.profiles, ent, entOK) {
		for _, m := range prof.Metrics {
			// Single-contract ownership: yield a metric to the transport that owns
			// it on this device (gNMI owns BGP/IS-IS where present); SNMP stays the
			// universal floor on devices without that transport (agentless fallback).
			if m.ownedElsewhere(tg) {
				continue
			}
			key := m.Name + "@" + oidString(m.OID)
			if polled[key] {
				continue
			}
			polled[key] = true
			// Canonical index label (e.g. bgpPeerTable → "peer") so an SNMP-owned
			// series matches the contract the richer transport uses; "" → "index".
			idxLabel := m.indexLabel()
			if m.Table {
				rows, err := snmpWalkColumn(dctx, addr, creds, m.OID)
				if err != nil {
					continue
				}
				isIface := strings.HasPrefix(m.Name, "device_if_")
				if isIface && ifNames == nil {
					ifNames, ifNamesOK = ifNameMapChecked(dctx, addr, creds)
					ifAliases, ifAliasesOK = ifAliasMapChecked(dctx, addr, creds)
					ifTypes, ifTypesOK = ifTypeMapChecked(dctx, addr, creds)
				}
				switch m.Name {
				case "device_bgp_peer_remote_as":
					bgp.noteRemoteAS(rows)
				case "device_ospf_nbr_state":
					ospf.noteNeighbors(rows)
				case "device_ospf_if_state":
					ospf.noteIfState(rows)
				}
				for idx, raw := range rows {
					val, ok := m.scaled(valueInt(raw))
					if !ok {
						logScaleOverflow(tg.ID, m.Name)
						continue
					}
					if isIface {
						// Keep index for series stability; add ifName for humans.
						name := ifNames[idx]
						if name == "" {
							name = "ifIndex " + idx // honest: device named no port
						}
						alias := ifAliases[idx] // "" when no description configured
						lines = append(lines, fmt.Sprintf(
							"%s{device=%q,vendor=%q,index=%q,ifName=%q,ifAlias=%q} %d %d",
							m.Name, tg.ID, vendor, idx, name, alias, val, now))
						if ev, ok := buildMetricEvent(m.Name, tg.ID, vendor, idx, name, alias, val, now); ok {
							events = append(events, ev)
						}
					} else {
						switch m.Name {
						case "device_mem_used_bytes":
							memUsed[idx] = val
						case "device_mem_free_bytes":
							memFree[idx] = val
						case "device_mem_percent":
							memPctNative = true
						case "device_cpu_percent":
							cpuNative = true
						}
						lbl := idx
						if idxLabel == "neighbor" {
							lbl = ospfNeighborAddr(idx)
						}
						lines = append(lines, fmt.Sprintf("%s{device=%q,vendor=%q,%s=%q} %d %d",
							m.Name, tg.ID, vendor, idxLabel, lbl, val, now))
						if ev, ok := buildMetricEvent(m.Name, tg.ID, vendor, idx, "", "", val, now); ok {
							if m.Name == "device_ospf_nbr_state" && ospfStateEventAt < 0 {
								ospfStateEventAt = len(events)
							}
							events = append(events, ev)
						}
					}
				}
			} else {
				raw, err := snmpGet(dctx, addr, creds, append(append([]int(nil), m.OID...), 0))
				if err != nil {
					continue
				}
				v, ok := m.scaled(valueInt(raw))
				if !ok {
					logScaleOverflow(tg.ID, m.Name)
					continue
				}
				if m.Name == "device_bgp_local_as" {
					bgp.localAS = v
				}
				lines = append(lines, fmt.Sprintf("%s{device=%q,vendor=%q} %d %d",
					m.Name, tg.ID, vendor, v, now))
				if ev, ok := buildMetricEvent(m.Name, tg.ID, vendor, "", "", "", v, now); ok {
					events = append(events, ev)
				}
			}
		}
	}
	// The local address of each BGP4-MIB session: one column, walked only on a
	// device that listed a peer above (tracker 436 (b)).
	out.bgp, out.bgpRead = bgp.sessions(func() (map[string]berVal, error) {
		return snmpWalkColumn(dctx, addr, creds, bgpPeerLocalAddrOID)
	})
	// Whether each OSPF neighbour needs a FULL adjacency (RFC 2328 §10.4): the
	// remaining ospfIfTable columns and ipAdEntNetMask, walked only on a device
	// whose ospfNbrTable listed a neighbour (significance PR 5b.1).
	if roleLines, roleEvents := ospfAdjacencySamples(tg.ID, vendor, ospf.roles(func(col []int) (map[string]berVal, error) {
		return snmpWalkColumn(dctx, addr, creds, col)
	}), now); len(roleLines) > 0 {
		lines = append(lines, roleLines...)
		events = spliceMetricEvents(events, ospfStateEventAt, roleEvents)
	}
	// Derived memory percentage per pool (used / (used + free)), only when the
	// device did not report one and no richer transport owns the family here.
	memOwned := (SNMPMetric{Name: "device_mem_percent", Owner: "gnmi"}).ownedElsewhere(tg)
	if !memPctNative && !memOwned {
		// The VictoriaMetrics line AND the bus event (audit D5): before, the
		// derived percentage reached VictoriaMetrics only, so classic Cisco
		// memory (CISCO-MEMORY-POOL used/free) never reached the engine.
		derived, derivedEvents := derivedMemPercent(tg.ID, vendor, memUsed, memFree, now)
		memPctNative = len(derived) > 0
		lines = append(lines, derived...)
		events = append(events, derivedEvents...)
	}
	// SD-WAN edges that answered no CPU / memory MIB above (a Viptela vEdge
	// answers neither HOST-RESOURCES nor a process MIB): read the SD-WAN
	// systemStatus scalars instead. Only what is still missing is asked for.
	cpuOwned := (SNMPMetric{Name: "device_cpu_percent", Owner: "gnmi"}).ownedElsewhere(tg)
	wantCPU, wantMem := !cpuNative && !cpuOwned, !memPctNative && !memOwned
	if fam := sdwanSystemFamily(ent); entOK && fam != "" && (wantCPU || wantMem) {
		sctx, scancel := context.WithTimeout(ctx, sdwanSystemBudget)
		smp := readSDWANSystem(sctx, snmpGet, addr, creds, fam, wantCPU, wantMem)
		scancel()
		lines = append(lines, smp.lines(tg.ID, vendor, now)...)
		if smp.hasCPU {
			if ev, ok := buildMetricEvent("device_cpu_percent", tg.ID, vendor, "system", "", "", int64(math.Round(smp.cpu)), now); ok {
				events = append(events, ev)
			}
		}
		if smp.hasMem {
			if ev, ok := buildMetricEvent("device_mem_percent", tg.ID, vendor, "system", "", "", int64(math.Round(smp.mem)), now); ok {
				events = append(events, ev)
			}
		}
	}
	// FRU inventory (ENTITY-MIB) — info series, VM-only, best-effort. Devices
	// without ENTITY-MIB yield nothing.
	entLines, swRev, chassis, hasChassis := collectEntityInventory(dctx, addr, creds, tg.ID, vendor, now)
	lines = append(lines, entLines...)
	out.softwareRev = swRev
	if hasChassis {
		out.chassis = &chassis
	}
	// DOM/DDM optics — Port Intelligence #94 P3, opt-in. Prefer a vendor DOM
	// adapter (Juniper jnxDom / Nokia DDM, ifName-resolved); fall back to the
	// universal ENTITY-SENSOR-MIB. Normalized rx/tx power, temp, voltage, bias
	// per port; VM-only fast numerics (identity stays relational). Best-effort.
	if os.Getenv("FEATURE_PORT_DOM") == "true" {
		if a := domAdapterFor(vendor); a != nil {
			lines = append(lines, a.collect(dctx, addr, creds, tg.ID, ifNames, now)...)
		} else {
			lines = append(lines, collectDOMSensors(dctx, addr, creds, tg.ID, vendor, now)...)
		}
	}
	// Topology enrichment: interface IP → ifName (reuses the ifName map already
	// walked for interface metrics; one extra ipAddrTable walk). Lets BGP-LS
	// links (interface IPs) resolve to real port names + join to metrics.
	if ifNames != nil {
		// Its OWN deadline: this walk names the device's addresses, which is how
		// topology and the SD-WAN overlay recognise the device at all (an edge
		// whose SD-WAN MIBs do not answer is identified by its transport
		// address). Run on the leftover of the metric walks' budget, it was
		// cut off on slower agents and the device silently had no addresses
		// (lab 2026-10-10: one cEdge of four published any).
		ectx, ecancel := context.WithTimeout(ctx, 8*time.Second)
		m, err := ipIfNameMap(ectx, addr, creds, ifNames)
		ecancel()
		if err != nil {
			// Enrichment is best-effort, but its FAILURE is not benign: it is
			// reported rather than vanishing into an empty map.
			out.enrichErr = err.Error()
			logEnrichFailure(tg.ID, err)
		}
		if len(m) > 0 {
			out.ifaddr = m
		}
		out.ifindex = ifNames // ifIndex → ifName, for the EntityResolver (C7.1)
		out.ifalias, out.ifaliasRead = ifAliases, ifAliasesOK && ifNamesOK
		out.iftype, out.iftypeRead = ifTypes, ifTypesOK && ifNamesOK
		// An address whose port has no name is left out of m, so without the whole
		// name table the address walk is not the device's whole answer either.
		namesAnswered := ifNamesOK && len(ifNames) > 0
		out.ifindexComplete = namesAnswered
		out.ifaddrComplete = namesAnswered && err == nil
	}
	cancel()
	out.lines = lines
	out.events = events
	out.id = tg.ID
	return out
}

// vendorLabel resolves the metric's vendor tag from the enterprise number.
func vendorLabel(enterprise int, ok bool) string {
	if !ok {
		return "generic"
	}
	if v := vendorForEnterprise(enterprise); v != "" {
		return v
	}
	return "unknown"
}

// IF-MIB columns for interface-name translation. ifName is the short,
// operator-facing port name (Gi0/1, ge-0/0/1, Ethernet1, ethernet-1/1);
// ifDescr is the fallback for platforms that leave ifName blank.
var (
	ifNameOID  = []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1}  // IF-MIB::ifName
	ifDescrOID = []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 2}      // IF-MIB::ifDescr
	ifAliasOID = []int{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18} // IF-MIB::ifAlias (operator circuit ID)
	// ipAdEntIfIndex (IP-MIB ipAddrTable): index = the interface's IPv4 address,
	// value = its ifIndex. Maps interface IP → ifName, the bridge BGP-LS needs
	// (its link descriptors identify interfaces by IP, not name) so a Logical-
	// topology link can show real port names + join to interface metrics.
	ipAdEntIfIndexOID = []int{1, 3, 6, 1, 2, 1, 4, 20, 1, 2}
)

// ipIfNameMap walks ipAddrTable and resolves each interface IPv4 to its ifName via
// the already-walked ifIndex→ifName map (no extra ifName walk).
//
// Three states, not two: a FAILED walk is returned as an error (the caller folds
// it into the collector's LastError) while a device with no ipAddrTable yields an
// empty map and no error. They used to share one `return nil`, so a device that
// stopped answering the walk was indistinguishable from one that genuinely has
// no IP addresses — and the topology enrichment it feeds just quietly went blank.
func ipIfNameMap(ctx context.Context, addr string, creds snmpCreds, ifNames map[string]string) (map[string]string, error) {
	rows, err := snmpWalkColumn(ctx, addr, creds, ipAdEntIfIndexOID)
	if err != nil {
		return nil, fmt.Errorf("ipAddrTable walk on %s: %w", addr, err)
	}
	if len(rows) == 0 {
		return nil, nil // genuinely no IP addresses on this device
	}
	out := make(map[string]string, len(rows))
	for ip, v := range rows {
		if name := ifNames[strconv.FormatInt(valueInt(v), 10)]; name != "" {
			out[ip] = name
		}
	}
	return out, nil
}

// ifAliasMapChecked walks ifAlias keyed by ifIndex — the operator-assigned interface
// description / circuit ID (RFC 2863). Unlike ifName/ifDescr it is the human's
// own label ("WAN-to-AWS", "Circuit ID 7Y-XYZ"), reboot-persistent, and a
// grounding token that can intersect a seam/intent. Best-effort: a device with
// no descriptions configured yields an empty map and metrics carry ifAlias="".
//
// It also says whether the walk finished, so the interface bridge never
// replaces a device's descriptions with a failed walk's empty answer (the
// metric labels treat both as "no description").
func ifAliasMapChecked(ctx context.Context, addr string, creds snmpCreds) (map[string]string, bool) {
	out := map[string]string{}
	rows, err := snmpWalkColumn(ctx, addr, creds, ifAliasOID)
	if err != nil {
		return out, false
	}
	for idx, v := range rows {
		// sanitizeLabel, not TrimSpace: ifAlias is operator-typed free text that
		// becomes a VictoriaMetrics LABEL. Unbounded length/control chars there
		// are a cardinality + exposition hazard (caps.go, audit PIPE-MED-11).
		if s := sanitizeLabel(string(v.raw)); s != "" {
			out[idx] = s
		}
	}
	return out, true
}

// ifTypeOID is IF-MIB ifType (IANAifType), the interface's medium.
var ifTypeOID = []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 3}

// ifTypeMapChecked walks ifType keyed by ifIndex, as decimal text (the bridge
// validates it: ifbridge.ParseIfType), and says whether the walk finished, so a
// failed walk never replaces a device's last-known types with nothing.
func ifTypeMapChecked(ctx context.Context, addr string, creds snmpCreds) (map[string]string, bool) {
	out := map[string]string{}
	rows, err := snmpWalkColumn(ctx, addr, creds, ifTypeOID)
	if err != nil {
		return out, false
	}
	for idx, v := range rows {
		if n := valueInt(v); n > 0 {
			out[idx] = strconv.FormatInt(n, 10)
		}
	}
	return out, true
}

// ifNameMap walks ifName keyed by ifIndex, filling any blank from ifDescr, so
// interface metrics carry the physical port a NOC operator actually reads.
// Best-effort: an unreachable/blank table yields an empty map and the caller
// falls back to "ifIndex N" rather than dropping the metric.
func ifNameMap(ctx context.Context, addr string, creds snmpCreds) map[string]string {
	out, _ := ifNameMapChecked(ctx, addr, creds)
	return out
}

// ifNameMapChecked is ifNameMap plus whether the result is the whole table: at least
// one of the two columns was walked to its end. A walk cut off by the deadline keeps
// the rows it read, which is enough to label metrics but not to say a port is gone.
func ifNameMapChecked(ctx context.Context, addr string, creds snmpCreds) (map[string]string, bool) {
	out := map[string]string{}
	// sanitizeLabel, not TrimSpace: ifName/ifDescr become the `ifName` LABEL on
	// every interface series, so an unbounded or control-char-bearing value is a
	// cardinality/exposition hazard, not cosmetics (caps.go, audit PIPE-MED-11).
	complete := false
	if rows, err := snmpWalkColumn(ctx, addr, creds, ifNameOID); err == nil {
		complete = true
		for idx, v := range rows {
			if s := sanitizeLabel(string(v.raw)); s != "" {
				out[idx] = s
			}
		}
	}
	if descr, err := snmpWalkColumn(ctx, addr, creds, ifDescrOID); err == nil {
		complete = true
		for idx, v := range descr {
			if _, ok := out[idx]; ok {
				continue
			}
			if s := sanitizeLabel(string(v.raw)); s != "" {
				out[idx] = s
			}
		}
	}
	return out, complete
}

// valueInt coerces an SNMP value to an integer for metric emission. Counters,
// gauges, timeticks are unsigned; INTEGER is signed.
func valueInt(v berVal) int64 {
	switch v.tag {
	case 0x41, 0x42, 0x43, 0x46: // Counter32, Gauge32, TimeTicks, Counter64
		return int64(decodeUint(v.raw)) // #nosec G115 -- SNMP counter; int64 range covers Counter32/64 telemetry
	default:
		return decodeInt(v.raw)
	}
}

// derivedMemPercent turns per-pool used/free byte counts into
// device_mem_percent{index} samples: the VictoriaMetrics line and, from the same
// computation so the two cannot disagree, the canonical metric event for the
// correlation bus (family device_resource, Index = the pool — the shape a native
// per-row device_mem_percent such as Juniper's jnxOperatingBuffer already has).
// The event carries the percentage at the line's two-decimal precision. A pool
// missing either half, or with a zero total, yields nothing — never a guessed
// 0 % or 100 %.
func derivedMemPercent(device, vendor string, used, free map[string]int64, now int64) ([]string, []MetricEvent) {
	idxs := make([]string, 0, len(used))
	for idx := range used {
		idxs = append(idxs, idx)
	}
	sort.Strings(idxs)
	var lines []string
	var events []MetricEvent
	for _, idx := range idxs {
		u := used[idx]
		f, ok := free[idx]
		if !ok || u < 0 || f < 0 || u+f <= 0 {
			continue
		}
		pct := float64(u) * 100 / float64(u+f)
		lines = append(lines, fmt.Sprintf("device_mem_percent{device=%q,vendor=%q,index=%q,source=\"derived\"} %.2f %d",
			device, vendor, idx, pct, now))
		if ev, ok := buildMetricEvent("device_mem_percent", device, vendor, idx, "", "", int64(math.Round(pct)), now); ok {
			ev.Value = math.Round(pct*100) / 100
			events = append(events, ev)
		}
	}
	return lines, events
}

// ospfNeighborAddr turns an ospfNbrTable row index (ospfNbrIpAddr +
// ospfNbrAddressLessIndex, e.g. "172.16.40.41.0") into the neighbour address
// the adjacency contract and every reader use ("172.16.40.41"). Any other
// shape is returned unchanged — never guessed at.
func ospfNeighborAddr(idx string) string {
	parts := strings.Split(idx, ".")
	if len(parts) != 5 {
		return idx
	}
	for _, p := range parts[:4] {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return idx
		}
	}
	return strings.Join(parts[:4], ".")
}

// scaleOverflowLogAt rate-limits the profile-Scale overflow log (one line a
// minute across the collector). An overflowing sample is dropped, never wrapped.
var scaleOverflowLogAt atomic.Int64

func logScaleOverflow(device, metric string) {
	now := time.Now().Unix()
	if last := scaleOverflowLogAt.Load(); now-last >= 60 && scaleOverflowLogAt.CompareAndSwap(last, now) {
		log.Printf("snmpmetrics: %s on device=%s overflows int64 after its profile scale — sample dropped", metric, device)
	}
}

// enrichFailLogAt rate-limits the per-device enrichment failure log (one line
// a minute across the collector; the status LastError carries the rest).
var enrichFailLogAt atomic.Int64

func logEnrichFailure(device string, err error) {
	now := time.Now().Unix()
	if last := enrichFailLogAt.Load(); now-last >= 60 && enrichFailLogAt.CompareAndSwap(last, now) {
		log.Printf("snmpmetrics: interface-address walk FAILED device=%s: %v — topology cannot match this device by its interface addresses this cycle", device, err)
	}
}
