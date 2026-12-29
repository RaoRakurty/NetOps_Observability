// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ai_troubleshoot_deps.go — the SERVER half of ai.TroubleshootDeps (IRIS Phase
// A). The ai package owns no store and holds no ambient authority: it declares
// five read-only seams and this file fills them, for ONE request, with the same
// gates the corresponding HTTP handlers use.
//
// §3a is the whole point of the file. Every closure below scopes by the
// PRINCIPAL, not by an argument:
//
//	ResolveDevice      canSeeDevice over s.discovery, exactly as the collect
//	                   handler and moduleDeviceHealth do.
//	ProtocolDiagnostic the resolved device again + the same infrastructure:WRITE
//	                   gate the collect endpoint requires before a device is
//	                   touched; capture goes through the shared pdRunCollection
//	                   (redacted at capture, audited with the sensitive tag).
//	SecurityFindings   secapi.ListFindings — the same scope()/ListBody/decoder
//	                   path GET /api/security/findings takes.
//	TopologyContext    visibleDevices + gatherTopoLinks (the /api/topology/view
//	                   inputs), the tenant-scoped seam store, and the path graph's
//	                   tenant+cross-scoped reads.
//	CaseTimeline       loadCorrSlice under the caller's ClickHouse tenant scope,
//	                   PLUS the strict app-side check aiDataSource.corrRowVisible
//	                   applies (untagged correlation intel is platform-only).
//
// An unknown id and another tenant's id are both ai.ErrNotFound — never
// "forbidden", never a leaked existence signal. A capability that is not wired
// on this deployment leaves its field NIL, so the tool is not registered at all
// and the assistant cannot answer from it (honesty over coverage).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"netops/backend/internal/changeapi"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netops/backend/ai"
	"netops/backend/collectors"
	"netops/backend/internal/aientitlement"
	"netops/backend/internal/bgpdepth"
	"netops/backend/internal/casebrief"
	"netops/backend/internal/chschema"
	"netops/backend/internal/configdrift"
	"netops/backend/internal/configstore"
	"netops/backend/internal/dem"
	"netops/backend/internal/dem/experience"
	"netops/backend/internal/devbaseline"
	"netops/backend/internal/devmon"
	"netops/backend/internal/devreach"
	"netops/backend/internal/entityalias"
	"netops/backend/internal/irisglossary"
	"netops/backend/internal/lanepresence"
	nlqast "netops/backend/internal/nlquery/ast"
	"netops/backend/internal/nlquery/mql"
	"netops/backend/internal/nlquery/plan"
	"netops/backend/internal/nlquery/resolve"
	"netops/backend/internal/nlquery/seasonal"
	"netops/backend/internal/noclabel"
	"netops/backend/internal/oslog"
	"netops/backend/internal/owner"
	"netops/backend/internal/platformdb"
	"netops/backend/internal/probetarget"
	"netops/backend/internal/protocoldiag"
	"netops/backend/internal/rca"
	"netops/backend/internal/rcaresolution"
	"netops/backend/internal/showparse"
	"netops/backend/internal/tac"
	"netops/backend/models"
	"netops/backend/pathgraph"
	"netops/backend/secapi"
	"netops/backend/topology"
)

// Bounds for the assistant's reads. Each is deliberately tighter than the HTTP
// surface's: this data becomes prompt text, and the prompt budget is ours to
// defend (LLM04/LLM10).
const (
	aiTopoTimeout      = 6 * time.Second // adjacency/metric gather deadline (§9: all IO has a timeout)
	aiTopoMaxNeighbors = 200             // adjacencies reported for ONE device (the SUBJECT's own edges, see aiDeviceNeighbors)
	aiFindingsMaxLimit = 50              // hard cap on findings handed to a prompt

	// ── IRIS Phase A4 bounds ────────────────────────────────────────────────
	// The state battery's own defaults (60s per device, 5m per run) are sized
	// for a fleet sweep. An assistant turn has a 45s wall-clock budget for the
	// WHOLE investigation, so the battery is narrowed here — a state read that
	// outlived the turn would be paid for and thrown away.
	aiStateDeviceTimeout = 12 * time.Second
	aiStateTotalTimeout  = 15 * time.Second
	// aiStateGapLines bounds the raw (already redacted) lines one unreadable
	// capture contributes as honest fallback evidence.
	aiStateGapLines = 6
	// aiStateMaxRows bounds the TYPED rows one area may project, before the ai
	// package applies its own per-area prompt cap.
	aiStateMaxRows = 120
	// aiStateCPUHighPct / aiStateMemHighPct are the control-plane pressure
	// thresholds behind `state:platform=cpu_high` / `=mem_high`. They are the
	// design's own proactive-check numbers (model doc §3.4, "CPU >90 %").
	aiStateCPUHighPct = 90.0
	aiStateMemHighPct = 90.0

	// aiBGPTimeout bounds the whole outbound RPKI / announcement gather for one
	// assistant answer (§9: all IO has a timeout).
	aiBGPTimeout = 8 * time.Second
	// aiBGPStatusLookups bounds how many watched prefixes get a live
	// announced-origin lookup on a watchlist read. The rest are listed without a
	// status, which the tool renders as "no status", never as "not announced".
	aiBGPStatusLookups = 5
	// aiBGPFeedScan bounds how many ring entries are scanned to satisfy a
	// prefix-filtered feed read.
	aiBGPFeedScan = 200

	// aiMemoryTimeout bounds one investigation-memory recall (§9: all IO has a
	// timeout). Memory is a small, indexed, tenant-scoped read; if it cannot
	// answer inside this, the turn is better off without it than late.
	aiMemoryTimeout = 3 * time.Second
)

// aiStateBattery is the shipped show-first state battery, compiled ONCE. It is
// immutable after construction (its own package documents that), so sharing it
// across requests is safe and rebuilding it per request would re-validate 500+
// rendered command forms for nothing.
var aiStateBattery = sync.OnceValue(protocoldiag.DefaultStateBattery)

// aiTroubleshootDeps builds the Phase-A read seams for ONE request. Fields are
// left nil when the backing subsystem is absent on this deployment; the tool
// registry then simply does not expose that tool.
//
// It is also the ONE place this lane applies the operator-visibility restriction
// (Tenant.OperatorRestricted). It is the sole constructor for every Phase-A seam
// and it holds the claims before any of them close over them, so a rule applied
// here cannot be forgotten by a seam added later — which is the property that
// matters, because there are thirteen of them and they read thirteen different
// stores.
//
// The rule is resolved with the SAME resolver the logs path uses
// (operatorTelemetryRestriction) rather than a second copy of it, and BOTH of its
// answers mean the same thing here: no seam is wired, so no troubleshooting tool
// is registered, so the assistant cannot ground an answer on a restricted tenant.
//
//   - deny — the operator has scoped INTO a restricted tenant. Nothing of that
//     tenant is readable, and this lane reads its inventory, its live CLI output,
//     its findings, its case timeline, its topology and its BGP posture.
//
//   - exclude is non-empty — a tenant is restricted while the operator is in the
//     cross-tenant Global view. A row-level exclusion cannot be PROVEN on this
//     lane: three of the row types it returns (bgpwatch.WatchEntry, a decoded
//     secapi finding, a BGP feed update) carry no tenant id at all, and the seams
//     fuse into free prose rather than a table a filter can be applied to. Fail closed: the operator selects a
//     tenant, where the rule is exact, or asks a question these tools do not
//     answer. This is the posture aiBGPFeedRecent already takes for its own ring.
//
// The log tool is unaffected: ai_datasource_ops.go applies the tenant_id form of
// the same restriction per query, so the assistant keeps its most-used evidence
// class with an exact exclusion.
func (s *server) aiTroubleshootDeps(r *http.Request, claims jwtClaims) ai.TroubleshootDeps {
	deps := ai.TroubleshootDeps{}
	if s == nil {
		return deps
	}
	tenant, cross := principalTenant(claims)
	if exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross); deny || len(exclude) > 0 {
		return deps
	}
	if s.discovery != nil {
		deps.ResolveDevice = s.aiResolveDevice(claims)
		deps.DeviceFacts = s.aiDeviceFacts(claims)
		deps.ProtocolDiagnostic = s.aiProtocolDiagnostic(r, claims)
		deps.TopologyContext = s.aiTopologyContext(claims)
		deps.NetworkTopology = s.aiNetworkTopology(claims)
		// The WAN reads of one device (NetClaw ingestion Batch 2): each answers
		// from what was already collected and says so when a source is unread.
		deps.OverlayState = s.aiOverlayState(claims)
		deps.TunnelState = s.aiTunnelState(claims)
		deps.PathEvidence = s.aiPathEvidence(claims)
		// The state seam is ALWAYS wired when there is an inventory: with no
		// capture transport it answers with the read-only command list and an
		// honest NotWired, which is the useful answer — not silence.
		deps.DeviceState = s.aiDeviceState(r, claims)
	}
	// BGP operations reads. The watchlist needs the PG app-state store and the
	// feed needs its own feature flag; each seam is wired only when its source
	// exists, so a tool that could only answer "nothing" is never registered.
	if s.bgpWatch != nil {
		deps.BGPWatchlist = s.aiBGPWatchlist(claims)
		if s.bgpFetch != nil {
			deps.BGPRPKI = s.aiBGPRPKI(claims)
		}
	}
	if s.bgpFeed != nil {
		deps.BGPFeedRecent = s.aiBGPFeedRecent(claims)
	}
	if s.secAPI != nil {
		deps.SecurityFindings = s.aiSecurityFindings(claims)
	}
	deps.CaseTimeline = s.aiCaseTimeline(claims)
	// NetClaw ingestion Batch 3: the workspace's synthetic probes. The catalogue
	// is always built (an operator declares probes before enabling collection),
	// so the seam is wired whenever it exists and says when nothing has run.
	if s.demTargets != nil {
		deps.ProbeResults = s.aiProbeResults(claims)
	}
	// N-I3: active probes from this server to the caller's own targets. Wired
	// whenever there is an inventory or a probe catalogue to aim at; whether a
	// probe may run is the Policy Engine's call (aiNetProbeGate), per request.
	if s.discovery != nil || s.demTargets != nil {
		deps.ActiveProbe = s.aiActiveProbe(claims)
	}
	// N-F3: the workspace's recorded knowledge — approved runbooks and closed
	// incidents with their recorded fixes. Wired when either store exists.
	if s.tenantRunbooks != nil || s.incidentTimeMetrics != nil {
		deps.WorkspaceKnowledge = s.aiWorkspaceKnowledge(claims)
	}
	// IRIS Phase B: investigation memory. Wired only when the store exists, so a
	// deployment without it never exposes a tool that could only answer nothing.
	if s.irisMemory != nil {
		deps.RecallInvestigations = s.aiRecallInvestigations(claims)
	}
	// The Iris RCA contract (tracker 337 N-B1): the engine's own report,
	// projected. It rides the same tenant-scoped slice read as the RCA page.
	deps.RCAResult = s.aiRCAResult(r, claims)
	// N-F4: similar past incidents, from the caller's own closed history.
	if s.incidentFP != nil {
		deps.SimilarIncidents = s.aiSimilarIncidents(claims)
	}
	// Iris change assistance: before/after change baselines of one device.
	if s.deviceBaselines != nil && s.discovery != nil {
		deps.DeviceBaseline = s.aiDeviceBaseline(r, claims)
		deps.DeviceBaselineAt = s.aiDeviceBaselineAt(claims)
	}
	// Configuration change history (design item 10). Wired only when config
	// backup is enabled — the version register and the drift state it reads
	// exist only then.
	if s.configBackup != nil && s.configDrift != nil {
		deps.RecentChanges = s.aiRecentChanges(claims)
		deps.ConfigDiff = s.aiConfigDiff(r, claims)
	}
	// Read-only change assistance (2026-11-18): one change record from the
	// caller's own ITSM connection, for Iris's change-plan review. Wired only when
	// the ITSM configuration store exists.
	if s.itsmCfg != nil {
		deps.ChangeTicket = s.aiChangeTicket(claims)
	}
	// The NL query compiler (tracker 337 N-C5): interpret-only, and only for a
	// caller who could run the same question on /api/ai/query/compile.
	deps.CompileQuery = s.aiCompileQuery(r, claims)
	return deps
}

// ---- investigation memory (IRIS Phase B) ------------------------------------

// aiRecallInvestigations reads the CALLER'S OWN prior concluded investigations.
// The tenant and the cross flag come from the CLAIMS (the token is the
// authority), never from the query — so a recall can only ever see this
// tenant's memory, and the store refuses an unkeyed query outright (there is no
// tenant-wide dump to reach). A device argument was already resolved through the
// caller's own inventory by the tool, so another tenant's device name never gets
// this far.
func (s *server) aiRecallInvestigations(claims jwtClaims) func(context.Context, ai.Principal, ai.InvestigationQuery) ([]ai.InvestigationRow, error) {
	tenant, cross := principalTenant(claims)
	return func(ctx context.Context, _ ai.Principal, q ai.InvestigationQuery) ([]ai.InvestigationRow, error) {
		if s.irisMemory == nil {
			return nil, ai.ErrNotImplemented
		}
		if q.Limit <= 0 || q.Limit > ai.MaxRecallRows {
			q.Limit = ai.MaxRecallRows
		}
		ctx, cancel := context.WithTimeout(ctx, aiMemoryTimeout)
		defer cancel()
		return s.irisMemory.Recall(ctx, tenant, cross, q)
	}
}

// aiRecordInvestigation is the WRITE half: a finished skill chain hands its
// conclusion here, and it waits — in memory, bounded, per (tenant, subject) —
// for an operator to judge it on the feedback call. Nothing is persisted until
// then: an unjudged conclusion is forgotten, which is the correct outcome (a
// memory row's whole value is the outcome attached to it).
func (s *server) aiRecordInvestigation(claims jwtClaims) func(context.Context, ai.Principal, ai.ConcludedInvestigation) {
	tenant, _ := principalTenant(claims)
	return func(_ context.Context, _ ai.Principal, inv ai.ConcludedInvestigation) {
		s.irisPending.Stash(tenant, claims.Sub, inv)
	}
}

// aiToolAudit records one skill gather-step execution — or, when the tool is
// "next_skill", one chain SELECTION decision (IRIS Phase A2). The ai package
// never sees a token, so the ACTOR is added here; the entry itself carries
// argument NAMES only (§8: no PII, no values, in a log line), and `round` +
// `selected` make the whole investigation path reconstructible from the log.
func (s *server) aiToolAudit(claims jwtClaims) func(ai.ToolAuditEntry) {
	tenant, cross := principalTenant(claims)
	return func(e ai.ToolAuditEntry) {
		logInfo("ai", "tool", map[string]any{
			"tenant": tenant, "cross": cross, "sub": claims.Sub,
			"skill": e.Skill, "tool": e.Tool, "args": e.Args,
			"allowed": e.Allowed, "reason": e.Reason,
			"items": e.Items, "duration_ms": e.Duration,
			"round": e.Round, "selected": e.Selected,
		})
	}
}

// ---- device resolution ------------------------------------------------------

// aiResolveDevice maps an operator-facing device reference (name OR id) to one
// of the CALLER'S OWN devices. It is the same scan moduleDeviceHealth and the
// topology handlers use: the tenant filter is applied per device, before the
// name is compared, so a name that exists only in another tenant is simply not
// found (§3a rule 1 — the two cases must be indistinguishable).
func (s *server) aiResolveDevice(claims jwtClaims) func(context.Context, ai.Principal, string) (ai.DeviceRef, error) {
	return func(_ context.Context, _ ai.Principal, ref string) (ai.DeviceRef, error) {
		dev, ok := s.aiLookupDevice(claims, ref)
		if !ok {
			return ai.DeviceRef{}, ai.ErrNotFound
		}
		return ai.DeviceRef{
			ID: dev.ID, Name: dev.Name,
			Platform: pdPlatformString(dev), Vendor: dev.Vendor,
		}, nil
	}
}

// aiDeviceFactsTimeout bounds the discovered-facts read (inventory, links, the
// WAN-flavor inputs) — one read per turn, inside the 45 s skill-turn budget.
const aiDeviceFactsTimeout = 5 * time.Second

// aiDeviceFacts derives what Correlix has DISCOVERED about one of the caller's
// devices, for skill applicability (ai/skill_facts.go): the role and WAN
// flavor from the SAME classifier and inputs the topology surfaces use, the
// show-command dialect from the platform, the protocols it is SEEN to run from
// the discovered adjacencies, the BGP peer read and the SD-WAN overlay, and the
// configured collection methods.
//
// §3a: the device is resolved through the caller's own inventory (another
// tenant's device is ErrNotFound) and every input is the caller-scoped read the
// topology view takes (visibleDevicesFor, gatherTopoLinksFor,
// metricsScopeFiltersFor). An unread source leaves its facts UNKNOWN — it never
// becomes an absence.
func (s *server) aiDeviceFacts(claims jwtClaims) func(context.Context, ai.Principal, string) (ai.DeviceFacts, error) {
	return func(ctx context.Context, _ ai.Principal, deviceID string) (ai.DeviceFacts, error) {
		dev, ok := s.aiLookupDevice(claims, deviceID)
		if !ok {
			return ai.DeviceFacts{}, ai.ErrNotFound
		}
		tctx, cancel := context.WithTimeout(ctx, aiDeviceFactsTimeout)
		defer cancel()
		devs := s.visibleDevicesFor(claims)
		links, lerr := s.gatherTopoLinksFor(tctx, claims, devs)
		if lerr != nil {
			logWarn("ai", "adjacency evidence unread for device facts — protocol facts stay unknown",
				map[string]any{"device_id": dev.ID, "error": lerr.Error()})
			links = nil
		}
		wan := s.gatherWANFacts(tctx, devs, s.metricsScopeFiltersFor(claims))
		role := topology.RoleResult{Role: topology.DevRoleUnknown}
		for _, f := range toDeviceFacts(devs, nil, nil, links, wan) {
			if f.ID == dev.ID {
				role = topology.ClassifyDeviceRole(f)
				break
			}
		}
		pe := s.aiProtocolEvidence(tctx, dev, s.metricsScopeFiltersFor(claims))
		in := deviceFactInputs{dev: dev, role: role, links: links, linksRead: lerr == nil, externalBGP: wan.externalBGP[dev.ID],
			protoNeighbors: pe.neighbors, protoNeighborsRead: pe.neighborsRead, protoAdmin: pe.admin, bgpLocalAS: pe.bgpLocalAS,
			lanes: s.aiLanePresence(tctx, claims, dev)}
		if snap := s.sdwanOverlay.Load(); snap != nil {
			in.overlayRead = true
			if f, ok := snap.devFacts[dev.ID]; ok {
				in.overlay = &f
			}
		}
		return deriveDeviceFacts(in), nil
	}
}

// deviceFactInputs are the caller-scoped reads deriveDeviceFacts folds.
type deviceFactInputs struct {
	dev         models.Device
	role        topology.RoleResult
	links       []topoLink
	linksRead   bool
	externalBGP int
	overlayRead bool
	overlay     *collectors.OverlayDeviceFacts // nil: the device published no overlay facts
	// protoNeighbors: "ospf" / "isis" / "bgp" → the device reports at least one
	// neighbour row of that protocol (any state, any VRF). Seen only: no row is
	// NOT an absence — a walk of an unimplemented MIB and an empty table look
	// the same (tracker 415).
	protoNeighbors map[string]bool
	// protoNeighborsRead: proto → the neighbour read for this device ANSWERED
	// (rows or none). Only with it does "no rows" count toward an absence.
	protoNeighborsRead map[string]bool
	// protoAdmin: "ospf" / "ospfv3" / "isis" → the protocol's fresh admin-state
	// scalar (ospfAdminStat / ospfv3AdminStatus: enabled(1) disabled(2);
	// isisSysAdminState: on(1) off(2)). Absent key = the device did not answer
	// the GET, or the marker is stale — unknown, never "off".
	protoAdmin map[string]int
	// bgpLocalAS: the device reports a non-zero bgpLocalAs — a BGP process
	// exists. Seen only: "0 means no BGP" is vendor convention, not RFC 4273.
	bgpLocalAS bool
	// lanes: "syslog" / "trap" / "flow" → the device was seen sending on that
	// lane within lanepresence.Window. Seen only (tracker 415 (c)).
	lanes map[string]bool
}

// aiLanePresence reads whether ONE of the caller's devices was seen sending
// syslog, SNMP traps or flows in the last lanepresence.Window, through the SAME
// boundary the Logs and Flows pages use: the caller's own index pattern and
// per-document tenant filter (own stamped documents + untagged ones its
// unambiguous identities claim, tracker 370), the operator-visibility
// restriction (deny → nothing is read; Global-view exclusions ride as
// must_not / NOT IN), and for flows the caller's ClickHouse scope plus its flow
// tenant clause. The three reads run concurrently and are cut at ctx's
// deadline; a lane that failed, timed out or found nothing stays UNKNOWN.
func (s *server) aiLanePresence(ctx context.Context, claims jwtClaims, dev models.Device) map[string]bool {
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	if deny {
		return nil
	}
	ld := lanepresence.Device{ID: dev.ID, Name: dev.Name, Address: dev.Address}
	claim, _ := s.untaggedClaimFor(claims)
	tf := oslog.TenantFilter(tenant, cross, claim.Keys, claim.Addrs)
	var mustNot []any
	if len(exclude) > 0 {
		mustNot = append(mustNot, map[string]any{"terms": map[string]any{"tenant_id": exclude}})
	}
	now := time.Now()
	type seen struct {
		lane string
		ok   bool
	}
	results := make(chan seen, 3)
	jobs := 0
	for _, lg := range [...][2]string{{"syslog", "syslog"}, {"trap", "snmptrap"}} {
		body, ok := lanepresence.LogQuery(ld, now, lanepresence.Window, tf, mustNot)
		if !ok {
			continue
		}
		jobs++
		go func(lane, signal string, body map[string]any) {
			results <- seen{lane, aiLogHit(oslog.TenantIndexPattern(signal, tenant, cross), body)}
		}(lg[0], lg[1], body)
	}
	if clause, empty := s.flowTenantClauseFor(claims); !empty {
		if cond := s.tenantIDExcludeCondFor(claims, "tenant_id"); cond != "" {
			clause += " AND " + cond
		}
		if sql, ok := lanepresence.FlowSQL(ld, lanepresence.Window, clause); ok {
			jobs++
			scope := s.chTenantScopeFor(claims)
			go func() {
				rows, err := s.chRowsScope(ctx, scope, sql, "api:iris-device-facts")
				results <- seen{"flow", err == nil && len(rows) > 0}
			}()
		}
	}
	out := map[string]bool{}
	for i := 0; i < jobs; i++ {
		select {
		case r := <-results:
			if r.ok {
				out[r.lane] = true
			}
		case <-ctx.Done():
			return out
		}
	}
	return out
}

// aiLogHit runs one presence query (lanepresence.LogQuery) and reports whether
// it counted a document. Any failure reads as "not seen" (unknown).
func aiLogHit(index string, body map[string]any) bool {
	resp, err := openSearch("POST", "/"+index+"/_search", body)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	var out struct {
		Hits struct {
			Total struct {
				Value int64 `json:"value"`
			} `json:"total"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return false
	}
	return out.Hits.Total.Value > 0
}

// aiFactNeighborSeries are the neighbour-table series that prove a protocol is
// configured on a device: a row exists for each configured neighbour, whatever
// its state (SNMP OSPF-MIB ospfNbrState, the IS-IS adjacency lane, BGP peer
// state from BGP4-MIB, the VRF-peer and gNMI lanes).
var aiFactNeighborSeries = [...][2]string{
	{"ospf", "device_ospf_nbr_state"},
	{"isis", "device_isis_adj_state"},
	{"bgp", "device_bgp_peer_state"},
}

// protoEvidence is what one device's own protocol series say (tracker 415).
type protoEvidence struct {
	neighbors     map[string]bool // proto → at least one neighbour row
	neighborsRead map[string]bool // proto → the neighbour read answered
	admin         map[string]int  // "ospf" / "ospfv3" / "isis" → 1 enabled, 2 disabled
	bgpLocalAS    bool            // bgpLocalAs > 0
}

// aiFactAdminSeries are the admin-state scalars (generic SNMP profile, one GET
// each): only a GET that answers proves the MIB is instantiated, so these are
// what can establish "the protocol is off here".
var aiFactAdminSeries = [...][2]string{
	{"ospf", "device_ospf_admin_state"},
	{"ospfv3", "device_ospfv3_admin_state"},
	{"isis", "device_isis_admin_state"},
	{"bgpas", "device_bgp_local_as"},
}

// aiProtocolEvidence reads, at the caller's boundary (filters = the caller's
// extra_filters[]; never nil for a scoped principal), ONE device's neighbour
// rows per protocol and its admin-state scalars, each fresh within 15 minutes.
// The device is matched by id or name (the gNMI lanes label by target name);
// an identity that is not a plain token is left out rather than escaped. A
// failed read leaves its protocol unknown — never absent.
func (s *server) aiProtocolEvidence(ctx context.Context, dev models.Device, filters []string) protoEvidence {
	pe := protoEvidence{neighbors: map[string]bool{}, neighborsRead: map[string]bool{}, admin: map[string]int{}}
	var ids []string
	for _, id := range []string{dev.ID, dev.Name} {
		if aiFactToken(id) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return pe
	}
	sel := `{device=~"` + strings.ReplaceAll(strings.Join(ids, "|"), ".", `\\.`) + `"}`
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, ps := range aiFactNeighborSeries {
		wg.Add(1)
		go func(proto, metric string) {
			defer wg.Done()
			got, ok := s.qVecByScoped(ctx, `count by (device) (last_over_time(`+metric+sel+`[15m]))`, "device", filters)
			if !ok {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			pe.neighborsRead[proto] = true
			for dv, n := range got {
				if n > 0 && slices.Contains(ids, dv) {
					pe.neighbors[proto] = true
				}
			}
		}(ps[0], ps[1])
	}
	for _, as := range aiFactAdminSeries {
		wg.Add(1)
		go func(key, metric string) {
			defer wg.Done()
			got, ok := s.qVecByScoped(ctx, `max by (device) (last_over_time(`+metric+sel+`[15m]))`, "device", filters)
			if !ok {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for dv, v := range got {
				if !slices.Contains(ids, dv) {
					continue
				}
				if key == "bgpas" {
					pe.bgpLocalAS = pe.bgpLocalAS || v > 0
					continue
				}
				switch {
				case v == 1:
					pe.admin[key] = 1 // enabled wins over another identity's disabled
				case v == 2 && pe.admin[key] != 1:
					pe.admin[key] = 2
				}
			}
		}(as[0], as[1])
	}
	wg.Wait()
	return pe
}

// aiFactToken admits a device identity into a PromQL regex selector only when
// it is a plain token ([A-Za-z0-9._:-]), so no caller- or device-supplied text
// can widen the match.
func aiFactToken(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == ':', r == '-':
		default:
			return false
		}
	}
	return true
}

// deriveDeviceFacts is the pure fold behind aiDeviceFacts. Every fact it sets
// is an OBSERVATION; an absence is recorded only where the source that would
// show the fact was read for this device (the overlay snapshot, the configured
// collection methods). Everything else stays unknown.
func deriveDeviceFacts(in deviceFactInputs) ai.DeviceFacts {
	var f ai.DeviceFacts
	// Role: only a classification the classifier itself rates strong or medium
	// — a weak guess must not rule a method out.
	if in.role.Role != topology.DevRoleUnknown && (in.role.Confidence == topology.RoleConfStrong || in.role.Confidence == topology.RoleConfMedium) {
		f.SetValue(ai.FactRole, in.role.Role)
		if in.role.WANFlavor != "" {
			f.SetValue(ai.FactWANFlavor, in.role.WANFlavor)
		}
	}
	// Dialect: an empty platform is unknown; a platform that resolves to no
	// supported dialect is "none" (the state battery has no commands for it).
	if platform := pdPlatformString(in.dev); platform != "" {
		if d, ok := showparse.DialectFromPlatform(platform); ok {
			f.SetValue(ai.FactDialect, string(d))
		} else {
			f.SetValue(ai.FactDialect, ai.DialectNone)
		}
	}
	// Adjacency evidence from the discovered links: LLDP/CDP neighbours, and the
	// IGP a BGP-LS link was learned from.
	if in.linksRead {
		for _, l := range in.links {
			if l.Source != in.dev.ID && l.Target != in.dev.ID {
				continue
			}
			proto := strings.ToLower(l.SourceProto)
			if strings.Contains(proto, "lldp") || strings.Contains(proto, "cdp") {
				f.Observe(ai.FactAdjacency, "lldp", true)
			}
			igp := strings.ToLower(l.IGP)
			switch {
			case strings.HasPrefix(igp, "isis"):
				f.Observe(ai.FactAdjacency, "isis", true)
			case strings.HasPrefix(igp, "ospf"):
				f.Observe(ai.FactAdjacency, "ospf", true)
			}
		}
	}
	if in.externalBGP > 0 {
		f.Observe(ai.FactAdjacency, "bgp", true)
	}
	// Telemetry lanes the device was seen sending on: seen only.
	for _, lane := range []string{"syslog", "trap", "flow"} {
		if in.lanes[lane] {
			f.Observe(ai.FactTelemetry, lane, true)
		}
	}
	// Neighbour rows the device itself reports (any state, any VRF): seen.
	for _, proto := range []string{"ospf", "isis", "bgp"} {
		if in.protoNeighbors[proto] {
			f.Observe(ai.FactAdjacency, proto, true)
		}
	}
	// Admin-state scalars (tracker 415). Enabled is seen; a non-zero local AS
	// is a BGP process (seen only).
	if in.protoAdmin["ospf"] == 1 || in.protoAdmin["ospfv3"] == 1 {
		f.Observe(ai.FactAdjacency, "ospf", true)
	}
	if in.protoAdmin["isis"] == 1 {
		f.Observe(ai.FactAdjacency, "isis", true)
	}
	if in.bgpLocalAS {
		f.Observe(ai.FactAdjacency, "bgp", true)
	}
	// ABSENT only when the MIB itself says off, the marker is fresh, and the
	// neighbour read answered with no rows. OSPF needs BOTH versions off
	// (owner 2026-11-19: never conclude "no OSPF" from OSPFv2 alone — a v3-only
	// router reports ospfAdminStat disabled). Any missing piece → unknown.
	noRows := func(proto string) bool { return in.protoNeighborsRead[proto] && !in.protoNeighbors[proto] }
	if in.protoAdmin["isis"] == 2 && noRows("isis") {
		f.Observe(ai.FactAdjacency, "isis", false)
	}
	if in.protoAdmin["ospf"] == 2 && in.protoAdmin["ospfv3"] == 2 && noRows("ospf") {
		f.Observe(ai.FactAdjacency, "ospf", false)
	}
	// The SD-WAN overlay: when the snapshot was read, a device with no overlay
	// peers is established NOT to be an overlay member; BFD is observed when its
	// tunnels carry sessions (an absence of BFD elsewhere is not knowable here).
	if in.overlayRead {
		member, bfd := false, false
		if in.overlay != nil {
			for _, p := range in.overlay.Peers {
				member = true
				for _, cp := range p.ColorPairs {
					if cp.Sessions > 0 {
						bfd = true
					}
				}
			}
		}
		f.Observe(ai.FactAdjacency, "overlay", member)
		if bfd {
			f.Observe(ai.FactAdjacency, "bfd", true)
		}
	}
	// Collection: the CONFIGURED methods are a complete statement for the three
	// collector methods (an unaddressed device has none and stays unknown).
	if methods := devmon.Methods(in.dev); len(methods) > 0 {
		have := map[string]bool{}
		for _, m := range methods {
			have[m] = true
		}
		for _, m := range []string{devmon.MethodSNMP, devmon.MethodGNMI, devmon.MethodController} {
			f.Observe(ai.FactTelemetry, m, have[m])
		}
	}
	return f
}

// aiLookupDevice is the shared, tenant-scoped inventory lookup. The tenant and
// cross flag come from the CLAIMS (the token is the authority), never from an
// argument the caller could shape.
func (s *server) aiLookupDevice(claims jwtClaims, ref string) (models.Device, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || s.discovery == nil {
		return models.Device{}, false
	}
	tenant, cross := principalTenant(claims)
	for _, dev := range s.discovery.Devices() {
		if !canSeeDevice(dev, tenant, cross) {
			continue
		}
		if strings.EqualFold(dev.Name, ref) || strings.EqualFold(dev.ID, ref) {
			return dev, true
		}
	}
	return models.Device{}, false
}

// ---- protocol diagnostics ---------------------------------------------------

// aiProtocolDiagnostic runs the protocoldiag catalog → collect → analyze
// contract for one device, projected for the assistant.
//
// It collects ONLY when a CommandRunner is wired AND the caller holds
// infrastructure:WRITE — the exact gate handleProtocolDiagCollect requires,
// because a live capture is an operation against a device, not a read of stored
// state. Otherwise it returns the curated read-only command bundle with
// NotWired set: the assistant then hands the operator commands to run instead
// of inventing a capture that never happened.
func (s *server) aiProtocolDiagnostic(r *http.Request, claims jwtClaims) func(context.Context, ai.Principal, ai.DiagnosticRequest) (ai.DiagnosticReport, error) {
	return func(ctx context.Context, _ ai.Principal, req ai.DiagnosticRequest) (ai.DiagnosticReport, error) {
		dev, ok := s.aiLookupDevice(claims, req.DeviceID)
		if !ok {
			return ai.DiagnosticReport{}, ai.ErrNotFound
		}
		cat := s.pdCatalog()
		issue, ok := aiPickDiagIssue(cat, req.Protocol, req.IssueID)
		if !ok {
			return ai.DiagnosticReport{}, fmt.Errorf("no diagnostic scenario for protocol %q issue %q", req.Protocol, req.IssueID)
		}
		vendor := protocoldiag.VendorFromPlatform(pdPlatformString(dev))
		rep := ai.DiagnosticReport{
			DeviceID: dev.ID, DeviceName: dev.Name,
			Protocol: string(issue.Protocol), IssueID: issue.ID, IssueTitle: issue.Title,
			IssueSummary: issue.Description, RulesetVersion: protocoldiag.RulesetVersion,
		}
		for _, c := range pdBundleView(issue, vendor) {
			rep.Commands = append(rep.Commands, ai.DiagnosticCommand{
				SpecID: c.SpecID, Purpose: c.Purpose, Command: c.Command,
			})
		}

		switch {
		case s.protocolCollector == nil:
			rep.NotWired = "live collection is not wired on this deployment — no output was captured"
			return rep, nil
		case !s.roles.Allows(claims.Role, "infrastructure", LevelWrite):
			// A capture is a device operation. A read-only operator gets the
			// bundle to hand to someone who may run it — never a silent skip.
			rep.NotWired = "running a live capture needs infrastructure write access, which this account does not have — no output was captured"
			return rep, nil
		}

		col, err := s.pdRunCollection(ctx, dev, issue.ID, protocoldiag.Target{})
		if err != nil {
			// Never a silent failure (§10) and never a fabricated capture: the
			// operator gets the commands plus the honest reason.
			logWarn("ai", "protocol diagnostic collection failed", map[string]any{
				"device_id": dev.ID, "issue_id": issue.ID, "error": err.Error(),
			})
			rep.NotWired = "the live capture did not complete on this device — no output was analysed"
			return rep, nil
		}
		// §8: a live capture is the moment secrets could be read off a device —
		// audited with the sensitive tag, exactly as the HTTP collect path is.
		s.pdAudit(r, claims, deviceTenant(dev), "protocol_diagnostics.collect", map[string]any{
			"device_id": dev.ID, "issue_id": issue.ID,
			"commands": len(col.Commands), "via": "ai_assistant",
		})

		// D-4 — REPORT WHAT ACTUALLY HAPPENED. A collection can come back with
		// every command errored and zero bytes captured (proven live on the lab
		// spines: 20 of 20 read-only commands rejected). Setting Collected=true
		// unconditionally turned that into "the diagnostic ran and no known
		// signature matched", which an operator reads as "we looked, the
		// protocol is fine". The per-command outcome is carried onto the report
		// so a PARTIAL capture degrades honestly too (§10: no silent failures).
		rep.Commands = rep.Commands[:0]
		captured := 0
		for _, cc := range col.Commands {
			cmd := ai.DiagnosticCommand{
				SpecID:  cc.SpecID,
				Purpose: cc.Purpose,
				Command: cc.Command,
				Error:   clampString(cc.Err, pdMaxTargetField),
			}
			if strings.TrimSpace(cc.Output) != "" {
				captured++
			}
			rep.Commands = append(rep.Commands, cmd)
		}
		rep.Attempted = true
		rep.Total = len(col.Commands)
		rep.Failed = rep.Total - captured
		if captured == 0 {
			rep.CollectFailed = pdNothingCapturedReason(col)
			logWarn("ai", "protocol diagnostic captured no output", map[string]any{
				"device_id": dev.ID, "issue_id": issue.ID,
				"commands": rep.Total, "failed": rep.Failed,
			})
			return rep, nil
		}

		res := s.pdAnalyzer().Analyze(col)
		rep.Collected = true
		rep.Unmatched = res.Unmatched
		for _, f := range res.Findings {
			rep.Findings = append(rep.Findings, ai.DiagnosticFinding{
				SignatureID: f.SignatureID, Verdict: f.Verdict, Cause: f.Cause,
				Remediation: f.Remediation, Confidence: string(f.Confidence),
				Command: f.Evidence.Command, EvidenceLine: f.Evidence.Line,
			})
		}
		return rep, nil
	}
}

// pdNothingCapturedReason is the honest sentence for a live capture in which no
// command produced output. It counts the failures and names the FIRST distinct
// device error, which is what tells an operator "the command set is wrong for
// this OS" apart from "the box is unreachable".
func pdNothingCapturedReason(col *protocoldiag.Collection) string {
	total, failed, first := len(col.Commands), 0, ""
	for _, cc := range col.Commands {
		if strings.TrimSpace(cc.Err) != "" {
			failed++
			if first == "" {
				first = strings.TrimSpace(cc.Err)
			}
		}
	}
	msg := fmt.Sprintf("the read-only commands were rejected by the device (%d of %d failed); no output was captured, so nothing was analysed",
		failed, total)
	if total > 0 && failed == 0 {
		msg = fmt.Sprintf("all %d read-only commands returned empty output; nothing was captured, so nothing was analysed", total)
	}
	if first != "" {
		msg += " — first error: " + clampString(first, pdMaxTargetField)
	}
	return msg
}

// aiPickDiagIssue resolves the catalog issue for a (protocol, optional issue id)
// pair. A named issue must EXIST and must belong to the requested protocol — a
// mismatch is refused rather than silently re-pointed, the same rule
// pdBuildCollection applies to the HTTP payload. With no issue named, the
// protocol's first authored scenario is the default.
func aiPickDiagIssue(cat *protocoldiag.Catalog, protocol, issueID string) (protocoldiag.Issue, bool) {
	proto := protocoldiag.Protocol(strings.ToLower(strings.TrimSpace(protocol)))
	if id := strings.TrimSpace(issueID); id != "" {
		issue, ok := cat.Issue(id)
		if !ok || issue.Protocol != proto {
			return protocoldiag.Issue{}, false
		}
		return issue, true
	}
	issues := cat.IssuesFor(proto)
	if len(issues) == 0 {
		return protocoldiag.Issue{}, false
	}
	return issues[0], true
}

// ---- security findings ------------------------------------------------------

// aiSecurityFindings lists the caller's OWN findings through secapi's non-HTTP
// read. The principal is built exactly as securityAuthz builds it (tenant,
// cross, and the visible device key/address sets that narrow untagged rows) —
// minus the HTTP gate, which is replaced by the same infrastructure:read check
// requirePerm would have applied.
func (s *server) aiSecurityFindings(claims jwtClaims) func(context.Context, ai.Principal, ai.FindingsQuery) ([]ai.SecurityFinding, error) {
	return func(_ context.Context, _ ai.Principal, q ai.FindingsQuery) ([]ai.SecurityFinding, error) {
		if !s.roles.Allows(claims.Role, "infrastructure", LevelRead) {
			return nil, ai.ErrForbidden
		}
		tenant, cross := principalTenant(claims)
		claim, _ := s.untaggedClaimFor(claims) // unambiguous identities only (tracker 370)
		p := secapi.Principal{
			Tenant: tenant, Cross: cross, Subject: claims.Sub,
			DeviceKeys: claim.Keys, DeviceAddrs: claim.Addrs,
		}
		f := secapi.Filters{Current: q.Current}
		if q.Severity != "" {
			f.Severity = []string{q.Severity}
		}
		if q.Seam != "" {
			f.Seam = []string{q.Seam}
		}
		if q.Device != "" {
			f.Device = []string{q.Device}
		}
		limit := q.Limit
		if limit <= 0 || limit > aiFindingsMaxLimit {
			limit = aiFindingsMaxLimit
		}
		rows, err := s.secAPI.ListFindings(p, f, limit)
		if err != nil {
			if errors.Is(err, secapi.ErrNoSearch) {
				return nil, ai.ErrNotImplemented
			}
			return nil, err
		}
		out := make([]ai.SecurityFinding, 0, len(rows))
		for _, fn := range rows {
			row := ai.SecurityFinding{
				ID:      aiFirst(fn.DocID, fn.Native, fn.ID),
				Title:   aiFirst(fn.ControlTitle, fn.Detail, fn.ControlID),
				Status:  fn.Status,
				Control: fn.ControlID,
				Entity:  aiFirst(fn.Resource.DeviceName, fn.Resource.Hostname, fn.Resource.DeviceID),
			}
			row.Severity = strings.ToLower(fn.Severity)
			if fn.SeamContext != nil {
				row.SeamType = fn.SeamContext.SeamType
				row.SeamID = fn.SeamContext.SeamID
			}
			out = append(out, row)
		}
		return out, nil
	}
}

// ---- topology context -------------------------------------------------------

// aiTopologyContext answers "who is next to this device, which seam does it sit
// on, and which measured path does it carry" from the SAME tenant-scoped inputs
// /api/topology/view uses. The device slice handed to gatherTopoLinks IS the
// isolation boundary (a neighbour only ever resolves inside it), so it is always
// visibleDevices — never the platform-wide inventory.
func (s *server) aiTopologyContext(claims jwtClaims) func(context.Context, ai.Principal, string) (ai.TopologyContext, error) {
	return func(ctx context.Context, _ ai.Principal, deviceID string) (ai.TopologyContext, error) {
		dev, ok := s.aiLookupDevice(claims, deviceID)
		if !ok {
			return ai.TopologyContext{}, ai.ErrNotFound
		}
		tenant, cross := principalTenant(claims)
		out := ai.TopologyContext{
			DeviceID: dev.ID, DeviceName: dev.Name,
			Site: dev.Labels["site"], Role: aiFirst(dev.Labels["role"], dev.Type),
		}

		// §9: one bounded budget for the whole gather. Every read below rides it,
		// so a slow subsystem degrades this answer into an honest "unknown" note
		// rather than holding the assistant's turn open.
		tctx, cancel := context.WithTimeout(ctx, aiTopoTimeout)
		defer cancel()

		// Adjacencies: the deduped LLDP/CDP/BGP-LS link set, restricted to the
		// caller's own inventory, then to this device's own edges.
		devs := visibleDevices(s.discovery.Devices(), claims)
		// RENDERABLE-WITH-A-NOTE (tracker 290), through the mechanism this answer
		// already uses for the seam register two blocks down. An empty Neighbors
		// list is read by the model as "this device is adjacent to nothing", and
		// it will reason from that to a wrong diagnosis with full confidence —
		// §15's rule that model input is untrusted cuts both ways, and we must not
		// feed it a fact we do not have. The seams, the paths and the device
		// identity in the same answer are still real, so the answer stands with
		// the gap named in it.
		links, linksErr := s.gatherTopoLinks(tctx, devs)
		if linksErr != nil {
			logWarn("ai", "adjacency evidence unread for topology context", map[string]any{"device_id": dev.ID, "error": linksErr.Error()})
			out.Notes = append(out.Notes, "the adjacency evidence could not be read — the neighbours of this device are UNKNOWN for this answer, not absent")
		}
		neighbors, capped := aiDeviceNeighbors(links, dev.ID)
		out.Neighbors = append(out.Neighbors, neighbors...)
		if capped {
			// Both, always: the note is what a reader sees, NeighborsCapped is
			// what ToolResult.Truncated is derived from. A cut that travelled
			// only as prose left the structured flag saying nothing was cut
			// (tracker 294).
			out.NeighborsCapped = true
			out.Notes = append(out.Notes, aiNeighborCapNote)
		}

		// Seams: the tenant-scoped seam register. A deployment without the store
		// says so rather than reporting "no seams", which would read as "this
		// device sits on no ownership handoff".
		if s.seams == nil {
			out.Notes = append(out.Notes, "the seam register is not enabled on this deployment — seam ownership is UNKNOWN here, not absent")
		} else if seams, err := s.seams.List(tctx, tenant, cross, "", ""); err != nil {
			logWarn("ai", "seam list failed for topology context", map[string]any{"device_id": dev.ID, "error": err.Error()})
			out.Notes = append(out.Notes, "the seam register could not be read — seam ownership is UNKNOWN for this answer")
		} else {
			for _, sm := range seams {
				if !aiSeamTouchesDevice(sm.Endpoints, dev) {
					continue
				}
				out.Seams = append(out.Seams, ai.TopologySeam{
					ID: aiFirst(sm.DisplayName, sm.SeamID), Type: sm.SeamType,
					Owner: sm.ControlPlaneOwner,
				})
			}
		}

		// Measured paths: the path graph's own tenant+cross scoped reads. Only
		// LIVE observations (pathgraph.LiveOnly) — synthetic/lab classes must
		// never be narrated as production measurements.
		if s.pathGraph == nil {
			out.Notes = append(out.Notes, "path measurement is not enabled on this deployment — no measured path is available")
		} else {
			paths, pathsCapped := s.aiDevicePaths(tctx, tenant, cross, dev)
			out.Paths = append(out.Paths, paths...)
			if pathsCapped {
				out.PathsCapped = true
				out.Notes = append(out.Notes, aiPathCapNote)
			}
		}
		return out, nil
	}
}

// aiNetTopoTimeout bounds the whole-network read (inventory, links, alerts,
// live metrics and the overlay), inside the tool contract's 15 s.
const aiNetTopoTimeout = 10 * time.Second

// aiNetworkTopology answers "explain the network topology" from the SAME view
// the Topology canvas draws for this principal (gatherPhysicalInputs +
// projectPhysicalView in explore mode), read in network terms by
// topology.Summarize. The overlay pairs are rebuilt from the same snapshot the
// view used, restricted to the caller's visible devices: a device this
// principal cannot see never appears as a node, an adjacency end, an overlay
// member or a count (§3a). Management addresses never leave the summary.
func (s *server) aiNetworkTopology(claims jwtClaims) func(context.Context, ai.Principal) (ai.NetworkTopology, error) {
	return func(ctx context.Context, _ ai.Principal) (ai.NetworkTopology, error) {
		tctx, cancel := context.WithTimeout(ctx, aiNetTopoTimeout)
		defer cancel()
		pin := s.gatherPhysicalInputs(tctx, claims, topology.ModeExplore)
		snap := s.sdwanOverlay.Load()
		view := s.projectPhysicalView(tctx, claims, pin, topology.ModeExplore, "", "", nil, snap)
		in := topology.SummaryInput{View: view}
		if snap != nil {
			in.OverlayRead = true
			devTenant := make(map[string]string, len(pin.devs))
			for _, d := range pin.devs {
				devTenant[d.ID] = normTenant(d.TenantID)
			}
			in.Pairs = topology.OverlayPairs(snap.devFacts, snap.res.SystemIPs, devTenant)
		}
		methods := make(map[string][]string, len(pin.devs))
		for _, d := range pin.devs {
			methods[d.ID] = devmon.Methods(d)
		}
		return toAINetworkTopology(topology.Summarize(in), in.OverlayRead, methods), nil
	}
}

// toAINetworkTopology carries the summary across the package seam.
// methods maps a device id to its configured collection methods (devmon);
// the id itself never crosses the seam.
func toAINetworkTopology(sm topology.NetworkSummary, overlayRead bool, methods map[string][]string) ai.NetworkTopology {
	counts := func(cs []topology.SummaryCount) []ai.NamedCount {
		out := make([]ai.NamedCount, 0, len(cs))
		for _, c := range cs {
			out = append(out, ai.NamedCount{Name: c.Name, Count: c.Count})
		}
		return out
	}
	out := ai.NetworkTopology{
		Collected: sm.Collected, DevicesTotal: sm.DevicesTotal, LinksTotal: sm.LinksTotal,
		Roles: counts(sm.Roles), Sites: counts(sm.Sites), Vendors: counts(sm.Vendors),
		LinkProtocols: counts(sm.LinkProtocols), External: sm.External,
		OverlayRead: overlayRead, Notes: sm.Notes,
	}
	for _, d := range sm.Devices {
		out.Devices = append(out.Devices, ai.NetworkDevice{
			Name: d.Name, Role: d.Role, RoleConfidence: d.RoleConfidence, Vendor: d.Vendor, Model: d.Model,
			Site: d.Site, Health: d.Health, Adjacencies: d.Adjacencies, OverlayPeers: d.OverlayPeers,
			Protocols: d.Protocols, Telemetry: methods[d.ID],
		})
	}
	for _, st := range sm.SiteDetails {
		out.SiteDetails = append(out.SiteDetails, ai.NetworkSite{Name: st.Name, Devices: st.Devices, WANEdges: st.WANEdges,
			Uplinks: st.Uplinks, Transports: st.Transports, SingleEdge: st.SingleEdge, SingleTransport: st.SingleTransport})
	}
	out.SitesTotal = sm.SitesTotal
	for _, r := range sm.RedundancyGroups {
		out.Redundancy = append(out.Redundancy, ai.NetworkRedundancy{Kind: r.Kind, Site: r.Site, Members: r.Members})
	}
	out.RedundancyTotal, out.RedundancyNote = sm.RedundancyTotal, sm.RedundancyNote
	for _, x := range sm.SPOF {
		out.SPOF = append(out.SPOF, ai.NetworkSPOF{Kind: x.Kind, Name: x.Name, Isolates: x.Isolates})
	}
	out.SPOFTotal, out.SPOFState = sm.SPOFTotal, sm.SPOFState
	out.Coverage = ai.NetworkCoverage{LinkDiscovery: sm.Coverage.LinkDiscovery, RoutedLinks: sm.Coverage.RoutedLinks,
		OverlayRead: sm.Coverage.OverlayRead, SitesKnown: sm.Coverage.SitesKnown, SPOFComputed: sm.Coverage.SPOFComputed}
	out.CoverageState = sm.CoverageState
	for _, l := range sm.Links {
		out.Links = append(out.Links, ai.NetworkLink{A: l.A, APort: l.APort, B: l.B, BPort: l.BPort,
			Protocol: l.Protocol, Status: l.Status, External: l.External})
	}
	for _, rn := range sm.RoleNotes {
		out.RoleNotes = append(out.RoleNotes, ai.NetworkRoleNote{Role: rn.Role, Members: rn.Members,
			MembersTotal: rn.MembersTotal, Likely: rn.Likely})
	}
	if ov := sm.Overlay; ov != nil {
		o := &ai.NetworkOverlay{Members: ov.Members, Pairs: ov.Pairs, PossiblePairs: ov.PossiblePairs,
			SameSitePairs: ov.SameSitePairs, Shape: ov.Shape, Hubs: ov.Hubs,
			MissingTotal: ov.MissingTotal, NotUpTotal: ov.NotUpTotal, SitesOnOneTransport: ov.SitesOnOneTransport}
		for _, t := range ov.Transports {
			o.Transports = append(o.Transports, ai.NetworkTransport{Name: t.Name, Members: t.Members,
				Sessions: t.Sessions, Up: t.Up, Health: t.Health})
		}
		for _, m := range ov.Missing {
			o.Missing = append(o.Missing, ai.NetworkPair{A: m.A, B: m.B, Site: m.Site})
		}
		for _, m := range ov.SameSiteNoTunnel {
			o.SameSiteNoTunnel = append(o.SameSiteNoTunnel, ai.NetworkPair{A: m.A, B: m.B, Site: m.Site})
		}
		for _, p := range ov.NotUp {
			o.NotUp = append(o.NotUp, ai.NetworkPairStatus{A: p.A, B: p.B, Status: p.Status,
				Sessions: p.Sessions, Up: p.Up, Colors: p.Colors})
		}
		out.Overlay = o
	}
	return out
}

// aiNeighborCapNote is what the answer says when the SUBJECT device has more
// adjacencies than one turn can carry.
//
// It says INCOMPLETE FOR THIS DEVICE, not "some neighbours may not be listed".
// The old wording described a partial view of the fleet, which is a much
// smaller claim than the truth it was covering: the cap used to be applied to
// the fleet-wide link set BEFORE the subject's edges were selected out of it,
// so on an estate with more links than the bound the subject could lose EVERY
// neighbour and the assistant would go on to reason about a device it had been
// told was isolated. A total loss must never be reported as a partial one.
const aiNeighborCapNote = "this device has more adjacencies than this answer can carry, so the neighbour list below is INCOMPLETE FOR THIS DEVICE — treat a missing neighbour as unknown, not as absent"

// aiPathCapNote is the path list's equivalent, and it exists for the same
// reason: a truncated list that does not SAY it was truncated is read as a
// complete one. The path list used to be cut twice in silence — once at 200
// scanned definitions, once at MaxTopologyPaths reported — and because both
// stores order definitions by path id, the SAME paths were dropped on every
// turn, so the assistant reasoned about a fixed partial fleet and said nothing
// about it.
const aiPathCapNote = "this device is measured by more paths than this answer can carry, so the path list below is INCOMPLETE FOR THIS DEVICE — treat a missing path as unknown, not as absent"

// aiDeviceNeighbors selects the SUBJECT device's own edges out of the
// fleet-wide link set and only then bounds them. capped reports that the
// subject's own adjacencies were cut, which is the only condition the caller
// may narrate.
//
// THE ORDER IS THE POINT. Bounding the fleet slice first meant the bound was
// spent on links belonging to other devices — the link set is ordered by the
// collector, not by relevance to the subject — so on a 40-device estate a
// device whose edges sorted past the bound came back with no neighbours at all.
// Selecting first costs one pass over a slice that is already in memory.
func aiDeviceNeighbors(links []topoLink, deviceID string) (out []ai.TopologyNeighbor, capped bool) {
	for _, l := range links {
		var n ai.TopologyNeighbor
		switch {
		case l.Source == deviceID:
			n = ai.TopologyNeighbor{
				LocalPort: l.LocalPort, PeerName: aiFirst(l.TargetName, l.Target),
				PeerPort: l.RemotePort, Source: l.SourceProto,
			}
		case l.Target == deviceID:
			n = ai.TopologyNeighbor{
				LocalPort: l.RemotePort, PeerName: aiFirst(l.SourceName, l.Source),
				PeerPort: l.LocalPort, Source: l.SourceProto,
			}
		default:
			continue
		}
		if len(out) >= aiTopoMaxNeighbors {
			return out, true
		}
		out = append(out, n)
	}
	return out, false
}

// aiSeamTouchesDevice reports whether any seam endpoint names this device. Seam
// endpoints are free-form (an address, a hostname, an interface), so all three
// device identities are compared, case-insensitively.
func aiSeamTouchesDevice(endpoints map[string]string, dev models.Device) bool {
	for _, v := range endpoints {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if strings.EqualFold(v, dev.ID) || strings.EqualFold(v, dev.Name) ||
			(dev.Address != "" && strings.EqualFold(v, dev.Address)) {
			return true
		}
	}
	return false
}

// aiDevicePaths returns the measured live paths this device is the vantage or
// source for, newest observation per path. capped reports that the SUBJECT's
// own paths were cut, which is the only condition the caller may narrate.
//
// THE ORDER IS THE POINT, exactly as in aiDeviceNeighbors. The bound used to be
// spent on the tenant-wide definition list BEFORE the subject's own paths were
// selected out of it — and both stores order definitions by path id (MemStore
// sorts on PathID, PGCHStore on `ORDER BY tenant_id, path_id`), so on an estate
// with more than 200 definitions the same devices lost the same paths on every
// single turn, deterministically and without a word to the reader. Selecting
// first costs one pass over a slice that is already in memory; the store's own
// read bound (the PG query's LIMIT) is what keeps that slice finite.
func (s *server) aiDevicePaths(ctx context.Context, tenant string, cross bool, dev models.Device) (out []ai.TopologyPathRef, capped bool) {
	defs, err := s.pathGraph.ListPathDefinitions(ctx, tenant, cross)
	if err != nil {
		logWarn("ai", "path definition list failed", map[string]any{"device_id": dev.ID, "error": err.Error()})
		return nil, false
	}
	mine := make([]pathgraph.PathDefinition, 0, ai.MaxTopologyPaths)
	for _, d := range defs {
		if aiPathTouchesDevice(d, dev) {
			mine = append(mine, d)
		}
	}
	if len(mine) > ai.MaxTopologyPaths {
		mine = mine[:ai.MaxTopologyPaths]
		capped = true
	}
	for _, d := range mine {
		ref := ai.TopologyPathRef{ID: d.PathID, Label: aiPathLabel(d, dev)}
		obs, _, _, found, oerr := s.pathGraph.LatestObservation(ctx, tenant, cross, pathgraph.ObservationFilter{
			PathID: d.PathID, DataClasses: pathgraph.LiveOnly(), Limit: 1,
		})
		switch {
		case oerr != nil:
			logWarn("ai", "path observation read failed", map[string]any{"path_id": d.PathID, "error": oerr.Error()})
			ref.Health = "not measured recently"
		case !found:
			ref.Health = "no live measurement"
		default:
			ref.Health = obs.Status
			ref.Hops = obs.HopCount
		}
		out = append(out, ref)
	}
	return out, capped
}

// aiPathTouchesDevice reports whether a path definition is measured FROM this
// device (its vantage) or starts at one of its addresses.
func aiPathTouchesDevice(d pathgraph.PathDefinition, dev models.Device) bool {
	if d.VantageID != "" && (strings.EqualFold(d.VantageID, dev.ID) || strings.EqualFold(d.VantageID, dev.Name)) {
		return true
	}
	return dev.Address != "" && strings.EqualFold(d.SrcAddress, dev.Address)
}

func aiPathLabel(d pathgraph.PathDefinition, dev models.Device) string {
	src := aiFirst(dev.Name, dev.ID, d.SrcAddress)
	dst := aiFirst(d.DstAddress, d.DstEndpointRef, "destination")
	label := src + " → " + dst
	if d.Protocol != "" {
		label += " (" + d.Protocol + ")"
	}
	return label
}

// ---- WAN reads of one device (NetClaw ingestion Batch 2) --------------------
//
// get_overlay_state, get_tunnel_state and get_path_evidence answer from what
// Correlix already collected — the overlay snapshot the reconciler keeps, the
// tunnel inventory, the path graph — never from a command sent to the device.
// §3a: each resolves the device through the caller's own inventory first
// (aiLookupDevice: another tenant's device is ErrNotFound) and reads only that
// device's rows, through the same scoped reads the Tunnels and Paths views use.

// aiTunnelRowCap bounds one device's tunnel read (inventory + SD-WAN pairs).
const aiTunnelRowCap = 400

// aiOverlayState projects one device's SD-WAN overlay from the reconciler's
// snapshot (SNMP and controller facts, already merged per device).
func (s *server) aiOverlayState(claims jwtClaims) func(context.Context, ai.Principal, string) (ai.OverlayState, error) {
	return func(_ context.Context, _ ai.Principal, deviceID string) (ai.OverlayState, error) {
		dev, ok := s.aiLookupDevice(claims, deviceID)
		if !ok {
			return ai.OverlayState{}, ai.ErrNotFound
		}
		out := ai.OverlayState{DeviceName: aiFirst(dev.Name, dev.ID)}
		snap := s.sdwanOverlay.Load()
		if snap == nil {
			return out, nil // not read since start: UNKNOWN
		}
		out.Read = true
		f, member := snap.devFacts[dev.ID]
		if !member {
			return out, nil
		}
		return aiProjectOverlay(out, f, aiOverlayNames(snap, dev, s.visibleDevicesFor(claims))), nil
	}
}

// aiOverlayNames maps a remote system-ip to the name of the device that owns
// it — only a device of the SAME tenant that the caller can see. Anything else
// stays unnamed (a system-ip is an address and is never shown).
func aiOverlayNames(snap *sdwanOverlaySnapshot, dev models.Device, visible []models.Device) map[string]string {
	nameOf := make(map[string]string, len(visible))
	for _, d := range visible {
		nameOf[d.ID] = aiFirst(d.Name, d.ID)
	}
	out := map[string]string{}
	if snap == nil {
		return out
	}
	for sysIP, owner := range snap.res.SystemIPs[normTenant(dev.TenantID)] {
		if n, ok := nameOf[owner]; ok {
			out[sysIP] = n
		}
	}
	return out
}

// aiProjectOverlay folds one device's overlay facts into the tool's shape.
// Pure: names maps a remote system-ip to a visible device name.
func aiProjectOverlay(out ai.OverlayState, f collectors.OverlayDeviceFacts, names map[string]string) ai.OverlayState {
	out.Member = true
	out.Source = "snmp"
	if f.Source == collectors.OverlaySourceController {
		out.Source = "controller"
	}
	out.ReadAt = f.WalkedAt
	if f.DetailAt.After(out.ReadAt) {
		out.ReadAt = f.DetailAt
	}
	out.Site = f.SiteID
	out.DataRead = f.DetailRead
	out.ControlRead = f.OMPRead
	out.OMPUp, out.OMPNotUp = f.OMPUp, f.OMPNotUp
	out.Truncated = f.Truncated
	byColor := map[string]*ai.OverlayTransportState{}
	var colors []string
	for _, p := range f.Peers {
		sessions, up := 0, 0
		for _, cp := range p.ColorPairs {
			t := byColor[cp.LocalColor]
			if t == nil {
				t = &ai.OverlayTransportState{Color: cp.LocalColor}
				byColor[cp.LocalColor] = t
				colors = append(colors, cp.LocalColor)
			}
			t.Sessions += cp.Sessions
			t.Up += cp.Up
			sessions += cp.Sessions
			up += cp.Up
		}
		out.Peers++
		if sessions > 0 && up == 0 {
			out.PeersDownTotal++
			out.PeersDown = append(out.PeersDown, names[p.SystemIP]) // "" → rendered as an unnamed edge
		}
	}
	sort.Strings(colors)
	for _, c := range colors {
		out.Transports = append(out.Transports, *byColor[c])
	}
	out.TransportsTotal = len(colors)
	sort.SliceStable(out.PeersDown, func(i, j int) bool { return out.PeersDown[i] > out.PeersDown[j] }) // named first
	return out
}

// aiTunnelState reads one device's tunnels: its rows in netops.tunnels (IPsec
// / GRE over IF-MIB and TUNNEL-MIB), scoped by the SAME two-ended chokepoint the
// Tunnels view uses, plus its SD-WAN sessions from the overlay snapshot.
func (s *server) aiTunnelState(claims jwtClaims) func(context.Context, ai.Principal, string) (ai.TunnelState, error) {
	return func(ctx context.Context, _ ai.Principal, deviceID string) (ai.TunnelState, error) {
		dev, ok := s.aiLookupDevice(claims, deviceID)
		if !ok {
			return ai.TunnelState{}, ai.ErrNotFound
		}
		out := ai.TunnelState{DeviceName: aiFirst(dev.Name, dev.ID)}
		inventoryRead := false
		cond, empty := s.deviceTenantPairCondFor(claims, "local_device", "remote_device")
		if !empty {
			ids := sqlInList([]string{dev.ID, aiFirst(dev.Name, dev.ID)})
			where := "(local_device IN (" + ids + ") OR remote_device IN (" + ids + "))"
			if cond != "" {
				where = cond + " AND " + where
			}
			sql := `
SELECT id, type, local_device, remote_device, status, latency_ms, loss_pct, qoe
  FROM netops.tunnels AS t
 WHERE ` + where + `
 ORDER BY t.ts DESC
 LIMIT 1 BY id
 LIMIT ` + intToString(aiTunnelRowCap) + `
 FORMAT JSON`
			tctx, cancel := context.WithTimeout(ctx, aiTunnelTimeout)
			rows, err := s.chRowsScope(tctx, s.chTenantScopeFor(claims), sql, "iris:tunnel-state")
			cancel()
			if err != nil {
				logWarn("ai", "tunnel inventory unread for get_tunnel_state", map[string]any{"device_id": dev.ID, "error": err.Error()})
				out.Notes = append(out.Notes, "the IPsec/GRE tunnel inventory could not be read — those tunnels are UNKNOWN, not absent")
			} else {
				inventoryRead = true
				out.Tunnels = append(out.Tunnels, aiTunnelRows(rows, dev)...)
			}
		} else {
			inventoryRead = true // the caller sees no device rows: nothing to read, honestly
		}
		snapRead := false
		if snap := s.sdwanOverlay.Load(); snap != nil {
			snapRead = true
			if f, member := snap.devFacts[dev.ID]; member {
				out.Tunnels = append(out.Tunnels, aiSDWANTunnels(f, aiOverlayNames(snap, dev, s.visibleDevicesFor(claims)), aiTunnelRowCap)...)
			}
		} else {
			out.Notes = append(out.Notes, "the SD-WAN overlay has not been read since the server started — SD-WAN tunnels are UNKNOWN, not absent")
		}
		out.Read = inventoryRead || snapRead
		if len(out.Tunnels) > aiTunnelRowCap {
			out.Tunnels = out.Tunnels[:aiTunnelRowCap]
			out.Notes = append(out.Notes, fmt.Sprintf("the tunnel read stopped at %d tunnels — counts cover those only", aiTunnelRowCap))
		}
		for _, t := range out.Tunnels {
			out.Total++
			if t.Status == "up" {
				out.Up++
			} else {
				out.Down++
			}
		}
		return out, nil
	}
}

// aiTunnelTimeout bounds the tunnel inventory read.
const aiTunnelTimeout = 8 * time.Second

// aiTunnelRows projects netops.tunnels rows for one device. The far end of an
// IF-MIB tunnel is an address, never a name, so it is left unnamed; the tunnel
// interface (the part of the row id after the device) is what identifies it.
func aiTunnelRows(rows []map[string]any, dev models.Device) []ai.TunnelEntry {
	out := make([]ai.TunnelEntry, 0, len(rows))
	for _, r := range rows {
		str := func(k string) string { v, _ := r[k].(string); return v } // a non-string column reads as ""
		num := func(k string) float64 {
			switch v := r[k].(type) {
			case float64:
				return v
			case string:
				f, err := strconv.ParseFloat(v, 64)
				if err != nil {
					return 0 // unparseable reads as unmeasured, never as a value
				}
				return f
			}
			return 0
		}
		e := ai.TunnelEntry{Type: str("type"), Status: str("status")}
		local, remote := str("local_device"), str("remote_device")
		isDev := func(v string) bool {
			return v != "" && (strings.EqualFold(v, dev.ID) || strings.EqualFold(v, dev.Name))
		}
		switch {
		case isDev(local):
			e.Remote = remote
		case isDev(remote):
			e.Remote = local // the device is the FAR end of this row
		default:
			// Second layer (§3a): the SQL already asked for this device's rows
			// under the caller's tenant_scope; a row that names it at neither end
			// is not this device's, whatever the store returned.
			continue
		}
		if _, ifname, ok := strings.Cut(str("id"), "/"); ok {
			e.Interface = ifname
		}
		lat, loss, qoe := num("latency_ms"), num("loss_pct"), num("qoe")
		if lat > 0 || loss > 0 || qoe > 0 {
			e.Measured, e.LatencyMs, e.LossPct = true, lat, loss
		}
		out = append(out, e)
	}
	return out
}

// aiSDWANTunnels lists one device's SD-WAN sessions as tunnels: one per
// (remote edge, local colour, remote colour), up when any session of the pair
// is up. Path quality is not read over SNMP for an SD-WAN session.
func aiSDWANTunnels(f collectors.OverlayDeviceFacts, names map[string]string, limit int) []ai.TunnelEntry {
	var out []ai.TunnelEntry
	for _, p := range f.Peers {
		for _, cp := range p.ColorPairs {
			st := "down"
			if cp.Up > 0 {
				st = "up"
			}
			out = append(out, ai.TunnelEntry{
				Type: "sdwan", Remote: names[p.SystemIP], Transport: cp.LocalColor + " to " + cp.RemoteColor, Status: st,
			})
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// aiPathEvidence reads the measured paths one device takes part in, from the
// path graph's own tenant+cross scoped reads — LIVE observations only.
func (s *server) aiPathEvidence(claims jwtClaims) func(context.Context, ai.Principal, string) (ai.PathEvidence, error) {
	tenant, cross := principalTenant(claims)
	return func(ctx context.Context, _ ai.Principal, deviceID string) (ai.PathEvidence, error) {
		dev, ok := s.aiLookupDevice(claims, deviceID)
		if !ok {
			return ai.PathEvidence{}, ai.ErrNotFound
		}
		out := ai.PathEvidence{DeviceName: aiFirst(dev.Name, dev.ID)}
		if s.pathGraph == nil {
			return out, nil // not enabled here
		}
		out.Enabled = true
		tctx, cancel := context.WithTimeout(ctx, aiPathTimeout)
		defer cancel()
		defs, err := s.pathGraph.ListPathDefinitions(tctx, tenant, cross)
		if err != nil {
			return ai.PathEvidence{}, fmt.Errorf("path definitions unread: %w", err)
		}
		var mine []pathgraph.PathDefinition
		for _, d := range defs {
			if aiPathTouchesDevice(d, dev) {
				mine = append(mine, d)
			}
		}
		out.Total = len(mine)
		if len(mine) > ai.MaxTopologyPaths {
			mine = mine[:ai.MaxTopologyPaths]
		}
		for _, d := range mine {
			pe := ai.PathEvidencePath{Label: aiPathLabel(d, dev)}
			obs, hops, _, found, oerr := s.pathGraph.LatestObservation(tctx, tenant, cross, pathgraph.ObservationFilter{
				PathID: d.PathID, DataClasses: pathgraph.LiveOnly(), Limit: 1,
			})
			switch {
			case oerr != nil:
				logWarn("ai", "path observation read failed", map[string]any{"path_id": d.PathID, "error": oerr.Error()})
				out.Notes = append(out.Notes, "one path's latest measurement could not be read — it is listed as unmeasured")
			case found:
				pe.Status, pe.At, pe.Hops = obs.Status, obs.ObservedAt, obs.HopCount
				aiFoldPathHops(&pe, hops)
				if prev, perr := s.pathGraph.ListObservations(tctx, tenant, cross, pathgraph.ObservationFilter{
					PathID: d.PathID, DataClasses: pathgraph.LiveOnly(), Limit: 2,
				}); perr == nil && len(prev) == 2 && prev[1].HopCount > 0 && obs.HopCount > 0 && prev[1].HopCount != obs.HopCount {
					pe.Changed, pe.PrevHops = true, prev[1].HopCount
				}
			}
			out.Paths = append(out.Paths, pe)
		}
		return out, nil
	}
}

// aiPathTimeout bounds one device's path read (definitions + observations).
const aiPathTimeout = 8 * time.Second

// aiFoldPathHops reads one observation's hops: where loss FIRST appears,
// whether it persists through the last responding hop (real loss) or stops
// (a router rate-limiting its control plane), the seam at the lossy hop, and
// the worst RTT. Only responding hops carry a loss figure.
func aiFoldPathHops(pe *ai.PathEvidencePath, hops []pathgraph.PathHop) {
	hs := append([]pathgraph.PathHop(nil), hops...)
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].HopIndex < hs[j].HopIndex })
	var resp []pathgraph.PathHop
	pos := map[int]int{} // index in resp → 1-based hop position on the path
	for i, h := range hs {
		if h.RTTms > pe.MaxRTTms {
			pe.MaxRTTms = h.RTTms
		}
		if h.State != pathgraph.HopResponding {
			continue
		}
		pos[len(resp)] = i + 1
		resp = append(resp, h)
	}
	if len(resp) == 0 {
		return
	}
	pe.FinalLossPct = resp[len(resp)-1].LossPct
	for i, h := range resp {
		if h.LossPct <= 0 {
			continue
		}
		pe.FirstLossHop, pe.LossAtFirst, pe.SeamAtLoss = pos[i], h.LossPct, h.SeamID
		pe.LossPersists = true
		for _, later := range resp[i+1:] {
			if later.LossPct <= 0 {
				pe.LossPersists = false
				break
			}
		}
		return
	}
}

// ---- case timeline ----------------------------------------------------------

// aiCaseTimeline returns one correlation case's ordered timeline, read through
// the SAME loadCorrSlice the /api/correlations/{id}/timeline endpoint uses.
//
// Isolation is the two layers ai_datasource.go documents: the ClickHouse
// tenant_scope row policy, PLUS the strict app-side check that a scoped
// principal never sees an untagged (platform) correlation object. Unknown,
// malformed and foreign ids all return ai.ErrNotFound.
func (s *server) aiCaseTimeline(claims jwtClaims) func(context.Context, ai.Principal, string) ([]ai.TimelineEvent, error) {
	return func(ctx context.Context, _ ai.Principal, correlationID string) ([]ai.TimelineEvent, error) {
		if !isUUIDToken(correlationID) {
			return nil, ai.ErrNotFound
		}
		meta, sigRows, _, _, status, err := s.loadCorrSlice(ctx, claims, correlationID, 0)
		if err != nil {
			if status == http.StatusNotFound {
				return nil, ai.ErrNotFound
			}
			return nil, err
		}
		tenant, cross := principalTenant(claims)
		if !cross && asStr(meta["tenant_id"]) != tenant {
			return nil, ai.ErrNotFound // another tenant's, or untagged platform intel
		}
		events := make([]ai.TimelineEvent, 0, len(sigRows))
		for _, row := range sigRows {
			events = append(events, ai.TimelineEvent{
				At:     asStr(row["ts"]),
				Kind:   aiFirst(asStr(row["kind"]), asStr(row["source"])),
				Entity: asStr(row["entity_id"]),
				Text:   aiTimelineText(row),
			})
		}
		// Oldest first: a timeline's whole value is the ORDER, and "what happened
		// first" is the question it answers.
		sort.SliceStable(events, func(i, j int) bool { return events[i].At < events[j].At })
		return events, nil
	}
}

// aiTimelineText renders one archived signal row as a single honest line: what
// was measured, and how far it deviated when the engine recorded a baseline.
func aiTimelineText(row map[string]any) string {
	var parts []string
	if m := asStr(row["metric_name"]); m != "" {
		parts = append(parts, m)
	}
	if sev := asStr(row["severity"]); sev != "" {
		parts = append(parts, "severity "+sev)
	}
	if v, ok := row["value"]; ok && asStr(v) != "" {
		line := "value " + asStr(v)
		if b := asStr(row["baseline"]); b != "" {
			line += " vs baseline " + b
		}
		parts = append(parts, line)
	}
	if ph := asStr(row["phase"]); ph != "" {
		parts = append(parts, "phase "+ph)
	}
	if len(parts) == 0 {
		return asStr(row["signal_id"])
	}
	return strings.Join(parts, ", ")
}

// ---- show-first device state (IRIS Phase A4) --------------------------------

// aiDeviceState runs ONE area of the show-first state battery against ONE
// device and projects the TYPED rows for the assistant.
//
// It is the same shape as aiProtocolDiagnostic and the same gates apply:
//
//   - the device is resolved through the CALLER'S OWN inventory first
//     (cross-tenant and unknown are both ai.ErrNotFound);
//   - the platform must resolve to a known CLI dialect — there is NO fallback,
//     because rendering a Cisco command at an unassessed platform is a guess;
//   - a live capture is a DEVICE OPERATION, so it needs infrastructure:WRITE,
//     exactly like the protocol-diagnostics collect endpoint. A read-only
//     operator gets the read-only command list to hand to someone who may run
//     it, never a fabricated reading;
//   - every capture is redacted and parsed inside protocoldiag/showparse before
//     it reaches this function; a capture no parser could read becomes an
//     explicit GAP, never a typed row.
//
// The battery collector is built ONCE PER REQUEST rather than once per process
// because the server struct (main.go) is owned elsewhere this wave. One-in-
// flight-per-device therefore holds within a turn (the chain runs its tools
// sequentially); promoting the collector to a server field is a follow-up.
func (s *server) aiDeviceState(r *http.Request, claims jwtClaims) func(context.Context, ai.Principal, ai.DeviceStateRequest) (ai.DeviceStateReport, error) {
	battery := aiStateBattery()
	collector := s.aiBatteryCollector(battery)
	return func(ctx context.Context, _ ai.Principal, req ai.DeviceStateRequest) (ai.DeviceStateReport, error) {
		dev, ok := s.aiLookupDevice(claims, req.DeviceID)
		if !ok {
			return ai.DeviceStateReport{}, ai.ErrNotFound
		}
		area := protocoldiag.Area(strings.ToLower(strings.TrimSpace(req.Area)))
		if !protocoldiag.ValidArea(area) {
			return ai.DeviceStateReport{}, fmt.Errorf("%w: %q", protocoldiag.ErrUnknownArea, req.Area)
		}
		platform := pdPlatformString(dev)
		rep := ai.DeviceStateReport{
			DeviceID: dev.ID, DeviceName: dev.Name, Platform: platform,
			Area: string(area), RulesetVersion: protocoldiag.RulesetVersion,
		}

		dialect, ok := showparse.DialectFromPlatform(platform)
		if !ok {
			rep.Status = string(protocoldiag.DeviceStatusUnsupported)
			rep.NotWired = fmt.Sprintf("platform %q does not resolve to a known CLI dialect — no read-only command is established for it, so its state is UNKNOWN rather than healthy", platform)
			return rep, nil
		}
		rep.Dialect = string(dialect)

		tgt := aiStateTarget(area, req.Target)
		cmds := battery.Battery(area, dialect, tgt)
		if len(cmds) == 0 {
			rep.Status = string(protocoldiag.DeviceStatusUnsupported)
			rep.NotWired = fmt.Sprintf("no %s command is established for dialect %s (or its required argument was not supplied) — nothing was run", area, dialect)
			return rep, nil
		}
		for _, c := range cmds {
			rep.Commands = append(rep.Commands, ai.DiagnosticCommand{
				SpecID: c.SpecID, Purpose: c.Purpose, Command: c.Command,
			})
		}

		switch {
		case collector == nil:
			rep.NotWired = "live device-state collection is not wired on this deployment — no command was run"
			return rep, nil
		case !s.roles.Allows(claims.Role, "infrastructure", LevelWrite):
			rep.NotWired = "reading live device state needs infrastructure write access, which this account does not have — no command was run"
			return rep, nil
		}

		run, err := collector.RunBattery(ctx, []protocoldiag.Device{pdDeviceFromDiscovery(dev)}, area, tgt)
		if err != nil || len(run.Devices) == 0 {
			if err != nil {
				logWarn("ai", "device state collection failed", map[string]any{
					"device_id": dev.ID, "area": string(area), "error": err.Error(),
				})
			}
			rep.NotWired = "the live state read did not complete on this device — no output was analysed"
			return rep, nil
		}
		// §8: a live capture is the moment secrets could be read off a device —
		// audited with the sensitive tag, exactly as the collect path is.
		s.pdAudit(r, claims, deviceTenant(dev), "protocol_diagnostics.device_state", map[string]any{
			"device_id": dev.ID, "area": string(area), "commands": len(cmds), "via": "ai_assistant",
		})
		aiProjectDeviceState(&rep, run.Devices[0], req.Target)
		s.aiShapeStateGaps(ctx, deviceTenant(dev), platform, &rep, run.Devices[0])
		return rep, nil
	}
}

// aiShapeStateGaps puts the device's tenant's OUTPUT VIEWS (Iris AI design
// §5.3, internal/outputshape) between a state read's raw output and the model.
//
// A GAP is the one place this report hands Iris raw device lines (a command no
// parser could read). When one of the tenant's views applies to that command,
// Iris reads the VIEW instead: the team's extra hiding on top of the platform's
// redaction — so a value the tenant hides on screen does not reach a prompt —
// and the team's picked-out fields when it has any. Typed rows are Correlix's
// own parsed facts, not raw output, and are left as they are.
//
// FAIL CLOSED (LLM06): a view that cannot be applied in full means the tenant's
// overlay may not have run, so the gap's lines are WITHHELD from the model and
// the gap says why. The raw output itself is untouched; the operator still
// reads it on the escalation's output view.
func (s *server) aiShapeStateGaps(ctx context.Context, tenant, platform string, rep *ai.DeviceStateReport, st protocoldiag.DeviceState) {
	shaper := s.outputViewShaper()
	if shaper == nil || len(rep.Gaps) == 0 {
		return
	}
	dialect, _, _ := tac.DialectForPlatform(platform)
	raw := make(map[string]string, len(st.Commands))
	for _, c := range st.Commands {
		if c.Err == "" {
			raw[c.Command] = c.Output
		}
	}
	for i := range rep.Gaps {
		g := &rep.Gaps[i]
		out, ok := raw[g.Command]
		if !ok || len(g.Lines) == 0 {
			continue
		}
		res, err := shaper.Shape(ctx, tenant, dialect, g.Command, out)
		switch {
		case err != nil:
			logWarn("ai", "an output view could not be applied to device-state evidence — its lines were withheld from Iris",
				map[string]any{"tenant": tenant, "command": g.Command, "error": err.Error()})
			g.Lines = nil
			g.Reason += " (its output was withheld: this workspace's output view could not be applied in full)"
		case len(res.Applied) > 0:
			lines := res.Lines(aiStateGapLines)
			for k := range lines {
				lines[k] = aiClampLine(lines[k], 200)
			}
			g.Lines = lines
		}
	}
}

// ---- change baselines (Iris change assistance, 2026-11-18) ------------------

// newDeviceBaselineStore picks the baseline register's backend: Postgres
// (migration 0079, FORCE-RLS) when the app-state store is Postgres, else the
// file store.
func newDeviceBaselineStore() devbaseline.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return devbaseline.NewPGStore(ps.DB())
	}
	return devbaseline.NewFileStore(envOr("DEVICE_BASELINE_FILE", "/data/device_baselines.json"))
}

// baselineAPI binds the device page's baseline routes and Iris's baseline
// seam to this server: the caller's permission, the device resolved under the
// caller's own scope (§3a — another tenant's device is a 404), and a live read
// through the closed read-only state battery. nil without a store.
func (s *server) baselineAPI() *devbaseline.API {
	if s == nil || s.deviceBaselines == nil || s.discovery == nil {
		return nil
	}
	return &devbaseline.API{Store: s.deviceBaselines, Hooks: devbaseline.Hooks{
		Authorize: func(w http.ResponseWriter, r *http.Request, live bool) (devbaseline.Caller, bool) {
			lvl := LevelRead
			if live {
				lvl = LevelWrite // a live device read, like the protocol-diagnostics collect path
			}
			claims, ok := s.requirePerm(w, r, "infrastructure", lvl)
			if !ok {
				return devbaseline.Caller{}, false
			}
			return devbaseline.Caller{Subject: claims.Sub}, true
		},
		Device: func(r *http.Request, id string) (devbaseline.Device, bool) {
			claims, ok := userFrom(r.Context())
			if !ok {
				return devbaseline.Device{}, false
			}
			dev, ok := s.aiLookupDevice(claims, id)
			if !ok || dev.ID != id {
				return devbaseline.Device{}, false // the page addresses a device by its id only
			}
			return baselineDevice(dev), true
		},
		Collect: func(ctx context.Context, r *http.Request, d devbaseline.Device) (devbaseline.Snapshot, string, error) {
			claims, ok := userFrom(r.Context())
			if !ok {
				return devbaseline.Snapshot{}, "", devbaseline.ErrNotFound
			}
			dev, ok := s.aiLookupDevice(claims, d.ID)
			if !ok {
				return devbaseline.Snapshot{}, "", devbaseline.ErrNotFound
			}
			return s.collectBaseline(ctx, r, claims, dev)
		},
	}}
}

func baselineDevice(dev models.Device) devbaseline.Device {
	return devbaseline.Device{ID: dev.ID, Name: aiFirst(dev.Name, dev.ID), TenantID: deviceTenant(dev)}
}

// baselineAreas are the battery areas a baseline reads, in order.
var baselineAreas = []struct {
	area    protocoldiag.Area
	section string
}{
	{protocoldiag.AreaInterfaces, devbaseline.SectionInterfaces},
	{protocoldiag.AreaIGP, devbaseline.SectionIGP},
	{protocoldiag.AreaBGP, devbaseline.SectionBGP},
	{protocoldiag.AreaUpgrade, devbaseline.SectionUpgrade},
}

// collectBaseline reads one device for a baseline: the four battery areas
// through the SAME gates aiDeviceState applies (a known dialect, a wired
// transport, infrastructure write), plus the overlay sessions Correlix already
// collected. It runs only read-only battery commands; nothing is changed. A
// non-empty second result says why nothing was read.
func (s *server) collectBaseline(ctx context.Context, r *http.Request, claims jwtClaims, dev models.Device) (devbaseline.Snapshot, string, error) {
	platform := pdPlatformString(dev)
	dialect, ok := showparse.DialectFromPlatform(platform)
	if !ok {
		return devbaseline.Snapshot{}, fmt.Sprintf("platform %q does not resolve to a known CLI dialect — no read-only command is established for it, so no baseline was taken", platform), nil
	}
	battery := aiStateBattery()
	collector := s.aiBatteryCollector(battery)
	switch {
	case collector == nil:
		return devbaseline.Snapshot{}, "live device-state collection is not wired on this deployment — no command was run", nil
	case !s.roles.Allows(claims.Role, "infrastructure", LevelWrite):
		return devbaseline.Snapshot{}, "reading live device state needs infrastructure write access, which this account does not have — no command was run", nil
	}
	pd := pdDeviceFromDiscovery(dev)
	reads := make([]devbaseline.Read, 0, len(baselineAreas))
	ran, readOK := 0, 0
	for _, a := range baselineAreas {
		cmds := battery.Battery(a.area, dialect, protocoldiag.Target{})
		if len(cmds) == 0 {
			reads = append(reads, devbaseline.Read{Section: a.section, NotRead: "no read-only command is established for this platform"})
			continue
		}
		run, err := collector.RunBattery(ctx, []protocoldiag.Device{pd}, a.area, protocoldiag.Target{})
		if err != nil || len(run.Devices) == 0 {
			if err != nil {
				logWarn("devbaseline", "baseline read failed", map[string]any{"device_id": dev.ID, "area": string(a.area), "error": err.Error()})
			}
			reads = append(reads, devbaseline.Read{Section: a.section, NotRead: "the read did not complete"})
			continue
		}
		ran += len(cmds)
		rd := baselineRead(a.section, run.Devices[0])
		if rd.NotRead == "" {
			readOK++
		}
		reads = append(reads, rd)
	}
	if ran > 0 {
		// §8: a live capture is audited with the sensitive tag, as every
		// battery read is.
		s.pdAudit(r, claims, deviceTenant(dev), "protocol_diagnostics.device_baseline", map[string]any{
			"device_id": dev.ID, "commands": ran, "via": "device_baseline",
		})
	}
	if readOK == 0 {
		return devbaseline.Snapshot{}, "none of the device's state could be read — no baseline was taken", nil
	}
	var ov *devbaseline.Overlay
	if st, err := s.aiOverlayState(claims)(ctx, ai.Principal{}, dev.ID); err == nil {
		ov = baselineOverlay(st)
	}
	return devbaseline.Build(reads, ov), "", nil
}

// baselineRead turns one battery area's outcome into a baseline read. A
// command that did not run is a skipped parse (that scope is CANNOT COMPARE),
// never an empty table.
func baselineRead(section string, st protocoldiag.DeviceState) devbaseline.Read {
	if st.Status != protocoldiag.DeviceStatusOK && st.Status != protocoldiag.DeviceStatusPartial {
		return devbaseline.Read{Section: section, NotRead: aiFirst(aiClampLine(st.Note, 200), "the read did not complete")}
	}
	res := append([]showparse.Result(nil), st.Parsed...)
	for _, c := range st.Commands {
		if c.Err != "" {
			res = append(res, showparse.Result{CmdID: c.SpecID, Skipped: true, Reason: "the command did not run"})
		}
	}
	return devbaseline.Read{Section: section, Results: res}
}

// baselineOverlay keeps the overlay counts only when both session tables were
// read: a half-read overlay would compare as a change.
func baselineOverlay(st ai.OverlayState) *devbaseline.Overlay {
	if !st.Read || !st.Member || !st.ControlRead || !st.DataRead {
		return nil
	}
	ov := &devbaseline.Overlay{ControlUp: st.OMPUp, ControlTotal: st.OMPUp + st.OMPNotUp}
	for _, t := range st.Transports {
		ov.BFDUp += t.Up
		ov.BFDTotal += t.Sessions
	}
	return ov
}

// aiDeviceBaseline is Iris's baseline seam: take one now, or compare a fresh
// read against the device's newest baseline. The device is resolved through
// the CALLER'S OWN inventory (another tenant's is ai.ErrNotFound).
func (s *server) aiDeviceBaseline(r *http.Request, claims jwtClaims) func(context.Context, ai.Principal, ai.BaselineRequest) (ai.BaselineReport, error) {
	api := s.baselineAPI()
	return func(ctx context.Context, _ ai.Principal, req ai.BaselineRequest) (ai.BaselineReport, error) {
		dev, ok := s.aiLookupDevice(claims, req.DeviceID)
		if !ok || api == nil {
			return ai.BaselineReport{}, ai.ErrNotFound
		}
		d := baselineDevice(dev)
		rep := ai.BaselineReport{DeviceID: dev.ID, DeviceName: d.Name, Op: req.Op}
		var nw devbaseline.NotWiredError
		if req.Op == ai.BaselineCompare {
			diff, err := api.Compare(ctx, r, d, "")
			switch {
			case errors.As(err, &nw):
				rep.NotWired = nw.Reason
			case errors.Is(err, devbaseline.ErrNotFound):
				rep.NotWired = "no baseline has been taken of " + d.Name + " yet, so there is nothing to compare with — take one before the change"
			case err != nil:
				return ai.BaselineReport{}, err
			default:
				rep.BaselineID, rep.BaselineAt, rep.BaselineLabel = diff.Baseline.ID, diff.Baseline.TakenAt, diff.Baseline.Label
				rep.ReadAt, rep.Lines, rep.Changes = diff.ReadAt, diff.Lines(), len(diff.Changes)
			}
			return rep, nil
		}
		snap, err := api.Take(ctx, r, devbaseline.Caller{Subject: claims.Sub}, d, strings.TrimSpace(req.Label))
		switch {
		case errors.As(err, &nw):
			rep.NotWired = nw.Reason
		case err != nil:
			return ai.BaselineReport{}, err
		default:
			rep.BaselineID, rep.BaselineAt, rep.Summary, rep.NotRead = snap.ID, snap.TakenAt, snap.Describe(), snap.NotRead
		}
		return rep, nil
	}
}

// aiDeviceBaselineAt tells a change review when the newest pre-change
// baseline of one device was taken. The device is re-resolved through the
// caller's own inventory (another workspace's id reads as "no such device"),
// and the register is read in that device's tenant — the same tenant the
// device page's Take wrote it under (baselineDevice).
func (s *server) aiDeviceBaselineAt(claims jwtClaims) func(context.Context, ai.Principal, string) (time.Time, bool, error) {
	return func(ctx context.Context, _ ai.Principal, deviceID string) (time.Time, bool, error) {
		dev, ok := s.aiLookupDevice(claims, deviceID)
		if !ok || s.deviceBaselines == nil {
			return time.Time{}, false, ai.ErrNotFound
		}
		list, err := s.deviceBaselines.List(ctx, deviceTenant(dev), dev.ID)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("device baselines: %w", err)
		}
		if len(list) == 0 {
			return time.Time{}, false, nil
		}
		return list[0].TakenAt, true, nil // List is newest first
	}
}

// aiBatteryCollector builds the LIVE state-battery collector, or nil when the
// capture transport is not turned on. It reuses the SAME SSH gateway (host-key
// custody, sealed credentials, bounded dial) the protocol-diagnostics collector
// uses — there is exactly one device transport in this tree — but over the
// BATTERY's closed table, which is the only runner that will accept a battery
// command (protocoldiag.NewSSHBatteryRunner documents why the two tables must
// not be merged).
func (s *server) aiBatteryCollector(battery *protocoldiag.StateBattery) *protocoldiag.BatteryCollector {
	if s == nil || battery == nil || !protocolDiagCollectEnabled() || s.sshHosts == nil {
		return nil
	}
	runner, err := protocoldiag.NewSSHBatteryRunner(battery, s.protocolDiagGateway())
	if err != nil {
		logWarn("ai", "state battery runner not built", map[string]any{"error": err.Error()})
		return nil
	}
	col, err := protocoldiag.NewBatteryCollector(battery, runner,
		protocoldiag.WithConcurrency(1), // the assistant reads ONE device at a time
		protocoldiag.WithDeviceTimeout(aiStateDeviceTimeout),
		protocoldiag.WithTotalTimeout(aiStateTotalTimeout),
		// A recovered parser panic goes to the SAME structured log as every
		// other goroutine panic (tracker 282f). Without this it would land on
		// stderr with the right field names but outside the app log the
		// operator searches.
		protocoldiag.WithPanicLogger(apiPanicLogger),
	)
	if err != nil {
		logWarn("ai", "state battery collector not built", map[string]any{"error": err.Error()})
		return nil
	}
	return col
}

// aiStateTarget maps the tool's single validated `target` onto the battery's
// typed Target for the area it belongs to. An area that takes no target gets an
// empty Target — the value is never smuggled into another placeholder.
func aiStateTarget(area protocoldiag.Area, target string) protocoldiag.Target {
	target = strings.TrimSpace(target)
	if target == "" {
		return protocoldiag.Target{}
	}
	switch area {
	case protocoldiag.AreaInterfaces:
		return protocoldiag.Target{Interface: target}
	case protocoldiag.AreaRoutes:
		return protocoldiag.Target{Prefix: target}
	case protocoldiag.AreaL2:
		return protocoldiag.Target{Address: target}
	case protocoldiag.AreaIGP, protocoldiag.AreaBGP:
		// Neither adjacency table is rendered per-neighbour by the battery, so
		// the target NARROWS the projected rows rather than the command.
		return protocoldiag.Target{Peer: target}
	default:
		return protocoldiag.Target{}
	}
}

// ---- typed-row projection ---------------------------------------------------

// aiStateSignal is one candidate `state:` machine fact plus the row it was
// derived from and how BAD it is. Only the worst candidate per facet becomes a
// signal, so an area that read twenty healthy interfaces and one dead one
// asserts `state:if_oper=down` — one fact, the decisive one — instead of
// asserting "up" and "down" at the same time.
type aiStateSignal struct {
	facet string
	value string
	rank  int
	row   int
}

// aiProjectDeviceState turns one battery DeviceState into the assistant's typed
// evidence: rendered rows, decisive machine facts, and explicit gaps.
//
// Three honesty rules are structural here:
//   - a FAILED or TIMED-OUT read is reported as not-collected, so the caller
//     hands back the read-only commands instead of narrating a partial silence;
//   - a SKIPPED parse becomes a Gap carrying the (already redacted) raw lines,
//     never a typed row;
//   - a command that never ran becomes a Gap with its reason and NO lines.
func aiProjectDeviceState(rep *ai.DeviceStateReport, st protocoldiag.DeviceState, filter string) {
	rep.Status = string(st.Status)
	rep.Note = st.Note
	rep.Collected = st.Status == protocoldiag.DeviceStatusOK || st.Status == protocoldiag.DeviceStatusPartial
	if !rep.Collected {
		rep.NotWired = aiFirst(st.Note, "the live state read did not produce any output on this device")
		return
	}

	outputs := make(map[string]string, len(st.Commands))
	commandOf := make(map[string]string, len(st.Commands))
	for _, c := range st.Commands {
		if c.Err != "" {
			rep.Gaps = append(rep.Gaps, ai.StateGap{
				Command: c.Command,
				Reason:  "the command did not run: " + aiClampLine(c.Err, 160),
			})
			continue
		}
		outputs[c.SpecID] = c.Output
		commandOf[c.SpecID] = c.Command
	}

	var cands []aiStateSignal
	add := func(facet, value string, rank int) {
		cands = append(cands, aiStateSignal{facet: facet, value: value, rank: rank, row: len(rep.Rows) - 1})
	}
	push := func(kind, text string) bool {
		if strings.TrimSpace(text) == "" || len(rep.Rows) >= aiStateMaxRows {
			return false
		}
		rep.Rows = append(rep.Rows, ai.StateRow{Text: text, Kind: kind})
		return true
	}

	for _, res := range st.Parsed {
		if res.Skipped {
			rep.Gaps = append(rep.Gaps, ai.StateGap{
				Command: aiFirst(commandOf[res.CmdID], res.CmdID),
				Reason:  aiFirst(res.Reason, "no parser is established for this output"),
				Lines:   aiStateRawLines(outputs[res.CmdID], aiStateGapLines),
			})
			continue
		}
		aiProjectParsed(res, commandOf[res.CmdID], strings.TrimSpace(filter), push, add)
	}

	// One signal per facet: the worst candidate wins, ties go to the first row.
	best := map[string]aiStateSignal{}
	for _, c := range cands {
		if cur, seen := best[c.facet]; !seen || c.rank > cur.rank {
			best[c.facet] = c
		}
	}
	for _, facet := range aiSortedFacets(best) {
		c := best[facet]
		if c.row >= 0 && c.row < len(rep.Rows) {
			rep.Rows[c.row].Signals = append(rep.Rows[c.row].Signals, "state:"+c.facet+"="+c.value)
		}
	}
}

// aiSortedFacets orders the winning facets so a row's signal list is stable
// across runs (a map iteration must never leak into output).
func aiSortedFacets(best map[string]aiStateSignal) []string {
	out := make([]string, 0, len(best))
	for k := range best {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// aiProjectParsed renders ONE parse result. push appends a row (reporting
// whether it was accepted) and add records a signal candidate for the row just
// pushed — so a fact is only ever asserted alongside the evidence that carries
// it.
func aiProjectParsed(res showparse.Result, command, filter string, push func(kind, text string) bool, add func(facet, value string, rank int)) {
	switch {
	case len(res.Interfaces) > 0:
		for _, x := range res.Interfaces {
			if !push("device", aiIfaceLine(x)) {
				continue
			}
			if v, rank := aiIfaceOper(x); v != "" {
				add("if_oper", v, rank)
			}
			if aiIfaceHasErrors(x) {
				add("if_errors", "present", 2)
			} else if aiIfaceReportsCounters(x) {
				add("if_errors", "none", 1)
			}
			// The two halves of if_errors, apart (NetClaw Batch 1): a
			// congestion method needs drops-with-clean-errors told from a
			// faulty link. Each is asserted only from counters the device
			// actually reported.
			if v, rank := aiCounterFact(x.InErrors, x.CRC, x.OutErrors); v != "" {
				add("if_faults", v, rank)
			}
			if v, rank := aiCounterFact(x.InDrops, x.OutDrops); v != "" {
				add("if_drops", v, rank)
			}
		}
	case len(res.IGPNeighbors) > 0:
		matched := 0
		for _, n := range res.IGPNeighbors {
			if !aiStateMatches(filter, n.ID, aiStr(n.Address), n.Iface) {
				continue
			}
			matched++
			if !push("device", aiIGPLine(n)) {
				continue
			}
			if aiIGPHealthy(n) {
				add("igp_nbr", "full", 1)
			} else {
				add("igp_nbr", "not_full", 3)
			}
		}
		aiNoteFilterMiss(push, filter, matched, len(res.IGPNeighbors), "IGP adjacency")
	case len(res.BGPPeers) > 0:
		matched := 0
		for _, pr := range res.BGPPeers {
			if !aiStateMatches(filter, pr.Peer) {
				continue
			}
			matched++
			if !push("device", aiBGPPeerLine(pr)) {
				continue
			}
			v, rank := aiBGPPeerState(pr)
			add("bgp_peer", v, rank)
		}
		aiNoteFilterMiss(push, filter, matched, len(res.BGPPeers), "BGP neighbour")
	case len(res.IPsecSAs) > 0:
		matched := 0
		for _, sa := range res.IPsecSAs {
			if !aiStateMatches(filter, sa.Peer, sa.RemoteEndpoint, sa.Interface) {
				continue
			}
			matched++
			if !push("device", aiIPsecLine(sa)) {
				continue
			}
			v, rank := aiIPsecState(sa)
			add("ipsec_sa", v, rank)
		}
		aiNoteFilterMiss(push, filter, matched, len(res.IPsecSAs), "IPsec SA")
	case len(res.Routes) > 0:
		for _, rt := range res.Routes {
			if push("device", aiRouteLine(rt)) {
				add("route", "present", 1)
			}
		}
	case len(res.ARP) > 0 || len(res.MAC) > 0:
		for _, a := range res.ARP {
			if push("device", aiARPLine(a)) {
				add("l2_entry", "present", 1)
			}
		}
		for _, m := range res.MAC {
			if push("device", aiMACLine(m)) {
				add("l2_entry", "present", 1)
			}
		}
	case res.Platform != nil:
		if !push("device", aiPlatformLine(*res.Platform)) {
			return
		}
		switch v, rank := aiPlatformPressure(*res.Platform); v {
		case "":
		default:
			add("platform", v, rank)
		}
		if v, rank := aiPlatformReload(*res.Platform); v != "" {
			add("reload", v, rank)
		}
		if v, rank := aiPlatformClock(*res.Platform); v != "" {
			add("clock", v, rank)
		}
	case res.Upgrade != nil:
		if !push("device", aiUpgradeLine(*res.Upgrade)) {
			return
		}
		if v, rank := aiUpgradeFS(*res.Upgrade); v != "" {
			add("upgrade_fs", v, rank)
		}
		if v, rank := aiUpgradeRedundancy(*res.Upgrade); v != "" {
			add("upgrade_redundancy", v, rank)
		}
	case res.RouteSummary != nil:
		push("device", aiRouteSummaryLine(*res.RouteSummary))
	case len(res.Logs) > 0:
		// Log lines are the device's own words: quoted, never mined for a
		// machine fact (a `state:` signal must come from a TYPED field).
		for _, l := range res.Logs {
			push("log", aiClampLine(l.Raw, 300))
		}
	default:
		// A recognized-but-EMPTY result: the device answered definitively that
		// there is nothing here. That is a different fact from "we could not
		// read it", and the two must never collapse.
		reason := aiFirst(res.Reason, "the device reported no entry")
		switch res.CmdID {
		case showparse.CmdRoutePrefix:
			if push("device", "the device reports NO matching route — "+aiClampLine(reason, 200)) {
				add("route", "absent", 2)
			}
		case showparse.CmdARP, showparse.CmdMAC:
			if push("device", "the device reports NO ARP/MAC entry for the subject address — "+aiClampLine(reason, 200)) {
				add("l2_entry", "absent", 2)
			}
		case showparse.CmdOSPFNeighbor, showparse.CmdISISNeighbor:
			if push("device", "the device reports NO IGP adjacency in this table — "+aiClampLine(reason, 200)) {
				add("igp_nbr", "none", 2)
			}
		case showparse.CmdBGPSummary:
			if push("device", "the device reports NO BGP neighbour — "+aiClampLine(reason, 200)) {
				add("bgp_peer", "none", 2)
			}
		default:
			push("device", "`"+aiFirst(command, res.CmdID)+"` returned no rows — "+aiClampLine(reason, 200))
		}
	}
}

// aiIPsecLine renders one protected flow from its typed fields. Counters are
// what the SA has carried since it came up — said so, because one read cannot
// show what it is carrying now.
func aiIPsecLine(sa showparse.IPsecSA) string {
	peer := sa.Peer
	if sa.PeerPort != nil {
		peer += fmt.Sprintf(" port %d", *sa.PeerPort)
	}
	dir := func(n int, status string) string {
		if n == 0 {
			return "no SA"
		}
		return aiFirst(status, "listed, status not reported")
	}
	parts := []string{
		"inbound " + dir(sa.InboundESP, sa.InboundStatus),
		"outbound " + dir(sa.OutboundESP, sa.OutboundStatus),
	}
	if sa.PktsEncaps != nil && sa.PktsDecaps != nil {
		parts = append(parts, fmt.Sprintf("%d packets sent and %d received since the SA came up", *sa.PktsEncaps, *sa.PktsDecaps))
	}
	if sa.SendErrors != nil && sa.RecvErrors != nil {
		parts = append(parts, fmt.Sprintf("%d send / %d receive errors", *sa.SendErrors, *sa.RecvErrors))
	}
	head := "IPsec SA to " + aiClampLine(peer, 80)
	if sa.Interface != "" {
		head += " on " + aiClampLine(sa.Interface, 40)
	}
	return aiJoinParts(head, parts)
}

// aiIPsecState derives `state:ipsec_sa` for one flow (vocabulary in
// ai/skill.go). Worst first: a direction with no active SA, then a flow that
// carried traffic one way only, then counted errors.
func aiIPsecState(sa showparse.IPsecSA) (string, int) {
	active := func(n int, st string) bool {
		return n > 0 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(st)), "ACTIVE")
	}
	if !active(sa.InboundESP, sa.InboundStatus) || !active(sa.OutboundESP, sa.OutboundStatus) {
		return "inactive", 3
	}
	if sa.PktsEncaps != nil && sa.PktsDecaps != nil && (*sa.PktsEncaps == 0) != (*sa.PktsDecaps == 0) {
		return "one_way", 3
	}
	if (sa.SendErrors != nil && *sa.SendErrors > 0) || (sa.RecvErrors != nil && *sa.RecvErrors > 0) {
		return "errors", 2
	}
	return "active", 1
}

// aiStateMatches applies the caller's optional row filter. An EMPTY filter
// matches everything; otherwise a row is kept when any of its identity fields
// contains the filter (case-insensitive), which is how an operator naming a
// peer address or a system id finds the row they mean.
func aiStateMatches(filter string, fields ...string) bool {
	if filter == "" {
		return true
	}
	needle := strings.ToLower(filter)
	for _, f := range fields {
		if f != "" && strings.Contains(strings.ToLower(f), needle) {
			return true
		}
	}
	return false
}

// aiNoteFilterMiss states, as its own evidence row, that the table WAS read and
// the named subject is not in it. "The peer is not configured here" is a
// finding; an empty answer would read as "we found nothing", which is not the
// same thing.
func aiNoteFilterMiss(push func(kind, text string) bool, filter string, matched, total int, what string) {
	if filter == "" || matched > 0 || total == 0 {
		return
	}
	push("device", fmt.Sprintf("the device's %s table has %d entries and NONE matches %q — the subject is not present in this table",
		what, total, aiClampLine(filter, 64)))
}

// aiStateRawLines returns up to n non-empty lines of an already-redacted
// capture, each clamped. This is the ONLY path by which raw device text reaches
// the assistant, and it is used exclusively for output no parser could read.
func aiStateRawLines(raw string, n int) []string {
	if strings.TrimSpace(raw) == "" || n <= 0 {
		return nil
	}
	out := make([]string, 0, n)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, aiClampLine(line, 200))
		if len(out) >= n {
			break
		}
	}
	return out
}

func aiClampLine(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// aiStr renders an optional string field: "" when the device did not report it.
func aiStr(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func aiInt64(p *int64) (int64, bool) {
	if p == nil {
		return 0, false
	}
	return *p, true
}

func aiFloat(p *float64) (float64, bool) {
	if p == nil {
		return 0, false
	}
	return *p, true
}

// aiJoinParts assembles a row from the parts the device ACTUALLY reported.
func aiJoinParts(head string, parts []string) string {
	if len(parts) == 0 {
		return head
	}
	return head + " — " + strings.Join(parts, ", ")
}

func aiIfaceLine(x showparse.InterfaceState) string {
	var parts []string
	if v := aiStr(x.Admin); v != "" {
		parts = append(parts, "admin "+v)
	}
	if v := aiStr(x.Oper); v != "" {
		parts = append(parts, "oper "+v)
	}
	if v := aiStr(x.Description); v != "" {
		parts = append(parts, "description "+strconv.Quote(aiClampLine(v, 80)))
	}
	if v := aiStr(x.IPv4); v != "" {
		parts = append(parts, "ipv4 "+v)
	}
	if v, ok := aiInt64(x.SpeedMbps); ok {
		parts = append(parts, fmt.Sprintf("speed %d Mbps", v))
	}
	if v := aiStr(x.Duplex); v != "" {
		parts = append(parts, "duplex "+v)
	}
	if x.MTU != nil {
		parts = append(parts, fmt.Sprintf("mtu %d", *x.MTU))
	}
	for _, c := range []struct {
		label string
		v     *int64
	}{
		{"input errors", x.InErrors}, {"CRC", x.CRC}, {"input drops", x.InDrops},
		{"output errors", x.OutErrors}, {"output drops", x.OutDrops},
		{"carrier transitions", x.CarrierTransitions},
	} {
		if v, ok := aiInt64(c.v); ok {
			parts = append(parts, fmt.Sprintf("%s %d", c.label, v))
		}
	}
	if v := aiStr(x.LastFlap); v != "" {
		parts = append(parts, "last flap "+v)
	}
	for _, o := range []struct {
		label, unit string
		v           *float64
	}{
		{"rx power", " dBm", x.RxPowerDbm}, {"tx power", " dBm", x.TxPowerDbm},
		{"bias", " mA", x.BiasCurrentMa}, {"voltage", " V", x.VoltageV}, {"temperature", " C", x.TempC},
	} {
		if v, ok := aiFloat(o.v); ok {
			parts = append(parts, fmt.Sprintf("%s %.2f%s", o.label, v, o.unit))
		}
	}
	return aiJoinParts("interface "+aiFirst(x.Name, "(unnamed)"), parts)
}

// aiIfaceOper derives `state:if_oper` from the TYPED admin/oper fields. An
// interface that reported neither yields no fact at all.
func aiIfaceOper(x showparse.InterfaceState) (string, int) {
	admin, oper := strings.ToLower(aiStr(x.Admin)), strings.ToLower(aiStr(x.Oper))
	adminDown := strings.Contains(admin, "down") || strings.Contains(admin, "disabled") || admin == "adm"
	switch {
	case adminDown:
		return "admin_down", 2
	case oper == "":
		return "", 0
	case strings.Contains(oper, "down") || strings.Contains(oper, "notpresent") || strings.Contains(oper, "not present"):
		return "down", 3
	case strings.Contains(oper, "up") || strings.Contains(oper, "enabled"):
		return "up", 1
	default:
		return "", 0
	}
}

// aiIfaceReportsCounters reports whether the capture carried ANY error counter,
// so "no errors" is only asserted when the device actually said so.
func aiIfaceReportsCounters(x showparse.InterfaceState) bool {
	return x.InErrors != nil || x.CRC != nil || x.InDrops != nil || x.OutErrors != nil || x.OutDrops != nil
}

// aiCounterFact folds a group of counters into "present" (any reported counter
// is above zero, rank 2), "none" (at least one counter was reported and all
// reported ones are zero, rank 1), or "" when the device reported none of them —
// an unread counter is not a clean one.
func aiCounterFact(counters ...*int64) (string, int) {
	reported := false
	for _, c := range counters {
		v, ok := aiInt64(c)
		if !ok {
			continue
		}
		if v > 0 {
			return "present", 2
		}
		reported = true
	}
	if reported {
		return "none", 1
	}
	return "", 0
}

func aiIfaceHasErrors(x showparse.InterfaceState) bool {
	for _, c := range []*int64{x.InErrors, x.CRC, x.InDrops, x.OutErrors, x.OutDrops} {
		if v, ok := aiInt64(c); ok && v > 0 {
			return true
		}
	}
	return false
}

func aiIGPLine(n showparse.IGPNeighbor) string {
	var parts []string
	parts = append(parts, "state "+aiFirst(n.State, "unreported"))
	if n.Iface != "" {
		parts = append(parts, "on "+n.Iface)
	}
	if v := aiStr(n.Address); v != "" {
		parts = append(parts, "address "+v)
	}
	if v := aiStr(n.Level); v != "" {
		parts = append(parts, "level "+v)
	}
	if v := aiStr(n.Area); v != "" {
		parts = append(parts, "area "+v)
	}
	if n.Priority != nil {
		parts = append(parts, fmt.Sprintf("priority %d", *n.Priority))
	}
	if v := aiStr(n.DeadTime); v != "" {
		parts = append(parts, "dead time "+v)
	}
	if v := aiStr(n.Holdtime); v != "" {
		parts = append(parts, "holdtime "+v)
	}
	if v := aiStr(n.Uptime); v != "" {
		parts = append(parts, "up "+v)
	}
	return aiJoinParts(strings.ToUpper(aiFirst(n.Proto, "igp"))+" neighbour "+aiFirst(n.ID, "(unnamed)"), parts)
}

// aiIGPHealthy reads the adjacency state VERBATIM: OSPF's only healthy state is
// FULL, IS-IS's is Up. Anything else — including a state we do not recognize —
// is NOT healthy, which is the fail-closed direction.
func aiIGPHealthy(n showparse.IGPNeighbor) bool {
	st := strings.ToLower(n.State)
	if strings.EqualFold(n.Proto, "isis") {
		return strings.HasPrefix(st, "up")
	}
	return strings.Contains(st, "full")
}

func aiBGPPeerLine(pr showparse.BGPPeer) string {
	var parts []string
	if v, ok := aiInt64(pr.AS); ok {
		parts = append(parts, fmt.Sprintf("AS%d", v))
	}
	parts = append(parts, "state "+aiFirst(pr.State, "unreported"))
	if v, ok := aiInt64(pr.PrefixesRx); ok {
		parts = append(parts, fmt.Sprintf("%d prefixes received", v))
	}
	if v := aiStr(pr.UpDown); v != "" {
		parts = append(parts, "up/down "+v)
	}
	if v, ok := aiInt64(pr.MsgRcvd); ok {
		parts = append(parts, fmt.Sprintf("msgs rcvd %d", v))
	}
	if v, ok := aiInt64(pr.MsgSent); ok {
		parts = append(parts, fmt.Sprintf("msgs sent %d", v))
	}
	if v := aiStr(pr.VRF); v != "" {
		parts = append(parts, "vrf "+v)
	}
	return aiJoinParts("BGP peer "+aiFirst(pr.Peer, "(unnamed)"), parts)
}

// aiBGPPeerState maps the peer's VERBATIM FSM state onto the closed
// `state:bgp_peer` vocabulary. Established is read from the parser's derived
// flag (which also covers the dialects that print a prefix count instead of a
// state word); everything else is matched on the state text.
func aiBGPPeerState(pr showparse.BGPPeer) (string, int) {
	if pr.Established {
		return "established", 1
	}
	switch st := strings.ToLower(pr.State); {
	case strings.HasPrefix(st, "idle"):
		return "idle", 5
	case strings.HasPrefix(st, "active"):
		return "active", 4
	case strings.HasPrefix(st, "connect"):
		return "connect", 3
	default:
		return "other", 2
	}
}

func aiRouteLine(rt showparse.RouteEntry) string {
	var parts []string
	if v := aiStr(rt.Protocol); v != "" {
		parts = append(parts, "via "+v)
	}
	if v := aiStr(rt.NextHop); v != "" {
		parts = append(parts, "next hop "+v)
	}
	if v := aiStr(rt.Iface); v != "" {
		parts = append(parts, "out "+v)
	}
	if v, ok := aiInt64(rt.Preference); ok {
		parts = append(parts, fmt.Sprintf("preference %d", v))
	}
	if v, ok := aiInt64(rt.Metric); ok {
		parts = append(parts, fmt.Sprintf("metric %d", v))
	}
	if v := aiStr(rt.Age); v != "" {
		parts = append(parts, "age "+v)
	}
	if rt.Active != nil {
		if *rt.Active {
			parts = append(parts, "active")
		} else {
			parts = append(parts, "not active")
		}
	}
	return aiJoinParts("route "+aiFirst(rt.Prefix, "(unnamed)"), parts)
}

func aiARPLine(a showparse.ARPEntry) string {
	var parts []string
	if v := aiStr(a.MAC); v != "" {
		parts = append(parts, "mac "+v)
	}
	if v := aiStr(a.Iface); v != "" {
		parts = append(parts, "on "+v)
	}
	if v := aiStr(a.Age); v != "" {
		parts = append(parts, "age "+v)
	}
	if v := aiStr(a.Type); v != "" {
		parts = append(parts, "type "+v)
	}
	return aiJoinParts("arp "+aiFirst(a.Address, "(unnamed)"), parts)
}

func aiMACLine(m showparse.MACEntry) string {
	var parts []string
	if m.VLAN != nil {
		parts = append(parts, fmt.Sprintf("vlan %d", *m.VLAN))
	}
	if v := aiStr(m.Iface); v != "" {
		parts = append(parts, "on "+v)
	}
	if v := aiStr(m.Type); v != "" {
		parts = append(parts, "type "+v)
	}
	return aiJoinParts("mac "+aiFirst(m.MAC, "(unnamed)"), parts)
}

// aiUpgradeLowFreeBytes is the boot-filesystem free space below which an
// upgrade is flagged as short of room: 2 GiB, about what a current IOS-XE image
// plus its install-mode expansion needs. It is a fixed line, not the target
// image's real size — the skill tells the operator to check that size.
const aiUpgradeLowFreeBytes = 2 << 30

// aiUpgradeLine renders one upgrade-readiness read. Each part comes only from
// a field the device printed.
func aiUpgradeLine(u showparse.UpgradeFacts) string {
	var parts []string
	if u.BootVariable != nil {
		if v := strings.TrimSpace(*u.BootVariable); v == "" {
			parts = append(parts, "boot variable not set (the device boots its default image)")
		} else {
			parts = append(parts, "boot variable "+aiClampLine(v, 120))
		}
	}
	if v := aiStr(u.ConfigRegister); v != "" {
		parts = append(parts, "configuration register "+v)
	}
	if total, ok := aiInt64(u.FSTotalBytes); ok {
		free, _ := aiInt64(u.FSFreeBytes) // FSFreeBytes is always set together with FSTotalBytes by the parser
		parts = append(parts, fmt.Sprintf("%s %s free of %s", aiFirst(aiStr(u.FileSystem), "boot filesystem"), aiBytes(free), aiBytes(total)))
	}
	if v := aiStr(u.RedundancyHardware); v != "" {
		parts = append(parts, "redundancy hardware "+v)
	}
	if v := aiStr(u.RedundancyMode); v != "" {
		parts = append(parts, "operating redundancy "+v)
	}
	if v := aiStr(u.PeerState); v != "" {
		parts = append(parts, "peer processor "+v)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ", ")
}

// aiUpgradeFS is the free-space fact: low under aiUpgradeLowFreeBytes, ok at or
// above it, nothing when the device did not print the figure.
func aiUpgradeFS(u showparse.UpgradeFacts) (string, int) {
	free, ok := aiInt64(u.FSFreeBytes)
	if !ok {
		return "", 0
	}
	if free < aiUpgradeLowFreeBytes {
		return "low", 2
	}
	return "ok", 1
}

// aiUpgradeRedundancy is the redundancy fact: simplex when the device names a
// single control processor (Simplex hardware, a non-redundant mode or a
// disabled peer), redundant when it names a redundancy mode, nothing when it
// said neither.
func aiUpgradeRedundancy(u showparse.UpgradeFacts) (string, int) {
	hw := strings.ToLower(aiStr(u.RedundancyHardware))
	mode := strings.ToLower(aiStr(u.RedundancyMode))
	peer := strings.ToLower(aiStr(u.PeerState))
	switch {
	case hw == "" && mode == "" && peer == "":
		return "", 0
	case hw == "simplex", strings.Contains(mode, "non-redundant"), peer == "disabled":
		return "simplex", 2
	case mode != "":
		return "redundant", 1
	default:
		return "", 0
	}
}

// aiRouteSummaryLine renders a routing-table size, sources in a stable order.
func aiRouteSummaryLine(rs showparse.RouteSummary) string {
	srcs := make([]string, 0, len(rs.BySource))
	for k := range rs.BySource {
		srcs = append(srcs, k)
	}
	sort.Strings(srcs)
	parts := make([]string, 0, len(srcs))
	for _, k := range srcs {
		parts = append(parts, fmt.Sprintf("%s %d", aiClampLine(k, 40), rs.BySource[k]))
	}
	line := fmt.Sprintf("routing table holds %d routes", rs.Total)
	if len(parts) > 0 {
		line += " (" + strings.Join(parts, ", ") + ")"
	}
	return line
}

// aiBytes renders a byte count in GiB or MiB, as an operator reads it.
func aiBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(1<<20))
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

func aiPlatformLine(h showparse.PlatformHealth) string {
	var parts []string
	if v, ok := aiFloat(h.CPUPercent); ok {
		parts = append(parts, fmt.Sprintf("cpu %.1f%%", v))
	}
	for _, w := range []struct {
		label string
		v     *float64
	}{{"cpu 5s", h.CPU5Sec}, {"cpu 1m", h.CPU1Min}, {"cpu 5m", h.CPU5Min}} {
		if v, ok := aiFloat(w.v); ok {
			parts = append(parts, fmt.Sprintf("%s %.1f%%", w.label, v))
		}
	}
	if v, ok := aiFloat(h.MemUsedPercent); ok {
		parts = append(parts, fmt.Sprintf("memory %.1f%% used", v))
	}
	if v, ok := aiInt64(h.MemUsedKB); ok {
		parts = append(parts, fmt.Sprintf("memory used %d KiB", v))
	}
	if v, ok := aiInt64(h.MemTotalKB); ok {
		parts = append(parts, fmt.Sprintf("memory total %d KiB", v))
	}
	if v := aiStr(h.Uptime); v != "" {
		parts = append(parts, "uptime "+v)
	}
	if v := aiStr(h.LastReload); v != "" {
		parts = append(parts, "last reload: "+aiClampLine(v, 80)) // "last reload: reload", never "last reload reload"
	}
	if v := aiStr(h.Version); v != "" {
		parts = append(parts, "version "+aiClampLine(v, 60))
	}
	if v := aiStr(h.BootImage); v != "" {
		parts = append(parts, "booted from "+aiClampLine(v, 120))
	}
	for _, group := range []struct {
		label string
		s     []showparse.SensorReading
	}{{"temperature", h.Temps}, {"fan", h.Fans}, {"psu", h.PSUs}} {
		for _, r := range group.s {
			line := group.label + " " + r.Name
			if v, ok := aiFloat(r.ValueC); ok {
				line += fmt.Sprintf(" %.1f C", v)
			}
			if v := aiStr(r.Status); v != "" {
				line += " " + v
			}
			parts = append(parts, line)
		}
	}
	if h.ClockSynced != nil {
		if *h.ClockSynced {
			parts = append(parts, "clock synchronized")
		} else {
			parts = append(parts, "clock NOT synchronized")
		}
	}
	if h.ClockStratum != nil {
		parts = append(parts, fmt.Sprintf("stratum %d", *h.ClockStratum))
	}
	if v := aiStr(h.ClockReference); v != "" {
		parts = append(parts, "reference "+aiClampLine(v, 60))
	}
	if v, ok := aiFloat(h.ClockOffsetMs); ok {
		parts = append(parts, fmt.Sprintf("clock offset %.1f ms", v))
	}
	if len(parts) == 0 {
		return "platform health: the device reported no CPU, memory, environment, uptime or clock field"
	}
	return aiJoinParts("platform health", parts)
}

// aiStateClockOffsetHighMs is the offset past which a SYNCHRONIZED clock is
// still reported as a problem (`state:clock=offset_high`): log and event
// timestamps more than 100 ms apart stop lining up across devices.
const aiStateClockOffsetHighMs = 100.0

// aiPlatformClock derives `state:clock` from the typed NTP fields. A device
// that did not say whether it is synchronized yields no fact.
func aiPlatformClock(h showparse.PlatformHealth) (string, int) {
	if h.ClockSynced == nil {
		return "", 0
	}
	if !*h.ClockSynced {
		return "unsynced", 3
	}
	if v, ok := aiFloat(h.ClockOffsetMs); ok && math.Abs(v) > aiStateClockOffsetHighMs {
		return "offset_high", 2
	}
	return "synced", 1
}

// aiPlatformReload derives `state:reload` from the device's own uptime text.
// The Cisco/Arista spelling is a comma list of "<n> <unit>" clauses ("3 days,
// 25 minutes"); any year, week or day clause with n ≥ 1 is a day or more. Text
// in any other shape (the Junos "10 days, 2:31" clause is handled as days) that
// carries no recognizable unit yields NO fact — an unread uptime is not recent.
func aiPlatformReload(h showparse.PlatformHealth) (string, int) {
	text := strings.ToLower(aiStr(h.Uptime))
	if text == "" {
		return "", 0
	}
	sawUnit := false
	for _, clause := range strings.Split(text, ",") {
		fs := strings.Fields(clause)
		if len(fs) < 2 {
			continue
		}
		n, err := strconv.Atoi(fs[0])
		if err != nil || n < 0 {
			continue
		}
		unit := strings.TrimSuffix(fs[1], "s")
		switch unit {
		case "year", "week", "day":
			sawUnit = true
			if n >= 1 {
				return "earlier", 1
			}
		case "hour", "minute", "second":
			sawUnit = true
		}
	}
	if !sawUnit {
		return "", 0
	}
	return "recent", 2
}

// aiPlatformCPU picks the most headline CPU figure the capture carried.
func aiPlatformCPU(h showparse.PlatformHealth) (float64, bool) {
	for _, p := range []*float64{h.CPUPercent, h.CPU1Min, h.CPU5Sec, h.CPU5Min} {
		if v, ok := aiFloat(p); ok {
			return v, true
		}
	}
	return 0, false
}

// aiPlatformMem returns memory utilization as a percentage, using the absolute
// figures only when the device did not report a percentage itself.
func aiPlatformMem(h showparse.PlatformHealth) (float64, bool) {
	if v, ok := aiFloat(h.MemUsedPercent); ok {
		return v, true
	}
	used, uok := aiInt64(h.MemUsedKB)
	total, tok := aiInt64(h.MemTotalKB)
	if uok && tok && total > 0 {
		return float64(used) / float64(total) * 100, true
	}
	return 0, false
}

// aiPlatformPressure derives `state:platform` from the typed CPU/memory fields.
// A device that reported neither yields no fact — an unread CPU is not a calm
// one (model doc §3.4: the "CPU >90 %" proactive flag).
func aiPlatformPressure(h showparse.PlatformHealth) (string, int) {
	cpu, cok := aiPlatformCPU(h)
	mem, mok := aiPlatformMem(h)
	switch {
	case cok && cpu >= aiStateCPUHighPct:
		return "cpu_high", 3
	case mok && mem >= aiStateMemHighPct:
		return "mem_high", 2
	case cok || mok:
		return "ok", 1
	default:
		return "", 0
	}
}

// ---- BGP operations reads (IRIS Phase A4) -----------------------------------

// aiBGPWatchlist lists the CALLER'S OWN watched prefixes and ASNs through the
// same FORCE-RLS store /api/bgp/watchlist reads (§3a.4). The tenant and the
// cross flag come from the CLAIMS; nothing in the tool call can widen them, and
// the WRITE path (add/delete) is deliberately not reachable from here at all.
//
// A small, bounded number of prefixes also get their currently-announced origin
// resolved through the fetcher's TTL cache, so the answer says "announced by
// AS64500" rather than only naming the prefix. The rest are listed WITHOUT a
// status, which the tool renders as no status — never as "not announced".
func (s *server) aiBGPWatchlist(claims jwtClaims) func(context.Context, ai.Principal) (ai.BGPWatchlistReport, error) {
	return func(ctx context.Context, _ ai.Principal) (ai.BGPWatchlistReport, error) {
		if !s.roles.Allows(claims.Role, "infrastructure", LevelRead) {
			return ai.BGPWatchlistReport{}, ai.ErrForbidden
		}
		tenant, cross := principalTenant(claims)
		rep := ai.BGPWatchlistReport{Scope: aiBGPScopeLabel(tenant, cross)}
		if s.bgpWatch == nil {
			rep.NotWired = "the BGP watchlist is not enabled on this deployment — say the watched-resource list is UNKNOWN here"
			return rep, nil
		}
		rows, err := s.bgpWatch.List(ctx, tenant, cross)
		if err != nil {
			return ai.BGPWatchlistReport{}, err
		}
		bctx, cancel := context.WithTimeout(ctx, aiBGPTimeout)
		defer cancel()
		looked := 0
		for _, e := range rows {
			item := ai.BGPWatchItem{
				Resource: e.Resource, Kind: e.Kind,
				Note: aiClampLine(e.Note, 160), AddedBy: e.AddedBy,
			}
			if !e.CreatedAt.IsZero() {
				item.Added = e.CreatedAt.UTC().Format(time.RFC3339)
			}
			if e.Kind == "prefix" && s.bgpFetch != nil && looked < aiBGPStatusLookups && bctx.Err() == nil {
				looked++
				if origin := bgpAnnouncedOrigin(bctx, s.bgpFetch, e.Resource); origin != "" {
					item.Status = "announced by AS" + origin
				} else {
					item.Status = "not currently announced in the global table (or the lookup did not answer)"
				}
			}
			rep.Items = append(rep.Items, item)
		}
		return rep, nil
	}
}

// aiBGPRPKI validates the CALLER'S OWN watched prefixes. The prefix set is the
// tenant's (per-tenant data, read through the same store the handler uses); the
// verdict itself is a public routing fact from the same validator
// /api/bgp/rpki uses, so no cross-tenant information can enter or leave.
func (s *server) aiBGPRPKI(claims jwtClaims) func(context.Context, ai.Principal) (ai.BGPRPKIReport, error) {
	return func(ctx context.Context, _ ai.Principal) (ai.BGPRPKIReport, error) {
		if !s.roles.Allows(claims.Role, "infrastructure", LevelRead) {
			return ai.BGPRPKIReport{}, ai.ErrForbidden
		}
		tenant, cross := principalTenant(claims)
		rep := ai.BGPRPKIReport{Scope: aiBGPScopeLabel(tenant, cross)}
		if s.bgpFetch == nil {
			rep.NotWired = "the BGP resource fetcher is not initialised on this deployment — RPKI state is UNKNOWN here"
			return rep, nil
		}
		var prefixes []string
		for _, res := range s.bgpTenantResources(ctx, tenant, cross, "prefix") {
			if p, kind := bgpNormalizeResource(res); kind == "prefix" {
				prefixes = append(prefixes, p)
			}
		}
		if len(prefixes) == 0 {
			return rep, nil // no watched prefix; the tool says so honestly
		}
		bctx, cancel := context.WithTimeout(ctx, aiBGPTimeout)
		defer cancel()
		results, truncated, err := bgpdepth.ValidateRPKISet(bctx, s.bgpFetch, time.Now, s.bgpFetch.bgpOrigin, prefixes)
		if err != nil {
			return ai.BGPRPKIReport{}, err
		}
		bgpdepth.SortRPKIWorstFirst(results)
		rep.Truncated = truncated
		for _, r := range results {
			rep.Items = append(rep.Items, ai.BGPRPKIItem{
				Prefix: r.Prefix, Origin: r.Origin, State: string(r.State),
				Reason: aiClampLine(r.Reason, 200), Validator: r.Validator,
				ROAs: len(r.ROAs), Error: aiClampLine(r.Error, 160),
			})
		}
		return rep, nil
	}
}

// aiBGPFeedRecent reads the NEWEST page of the caller's own per-tenant update
// ring. The buffer is per-tenant data, so — exactly like /api/bgp/feed — a
// cross-tenant principal with no tenant selected is refused with an honest
// "select a tenant", never served another tenant's updates.
//
// The ring's own cursor pages OLDEST-first, so the head is located from the
// status counter (a second in-memory read, no network) and the tail of the ring
// is what the assistant sees: "recent" must mean recent.
func (s *server) aiBGPFeedRecent(claims jwtClaims) func(context.Context, ai.Principal, string, int) (ai.BGPFeedReport, error) {
	return func(ctx context.Context, _ ai.Principal, prefix string, limit int) (ai.BGPFeedReport, error) {
		if !s.roles.Allows(claims.Role, "infrastructure", LevelRead) {
			return ai.BGPFeedReport{}, ai.ErrForbidden
		}
		tenant, cross := principalTenant(claims)
		rep := ai.BGPFeedReport{Scope: aiBGPScopeLabel(tenant, cross)}
		switch {
		case s.bgpFeed == nil:
			rep.NotWired = "the near-live BGP update feed is not enabled on this deployment (" + bgpdepth.EnvFeatureFlag + ")"
			return rep, nil
		case cross || tenant == "" || tenant == TenantGlobal:
			rep.NotWired = "the BGP update buffer is per-tenant — select a tenant before asking for its recent updates"
			return rep, nil
		}
		if limit <= 0 || limit > ai.MaxBGPFeedUpdates {
			limit = ai.MaxBGPFeedUpdates
		}
		resources := s.bgpTenantResources(ctx, tenant, false, "")

		// Probe for the ring head, then read the window that ends at it.
		probe, err := s.bgpFeed.Page(ctx, tenant, resources, 0, 1)
		if err != nil && !errors.Is(err, bgpdepth.ErrFeedDisabled) {
			return ai.BGPFeedReport{}, err
		}
		rep.Resources = probe.Status.Resources
		if !probe.Status.Enabled {
			rep.NotWired = aiFirst(probe.Status.Note, "the near-live BGP update feed is off on this deployment")
			return rep, nil
		}
		window := limit
		if prefix != "" {
			window = aiBGPFeedScan // a filtered read needs a wider window to fill
		}
		var since uint64
		if probe.Status.Written > uint64(window) {
			since = probe.Status.Written - uint64(window)
		}
		page, err := s.bgpFeed.Page(ctx, tenant, resources, since, window)
		if err != nil && !errors.Is(err, bgpdepth.ErrFeedDisabled) {
			return ai.BGPFeedReport{}, err
		}
		rep.Gap = page.Gap
		for _, u := range page.Updates {
			if prefix != "" && !aiStateMatches(prefix, u.Prefix, u.Resource) {
				continue
			}
			item := ai.BGPFeedUpdate{
				Seq: u.Seq, At: u.Time.UTC().Format(time.RFC3339), Type: u.Type,
				Resource: u.Resource, Prefix: u.Prefix, Peer: u.Peer, PathLen: len(u.Path),
			}
			if u.Origin != 0 {
				item.Origin = "AS" + strconv.FormatUint(uint64(u.Origin), 10)
			}
			rep.Updates = append(rep.Updates, item)
		}
		// Newest first: "what happened most recently" is the question asked.
		sort.SliceStable(rep.Updates, func(i, j int) bool { return rep.Updates[i].Seq > rep.Updates[j].Seq })
		if len(rep.Updates) > limit {
			rep.Updates = rep.Updates[:limit]
		}
		return rep, nil
	}
}

// aiBGPScopeLabel names the scope a BGP answer belongs to, for narration and
// audit. It never widens anything — it only describes what was read.
func aiBGPScopeLabel(tenant string, cross bool) string {
	if cross {
		return "platform (cross-tenant)"
	}
	if tenant == "" {
		return "unscoped"
	}
	return tenant
}

// ---- configuration change history (design item 10, plan N-A2) ------------
//
// The assistant's configuration-change seams (IRIS design item 10, plan N-A2):
// the server side of `get_recent_changes` and `get_config_diff` (ai/config_changes.go).
//
// Both seams answer through the SAME reads the /api/devices/{id}/config/* and
// /api/config/drift handlers take, with the SAME read rule — configstore/configdrift
// Principal.Admits, i.e. the tenant boundary AND the operator-visibility
// restriction — resolved from the CLAIMS, never from anything the model said.
// A device the caller may not see is ai.ErrNotFound, indistinguishable from one
// that does not exist (§3a rule 1).
//
// They are wired only when configuration backup is enabled (s.configBackup and
// s.configDrift non-nil), so a deployment without it never registers a tool that
// could only answer "nothing".

const (
	// aiConfigReadTimeout bounds every store read one seam call makes (§9).
	aiConfigReadTimeout = 5 * time.Second
	// aiConfigScanLimit bounds how many drift rows an estate-wide change read
	// scans. The drift store pages by device id, not by change time, so the scan
	// is a bound on work, and hitting it is reported as truncation.
	aiConfigScanLimit = 2000
)

// aiConfigPrincipal resolves the config-backup read principal for the caller —
// the same fields configAuthz produces for the HTTP subtree.
func (s *server) aiConfigPrincipal(claims jwtClaims) configstore.Principal {
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	return configstore.Principal{Tenant: tenant, Cross: cross, Subject: claims.Sub, Deny: deny, ExcludeTenants: exclude}
}

// aiConfigDevice authorizes ONE device for the caller: it must exist in the
// inventory and the caller's principal must admit its owning tenant. Absent,
// foreign and operator-restricted are the same answer.
func (s *server) aiConfigDevice(p configstore.Principal, deviceID string) (configstore.Device, bool) {
	if p.Deny {
		return configstore.Device{}, false
	}
	dev, ok := s.configLookupDevice(deviceID)
	if !ok || !p.Admits(dev.TenantID) {
		return configstore.Device{}, false
	}
	return dev, true
}

// aiRecentChanges is the `get_recent_changes` seam.
func (s *server) aiRecentChanges(claims jwtClaims) func(context.Context, ai.Principal, ai.ChangeQuery) (ai.ChangeReport, error) {
	cp := s.aiConfigPrincipal(claims)
	return func(ctx context.Context, _ ai.Principal, q ai.ChangeQuery) (ai.ChangeReport, error) {
		if s.configBackup == nil || s.configDrift == nil {
			return ai.ChangeReport{NotWired: "configuration backup is not enabled on this deployment, so no change history exists"}, nil
		}
		ctx, cancel := context.WithTimeout(ctx, aiConfigReadTimeout)
		defer cancel()
		since := time.Now().UTC().Add(-time.Duration(q.SinceSeconds) * time.Second)
		if q.DeviceID != "" {
			return s.aiDeviceChangeHistory(ctx, cp, q, since)
		}
		return s.aiEstateChanges(ctx, cp, q, since)
	}
}

// aiDeviceChangeHistory lists one device's captured configurations inside the
// window: each successful version is a configuration the device moved to, and
// the next-older successful version is what it moved from.
func (s *server) aiDeviceChangeHistory(ctx context.Context, cp configstore.Principal, q ai.ChangeQuery, since time.Time) (ai.ChangeReport, error) {
	dev, ok := s.aiConfigDevice(cp, q.DeviceID)
	if !ok {
		return ai.ChangeReport{}, ai.ErrNotFound
	}
	versions, err := s.configBackup.Versions(ctx, cp.Tenant, cp.Cross, dev.ID)
	if err != nil {
		return ai.ChangeReport{}, err
	}
	okVersions := successfulNewestFirst(versions)
	rep := ai.ChangeReport{Scope: firstNonBlank(dev.Name, dev.ID)}
	for i, v := range okVersions {
		if v.CapturedAt.Before(since) {
			break
		}
		c := ai.DeviceChange{
			DeviceID: dev.ID, DeviceName: dev.Name, State: firstNonBlank(v.Drift, "unknown"),
			SHA: v.SHA, Added: v.Added, Removed: v.Removed,
			ChangedAt: v.CapturedAt, CapturedAt: v.CapturedAt, Golden: v.Golden,
		}
		if i+1 < len(okVersions) {
			c.PreviousSHA = okVersions[i+1].SHA
		}
		if len(rep.Changes) == q.Limit {
			rep.Truncated = true
			break
		}
		rep.Changes = append(rep.Changes, c)
	}
	return rep, nil
}

// aiEstateChanges lists every device the caller may see whose configuration
// moved inside the window, from the drift state rows.
func (s *server) aiEstateChanges(ctx context.Context, cp configstore.Principal, q ai.ChangeQuery, since time.Time) (ai.ChangeReport, error) {
	rep := ai.ChangeReport{}
	if cp.Deny {
		return rep, nil
	}
	dp := configdrift.Principal{Tenant: cp.Tenant, Cross: cp.Cross, Subject: cp.Subject, Deny: cp.Deny, ExcludeTenants: cp.ExcludeTenants}
	cursor, scanned := "", 0
	for {
		rows, next, err := s.configDrift.States(ctx, dp, cursor, configdrift.MaxListLimit)
		if err != nil {
			return ai.ChangeReport{}, err
		}
		for _, st := range rows {
			scanned++
			if st.ChangedAt.IsZero() || st.ChangedAt.Before(since) {
				continue
			}
			name := st.DeviceID
			if dev, ok := s.configLookupDevice(st.DeviceID); ok {
				name = firstNonBlank(dev.Name, dev.ID)
			}
			rep.Changes = append(rep.Changes, ai.DeviceChange{
				DeviceID: st.DeviceID, DeviceName: name, State: st.State, SHA: st.LastSHA,
				Added: st.Added, Removed: st.Removed, ChangedAt: st.ChangedAt, CapturedAt: st.LastCapture,
				Golden: st.GoldenSHA != "" && st.GoldenSHA == st.LastSHA, Error: st.LastError,
			})
		}
		if next == "" {
			break
		}
		if scanned >= aiConfigScanLimit {
			rep.Truncated = true
			break
		}
		cursor = next
	}
	// The tool re-sorts and caps; the seam caps too so an estate with thousands
	// of changes does not hand the tool an unbounded slice.
	sort.SliceStable(rep.Changes, func(i, j int) bool { return rep.Changes[i].ChangedAt.After(rep.Changes[j].ChangedAt) })
	if q.Limit > 0 && len(rep.Changes) > q.Limit {
		rep.Changes = rep.Changes[:q.Limit]
		rep.Truncated = true
	}
	return rep, nil
}

// aiConfigDiff is the `get_config_diff` seam. It reads the same sealed versions
// the diff handler reads, diffs the UNREDACTED text and renders through the
// redaction rules, and writes the same sensitive-read audit record.
func (s *server) aiConfigDiff(r *http.Request, claims jwtClaims) func(context.Context, ai.Principal, ai.ConfigDiffRequest) (ai.ConfigDiffReport, error) {
	cp := s.aiConfigPrincipal(claims)
	return func(ctx context.Context, _ ai.Principal, req ai.ConfigDiffRequest) (ai.ConfigDiffReport, error) {
		if s.configBackup == nil {
			return ai.ConfigDiffReport{NotWired: "configuration backup is not enabled on this deployment"}, nil
		}
		dev, ok := s.aiConfigDevice(cp, req.DeviceID)
		if !ok {
			return ai.ConfigDiffReport{}, ai.ErrNotFound
		}
		ctx, cancel := context.WithTimeout(ctx, aiConfigReadTimeout)
		defer cancel()
		versions, err := s.configBackup.Versions(ctx, cp.Tenant, cp.Cross, dev.ID)
		if err != nil {
			return ai.ConfigDiffReport{}, err
		}
		rep := ai.ConfigDiffReport{DeviceID: dev.ID, DeviceName: dev.Name}
		okVersions := successfulNewestFirst(versions)
		if len(okVersions) < 2 {
			rep.Unavailable = "fewer than two successful configuration captures are on file, so there is nothing to compare"
			return rep, nil
		}
		toV, toLabel, found := pickVersion(okVersions, req.To, -1)
		if !found {
			rep.Unavailable = unavailableFor(req.To)
			return rep, nil
		}
		fromV, fromLabel, found := pickVersion(okVersions, req.From, versionIndex(okVersions, toV.SHA))
		if !found {
			rep.Unavailable = unavailableFor(req.From)
			return rep, nil
		}
		if fromV.SHA == toV.SHA {
			rep.Unavailable = "both ends name the same configuration version"
			return rep, nil
		}
		fromText, err1 := s.configBackup.Open(fromV)
		toText, err2 := s.configBackup.Open(toV)
		if err1 != nil || err2 != nil {
			return ai.ConfigDiffReport{}, errors.New("stored configuration could not be read")
		}
		res := configstore.Diff(configstore.Vendor(toV.Vendor), fromText, toText)
		s.configAudit(r, cp.Tenant, "config_backup_diff_read", map[string]any{
			"device": dev.ID, "from": fromV.SHA, "to": toV.SHA, "sensitive": true, "redacted": true, "via": "assistant",
		})
		rep.FromSHA, rep.ToSHA = fromV.SHA, toV.SHA
		rep.FromLabel, rep.ToLabel = fromLabel, toLabel
		rep.FromAt, rep.ToAt = fromV.CapturedAt, toV.CapturedAt
		rep.Added, rep.Removed = res.Added, res.Removed
		rep.Unified, rep.Truncated = res.Unified, res.Truncated
		return rep, nil
	}
}

// successfulNewestFirst keeps the successful captures, newest first. A failed
// capture has no configuration behind it and can never be one end of a diff.
func successfulNewestFirst(vs []configstore.Version) []configstore.Version {
	out := make([]configstore.Version, 0, len(vs))
	for _, v := range vs {
		if v.Status == configstore.StatusOK {
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CapturedAt.After(out[j].CapturedAt) })
	return out
}

// pickVersion resolves one diff end. `ref` is an anchor or a version id (or its
// unique prefix, as the tool accepts ≥ 8 hex characters). For the "previous"
// anchor, `after` is the index of the OTHER end: previous means the capture
// immediately older than it (or than the newest, when after < 0).
func pickVersion(vs []configstore.Version, ref string, after int) (configstore.Version, string, bool) {
	switch ref {
	case ai.DiffAnchorLatest:
		return vs[0], "latest capture", true
	case ai.DiffAnchorPrevious:
		i := after + 1
		if after < 0 {
			i = 1
		}
		if i < len(vs) {
			return vs[i], "the capture before it", true
		}
		return configstore.Version{}, "", false
	case ai.DiffAnchorGolden:
		for _, v := range vs {
			if v.Golden {
				return v, "golden baseline", true
			}
		}
		return configstore.Version{}, "", false
	}
	var match configstore.Version
	n := 0
	for _, v := range vs {
		if strings.HasPrefix(v.SHA, ref) {
			match = v
			n++
		}
	}
	if n != 1 { // unknown, or an ambiguous prefix — never guess
		return configstore.Version{}, "", false
	}
	return match, "version " + shortVersion(match.SHA), true
}

func versionIndex(vs []configstore.Version, sha string) int {
	for i, v := range vs {
		if v.SHA == sha {
			return i
		}
	}
	return -1
}

func unavailableFor(ref string) string {
	switch ref {
	case ai.DiffAnchorGolden:
		return "no golden baseline is marked for this device"
	case ai.DiffAnchorPrevious:
		return "there is no earlier successful capture to compare against"
	}
	return "that configuration version is not on file for this device"
}

func shortVersion(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// ---- the Iris RCA contract (tracker 337 N-B1) ------------------------------

// aiRCAResult builds the engine's RCA report for ONE incident through the SAME
// tenant-scoped read the RCA page takes (buildRcaReportForID → loadCorrSlice,
// which scopes by the request's claims) and projects it for Iris, bounded. A
// foreign or unknown incident is ai.ErrNotFound — never a 403 (§3a).
func (s *server) aiRCAResult(r *http.Request, claims jwtClaims) func(context.Context, ai.Principal, string) (ai.RCAResult, error) {
	return func(_ context.Context, _ ai.Principal, id string) (ai.RCAResult, error) {
		if !isUUIDToken(id) {
			return ai.RCAResult{}, ai.ErrNotFound
		}
		rep, status, err := s.buildRcaReportForID(r, claims, id, 0)
		if err != nil {
			if status == http.StatusNotFound || status == http.StatusForbidden {
				return ai.RCAResult{}, ai.ErrNotFound
			}
			return ai.RCAResult{}, err
		}
		return projectRCAReport(rep), nil
	}
}

// aiCaseClaimsOf converts the claim model's claim set (internal/rca) into the
// verdict half Iris reads (RCA claims C4-4a). Texts are normalized here; the
// reader (ai.ValidCaseClaims) still validates every state, so a set this
// cannot express is dropped there, never partly trusted.
func aiCaseClaimsOf(c rca.Claims) ai.CaseClaims {
	n := ai.NormalizeCaseClaimText
	return ai.CaseClaims{
		Version: c.Version, Fault: c.Fault.State, Localization: c.Localization.State,
		Mechanism: c.Mechanism.State, RootCause: c.RootCause.State,
		FaultBasis: n(c.Fault.Basis), CauseBasis: n(c.RootCause.Basis),
		HeadlineKey: c.Headline.Key, Headline: n(c.Headline.Phrase),
		Cause: n(c.Headline.Cause), Secondary: n(c.Headline.Secondary),
	}
}

// aiCaseReport carries the brief's first view to Iris, each line bounded and
// flattened like every other case text.
func aiCaseReport(b casebrief.Brief) *ai.CaseReport {
	n := ai.NormalizeCaseClaimText
	r := &ai.CaseReport{Headline: n(b.Headline.Text), Finding: n(b.Finding.Text), Now: n(b.Now.Text), Impact: n(b.Impact.Text), Team: n(b.Next.Owner), Check: n(b.Next.Check)}
	if r.Headline == "" {
		return nil
	}
	for _, o := range b.Next.Outcomes {
		r.Outcomes = append(r.Outcomes, n(o.If+": "+o.Then))
	}
	return r
}

// projectRCAReport is a pure projection — every value is the engine's, only
// bounded. Nothing is recomputed.
func projectRCAReport(rep rca.Report) ai.RCAResult {
	trunc := false
	out := ai.RCAResult{
		IncidentID: rep.CorrelationID, DisplayID: rep.DisplayID, Title: rep.Title,
		RootCause: ai.RCARootCause{
			Identified: rep.RootCause.Identified, Statement: rep.RootCause.Statement,
			Mechanism: rep.RootCause.Mechanism, Object: rep.RootCause.Object, ObjectType: rep.RootCause.ObjectType,
			PossibleCause: rep.RootCause.PossibleCause,
			Known:         clipStrings(rep.RootCause.EvidenceKnown, ai.MaxRCAEvidenceLines, &trunc),
			Missing:       clipStrings(rep.RootCause.EvidenceMissing, ai.MaxRCAEvidenceLines, &trunc),
		},
		Localization: ai.RCALocalization{
			Localized: rep.FaultLocalization.Localized, Statement: rep.FaultLocalization.Statement,
			Object: rep.FaultLocalization.Object, ObjectType: rep.FaultLocalization.ObjectType,
		},
		ChainNote:           rep.CausalChain.Note,
		PrimaryContradicted: rep.CausalChain.PrimaryContradicted,
		Affected: ai.RCAAffected{
			Services: clipStrings(rep.Scope.Services, ai.MaxRCAAffectedPerSet, &trunc),
			Devices:  clipStrings(rep.Scope.Devices, ai.MaxRCAAffectedPerSet, &trunc),
			Sites:    clipStrings(rep.Scope.Sites, ai.MaxRCAAffectedPerSet, &trunc),
			Targets:  clipStrings(rep.Scope.Targets, ai.MaxRCAAffectedPerSet, &trunc),
			Seams:    clipStrings(rep.Scope.Seams, ai.MaxRCAAffectedPerSet, &trunc),
			Regions:  clipStrings(rep.Scope.Regions, ai.MaxRCAAffectedPerSet, &trunc),
			Paths:    rep.Scope.PathsCount,
		},
		Owner: ai.RCAOwner{
			Triage: rep.Ownership.TriageOwner, TriageReason: rep.Ownership.TriageReason,
			SuspectedDomain: rep.Ownership.SuspectedDomain, Technical: rep.Ownership.TechnicalOwner,
			ExternalCandidate: rep.Ownership.ExternalCandidate, Demarcation: rep.Ownership.Demarcation,
			Escalation: rep.Ownership.EscalationOwner, EscalationWhy: rep.Ownership.EscalationReason,
		},
	}
	for _, c := range rep.Ownership.Candidates {
		out.Owner.Candidates = append(out.Owner.Candidates, strings.TrimSpace(c.Team+" — "+c.Reason))
	}
	for i, st := range rep.CausalChain.Steps {
		if i == ai.MaxRCAChainSteps {
			trunc = true
			break
		}
		out.CausalChain = append(out.CausalChain, ai.RCACausalLink{
			Number: st.Number, Claim: st.Claim, Role: st.CausalRole, Link: st.Link,
			Relation: ai.RelationFor(st.EpistemicState), EpistemicState: st.EpistemicState,
			Basis: st.EpistemicBasis, Interval: st.Interval,
			Evidence:       clipStrings(st.Evidence, ai.MaxRCAEvidenceLines, &trunc),
			Contradictions: clipStrings(st.Contradictions, ai.MaxRCAEvidenceLines, &trunc),
			Kinds:          clipStrings(st.Kinds, ai.MaxRCAEvidenceLines, &trunc),
		})
	}
	for i, h := range rep.Hypotheses {
		if i == ai.MaxRCAHypotheses {
			trunc = true
			break
		}
		if i == 0 {
			out.Confidence, out.ConfidenceLabel = h.Confidence, h.Label
		}
		out.Hypotheses = append(out.Hypotheses, ai.RCAHypothesis{
			Rank: h.Rank, Title: h.Title, Problem: h.Problem, CausalRole: h.CausalRole, Candidacy: h.CandidacyState,
			Confidence: h.Confidence, Label: h.Label, Owner: h.Owner,
			Supporting:    clipStrings(h.Supporting, ai.MaxRCAEvidenceLines, &trunc),
			Contradicting: clipStrings(h.Contradicting, ai.MaxRCAEvidenceLines, &trunc),
			Missing:       clipStrings(h.Missing, ai.MaxRCAEvidenceLines, &trunc),
			ConfirmWhen:   clipStrings(h.ConfirmWhen, ai.MaxRCAEvidenceLines, &trunc),
		})
	}
	out.Verdict, out.RootCauseState = rep.States.Analysis, rep.States.RootCauseState
	out.Claims = aiCaseClaimsOf(rep.Claims)
	out.Report = aiCaseReport(rep.Brief)
	if out.Report != nil {
		out.Title = out.Report.Headline
	}
	// Owner D1: background on the device rides separately, never as a hypothesis.
	for i, b := range rep.Background {
		if i == ai.MaxRCAHypotheses {
			trunc = true
			break
		}
		out.Background = append(out.Background, strings.TrimSpace(b.Title+" — "+b.Detail))
	}
	for i, m := range rep.ImpactProvenance.Measures {
		if i == ai.MaxRCAImpactMeasures {
			trunc = true
			break
		}
		out.Impact = append(out.Impact, ai.RCAImpact{Measure: m.Measure, Label: m.Label, Status: m.Status,
			Unit: m.Unit, Scope: m.Scope, Source: m.Source, Basis: m.Basis, Value: m.Value})
	}
	out.Missing = clipStrings(rep.RootCause.EvidenceMissing, ai.MaxRCAEvidenceLines, &trunc)
	out.Truncated = trunc
	return out
}

// clipStrings bounds a list, recording truncation instead of hiding it.
func clipStrings(xs []string, n int, truncated *bool) []string {
	if len(xs) <= n {
		return xs
	}
	*truncated = true
	return xs[:n]
}

// ---- the NL query Scope (tracker 337 N-C4) ----------------------------------
//
// nlqScope is the ONLY root implementation of nlquery's plan.Scope and
// validate.Scope. It is bound to one request's claims, and every read goes
// through the chokepoint the UI's own pages use:
//   - VictoriaMetrics: s.metricsScopeFiltersFor(claims) as extra_filters[]
//     (server-side AND on every selector; a denied operator gets the
//     no-visible-device sentinel);
//   - ClickHouse: s.chTenantScopeFor(claims) as the tenant_scope setting (row
//     policies) + s.tenantIDExcludeCondFor for the operator restriction;
//   - devices / sites / circuits: the caller's visibility sets;
//   - changes: the tenant from principalTenant(claims).
// A structural guard test pins each of those calls.

// nlqIncidentLiveness bounds "open" to the platform's liveness horizon: the
// corr_current projection keeps rows open long after history closed them
// (tracker 328), and the engine re-persists every live object every 15 min.
const nlqIncidentLiveness = 24 * time.Hour

type nlqScope struct {
	s      *server
	r      *http.Request
	claims jwtClaims
}

func (s *server) nlqScopeFor(r *http.Request, claims jwtClaims) *nlqScope {
	return &nlqScope{s: s, r: r, claims: claims}
}

func (h *nlqScope) Now() time.Time { return time.Now().UTC() }

func (h *nlqScope) CrossTenant() bool {
	_, cross := principalTenant(h.claims)
	return cross
}

func (h *nlqScope) MetricRange(ctx context.Context, e mql.Expr, from, to time.Time, step time.Duration, maxSeries int) ([]plan.Series, bool, error) {
	return h.s.vmRangeSeries(ctx, e.String(), from, to, step, h.s.metricsScopeFiltersFor(h.claims), maxSeries)
}

func (h *nlqScope) MetricInstant(ctx context.Context, e mql.Expr, at time.Time, maxSeries int) ([]plan.Sample, bool, error) {
	return h.instantWith(ctx, e, at, maxSeries, h.s.metricsScopeFiltersFor(h.claims))
}

// nlqSeasonalMetricRe admits a catalog metric name into the roll-up read.
var nlqSeasonalMetricRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// nlqSeasonalMaxHours bounds one roll-up read's hour list (the planner asks
// for at most seasonal.MaxWeeks distinct hours).
const nlqSeasonalMaxHours = 16

// SeasonalHours is plan.SeasonalStore (tracker 337 N-H6 PR 2): the hourly
// roll-up's medians for the caller's OWN series, read at the caller's
// ClickHouse tenant scope (the STRICT row policy returns only its tenant's
// rows, or every tenant's to a cross-tenant caller) with the operator
// restriction's exclusion. Metric names are allowlist-shaped, keys and hours
// are bounded and every value reaches the SQL as a literal.
func (h *nlqScope) SeasonalHours(ctx context.Context, metric string, keys []string, hours []time.Time) (map[string]map[int64]float64, error) {
	if !nlqSeasonalMetricRe.MatchString(metric) || len(keys) == 0 || len(hours) == 0 {
		return nil, nil
	}
	if len(keys) > plan.MaxMatchValues {
		keys = keys[:plan.MaxMatchValues]
	}
	if len(hours) > nlqSeasonalMaxHours {
		hours = hours[:nlqSeasonalMaxHours]
	}
	hs := make([]string, len(hours))
	for i, t := range hours {
		hs[i] = "toDateTime(" + strconv.FormatInt(t.UTC().Truncate(time.Hour).Unix(), 10) + ")"
	}
	cond := ""
	if c := h.s.tenantIDExcludeCondFor(h.claims, "tenant_id"); c != "" {
		cond = " AND " + c
	}
	sql := `SELECT entity_key, toUnixTimestamp(hour) AS h, p50
  FROM netops.series_hourly FINAL
 WHERE metric = ` + chStringLiteral(metric) + `
   AND hour IN (` + strings.Join(hs, ", ") + `)
   AND entity_key IN (` + sqlInList(keys) + `)` + cond + `
 FORMAT JSON`
	rows, err := h.s.chRowsScope(ctx, h.s.chTenantScopeFor(h.claims), sql, "api:iris-seasonal")
	if err != nil {
		return nil, err
	}
	out := map[string]map[int64]float64{}
	for _, row := range rows {
		k, _ := row["entity_key"].(string)
		hv, okH := row["h"]
		pv, okV := row["p50"]
		if k == "" || !okH || !okV || hv == nil || pv == nil {
			continue
		}
		hour, p50 := int64(asFloat(hv)), asFloat(pv)
		if out[k] == nil {
			out[k] = map[int64]float64{}
		}
		out[k][hour] = p50
	}
	return out, nil
}

// SeasonalEstate is plan.EstateSeasonalScope (tracker 337 N-H6 step 3): the
// estate-wide "what is abnormal right now for this time of week" read. Two
// queries, both at the caller's ClickHouse tenant scope (the STRICT row
// policy) with the operator restriction's exclusion: the latest rolled hour
// since q.Since among the asked metrics, then every series' median at that
// hour and at each seasonal reference hour, grouped per series and bounded to
// q.MaxSeries (+1 to tell a full answer from a cut one). Metric names are
// allowlist-shaped and bounded, device values are bounded literals.
func (h *nlqScope) SeasonalEstate(ctx context.Context, q plan.EstateQuery) (plan.EstateRead, error) {
	var out plan.EstateRead
	if len(q.Metrics) == 0 || len(q.Metrics) > nlqEstateMaxMetrics || q.MaxSeries <= 0 {
		return out, nil
	}
	maxSeries := q.MaxSeries
	if maxSeries > plan.MaxEstateSeries {
		maxSeries = plan.MaxEstateSeries
	}
	byPos := map[int][]string{}
	var names []string
	for _, m := range q.Metrics {
		if !nlqSeasonalMetricRe.MatchString(m.Name) || m.DeviceAt < 0 || m.DeviceAt > 1 {
			return out, fmt.Errorf("seasonal estate: metric %q is not readable", m.Name)
		}
		names = append(names, m.Name)
		byPos[m.DeviceAt] = append(byPos[m.DeviceAt], m.Name)
	}
	where := "metric IN (" + sqlInList(names) + ")"
	if len(q.Devices) > 0 {
		devs := q.Devices
		if len(devs) > plan.MaxMatchValues {
			devs = devs[:plan.MaxMatchValues]
		}
		var ors []string
		for _, pos := range []int{0, 1} {
			if ms := byPos[pos]; len(ms) > 0 {
				ors = append(ors, "(metric IN ("+sqlInList(ms)+") AND splitByChar('\\x1F', entity_key)["+strconv.Itoa(pos+1)+"] IN ("+sqlInList(devs)+"))")
			}
		}
		where += " AND (" + strings.Join(ors, " OR ") + ")"
	}
	if c := h.s.tenantIDExcludeCondFor(h.claims, "tenant_id"); c != "" {
		where += " AND " + c
	}
	scope := h.s.chTenantScopeFor(h.claims)
	nowHour := h.Now().Truncate(time.Hour)
	since := q.Since.UTC().Truncate(time.Hour)
	latest := `SELECT count() AS n, toUnixTimestamp(max(hour)) AS h
  FROM netops.series_hourly
 WHERE ` + where + `
   AND hour >= toDateTime(` + strconv.FormatInt(since.Unix(), 10) + `)
   AND hour < toDateTime(` + strconv.FormatInt(nowHour.Unix(), 10) + `)
 FORMAT JSON`
	rows, err := h.s.chRowsScope(ctx, scope, latest, "api:iris-seasonal-estate")
	if err != nil {
		return out, err
	}
	if len(rows) == 0 || asFloat(rows[0]["n"]) <= 0 {
		return out, nil // nothing rolled up since q.Since
	}
	hour := time.Unix(int64(asFloat(rows[0]["h"])), 0).UTC()
	if hour.Before(since) || !hour.Before(nowHour) {
		return out, nil
	}
	refs := seasonal.RefHours(hour)
	hs := make([]string, len(refs))
	for i, t := range refs {
		hs[i] = "toDateTime(" + strconv.FormatInt(t.Unix(), 10) + ")"
	}
	series := `SELECT metric, entity_key, groupArray(toUnixTimestamp(hour)) AS hs, groupArray(p50) AS vs
  FROM netops.series_hourly FINAL
 WHERE ` + where + `
   AND hour IN (` + strings.Join(hs, ", ") + `)
 GROUP BY metric, entity_key
HAVING countIf(hour = ` + hs[0] + `) > 0
 ORDER BY metric, entity_key
 LIMIT ` + strconv.Itoa(maxSeries+1) + `
 FORMAT JSON`
	rows, err = h.s.chRowsScope(ctx, scope, series, "api:iris-seasonal-estate")
	if err != nil {
		return out, err
	}
	out.Hour = hour
	for _, row := range rows {
		if len(out.Series) == maxSeries {
			out.Truncated = true
			break
		}
		metric, _ := row["metric"].(string)
		key, _ := row["entity_key"].(string)
		hv, _ := row["hs"].([]any)
		vv, _ := row["vs"].([]any)
		if metric == "" || key == "" || len(hv) != len(vv) || len(hv) == 0 {
			continue
		}
		p50 := make(map[int64]float64, len(hv))
		for i := range hv {
			p50[int64(asFloat(hv[i]))] = asFloat(vv[i])
		}
		out.Series = append(out.Series, plan.EstateSeries{Metric: metric, EntityKey: key, P50: p50})
	}
	return out, nil
}

// nlqEstateMaxMetrics bounds one estate read's metric list (the roll-up keeps
// a dozen).
const nlqEstateMaxMetrics = 32

// MaintenanceCoverer is plan.MaintenanceScope (tracker 337 N-H6): the caller's
// own declared maintenance windows, read ONCE per answer through the store's
// tenant scope, as a predicate over the devices the caller can see. A window
// counts for a device only when it belongs to that device's own tenant, so a
// cross-tenant operator's view never lets tenant A's planned work excuse
// tenant B's device. No store → nil predicate (nothing excluded).
func (h *nlqScope) MaintenanceCoverer(ctx context.Context) (func(device string, at time.Time) bool, error) {
	if h.s.maintWindows == nil {
		return nil, nil
	}
	tenant, cross := principalTenant(h.claims)
	wins, err := h.s.maintWindows.List(ctx, tenant, cross)
	if err != nil {
		return nil, err
	}
	owner := map[string]string{}
	for _, d := range h.s.visibleDevicesFor(h.claims) {
		owner[d.ID] = deviceTenant(d)
	}
	return func(device string, at time.Time) bool {
		t, ok := owner[device]
		if !ok {
			return false
		}
		for i := range wins {
			w := &wins[i]
			if strings.EqualFold(strings.TrimSpace(w.TenantID), t) && w.Covers(at, device, "", "") {
				return true
			}
		}
		return false
	}, nil
}

// TenantMetricRange / TenantMetricInstant are plan.TenantLabeledScope (tracker
// 337 N-B5): the workspace's own Digital Experience check series, read through
// the tenant-LABEL filter those series carry — the device filter above would
// match none of them and answer "no data".
func (h *nlqScope) TenantMetricRange(ctx context.Context, e mql.Expr, from, to time.Time, step time.Duration, maxSeries int) ([]plan.Series, bool, error) {
	return h.s.vmRangeSeries(ctx, e.String(), from, to, step, h.checkFilters(), maxSeries)
}

func (h *nlqScope) TenantMetricInstant(ctx context.Context, e mql.Expr, at time.Time, maxSeries int) ([]plan.Sample, bool, error) {
	return h.instantWith(ctx, e, at, maxSeries, h.checkFilters())
}

// checkFilters scopes a check-series read. A workspace caller reads only its
// own `tenant`-labeled series (dem.TenantFilter fails closed to a match-nothing
// selector); a workspace hidden from this operator reads nothing; the Global
// view reads every workspace's checks except the tenants hidden from it.
func (h *nlqScope) checkFilters() []string {
	tenant, cross := principalTenant(h.claims)
	exclude, deny := h.s.operatorTelemetryRestriction(h.claims, tenant, cross)
	switch {
	case deny:
		return dem.TenantFilter("", false)
	case !cross:
		return dem.TenantFilter(tenant, false)
	case len(exclude) > 0:
		return []string{`{tenant!~"` + regexAlternation(exclude) + `"}`}
	}
	return nil
}

// ProbeTargets is plan.TenantLabeledScope: the caller's OWN declared checks a
// key names (host, name or id). Only a single workspace owns checks, so the
// Global view and a hidden workspace own none here.
func (h *nlqScope) ProbeTargets(ctx context.Context, keys []string) ([]plan.ProbeTargetRef, error) {
	targets, err := h.ownChecks(ctx)
	if err != nil {
		return nil, err
	}
	var out []plan.ProbeTargetRef
	for _, t := range targets {
		if len(keys) == 0 || checkMatchesAny(t, keys) {
			out = append(out, plan.ProbeTargetRef{ID: t.ID, Name: t.Name, Host: checkHost(t)})
		}
	}
	return out, nil
}

// OwnsChecks is validate.CheckScope: true when the caller owns a check for
// every key (or, with no keys, owns any check).
func (h *nlqScope) OwnsChecks(ctx context.Context, keys []string) (bool, error) {
	targets, err := h.ownChecks(ctx)
	if err != nil {
		return false, err
	}
	if len(keys) == 0 {
		return len(targets) > 0, nil
	}
	for _, k := range keys {
		found := false
		for _, t := range targets {
			if checkMatchesAny(t, []string{k}) {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}

// ownChecks lists the caller's workspace checks. The store is tenant-keyed and
// each row's tenant is re-checked as defence in depth.
func (h *nlqScope) ownChecks(ctx context.Context) ([]dem.Target, error) {
	tenant, cross := principalTenant(h.claims)
	if cross || tenant == "" || tenant == "*" || strings.EqualFold(tenant, TenantGlobal) || h.s.demTargets == nil {
		return nil, nil
	}
	if _, deny := h.s.operatorTelemetryRestriction(h.claims, tenant, cross); deny {
		return nil, nil
	}
	all, err := h.s.demTargets.List(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := all[:0:0]
	for _, t := range all {
		if strings.EqualFold(t.TenantID, tenant) {
			out = append(out, t)
		}
	}
	return out, nil
}

// checkHost is the destination a check measures, as a probe_target names it:
// the host of an http(s) URL, else the host part of host[:port].
func checkHost(t dem.Target) string {
	h := strings.TrimSpace(t.Host)
	if u, err := url.Parse(h); err == nil && u.Host != "" {
		return u.Hostname()
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func checkMatchesAny(t dem.Target, keys []string) bool {
	host := checkHost(t)
	for _, k := range keys {
		if k != "" && (strings.EqualFold(k, host) || strings.EqualFold(k, t.Name) || k == t.ID) {
			return true
		}
	}
	return false
}

func (h *nlqScope) instantWith(ctx context.Context, e mql.Expr, at time.Time, maxSeries int, filters []string) ([]plan.Sample, bool, error) {
	query := e.String()
	if !at.IsZero() {
		// vmInstantScoped evaluates "now"; an explicit evaluation time is sent
		// as an offset-free `time` by wrapping nothing — instead shift the
		// expression, which keeps the one scoped entry point.
		if d := time.Since(at); d > time.Minute {
			shifted, err := mql.Offset(e, d.Truncate(time.Second))
			if err != nil {
				return nil, false, err
			}
			query = shifted.String()
		}
	}
	raw, err := h.s.vmInstantScoped(ctx, query, filters)
	if err != nil {
		return nil, false, err
	}
	out := make([]plan.Sample, 0, len(raw))
	truncated := false
	for _, v := range raw {
		if len(out) == maxSeries {
			truncated = true
			break
		}
		out = append(out, plan.Sample{Labels: v.Labels, Value: v.Value})
	}
	return out, truncated, nil
}

// visibleDevices returns the caller's devices with their SoT site.
func (h *nlqScope) visibleDevices() []plan.DeviceRef {
	tenant, cross := principalTenant(h.claims)
	assign := h.s.geoAssignments(tenant, cross)
	var out []plan.DeviceRef
	for _, d := range h.s.visibleDevicesFor(h.claims) {
		typ := d.Type
		if typ == "" {
			typ = inferDeviceType(d)
		}
		out = append(out, plan.DeviceRef{ID: d.ID, Name: d.Name, Site: sotSiteFor(d, assign), Type: typ})
	}
	return out
}

// DeviceReachability is plan.ReachabilityScope: the collectors' liveness
// verdict for each of ids, read through the same scoped VictoriaMetrics entry
// point and caller filter as the inventory page (stampDeviceReadFields). An
// id the caller cannot see is never in its filter, so it reads "unknown".
func (h *nlqScope) DeviceReachability(ctx context.Context, ids []string) (map[string]string, error) {
	maxUp, minUp, ok := h.s.collectorReachability(ctx, h.s.metricsScopeFiltersFor(h.claims))
	if !ok {
		return nil, errReachabilityUnread
	}
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		out[id] = devreach.Fold(maxUp, minUp, id)
	}
	return out, nil
}

// FlowTop is plan.FlowScope (N-C4): the same allowlisted flow statements and
// scope rules as the Iris flow tools, at the caller's tenant_scope.
func (h *nlqScope) FlowTop(ctx context.Context, q plan.FlowQuery) (plan.FlowAnswer, error) {
	d := aiDataSource{srv: h.s, ctx: ctx, scope: h.s.chTenantScopeFor(h.claims), claims: h.claims}
	return d.nlqFlowTop(q)
}

// LogSearch is plan.LogScope (N-C4): the same syslog read as the search_logs
// tool — per-tenant index, doc-level tenant filter, operator restriction,
// routine sessions left out — with closed severity and topic filters only.
func (h *nlqScope) LogSearch(ctx context.Context, q plan.LogQuery) (plan.LogAnswer, error) {
	d := aiDataSource{srv: h.s, ctx: ctx, scope: h.s.chTenantScopeFor(h.claims), claims: h.claims}
	return d.nlqLogSearch(h.s.aiPrincipal(h.claims), q)
}

func (h *nlqScope) Devices(_ context.Context, f plan.DeviceFilter) ([]plan.DeviceRef, error) {
	ids, sites := stringSet(f.IDs), stringSet(f.Sites)
	var out []plan.DeviceRef
	for _, d := range h.visibleDevices() {
		// AND across fields, OR within one (plan.DeviceFilter).
		if (len(ids) == 0 || ids[d.ID]) && (len(sites) == 0 || (d.Site != "" && sites[d.Site])) {
			out = append(out, d)
		}
	}
	return out, nil
}

func (h *nlqScope) Circuits(ctx context.Context, f plan.CircuitFilter) ([]plan.CircuitRef, error) {
	if len(f.Providers) > 0 {
		// Provider → circuit needs the per-tenant alias table (N-C2). Until it
		// exists there is no honest mapping, so a provider resolves to nothing
		// (the planner then answers "nothing visible", never an unscoped read).
		return nil, nil
	}
	_, circuits, err := h.s.wanProject(ctx, h.s.deviceVisibilityFor(h.claims))
	if err != nil {
		return nil, err
	}
	devs := map[string]plan.DeviceRef{}
	for _, d := range h.visibleDevices() {
		devs[d.Name] = d
	}
	ids, sites, devIDs := stringSet(f.IDs), stringSet(f.Sites), stringSet(f.Devices)
	var out []plan.CircuitRef
	for _, c := range circuits {
		d := devs[c.Local.Device]
		ref := plan.CircuitRef{ID: c.ID, LocalDevice: c.Local.Device, LocalIf: c.Local.Interface, Site: d.Site}
		// AND across fields, OR within one (plan.CircuitFilter).
		if (len(ids) == 0 || ids[c.ID]) && (len(sites) == 0 || (ref.Site != "" && sites[ref.Site])) &&
			(len(devIDs) == 0 || devIDs[d.ID]) {
			out = append(out, ref)
		}
	}
	return out, nil
}

// incidentRow maps one corr_current row. start is window_start — when the
// incident BEGAN — not created_at, which is the latest version's time.
func incidentRowFrom(r map[string]any) (plan.IncidentRow, error) {
	start, err := time.Parse(time.RFC3339Nano, asStr(r["start_iso"]))
	if err != nil {
		// A start time we cannot read would anchor every incident window at
		// the zero time — refuse the row loudly rather than answer wrongly.
		return plan.IncidentRow{}, fmt.Errorf("incident %s: unreadable window_start %q: %w", asStr(r["correlation_id"]), asStr(r["start_iso"]), err)
	}
	id := asStr(r["correlation_id"])
	row := plan.IncidentRow{
		ID: id, DisplayID: noclabel.ProblemDisplayID(id), Title: noclabel.ProblemTitle(asStr(r["top_hypothesis"]), id),
		State: asStr(r["state"]), Tier: asStr(r["verdict_tier"]), SeamType: asStr(r["seam_type"]),
		Confidence: asFloat(r["top_confidence"]), CreatedAt: start.UTC(),
	}
	var aff struct {
		Sites   []string `json:"sites"`
		Devices []string `json:"devices"`
	}
	if raw := asStr(r["affected"]); raw != "" {
		_ = json.Unmarshal([]byte(raw), &aff) // best-effort: a malformed blob just lists no sites/devices
	}
	row.Sites, row.Devices = aff.Sites, aff.Devices
	return row, nil
}

var nlqIncidentCols = `toString(correlation_id) AS correlation_id, state, verdict_tier, seam_type, top_hypothesis,
       top_confidence, affected, ` + chschema.ISO("window_start") + ` AS start_iso`

func (h *nlqScope) Incidents(ctx context.Context, q plan.IncidentQuery) ([]plan.IncidentRow, bool, error) {
	sql, limit, err := nlqIncidentsSQL(q, h.s.tenantIDExcludeCondFor(h.claims, "tenant_id"))
	if err != nil {
		return nil, false, err
	}
	rows, err := h.s.chRowsScope(ctx, h.s.chTenantScopeFor(h.claims), sql, "iris:nlquery:incidents")
	if err != nil {
		return nil, false, err
	}
	out := make([]plan.IncidentRow, 0, len(rows))
	for i, r := range rows {
		if i == limit {
			return out, true, nil
		}
		row, err := incidentRowFrom(r)
		if err != nil {
			return nil, false, err
		}
		out = append(out, row)
	}
	return out, false, nil
}

// nlqIncidentsSQL builds the incident list read. Pure, so the exact text is
// testable against a real ClickHouse. Tenant scope is NOT in this text: it is
// the tenant_scope setting (row policies) the caller passes to chRowsScope,
// plus the operator-restriction condition passed in as exclude.
func nlqIncidentsSQL(q plan.IncidentQuery, exclude string) (string, int, error) {
	conds := []string{
		"window_start >= toDateTime64(" + strconv.FormatInt(q.From.Unix(), 10) + ", 3)",
		"window_start <= toDateTime64(" + strconv.FormatInt(q.To.Unix(), 10) + ", 3)",
		"chaos_fixture = ''", "debug_excluded = 0",
	}
	if exclude != "" {
		conds = append(conds, exclude)
	}
	in := func(col string, vals []string) {
		if len(vals) > 0 {
			conds = append(conds, col+" IN ("+sqlInList(vals)+")")
		}
	}
	in("state", q.States)
	in("verdict_tier", q.Tiers)
	in("seam_type", q.SeamTypes)
	// Owner names are matched case-insensitively ("comcast business" is
	// "Comcast Business"); an exact match silently answered "no incidents".
	if len(q.Owners) > 0 {
		lowered := make([]string, len(q.Owners))
		for i, o := range q.Owners {
			lowered[i] = strings.ToLower(o)
		}
		conds = append(conds, "lower(owner) IN ("+sqlInList(lowered)+")")
	}
	if stringSet(q.States)["open"] {
		conds = append(conds, "created_at >= now() - INTERVAL "+strconv.Itoa(int(nlqIncidentLiveness.Hours()))+" HOUR")
	}
	if q.MinConf > 0 {
		conds = append(conds, "top_confidence >= "+strconv.FormatFloat(q.MinConf, 'f', 4, 64))
	}
	for _, key := range []string{"sites", "devices", "apps"} {
		vals := map[string][]string{"sites": q.Sites, "devices": q.Devices, "apps": q.Apps}[key]
		if len(vals) > 0 {
			conds = append(conds, "hasAny(JSONExtract(affected, '"+key+"', 'Array(String)'), ["+sqlInList(vals)+"])")
		}
	}
	order := "DESC"
	if !q.NewestFirst {
		order = "ASC"
	}
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	return "SELECT " + nlqIncidentCols + " FROM netops.corr_current FINAL WHERE " + strings.Join(conds, " AND ") +
		" ORDER BY window_start " + order + " LIMIT " + strconv.Itoa(limit+1) + " FORMAT JSON", limit, nil
}

func (h *nlqScope) Incident(ctx context.Context, id string) (plan.IncidentDetail, error) {
	if !isUUIDToken(id) {
		return plan.IncidentDetail{}, plan.ErrNotFound
	}
	conds := []string{"correlation_id = '" + id + "'"}
	if c := h.s.tenantIDExcludeCondFor(h.claims, "tenant_id"); c != "" {
		conds = append(conds, c)
	}
	sql := "SELECT " + nlqIncidentCols + " FROM netops.corr_current FINAL WHERE " + strings.Join(conds, " AND ") + " LIMIT 1 FORMAT JSON"
	rows, err := h.s.chRowsScope(ctx, h.s.chTenantScopeFor(h.claims), sql, "iris:nlquery:incident")
	if err != nil {
		return plan.IncidentDetail{}, err
	}
	if len(rows) == 0 {
		return plan.IncidentDetail{}, plan.ErrNotFound
	}
	row, err := incidentRowFrom(rows[0])
	if err != nil {
		return plan.IncidentDetail{}, err
	}
	det := plan.IncidentDetail{Row: row}
	if res, rerr := h.s.aiRCAResult(h.r, h.claims)(ctx, ai.Principal{}, id); rerr == nil {
		det.Detail = res
	}
	return det, nil
}

// errNLQChainUnread: the incident is visible but its analysis could not be
// read — the planner shows its changes as correlated in time only, and says so.
var errNLQChainUnread = errors.New("the incident's root-cause analysis could not be read")

// ChangeChain is the planner's OPTIONAL causal-chain seam (plan.ChangeChainScope,
// tracker 337 N-S3). It reads through Incident, so the same tenant scope and
// operator restriction apply: a foreign or unknown incident is ErrNotFound. The
// placement is kind level only (ai.ChangeChainPlacement).
func (h *nlqScope) ChangeChain(ctx context.Context, id string) (plan.ChangeChain, error) {
	det, err := h.Incident(ctx, id)
	if err != nil {
		return plan.ChangeChain{}, err
	}
	res, ok := det.Detail.(ai.RCAResult)
	if !ok {
		return plan.ChangeChain{}, errNLQChainUnread
	}
	kinds, step, established, contradicted := ai.ChangeChainPlacement(res)
	return plan.ChangeChain{Read: true, Kinds: kinds, Step: step, Established: established, Contradicted: contradicted}, nil
}

// nlqChangeFetch bounds one ledger read (and the answer when the caller set no
// limit). Every filter is applied by the store BEFORE this limit (N-D1), so the
// bound is on the matching rows, never on rows a Go filter then discards.
const nlqChangeFetch = 500

// nlqLedgerQuery maps the planner's change query onto the ledger store's. Every
// field the plan can filter on has a store-side counterpart, so nothing is
// post-filtered in Go; Sources are the ledger's source_system values ("ledger",
// "config_capture", "correlix_audit", "device_trap", "device_syslog",
// "cloud_audit").
func nlqLedgerQuery(q plan.ChangeQuery, limit int) experience.ChangeQuery {
	return experience.ChangeQuery{
		Since: q.From, Until: q.To, Types: q.Types, Sites: q.Sites, Apps: q.Apps, Seams: q.Seams,
		Actors: q.Actors, Objects: q.Objects, ObjectKinds: q.ObjectKinds, Sources: q.Sources,
		ExcludeIDs: q.ExcludeIDs, Limit: limit,
	}
}

func (h *nlqScope) Changes(ctx context.Context, q plan.ChangeQuery) ([]plan.ChangeRow, bool, error) {
	tenant := h.s.changeLedgerReadTenant(h.claims)
	limit := q.Limit
	if limit <= 0 || limit > nlqChangeFetch {
		limit = nlqChangeFetch
	}
	var out []plan.ChangeRow
	truncated := false
	// Configuration versions the ledger already records (config_capture rows
	// carry the version's content address as SourceObject), so the capture arm
	// below does not list the same change twice.
	inLedger := map[string]bool{}
	if h.s.experienceStore != nil {
		// ONE past the limit, to tell "that is all of them" from "that is all we
		// would fetch".
		evs, err := h.s.experienceStore.ListChanges(ctx, tenant, nlqLedgerQuery(q, limit+1))
		if err != nil {
			return nil, false, err
		}
		if len(evs) > limit {
			evs, truncated = evs[:limit], true
		}
		for _, ev := range evs {
			if ev.SourceSystem == experience.SourceSystemConfigCapture {
				inLedger[ev.Object+"\x00"+ev.SourceObject] = true
			}
			out = append(out, plan.ChangeRow{ID: ev.ID, Type: ev.Type,
				Actor:  firstNonBlank(ev.ActorDisplay, ev.ActorID, ev.Actor),
				Source: ev.SourceSystem, Object: ev.Object, ObjectKind: ev.ObjectKind,
				Site: ev.Site, App: ev.App, Seam: ev.Seam, Summary: ev.Summary, Ticket: ev.TicketRef,
				At: ev.EventAt, HasDiff: ev.Before != "" || ev.After != ""})
		}
	}
	// The configuration-capture ARM: config versions captured before the
	// ledger's config_capture producer existed (N-D2) live only in the version
	// register. It is not the ledger, so it keeps its own predicate
	// (changeMatches) — over rows it produced itself, never over ledger rows.
	if h.s.configBackup != nil && h.s.configDrift != nil &&
		(len(q.Types) == 0 || stringSet(q.Types)[experience.ChangeConfig]) &&
		(len(q.Sources) == 0 || stringSet(q.Sources)[experience.SourceSystemConfigCapture]) {
		secs := int(time.Since(q.From).Seconds())
		rep, err := h.s.aiRecentChanges(h.claims)(ctx, ai.Principal{}, ai.ChangeQuery{SinceSeconds: secs, Limit: ai.MaxRecentChanges})
		if err != nil {
			// The ledger rows above still answer; the pre-ledger capture history
			// is what is missing, so say so rather than fail the whole question.
			logError("iris.nlquery", "config-capture arm unavailable", errf(err))
			truncated = true
		}
		if err == nil && rep.NotWired == "" {
			truncated = truncated || rep.Truncated
			for _, c := range rep.Changes {
				if inLedger[c.DeviceID+"\x00"+c.SHA] {
					continue
				}
				row := plan.ChangeRow{ID: "config:" + c.DeviceID + ":" + shortVersion(c.SHA), Type: experience.ChangeConfig,
					Source: experience.SourceSystemConfigCapture, Object: c.DeviceID, ObjectKind: "device", At: c.ChangedAt, HasDiff: c.PreviousSHA != "" || c.Added+c.Removed > 0,
					Summary: fmt.Sprintf("%s configuration %s (+%d/-%d lines)", firstNonBlank(c.DeviceName, c.DeviceID), c.State, c.Added, c.Removed)}
				if changeMatches(row, q) {
					out = append(out, row)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if q.Limit > 0 && len(out) > q.Limit {
		out, truncated = out[:q.Limit], true
	}
	// The ledger owner's hiding rules, as on /api/changes (decision 12): Iris
	// shows these rows to the caller, and a model never needs the hidden text.
	hide, err := h.s.workspaceHider(ctx, tenant)
	if err != nil {
		return nil, false, err
	}
	if hide != nil {
		for i := range out {
			out[i].Actor, out[i].Summary = hide(out[i].Actor), hide(out[i].Summary)
		}
	}
	return out, truncated, nil
}

// changeMatches is the configuration-capture ARM's predicate. The ledger rows
// are filtered by the store (nlqLedgerQuery → SQL); this runs only over the rows
// the arm builds itself from the version register, which has no query language.
func changeMatches(c plan.ChangeRow, q plan.ChangeQuery) bool {
	if !c.At.IsZero() && (c.At.Before(q.From) || (!q.To.IsZero() && c.At.After(q.To))) {
		return false
	}
	match := func(vals []string, v string) bool { return len(vals) == 0 || stringSet(vals)[v] }
	return match(q.Types, c.Type) && match(q.Actors, c.Actor) && match(q.Objects, c.Object) &&
		match(q.ObjectKinds, c.ObjectKind) && match(q.Sites, c.Site) && match(q.Apps, c.App) &&
		match(q.Seams, c.Seam) && match(q.Sources, c.Source) && !stringSet(q.ExcludeIDs)[c.ID]
}

// Visible answers validate.Scope: may the caller see this entity? A missing
// and a foreign entity both answer false — the validator turns either into the
// identical unknown_entity error.
func (h *nlqScope) Visible(ctx context.Context, ref nlqast.EntityRef) (bool, error) {
	id := ref.ID
	if i := strings.IndexByte(id, ':'); i >= 0 {
		id = id[i+1:]
	}
	tenant, cross := principalTenant(h.claims)
	switch ref.Type {
	case "site":
		if h.s.sites == nil {
			return false, nil
		}
		_, ok := h.s.sites.Get(tenant, cross, id)
		return ok, nil
	case "device", "interface", "bgp_peer":
		dev := id
		if j := strings.IndexByte(dev, '/'); j >= 0 {
			dev = dev[:j]
		}
		for _, d := range h.visibleDevices() {
			if d.ID == dev {
				return true, nil
			}
		}
		return false, nil
	case "circuit":
		cs, err := h.Circuits(ctx, plan.CircuitFilter{IDs: []string{id}})
		return err == nil && len(cs) == 1, err
	case "incident":
		_, err := h.Incident(ctx, id)
		if errors.Is(err, plan.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	case "probe_target":
		// The Global view may name any probe destination (the platform probe
		// series are its own). A workspace user may name only its OWN checks
		// (N-B5) — another workspace's check reads as one that does not exist.
		if cross {
			return true, nil
		}
		return h.OwnsChecks(ctx, []string{id})
	case "provider":
		// A carrier is named by the caller's own alias or by a catalog seed
		// (public carrier names — naming one reveals nothing about anyone).
		// Whether any of the caller's circuits belong to it is ProviderMapped.
		if h.s.nlqCatalog != nil && h.s.nlqCatalog.IsSeed(ref.ID) {
			return true, nil
		}
		return h.aliasTarget("provider", ref.ID), nil
	case "application":
		// An application the caller's own aliases or own data name — nothing
		// else, so another workspace's applications are never visible.
		if h.aliasTarget("application", ref.ID) {
			return true, nil
		}
		apps, err := h.appSeeds(ctx)
		if err != nil {
			return false, err
		}
		for _, a := range apps {
			if a.ID == ref.ID {
				return true, nil
			}
		}
		return false, nil
	}
	// change: resolvable only through N-D.
	return false, nil
}

// ProviderMapped answers validate.Scope. Nothing in the platform attributes a
// circuit to a carrier yet (the WAN projection has no provider field, and a
// seam's control-plane owner is a CLASS — isp / cloud — not a carrier), so no
// provider is mapped: a question naming one is refused as unmapped_provider
// instead of answering "nothing visible" for a carrier whose circuits Iris
// simply cannot pick out. When circuit → provider attribution lands, this is
// the one place that changes.
func (h *nlqScope) ProviderMapped(context.Context, string) (bool, error) { return false, nil }

// aliasTarget reports whether one of the caller's own aliases points at id.
func (h *nlqScope) aliasTarget(entityType, id string) bool {
	if h.s.nlqAliases == nil {
		return false
	}
	tenant, cross := principalTenant(h.claims)
	for _, a := range h.s.nlqAliasList(tenant, cross) {
		if a.EntityType == entityType && a.EntityID == id {
			return true
		}
	}
	return false
}

// Application seeding bounds (N-C2): the change ledger is read over the same
// 30-day window the change questions default to at most, and at most
// nlqAppSeedMax distinct applications are offered to the resolver.
const (
	nlqAppSeedWindow = 30 * 24 * time.Hour
	nlqAppSeedFetch  = 500
	nlqAppSeedMax    = 200
)

// appSeeds lists the applications the caller's OWN data names: the app of
// each of the workspace's DEM journeys and of its recent change-ledger rows.
// The id is exactly "app:" + the stored value, because that value is what the
// change and incident filters match — a seed can only ever narrow to rows the
// workspace itself recorded. A stored value that is not a valid application
// id (e.g. it contains a space) cannot be carried by a query and is left out;
// the operator can still name it through an alias.
func (h *nlqScope) appSeeds(ctx context.Context) ([]resolve.Named, error) {
	if h.s.experienceStore == nil || h.s.nlqCatalog == nil {
		return nil, nil
	}
	et, ok := h.s.nlqCatalog.Entity("application")
	if !ok {
		return nil, nil
	}
	idRe, err := regexp.Compile(et.IDPattern)
	if err != nil {
		return nil, err
	}
	// No readable ledger means no seeds at all — not the ledger's applications
	// and not the journeys' either. That is the caller with no tenant, the
	// non-owner in the global tenant (whose journeys the DEM lane never stores)
	// and the platform owner scoped into an operator-restricted tenant, whose
	// journey names are that tenant's data as much as its change rows are.
	ledger := h.s.changeLedgerReadTenant(h.claims)
	if ledger == "" {
		return nil, nil
	}
	tenant, _ := principalTenant(h.claims)
	var values []string
	journeys, err := h.s.experienceStore.ListJourneys(ctx, tenant)
	if err != nil {
		return nil, err
	}
	for _, j := range journeys {
		values = append(values, j.App)
	}
	evs, err := h.s.experienceStore.ListChanges(ctx, ledger, experience.ChangeQuery{Since: time.Now().Add(-nlqAppSeedWindow), Limit: nlqAppSeedFetch})
	if err != nil {
		return nil, err
	}
	for _, ev := range evs {
		values = append(values, ev.App)
	}
	seen := map[string]bool{}
	var out []resolve.Named
	for _, v := range values {
		v = strings.TrimSpace(v)
		id := "app:" + v
		if v == "" || seen[id] || !idRe.MatchString(id) {
			continue
		}
		seen[id] = true
		out = append(out, resolve.Named{Type: "application", ID: id, Names: []string{v}})
		if len(out) == nlqAppSeedMax {
			break
		}
	}
	return out, nil
}

// Count estimates how many target entities the refs select (validator cost).
func (h *nlqScope) Count(ctx context.Context, target string, refs []nlqast.EntityRef) (int, error) {
	var sites, devs []string
	for _, r := range refs {
		id := r.ID[strings.IndexByte(r.ID, ':')+1:]
		switch r.Type {
		case "site":
			sites = append(sites, id)
		case "device":
			devs = append(devs, id)
		case "interface", "bgp_peer", "circuit", "probe_target":
			return len(refs), nil
		}
	}
	d, err := h.Devices(ctx, plan.DeviceFilter{IDs: devs, Sites: sites})
	if err != nil {
		return 0, err
	}
	n := len(d)
	switch target {
	case "interface":
		n *= 24
	case "bgp_peer":
		n *= 4
	case "circuit":
		n *= 2
	}
	return n, nil
}

func stringSet(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// ---- change APIs (tracker 337 N-D3) -----------------------------------------

// changeLedgerTenant is THE answer to "whose change ledger may this caller read",
// for every read of the ledger outside the DEM routes (demAuthz refuses the
// platform tenant outright, for everyone). It is reached ONLY through
// changeLedgerReadTenant, which adds the operator-visibility restriction; no
// read calls it directly (TestNLQScopeMethodsCallTheirChokepoints).
//
// A tenant reads its own. The Provider's rows (owner decision 2026-11-09) are
// platform data, so they go to exactly the identity requirePlatformAdmin and
// requireCrossTenant admit: isPlatformOwner, in the Global view or scoped to
// Provider. principalTenant alone is not enough, because a NON-owner whose token
// tenant is "global" (LDAP_DEFAULT_TENANT's default, a binding that reaches it)
// resolves to the same ("global", false) the owner does. Such a caller, and one
// with no tenant at all, gets "": no ledger, which the store answers with nothing.
func changeLedgerTenant(claims jwtClaims) string {
	tenant, _ := principalTenant(claims)
	if owner.IsPlatform(tenant) && !isPlatformOwner(claims) {
		return ""
	}
	return tenant
}

// changeLedgerReadTenant is THE ledger every change read outside the DEM routes
// uses: /api/changes (list, /{id}, /{id}/diff), the Iris NL change read and the
// NL application seeds. It is changeLedgerTenant with the per-tenant
// operator-visibility restriction (Tenant.OperatorRestricted) applied, resolved
// with the SAME primitive every other read uses (operatorTelemetryRestriction)
// rather than a second copy of the rule. Its two answers:
//
//   - deny — the platform owner has scoped INTO a restricted tenant: "", no
//     ledger. The store answers "" with nothing, so a list is empty and a change
//     id is 404, the answer a foreign id gets. Never a refusal: a 403 would
//     confirm the tenant has changes at all. demAuthz does the same for the DEM
//     change routes.
//
//   - exclude — the owner is in the Global view while some tenant is restricted.
//     The Global view reads the Provider's ledger alone, never a union (#168),
//     and the Provider can never be restricted (tenant.Store refuses it), so
//     nothing of a restricted tenant can be on it. The check below keeps that
//     true by construction should the Global view's ledger ever change: a
//     ledger that is itself on the hidden list is not read.
//
// A tenant's own users are never restricted (principalRestrictedIDs is empty for
// them), so a restricted tenant still reads its own ledger. A live break-glass
// session un-hides its tenant here exactly as it does everywhere else.
func (s *server) changeLedgerReadTenant(claims jwtClaims) string {
	ledger := changeLedgerTenant(claims)
	if ledger == "" {
		return ""
	}
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	if deny {
		return ""
	}
	for _, id := range exclude {
		if strings.EqualFold(id, ledger) {
			return ""
		}
	}
	return ledger
}

// handleChanges serves /api/changes[/{id}[/diff]] over the change ledger
// (internal/changeapi). Every read is the ledger changeLedgerReadTenant names, from
// the token; the incident anchor and the configuration diff reuse the SAME scoped reads
// the NL query path and the config-diff tool use.
func (s *server) handleChanges(w http.ResponseWriter, r *http.Request) {
	if s.experienceStore == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the change ledger is not available on this deployment"))
		return
	}
	s.changeAPI().Handler(w, r)
}

// redactChangeValue is THE redactor for a change's before/after values, wired
// into BOTH APIs over the change ledger — /api/changes (internal/changeapi) and
// the older /api/dem/changes feed (internal/dem/experience) — so one ledger is
// never redacted two ways (tracker 337 N-D3). It is ai.RedactSecrets, the
// credential tier of the platform's one DLP dialect: tokens, keys, passwords,
// community strings, private keys and URL userinfo are masked; identifiers and
// ordinary configuration values are left readable.
func redactChangeValue(v string) string { return ai.RedactSecrets(v) }

func (s *server) changeAPI() changeapi.Deps {
	return changeapi.Deps{
		Store: s.experienceStore,
		Authorize: func(w http.ResponseWriter, r *http.Request) (changeapi.Caller, bool) {
			claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
			if !ok {
				return changeapi.Caller{}, false
			}
			_, cross := principalTenant(claims)
			caller := changeapi.Caller{Tenant: s.changeLedgerReadTenant(claims), Cross: cross,
				HideUsernames: !s.canSeeUsernames(claims)}
			hide, err := s.workspaceHider(r.Context(), caller.Tenant)
			if err != nil {
				// Fail closed: without the owner's rules nothing is shown.
				logWarn("changes", "hiding rules could not be read", map[string]any{"error": err.Error()})
				writeError(w, http.StatusServiceUnavailable, errors.New("the workspace's hiding rules could not be read; try again"))
				return changeapi.Caller{}, false
			}
			caller.Hide = hide
			return caller, true
		},
		Incident: func(ctx context.Context, r *http.Request, id string) (changeapi.IncidentScope, error) {
			claims, _ := userFrom(r.Context()) // Authorize already required a principal
			det, err := s.nlqScopeFor(r, claims).Incident(ctx, id)
			if errors.Is(err, plan.ErrNotFound) {
				return changeapi.IncidentScope{}, changeapi.ErrNotFound
			}
			if err != nil {
				return changeapi.IncidentScope{}, err
			}
			return changeapi.IncidentScope{ID: id, Start: det.Row.CreatedAt, Devices: det.Row.Devices, Sites: det.Row.Sites}, nil
		},
		ConfigDiff: func(ctx context.Context, r *http.Request, deviceID, from, to string) (changeapi.Diff, error) {
			if s.configBackup == nil {
				return changeapi.Diff{DeviceID: deviceID, Unavailable: "configuration backup is not enabled on this deployment"}, nil
			}
			claims, _ := userFrom(r.Context()) // Authorize already required a principal
			rep, err := s.aiConfigDiff(r, claims)(ctx, ai.Principal{}, ai.ConfigDiffRequest{DeviceID: deviceID, From: from, To: to})
			if errors.Is(err, ai.ErrNotFound) {
				return changeapi.Diff{}, changeapi.ErrNotFound
			}
			if err != nil {
				return changeapi.Diff{}, err
			}
			return changeapi.Diff{DeviceID: rep.DeviceID, FromVersion: rep.FromSHA, ToVersion: rep.ToSHA, FromAt: rep.FromAt, ToAt: rep.ToAt,
				Added: rep.Added, Removed: rep.Removed, Unified: rep.Unified, Truncated: rep.Truncated,
				Unavailable: firstNonBlank(rep.Unavailable, rep.NotWired)}, nil
		},
		Redact: redactChangeValue,
		// The username gate's masker for the free text of a hidden caller.
		MaskUsernames: ai.RedactUsernames,
		WriteJSON:     writeJSON,
		WriteError:    writeError,
	}
}

// ── Iris routing policy, server side ─────────────────────────────────────────
// The server half of the Iris routing policy
// (ai/route_policy.go, owner 2026-11-12): the caller's scope and inventory
// facts a multi-part question is answered from, and the model-with-tools path
// a question no deterministic arm covers is handed to. Every read here is the
// caller's own: the scope comes from the token, the inventory from
// visibleDevicesFor (the tenant/visibility filter every device surface uses),
// and the agent loop runs on the request's own registry and policy engine.

// aiScopeFacts is the caller's scope, from the authenticated token only.
func (s *server) aiScopeFacts(claims jwtClaims) *ai.ScopeFacts {
	tenant, cross := principalTenant(claims)
	sf := &ai.ScopeFacts{TenantID: tenant, AllTenants: cross}
	if !cross && isPlatformOwner(claims) && (tenant == TenantGlobal || tenant == "") {
		sf.Provider = true
	}
	if !cross && s.tenants != nil && tenant != "" {
		if t, ok := s.tenants.Get(tenant); ok {
			sf.TenantName = t.Name
		}
	}
	return sf
}

// aiInventoryFacts counts the caller's visible devices by discovery source.
func (s *server) aiInventoryFacts(claims jwtClaims) func(context.Context, ai.Principal) (ai.InventoryFacts, error) {
	return func(context.Context, ai.Principal) (ai.InventoryFacts, error) {
		devs := s.visibleDevicesFor(claims)
		counts := map[string]int{}
		for _, d := range devs {
			counts[strings.ToLower(strings.TrimSpace(d.Source))]++
		}
		inv := ai.InventoryFacts{Total: len(devs)}
		for src, n := range counts {
			inv.BySource = append(inv.BySource, ai.SourceCount{Source: src, Label: deviceSourceLabel(src), Count: n})
		}
		sort.Slice(inv.BySource, func(i, j int) bool {
			if inv.BySource[i].Count != inv.BySource[j].Count {
				return inv.BySource[i].Count > inv.BySource[j].Count
			}
			return inv.BySource[i].Source < inv.BySource[j].Source
		})
		return inv, nil
	}
}

// aiGlossary binds the caller's generated vocabulary (internal/irisglossary,
// model-first decision point 3) to the orchestrator. Everything it reads is
// the principal's OWN scope — visibleDevicesFor, the tenant's sites and
// aliases, the nlqLookups circuits and applications — so a name of another
// tenant can never reach this caller's prompts (§3a). The rendered text is
// cached per scope while the inventory fingerprint (devices, sites, aliases)
// is unchanged and younger than aiGlossaryTTL; circuits and applications are
// re-read at least every TTL.
func (s *server) aiGlossary(r *http.Request, claims jwtClaims) func(context.Context, ai.Principal) string {
	return func(ctx context.Context, _ ai.Principal) string {
		tenant, cross := principalTenant(claims)
		scope := "t:" + tenant
		if cross {
			scope = "cross:" + tenant
		}
		devs := s.visibleDevicesFor(claims)
		assign := s.geoAssignments(tenant, cross)
		var fp []string
		for _, d := range devs {
			fp = append(fp, d.ID, d.Name, d.Vendor, d.Model, d.Type, d.Labels["role"], sotSiteFor(d, assign))
		}
		if s.sites != nil {
			for _, st := range s.sites.All(tenant, cross) {
				fp = append(fp, "site", st.Slug, st.Name)
			}
		}
		aliases := s.nlqAliasList(tenant, cross)
		for _, a := range aliases {
			fp = append(fp, "alias", a.EntityType, a.EntityID, a.Alias)
		}
		return s.aiGlossaryCache.Get(scope, irisglossary.Fingerprint(fp...), func() irisglossary.Input {
			return s.aiGlossaryInput(ctx, r, claims, devs, assign, aliases)
		})
	}
}

// aiGlossaryInput gathers one scope's glossary input (aiGlossary's build step).
func (s *server) aiGlossaryInput(ctx context.Context, r *http.Request, claims jwtClaims, devs []models.Device,
	assign map[string]string, aliases []entityalias.Alias) irisglossary.Input {
	tenant, cross := principalTenant(claims)
	var in irisglossary.Input
	nameOf := map[string]string{} // canonical "type:id" → display name, for alias targets
	if s.sites != nil {
		for _, st := range s.sites.All(tenant, cross) {
			in.Entities = append(in.Entities, irisglossary.Entity{Kind: "site", Names: []string{st.Name, st.Slug}})
			nameOf["site:"+st.Slug] = st.Name
		}
	}
	for _, d := range devs {
		role := strings.TrimSpace(d.Labels["role"])
		if role == "" {
			if role = d.Type; role == "" {
				role = inferDeviceType(d)
			}
		}
		if role == "generic" {
			role = ""
		}
		in.Entities = append(in.Entities, irisglossary.Entity{Kind: "device", Names: []string{d.Name, d.ID},
			Site: sotSiteFor(d, assign), Role: role, Vendor: d.Vendor, Model: d.Model})
		nameOf["device:"+d.ID] = d.Name
	}
	// Circuits and applications through the same caller-bound lookups the NL
	// query resolver uses. A source that cannot be read is left out (the
	// glossary is an aid to understanding, never evidence).
	l := newNLQLookups(s, r, claims)
	if named, err := l.Inventory(ctx, []string{"circuit", "application"}); err == nil {
		for _, n := range named {
			kind := n.Type
			in.Entities = append(in.Entities, irisglossary.Entity{Kind: kind, Names: n.Names})
			if len(n.Names) > 0 {
				nameOf[n.ID] = n.Names[0]
			}
		}
	} else {
		logWarn("ai", "iris glossary: circuits/applications unreadable; left out", map[string]any{"error": err.Error()})
	}
	for _, a := range aliases {
		target := nameOf[a.EntityType+":"+strings.TrimPrefix(a.EntityID, a.EntityType+":")]
		if target == "" {
			target = nameOf[a.EntityID]
		}
		if target == "" && a.EntityType == "provider" {
			target = strings.TrimPrefix(a.EntityID, "provider:")
			in.Entities = append(in.Entities, irisglossary.Entity{Kind: "provider", Names: []string{target}})
		}
		if target == "" {
			continue // an alias whose entity the caller cannot see is not shown
		}
		in.Aliases = append(in.Aliases, irisglossary.Alias{Kind: a.EntityType, Target: target, Alias: a.Alias})
	}
	if s.nlqCatalog != nil {
		for _, m := range s.nlqCatalog.Metrics {
			in.Metrics = append(in.Metrics, irisglossary.Metric{Name: m.Name, Aliases: m.Aliases, Description: m.Description, Unit: m.Unit})
		}
	}
	return in
}

// integrationNames are the operator's names for NMS integrations a device can
// be sourced from ("api:<system>").
var integrationNames = map[string]string{
	"vmanage": "Cisco vManage", "sdwan": "Cisco SD-WAN Manager", "meraki": "Cisco Meraki", "dnac": "Cisco Catalyst Center",
	"catalyst_center": "Cisco Catalyst Center", "mist": "Juniper Mist", "apstra": "Juniper Apstra", "nsp": "Nokia NSP",
	"cloudvision": "Arista CloudVision", "cvp": "Arista CloudVision", "netbox": "NetBox", "orchestrator": "VeloCloud Orchestrator",
}

// deviceSourceLabel is the operator's words for a device's discovery source.
func deviceSourceLabel(src string) string {
	switch src {
	case "snmp":
		return "SNMP discovery"
	case "lldp", "cdp":
		return "neighbour discovery (" + strings.ToUpper(src) + ")"
	case "manual", "static", "human_created", "field":
		return "manual entry"
	case "api":
		return "the Correlix API"
	case "netbox":
		return "a NetBox import"
	case "cloud", "cloud_api":
		return "a cloud integration"
	case "trap", "syslog", "flow", "bmp", "feed":
		return "its own telemetry (" + src + ")"
	case "":
		return "an unrecorded source"
	}
	if name, ok := strings.CutPrefix(src, "api:"); ok {
		if label, known := integrationNames[name]; known {
			return "the " + label + " integration"
		}
		return "the " + name + " integration"
	}
	return src
}

// aiAgentModelAttempts bounds how many models one agent answer may run on:
// the first usable model, then the next one once if the first failed.
const aiAgentModelAttempts = 2

// aiAgentAnswerBudget bounds a whole model-with-tools answer on /api/ai/ask
// (several model rounds and tool reads), well inside the stream's budget.
const aiAgentAnswerBudget = 45 * time.Second

// aiAgentAnswer is the model-with-tools path for a question the deterministic
// arms do not cover (ai.AgentAnswerFunc): the bounded agent loop
// (copilot_agent.go) on the orchestrator's own registry and policy engine —
// the model chooses governed read-only tools, every call is re-authorized and
// run with the caller's principal, and the narrative passes the grounding
// verifier. nil when the caller is not entitled to it (ai.investigate): the
// orchestrator's single grounded answer runs instead.
func (s *server) aiAgentAnswer(r *http.Request, claims jwtClaims, orch *ai.Orchestrator) ai.AgentAnswerFunc {
	if !s.agentLoopEligible(claims) {
		return nil
	}
	return func(ctx context.Context, p ai.Principal, question string, prior []string) (ai.Answer, error) {
		// One strike per request, and the breaker's verdict across requests,
		// per model: the first candidate model still usable runs the loop.
		if _, key, _, skipped := s.firstUsableProvider(ctx, claims); key == "" {
			if skipped != nil {
				return ai.Answer{}, skipped
			}
			return ai.Answer{}, ai.ErrAgentUnavailable
		}
		tenant, _ := principalTenant(claims)
		if s.aiToolBudget != nil && !s.aiToolBudget.Allow(tenant, s.dailyTokensFor(tenant)) {
			return ai.Answer{}, ai.ErrAgentUnavailable // the single grounded call reports the spent budget
		}
		reg, pol := agentToolbox(orch)
		specs := ai.Toolbox{Registry: reg, Policy: pol}.Manifest(p)
		if len(specs) == 0 {
			return ai.Answer{}, ai.ErrAgentUnavailable
		}
		// Server-owned prompt (LLM01): the persona, the brevity contract and
		// the data fence, then the investigation doctrine. Only the operator's
		// own questions are turns; no assistant reply is replayed.
		system := s.copilotSystemPrompt(s.orgContextBlock(ctx, claims)) + "\n\n" + ai.AgentDoctrine(time.Now().UTC())
		msgs := make([]copilotMessage, 0, len(prior)+1)
		for _, q := range prior {
			if q = strings.TrimSpace(q); q != "" {
				msgs = append(msgs, copilotMessage{Role: "user", Content: ai.RedactSecrets(q)})
			}
		}
		turn := ai.RedactSecrets(question)
		// The caller's generated vocabulary (names, never instructions) and
		// what is in view on their screen (N-E4, server-validated), after the
		// question: the loop reads "the Dallas box", an alias, or "this
		// device" without a phrase list (model-first decision point 3).
		if g := strings.TrimSpace(orch.ViewText(ctx, p)); g != "" {
			turn += "\n\n" + ai.RedactSecrets(g)
		}
		msgs = append(msgs, copilotMessage{Role: "user", Content: turn})
		ctx, cancel := context.WithTimeout(ctx, aiAgentAnswerBudget)
		defer cancel()
		// The loop runs on one model; when that model fails in a way that
		// strikes it (overloaded, retired, out of quota, slow), it runs ONCE
		// more on the next usable model — the provider's fallback model,
		// same key — inside the same budget. Lab 2026-11-12: the configured
		// gemini-flash-latest answered 503 "high demand" and the whole answer
		// read "model unavailable" while gemini-2.5-flash was answering.
		var (
			res              agentResult
			err              error
			name, key, model string
		)
		// N-E2: the operator sees the investigation start; its lookups follow
		// as they run (executeAgentTool traces through ctx).
		ai.EmitTrace(ctx, ai.TraceEvent{Type: ai.TraceInvestigating})
		for attempt := 0; attempt < aiAgentModelAttempts; attempt++ {
			var skipped error
			name, key, model, skipped = s.firstUsableProvider(ctx, claims)
			if key == "" || ctx.Err() != nil {
				// Nothing left to try: err is the last model's failure, or —
				// when no model ran at all — why none was usable.
				if err == nil {
					err = skipped
				}
				break
			}
			if attempt > 0 {
				ai.EmitTrace(ctx, ai.TraceEvent{Type: ai.TraceModelFallback})
			}
			n, k, m := name, key, model
			call := func(cctx context.Context, sys string, turns []ai.AgentTurn, sp []ai.ToolSpec) (string, []ai.ToolCall, error) {
				return ai.CallTools(s.egressCtx(cctx, claims), ai.ProviderDo, n, k, m, sys, turns, sp)
			}
			res, err = s.runAgentLoop(ctx, claims, p, reg, pol, specs, system, msgs, nil, call)
			if err == nil {
				break
			}
			ai.NoteModelFailed(ctx, name, model, err)
			logWarn("ai.provider", "agent loop failed on a model", map[string]any{
				"tenant": tenant, "provider": name, "model": model, "attempt": attempt + 1,
				"error_class": ai.ClassifyProviderError(err)})
			// A failure that is about this call (a refused request shape, an
			// empty answer) does not strike the model, so the same model would
			// be picked again: another run cannot help.
			if ai.ModelStruck(ctx, name, model) == nil {
				break
			}
		}
		if err != nil {
			return ai.Answer{}, err
		}
		ai.NoteModelUsed(ctx, name, model)
		lookups := make([]string, 0, len(res.Lookups))
		for _, l := range res.Lookups {
			lookups = append(lookups, l.Tool)
		}
		disc := append([]string{"Answered by the AI model, which looked up your Correlix data itself; check the cited items before acting."}, res.Disclaimers...)
		if res.Truncated {
			disc = append(disc, "The lookups were cut short at this workspace's limit.")
		}
		cites := res.Citations
		if cites == nil {
			cites = []ai.Citation{}
		}
		return ai.Answer{Mode: ai.ModeModelAnswer, Modules: []string{}, Text: res.Text, Citations: cites,
			Disclaimers: disc, Provider: name, Model: model, Statements: res.Statements, Lookups: lookups}, nil
	}
}

// aiPriorQuestions are the operator's own earlier questions in a conversation
// (newest last, at most four) — context for a model answer, never the
// assistant's replies.
func aiPriorQuestions(turns []string) []string {
	if len(turns) > 4 {
		turns = turns[len(turns)-4:]
	}
	return append([]string(nil), turns...)
}

// ---- the workspace's synthetic probes (NetClaw ingestion Batch 3) ----------
//
// get_probe_results reads the probes the operator declared (internal/dem's
// catalogue) and the runs Correlix's prober recorded for them (the in-memory
// run rings) — the same two stores the Digital Experience view reads. It never
// starts a probe and never resolves a name itself.
//
// §3a, mirroring the DEM API's own scoping (internal/dem/http.go scoped): ONE
// concrete workspace only. The platform owner's "All tenants" view and the
// Provider scope read nothing (the tool then says probes are read per
// workspace), and a workspace the operator may not see (operator-restricted)
// reads nothing. Both stores are tenant-keyed and refuse a scopeless read on
// their own; the fold re-checks each row's tenant as defence in depth.

// aiProbeResults binds the probe read to the caller's own scope.
func (s *server) aiProbeResults(claims jwtClaims) func(context.Context, ai.Principal, ai.ProbeQuery) (ai.ProbeResults, error) {
	return func(ctx context.Context, _ ai.Principal, q ai.ProbeQuery) (ai.ProbeResults, error) {
		tenant, cross := principalTenant(claims)
		if cross || tenant == "" || tenant == "*" || strings.EqualFold(tenant, TenantGlobal) {
			return ai.ProbeResults{}, nil // Scoped=false: probes are per-workspace data
		}
		if _, deny := s.operatorTelemetryRestriction(claims, tenant, cross); deny {
			return ai.ProbeResults{}, nil
		}
		targets, err := s.demTargets.List(ctx, tenant)
		if err != nil {
			return ai.ProbeResults{}, err
		}
		return aiFoldProbes(targets, s.demRuns, tenant, q, envBool(dem.EnvFeatureFlag)), nil
	}
}

// aiFoldProbes folds one workspace's catalogue and run rings into the tool's
// shape. Pure apart from the run store's own (tenant-keyed) read.
func aiFoldProbes(targets []dem.Target, runs *dem.RunStore, tenant string, q ai.ProbeQuery, collectionOn bool) ai.ProbeResults {
	out := ai.ProbeResults{Scoped: true, CollectionOn: collectionOn}
	for _, t := range targets {
		if !strings.EqualFold(t.TenantID, tenant) {
			continue // defence in depth: the store is tenant-keyed already
		}
		out.Configured++
		if !q.ProbeMatches(t.ID, t.Name, t.Kind, t.Site) {
			continue
		}
		out.ProbesTotal++
		out.Probes = append(out.Probes, aiFoldProbe(t, runs.Runs(tenant, t.ID)))
	}
	return out
}

// aiFoldProbe is one probe and the fold of its recent runs (oldest first).
// A skipped run is not a measurement; a runner error is counted apart from a
// target failure and never becomes the target's result.
func aiFoldProbe(t dem.Target, ring []dem.WireRun) ai.ProbeSummary {
	kind := strings.ToLower(strings.TrimSpace(t.Kind))
	p := ai.ProbeSummary{
		Name: t.Name, Kind: kind,
		Destination: ai.SafeProbeDestination(kind, t.Host, t.Port),
		Site:        t.Site, App: t.App, Paused: t.Paused,
	}
	if kind == "dns" && strings.TrimSpace(t.Resolver) != "" {
		p.ResolverPinned = true
		p.Resolver = ai.SafeProbeDestination("dns", t.Resolver, 0)
	}
	vantages := map[string]bool{}
	var okDurations []float64
	for _, r := range ring {
		switch r.Outcome {
		case dem.RunSuccess:
			p.Success++
			if r.DurationMs > 0 {
				okDurations = append(okDurations, r.DurationMs)
			}
		case dem.RunFailure:
			p.Failure++
		case dem.RunError:
			p.Errors++
		default:
			continue // skipped: not a measurement
		}
		p.Runs++
		if r.Vantage != "" {
			vantages[r.Vantage] = true
		}
		p.LastOutcome, p.LastReason, p.LastAt = r.Outcome, r.FailReason, r.StartedAt
	}
	p.Vantages = len(vantages)
	if n := len(okDurations); n > 0 {
		sort.Float64s(okDurations)
		if n%2 == 1 {
			p.MedianMs = okDurations[n/2]
		} else {
			p.MedianMs = (okDurations[n/2-1] + okDurations[n/2]) / 2
		}
	}
	return p
}

// ---- N-I3 active probes ------------------------------------------------------
//
// run_ping / run_traceroute / run_dns_test / run_http_test take ONE small,
// fixed measurement from THIS Correlix server (collectors.RunOneShot) toward a
// target the caller's workspace owns. Never from a customer device, never
// through a third-party service (owner rule, 2026-11-13).
//
// The Policy Engine has already decided the probe gate (aiNetProbeGate) before
// a tool ever calls in here; the seam re-checks it as defence in depth. Then:
//
//   - §3a: the target is resolved INSIDE the caller's tenant only — an
//     inventory device the caller can see, or a probe the caller's workspace
//     declared (internal/dem). Anything else, including another tenant's
//     device or probe, is ErrNotFound, indistinguishable from "no such thing".
//     The platform scope (all tenants, provider) sends nothing.
//   - Every address the target resolves to passes internal/probetarget:
//     loopback / link-local / metadata / multicast / reserved space never;
//     internal space only when it is one of the caller's own device addresses.
//     The address that passed is PINNED — the collector dials it, never the
//     name again (no DNS rebinding between the check and the probe).
//   - Each target is probed at most aiProbePerTargetPerMin times a minute per
//     workspace, and at most aiProbeSlots probes run at once on the server.
//
// Nothing here names an address in the result: targets are reported by the
// name the operator gave them.

const (
	aiProbePerTargetPerMin = 2
	aiProbeSlots           = 2
	aiProbeMaxDeclared     = 3
)

// aiProbeExec is the active-probe machinery one server owns.
type aiProbeExec struct {
	run     func(context.Context, collectors.OneShotRequest) collectors.OneShotResult
	lookup  probetarget.Lookup
	limiter *probetarget.Limiter
	slots   *probetarget.Slots
}

func newAIProbeExec() aiProbeExec {
	return aiProbeExec{
		run:     collectors.RunOneShot,
		lookup:  aiProbeSystemLookup,
		limiter: probetarget.NewLimiter(time.Now),
		slots:   probetarget.NewSlots(aiProbeSlots),
	}
}

// aiProbeSystemLookup resolves a target name with the system resolver.
func aiProbeSystemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// aiProbeTarget is one resolved target, before validation.
type aiProbeTarget struct {
	label    string // the operator's name for it — device or probe name
	kind     string // "device" | "probe"
	host     string // what to resolve: an address, a host name, or (dns) the name to look up
	port     int
	scheme   string
	path     string
	resolver string // dns: a pinned resolver host[:port], "" = the system resolver
}

// aiActiveProbe binds the probe seam to the caller's own scope.
func (s *server) aiActiveProbe(claims jwtClaims) func(context.Context, ai.Principal, ai.ActiveProbeRequest) (ai.ActiveProbeReport, error) {
	return func(ctx context.Context, _ ai.Principal, req ai.ActiveProbeRequest) (ai.ActiveProbeReport, error) {
		rep := ai.ActiveProbeReport{Kind: req.Kind}
		tenant, cross := principalTenant(claims)
		if cross || tenant == "" || tenant == "*" || strings.EqualFold(tenant, TenantGlobal) {
			return rep, nil // Scoped=false: probes run per workspace
		}
		if _, deny := s.operatorTelemetryRestriction(claims, tenant, cross); deny {
			return rep, nil
		}
		rep.Scoped = true
		if g := s.aiNetProbeGate(claims); !g.Allow {
			rep.Unavailable = g.Reason // defence in depth: the policy decided first
			return rep, nil
		}
		if s.aiProbe.run == nil {
			rep.Unavailable = "active probes are not available on this server"
			return rep, nil
		}
		targets, total, err := s.aiProbeTargets(ctx, claims, tenant, req)
		if err != nil {
			return ai.ActiveProbeReport{}, err
		}
		if len(targets) == 0 {
			rep.Unavailable = aiProbeNothingDeclared(req.Kind)
			return rep, nil
		}
		rep.TargetsTotal = total
		owned := s.aiOwnedAddrs(claims)
		for _, t := range targets {
			rep.Results = append(rep.Results, s.aiProbeOne(ctx, tenant, req.Kind, t, owned))
		}
		return rep, nil
	}
}

func aiProbeNothingDeclared(k ai.ActiveProbeKind) string {
	switch k {
	case ai.ProbeDNS:
		return "this workspace declares no DNS probe, so there is no name to test — one can be added on the Digital Experience page (Synthetics)"
	case ai.ProbeHTTP:
		return "this workspace declares no web probe, so there is no address to test — one can be added on the Digital Experience page (Synthetics)"
	default:
		return "no target to test"
	}
}

// aiProbeTargets resolves the request to the caller's own targets. A named
// target that is neither one of the caller's devices nor one of the
// workspace's declared probes is ErrNotFound (§3a: another tenant's device or
// probe reads exactly like a missing one).
func (s *server) aiProbeTargets(ctx context.Context, claims jwtClaims, tenant string, req ai.ActiveProbeRequest) ([]aiProbeTarget, int, error) {
	var declared []dem.Target
	if s.demTargets != nil {
		ts, err := s.demTargets.List(ctx, tenant)
		if err != nil {
			return nil, 0, err
		}
		for _, t := range ts {
			if strings.EqualFold(t.TenantID, tenant) { // defence in depth: the store is tenant-keyed
				declared = append(declared, t)
			}
		}
	}
	switch req.Kind {
	case ai.ProbePing, ai.ProbeTraceroute:
		if dev, ok := s.aiLookupDevice(claims, req.Target); ok {
			return []aiProbeTarget{{label: dev.Name, kind: "device", host: aiProbeHostOnly(dev.Address)}}, 1, nil
		}
		for _, t := range declared {
			if strings.EqualFold(t.Name, req.Target) {
				if pt, ok := aiProbeTargetFromDeclared(t, req.Kind); ok {
					return []aiProbeTarget{pt}, 1, nil
				}
			}
		}
		return nil, 0, ai.ErrNotFound
	case ai.ProbeDNS, ai.ProbeHTTP:
		want := dem.KindDNS
		if req.Kind == ai.ProbeHTTP {
			want = dem.KindHTTP
		}
		var out []aiProbeTarget
		total := 0
		for _, t := range declared {
			if t.Kind != want || (req.Target == "" && t.Paused) {
				continue
			}
			if req.Target != "" && !strings.EqualFold(t.Name, req.Target) {
				continue
			}
			pt, ok := aiProbeTargetFromDeclared(t, req.Kind)
			if !ok {
				continue
			}
			total++
			if len(out) < aiProbeMaxDeclared {
				out = append(out, pt)
			}
		}
		if req.Target != "" && len(out) == 0 {
			return nil, 0, ai.ErrNotFound
		}
		return out, total, nil
	}
	return nil, 0, fmt.Errorf("unknown probe kind %q", req.Kind)
}

// aiProbeHostOnly drops a port from host[:port].
func aiProbeHostOnly(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// aiProbeTargetFromDeclared projects a declared probe onto what the requested
// measurement needs. A ping or traceroute takes the probe's host; a DNS test
// takes the name it resolves and its pinned resolver; a web test takes the
// URL's scheme, host, port and path (never its query string).
func aiProbeTargetFromDeclared(t dem.Target, kind ai.ActiveProbeKind) (aiProbeTarget, bool) {
	pt := aiProbeTarget{label: t.Name, kind: "probe"}
	switch kind {
	case ai.ProbeDNS:
		if t.Kind != dem.KindDNS {
			return pt, false
		}
		pt.host, pt.resolver = strings.TrimSpace(t.Host), strings.TrimSpace(t.Resolver)
		return pt, pt.host != ""
	case ai.ProbeHTTP:
		if t.Kind != dem.KindHTTP {
			return pt, false
		}
		u, err := url.Parse(strings.TrimSpace(t.Host))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return pt, false
		}
		pt.scheme, pt.host, pt.path = u.Scheme, u.Hostname(), u.EscapedPath()
		if p := u.Port(); p != "" {
			n, perr := strconv.Atoi(p)
			if perr != nil {
				return pt, false
			}
			pt.port = n
		}
		return pt, true
	default: // ping, traceroute: the probe's destination host
		host := strings.TrimSpace(t.Host)
		if t.Kind == dem.KindHTTP {
			u, err := url.Parse(host)
			if err != nil {
				return pt, false
			}
			host = u.Hostname()
		} else {
			host = aiProbeHostOnly(host)
		}
		pt.host = host
		return pt, host != ""
	}
}

// aiOwnedAddrs is the set of the caller's own device addresses: the only
// internal addresses an active probe may reach.
func (s *server) aiOwnedAddrs(claims jwtClaims) probetarget.Owned {
	set := map[netip.Addr]bool{}
	if s.discovery != nil {
		tenant, cross := principalTenant(claims)
		for _, dev := range s.discovery.Devices() {
			if !canSeeDevice(dev, tenant, cross) {
				continue
			}
			if a, err := netip.ParseAddr(strings.Trim(aiProbeHostOnly(dev.Address), "[]")); err == nil {
				set[a.Unmap()] = true
			}
		}
	}
	return func(a netip.Addr) bool { return set[a.Unmap()] }
}

// aiProbeOne validates, limits and measures one target.
func (s *server) aiProbeOne(ctx context.Context, tenant string, kind ai.ActiveProbeKind, t aiProbeTarget, owned probetarget.Owned) ai.ActiveProbeResult {
	res := ai.ActiveProbeResult{Target: t.label, TargetKind: t.kind}
	req := collectors.OneShotRequest{}
	switch kind {
	case ai.ProbePing:
		req.Kind = collectors.OneShotPing
	case ai.ProbeTraceroute:
		req.Kind = collectors.OneShotTraceroute
	case ai.ProbeDNS:
		req.Kind = collectors.OneShotDNS
	default:
		req.Kind = collectors.OneShotHTTP
	}
	limitKey := tenant + "\x1f" + string(kind) + "\x1f"
	if kind == ai.ProbeDNS {
		// The name is resolved as the measurement; the only traffic target is
		// the resolver, and a pinned resolver must pass like any other target.
		req.Host = t.host
		if t.resolver != "" {
			rhost, rport := t.resolver, 53
			if h, p, err := net.SplitHostPort(t.resolver); err == nil {
				n, perr := strconv.Atoi(p)
				if perr != nil || n <= 0 || n > 65535 {
					res.Refused = "its resolver is not a valid address"
					return res
				}
				rhost, rport = h, n
			}
			ra, err := probetarget.Resolve(ctx, s.aiProbe.lookup, rhost, owned)
			if err != nil {
				res.Refused = aiProbeRefusal(err)
				return res
			}
			req.Resolver = netip.AddrPortFrom(ra, uint16(rport))
		}
		limitKey += strings.ToLower(t.host)
	} else {
		a, err := probetarget.Resolve(ctx, s.aiProbe.lookup, t.host, owned)
		if err != nil {
			res.Refused = aiProbeRefusal(err)
			return res
		}
		req.Addr, req.Host, req.Port, req.Scheme, req.Path = a, t.host, t.port, t.scheme, t.path
		limitKey += a.String()
	}
	if !s.aiProbe.limiter.Allow(limitKey, aiProbePerTargetPerMin) {
		res.Refused = fmt.Sprintf("this target was already tested %d times in the last minute — try again shortly", aiProbePerTargetPerMin)
		return res
	}
	release, ok := s.aiProbe.slots.TryAcquire()
	if !ok {
		res.Refused = "another active probe is running on this server — try again in a moment"
		return res
	}
	defer release()
	got := s.aiProbe.run(ctx, req)
	logInfo("ai", "active probe sent", map[string]any{
		"tenant": tenant, "kind": string(kind), "target": t.label, "target_kind": t.kind,
		"up": got.Up, "unavailable": got.Unavailable != "", "elapsed_ms": got.Elapsed.Milliseconds(),
	})
	if got.Unavailable != "" {
		res.Unavailable = got.Unavailable
		return res
	}
	res.Up, res.Sent, res.Received = got.Up, got.Sent, got.Received
	res.LossPct, res.RTTms, res.Reached = got.LossPct, got.RTTms, got.Reached
	res.StatusCode, res.FailClass, res.Answers = got.StatusCode, got.FailClass, got.Answers
	for _, h := range got.Hops {
		res.Hops = append(res.Hops, ai.ActiveProbeHop{TTL: h.TTL, Replied: h.Replied, RTTms: h.RTTms})
	}
	return res
}

// aiProbeRefusal words a validation failure for the answer, never with an
// address in it.
func aiProbeRefusal(err error) string {
	var r *probetarget.Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return "its address could not be resolved"
}

// ---- the workspace's recorded knowledge (tracker 337 N-F3) ----------------
//
// search_workspace_knowledge ranks ONE workspace's approved runbooks (N-F2)
// and its closed incidents with the newest fix an operator recorded (N-F4 +
// #247). The Network context facts (N-F1) are deliberately NOT read here: they
// are never citable evidence, and their question-aware ordering lives in
// orgContextBlockFor.
//
// §3a, the same scoping as the probe read: one concrete workspace only. The
// platform's "All tenants" view and the Provider scope read nothing; an
// operator-restricted workspace reads nothing for the platform owner. Each
// store is tenant-keyed already; every document is stamped with the tenant
// the server read it for, and ai.RankKnowledge re-checks that stamp.
// Runbooks follow the same entitlement as the runbook overlay itself
// (ai.runbook.author). An operator's free-text resolution note never enters
// this path: only the resolution's kind, label, change id and date do.

// Corpus bounds per layer.
const (
	aiKnowledgeMaxRunbooks  = 200
	aiKnowledgeMaxIncidents = 500
	aiKnowledgeBodyChars    = 2000
	aiKnowledgeIncidentDays = 365
)

// aiWorkspaceKnowledge binds the knowledge read to the caller's own scope.
func (s *server) aiWorkspaceKnowledge(claims jwtClaims) func(context.Context, ai.Principal, []ai.KnowledgeLayer) (ai.KnowledgeCorpus, error) {
	return func(ctx context.Context, _ ai.Principal, layers []ai.KnowledgeLayer) (ai.KnowledgeCorpus, error) {
		tenant, cross := principalTenant(claims)
		if cross || tenant == "" || tenant == "*" || strings.EqualFold(tenant, TenantGlobal) {
			return ai.KnowledgeCorpus{}, nil // Scoped=false: knowledge is per-workspace data
		}
		if _, deny := s.operatorTelemetryRestriction(claims, tenant, cross); deny {
			return ai.KnowledgeCorpus{}, nil
		}
		out := ai.KnowledgeCorpus{Scoped: true, Tenant: tenant}
		for _, l := range layers {
			var docs []ai.KnowledgeDoc
			var err error
			switch l {
			case ai.LayerRunbook:
				if s.tenantRunbooks == nil || !s.aiEntitled(claims, aientitlement.RunbookAuthor) {
					continue
				}
				docs, err = s.aiKnowledgeRunbooks(ctx, tenant)
			case ai.LayerIncident:
				if s.incidentTimeMetrics == nil {
					continue
				}
				docs, err = s.aiKnowledgeIncidents(ctx, tenant)
			default:
				continue // the environment layer is never a tool corpus
			}
			if err != nil {
				logError("iris.knowledge", "a knowledge layer could not be read; the answer says so", map[string]any{"layer": string(l), "error": err.Error()})
				out.Unread = append(out.Unread, l)
				continue
			}
			out.Docs = append(out.Docs, docs...)
		}
		return out, nil
	}
}

// aiKnowledgeRunbooks: the tenant's APPROVED runbooks (an unapproved draft is
// never retrievable). Rendered by name and when-to-use; the approved body is
// searched, never shown.
func (s *server) aiKnowledgeRunbooks(ctx context.Context, tenant string) ([]ai.KnowledgeDoc, error) {
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := s.tenantRunbooks.List(rctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make([]ai.KnowledgeDoc, 0, len(rows))
	for _, r := range rows {
		if !strings.EqualFold(r.TenantID, tenant) {
			continue // defence in depth: the store is tenant-keyed already
		}
		v, ok := r.Active()
		if !ok {
			continue
		}
		updated := r.CreatedAt
		if v.DecidedAt != nil {
			updated = *v.DecidedAt
		}
		body := v.Body
		if len(body) > aiKnowledgeBodyChars {
			body = body[:aiKnowledgeBodyChars]
		}
		when := strings.TrimSpace(r.WhenToUse)
		if when == "" {
			when = "no when-to-use line"
		}
		out = append(out, ai.KnowledgeDoc{
			ID: r.ID, Layer: ai.LayerRunbook, Tenant: tenant, Source: "tenant_runbook", Authority: ai.AuthorityApproved,
			Updated: updated, Scope: r.Scope, Title: r.Name(), Text: "when to use: " + when, Extra: body,
			Href: "#/admin/iris/knowledge", Label: "approved " + updated.UTC().Format("2006-01-02") + ", version " + strconv.Itoa(v.Version),
		})
		if len(out) >= aiKnowledgeMaxRunbooks {
			break
		}
	}
	return out, nil
}

// aiKnowledgeIncidents: the tenant's CLOSED incidents of the last year, each
// with the newest fix an operator recorded. A device or interface named by an
// address is shown as "an address" (§15).
func (s *server) aiKnowledgeIncidents(ctx context.Context, tenant string) ([]ai.KnowledgeDoc, error) {
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	since := time.Now().Add(-aiKnowledgeIncidentDays * 24 * time.Hour)
	rows, err := s.incidentTimeMetrics.ListWindow(rctx, tenant, false, since, timeIntelCalcVersion, timeIntelBackfillCap)
	if err != nil {
		return nil, err
	}
	safe := func(v string) string {
		v = strings.TrimSpace(v)
		if v != "" && irisglossary.HasAddress(v) {
			return "an address"
		}
		return v
	}
	var ids []string
	var keep []int
	for i, r := range rows {
		if !strings.EqualFold(r.State, "closed") || r.Internal || r.TenantID != "" && !strings.EqualFold(r.TenantID, tenant) {
			continue // open, merged, platform-internal, or (defensively) another tenant's row
		}
		keep = append(keep, i)
		ids = append(ids, r.CorrelationID)
		if len(keep) >= aiKnowledgeMaxIncidents {
			break
		}
	}
	fixes := map[string]rcaresolution.Resolution{}
	if s.rcaResolutions != nil && len(ids) > 0 {
		got, ferr := s.rcaResolutions.Latest(rctx, tenant, ids)
		if ferr != nil {
			logError("iris.knowledge", "recorded fixes could not be read; incidents are listed without them", errf(ferr))
		} else {
			fixes = got
		}
	}
	out := make([]ai.KnowledgeDoc, 0, len(keep))
	for _, i := range keep {
		r := rows[i]
		g := r.Group
		var parts []string
		add := func(label, v string) {
			if v = safe(v); v != "" {
				parts = append(parts, label+" "+v)
			}
		}
		add("signature", g["signature"])
		add("owner domain", r.OwnerDomain)
		add("seam", r.SeamType)
		add("provider class", r.Owner)
		add("device", g["device"])
		add("interface", g["interface"])
		add("path", g["app_path"])
		authority := ai.AuthorityDerived
		if fx, ok := fixes[r.CorrelationID]; ok && (fx.TenantID == "" || strings.EqualFold(fx.TenantID, tenant)) {
			line := "fixed by: " + rcaresolution.Label(fx.Kind) + " (recorded by an operator on " + fx.CreatedAt.UTC().Format("2006-01-02")
			if fx.ChangeID != "" {
				line += ", change " + safe(fx.ChangeID)
			}
			parts = append(parts, line+")")
			authority = ai.AuthorityRecorded
		} else {
			parts = append(parts, "no fix was recorded for it")
		}
		day := r.OccurredAt.UTC().Format("2006-01-02")
		out = append(out, ai.KnowledgeDoc{
			ID: r.CorrelationID, Layer: ai.LayerIncident, Tenant: tenant, Source: "incident_history", Authority: authority,
			Updated: r.OccurredAt, Scope: "tenant", Title: "case " + shortCaseID(r.CorrelationID), Text: strings.Join(parts, "; "),
			Href: "#/monitoring/correlations?id=" + r.CorrelationID, Label: "closed, occurred " + day,
		})
	}
	return out, nil
}

// shortCaseID is the first eight characters of a case id (operator-visible).
func shortCaseID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}
