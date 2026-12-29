// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pathgraph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/chschema"
	"netops/backend/internal/metricval"
)

// path_graph_store.go — persistence seam for the Service Path Graph (frozen
// contract v1). Two backends, selected exactly like every other store:
//
//	MemStore  — the default dependency-free build (dev + tests). Tenant
//	                     isolation is enforced IN THE STORE (CLAUDE.md §3a.4): every
//	                     map is keyed by tenant and there is no unscoped "list all".
//	PGCHStore — STORE_BACKEND=postgres. Registries (Endpoint,
//	                     PathDefinition) in Postgres under the tenant_iso FORCE-RLS
//	                     policy via withTenant; the immutable observation/hop streams
//	                     in ClickHouse behind the strict tenant_scope row policy.
//
// The §1 rule that customer reads EXCLUDE data_class != 'live' is enforced HERE, in
// the store, on BOTH backends — not in a handler that a future endpoint might forget
// to call. A caller must ask for other classes explicitly, and only a platform
// (cross-tenant) principal is allowed to (see path_graph_api.go).

// ObservationFilter narrows an observation query. DataClasses is REQUIRED to be
// non-empty by the store: "which classes am I allowed to see" is never a default.
type ObservationFilter struct {
	PathID      string
	DstAddress  string
	Protocol    string
	VantageID   string
	Direction   string
	Status      string   // "" = any; e.g. StatusComplete for the seam-hint history query
	DataClasses []string // e.g. {"live"}; empty = the store refuses (fail closed)
	Limit       int
	// From/To bound observed_at, both inclusive; zero = unbounded.
	From, To time.Time
}

// liveOnly is the customer/default filter (§1).
// LiveOnly is the default data-class filter (live observations only).
func LiveOnly() []string { return []string{DataClassLive} }

func (f ObservationFilter) allows(dataClass string) bool {
	for _, c := range f.DataClasses {
		if c == dataClass {
			return true
		}
	}
	return false
}

func (f ObservationFilter) matches(o PathObservation, d PathDefinition) bool {
	if !f.allows(o.DataClass) {
		return false
	}
	if f.PathID != "" && o.PathID != f.PathID {
		return false
	}
	if f.VantageID != "" && o.VantageID != f.VantageID {
		return false
	}
	if f.DstAddress != "" && !strings.EqualFold(d.DstAddress, f.DstAddress) {
		return false
	}
	if f.Protocol != "" && d.Protocol != f.Protocol {
		return false
	}
	if f.Direction != "" && d.Direction != f.Direction {
		return false
	}
	if f.Status != "" && o.Status != f.Status {
		return false
	}
	if (!f.From.IsZero() && o.ObservedAt.Before(f.From)) || (!f.To.IsZero() && o.ObservedAt.After(f.To)) {
		return false
	}
	return true
}

// Store is the storage contract. Every method takes the principal's
// (tenant, cross) — there is no unscoped accessor, by design.
type Store interface {
	UpsertEndpoint(ctx context.Context, ep Endpoint) error
	ListEndpoints(ctx context.Context, tenant string, cross bool) ([]Endpoint, error)
	UpsertPathDefinition(ctx context.Context, pd PathDefinition) error
	ListPathDefinitions(ctx context.Context, tenant string, cross bool) ([]PathDefinition, error)
	// AppendObservation writes ONE immutable observation + its ordered hops. It never
	// updates an existing observation (§2.3) — a new run is a new row. The path
	// definition is passed alongside so the write can denormalize the path identity
	// (src/dst/protocol/port/direction/context) into the observation row — that is
	// what the read side filters on ("the latest live path to 10.60.10.10").
	AppendObservation(ctx context.Context, def PathDefinition, obs PathObservation, hops []PathHop) error
	// LatestObservation returns the newest observation matching the filter, with its
	// ordered hops and its path definition. "Current path" is this QUERY, never a
	// mutable row.
	LatestObservation(ctx context.Context, tenant string, cross bool, f ObservationFilter) (PathObservation, []PathHop, PathDefinition, bool, error)
	// ListObservations returns matching observations newest-first (route-change
	// history, §8).
	ListObservations(ctx context.Context, tenant string, cross bool, f ObservationFilter) ([]PathObservation, error)
	// ObservationDetail returns one observation's ordered hops and its path
	// definition, for an observation this principal already listed.
	ObservationDetail(ctx context.Context, tenant string, cross bool, o PathObservation) ([]PathHop, PathDefinition, error)
	// PurgeRun deletes everything a scenario/run produced, keyed on (tenant,
	// scenario_id/run_id) ONLY (§1) — never on names, IP patterns or substrings.
	PurgeRun(ctx context.Context, tenant, scenarioID, runID string) error
}

var errPathScopeRequired = errors.New("path graph: a data_class filter is required (fail closed)")

// ── in-memory backend (default build, dev, tests) ────────────────────────────

// Retention for the in-memory backend. The prober appends an observation per
// path every 60s forever, and ListObservations full-scans the slice under
// RLock on every API read — so without a bound this store is a slow OOM whose
// read latency degrades in lockstep with its memory. Oldest-first eviction
// keeps the recent route-change history, which is all this backend is for
// (Postgres is the durable one). PATH_GRAPH_MEM_RETENTION overrides.
const DefaultObsRetention = 5000

type MemStore struct {
	mu sync.RWMutex
	// EVERY map is tenant-keyed. There is deliberately no flat collection to
	// accidentally range over: a cross-tenant read has to be spelled out.
	endpoints   map[string]map[string]Endpoint       // tenant → endpoint_id → ep
	definitions map[string]map[string]PathDefinition // tenant → path_id → def
	obs         map[string][]PathObservation         // tenant → observations, oldest-first, capped at maxObs
	hops        map[string]map[string][]PathHop      // tenant → observation_id → ordered hops
	maxObs      int                                  // per-tenant observation cap (0 = unbounded)
	evicted     map[string]uint64                    // tenant → observations dropped by retention (for throttled logging)
	infof       func(msg string, fields map[string]any)
}

// SetInfof wires the throttled eviction log line to the integrator's structured
// logger (default: silent — the counter still advances).
func (m *MemStore) SetInfof(f func(msg string, fields map[string]any)) { m.infof = f }

func NewMemStore() *MemStore {
	return NewMemStoreWithRetention(DefaultObsRetention)
}

func NewMemStoreWithRetention(maxObs int) *MemStore {
	if maxObs < 0 {
		maxObs = 0
	}
	return &MemStore{
		endpoints:   map[string]map[string]Endpoint{},
		definitions: map[string]map[string]PathDefinition{},
		obs:         map[string][]PathObservation{},
		hops:        map[string]map[string][]PathHop{},
		maxObs:      maxObs,
		evicted:     map[string]uint64{},
	}
}

func (m *MemStore) logInfof(msg string, fields map[string]any) {
	if m.infof != nil {
		m.infof(msg, fields)
	}
}

// normTenant mirrors the integrator's tenant-id normalization (duplicated per
// the no-shared-utils rule).
func normTenant(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

// DB is the injected relational seam (the portintel.DB idiom): run fn inside a
// FORCE-RLS transaction scoped to tenant (or unscoped for cross).
type DB interface {
	WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error
}

// CH is the injected ClickHouse seam. Exec covers the purge DELETEs; an
// integrator with no ClickHouse configured returns nil from Exec and errors
// from Select (matching the platform adapter's behavior).
type CH interface {
	InsertJSON(ctx context.Context, table, scope string, rows []map[string]any) error
	Select(ctx context.Context, scope, sql, comment string) ([]map[string]any, error)
	Exec(sql string) error
}

// tenantsFor is the ONLY place a cross-tenant read is expressible, and it demands
// the caller pass cross=true explicitly (the platform principal).
func (m *MemStore) tenantsFor(tenant string, cross bool) []string {
	if !cross {
		return []string{normTenant(tenant)}
	}
	seen := map[string]bool{}
	var out []string
	for t := range m.endpoints {
		seen[t] = true
	}
	for t := range m.definitions {
		seen[t] = true
	}
	for t := range m.obs {
		seen[t] = true
	}
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func (m *MemStore) UpsertEndpoint(_ context.Context, ep Endpoint) error {
	if err := ep.Validate(); err != nil {
		return err
	}
	t := normTenant(ep.TenantID)
	ep.TenantID = t
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.endpoints[t] == nil {
		m.endpoints[t] = map[string]Endpoint{}
	}
	m.endpoints[t][ep.EndpointID] = ep
	return nil
}

func (m *MemStore) ListEndpoints(_ context.Context, tenant string, cross bool) ([]Endpoint, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []Endpoint{}
	for _, t := range m.tenantsFor(tenant, cross) {
		for _, ep := range m.endpoints[t] {
			out = append(out, ep)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EndpointID < out[j].EndpointID })
	return out, nil
}

func (m *MemStore) UpsertPathDefinition(_ context.Context, pd PathDefinition) error {
	if err := pd.Validate(); err != nil {
		return err
	}
	t := normTenant(pd.TenantID)
	pd.TenantID = t
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.definitions[t] == nil {
		m.definitions[t] = map[string]PathDefinition{}
	}
	m.definitions[t][pd.PathID] = pd
	return nil
}

func (m *MemStore) ListPathDefinitions(_ context.Context, tenant string, cross bool) ([]PathDefinition, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []PathDefinition{}
	for _, t := range m.tenantsFor(tenant, cross) {
		for _, pd := range m.definitions[t] {
			out = append(out, pd)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PathID < out[j].PathID })
	return out, nil
}

func (m *MemStore) AppendObservation(_ context.Context, _ PathDefinition, o PathObservation, hops []PathHop) error {
	if err := o.Validate(); err != nil {
		return err
	}
	for _, h := range hops {
		if err := h.Validate(); err != nil {
			return err
		}
		if normTenant(h.TenantID) != normTenant(o.TenantID) {
			// A hop that claims another tenant than its observation is a bug or an
			// attack; either way it never enters the store.
			return fmt.Errorf("hop %d tenant %q != observation tenant %q", h.HopIndex, h.TenantID, o.TenantID)
		}
	}
	t := normTenant(o.TenantID)
	o.TenantID = t
	m.mu.Lock()
	defer m.mu.Unlock()
	m.obs[t] = append(m.obs[t], o)
	if m.hops[t] == nil {
		m.hops[t] = map[string][]PathHop{}
	}
	ordered := make([]PathHop, len(hops))
	copy(ordered, hops)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].HopIndex < ordered[j].HopIndex })
	for i := range ordered {
		ordered[i].TenantID = t
	}
	m.hops[t][o.ObservationID] = ordered
	m.evictOldestLocked(t)
	return nil
}

// evictOldestLocked trims the tenant's observation ring back to maxObs, dropping
// each evicted observation's hops with it (they are unreachable once the
// observation is gone, and leaving them behind would recreate the same leak one
// map down). Caller holds m.mu.
func (m *MemStore) evictOldestLocked(tenant string) {
	if m.maxObs <= 0 {
		return
	}
	over := len(m.obs[tenant]) - m.maxObs
	if over <= 0 {
		return
	}
	dropped := m.obs[tenant][:over]
	// Re-slice into a fresh array so the evicted observations become garbage
	// rather than staying alive behind the slice header.
	kept := make([]PathObservation, len(m.obs[tenant])-over)
	copy(kept, m.obs[tenant][over:])
	m.obs[tenant] = kept
	for _, o := range dropped {
		delete(m.hops[tenant], o.ObservationID)
	}
	// Retention is lossy by design, so it must be visible (§10) — but at steady
	// state every append evicts, so log the first loss per tenant and then once
	// per full turnover instead of once per row.
	prev := m.evicted[tenant]
	m.evicted[tenant] = prev + uint64(over)
	if prev == 0 || prev/uint64(m.maxObs) != m.evicted[tenant]/uint64(m.maxObs) {
		m.logInfof("evicting oldest in-memory path observations", map[string]any{
			"tenant": tenant, "evicted_total": m.evicted[tenant], "retained": len(kept), "cap": m.maxObs,
		})
	}
}

func (m *MemStore) LatestObservation(_ context.Context, tenant string, cross bool, f ObservationFilter) (PathObservation, []PathHop, PathDefinition, bool, error) {
	if len(f.DataClasses) == 0 {
		return PathObservation{}, nil, PathDefinition{}, false, errPathScopeRequired
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best PathObservation
	var bestDef PathDefinition
	var bestTenant string
	found := false
	for _, t := range m.tenantsFor(tenant, cross) {
		for _, o := range m.obs[t] {
			def := m.definitions[t][o.PathID]
			if !f.matches(o, def) {
				continue
			}
			if !found || o.ObservedAt.After(best.ObservedAt) {
				best, bestDef, bestTenant, found = o, def, t, true
			}
		}
	}
	if !found {
		return PathObservation{}, nil, PathDefinition{}, false, nil
	}
	hops := append([]PathHop(nil), m.hops[bestTenant][best.ObservationID]...)
	return best, hops, bestDef, true, nil
}

func (m *MemStore) ListObservations(_ context.Context, tenant string, cross bool, f ObservationFilter) ([]PathObservation, error) {
	if len(f.DataClasses) == 0 {
		return nil, errPathScopeRequired
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []PathObservation{}
	for _, t := range m.tenantsFor(tenant, cross) {
		for _, o := range m.obs[t] {
			if f.matches(o, m.definitions[t][o.PathID]) {
				out = append(out, o)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ObservedAt.After(out[j].ObservedAt) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// ObservationDetail reads only the tenants this principal may see, so an id from
// another tenant yields nothing.
func (m *MemStore) ObservationDetail(_ context.Context, tenant string, cross bool, o PathObservation) ([]PathHop, PathDefinition, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.tenantsFor(tenant, cross) {
		for _, have := range m.obs[t] {
			if have.ObservationID == o.ObservationID {
				return append([]PathHop(nil), m.hops[t][o.ObservationID]...), m.definitions[t][have.PathID], nil
			}
		}
	}
	return nil, PathDefinition{}, nil
}

// PurgeRun — cleanup on (tenant, scenario_id/run_id) ONLY (§1).
func (m *MemStore) PurgeRun(_ context.Context, tenant, scenarioID, runID string) error {
	if scenarioID == "" && runID == "" {
		return errors.New("purge requires a scenario_id or run_id (§1: never a name/IP pattern)")
	}
	t := normTenant(tenant)
	match := func(p Provenance) bool {
		if scenarioID != "" && p.ScenarioID != scenarioID {
			return false
		}
		if runID != "" && p.RunID != runID {
			return false
		}
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.obs[t][:0]
	for _, o := range m.obs[t] {
		if match(o.Provenance) {
			delete(m.hops[t], o.ObservationID)
			continue
		}
		kept = append(kept, o)
	}
	m.obs[t] = kept
	for id, ep := range m.endpoints[t] {
		if match(ep.Provenance) {
			delete(m.endpoints[t], id)
		}
	}
	for id, pd := range m.definitions[t] {
		if match(pd.Provenance) {
			delete(m.definitions[t], id)
		}
	}
	return nil
}

// ── Postgres (registries) + ClickHouse (streams) backend ─────────────────────

type PGCHStore struct {
	db DB
	ch CH
}

// NewPGCHStore builds the pg-registries + ClickHouse-streams backend over the
// injected seams.
func NewPGCHStore(db DB, ch CH) *PGCHStore { return &PGCHStore{db: db, ch: ch} }

func (s *PGCHStore) UpsertEndpoint(ctx context.Context, ep Endpoint) error {
	if err := ep.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	data, err := json.Marshal(ep)
	if err != nil {
		return err
	}
	// Written at platform scope: the writer (the ingester) spans tenants and each
	// row carries its own tenant_id, which the RLS WITH CHECK validates.
	return s.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
INSERT INTO path_endpoints (tenant_id, endpoint_id, address, address_family, network_context, kind,
        resolved_entity_ref, resolution_method, confidence, valid_from, valid_to, evidence_ref,
        data_class, environment, scenario_id, run_id, producer_id, provenance_id, contract_version, data)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
ON CONFLICT (tenant_id, endpoint_id) DO UPDATE SET
        kind = EXCLUDED.kind,
        resolved_entity_ref = EXCLUDED.resolved_entity_ref,
        resolution_method = EXCLUDED.resolution_method,
        confidence = EXCLUDED.confidence,
        valid_to = EXCLUDED.valid_to,
        evidence_ref = EXCLUDED.evidence_ref,
        updated_at = now(),
        data = EXCLUDED.data`,
			normTenant(ep.TenantID), ep.EndpointID, ep.Address, ep.AddressFamily, ep.NetworkContext, ep.Kind,
			ep.ResolvedEntityRef, ep.ResolutionMethod, ep.Confidence, ep.ValidFrom, ep.ValidTo, ep.EvidenceRef,
			ep.DataClass, ep.Environment, ep.ScenarioID, ep.RunID, ep.ProducerID, ep.ProvenanceID,
			ContractVersion, data)
		return err
	})
}

// listJSONRegistry is the shared registry read (#147 T4): both PG registries
// store the canonical record as a JSON `data` column, so ListEndpoints and
// ListPathDefinitions differ only in query and element type. Runs under the
// caller's RLS scope; returns a non-nil (possibly empty) slice.
func listJSONRegistry[T any](ctx context.Context, s *PGCHStore, tenant string, cross bool, query string) ([]T, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out := []T{}
	err := s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var v T
			if err := json.Unmarshal(raw, &v); err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PGCHStore) ListEndpoints(ctx context.Context, tenant string, cross bool) ([]Endpoint, error) {
	return listJSONRegistry[Endpoint](ctx, s, tenant, cross,
		`SELECT data FROM path_endpoints ORDER BY tenant_id, endpoint_id LIMIT 5000`)
}

func (s *PGCHStore) UpsertPathDefinition(ctx context.Context, pd PathDefinition) error {
	if err := pd.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	data, err := json.Marshal(pd)
	if err != nil {
		return err
	}
	return s.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
INSERT INTO path_definitions (tenant_id, path_id, src_endpoint_ref, dst_endpoint_ref, src_address, dst_address,
        direction, protocol, dst_port, vantage_id, network_context,
        data_class, environment, scenario_id, run_id, producer_id, provenance_id, contract_version, data)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
ON CONFLICT (tenant_id, path_id) DO UPDATE SET last_seen = now(), data = EXCLUDED.data`,
			normTenant(pd.TenantID), pd.PathID, pd.SrcEndpointRef, pd.DstEndpointRef, pd.SrcAddress, pd.DstAddress,
			pd.Direction, pd.Protocol, pd.DstPort, pd.VantageID, pd.NetworkContext,
			pd.DataClass, pd.Environment, pd.ScenarioID, pd.RunID, pd.ProducerID, pd.ProvenanceID,
			ContractVersion, data)
		return err
	})
}

func (s *PGCHStore) ListPathDefinitions(ctx context.Context, tenant string, cross bool) ([]PathDefinition, error) {
	return listJSONRegistry[PathDefinition](ctx, s, tenant, cross,
		`SELECT data FROM path_definitions ORDER BY tenant_id, path_id LIMIT 5000`)
}

// AppendObservation writes the immutable run to ClickHouse (observation + ordered
// hops) as JSONEachRow. Registries are upserted separately by the ingester. The
// definition's identity fields are denormalized into the row — the read side
// (LatestObservation / ListObservations) filters on dst_address/protocol/vantage,
// so an observation written without them is unreachable by every query.
func (s *PGCHStore) AppendObservation(ctx context.Context, def PathDefinition, o PathObservation, hops []PathHop) error {
	if err := o.Validate(); err != nil {
		return err
	}
	obsRow := map[string]any{
		"tenant_id": normTenant(o.TenantID), "observation_id": o.ObservationID, "path_id": o.PathID,
		"observed_at": CHTime(o.ObservedAt), "method": o.Method, "vantage_id": o.VantageID,
		"status": o.Status, "hop_count": o.HopCount, "data_class": o.DataClass,
		"environment": o.Environment, "scenario_id": o.ScenarioID, "run_id": o.RunID,
		"producer_id": o.ProducerID, "provenance_id": o.ProvenanceID,
		"contract_version": ContractVersion,
		"src_address":      def.SrcAddress, "dst_address": def.DstAddress,
		"protocol": def.Protocol, "dst_port": def.DstPort,
		"direction": def.Direction, "network_context": def.NetworkContext,
	}
	if err := s.ch.InsertJSON(ctx, "netops.path_observations", normTenant(o.TenantID), []map[string]any{obsRow}); err != nil {
		return err
	}
	rows := make([]map[string]any, 0, len(hops))
	for _, h := range hops {
		if err := h.Validate(); err != nil {
			return err
		}
		if normTenant(h.TenantID) != normTenant(o.TenantID) {
			return fmt.Errorf("hop %d tenant %q != observation tenant %q", h.HopIndex, h.TenantID, o.TenantID)
		}
		rows = append(rows, map[string]any{
			"tenant_id": normTenant(h.TenantID), "observation_id": o.ObservationID, "hop_index": h.HopIndex,
			"state": h.State, "observed_address": h.ObservedAddress, "resolved_entity_ref": h.ResolvedEntityRef,
			"resolution_method": h.ResolutionMethod, "confidence": h.Confidence, "kind": h.Kind,
			"network_context": h.NetworkContext, "seam_id": h.SeamID, "rtt_ms": h.RTTms, "loss_pct": h.LossPct,
			"transformation": h.Transformation, "candidate_ref": h.CandidateRef, "evidence_ref": h.EvidenceRef,
			"observed_at": CHTime(h.ObservedAt), "data_class": dataClassOrDefault(h.DataClass, o.DataClass),
		})
	}
	if len(rows) == 0 {
		return nil
	}
	// every hop was checked above to share the observation's tenant
	return s.ch.InsertJSON(ctx, "netops.path_hops", normTenant(o.TenantID), rows)
}

func (s *PGCHStore) LatestObservation(ctx context.Context, tenant string, cross bool, f ObservationFilter) (PathObservation, []PathHop, PathDefinition, bool, error) {
	obs, err := s.ListObservations(ctx, tenant, cross, ObservationFilter{
		PathID: f.PathID, DstAddress: f.DstAddress, Protocol: f.Protocol, VantageID: f.VantageID,
		Direction: f.Direction, Status: f.Status, DataClasses: f.DataClasses, Limit: 1, From: f.From, To: f.To,
	})
	if err != nil || len(obs) == 0 {
		return PathObservation{}, nil, PathDefinition{}, false, err
	}
	o := obs[0]
	hops, err := s.hopsOf(ctx, tenant, cross, o.ObservationID)
	if err != nil {
		return PathObservation{}, nil, PathDefinition{}, false, err
	}
	def, _, err := s.pathDefinition(ctx, tenant, cross, o.PathID)
	if err != nil {
		return PathObservation{}, nil, PathDefinition{}, false, err
	}
	return o, hops, def, true, nil
}

func (s *PGCHStore) pathDefinition(ctx context.Context, tenant string, cross bool, pathID string) (PathDefinition, bool, error) {
	defs, err := s.ListPathDefinitions(ctx, tenant, cross)
	if err != nil {
		return PathDefinition{}, false, err
	}
	for _, d := range defs {
		if d.PathID == pathID {
			return d, true, nil
		}
	}
	return PathDefinition{}, false, nil
}

func (s *PGCHStore) ListObservations(ctx context.Context, tenant string, cross bool, f ObservationFilter) ([]PathObservation, error) {
	if len(f.DataClasses) == 0 {
		return nil, errPathScopeRequired
	}
	conds := []string{"data_class IN (" + chStringList(f.DataClasses) + ")"}
	if f.PathID != "" {
		if !IsPathToken(f.PathID) {
			return nil, errors.New("invalid path_id")
		}
		conds = append(conds, "path_id = '"+f.PathID+"'")
	}
	if f.DstAddress != "" {
		if !IsAddressToken(f.DstAddress) {
			return nil, errors.New("invalid dst address")
		}
		conds = append(conds, "dst_address = '"+f.DstAddress+"'")
	}
	if f.Protocol != "" {
		if !IsPathToken(f.Protocol) {
			return nil, errors.New("invalid protocol")
		}
		conds = append(conds, "protocol = '"+f.Protocol+"'")
	}
	if f.VantageID != "" {
		if !IsPathToken(f.VantageID) {
			return nil, errors.New("invalid vantage_id")
		}
		conds = append(conds, "vantage_id = '"+f.VantageID+"'")
	}
	if f.Status != "" {
		if !IsPathToken(f.Status) {
			return nil, errors.New("invalid status")
		}
		conds = append(conds, "status = '"+f.Status+"'")
	}
	// The raw DateTime64 column is compared, never the ISO alias (tracker 200).
	if !f.From.IsZero() {
		conds = append(conds, "observed_at >= fromUnixTimestamp64Milli("+strconv.FormatInt(f.From.UnixMilli(), 10)+")")
	}
	if !f.To.IsZero() {
		conds = append(conds, "observed_at <= fromUnixTimestamp64Milli("+strconv.FormatInt(f.To.UnixMilli(), 10)+")")
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	// Alias-shadowing guard (tracker 200, the 1c402b5c/dda24f37 class): the ISO
	// conversion is aliased to a DISTINCT name (observed_at_iso) so the WHERE and
	// ORDER BY below bind the raw DateTime64 column. ClickHouse resolves a SELECT
	// alias INSIDE those clauses, so `AS observed_at` would have sorted (and, on
	// the next range predicate, compared) the ISO String. The result name is
	// internal — the row scan below reads it — so a rename is safe here where the
	// findings/tunnels reads had to table-qualify instead.
	sql := `SELECT observation_id, path_id, ` + chschema.ISO("observed_at") + ` AS observed_at_iso, method, vantage_id,
       status, hop_count, tenant_id, data_class, environment, scenario_id, run_id, producer_id, provenance_id
  FROM netops.path_observations FINAL
 WHERE ` + strings.Join(conds, " AND ") + `
 ORDER BY observed_at DESC
 LIMIT ` + strconv.Itoa(limit) + `
 FORMAT JSON`
	rows, err := s.ch.Select(ctx, ScopeFor(tenant, cross), sql, "api:/api/rca/path")
	if err != nil {
		return nil, err
	}
	out := make([]PathObservation, 0, len(rows))
	for _, r := range rows {
		out = append(out, PathObservation{
			ObservationID: str(r["observation_id"]), PathID: str(r["path_id"]),
			ObservedAt: parseCHTime(r["observed_at_iso"]), Method: str(r["method"]),
			VantageID: str(r["vantage_id"]), Status: str(r["status"]), HopCount: asInt(r["hop_count"]),
			ContractVersion: ContractVersion,
			Provenance: Provenance{
				TenantID: str(r["tenant_id"]), DataClass: str(r["data_class"]), Environment: str(r["environment"]),
				ScenarioID: str(r["scenario_id"]), RunID: str(r["run_id"]), ProducerID: str(r["producer_id"]),
				ProvenanceID: str(r["provenance_id"]),
			},
		})
	}
	return out, nil
}

// ObservationDetail is scoped by the same row policies as the listing.
func (s *PGCHStore) ObservationDetail(ctx context.Context, tenant string, cross bool, o PathObservation) ([]PathHop, PathDefinition, error) {
	hops, err := s.hopsOf(ctx, tenant, cross, o.ObservationID)
	if err != nil {
		return nil, PathDefinition{}, err
	}
	def, _, err := s.pathDefinition(ctx, tenant, cross, o.PathID)
	return hops, def, err
}

func (s *PGCHStore) hopsOf(ctx context.Context, tenant string, cross bool, observationID string) ([]PathHop, error) {
	if !IsPathToken(observationID) {
		return nil, errors.New("invalid observation_id")
	}
	sql := `SELECT hop_index, state, observed_address, resolved_entity_ref, resolution_method, confidence,
       kind, network_context, seam_id, rtt_ms, loss_pct, transformation, candidate_ref, evidence_ref,
       ` + chschema.ISO("observed_at") + ` AS observed_at, tenant_id, data_class
  FROM netops.path_hops FINAL
 WHERE observation_id = '` + observationID + `'
 ORDER BY hop_index ASC
 LIMIT 128
 FORMAT JSON`
	rows, err := s.ch.Select(ctx, ScopeFor(tenant, cross), sql, "api:/api/rca/path")
	if err != nil {
		return nil, err
	}
	out := make([]PathHop, 0, len(rows))
	for _, r := range rows {
		out = append(out, PathHop{
			ObservationID: observationID, HopIndex: asInt(r["hop_index"]), State: str(r["state"]),
			ObservedAddress: str(r["observed_address"]), ResolvedEntityRef: str(r["resolved_entity_ref"]),
			ResolutionMethod: str(r["resolution_method"]), Confidence: str(r["confidence"]),
			Kind: str(r["kind"]), NetworkContext: str(r["network_context"]), SeamID: str(r["seam_id"]),
			RTTms: asFloat(r["rtt_ms"]), LossPct: asFloat(r["loss_pct"]),
			Transformation: str(r["transformation"]), CandidateRef: str(r["candidate_ref"]),
			EvidenceRef: str(r["evidence_ref"]), ObservedAt: parseCHTime(r["observed_at"]),
			TenantID: str(r["tenant_id"]), DataClass: str(r["data_class"]),
		})
	}
	return out, nil
}

// PurgeRun — (tenant, scenario/run) keyed cleanup across both stores (§1).
func (s *PGCHStore) PurgeRun(ctx context.Context, tenant, scenarioID, runID string) error {
	if scenarioID == "" && runID == "" {
		return errors.New("purge requires a scenario_id or run_id (§1: never a name/IP pattern)")
	}
	if (scenarioID != "" && !IsPathToken(scenarioID)) || (runID != "" && !IsPathToken(runID)) {
		return errors.New("invalid scenario_id/run_id")
	}
	t := normTenant(tenant)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.db.WithTenant(ctx, tenant, false, func(tx pgx.Tx) error {
		for _, tbl := range []string{"path_endpoints", "path_definitions"} {
			if _, err := tx.Exec(ctx, "DELETE FROM "+tbl+
				" WHERE ($1 = '' OR scenario_id = $1) AND ($2 = '' OR run_id = $2)", scenarioID, runID); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	// ClickHouse: a lightweight DELETE keyed on tenant + scenario/run, nothing else.
	where := "tenant_id = '" + t + "'"
	if scenarioID != "" {
		where += " AND scenario_id = '" + scenarioID + "'"
	}
	if runID != "" {
		where += " AND run_id = '" + runID + "'"
	}
	if err := s.ch.Exec("DELETE FROM netops.path_observations WHERE " + where); err != nil {
		return err
	}
	// path_hops carries no scenario/run of its own (it is a child of the run) — it is
	// purged by observation_id, resolved from the same keyed predicate.
	if err := s.ch.Exec("DELETE FROM netops.path_hops WHERE tenant_id = '" + t +
		"' AND observation_id IN (SELECT observation_id FROM netops.path_observations WHERE " + where + ")"); err != nil {
		return err
	}
	return nil
}

// ── ClickHouse helpers ───────────────────────────────────────────────────────

// chInsertJSON writes rows to a ClickHouse table as JSONEachRow. Table names come
// only from this file's constants — never from user input.
// ScopeFor maps a (tenant, cross) principal to the ClickHouse tenant_scope
// setting the row policies enforce on. Fails CLOSED: an empty, non-cross tenant
// sees '__none__' rather than everything.
func ScopeFor(tenant string, cross bool) string {
	if cross {
		return "__all__"
	}
	t := normTenant(tenant)
	if t == "" {
		return "__none__"
	}
	return t
}

// CHTime renders a DateTime64(3) insert value as UTC epoch milliseconds — a
// scaled-integer Unix timestamp ClickHouse can never re-interpret in the
// server/column timezone (log-time standard S4/R1).
func CHTime(t time.Time) int64 { return t.UTC().UnixMilli() }

func chStringList(vals []string) string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if IsPathToken(v) {
			out = append(out, "'"+v+"'")
		}
	}
	if len(out) == 0 {
		return "''" // fail closed: an unrecognised class matches nothing
	}
	return strings.Join(out, ",")
}

// isPathToken allowlists an identifier before it is interpolated into ClickHouse
// SQL (SR-011 discipline: shape-validate, never quote-escape).
// str / parseCHTime are CH row-decode helpers duplicated from the integrator
// (no-shared-utils rule): tolerant string extraction and the zone-safe
// DateTime64 parse.
func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func parseCHTime(v any) time.Time {
	s := strings.TrimSpace(str(v))
	if s == "" || strings.HasPrefix(s, "0000-00-00") || strings.HasPrefix(s, "1970-01-01") {
		return time.Time{}
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// asFloat mirrors the integrator's F-21-safe numeric extraction (duplicated;
// non-finite floats sanitized via metricval like every other CH read path).
func asFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return metricval.Sanitize(x)
	case string:
		return metricval.FiniteOrZero(x)
	}
	return 0
}

// IsPathToken reports whether s is a safe path-domain token (shared with the
// ingest boundary).
func IsPathToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

// isAddressToken allowlists an IPv4/IPv6 literal for the same purpose.
// IsAddressToken reports whether s is a safe address-shaped token (shared with
// the ingest boundary).
func IsAddressToken(s string) bool {
	if s == "" || len(s) > 45 {
		return false
	}
	for _, c := range s {
		ok := c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func asInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case string:
		i, err := strconv.Atoi(n)
		if err != nil {
			return 0
		}
		return i
	}
	return 0
}

func dataClassOrDefault(c, def string) string {
	if c == "" {
		return def
	}
	return c
}

var _ Store = (*MemStore)(nil)
var _ Store = (*PGCHStore)(nil)
