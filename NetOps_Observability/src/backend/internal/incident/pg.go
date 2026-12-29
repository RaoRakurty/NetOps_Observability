// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package incident

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"crypto/rand"
	"encoding/hex"
	"github.com/jackc/pgx/v5"
)

// incidents_pg.go — the Postgres-backed Incident store (Repo). Reads are
// RLS tenant-scoped; system writes (Ingest, MarkSync) run at platform scope and
// stamp the row's tenant_id (RLS WITH CHECK passes under '*'). Modeled on
// audit_pg.go / saved_pg.go.

type PGStore struct {
	db DB
}

// DB is the injected relational seam (the portintel.DB idiom).
type DB interface {
	WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error
}

// NewPGStore builds the FORCE-RLS pg repository over the injected seam.
func NewPGStore(db DB) *PGStore { return &PGStore{db: db} }

// normTenant / nullText mirror the integrator's helpers (duplicated per the
// no-utils rule).
func normTenant(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

func nullText(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

// randHex mirrors the integrator's id minting (duplicated per the no-utils rule).
func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b) // crypto/rand.Read cannot fail (Go 1.24+ aborts instead)
	return hex.EncodeToString(b)
}

var (
	ErrNotFound      = errors.New("incident not found")
	ErrBadTransition = errors.New("invalid incident status transition")
)

// normalizeSourceType maps a detection's origin onto the closed vocabulary the
// incident surfaces filter on. An UNKNOWN value collapses to "manual" rather
// than being stored verbatim: a source_type nobody declared is one no filter
// can find, and an incident nobody can find is an incident nobody responds to.
//
// "experience" joined the list with tracker 255 (design §M.2): a promoted DEM
// incident is an incident like any other, and its evidence class is what lets
// the Operations → Digital Experience lane be told apart from alerts, logs and
// anomalies on the incident surfaces.
func normalizeSourceType(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "alert", "log", "anomaly", "manual", SourceExperience:
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "manual"
	}
}

// ActorOr defaults a blank actor to "system" (shared with the seam handlers).
func ActorOr(a string) string {
	if strings.TrimSpace(a) == "" {
		return "system"
	}
	return a
}

// maxReportedSeverity bounds the source's own severity word on the timeline, in characters.
const maxReportedSeverity = 32

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// sevArray is the SQL severity ladder for array_position-based escalation.
const sevArray = `ARRAY['info','low','medium','high','critical']`

// upsertIncidentSQL creates a new incident or folds a detection into the active
// one sharing (tenant, dedup_key). The partial-unique index arbitrates, so an
// alert storm collapses to one incident under concurrency. (xmax = 0) reports
// whether this was a fresh INSERT (new incident) vs a dedup UPDATE.
var upsertIncidentSQL = `
INSERT INTO incidents
  (id, tenant_id, title, description, severity, status, source_type, source_id, dedup_key, owner,
   occurrences, created_at, updated_at, first_seen_at, last_seen_at, device_id)
VALUES ($1,$2,$3,$4,$5,'open',$6,$7,$8,$9, 1, now(), now(), $10, $10, $11)
ON CONFLICT (tenant_id, dedup_key) WHERE (dedup_key <> '' AND status NOT IN ('resolved','closed'))
DO UPDATE SET
   occurrences  = incidents.occurrences + 1,
   last_seen_at = GREATEST(incidents.last_seen_at, EXCLUDED.last_seen_at),
   severity     = CASE WHEN array_position(` + sevArray + `, EXCLUDED.severity)
                          > array_position(` + sevArray + `, incidents.severity)
                       THEN EXCLUDED.severity ELSE incidents.severity END,
   -- WHERE never flips: the first non-empty device stays (tracker 438).
   device_id    = CASE WHEN incidents.device_id = '' THEN EXCLUDED.device_id
                       ELSE incidents.device_id END,
   updated_at   = now()
RETURNING id, (xmax = 0) AS inserted`

func (s *PGStore) Ingest(ctx context.Context, in Input) (Incident, bool, error) {
	id := randHex(8)
	dk := DedupKeyFor(in)
	sev := NormalizeSeverity(in.Severity)
	st := normalizeSourceType(in.SourceType)
	tid := normTenant(in.TenantID)
	now := time.Now().UTC()

	var resultID string
	var inserted bool
	err := s.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, upsertIncidentSQL,
			id, tid, in.Title, in.Description, sev, st, nullText(in.SourceID), dk, in.Owner, now, CleanDeviceID(in.DeviceID))
		if err := row.Scan(&resultID, &inserted); err != nil {
			return err
		}
		evType := "dedup"
		if inserted {
			evType = "created"
		}
		entry := map[string]any{"severity": sev, "source_type": st, "source_id": in.SourceID, "title": in.Title}
		if raw := strings.TrimSpace(in.Severity); raw != "" && !strings.EqualFold(raw, sev) {
			entry["reported_severity"] = clip(raw, maxReportedSeverity) // the source's own word
		}
		payload, _ := json.Marshal(entry) // discard: marshalling an in-memory value cannot fail
		return appendIncidentEvent(ctx, tx, resultID, tid, evType, payload, ActorOr(in.Actor))
	})
	if err != nil {
		return Incident{}, false, err
	}
	inc, _, _, err := s.Get(ctx, "", true, resultID)
	return inc, inserted, err
}

// FindByExternalTicket resolves an incident from its external_ticket_id (the
// forward link set on outbound projection). Used by inbound reconciliation to
// correlate a webhook back to the originating incident. Tenant-scoped (RLS).
func (s *PGStore) FindByExternalTicket(ctx context.Context, tenant, system, externalID string) (Incident, bool, error) {
	var inc Incident
	var found bool
	err := s.db.WithTenant(ctx, tenant, false, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, selectIncidentCols+`
			FROM incidents WHERE external_system=$1 AND external_ticket_id=$2
			ORDER BY created_at DESC LIMIT 1`, system, externalID)
		r, ok, err := scanIncident(row)
		if err != nil {
			return err
		}
		if ok {
			inc, found = r, true
		}
		return nil
	})
	return inc, found, err
}

func (s *PGStore) Get(ctx context.Context, tenant string, cross bool, id string) (Incident, []Event, bool, error) {
	var inc Incident
	var events []Event
	found := false
	err := s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, selectIncidentCols+` FROM incidents WHERE id=$1`, id)
		r, ok, err := scanIncident(row)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		found = true
		inc = r
		rows, err := tx.Query(ctx, `
			SELECT id, incident_id, event_type, payload, actor, created_at
			  FROM incident_events WHERE incident_id=$1 ORDER BY created_at ASC, id ASC`, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ev Event
			var payload []byte
			if err := rows.Scan(&ev.ID, &ev.IncidentID, &ev.EventType, &payload, &ev.Actor, &ev.CreatedAt); err != nil {
				return err
			}
			if len(payload) > 0 {
				_ = json.Unmarshal(payload, &ev.Payload) // best-effort: engine-authored JSON; malformed decodes to zero value
			}
			events = append(events, ev)
		}
		return rows.Err()
	})
	if err != nil {
		return Incident{}, nil, false, err
	}
	return inc, events, found, nil
}

// filterSQL builds the shared WHERE fragment + args for List and Count,
// so the total can never be computed under different filters than the page.
//
// It FAILS CLOSED on an unrecognised severity instead of substituting one
// (F-74): NormalizeSeverity used to be called right here, turning every
// unknown value into `info` and applying it as a real predicate. The handler
// validates first; this is the storage-layer backstop required by §3a.4 — no
// caller, internal or external, gets a silently different filter.
func filterSQL(q Query) (string, []any, error) {
	var args []any
	var conds []string
	if q.Status != "" {
		if !ValidStatus(q.Status) {
			return "", nil, fmt.Errorf("unknown incident status %q", q.Status)
		}
		args = append(args, q.Status)
		conds = append(conds, fmt.Sprintf("status = $%d", len(args)))
	}
	if q.Severity != "" {
		if !ValidSeverity(q.Severity) {
			return "", nil, fmt.Errorf("unknown incident severity %q", q.Severity)
		}
		args = append(args, CanonicalSeverity(q.Severity))
		conds = append(conds, fmt.Sprintf("severity = $%d", len(args)))
	}
	if !q.Before.IsZero() {
		args = append(args, q.Before)
		conds = append(conds, fmt.Sprintf("last_seen_at < $%d", len(args)))
	}
	if q.SourceType != "" {
		args = append(args, q.SourceType)
		conds = append(conds, fmt.Sprintf("source_type = $%d", len(args)))
	}
	if len(q.SourceIDs) > 0 {
		if len(q.SourceIDs) > MaxSourceIDs {
			return "", nil, fmt.Errorf("at most %d incident source ids", MaxSourceIDs)
		}
		args = append(args, q.SourceIDs)
		conds = append(conds, fmt.Sprintf("source_id = ANY($%d)", len(args)))
	}
	if q.Active {
		conds = append(conds, fmt.Sprintf("status NOT IN ('%s', '%s')", StatusResolved, StatusClosed))
	}
	if len(conds) == 0 {
		return "", args, nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args, nil
}

func (s *PGStore) List(ctx context.Context, tenant string, cross bool, q Query) ([]Incident, error) {
	where, args, err := filterSQL(q)
	if err != nil {
		return nil, err
	}
	sql := selectIncidentCols + ` FROM incidents` + where
	args = append(args, ClampLimit(q.Limit))
	sql += fmt.Sprintf(" ORDER BY last_seen_at DESC, id DESC LIMIT $%d", len(args))
	// OFFSET completes the walk: a limit-only read could never reach row
	// limit+1, which is how /api/vulns lost 5,560 of 7,560 findings (F-79).
	if q.Offset > 0 {
		args = append(args, q.Offset)
		sql += fmt.Sprintf(" OFFSET $%d", len(args))
	}

	var out []Incident
	err = s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, _, err := scanIncident(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Count is List's true total under the same filters and the same RLS scope.
func (s *PGStore) Count(ctx context.Context, tenant string, cross bool, q Query) (int, error) {
	where, args, err := filterSQL(q)
	if err != nil {
		return 0, err
	}
	var n int
	err = s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM incidents`+where, args...).Scan(&n)
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *PGStore) Transition(ctx context.Context, tenant string, cross bool, id, to, actor, note string) (Incident, error) {
	to = strings.ToLower(strings.TrimSpace(to))
	if !ValidStatus(to) {
		return Incident{}, ErrBadTransition
	}
	err := s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		var cur, tid string
		// RLS scopes this read: a tenant can only transition its own incidents.
		if err := tx.QueryRow(ctx, `SELECT status, tenant_id FROM incidents WHERE id=$1`, id).Scan(&cur, &tid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if cur == to {
			return nil // idempotent no-op
		}
		if !ValidTransition(cur, to) {
			return ErrBadTransition
		}
		// M13: the UPDATE re-asserts the status the transition was validated
		// against. Without `AND status=$3` this was read-check-update with no
		// row lock: two concurrent transitions (resolve vs acknowledge) could
		// both validate against the same `cur` and the loser would apply an
		// edge the state machine forbids (resolved→acknowledged). Zero rows =
		// somebody else moved the incident first — re-read and re-validate
		// against the ACTUAL current status instead of guessing.
		tag, err := tx.Exec(ctx, `
			UPDATE incidents
			   SET status=$2,
			       resolved_at = CASE WHEN $2='resolved' THEN now()
			                          WHEN $2='open' THEN NULL
			                          ELSE resolved_at END,
			       updated_at=now()
			 WHERE id=$1 AND status=$3`, id, to, cur)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var now string
			if err := tx.QueryRow(ctx, `SELECT status FROM incidents WHERE id=$1`, id).Scan(&now); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound // deleted between read and write
				}
				return err
			}
			if now == to {
				return nil // the concurrent writer applied the SAME transition — idempotent
			}
			return ErrBadTransition // lost the race to a conflicting transition
		}
		payload, _ := json.Marshal(map[string]any{"from": cur, "to": to, "note": note}) // discard: marshalling an in-memory value cannot fail
		return appendIncidentEvent(ctx, tx, id, tid, "status_change", payload, ActorOr(actor))
	})
	if err != nil {
		return Incident{}, err
	}
	inc, _, found, err := s.Get(ctx, tenant, cross, id)
	if err == nil && !found {
		return Incident{}, ErrNotFound
	}
	return inc, err
}

func (s *PGStore) AddNote(ctx context.Context, tenant string, cross bool, id, actor, note string) (Incident, error) {
	err := s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT tenant_id FROM incidents WHERE id=$1`, id).Scan(&tid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE incidents SET updated_at=now() WHERE id=$1`, id); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{"note": note}) // discard: marshalling an in-memory value cannot fail
		return appendIncidentEvent(ctx, tx, id, tid, "note", payload, ActorOr(actor))
	})
	if err != nil {
		return Incident{}, err
	}
	inc, _, _, err := s.Get(ctx, tenant, cross, id)
	return inc, err
}

func (s *PGStore) Assign(ctx context.Context, tenant string, cross bool, id, owner, actor string) (Incident, error) {
	err := s.db.WithTenant(ctx, tenant, cross, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT tenant_id FROM incidents WHERE id=$1`, id).Scan(&tid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE incidents SET owner=$2, updated_at=now() WHERE id=$1`, id, owner); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{"owner": owner}) // discard: marshalling an in-memory value cannot fail
		return appendIncidentEvent(ctx, tx, id, tid, "assignment", payload, ActorOr(actor))
	})
	if err != nil {
		return Incident{}, err
	}
	inc, _, _, err := s.Get(ctx, tenant, cross, id)
	return inc, err
}

// MarkSync records the external ITSM projection outcome (worker, platform scope).
// The incident is the source of truth; this is bookkeeping only.
func (s *PGStore) MarkSync(ctx context.Context, id, system, externalID, externalURL, syncStatus string, at time.Time) error {
	return s.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT tenant_id FROM incidents WHERE id=$1`, id).Scan(&tid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		// COALESCE keeps any existing external_* when called with empty values
		// (e.g. the "pending" mark at enqueue must not wipe a prior ticket id).
		if _, err := tx.Exec(ctx, `
			UPDATE incidents
			   SET external_system=COALESCE($2, external_system),
			       external_ticket_id=COALESCE($3, external_ticket_id),
			       external_url=COALESCE($4, external_url),
			       sync_status=$5, last_synced_at=$6, updated_at=now()
			 WHERE id=$1`,
			id, nullText(system), nullText(externalID), nullText(externalURL), syncStatus, at); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{ // discard: marshalling an in-memory value cannot fail
			"system": system, "external_ticket_id": externalID, "sync_status": syncStatus,
		})
		return appendIncidentEvent(ctx, tx, id, tid, "sync", payload, "system")
	})
}

// MarkNotified appends a `notified` delivery event (platform scope — the notify
// path runs outside a request principal, like MarkSync). Only successful sends
// are recorded, so notified_via is a delivery record, never an intent.
func (s *PGStore) MarkNotified(ctx context.Context, id, channel string) error {
	channel = strings.ToLower(strings.TrimSpace(channel))
	if channel == "" {
		return nil
	}
	return s.db.WithTenant(ctx, "", true, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT tenant_id FROM incidents WHERE id=$1`, id).Scan(&tid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		payload, _ := json.Marshal(map[string]any{"channel": channel}) // discard: marshalling an in-memory value cannot fail
		return appendIncidentEvent(ctx, tx, id, tid, "notified", payload, "system")
	})
}

// ---- helpers ----

func appendIncidentEvent(ctx context.Context, tx pgx.Tx, incidentID, tenant, evType string, payload []byte, actor string) error {
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO incident_events (id, incident_id, tenant_id, event_type, payload, actor)
		VALUES ($1,$2,$3,$4,$5,$6)`,
		randHex(8), incidentID, tenant, evType, payload, actor)
	return err
}

// notified_via is derived from the recorded `notified` delivery events — a
// bounded correlated subquery (lists are capped at 500 rows) that keeps the
// timeline as the single source of truth, no extra column/migration.
const selectIncidentCols = `SELECT id, tenant_id, title, COALESCE(description,''), severity, status,
	source_type, COALESCE(source_id,''), dedup_key, COALESCE(owner,''), occurrences,
	created_at, updated_at, first_seen_at, last_seen_at, resolved_at,
	COALESCE(external_ticket_id,''), COALESCE(external_url,''), COALESCE(external_system,''),
	sync_status, last_synced_at, device_id,
	COALESCE((SELECT array_agg(DISTINCT e.payload->>'channel')
	            FROM incident_events e
	           WHERE e.incident_id = incidents.id AND e.event_type = 'notified'
	             AND e.payload->>'channel' IS NOT NULL), '{}') AS notified_via`

func scanIncident(row pgx.Row) (Incident, bool, error) {
	var r Incident
	var resolved, lastSync *time.Time
	if err := row.Scan(&r.ID, &r.TenantID, &r.Title, &r.Description, &r.Severity, &r.Status,
		&r.SourceType, &r.SourceID, &r.DedupKey, &r.Owner, &r.Occurrences,
		&r.CreatedAt, &r.UpdatedAt, &r.FirstSeenAt, &r.LastSeenAt, &resolved,
		&r.ExternalTicket, &r.ExternalURL, &r.ExternalSystem, &r.SyncStatus, &lastSync,
		&r.DeviceID, &r.NotifiedVia); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Incident{}, false, nil
		}
		return Incident{}, false, err
	}
	r.ResolvedAt = resolved
	r.LastSyncedAt = lastSync
	if strings.TrimSpace(r.Owner) == "" {
		r.Queue = DefaultQueue
	}
	return r, true, nil
}

// ClampLimit bounds a page size (default/cap; F-74 class).
func ClampLimit(n int) int {
	if n <= 0 || n > 500 {
		return 100
	}
	return n
}

var _ Repo = (*PGStore)(nil)
