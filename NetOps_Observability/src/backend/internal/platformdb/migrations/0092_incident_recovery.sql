-- 0092_incident_recovery.sql — governance policy 5 (2026-12-20), P5-3.
-- Each finished case's reconciled recovery, stored once, so the fleet MTTR
-- rollups can count telemetry-verified service restorations. The value is
-- exactly what rca.CaseRecoveryOf (the RCA report's own computation) returned
-- for the case's evidence; the backfill folds it into the case's snapshot.
--
-- One row per (tenant, case, recon_version). recon_version follows the
-- calculation_version precedent (0014): a new reconciliation algorithm gets a
-- new version and re-reconciles what is still readable, leaving the old rows.
--
-- outcome:
--   pending          — waiting until the case is final, or retrying after a
--                      read failure (attempts / next_attempt_at); never final.
--   reconciled       — the recovery fields hold CaseRecoveryOf's answer.
--   evidence_expired — the evidence is gone (expired_reason says which), so
--                      the case's recovery can no longer be measured.
--   merged           — a merged / superseded case: it recovers only in its
--                      survivor, and has no recovery of its own.
-- case_written is the corr object's created_at for the version the outcome
-- was computed from; a newer persist moves it forward and re-marks the case
-- pending, and a save for an older case_written is refused.
CREATE TABLE IF NOT EXISTS incident_recovery (
    tenant_id              TEXT        NOT NULL DEFAULT '' CHECK (char_length(tenant_id) <= 128),
    correlation_id         TEXT        NOT NULL CHECK (correlation_id ~ '^[0-9a-f-]{36}$'),
    recon_version          TEXT        NOT NULL CHECK (char_length(recon_version) BETWEEN 1 AND 16),
    case_version           BIGINT      NOT NULL DEFAULT 0,
    case_written           TIMESTAMPTZ NOT NULL,
    case_state             TEXT        NOT NULL DEFAULT ''
                           CHECK (case_state IN ('', 'open', 'closed', 'merged', 'superseded')),
    window_end             TIMESTAMPTZ,
    outcome                TEXT        NOT NULL DEFAULT 'pending'
                           CHECK (outcome IN ('pending', 'reconciled', 'evidence_expired', 'merged')),
    expired_reason         TEXT        NOT NULL DEFAULT ''
                           CHECK (expired_reason IN ('', 'object_gone', 'archive_gone', 'later_horizon_passed')),
    first_observed         TIMESTAMPTZ,
    last_anomalous         TIMESTAMPTZ,
    recovered_at           TIMESTAMPTZ,
    component_recovered_at TIMESTAMPTZ,
    service_verified       BOOLEAN     NOT NULL DEFAULT FALSE,
    component_state        TEXT        NOT NULL DEFAULT '' CHECK (char_length(component_state) <= 32),
    service_state          TEXT        NOT NULL DEFAULT '' CHECK (char_length(service_state) <= 32),
    incident_state         TEXT        NOT NULL DEFAULT '' CHECK (char_length(incident_state) <= 32),
    recovery_state         TEXT        NOT NULL DEFAULT '' CHECK (char_length(recovery_state) <= 32),
    recovery_basis         TEXT        NOT NULL DEFAULT '' CHECK (char_length(recovery_basis) <= 1000),
    later_unread           BOOLEAN     NOT NULL DEFAULT FALSE,
    slice_version          BIGINT      NOT NULL DEFAULT 0,
    attempts               SMALLINT    NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error             TEXT        NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 200),
    reconciled_at          TIMESTAMPTZ,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, correlation_id, recon_version),
    -- A finished outcome carries its time; a pending one never claims one.
    CHECK ((outcome = 'pending') = (reconciled_at IS NULL)),
    CHECK ((outcome = 'evidence_expired') = (expired_reason <> ''))
);

-- The reconcile worklist: pending cases, oldest window first.
CREATE INDEX IF NOT EXISTS incident_recovery_due_idx
    ON incident_recovery (window_end, next_attempt_at) WHERE outcome = 'pending';

ALTER TABLE incident_recovery ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_recovery FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON incident_recovery;
CREATE POLICY tenant_iso ON incident_recovery
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));

-- The snapshot learns when its case's window ended (a case is final only
-- RecoverySearchHorizon after it) and why it has or lacks a service recovery.
-- Idempotent; RLS is already FORCE-enabled on the table from 0014.
ALTER TABLE incident_time_metrics
    ADD COLUMN IF NOT EXISTS window_end      TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS recovery_reason TEXT NOT NULL DEFAULT '';
