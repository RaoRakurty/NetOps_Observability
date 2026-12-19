-- 0089_processor_security_lane.sql — let a processor be saved for every lane.
--
-- 0032 pinned five lanes in a CHECK. The security-findings lane was added to the
-- engine, the API and the console later, so saving a rule for it passed every
-- validation and then failed here with a 500. The file backend accepted it, the
-- same works-in-dev split 0034 fixed for rule_type.
--
-- The engine's lane list (processors.Lanes) is the single source of truth, so
-- the CHECK is dropped rather than restated. RLS (tenant_iso) is unchanged.
-- Idempotent; the name is Postgres's default for 0032's inline CHECK.

ALTER TABLE pipeline_processors
    DROP CONSTRAINT IF EXISTS pipeline_processors_lane_check;
