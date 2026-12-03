-- 0086_advisory_match_exposure.sql — the FEATURE-PRESENCE evidence of an
-- advisory match (internal/advisory/advmatch + internal/advisory/exposure,
-- PSIRT plan item A4, 2026-12-03).
--
-- 0084 already carries the three affected states; until now only
-- affected_exposure_not_checked was written. A curated per-advisory predicate,
-- evaluated over the device's latest backed-up running configuration (or an
-- allowlisted read-only show command's output), now decides between
-- affected_exposed and affected_feature_not_configured. This migration stores
-- HOW that verdict was reached:
--
--   exposure        JSON: method (config | show_command | vendor_statement),
--                   predicate id + version + curator confidence, the
--                   allowlisted command id/text, the config version (sha +
--                   captured_at) read, and up to 8 REDACTED evidence lines
--                   (≤ 256 bytes each — never raw configuration: every line has
--                   been through the config redactor and the key-material masks).
--   exposure_stale  the last re-check could not run (store or device error);
--                   the exposed / not-configured verdict shown is the previous
--                   one — a failure never downgrades a row.
--
-- Same table, same tenant_iso FORCE-RLS policy (0084): nothing new to scope.
-- Additive and idempotent; existing rows read as "no exposure recorded".

ALTER TABLE advisory_matches
    ADD COLUMN IF NOT EXISTS exposure JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE advisory_matches
    ADD COLUMN IF NOT EXISTS exposure_stale BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE advisory_matches DROP CONSTRAINT IF EXISTS advisory_matches_exposure_bounded;
ALTER TABLE advisory_matches ADD CONSTRAINT advisory_matches_exposure_bounded
    CHECK (jsonb_typeof(exposure) = 'object' AND octet_length(exposure::text) <= 16384);

-- The page filters by exposure state per tenant.
CREATE INDEX IF NOT EXISTS advisory_matches_state_idx
    ON advisory_matches (tenant_id, state);
