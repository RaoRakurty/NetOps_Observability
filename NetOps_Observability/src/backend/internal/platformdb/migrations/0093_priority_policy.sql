-- 0093_priority_policy.sql — governance policy 3 (2026-12-20), P3-2.
-- The business priority beside the technical level (internal/prioritypolicy).
-- auto_level stays the technical level and still drives every surface; these
-- columns are written by the same evaluator and read by nobody yet (shadow).
--
--   business_level  0 = not assessed, 1..4 = P1..P4.
--   impact_basis    what is known about impact; '' = the policy has not run.
--   policy_reason   one plain sentence.
--   policy_rev      the policy revision that decided.
--
-- Additive and idempotent. The table keeps its FORCE RLS policy (0090).
ALTER TABLE case_priorities
    ADD COLUMN IF NOT EXISTS business_level SMALLINT NOT NULL DEFAULT 0 CHECK (business_level BETWEEN 0 AND 4),
    ADD COLUMN IF NOT EXISTS impact_basis   TEXT NOT NULL DEFAULT '' CHECK (char_length(impact_basis) <= 64),
    ADD COLUMN IF NOT EXISTS policy_reason  TEXT NOT NULL DEFAULT '' CHECK (char_length(policy_reason) <= 400),
    ADD COLUMN IF NOT EXISTS policy_rev     TEXT NOT NULL DEFAULT '' CHECK (char_length(policy_rev) <= 64);
