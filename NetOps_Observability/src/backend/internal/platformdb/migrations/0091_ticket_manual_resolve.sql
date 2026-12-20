-- 0091_ticket_manual_resolve.sql — governance policy 1 (owner 2026-12-20), P1-3.
--
-- A person may resolve a ticket or page Correlix opened, and the trail must say
-- who, when, why and on what basis. ticket_audit_log gains:
--   basis   why a resolve was allowed: 'recovery_validated' (the resolution
--           gate) or 'operator' (a person); '' for every other action.
--   reason  the operator's reason, required for an operator resolve (≤ 500
--           chars of their own text). It IS the audit record here, so unlike
--           case_priorities.set_reason it is kept in the trail.
-- The actor column (0016) already carries user:<subject> for a person.
--
-- RLS: the table is tenant_iso FORCE since 0016; adding columns changes
-- nothing about it. Additive and idempotent. 0090 is case_priority.

ALTER TABLE ticket_audit_log ADD COLUMN IF NOT EXISTS basis  TEXT NOT NULL DEFAULT ''
    CHECK (basis IN ('', 'recovery_validated', 'operator'));
ALTER TABLE ticket_audit_log ADD COLUMN IF NOT EXISTS reason TEXT NOT NULL DEFAULT ''
    CHECK (char_length(reason) <= 500);
