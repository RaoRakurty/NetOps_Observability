-- 0088_audit_people_index.sql — the Audit Log page's default view.
--
-- Accepted deliveries between Correlix's own services (the alert webhook) are
-- over 99 % of audit_events on a running stack. The page leaves them out, and
-- without an index that means reading the whole table for every page load.
--
-- Partial, so it holds only the rows the page shows. The predicate must stay
-- identical to notSystemDelivery in internal/audit/pg.go, or the planner cannot
-- use it. Same table, same tenant_iso FORCE-RLS policy (0001): nothing to scope.
-- Additive and idempotent.

CREATE INDEX IF NOT EXISTS audit_events_people_ts_idx
    ON audit_events (ts DESC, id DESC)
    WHERE NOT (data->>'path' LIKE '/api/internal/%' AND data->>'decision' = 'allow');
