-- 0094_audit_ts_index.sql — the whole trail, newest first (tracker 566).
--
-- A platform administrator, or a SIEM with their token, reads the trail across
-- tenants without `system=hide`. The index of 0001 begins with the tenant and
-- the one of 0088 holds only the rows the page shows, so this read sorted the
-- whole table and gave up after 10 s: "temporarily unreadable", every time.
--
-- Same order as the List query (ts DESC, id DESC), so a page is read from the
-- front of the index. Same table, same tenant_iso FORCE-RLS policy (0001):
-- nothing to scope. Additive and idempotent.

CREATE INDEX IF NOT EXISTS audit_events_ts_idx ON audit_events (ts DESC, id DESC);
