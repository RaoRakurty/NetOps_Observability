-- 0087_tenant_alert_contacts.sql — a tenant's own NOTIFICATION CONTACTS (A5,
-- owner policy 2026-12-03; internal/alertcontacts).
--
-- One row per recipient: an email address or an E.164 phone number a tenant's
-- administrators want security and alert notifications sent to. A contact is a
-- RECIPIENT only — no provider secret lives here: the SMTP relay and the
-- Twilio / SNS credentials stay platform-global and sealed under Platform →
-- Notifications.
--
-- Contacts are personal data: the api never logs them; this table is read by
-- the tenant's own administrators and by the notifier delivering that tenant's
-- messages.
--
-- Caps (25 email, 10 SMS per tenant) are enforced by the api under a
-- per-tenant transaction lock; uniqueness of (tenant, kind, address) is the
-- index below.
--
-- RLS: tenant_iso, FORCE (0081 is the template). The api reads and writes
-- exclusively through WithTenant; the platform operator's cross read is the '*'
-- GUC. Additive and idempotent — safe to apply forward.
-- 0086 is reserved by an open change (the PSIRT A4 feature-check builder);
-- numbers apply by file name, so the gap is harmless.

CREATE TABLE IF NOT EXISTS tenant_alert_contacts (
    tenant_id    TEXT NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    contact_id   TEXT NOT NULL CHECK (contact_id ~ '^ac-[0-9a-f]{24}$'),
    kind         TEXT NOT NULL CHECK (kind IN ('email', 'sms')),
    address      TEXT NOT NULL CHECK (char_length(address) BETWEEN 3 AND 254),
    label        TEXT NOT NULL DEFAULT '' CHECK (char_length(label) <= 64),
    enabled      BOOLEAN NOT NULL DEFAULT true,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_test_at TIMESTAMPTZ,
    last_test    TEXT NOT NULL DEFAULT '' CHECK (last_test IN ('', 'sent', 'failed')),
    PRIMARY KEY (tenant_id, contact_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_alert_contacts_address_uq
    ON tenant_alert_contacts (tenant_id, kind, address);

ALTER TABLE tenant_alert_contacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_alert_contacts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON tenant_alert_contacts;
CREATE POLICY tenant_iso ON tenant_alert_contacts
    USING (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (current_setting('app.tenant_id', true) = '*'
        OR tenant_id = current_setting('app.tenant_id', true));
