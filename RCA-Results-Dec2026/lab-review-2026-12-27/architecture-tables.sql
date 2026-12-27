-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Correlix

-- DRAFT FOR REVIEW (owner decision 7, 2026-12-27). Not a migration. Nothing in Correlix reads or writes it.
CREATE TABLE dependency_relations (                     -- what a person accepted
    tenant_id       TEXT        NOT NULL CHECK (tenant_id <> ''),
    relation_id     UUID        NOT NULL,
    from_ref        TEXT        NOT NULL CHECK (from_ref <> ''),   -- service, device, subnet
    to_ref          TEXT        NOT NULL CHECK (to_ref <> ''),     -- circuit, gateway, next device
    relation        TEXT        NOT NULL CHECK (relation IN ('uses_circuit','routes_via','adjacent','tunnel')),
    direction       TEXT        NOT NULL DEFAULT 'forward' CHECK (direction IN ('forward','reverse','both')),
    network_context TEXT        NOT NULL DEFAULT '',               -- VRF or VPN; '' = not stated
    state           TEXT        NOT NULL CHECK (state IN ('proposed','accepted','rejected')),
    source          TEXT        NOT NULL CHECK (source IN ('person','configuration','traffic','neighbor','controller')),
    evidence_ref    TEXT        NOT NULL CHECK (evidence_ref <> ''),
    accepted_by     TEXT,
    accepted_at     TIMESTAMPTZ,
    valid_from      TIMESTAMPTZ NOT NULL,
    valid_to        TIMESTAMPTZ NOT NULL,               -- never open-ended: after it the answer is "unknown"
    PRIMARY KEY (tenant_id, relation_id),
    CHECK (valid_to > valid_from),
    CHECK ((state = 'accepted') = (accepted_at IS NOT NULL AND coalesce(accepted_by, '') <> ''))
);
CREATE INDEX ON dependency_relations (tenant_id, from_ref, valid_from, valid_to) WHERE state = 'accepted';

CREATE TABLE dependency_sightings (                     -- what was seen of it, period by period
    tenant_id     TEXT        NOT NULL,
    relation_id   UUID        NOT NULL,
    source        TEXT        NOT NULL CHECK (source <> ''),
    first_seen    TIMESTAMPTZ NOT NULL,
    last_seen     TIMESTAMPTZ NOT NULL,
    gone_by       TIMESTAMPTZ,                          -- first report that it is gone; NULL = not reported
    good_for      INTERVAL    NOT NULL CHECK (good_for > INTERVAL '0'),
    evidence_ref  TEXT        NOT NULL CHECK (evidence_ref <> ''),
    PRIMARY KEY (tenant_id, relation_id, source, first_seen),
    FOREIGN KEY (tenant_id, relation_id) REFERENCES dependency_relations ON DELETE RESTRICT,
    CHECK (last_seen >= first_seen AND (gone_by IS NULL OR gone_by >= last_seen))
);
DO $$ DECLARE t TEXT; BEGIN
  FOREACH t IN ARRAY ARRAY['dependency_relations','dependency_sightings'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_iso ON %I
      USING (current_setting('app.current_tenant', true) = '*' OR tenant_id = current_setting('app.current_tenant', true))
      WITH CHECK (current_setting('app.current_tenant', true) = '*' OR tenant_id = current_setting('app.current_tenant', true))$p$, t);
  END LOOP; END $$;
