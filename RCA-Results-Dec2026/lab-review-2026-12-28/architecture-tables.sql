-- DRAFT FOR REVIEW, revision 2 (2026-12-27). A design, not a migration. Nothing in Correlix reads or writes it.
-- Tested with architecture-tables-test.sql in a throwaway PostgreSQL.

-- 1. A person approves a SOURCE once: this connector may add these kinds of relationship, until then.
CREATE TABLE dependency_source_approvals (
    tenant_id      TEXT        NOT NULL CHECK (tenant_id <> '' AND tenant_id <> '*'),
    approval_id    UUID        NOT NULL,
    source_kind    TEXT        NOT NULL CHECK (source_kind IN ('configuration','traffic','neighbor','controller')),
    connector_id   TEXT        NOT NULL CHECK (connector_id <> ''),       -- which controller, which collector
    relations      TEXT[]      NOT NULL CHECK (cardinality(relations) > 0
                               AND relations <@ ARRAY['uses_circuit','routes_via','adjacent','tunnel']),
    approved_by    TEXT        NOT NULL CHECK (approved_by <> ''),
    approved_at    TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    policy_version TEXT        NOT NULL CHECK (policy_version <> ''),
    revoked_by     TEXT,
    revoked_at     TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, approval_id),
    CHECK (expires_at > approved_at),
    CHECK ((revoked_at IS NULL) = (coalesce(revoked_by, '') = ''))
);

-- 2. What a relationship SAYS. A version never changes; a correction is a new version.
CREATE TABLE dependency_relations (
    tenant_id       TEXT        NOT NULL CHECK (tenant_id <> '' AND tenant_id <> '*'),
    relation_id     UUID        NOT NULL,
    version         INTEGER     NOT NULL CHECK (version >= 1),
    from_type       TEXT        NOT NULL,
    from_ref        TEXT        NOT NULL,     -- canonical id "<type>:<id>" from the inventory, never a bare address
    to_type         TEXT        NOT NULL,
    to_ref          TEXT        NOT NULL,
    relation        TEXT        NOT NULL,
    direction       TEXT        NOT NULL DEFAULT 'forward' CHECK (direction IN ('forward','reverse','both')),
    network_context TEXT        NOT NULL DEFAULT '',   -- VRF, VPN, VPC; '' = not stated
    service_ref     TEXT        NOT NULL DEFAULT '',   -- set when the relationship holds for one service only
    source_kind     TEXT        NOT NULL CHECK (source_kind IN ('person','configuration','traffic','neighbor','controller')),
    connector_id    TEXT        NOT NULL DEFAULT '',
    evidence_ref    TEXT        NOT NULL CHECK (evidence_ref <> ''),
    created_by      TEXT        NOT NULL CHECK (created_by <> ''),
    created_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, relation_id, version),
    CHECK ((source_kind = 'person') = (connector_id = '')),
    CHECK (from_ref LIKE from_type || ':_%' AND to_ref LIKE to_type || ':_%' AND from_ref <> to_ref),
    -- the pairs that make sense; two unrelated kinds of thing are refused
    CHECK (CASE relation
        WHEN 'uses_circuit' THEN from_type IN ('service','subnet','interface') AND to_type = 'circuit'
        WHEN 'routes_via'   THEN from_type IN ('service','subnet')             AND to_type IN ('device','interface','gateway')
        WHEN 'adjacent'     THEN from_type = 'interface'                       AND to_type = 'interface'
        WHEN 'tunnel'       THEN from_type = 'tunnel_end'                      AND to_type = 'tunnel_end'
        ELSE false END),
    -- the same subnet exists in many networks: without its network it names nothing
    CHECK (network_context <> '' OR (from_type <> 'subnet' AND relation <> 'routes_via'))
);

-- 3. What was DECIDED about a version, in order. Nothing is overwritten.
CREATE TABLE dependency_decisions (
    tenant_id      TEXT        NOT NULL,
    relation_id    UUID        NOT NULL,
    version        INTEGER     NOT NULL,
    decision_no    INTEGER     NOT NULL CHECK (decision_no >= 1),
    decision       TEXT        NOT NULL CHECK (decision IN ('accepted','renewed','rejected','revoked')),
    decided_by     TEXT,                               -- a person ...
    approval_id    UUID,                               -- ... or the approval of its source, never both
    decided_at     TIMESTAMPTZ NOT NULL,
    valid_from     TIMESTAMPTZ,
    valid_to       TIMESTAMPTZ,                        -- business validity; for a person 180 days by default
    policy_version TEXT        NOT NULL CHECK (policy_version <> ''),
    reason         TEXT        NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, relation_id, version, decision_no),
    FOREIGN KEY (tenant_id, relation_id, version) REFERENCES dependency_relations ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, approval_id) REFERENCES dependency_source_approvals ON DELETE RESTRICT,
    CHECK ((coalesce(decided_by, '') <> '') <> (approval_id IS NOT NULL)),
    CHECK (CASE WHEN decision IN ('accepted','renewed') THEN valid_from IS NOT NULL AND valid_to > valid_from
                ELSE valid_from IS NULL AND valid_to IS NULL END)
);

-- 4. What a source SAW, and when. An approval never makes an old sighting current.
CREATE TABLE dependency_sightings (
    tenant_id    TEXT        NOT NULL,
    relation_id  UUID        NOT NULL,
    version      INTEGER     NOT NULL,
    connector_id TEXT        NOT NULL CHECK (connector_id <> ''),
    observed_at  TIMESTAMPTZ NOT NULL,
    state        TEXT        NOT NULL CHECK (state IN ('seen','gone')),   -- 'gone' = the source SAID so
    good_for     INTERVAL    NOT NULL CHECK (good_for > INTERVAL '0'),
    evidence_ref TEXT        NOT NULL CHECK (evidence_ref <> ''),
    PRIMARY KEY (tenant_id, relation_id, version, connector_id, observed_at),
    FOREIGN KEY (tenant_id, relation_id, version) REFERENCES dependency_relations ON DELETE RESTRICT
);

-- 5. Which decision a stored case used. This keeps that version for as long as the case is kept.
CREATE TABLE dependency_case_refs (
    tenant_id      TEXT    NOT NULL,
    correlation_id UUID    NOT NULL,
    case_version   INTEGER NOT NULL,
    relation_id    UUID    NOT NULL,
    version        INTEGER NOT NULL,
    decision_no    INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, correlation_id, case_version, relation_id),
    FOREIGN KEY (tenant_id, relation_id, version, decision_no) REFERENCES dependency_decisions ON DELETE RESTRICT
);

-- History is written once. The one change allowed: an approval may be revoked, once.
CREATE FUNCTION dependency_history_guard() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    -- row images, not OLD.column: only one of the five tables has these columns
    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'dependency_source_approvals' THEN
        IF to_jsonb(OLD) ->> 'revoked_at' IS NULL AND to_jsonb(NEW) ->> 'revoked_at' IS NOT NULL
           AND (to_jsonb(NEW) - 'revoked_at' - 'revoked_by') = (to_jsonb(OLD) - 'revoked_at' - 'revoked_by') THEN
            RETURN NEW;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' AND current_setting('app.dependency_retention', true) = 'on' THEN
        RETURN OLD;                                    -- only dependency_retire() sets it
    END IF;
    RAISE EXCEPTION '%: history cannot be changed', TG_TABLE_NAME USING ERRCODE = '42501';
END $fn$;

-- An automatic acceptance must stay inside the approval it names.
CREATE FUNCTION dependency_decision_check() RETURNS trigger LANGUAGE plpgsql AS $fn$
DECLARE a dependency_source_approvals; r dependency_relations;
BEGIN
    IF NEW.approval_id IS NULL THEN RETURN NEW; END IF;
    SELECT * INTO a FROM dependency_source_approvals WHERE tenant_id = NEW.tenant_id AND approval_id = NEW.approval_id;
    SELECT * INTO r FROM dependency_relations
        WHERE tenant_id = NEW.tenant_id AND relation_id = NEW.relation_id AND version = NEW.version;
    IF NEW.decision NOT IN ('accepted','renewed') OR a.source_kind <> r.source_kind OR a.connector_id <> r.connector_id
       OR NOT (r.relation = ANY (a.relations)) OR NEW.policy_version <> a.policy_version
       OR NEW.decided_at < a.approved_at OR NEW.decided_at >= least(a.expires_at, coalesce(a.revoked_at, 'infinity'))
       OR NEW.valid_to > a.expires_at THEN
        RAISE EXCEPTION 'the source approval does not cover this relationship' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $fn$;
CREATE TRIGGER dependency_decision_check BEFORE INSERT ON dependency_decisions
    FOR EACH ROW EXECUTE FUNCTION dependency_decision_check();

-- What was in force at a time, and how fresh it was. A case asks with ITS fault time.
CREATE FUNCTION dependency_at(at TIMESTAMPTZ)
RETURNS TABLE (relation_id UUID, version INTEGER, decision_no INTEGER, freshness TEXT) LANGUAGE sql STABLE AS $fn$
    SELECT DISTINCT ON (d.relation_id) d.relation_id, d.version, d.decision_no,
           CASE WHEN s.state = 'gone' THEN 'withdrawn'
                WHEN s.state = 'seen' AND s.observed_at + s.good_for > at THEN 'current'
                ELSE 'unknown' END
    FROM (SELECT DISTINCT ON (relation_id) * FROM dependency_decisions
          WHERE decided_at <= at ORDER BY relation_id, decided_at DESC, version DESC, decision_no DESC) d
    LEFT JOIN dependency_source_approvals a ON a.tenant_id = d.tenant_id AND a.approval_id = d.approval_id
    LEFT JOIN LATERAL (SELECT * FROM dependency_sightings x
          WHERE x.tenant_id = d.tenant_id AND x.relation_id = d.relation_id AND x.version = d.version AND x.observed_at <= at
          ORDER BY x.observed_at DESC LIMIT 1) s ON true
    WHERE d.decision IN ('accepted','renewed') AND at >= d.valid_from AND at < d.valid_to
      AND (a.approval_id IS NULL OR a.revoked_at IS NULL OR at < a.revoked_at)
$fn$;

-- Retention: a relationship that ended more than `keep` ago goes, unless a kept case used any version of it.
CREATE FUNCTION dependency_retire(keep INTERVAL) RETURNS INTEGER LANGUAGE plpgsql AS $fn$
DECLARE ids UUID[];
BEGIN
    SELECT array_agg(r.relation_id) INTO ids FROM (
        SELECT DISTINCT x.relation_id FROM dependency_relations x
        WHERE NOT EXISTS (SELECT 1 FROM dependency_case_refs c WHERE c.tenant_id = x.tenant_id AND c.relation_id = x.relation_id)
          AND NOT EXISTS (SELECT 1 FROM dependency_decisions d WHERE d.tenant_id = x.tenant_id AND d.relation_id = x.relation_id
                          AND greatest(d.decided_at, coalesce(d.valid_to, d.decided_at)) > now() - keep)
          AND x.created_at <= now() - keep) r;
    IF ids IS NULL THEN RETURN 0; END IF;
    PERFORM set_config('app.dependency_retention', 'on', true);
    DELETE FROM dependency_sightings WHERE relation_id = ANY (ids);
    DELETE FROM dependency_decisions WHERE relation_id = ANY (ids);
    DELETE FROM dependency_relations WHERE relation_id = ANY (ids);
    PERFORM set_config('app.dependency_retention', '', true);
    RETURN cardinality(ids);
END $fn$;

-- When a stored case itself is removed by its own retention, its references go with it.
CREATE FUNCTION dependency_release_case(case_id UUID) RETURNS INTEGER LANGUAGE plpgsql AS $fn$
DECLARE n INTEGER;
BEGIN
    PERFORM set_config('app.dependency_retention', 'on', true);
    DELETE FROM dependency_case_refs WHERE correlation_id = case_id;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('app.dependency_retention', '', true);
    RETURN n;
END $fn$;

-- Tenant isolation WITHOUT the '*' exception that the other tables of the repository have.
DO $$ DECLARE t TEXT; BEGIN
  FOREACH t IN ARRAY ARRAY['dependency_source_approvals','dependency_relations','dependency_decisions',
                           'dependency_sightings','dependency_case_refs'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_only ON %I
      USING (tenant_id = current_setting('app.tenant_id', true) AND tenant_id <> '*')
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true) AND tenant_id <> '*')$p$, t);
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION dependency_history_guard()', t || '_guard', t);
  END LOOP; END $$;
