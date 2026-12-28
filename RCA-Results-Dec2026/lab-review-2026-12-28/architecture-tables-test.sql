\set ON_ERROR_STOP on
\set QUIET on
CREATE FUNCTION pg_temp.must_fail(what TEXT, want TEXT, stmt TEXT) RETURNS TEXT LANGUAGE plpgsql AS $$
BEGIN
  BEGIN EXECUTE stmt; EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> want THEN RAISE EXCEPTION '% was refused for the wrong reason: % %', what, SQLSTATE, SQLERRM; END IF;
    RETURN 'ok   refused: ' || what || '  [' || SQLSTATE || ']'; END;
  RAISE EXCEPTION 'NOT refused: %', what;
END $$;
CREATE FUNCTION pg_temp.must_be(what TEXT, got TEXT, want TEXT) RETURNS TEXT LANGUAGE plpgsql AS $$
BEGIN IF got IS DISTINCT FROM want THEN RAISE EXCEPTION '%: got %, want %', what, got, want; END IF; RETURN 'ok   ' || what || ' = ' || coalesce(want,'nothing'); END $$;
\t on
\pset format unaligned
SELECT pg_temp.must_be('the test runs without superuser or bypass rights', (SELECT rolsuper::text || rolbypassrls::text FROM pg_roles WHERE rolname = current_user), 'falsefalse');

BEGIN; SELECT set_config('app.tenant_id','acme',true) \g /dev/null
INSERT INTO dependency_source_approvals VALUES ('acme','aaaaaaaa-0000-0000-0000-000000000001','controller','vmanage-1',ARRAY['tunnel'],'dana@acme','2026-12-01','2027-06-01','p1');
-- one circuit accepted by a person, one tunnel accepted through its source
INSERT INTO dependency_relations VALUES
 ('acme','00000000-0000-0000-0000-000000000001',1,'service','service:payroll','circuit','circuit:ckt-7','uses_circuit','forward','vrf-blue','','person','','ticket:1','dana@acme','2026-12-01'),
 ('acme','00000000-0000-0000-0000-000000000002',1,'tunnel_end','tunnel_end:edge-a/mpls','tunnel_end','tunnel_end:edge-b/mpls','tunnel','both','vpn-200','','controller','vmanage-1','rec:9','connector','2026-12-01');
INSERT INTO dependency_decisions VALUES
 ('acme','00000000-0000-0000-0000-000000000001',1,1,'accepted','dana@acme',NULL,'2026-12-01','2026-12-01','2027-05-30','p1'),
 ('acme','00000000-0000-0000-0000-000000000002',1,1,'accepted',NULL,'aaaaaaaa-0000-0000-0000-000000000001','2026-12-01','2026-12-01','2027-05-30','p1');
INSERT INTO dependency_sightings VALUES
 ('acme','00000000-0000-0000-0000-000000000002',1,'vmanage-1','2026-12-10 10:00Z','seen','15 min','rec:10');
\echo == D. an approval is not freshness
SELECT pg_temp.must_be('tunnel, 5 minutes after it was seen', (SELECT freshness FROM dependency_at('2026-12-10 10:05Z') WHERE relation_id::text LIKE '%2'), 'current');
SELECT pg_temp.must_be('tunnel, a day later, still approved', (SELECT freshness FROM dependency_at('2026-12-11 10:00Z') WHERE relation_id::text LIKE '%2'), 'unknown');
SELECT pg_temp.must_be('circuit accepted by a person, never observed', (SELECT freshness FROM dependency_at('2026-12-11') WHERE relation_id::text LIKE '%1'), 'unknown');
INSERT INTO dependency_sightings VALUES ('acme','00000000-0000-0000-0000-000000000002',1,'vmanage-1','2026-12-12 10:00Z','gone','15 min','rec:11');
SELECT pg_temp.must_be('tunnel after its source said it is gone', (SELECT freshness FROM dependency_at('2026-12-12 10:01Z') WHERE relation_id::text LIKE '%2'), 'withdrawn');
SELECT pg_temp.must_be('circuit after its validity ended', (SELECT count(*)::text FROM dependency_at('2027-06-02') WHERE relation_id::text LIKE '%1'), '0');
\echo == B. history
INSERT INTO dependency_relations VALUES ('acme','00000000-0000-0000-0000-000000000001',2,'service','service:payroll','circuit','circuit:ckt-9','uses_circuit','forward','vrf-blue','','person','','ticket:2','dana@acme','2026-12-15');
INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000001',2,1,'accepted','dana@acme',NULL,'2026-12-15','2026-12-15','2027-06-13','p1');
INSERT INTO dependency_case_refs VALUES ('acme','cccccccc-0000-0000-0000-000000000001',3,'00000000-0000-0000-0000-000000000001',1,1);
SELECT pg_temp.must_be('a fault of 10 Dec still reads the old circuit', (SELECT r.to_ref FROM dependency_at('2026-12-10') a JOIN dependency_relations r USING (relation_id, version) WHERE r.relation='uses_circuit'), 'circuit:ckt-7');
SELECT pg_temp.must_be('a fault of 20 Dec reads the new circuit', (SELECT r.to_ref FROM dependency_at('2026-12-20') a JOIN dependency_relations r USING (relation_id, version) WHERE r.relation='uses_circuit'), 'circuit:ckt-9');
SELECT pg_temp.must_be('the kept case finds the version it used', (SELECT r.to_ref FROM dependency_case_refs c JOIN dependency_relations r USING (tenant_id, relation_id, version)), 'circuit:ckt-7');
SELECT pg_temp.must_fail('rewriting a version', '42501', $q$UPDATE dependency_relations SET to_ref='circuit:ckt-1' WHERE version=1 AND relation='uses_circuit'$q$);
SELECT pg_temp.must_fail('rewriting a decision', '42501', $q$UPDATE dependency_decisions SET decided_by='x'$q$);
SELECT pg_temp.must_fail('deleting a decision', '42501', $q$DELETE FROM dependency_decisions$q$);
INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000001',2,2,'revoked','lee@acme',NULL,'2026-12-18',NULL,NULL,'p1','wrong circuit');
SELECT pg_temp.must_be('revoked on 18 Dec: nothing in force on 20 Dec', (SELECT count(*)::text FROM dependency_at('2026-12-20') WHERE relation_id::text LIKE '%1'), '0');
SELECT pg_temp.must_be('and still in force on 16 Dec, as it was then', (SELECT version::text FROM dependency_at('2026-12-16') WHERE relation_id::text LIKE '%1'), '2');
\echo == C. endpoints
SELECT pg_temp.must_fail('a bare address as an endpoint', '23514', $q$INSERT INTO dependency_relations VALUES ('acme',gen_random_uuid(),1,'interface','10.0.0.1','interface','10.0.0.2','adjacent','both','vrf-blue','','person','','t','dana',now())$q$);
SELECT pg_temp.must_fail('a subnet without its network', '23514', $q$INSERT INTO dependency_relations VALUES ('acme',gen_random_uuid(),1,'subnet','subnet:10.0.0.0/24','circuit','circuit:ckt-7','uses_circuit','forward','','','person','','t','dana',now())$q$);
SELECT pg_temp.must_fail('a circuit "adjacent" to a service', '23514', $q$INSERT INTO dependency_relations VALUES ('acme',gen_random_uuid(),1,'service','service:a','circuit','circuit:b','adjacent','both','vrf-blue','','person','','t','dana',now())$q$);
\echo == E. what one approval of a source allows
SELECT pg_temp.must_fail('accepting nobody', '23514', $q$INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000002',1,2,'renewed',NULL,NULL,'2026-12-13','2026-12-13','2027-01-01','p1')$q$);
SELECT pg_temp.must_fail('validity longer than the approval', '42501', $q$INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000002',1,2,'renewed',NULL,'aaaaaaaa-0000-0000-0000-000000000001','2026-12-13','2026-12-13','2027-12-01','p1')$q$);
INSERT INTO dependency_relations VALUES ('acme','00000000-0000-0000-0000-000000000003',1,'interface','interface:sw1/1','interface','interface:sw2/1','adjacent','both','','','controller','vmanage-1','rec:12','connector','2026-12-13');
SELECT pg_temp.must_fail('a kind of relationship the approval does not name', '42501', $q$INSERT INTO dependency_decisions VALUES ('acme','00000000-0000-0000-0000-000000000003',1,1,'accepted',NULL,'aaaaaaaa-0000-0000-0000-000000000001','2026-12-13','2026-12-13','2027-01-01','p1')$q$);
UPDATE dependency_source_approvals SET revoked_by='lee@acme', revoked_at='2026-12-20';
SELECT pg_temp.must_be('its tunnels before the approval was revoked', (SELECT count(*)::text FROM dependency_at('2026-12-19') WHERE relation_id::text LIKE '%2'), '1');
SELECT pg_temp.must_be('its tunnels after', (SELECT count(*)::text FROM dependency_at('2026-12-21') WHERE relation_id::text LIKE '%2'), '0');
SELECT pg_temp.must_fail('undoing the revocation', '42501', $q$UPDATE dependency_source_approvals SET revoked_by=NULL, revoked_at=NULL$q$);
COMMIT;
\echo == A. tenants
BEGIN; SELECT set_config('app.tenant_id','globex',true) \g /dev/null
SELECT pg_temp.must_be('another tenant sees', (SELECT count(*)::text FROM dependency_relations), '0');
SELECT pg_temp.must_be('and reads through the function', (SELECT count(*)::text FROM dependency_at('2026-12-10')), '0');
SELECT pg_temp.must_fail('writing a row for acme', '42501', $q$INSERT INTO dependency_relations VALUES ('acme',gen_random_uuid(),1,'service','service:a','circuit','circuit:b','uses_circuit','forward','v','','person','','t','x',now())$q$);
SELECT pg_temp.must_fail('deciding about a relationship of acme', '23503', $q$INSERT INTO dependency_decisions VALUES ('globex','00000000-0000-0000-0000-000000000001',1,9,'rejected','x',NULL,now(),NULL,NULL,'p1')$q$);
SELECT pg_temp.must_be('retiring everything it can reach', dependency_retire('0 days')::text, '0');
COMMIT;
BEGIN; SELECT set_config('app.tenant_id','*',true) \g /dev/null
SELECT pg_temp.must_be('a session set to "*" sees', (SELECT count(*)::text FROM dependency_relations), '0');
SELECT pg_temp.must_fail('a row owned by "*"', '42501', $q$INSERT INTO dependency_relations VALUES ('*',gen_random_uuid(),1,'service','service:a','circuit','circuit:b','uses_circuit','forward','v','','person','','t','x',now())$q$);
COMMIT;
BEGIN; SELECT pg_temp.must_be('a session without a tenant sees', (SELECT count(*)::text FROM dependency_relations), '0'); COMMIT;
\echo == F. retention
BEGIN; SELECT set_config('app.tenant_id','acme',true) \g /dev/null
INSERT INTO dependency_relations VALUES
 ('acme','00000000-0000-0000-0000-000000000004',1,'service','service:old','circuit','circuit:ckt-2','uses_circuit','forward','v','','person','','t','dana','2025-01-01'),
 ('acme','00000000-0000-0000-0000-000000000005',1,'service','service:old2','circuit','circuit:ckt-3','uses_circuit','forward','v','','person','','t','dana','2025-01-01');
INSERT INTO dependency_decisions VALUES
 ('acme','00000000-0000-0000-0000-000000000004',1,1,'accepted','dana',NULL,'2025-01-01','2025-01-01','2025-07-01','p1'),
 ('acme','00000000-0000-0000-0000-000000000005',1,1,'accepted','dana',NULL,'2025-01-01','2025-01-01','2025-07-01','p1');
INSERT INTO dependency_case_refs VALUES ('acme','cccccccc-0000-0000-0000-000000000002',1,'00000000-0000-0000-0000-000000000005',1,1);
SELECT pg_temp.must_be('ended long ago, two of them, one used by a kept case: removed', dependency_retire('90 days')::text, '1');
SELECT pg_temp.must_be('the one the case used is still there', (SELECT count(*)::text FROM dependency_relations WHERE relation_id::text LIKE '%5'), '1');
SELECT pg_temp.must_be('after the case itself is gone', dependency_release_case('cccccccc-0000-0000-0000-000000000002')::text || '/' || dependency_retire('90 days')::text, '1/1');
SELECT pg_temp.must_fail('deleting by hand afterwards', '42501', $q$DELETE FROM dependency_relations$q$);
COMMIT;
\echo ALL PASSED
